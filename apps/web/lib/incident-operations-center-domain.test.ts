import { describe, expect, it } from "vitest";
import { createCoordination, coordinationDigest,
  type CoordinationEnvelope, type CoordinationKind,
} from "./incident-coordination-ledger-domain";
import {
  buildOperationsCommandCenter, validateOperationsInput,
  verifyOperationsCommandCenter, operationsWorkQueue,
  operationsRoleLoad, compareOperationsCenters,
  operationsActivityFeed, exportOperationsCSV,
  defaultOperationsPolicy,
} from "./incident-operations-center-domain";
import { createVerificationRegister } from "./incident-provider-proof-domain";
const org = "ops-center-test-org";
const incident = "ops-center-test-incident";
const at = "2026-11-30T08:00:00.000Z";
const digest = "a".repeat(64);
function record(kind: CoordinationKind, id: string,
  payload: Record<string, unknown>) {
  return createCoordination({
    id, kind, organizationId: org, incidentId: incident,
    state: "ACTIVE", sourceDigest: digest, actorId: "owner-test",
    commandId: "command-" + id, at, payload,
  }).snapshot;
}
function cases(): CoordinationEnvelope<unknown>[] {
  const proof = createVerificationRegister({
    recordId: "proof-test-001", commandId: "proof-root-001",
    organizationId: org, incidentId: incident,
    incidentRevision: 2, incidentDigest: digest,
    actorId: "owner-test", at,
  }).snapshot;
  const investigation = record("INVESTIGATION", "investigation-test-001", {
    schema: "cyberpilot.incident.investigation.work.v1",
    work: [{
      id: "work-test-001", sourceTaskId: "source-task-001",
      priority: "P1", status: "WAITING_EVIDENCE",
      assignedRole: "ADMIN", assignedUserId: null,
      evidenceRequestIds: ["req-test-001"],
      attachedEvidenceIds: [],
    }],
    evidence: [],
  });
  const correlation = record("CORRELATION", "correlation-test-001", {
    schema: "cyberpilot.incident.correlation.review-board.v1",
    hypotheses: [{
      id: "hyp-test-001", priority: "P2",
      state: "EVIDENCE_REQUIRED", kind: "SHARED_ACTOR",
      ownerRole: "AUDITOR", assignedUserId: null,
      attachedEvidenceIds: [],
    }], evidence: [],
  });
  const shift = record("SHIFT", "shift-test-001", {
    schema: "cyberpilot.incident.shift.handoff.v1",
    status: "SUBMITTED", incomingUserId: "incoming-test",
    acknowledgedWorkIds: [],
    workItems: [{
      id: "shift-work-test", priority: "P0",
      category: "REQUEST_MISSING_EVIDENCE",
      assignedRole: "OWNER",
    }],
  });
  return [proof, investigation, correlation, shift];
}
function run(records = cases(), complete = true) {
  return buildOperationsCommandCenter({
    incidentId: incident, organizationId: org,
    incidentRevision: 2, incidentDigest: digest,
    recordedAt: at, records, inventoryComplete: complete,
  });
}
describe("6Z unified incident command center", () => {
  it("aggregates four persisted record families without provider proof", () => {
    const center = run();
    expect(verifyOperationsCommandCenter(center)).toEqual([]);
    expect(center.summary.totalRecords).toBe(4);
    expect(center.summary.totalWork).toBe(3);
    expect(center.summary.missingEvidence).toBe(3);
    expect(center.summary.recordsByKind.VERIFICATION).toBe(1);
    expect(center.independentProviderVerification).toBe(false);
    expect(center.providerWrites).toBe(0);
    expect(center.canAuthorizeRemediation).toBe(false);
  });
  it("reports pending reviews, unassigned work and missing receipts", () => {
    const center = run();
    const names = center.warnings.map(x => x.code);
    expect(names).toContain("PENDING_REVIEW");
    expect(names).toContain("NO_REGISTERED_EVIDENCE");
    expect(names).toContain("SHIFT_UNACCEPTED");
    expect(names).toContain("CORRELATION_UNRESOLVED");
    expect(center.warnings.every(x =>
      x.providerExecutionAllowed === false &&
      x.requiresHumanReview === true)).toBe(true);
  });
  it("rejects cross-tenant records before parsing their payload", () => {
    const altered = cases();
    altered[0] = { ...altered[0]!,
      organizationId: "foreign-org" };
    expect(() => run(altered)).toThrow(
      "OPERATIONS_CROSS_TENANT_OR_INCIDENT");
  });
  it("rejects a corrupt source and duplicate record IDs", () => {
    const rows = cases();
    rows[0] = { ...rows[0]!, providerWrites: 1 as never };
    expect(() => run(rows)).toThrow("OPERATIONS_RECORD_INVALID");
    const originals = cases();
    expect(() => run([...originals, originals[0]!])).toThrow(
      "OPERATIONS_RECORD_INVALID");
  });
  it("preserves inventory uncertainty rather than asserting absence", () => {
    const center = run(cases(), false);
    expect(center.inventoryComplete).toBe(false);
    expect(center.warnings.map(x => x.code)).toContain("RECORD_LIMIT");
    expect(() => validateOperationsInput({
      organizationId: org, incidentId: incident,
      incidentRevision: 2, incidentDigest: digest,
      recordedAt: at, records: cases(), inventoryComplete: false,
    }, { ...defaultOperationsPolicy(),
      requireCompleteInventory: true })).toThrow(
      "OPERATIONS_INVENTORY_INCOMPLETE");
  });
  it("filters internal queue and evaluates role pressure", () => {
    const center = run();
    expect(operationsWorkQueue(center, {
      priority: ["P0"], limit: 10,
    }).every(x => x.priority === "P0")).toBe(true);
    expect(operationsWorkQueue(center, {
      kind: ["INVESTIGATION"], assigned: false,
    })).toHaveLength(1);
    expect(operationsRoleLoad(center)).toHaveLength(3);
    expect(operationsRoleLoad(center).find(x => x.role === "ADMIN")
      ?.evidenceDebt).toBe(1);
  });
  it("exports CSV-safe data without promoting external claims", () => {
    const center = run();
    const csv = exportOperationsCSV(center);
    expect(csv).toContain("externalAction");
    expect(csv).toContain('"false"');
    expect(operationsActivityFeed(center)).toHaveLength(4);
    expect(() => exportOperationsCSV({
      ...center, digest: digest,
    })).toThrow("OPERATIONS_CSV_INVALID");
  });
  it("compares incidents without calling disappearance mitigation", () => {
    const before = run();
    const after = run(cases().slice(0, 2));
    const delta = compareOperationsCenters(before, after);
    expect(delta.noLongerVisible.length).toBeGreaterThan(0);
    expect(delta.absenceNotEvidenceOfResolution).toBe(true);
    expect(delta.providerOutcomesConfirmed).toBe(false);
    expect(() => compareOperationsCenters(before, {
      ...after, incidentId: "foreign-incident",
    })).toThrow("OPERATIONS_DIFF_REPORT_INVALID");
  });
  it("reports no confirmed containment when inventory is empty", () => {
    const value = run([]);
    expect(value.health).toBe("UNKNOWN");
    expect(value.summary.totalWork).toBe(0);
    expect(value.canAuthorizeRemediation).toBe(false);
  });
});
