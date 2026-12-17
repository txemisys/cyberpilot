import { describe, expect, it } from "vitest";
import { decodeIncidentCommand, readIncidentCommandBody, INCIDENT_BODY_LIMIT } from "./incident-command-input";

const at = "2026-12-01T10:00:00.000Z";
const base = { operation: "UPDATE", incidentId: "incident-test", expectedRevision: 3 };
const declaration = { id: "evidence-test", stepId: "triage", source: "user-report",
  sourceReference: "source-test", observedAt: null, recordedAt: at, verdict: "DECLARED",
  summary: "Internal declaration", independent: false, providerOperation: false };
const attach = { ...base, kind: "ATTACH_EVIDENCE", stepId: "triage", evidence: declaration };
function stream(chunks: Uint8Array[]) {
  return new ReadableStream<Uint8Array>({
    start(controller) { chunks.forEach(c => controller.enqueue(c)); controller.close(); },
  });
}
describe("guided incident command input", () => {
  it("normalizes valid commands, including short catalog step identifiers", () => {
    expect(decodeIncidentCommand(attach)).toEqual({ operation: "UPDATE", input: {
      incidentId: base.incidentId, expectedRevision: 3, kind: "ATTACH_EVIDENCE",
      stepId: "triage", evidence: declaration,
    } });
    expect(decodeIncidentCommand({ ...base, kind: "STEP_START", stepId: "bank" }).operation).toBe("UPDATE");
    expect(decodeIncidentCommand({ operation: "CREATE", type: "LOST_DEVICE",
      title: "Lost corporate phone", subjectReference: "asset-test", ownerUserId: null,
      relatedDecisionCaseId: null }).operation).toBe("CREATE");
  });
  it("rejects unknown operations, stale or malformed fields and prototype keys", () => {
    for (const invalid of [{ ...base, kind: "toString" }, { ...base, kind: "READ" },
      { ...base, kind: "STEP_START", stepId: "bad/string" },
      { ...base, kind: "COMMENT", reason: { value: "bad" } },
      { ...base, kind: "STEP_START", stepId: "triage", expectedRevision: 0 },
      { ...base, kind: "ASSIGN" }, { ...base, kind: "START_TRIAGE", evidence: declaration },
      { ...attach, organizationId: "other-tenant" }]) {
      expect(() => decodeIncidentCommand(invalid)).toThrow();
    }
    expect(() => decodeIncidentCommand(JSON.parse('{"operation":"UPDATE","incidentId":"incident-test","expectedRevision":3,"kind":"START_TRIAGE","__proto__":{}}'))).toThrow();
  });
  it("refuses unknown nested fields, external claims and cross-step evidence shape", () => {
    for (const evidence of [{ ...declaration, token: "not allowed" },
      { ...declaration, independent: true }, { ...declaration, providerOperation: true },
      { ...declaration, stepId: "wipe" }, { ...declaration, observedAt: "" },
      { ...declaration, verdict: { toString: 1 } }, { ...declaration, recordedAt: null }]) {
      expect(() => decodeIncidentCommand({ ...attach, evidence })).toThrow();
    }
  });
  it("refuses execution approvals or injected approval fields", () => {
    const approval = { stepId: "wipe", approvedById: "reviewer-test", approvedAt: at,
      expiresAt: "2026-12-01T11:00:00.000Z", reason: "Internal review",
      scopeDigest: "a".repeat(64), forExecution: false };
    const command = { ...base, kind: "RECORD_APPROVAL", stepId: "wipe", approval };
    expect(decodeIncidentCommand(command).operation).toBe("UPDATE");
    expect(() => decodeIncidentCommand({ ...command, approval: { ...approval, forExecution: true } })).toThrow();
    expect(() => decodeIncidentCommand({ ...command, approval: { ...approval, externalPermission: true } })).toThrow();
  });
  it("decodes split multibyte UTF-8 and caps actual bytes", async () => {
    const command = { ...attach, evidence: { ...declaration, summary: "Revisión técnica" } };
    const bytes = new TextEncoder().encode(JSON.stringify(command));
    const split = bytes.indexOf(195) + 1;
    expect(await readIncidentCommandBody(stream([bytes.slice(0, split), bytes.slice(split)])))
      .toEqual(decodeIncidentCommand(command));
    await expect(readIncidentCommandBody(stream([new Uint8Array(INCIDENT_BODY_LIMIT),
      new Uint8Array([1])]))).rejects.toThrow("INCIDENT_BODY_TOO_LARGE");
    await expect(readIncidentCommandBody(stream([new Uint8Array([255])])))
      .rejects.toThrow("INCIDENT_INVALID_JSON");
  });
});
