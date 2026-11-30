import { describe, it, expect } from "vitest";
import {
  createVerificationRegister, applyVerificationCommand,
  validateVerificationPayload, verificationQueue,
  verificationProofMatrix, verificationOutstandingRequests,
  verificationCSV, compareVerificationRegisters,
  type VerificationAction, type VerificationPayload,
} from "./incident-provider-proof-domain";
import type {
  CoordinationEnvelope, CoordinationCommand,
} from "./incident-coordination-ledger-domain";
const org = "proof-test-org";
const incident = "proof-test-incident";
const actor = "proof-test-actor";
const reviewer = "proof-test-reviewer";
const time = "2026-11-30T08:00:00.000Z";
const hash = "a".repeat(64);
const target = "b".repeat(64);
function begin() {
  return createVerificationRegister({
    recordId: "proof-test-ledger", organizationId: org,
    incidentId: incident, incidentRevision: 2,
    incidentDigest: hash, actorId: actor,
    commandId: "proof-test-root", at: time,
  });
}
function step(
  current: CoordinationEnvelope<VerificationPayload>,
  action: VerificationAction, revision = current.revision,
  by = actor, priorDigest = hash,
) {
  const command: CoordinationCommand<VerificationAction> = {
    kind: "VERIFICATION", recordId: current.id,
    organizationId: org, incidentId: incident,
    expectedRevision: revision, commandId: "cmd-" + current.revision +
      "-" + action.kind, at: new Date(Date.parse(time) +
        current.revision * 60000).toISOString(),
    actorId: by, role: "ADMIN", action,
  };
  return applyVerificationCommand(current, command, priorDigest).snapshot;
}
const declare: VerificationAction = {
  kind: "DECLARE_CLAIM", claimId: "claim-test-primary",
  type: "SESSION_REVOKED", targetFingerprint: target,
  responsibleActorId: actor, externalProvider: "Microsoft365",
  sourceOperationId: "operation-test-0001",
  claimedAt: time, dueAt: null, risk: "HIGH",
  basis: "Operator reported completion but proof remains unknown",
};
const evidence: VerificationAction = {
  kind: "ADD_EVIDENCE", claimId: "claim-test-primary",
  evidenceId: "evidence-test-0001",
  source: "PROVIDER_RECEIPT_REFERENCE", reference: "ticket-test-0001",
  digest: hash, provider: "Microsoft365",
  providerOperationId: "operation-test-0001",
  sourceTenantId: "tenant-test-0001",
  targetFingerprint: target, observedAt: time,
  description: "Scoped external receipt submitted for reviewer inspection",
};
function ready() {
  const start = begin();
  const a = step(start.snapshot, declare, 1, actor,
    start.event.eventDigest);
  const b = step(a, evidence);
  return step(b, {
    kind: "SUBMIT_REVIEW", claimId: "claim-test-primary",
    reason: "Evidence ready for separate review",
  });
}
describe("6Y persisted provider proof review", () => {
  it("starts with no provider outcomes and verifies local payload", () => {
    const result = begin();
    expect(result.snapshot.kind).toBe("VERIFICATION");
    expect(result.snapshot.providerWrites).toBe(0);
    expect(result.snapshot.payload.providerReceiptsReviewed).toBe(0);
    expect(validateVerificationPayload(result.snapshot.payload)).toEqual([]);
  });
  it("is JSONB-key-order invariant for policy evaluation", () => {
    const payload = structuredClone(begin().snapshot.payload);
    const reversed = Object.fromEntries(Object.entries(payload.policy)
      .reverse());
    payload.policy = reversed as typeof payload.policy;
    expect(validateVerificationPayload(payload)).toEqual([]);
  });
  it("rejects mismatched tenant and stale expected revision before mutation", () => {
    const start = begin();
    expect(() => applyVerificationCommand(start.snapshot, {
      organizationId: "org-foreign", incidentId: incident,
      kind: "VERIFICATION", recordId: start.snapshot.id,
      commandId: "foreign-command", actorId: actor, role: "OWNER",
      expectedRevision: 1, at: time, action: declare,
    }, start.event.eventDigest)).toThrow("COORDINATION_CROSS_TENANT_OR_RECORD");
    expect(() => step(start.snapshot, declare, 2)).toThrow(
      "COORDINATION_CAS_REVISION_CONFLICT");
  });
  it("stores evidence without inferring provider execution", () => {
    const r = ready();
    expect(r.payload.evidence).toHaveLength(1);
    expect(r.payload.claims[0]?.status).toBe("REVIEW_REQUIRED");
    expect(verificationQueue(r)[0]?.id).toBe("claim-test-primary");
    expect(verificationOutstandingRequests(r)).toHaveLength(1);
    expect(verificationProofMatrix(r)[0]?.receiptReviewed).toBe(false);
    expect(verificationCSV(r)).toContain("externalWrites");
  });
  it("rejects self-approval even with a convincing receipt", () => {
    const r = ready();
    expect(() => step(r, {
      kind: "REVIEW", claimId: "claim-test-primary",
      decisionId: "decision-test-0001",
      evidenceIds: ["evidence-test-0001"],
      decision: "ACCEPT_PROVIDER_RECEIPT",
      explanation: "Independent reviewer confirmation", independenceChecked: true,
      scopeChecked: true, providerReceiptAuthenticated: true,
    })).toThrow("PROOF_SELF_APPROVAL_FORBIDDEN");
  });
  it("requires three explicit receipt checks and scoped provenance", () => {
    const r = ready();
    expect(() => step(r, {
      kind: "REVIEW", claimId: "claim-test-primary",
      decisionId: "decision-test-0001",
      evidenceIds: ["evidence-test-0001"],
      decision: "ACCEPT_PROVIDER_RECEIPT",
      explanation: "Attempt without scope checking",
      independenceChecked: true, scopeChecked: false,
      providerReceiptAuthenticated: true,
    }, r.revision, reviewer)).toThrow("PROOF_PROVIDER_RECEIPT_CHECKS_REQUIRED");
    const reviewed = step(r, {
      kind: "REVIEW", claimId: "claim-test-primary",
      decisionId: "decision-test-0001",
      evidenceIds: ["evidence-test-0001"],
      decision: "ACCEPT_PROVIDER_RECEIPT",
      explanation: "Scoped reference independently reviewed",
      independenceChecked: true, scopeChecked: true,
      providerReceiptAuthenticated: true,
    }, r.revision, reviewer);
    expect(reviewed.payload.claims[0]?.status)
      .toBe("RECEIPT_REVIEWED_INTERNAL");
    expect(reviewed.payload.claims[0]?.providerActionExecutedByCyberPilot)
      .toBe(false);
    expect(reviewed.payload.providerReceiptsReviewed).toBe(1);
    expect(verificationProofMatrix(reviewed)[0]?.providerApiQueriedByThisModule)
      .toBe(false);
    expect(validateVerificationPayload(reviewed.payload)).toEqual([]);
  });
  it("rejects foreign target, secret-bearing reference and forged approval", () => {
    const start = begin();
    const first = step(start.snapshot, declare, 1, actor,
      start.event.eventDigest);
    expect(() => step(first, {
      ...evidence, targetFingerprint: "c".repeat(64),
    })).toThrow("PROOF_EVIDENCE_TARGET_MISMATCH");
    expect(() => step(first, {
      ...evidence, reference: "password=credential",
    })).toThrow("PROOF_EVIDENCE_INPUT_INVALID");
    const forged = structuredClone(ready().payload);
    forged.claims[0]!.status = "RECEIPT_REVIEWED_INTERNAL";
    expect(validateVerificationPayload(forged)).toContain(
      "PROOF_PROVIDER_STATUS_UNSUPPORTED");
  });
  it("reopens reviewed evidence and compares snapshots without containment claims", () => {
    const reviewed = step(ready(), {
      kind: "REVIEW", claimId: "claim-test-primary",
      decisionId: "decision-test-0002",
      evidenceIds: ["evidence-test-0001"],
      decision: "ACCEPT_LOCAL",
      explanation: "Locally sufficient without provider proof",
      independenceChecked: true, scopeChecked: true,
      providerReceiptAuthenticated: false,
    }, 4, reviewer);
    const reopened = step(reviewed, {
      kind: "REOPEN", claimId: "claim-test-primary",
      reason: "A newer source creates uncertainty",
    }, reviewed.revision, reviewer);
    expect(reopened.payload.claims[0]?.observedOutcome).toBe("UNKNOWN");
    const diff = compareVerificationRegisters(reviewed, reopened);
    expect(diff.transitioned).toHaveLength(1);
    expect(diff.providerWrites).toBe(0);
  });
});
