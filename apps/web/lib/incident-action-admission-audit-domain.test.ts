import { describe, expect, it } from "vitest";
import { adjudicateIncidentAction, defaultAdmissionPolicy,
  type ActionIntent, type AdmissionContext } from "./incident-action-admission-domain";
import { createAdmissionAuditLedger, appendAdmissionAudit,
  validateAdmissionAuditLedger, admissionAuditSummary,
  compareAdmissionAuditLedgers, exportAdmissionAuditCsv,
  exportAdmissionAuditJsonl } from "./incident-action-admission-audit-domain";
import { adjudicateIncidentBatch, validateAdmissionBatchResult,
  compareAdmissionBatches } from "./incident-action-admission-batch-domain";
const org = "admission-audit-test-org", incidentId = "incident-audit-test";
const at = "2026-11-30T10:00:00.000Z", hash = "a".repeat(64);
function fixture() {
  const policy = defaultAdmissionPolicy(org);
  const intent: ActionIntent = {
    schema: "cyberpilot.incident.action.intent.v1", organizationId: org,
    incidentId, requestId: "request-audit-test", actorId: "auditor-audit-test",
    action: "AUDIT_READ", risk: "LOW", targetFingerprint: null,
    expectedIncidentRevision: 1, incidentDigest: hash,
    expectedPolicyRevision: 1, requestedAt: at, evidenceIds: [],
    externalExecutionRequested: false, breakGlassRequested: false,
  };
  const context: AdmissionContext = {
    member: { organizationId: org, userId: intent.actorId,
      role: "AUDITOR", enabled: true, privileges: ["AUDIT_READ"],
      membershipRevision: 1 },
    incidentRevision: 1, incidentDigest: hash,
    incidentOrganizationId: org, incidentId,
    policy, approvals: [], evidence: [], verifiedApproverMemberships: [],
    usedRequestIds: [], evaluatedAt: at,
  };
  return { policy, intent, context };
}
describe("phase 7B admission audit and batches", () => {
  it("appends a verified decision with a hash chain and exports it", () => {
    const { policy, intent, context } = fixture();
    const decision = adjudicateIncidentAction(intent, context);
    const empty = createAdmissionAuditLedger({
      organizationId: org, incidentId, createdAt: at, policy,
    });
    expect(validateAdmissionAuditLedger(empty)).toEqual([]);
    const ledger = appendAdmissionAudit(empty, {
      organizationId: org, incidentId, expectedRevision: 0,
      expectedTipDigest: null, recordedAt: at, decision,
    });
    expect(validateAdmissionAuditLedger(ledger)).toEqual([]);
    expect(ledger.revision).toBe(1);
    expect(admissionAuditSummary(ledger, [decision]).internalPermits).toBe(1);
    expect(exportAdmissionAuditCsv(ledger)).toContain("PERMIT_INTERNAL");
    expect(exportAdmissionAuditJsonl(ledger)).toContain(decision.digest);
    expect(compareAdmissionAuditLedgers(empty, ledger).addedEntries).toHaveLength(1);
  });
  it("rejects replay and wrong tenant when appending", () => {
    const { policy, intent, context } = fixture();
    const decision = adjudicateIncidentAction(intent, context);
    const empty = createAdmissionAuditLedger({
      organizationId: org, incidentId, createdAt: at, policy,
    });
    const command = { organizationId: org, incidentId,
      expectedRevision: 0, expectedTipDigest: null,
      recordedAt: at, decision };
    const ledger = appendAdmissionAudit(empty, command);
    expect(() => appendAdmissionAudit(ledger, command)).toThrow();
    expect(() => appendAdmissionAudit(empty, {
      ...command, organizationId: "foreign-tenant",
    })).toThrow("ADMISSION_AUDIT_APPEND_CONFLICT");
  });
  it("detects tampering of an audit event", () => {
    const { policy, intent, context } = fixture();
    const decision = adjudicateIncidentAction(intent, context);
    const empty = createAdmissionAuditLedger({
      organizationId: org, incidentId, createdAt: at, policy,
    });
    const ledger = appendAdmissionAudit(empty, {
      organizationId: org, incidentId, expectedRevision: 0,
      expectedTipDigest: null, recordedAt: at, decision,
    });
    ledger.entries[0]!.outcome = "DENY";
    expect(validateAdmissionAuditLedger(ledger).length).toBeGreaterThan(0);
    expect(() => admissionAuditSummary(ledger, [decision])).toThrow();
  });
  it("rejects cross-tenant batch and duplicate request IDs", () => {
    const { intent, context } = fixture();
    const batch = { schema: "cyberpilot.incident.admission.batch.request.v1" as const,
      organizationId: org, incidentId, batchId: "batch-audit-test",
      expectedPolicyRevision: 1, evaluatedAt: at, intents: [intent] };
    const result = adjudicateIncidentBatch(batch, context);
    expect(result.locallyPermitted).toBe(1);
    expect(validateAdmissionBatchResult(result)).toEqual([]);
    expect(compareAdmissionBatches(result, result).changed).toEqual([]);
    expect(() => adjudicateIncidentBatch({
      ...batch, intents: [intent, intent],
    }, context)).toThrow("ADMISSION_BATCH_DUPLICATE_OR_FOREIGN_INTENT");
    expect(() => adjudicateIncidentBatch({
      ...batch, organizationId: "foreign-tenant",
    }, context)).toThrow();
  });
});
