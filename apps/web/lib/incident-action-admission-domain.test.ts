import { describe, expect, it } from "vitest";
import { adjudicateIncidentAction, defaultAdmissionPolicy, verifyAdmissionDecision,
  type ActionIntent, type AdmissionContext } from "./incident-action-admission-domain";
const org = "org-admission-test", incidentId = "incident-admission-test";
const actorId = "responder-admission-test", now = "2026-11-30T10:00:00.000Z";
const hash = "a".repeat(64), target = "b".repeat(64);
function fixture(): { intent: ActionIntent; context: AdmissionContext } {
  const intent: ActionIntent = {
    schema: "cyberpilot.incident.action.intent.v1", organizationId: org,
    incidentId, requestId: "request-admission-test", actorId,
    action: "REMEDIATION_PROPOSE", risk: "HIGH", targetFingerprint: target,
    expectedIncidentRevision: 3, incidentDigest: hash,
    expectedPolicyRevision: 1, requestedAt: now,
    evidenceIds: ["evidence-admission-test"],
    externalExecutionRequested: false, breakGlassRequested: false,
  };
  return { intent, context: {
    member: { organizationId: org, userId: actorId, role: "RESPONDER",
      enabled: true, privileges: ["REMEDIATION_PROPOSE"], membershipRevision: 1 },
    incidentRevision: 3, incidentDigest: hash, incidentOrganizationId: org,
    incidentId, policy: defaultAdmissionPolicy(org), evaluatedAt: now,
    usedRequestIds: [],
    verifiedApproverMemberships: [{ organizationId: org,
      userId: "reviewer-admission-test", role: "REVIEWER", enabled: true,
      privileges: ["REMEDIATION_APPROVE"], membershipRevision: 1 }],
    approvals: [{
      approvalId: "approval-admission-test", organizationId: org, incidentId,
      requestId: intent.requestId, action: intent.action, targetFingerprint: target,
      approvedBy: "reviewer-admission-test", approvedAt: "2026-11-30T09:55:00.000Z",
      expiresAt: "2026-11-30T10:30:00.000Z", incidentRevision: 3,
      incidentDigest: hash, policyRevision: 1, decision: "APPROVE",
    }],
    evidence: [{
      evidenceId: "evidence-admission-test", organizationId: org, incidentId,
      confidence: "OBSERVED", digest: hash,
      recordedAt: "2026-11-30T09:50:00.000Z", validUntil: null,
      source: "LOCAL_AUDIT", independentlyProviderVerified: false,
    }],
  } };
}
describe("phase 7B offline admission", () => {
  it("permits only internal transitions with a verifiable checksum", () => {
    const { intent, context } = fixture();
    const result = adjudicateIncidentAction(intent, context);
    expect(result.outcome).toBe("PERMIT_INTERNAL");
    expect(result.providerWritesAuthorized).toBe(false);
    expect(result.expiresAt).toBe("2026-11-30T10:05:00.000Z");
    expect(verifyAdmissionDecision(result)).toBe(true);
    expect(verifyAdmissionDecision({ ...result, risk: "LOW" })).toBe(false);
  });
  it("rejects foreign tenant", () => {
    const { intent, context } = fixture();
    context.incidentOrganizationId = "different-tenant";
    expect(adjudicateIncidentAction(intent, context).reasons).toContain("TENANT_MISMATCH");
  });
  it("rejects stale revisions, policy and replay", () => {
    const { intent, context } = fixture();
    context.incidentRevision = 4;
    expect(adjudicateIncidentAction(intent, context).reasons).toContain("STALE_REVISION");
    context.incidentRevision = 3;
    context.policy.revision = 2;
    expect(adjudicateIncidentAction(intent, context).reasons).toContain("POLICY_VERSION_MISMATCH");
    context.usedRequestIds = [intent.requestId];
    expect(adjudicateIncidentAction(intent, context).reasons).toContain("REQUEST_REPLAY");
  });
  it("cannot use auditor privileges to propose remediation", () => {
    const { intent, context } = fixture();
    context.member!.role = "AUDITOR";
    expect(adjudicateIncidentAction(intent, context).outcome).toBe("DENY");
  });
  it("never authorizes execution or break glass", () => {
    const { intent, context } = fixture();
    intent.externalExecutionRequested = true;
    expect(adjudicateIncidentAction(intent, context).outcome).toBe("DENY");
    intent.externalExecutionRequested = false;
    intent.breakGlassRequested = true;
    expect(adjudicateIncidentAction(intent, context).outcome).toBe("DENY");
    intent.breakGlassRequested = false;
    intent.action = "REMEDIATION_EXECUTE";
    expect(adjudicateIncidentAction(intent, context).outcome).toBe("DENY");
  });
  it("requires fresh observed evidence, distinct approval and extra critical approval", () => {
    const { intent, context } = fixture();
    context.evidence[0]!.confidence = "DECLARED";
    expect(adjudicateIncidentAction(intent, context).outcome).toBe("REVIEW_REQUIRED");
    context.evidence[0]!.confidence = "OBSERVED";
    context.approvals[0]!.approvedBy = actorId;
    expect(adjudicateIncidentAction(intent, context).outcome).toBe("REVIEW_REQUIRED");
    context.approvals[0]!.approvedBy = "reviewer-admission-test";
    intent.risk = "CRITICAL";
    expect(adjudicateIncidentAction(intent, context).reasons).toContain("APPROVAL_INSUFFICIENT");
  });
  it("rejects policy flags and invalid evidence count", () => {
    const { intent, context } = fixture();
    context.policy.externalExecutorEnabled = true as false;
    expect(() => adjudicateIncidentAction(intent, context)).toThrow("CONTEXT_POLICY_INVALID");
    context.policy.externalExecutorEnabled = false;
    intent.evidenceIds = Array.from({ length: 101 }, (_, i) => "evidence-" + i);
    expect(() => adjudicateIncidentAction(intent, context)).toThrow("INTENT_EVIDENCE_INVALID");
  });
});
