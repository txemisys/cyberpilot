import { describe, expect, it } from "vitest";
import { admissionDigest, defaultAdmissionPolicy } from "./incident-action-admission-domain";
import { evaluateAdmissionPolicyChange, verifyAdmissionPolicyReview,
  type PolicyReviewRequest } from "./incident-action-policy-review-domain";
const org = "policy-review-test-org";
const now = "2026-11-30T12:00:00.000Z";
function fixture(): { original: ReturnType<typeof defaultAdmissionPolicy>;
  request: PolicyReviewRequest } {
  const original = defaultAdmissionPolicy(org);
  return { original, request: {
    schema: "cyberpilot.incident.policy.change.v1",
    organizationId: org, changeId: "policy-change-test-001",
    proposedBy: "policy-owner-test", proposedAt: now,
    expectedRevision: original.revision,
    expectedDigest: admissionDigest(original),
    justification: "Need explicit additional operational permission",
    changes: [{ kind: "ALLOW_ROLE_ACTION", role: "RESPONDER",
      action: "AUDIT_READ" }],
  } };
}
describe("offline admission policy review", () => {
  it("records and verifies permissive changes without touching original", () => {
    const { original, request } = fixture();
    const result = evaluateAdmissionPolicyChange(original, request, now);
    expect(result.review.requiresIndependentReviewer).toBe(true);
    expect(result.candidate.privilegesByRole.RESPONDER).toContain("AUDIT_READ");
    expect(original.privilegesByRole.RESPONDER).not.toContain("AUDIT_READ");
    expect(result.review.externalExecutionEnabled).toBe(false);
    expect(verifyAdmissionPolicyReview(original, result)).toBe(true);
    result.review.nextDigest = "f".repeat(64);
    expect(verifyAdmissionPolicyReview(original, result)).toBe(false);
  });
  it("rejects wrong organization and stale CAS", () => {
    const { original, request } = fixture();
    request.organizationId = "foreign-tenant";
    expect(() => evaluateAdmissionPolicyChange(original, request, now))
      .toThrow("POLICY_CHANGE_REQUEST_INVALID");
    request.organizationId = org;
    request.expectedRevision++;
    expect(() => evaluateAdmissionPolicyChange(original, request, now))
      .toThrow("POLICY_CHANGE_REQUEST_INVALID");
  });
  it("cannot authorize executor even under owner role", () => {
    const { original, request } = fixture();
    request.changes = [{ kind: "ALLOW_ROLE_ACTION", role: "OWNER",
      action: "REMEDIATION_EXECUTE" }];
    expect(() => evaluateAdmissionPolicyChange(original, request, now))
      .toThrow("POLICY_CHANGE_EXECUTOR_FORBIDDEN");
    request.changes = [{ kind: "UNDENY_ACTION", action: "REMEDIATION_EXECUTE" }];
    expect(() => evaluateAdmissionPolicyChange(original, request, now))
      .toThrow("POLICY_CHANGE_EXECUTOR_FORBIDDEN");
  });
  it("keeps policy revisions and treats restrictive changes separately", () => {
    const { original, request } = fixture();
    request.changes = [{ kind: "DENY_ROLE_ACTION", role: "OWNER",
      action: "EXPORT_INTERNAL" }];
    const result = evaluateAdmissionPolicyChange(original, request, now);
    expect(result.candidate.revision).toBe(2);
    expect(result.review.requiresIndependentReviewer).toBe(false);
    expect(result.candidate.privilegesByRole.OWNER).not.toContain("EXPORT_INTERNAL");
  });
  it("flags weaker quorum for independent review", () => {
    const { original, request } = fixture();
    original.highRiskApprovalCount = 2;
    request.expectedDigest = admissionDigest(original);
    request.changes = [{ kind: "SET_APPROVAL_QUORUM",
      risk: "HIGH", count: 1 }];
    const result = evaluateAdmissionPolicyChange(original, request, now);
    expect(result.review.classifications[0]!.authorizationExpansion).toBe(true);
  });
  it("rejects impossible quorum and excessive validity windows", () => {
    const { original, request } = fixture();
    request.changes = [{ kind: "SET_APPROVAL_QUORUM",
      risk: "CRITICAL", count: 1 }];
    expect(() => evaluateAdmissionPolicyChange(original, request, now))
      .toThrow("POLICY_CHANGE_QUORUM_INVALID");
    request.changes = [{ kind: "SET_MAX_AGE", resource: "EVIDENCE",
      minutes: 99999 }];
    expect(() => evaluateAdmissionPolicyChange(original, request, now))
      .toThrow("POLICY_CHANGE_AGE_INVALID");
  });
});
