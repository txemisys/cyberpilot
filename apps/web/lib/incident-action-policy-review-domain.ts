import {
  admissionDigest, defaultAdmissionPolicy, validateAdmissionPolicy,
  type AdmissionPolicy, type IncidentPrivilege, type IncidentRole,
} from "./incident-action-admission-domain";

/**
 * Tenant-scoped policy change review. The output is an offline policy
 * revision candidate, not a mutation of membership or a provider grant.
 */
export type PolicyChange =
  | { kind: "ALLOW_ROLE_ACTION"; role: IncidentRole; action: IncidentPrivilege }
  | { kind: "DENY_ROLE_ACTION"; role: IncidentRole; action: IncidentPrivilege }
  | { kind: "DENY_ACTION"; action: IncidentPrivilege }
  | { kind: "UNDENY_ACTION"; action: IncidentPrivilege }
  | { kind: "REQUIRE_TARGET"; action: IncidentPrivilege }
  | { kind: "SET_APPROVAL_QUORUM"; risk: "HIGH" | "CRITICAL"; count: number }
  | { kind: "SET_MAX_AGE"; resource: "APPROVAL" | "EVIDENCE"; minutes: number };
export type PolicyReviewRequest = {
  schema: "cyberpilot.incident.policy.change.v1";
  organizationId: string; changeId: string; proposedBy: string;
  expectedRevision: number; expectedDigest: string;
  proposedAt: string; justification: string;
  changes: PolicyChange[];
};
export type PolicyReviewDecision = {
  schema: "cyberpilot.incident.policy.review.v1";
  organizationId: string; changeId: string;
  policyRevisionBefore: number; policyRevisionAfter: number;
  priorDigest: string; nextDigest: string;
  evaluatedAt: string; proposedBy: string;
  classifications: Array<{
    index: number; impact: "RESTRICTIVE" | "PERMISSIVE" | "NEUTRAL";
    requiresIndependentReviewer: boolean;
    authorizationExpansion: boolean;
  }>;
  requiresIndependentReviewer: boolean; safeForOfflineUse: boolean;
  externalExecutionEnabled: false; breakGlassEnabled: false;
  digest: string;
};
export type PolicyReviewResult = {
  candidate: AdmissionPolicy; review: PolicyReviewDecision;
};
const id = (v: unknown): v is string =>
  typeof v === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
const sha = (v: unknown): v is string =>
  typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
const iso = (v: unknown): v is string =>
  typeof v === "string" && Number.isFinite(Date.parse(v)) &&
  new Date(v).toISOString() === v;
const fail = (reason: string): never => { throw new Error(reason); };
const permittedRoles: IncidentRole[] = [
  "OWNER", "ADMIN", "AUDITOR", "RESPONDER", "REVIEWER",
];
const actions: IncidentPrivilege[] = [
  "INCIDENT_READ", "INCIDENT_TRIAGE", "EVIDENCE_SUBMIT",
  "EVIDENCE_REVIEW", "HANDOFF_ASSIGN", "HANDOFF_ACCEPT",
  "REMEDIATION_PROPOSE", "REMEDIATION_APPROVE",
  "REMEDIATION_EXECUTE", "EXPORT_INTERNAL", "AUDIT_READ",
];
const immutableDenied: IncidentPrivilege[] = ["REMEDIATION_EXECUTE"];
function classify(change: PolicyChange) {
  switch (change.kind) {
    case "ALLOW_ROLE_ACTION":
    case "UNDENY_ACTION":
      return "PERMISSIVE" as const;
    case "DENY_ROLE_ACTION":
    case "DENY_ACTION":
    case "REQUIRE_TARGET":
      return "RESTRICTIVE" as const;
    case "SET_APPROVAL_QUORUM":
    case "SET_MAX_AGE":
      return "NEUTRAL" as const;
  }
}
function validateChange(change: PolicyChange) {
  if (!change || typeof change.kind !== "string")
    fail("POLICY_CHANGE_MISSING");
  switch (change.kind) {
    case "ALLOW_ROLE_ACTION":
    case "DENY_ROLE_ACTION":
      if (!permittedRoles.includes(change.role) ||
          !actions.includes(change.action))
        fail("POLICY_CHANGE_ROLE_INVALID");
      break;
    case "UNDENY_ACTION":
    case "DENY_ACTION":
    case "REQUIRE_TARGET":
      if (!actions.includes(change.action))
        fail("POLICY_CHANGE_ACTION_INVALID");
      break;
    case "SET_APPROVAL_QUORUM":
      if (!["HIGH", "CRITICAL"].includes(change.risk) ||
          !Number.isInteger(change.count) ||
          change.count < (change.risk === "HIGH" ? 1 : 2) ||
          change.count > (change.risk === "HIGH" ? 3 : 4))
        fail("POLICY_CHANGE_QUORUM_INVALID");
      break;
    case "SET_MAX_AGE":
      if (!["APPROVAL", "EVIDENCE"].includes(change.resource) ||
          !Number.isSafeInteger(change.minutes) ||
          change.minutes < 1 || change.minutes > 10080)
        fail("POLICY_CHANGE_AGE_INVALID");
      break;
    default:
      fail("POLICY_CHANGE_KIND_INVALID");
  }
}
export function evaluateAdmissionPolicyChange(
  original: AdmissionPolicy,
  request: PolicyReviewRequest,
  evaluatedAt: string,
): PolicyReviewResult {
  if (validateAdmissionPolicy(original).length)
    fail("POLICY_BASE_INVALID");
  if (!request || request.schema !== "cyberpilot.incident.policy.change.v1" ||
      !id(request.organizationId) || !id(request.changeId) ||
      !id(request.proposedBy) ||
      request.organizationId !== original.organizationId ||
      request.expectedRevision !== original.revision ||
      request.expectedDigest !== admissionDigest(original) ||
      !sha(request.expectedDigest) || !iso(request.proposedAt) ||
      !iso(evaluatedAt) || request.proposedAt > evaluatedAt ||
      typeof request.justification !== "string" ||
      request.justification.trim().length < 12 ||
      request.justification.length > 2000 ||
      !Array.isArray(request.changes) || request.changes.length === 0 ||
      request.changes.length > 50)
    fail("POLICY_CHANGE_REQUEST_INVALID");
  const candidate: AdmissionPolicy = {
    ...original, revision: original.revision + 1,
    deniedActions: [...original.deniedActions],
    requireTargetFor: [...original.requireTargetFor],
    privilegesByRole: {
      OWNER: [...original.privilegesByRole.OWNER],
      ADMIN: [...original.privilegesByRole.ADMIN],
      AUDITOR: [...original.privilegesByRole.AUDITOR],
      RESPONDER: [...original.privilegesByRole.RESPONDER],
      REVIEWER: [...original.privilegesByRole.REVIEWER],
    },
  };
  const classifications: PolicyReviewDecision["classifications"] = [];
  for (const [index, change] of request.changes.entries()) {
    validateChange(change);
    const before = admissionDigest(candidate);
    if (change.kind === "ALLOW_ROLE_ACTION") {
      if (immutableDenied.includes(change.action))
        fail("POLICY_CHANGE_EXECUTOR_FORBIDDEN");
      if (!candidate.privilegesByRole[change.role].includes(change.action))
        candidate.privilegesByRole[change.role].push(change.action);
    } else if (change.kind === "DENY_ROLE_ACTION") {
      candidate.privilegesByRole[change.role] =
        candidate.privilegesByRole[change.role].filter(a => a !== change.action);
    } else if (change.kind === "DENY_ACTION") {
      if (!candidate.deniedActions.includes(change.action))
        candidate.deniedActions.push(change.action);
    } else if (change.kind === "UNDENY_ACTION") {
      if (immutableDenied.includes(change.action))
        fail("POLICY_CHANGE_EXECUTOR_FORBIDDEN");
      candidate.deniedActions = candidate.deniedActions
        .filter(a => a !== change.action);
    } else if (change.kind === "REQUIRE_TARGET") {
      if (!candidate.requireTargetFor.includes(change.action))
        candidate.requireTargetFor.push(change.action);
    } else if (change.kind === "SET_APPROVAL_QUORUM") {
      if (change.risk === "HIGH")
        candidate.highRiskApprovalCount = change.count;
      else candidate.criticalApprovalCount = change.count;
    } else if (change.kind === "SET_MAX_AGE") {
      if (change.resource === "APPROVAL")
        candidate.approvalMaxAgeMinutes = change.minutes;
      else candidate.evidenceMaxAgeMinutes = change.minutes;
    }
    const impact = classify(change);
    const expansion = impact === "PERMISSIVE" ||
      change.kind === "SET_APPROVAL_QUORUM" &&
        change.count < (change.risk === "HIGH"
          ? original.highRiskApprovalCount : original.criticalApprovalCount) ||
      change.kind === "SET_MAX_AGE" &&
        change.minutes > (change.resource === "APPROVAL"
          ? original.approvalMaxAgeMinutes : original.evidenceMaxAgeMinutes);
    classifications.push({
      index, impact: before === admissionDigest(candidate)
        ? "NEUTRAL" : impact,
      requiresIndependentReviewer: expansion,
      authorizationExpansion: expansion,
    });
  }
  if (validateAdmissionPolicy(candidate).length)
    fail("POLICY_CHANGE_WOULD_BREAK_INVARIANTS");
  const base = {
    schema: "cyberpilot.incident.policy.review.v1" as const,
    organizationId: request.organizationId, changeId: request.changeId,
    policyRevisionBefore: original.revision,
    policyRevisionAfter: candidate.revision,
    priorDigest: admissionDigest(original),
    nextDigest: admissionDigest(candidate),
    evaluatedAt, proposedBy: request.proposedBy, classifications,
    requiresIndependentReviewer: classifications.some(x =>
      x.requiresIndependentReviewer),
    safeForOfflineUse: true,
    externalExecutionEnabled: false as const,
    breakGlassEnabled: false as const,
  };
  return { candidate, review: { ...base, digest: admissionDigest(base) } };
}
export function verifyAdmissionPolicyReview(
  original: AdmissionPolicy, result: PolicyReviewResult,
): boolean {
  if (validateAdmissionPolicy(original).length ||
      validateAdmissionPolicy(result?.candidate).length) return false;
  const review = result.review;
  return review?.schema === "cyberpilot.incident.policy.review.v1" &&
    review.organizationId === original.organizationId &&
    review.priorDigest === admissionDigest(original) &&
    review.nextDigest === admissionDigest(result.candidate) &&
    review.policyRevisionBefore === original.revision &&
    review.policyRevisionAfter === result.candidate.revision &&
    review.externalExecutionEnabled === false &&
    review.breakGlassEnabled === false &&
    review.digest === admissionDigest({ ...review, digest: undefined });
}
export function admissionsPolicyBaseline(org: string) {
  const policy = defaultAdmissionPolicy(org);
  return { policy, digest: admissionDigest(policy) };
}
