import { createHash } from "node:crypto";

/**
 * Phase 7B: offline admission control for incident-response intentions.
 * A permit describes only a locally authorized workflow transition; it never
 * confers credentials, invokes a provider, or proves an external outcome.
 */
export type IncidentPrivilege =
  | "INCIDENT_READ" | "INCIDENT_TRIAGE" | "EVIDENCE_SUBMIT"
  | "EVIDENCE_REVIEW" | "HANDOFF_ASSIGN" | "HANDOFF_ACCEPT"
  | "REMEDIATION_PROPOSE" | "REMEDIATION_APPROVE"
  | "REMEDIATION_EXECUTE" | "EXPORT_INTERNAL" | "AUDIT_READ";
export type IncidentRole = "OWNER" | "ADMIN" | "AUDITOR" | "RESPONDER" | "REVIEWER";
export type IncidentRisk = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type EvidenceConfidence = "UNKNOWN" | "DECLARED" | "OBSERVED" | "ERROR";
export type PolicyOutcome = "DENY" | "REVIEW_REQUIRED" | "PERMIT_INTERNAL";
export type AdmissionReason =
  | "INVALID_INPUT" | "TENANT_MISMATCH" | "MEMBERSHIP_REVOKED"
  | "PRIVILEGE_DENIED" | "UNAPPROVED_ACTION"
  | "DANGEROUS_EXTERNAL_EXECUTION" | "REQUEST_REPLAY"
  | "STALE_REVISION" | "INCIDENT_CHANGED" | "TARGET_AMBIGUOUS"
  | "EVIDENCE_INCOMPLETE" | "SEPARATION_OF_DUTIES"
  | "APPROVAL_EXPIRED" | "APPROVAL_WRONG_TARGET"
  | "APPROVAL_NOT_INDEPENDENT" | "APPROVAL_INSUFFICIENT"
  | "BREAK_GLASS_UNSUPPORTED" | "POLICY_VERSION_MISMATCH"
  | "CLOCK_REGRESSION" | "INTERNAL_PERMIT_ONLY";
export type IncidentMember = {
  userId: string; organizationId: string; role: IncidentRole;
  enabled: boolean; privileges: IncidentPrivilege[];
  membershipRevision: number;
};
export type ActionIntent = {
  schema: "cyberpilot.incident.action.intent.v1";
  organizationId: string; incidentId: string; requestId: string;
  actorId: string; action: IncidentPrivilege;
  risk: IncidentRisk; targetFingerprint: string | null;
  expectedIncidentRevision: number; incidentDigest: string;
  expectedPolicyRevision: number; requestedAt: string;
  evidenceIds: string[]; externalExecutionRequested: boolean;
  breakGlassRequested: boolean;
};
export type ActionApproval = {
  approvalId: string; organizationId: string; incidentId: string;
  requestId: string; action: IncidentPrivilege;
  targetFingerprint: string | null; approvedBy: string;
  approvedAt: string; expiresAt: string;
  incidentRevision: number; incidentDigest: string;
  policyRevision: number; decision: "APPROVE" | "REJECT";
};
export type AdmissionEvidence = {
  evidenceId: string; organizationId: string; incidentId: string;
  confidence: EvidenceConfidence; digest: string;
  recordedAt: string; validUntil: string | null;
  source: "LOCAL_AUDIT" | "OPERATOR_DECLARATION" | "PROVIDER_REFERENCE";
  independentlyProviderVerified: false;
};
export type AdmissionPolicy = {
  schema: "cyberpilot.incident.admission.policy.v1";
  organizationId: string; revision: number;
  requireFreshEvidenceForHighRisk: boolean;
  highRiskApprovalCount: number; criticalApprovalCount: number;
  approvalMaxAgeMinutes: number; evidenceMaxAgeMinutes: number;
  requireTargetFor: IncidentPrivilege[];
  deniedActions: IncidentPrivilege[];
  privilegesByRole: Record<IncidentRole, IncidentPrivilege[]>;
  externalExecutorEnabled: false; breakGlassEnabled: false;
};
export type AdmissionContext = {
  member: IncidentMember | null; incidentRevision: number;
  incidentDigest: string; incidentOrganizationId: string;
  incidentId: string; policy: AdmissionPolicy;
  approvals: ActionApproval[]; evidence: AdmissionEvidence[];
  verifiedApproverMemberships: IncidentMember[];
  usedRequestIds: string[]; evaluatedAt: string;
};
export type AdmissionDecision = {
  schema: "cyberpilot.incident.admission.decision.v1";
  requestId: string; organizationId: string; incidentId: string;
  actorId: string; action: IncidentPrivilege; risk: IncidentRisk;
  outcome: PolicyOutcome; reasons: AdmissionReason[];
  policyRevision: number; incidentRevision: number;
  approvalsAccepted: string[]; evidenceAccepted: string[];
  evaluatedAt: string; expiresAt: string | null;
  providerWritesAuthorized: false; externalOutcomeVerified: false;
  digest: string;
};
const actions: IncidentPrivilege[] = [
  "INCIDENT_READ", "INCIDENT_TRIAGE", "EVIDENCE_SUBMIT",
  "EVIDENCE_REVIEW", "HANDOFF_ASSIGN", "HANDOFF_ACCEPT",
  "REMEDIATION_PROPOSE", "REMEDIATION_APPROVE", "REMEDIATION_EXECUTE",
  "EXPORT_INTERNAL", "AUDIT_READ",
];
const roles: IncidentRole[] = ["OWNER", "ADMIN", "AUDITOR", "RESPONDER", "REVIEWER"];
const risks: IncidentRisk[] = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
const ident = (x: unknown): x is string => typeof x === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(x);
const digest = (x: unknown): x is string => typeof x === "string" &&
  /^[0-9a-f]{64}$/.test(x);
const time = (x: unknown): x is string => typeof x === "string" &&
  Number.isFinite(Date.parse(x)) && new Date(x).toISOString() === x;
const unique = (xs: string[]) => new Set(xs).size === xs.length;
const fail = (code: string): never => { throw new Error(code); };
function canonical(x: unknown): unknown {
  if (Array.isArray(x)) return x.map(canonical);
  if (x && typeof x === "object") {
    const r = x as Record<string, unknown>;
    return Object.fromEntries(Object.keys(r).sort()
      .filter(k => r[k] !== undefined).map(k => [k, canonical(r[k])]));
  }
  return x;
}
export function admissionDigest(value: unknown): string {
  return createHash("sha256").update(JSON.stringify(canonical(value)))
    .digest("hex");
}
export function defaultAdmissionPolicy(organizationId: string): AdmissionPolicy {
  if (!ident(organizationId)) fail("ADMISSION_ORGANIZATION_INVALID");
  return {
    schema: "cyberpilot.incident.admission.policy.v1",
    organizationId, revision: 1, requireFreshEvidenceForHighRisk: true,
    highRiskApprovalCount: 1, criticalApprovalCount: 2,
    approvalMaxAgeMinutes: 120, evidenceMaxAgeMinutes: 1440,
    requireTargetFor: [
      "REMEDIATION_PROPOSE", "REMEDIATION_APPROVE",
      "REMEDIATION_EXECUTE", "HANDOFF_ASSIGN", "HANDOFF_ACCEPT",
    ],
    deniedActions: ["REMEDIATION_EXECUTE"],
    privilegesByRole: {
      OWNER: [...actions.filter(a => a !== "REMEDIATION_EXECUTE")],
      ADMIN: [...actions.filter(a => a !== "REMEDIATION_EXECUTE")],
      AUDITOR: ["INCIDENT_READ", "AUDIT_READ", "EXPORT_INTERNAL"],
      RESPONDER: ["INCIDENT_READ", "INCIDENT_TRIAGE", "EVIDENCE_SUBMIT",
        "HANDOFF_ASSIGN", "REMEDIATION_PROPOSE"],
      REVIEWER: ["INCIDENT_READ", "EVIDENCE_REVIEW", "HANDOFF_ACCEPT",
        "REMEDIATION_APPROVE", "AUDIT_READ"],
    },
    externalExecutorEnabled: false, breakGlassEnabled: false,
  };
}
export function validateAdmissionPolicy(p: AdmissionPolicy): string[] {
  const errors: string[] = [];
  if (!p || p.schema !== "cyberpilot.incident.admission.policy.v1" ||
      !ident(p.organizationId) || !Number.isSafeInteger(p.revision) ||
      p.revision < 1) errors.push("POLICY_IDENTITY");
  if (![p?.approvalMaxAgeMinutes, p?.evidenceMaxAgeMinutes].every(x =>
      Number.isSafeInteger(x) && x > 0 && x <= 10080) ||
      !Number.isSafeInteger(p?.highRiskApprovalCount) ||
      p.highRiskApprovalCount < 1 || p.highRiskApprovalCount > 3 ||
      !Number.isSafeInteger(p?.criticalApprovalCount) ||
      p.criticalApprovalCount < 2 || p.criticalApprovalCount > 4)
    errors.push("POLICY_BOUNDS");
  if (p?.externalExecutorEnabled !== false ||
      p?.breakGlassEnabled !== false ||
      p?.requireFreshEvidenceForHighRisk !== true)
    errors.push("POLICY_UNSAFE_FLAGS");
  if (!Array.isArray(p?.deniedActions) ||
      !p.deniedActions.includes("REMEDIATION_EXECUTE") ||
      !unique(p.deniedActions) || p.deniedActions.some(a => !actions.includes(a)) ||
      !Array.isArray(p?.requireTargetFor) ||
      !p.requireTargetFor.includes("REMEDIATION_EXECUTE") ||
      p.requireTargetFor.some(a => !actions.includes(a)))
    errors.push("POLICY_ACTIONS_UNSAFE");
  if (!p?.privilegesByRole || roles.some(role =>
      !Array.isArray(p.privilegesByRole[role]) ||
      p.privilegesByRole[role].some(a => !actions.includes(a)) ||
      p.privilegesByRole[role].includes("REMEDIATION_EXECUTE")))
    errors.push("POLICY_PRIVILEGES_UNSAFE");
  return errors;
}
export function validateActionIntent(intent: ActionIntent): string[] {
  const errors: string[] = [];
  if (!intent || intent.schema !== "cyberpilot.incident.action.intent.v1" ||
      ![intent.organizationId, intent.incidentId, intent.actorId,
        intent.requestId].every(ident) ||
      !actions.includes(intent.action) || !risks.includes(intent.risk) ||
      !digest(intent.incidentDigest) ||
      !Number.isSafeInteger(intent.expectedIncidentRevision) ||
      intent.expectedIncidentRevision < 1 ||
      !Number.isSafeInteger(intent.expectedPolicyRevision) ||
      intent.expectedPolicyRevision < 1 || !time(intent.requestedAt))
    errors.push("INTENT_HEADER_INVALID");
  if (intent?.targetFingerprint !== null && !digest(intent?.targetFingerprint))
    errors.push("INTENT_TARGET_INVALID");
  if (!Array.isArray(intent?.evidenceIds) ||
      intent.evidenceIds.length > 100 ||
      !intent.evidenceIds.every(ident) || !unique(intent.evidenceIds))
    errors.push("INTENT_EVIDENCE_INVALID");
  if (typeof intent?.externalExecutionRequested !== "boolean" ||
      typeof intent?.breakGlassRequested !== "boolean")
    errors.push("INTENT_FLAGS_INVALID");
  return errors;
}
export function validateAdmissionContext(c: AdmissionContext): string[] {
  const errors: string[] = [];
  if (!c || !ident(c.incidentOrganizationId) || !ident(c.incidentId) ||
      !digest(c.incidentDigest) || !time(c.evaluatedAt) ||
      !Number.isSafeInteger(c.incidentRevision) || c.incidentRevision < 1)
    errors.push("CONTEXT_INCIDENT_INVALID");
  if (validateAdmissionPolicy(c?.policy).length)
    errors.push("CONTEXT_POLICY_INVALID");
  if (!Array.isArray(c?.approvals) || c.approvals.length > 100 ||
      !Array.isArray(c?.evidence) || c.evidence.length > 100 ||
      !Array.isArray(c?.usedRequestIds) || c.usedRequestIds.length > 10000 ||
      !c.usedRequestIds.every(ident))
    errors.push("CONTEXT_LIMIT_INVALID");
  if (!Array.isArray(c?.verifiedApproverMemberships) ||
      c.verifiedApproverMemberships.length > 100 ||
      c.verifiedApproverMemberships.some(m => !m || !ident(m.userId) ||
        !ident(m.organizationId) || !roles.includes(m.role) ||
        !Number.isSafeInteger(m.membershipRevision) ||
        m.membershipRevision < 1 || typeof m.enabled !== "boolean" ||
        !Array.isArray(m.privileges)))
    errors.push("CONTEXT_APPROVER_MEMBERSHIPS_INVALID");
  if (c?.member !== null && (!c?.member ||
      !ident(c.member.userId) || !ident(c.member.organizationId) ||
      !roles.includes(c.member.role) ||
      !Number.isSafeInteger(c.member.membershipRevision) ||
      c.member.membershipRevision < 1 ||
      typeof c.member.enabled !== "boolean" ||
      !Array.isArray(c.member.privileges) ||
      c.member.privileges.some(a => !actions.includes(a)) ||
      !unique(c.member.privileges)))
    errors.push("CONTEXT_MEMBER_INVALID");
  return errors;
}
function eligibleEvidence(
  intent: ActionIntent, context: AdmissionContext,
): AdmissionEvidence[] {
  const cutoff = Date.parse(context.evaluatedAt) -
    context.policy.evidenceMaxAgeMinutes * 60000;
  return context.evidence.filter(e =>
    intent.evidenceIds.includes(e.evidenceId) &&
    ident(e.evidenceId) && e.organizationId === intent.organizationId &&
    e.incidentId === intent.incidentId && digest(e.digest) &&
    time(e.recordedAt) && Date.parse(e.recordedAt) <= Date.parse(context.evaluatedAt) &&
    Date.parse(e.recordedAt) >= cutoff &&
    (e.validUntil === null || time(e.validUntil) &&
      e.validUntil >= context.evaluatedAt) &&
    e.confidence === "OBSERVED" && e.independentlyProviderVerified === false &&
    ["LOCAL_AUDIT", "OPERATOR_DECLARATION", "PROVIDER_REFERENCE"].includes(e.source)
  );
}
function eligibleApprovals(
  intent: ActionIntent, context: AdmissionContext,
): ActionApproval[] {
  const lower = Date.parse(context.evaluatedAt) -
    context.policy.approvalMaxAgeMinutes * 60000;
  const seen = new Set<string>();
  const actors = new Set<string>();
  return context.approvals.filter(a => {
    if (!a || !ident(a.approvalId) || !ident(a.approvedBy) ||
        a.organizationId !== intent.organizationId ||
        a.incidentId !== intent.incidentId ||
        a.requestId !== intent.requestId || a.action !== intent.action ||
        a.targetFingerprint !== intent.targetFingerprint ||
        a.incidentRevision !== intent.expectedIncidentRevision ||
        a.incidentDigest !== intent.incidentDigest ||
        a.policyRevision !== intent.expectedPolicyRevision ||
        a.approvedBy === intent.actorId || a.decision !== "APPROVE" ||
        !time(a.approvedAt) || !time(a.expiresAt) ||
        Date.parse(a.approvedAt) < lower ||
        Date.parse(a.approvedAt) > Date.parse(context.evaluatedAt) ||
        a.expiresAt < context.evaluatedAt ||
        seen.has(a.approvalId) || actors.has(a.approvedBy) ||
        !context.verifiedApproverMemberships.some(m =>
          m.userId === a.approvedBy && m.organizationId === intent.organizationId &&
          m.enabled && m.privileges.includes("REMEDIATION_APPROVE") &&
          context.policy.privilegesByRole[m.role].includes("REMEDIATION_APPROVE")))
      return false;
    seen.add(a.approvalId); actors.add(a.approvedBy);
    return true;
  });
}
export function adjudicateIncidentAction(
  intent: ActionIntent, context: AdmissionContext,
): AdmissionDecision {
  const invalid = [...validateActionIntent(intent),
    ...validateAdmissionContext(context)];
  if (invalid.length) fail("ADMISSION_INVALID_INPUT:" + invalid.join(","));
  const reasons: AdmissionReason[] = [];
  const add = (reason: AdmissionReason) => {
    if (!reasons.includes(reason)) reasons.push(reason);
  };
  if (intent.organizationId !== context.incidentOrganizationId ||
      intent.organizationId !== context.policy.organizationId ||
      context.member?.organizationId !== intent.organizationId ||
      intent.incidentId !== context.incidentId)
    add("TENANT_MISMATCH");
  if (!context.member?.enabled || context.member.userId !== intent.actorId)
    add("MEMBERSHIP_REVOKED");
  if (context.member && (!context.member.privileges.includes(intent.action) ||
      !context.policy.privilegesByRole[context.member.role].includes(intent.action)))
    add("PRIVILEGE_DENIED");
  if (intent.expectedPolicyRevision !== context.policy.revision)
    add("POLICY_VERSION_MISMATCH");
  if (intent.expectedIncidentRevision !== context.incidentRevision)
    add("STALE_REVISION");
  if (intent.incidentDigest !== context.incidentDigest)
    add("INCIDENT_CHANGED");
  if (context.usedRequestIds.includes(intent.requestId))
    add("REQUEST_REPLAY");
  if (intent.requestedAt > context.evaluatedAt)
    add("CLOCK_REGRESSION");
  if (intent.externalExecutionRequested ||
      intent.action === "REMEDIATION_EXECUTE")
    add("DANGEROUS_EXTERNAL_EXECUTION");
  if (intent.breakGlassRequested) add("BREAK_GLASS_UNSUPPORTED");
  if (context.policy.deniedActions.includes(intent.action))
    add("UNAPPROVED_ACTION");
  if (context.policy.requireTargetFor.includes(intent.action) &&
      !intent.targetFingerprint)
    add("TARGET_AMBIGUOUS");
  const evidence = eligibleEvidence(intent, context);
  const approvals = eligibleApprovals(intent, context);
  const dangerous = ["HIGH", "CRITICAL"].includes(intent.risk);
  if (dangerous && evidence.length === 0) add("EVIDENCE_INCOMPLETE");
  const required = intent.risk === "CRITICAL"
    ? context.policy.criticalApprovalCount
    : dangerous ? context.policy.highRiskApprovalCount : 0;
  if (required > 0 && approvals.length < required)
    add("APPROVAL_INSUFFICIENT");
  if (intent.action === "EVIDENCE_REVIEW" ||
      intent.action === "REMEDIATION_APPROVE") {
    if (context.evidence.some(e => intent.evidenceIds.includes(e.evidenceId) &&
        e.source === "OPERATOR_DECLARATION" &&
        e.evidenceId.endsWith(intent.actorId)))
      add("SEPARATION_OF_DUTIES");
  }
  const structural = reasons.some(reason => ![
    "EVIDENCE_INCOMPLETE", "APPROVAL_INSUFFICIENT",
  ].includes(reason));
  const outcome: PolicyOutcome = structural ? "DENY"
    : reasons.length ? "REVIEW_REQUIRED" : "PERMIT_INTERNAL";
  if (!reasons.length) add("INTERNAL_PERMIT_ONLY");
  const validity = Math.min(Date.parse(context.evaluatedAt) + 300000,
    ...approvals.map(a => Date.parse(a.expiresAt)));
  const base = {
    schema: "cyberpilot.incident.admission.decision.v1" as const,
    requestId: intent.requestId, organizationId: intent.organizationId,
    incidentId: intent.incidentId, actorId: intent.actorId,
    action: intent.action, risk: intent.risk, outcome, reasons,
    policyRevision: context.policy.revision,
    incidentRevision: context.incidentRevision,
    approvalsAccepted: approvals.map(a => a.approvalId).sort(),
    evidenceAccepted: evidence.map(e => e.evidenceId).sort(),
    evaluatedAt: context.evaluatedAt,
    expiresAt: outcome === "PERMIT_INTERNAL"
      ? new Date(validity).toISOString() : null,
    providerWritesAuthorized: false as const,
    externalOutcomeVerified: false as const,
  };
  return { ...base, digest: admissionDigest(base) };
}
export function verifyAdmissionDecision(decision: AdmissionDecision): boolean {
  if (!decision || decision.schema !==
      "cyberpilot.incident.admission.decision.v1" ||
      decision.providerWritesAuthorized !== false ||
      decision.externalOutcomeVerified !== false ||
      !digest(decision.digest)) return false;
  return admissionDigest({ ...decision, digest: undefined }) === decision.digest;
}
