import { getIncidentPlaybook, type IncidentCommand, type IncidentRole } from "./incident-playbook-catalog";
import { incidentApprovalScope, incidentDigest, incidentStepProvenance, type IncidentSnapshot, type IncidentMutation } from "./incident-case-domain";
import { admissionDigest } from "./incident-action-admission-domain";

export type IncidentEvidenceClass = "INTERNAL" | "SENSITIVE" | "RESTRICTED" | "UNCLASSIFIED";
export type IncidentAccessOperation = IncidentCommand | "READ" | "EXPORT";
type Rule = {
  roles: readonly IncidentRole[];
  step: boolean;
  independent: boolean;
  ownerScope: boolean;
};
const elevated = ["OWNER", "ADMIN"] as const;
const operators = ["OWNER", "ADMIN", "MEMBER"] as const;
const readers = ["OWNER", "ADMIN", "MEMBER", "AUDITOR"] as const;
const rules: Record<IncidentAccessOperation, Rule> = {
  READ: { roles: readers, step: false, independent: false, ownerScope: false },
  EXPORT: { roles: elevated, step: false, independent: false, ownerScope: false },
  START_TRIAGE: { roles: operators, step: false, independent: false, ownerScope: true },
  START_CONTAINMENT: { roles: elevated, step: false, independent: false, ownerScope: false },
  START_RECOVERY: { roles: elevated, step: false, independent: false, ownerScope: false },
  REQUEST_REVIEW: { roles: operators, step: false, independent: false, ownerScope: true },
  CLOSE: { roles: elevated, step: false, independent: true, ownerScope: false },
  REOPEN: { roles: elevated, step: false, independent: false, ownerScope: false },
  ASSIGN: { roles: elevated, step: false, independent: false, ownerScope: false },
  COMMENT: { roles: operators, step: false, independent: false, ownerScope: true },
  STEP_START: { roles: operators, step: true, independent: false, ownerScope: true },
  STEP_BLOCK: { roles: operators, step: true, independent: false, ownerScope: true },
  STEP_REPORT: { roles: operators, step: true, independent: false, ownerScope: true },
  STEP_VERIFY: { roles: elevated, step: true, independent: true, ownerScope: false },
  STEP_RESET: { roles: elevated, step: true, independent: false, ownerScope: false },
  ATTACH_EVIDENCE: { roles: operators, step: true, independent: false, ownerScope: true },
  RECORD_APPROVAL: { roles: elevated, step: true, independent: true, ownerScope: false },
};
export type BoundaryMembership = {
  organizationId: string;
  userId: string;
  role: IncidentRole;
};
export type BoundaryActor = BoundaryMembership;
export type IncidentBoundaryCommand = Omit<IncidentMutation,
  "organizationId" | "actorUserId" | "role" | "at">;
export type BoundaryDecision = {
  schema: "cyberpilot.incident.boundary.decision.v1";
  allowed: boolean;
  code: string;
  operation: string;
  revision: number;
  snapshotDigest: string;
  policyVersion: 2;
  stepId: string | null;
  classification: IncidentEvidenceClass;
  actorReference: string;
  checkedAt: string;
  providerWritesAuthorized: false;
  digest: string;
};
const id = (v: unknown): v is string => typeof v === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
const iso = (v: unknown): v is string => typeof v === "string" &&
  Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
const tierRank: Record<IncidentEvidenceClass, number> = {
  INTERNAL: 0, SENSITIVE: 1, RESTRICTED: 2, UNCLASSIFIED: 3,
};
export function classifyIncidentEvidence(snapshot: IncidentSnapshot,
  stepId: string, source: string): IncidentEvidenceClass {
  const spec = getIncidentPlaybook(snapshot.type).steps.find(s => s.id === stepId);
  if (!spec || !spec.requiredEvidence.includes(source)) return "UNCLASSIFIED";
  if (spec.risk === "DESTRUCTIVE" || spec.risk === "FINANCIAL") return "RESTRICTED";
  if (spec.risk === "EXTERNAL_CHANGE" || source === "identity" ||
      /mailbox|sign-in|payment|device|credential|token|access/.test(source))
    return "SENSITIVE";
  return "INTERNAL";
}
export function incidentEvidenceCeiling(snapshot: IncidentSnapshot) {
  let highest: IncidentEvidenceClass = "INTERNAL";
  for (const evidence of snapshot.evidence) {
    const classification = classifyIncidentEvidence(snapshot, evidence.stepId, evidence.source);
    if (tierRank[classification] > tierRank[highest]) highest = classification;
  }
  return highest;
}
export function evaluateIncidentBoundary(input: {
  snapshot: IncidentSnapshot;
  actor: BoundaryActor;
  membership: BoundaryMembership | null;
  operation: IncidentAccessOperation;
  command?: IncidentBoundaryCommand;
  currentApprovers: readonly BoundaryMembership[];
  checkedAt: string;
}): BoundaryDecision {
  const { snapshot: s, actor, membership, operation, command, checkedAt } = input;
  let classification: IncidentEvidenceClass = "INTERNAL";
  const finish = (code: string): BoundaryDecision => {
    const base = {
      schema: "cyberpilot.incident.boundary.decision.v1" as const,
      allowed: code === "INCIDENT_POLICY_PERMITTED_INTERNAL",
      code, operation, revision: s.revision, snapshotDigest: incidentDigest(s),
      policyVersion: 2 as const, classification, stepId: command?.stepId ?? null,
      actorReference: admissionDigest([s.organizationId, actor.userId]),
      checkedAt, providerWritesAuthorized: false as const,
    };
    return { ...base, digest: admissionDigest(base) };
  };
  if (!id(actor.userId) || actor.organizationId !== s.organizationId ||
      !membership || membership.organizationId !== s.organizationId ||
      membership.userId !== actor.userId || membership.role !== actor.role)
    return finish("INCIDENT_POLICY_MEMBERSHIP_DENIED");
  if (!iso(checkedAt) || checkedAt < s.updatedAt)
    return finish("INCIDENT_POLICY_CLOCK_INVALID");
  if (!Object.prototype.hasOwnProperty.call(rules, operation))
    return finish("INCIDENT_POLICY_UNKNOWN_ACTION");
  const rule = rules[operation];
  if (!rule.roles.includes(actor.role)) return finish("INCIDENT_POLICY_ROLE_DENIED");
  if (operation !== "READ" && operation !== "EXPORT" && !command)
    return finish("INCIDENT_POLICY_COMMAND_REQUIRED");
  if (command && (command.kind !== operation || command.incidentId !== s.id ||
      command.expectedRevision !== s.revision))
    return finish("INCIDENT_POLICY_SCOPE_CONFLICT");
  if (rule.ownerScope && actor.role === "MEMBER" && s.ownerUserId !== actor.userId)
    return finish("INCIDENT_POLICY_OWNER_DENIED");
  if (operation === "READ") classification = incidentEvidenceCeiling(s);
  if (operation === "EXPORT") {
    classification = incidentEvidenceCeiling(s);
    if (classification === "UNCLASSIFIED")
      return finish("INCIDENT_POLICY_UNCLASSIFIED_EVIDENCE");
  }
  if (rule.step) {
    const spec = getIncidentPlaybook(s.type).steps.find(x => x.id === command?.stepId);
    const progress = s.steps.find(x => x.stepId === command?.stepId);
    if (!spec || !progress) return finish("INCIDENT_POLICY_STEP_UNKNOWN");
    if (actor.role === "MEMBER" && progress.assignedTo &&
        progress.assignedTo !== actor.userId)
      return finish("INCIDENT_POLICY_ASSIGNEE_DENIED");
    if (spec.risk === "DESTRUCTIVE" || spec.risk === "FINANCIAL")
      classification = "RESTRICTED";
    else if (spec.risk === "EXTERNAL_CHANGE") classification = "SENSITIVE";
    if (operation === "ATTACH_EVIDENCE") {
      const evidence = command?.evidence;
      if (!evidence || evidence.stepId !== spec.id || evidence.independent !== false ||
          evidence.providerOperation !== false)
        return finish("INCIDENT_POLICY_EVIDENCE_INVALID");
      classification = classifyIncidentEvidence(s, spec.id, evidence.source);
      if (classification === "UNCLASSIFIED")
        return finish("INCIDENT_POLICY_UNCLASSIFIED_EVIDENCE");
      if (actor.role === "MEMBER" && classification === "RESTRICTED")
        return finish("INCIDENT_POLICY_CLASSIFICATION_DENIED");
    }
    const provenance = incidentStepProvenance(s, progress);
    if (rule.independent && !provenance.complete)
      return finish("INCIDENT_POLICY_STEP_PROVENANCE_REQUIRED");
    if (rule.independent &&
        (actor.userId === s.ownerUserId || actor.userId === progress.assignedTo ||
         provenance.contributors.includes(actor.userId)))
      return finish("INCIDENT_POLICY_SELF_REVIEW_DENIED");
    if (operation === "RECORD_APPROVAL") {
      const approval = command?.approval;
      if (!approval || approval.approvedById !== actor.userId ||
          approval.stepId !== spec.id || !spec.requiresApproval ||
          approval.scopeDigest !== incidentApprovalScope(s, spec.id) ||
          !iso(approval.approvedAt) || !iso(approval.expiresAt) ||
          approval.approvedAt > checkedAt || approval.expiresAt <= checkedAt ||
          (provenance.lastOperationalAt !== null &&
            approval.approvedAt < provenance.lastOperationalAt) ||
          Date.parse(approval.expiresAt) - Date.parse(approval.approvedAt) > 7200000 ||
          Date.parse(checkedAt) - Date.parse(approval.approvedAt) > 300000 ||
          approval.forExecution !== false)
        return finish("INCIDENT_POLICY_APPROVAL_INVALID");
    }
    if (operation === "STEP_VERIFY" && spec.requiresApproval) {
      const independent = s.approvals.some(a => a.stepId === spec.id &&
        a.approvedById !== actor.userId && a.approvedById !== s.ownerUserId &&
        a.approvedById !== progress.assignedTo &&
        !provenance.contributors.includes(a.approvedById) &&
        (provenance.lastOperationalAt === null || a.approvedAt >= provenance.lastOperationalAt) &&
        a.approvedAt <= checkedAt &&
        a.expiresAt > checkedAt && a.forExecution === false &&
        a.scopeDigest === incidentApprovalScope(s, spec.id) &&
        input.currentApprovers.some(m => m.organizationId === s.organizationId &&
          m.userId === a.approvedById && elevated.includes(m.role as "OWNER" | "ADMIN")));
      if (!independent) return finish("INCIDENT_POLICY_INDEPENDENT_APPROVAL_REQUIRED");
    }
  }
  if (operation === "CLOSE" && s.steps.some(step => !incidentStepProvenance(s, step).complete))
    return finish("INCIDENT_POLICY_STEP_PROVENANCE_REQUIRED");
  if (operation === "CLOSE" && (actor.userId === s.ownerUserId ||
      s.steps.some(step => step.verifiedById === actor.userId ||
        incidentStepProvenance(s, step).contributors.includes(actor.userId))))
    return finish("INCIDENT_POLICY_SELF_REVIEW_DENIED");
  return finish("INCIDENT_POLICY_PERMITTED_INTERNAL");
}

