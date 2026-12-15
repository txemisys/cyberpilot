import { createHash } from "node:crypto";
import {
  type IncidentPrivilege, type IncidentRole,
} from "./incident-action-admission-domain";

/**
 * Phase 7B: fail-closed, offline evidence export authorization.
 * This is a portable policy evaluator, not a membership database reader or
 * external provider executor. The caller must load current memberships from
 * a trusted organization-scoped DB transaction before constructing the input.
 */
export type EvidenceTier = "PUBLIC" | "INTERNAL" | "CONFIDENTIAL" | "RESTRICTED";
export type ExportPurpose = "INCIDENT_REVIEW" | "AUDIT_HANDOFF" | "LEGAL_HOLD";
export type ExportFormat = "JSON" | "CSV" | "JSONL";
export type ExportDisposition = "DENY" | "REVIEW_REQUIRED" | "PERMIT_INTERNAL";
export type ExportDenial =
  | "INVALID_INPUT" | "TENANT_BOUNDARY" | "ACTOR_REVOKED"
  | "ACTOR_UNTRUSTED" | "ROLE_PRIVILEGE_DENIED"
  | "CROSS_INCIDENT" | "UNCLASSIFIED_EVIDENCE"
  | "SENSITIVITY_NOT_ALLOWED" | "SCOPE_EXPANSION"
  | "MISSING_EVIDENCE" | "STALE_SNAPSHOT"
  | "REPLAY" | "EXPIRED_CONTEXT" | "SELF_APPROVAL"
  | "REVIEWER_REVOKED" | "REVIEWER_UNTRUSTED"
  | "REVIEWER_PRIVILEGE_DENIED" | "INSUFFICIENT_REVIEW"
  | "OUTBOUND_DELIVERY_FORBIDDEN" | "CLOCK_INVALID";
export type TrustedMembershipSnapshot = {
  userId: string;
  organizationId: string;
  role: IncidentRole;
  enabled: boolean;
  privileges: IncidentPrivilege[];
  revision: number;
  /** Must only be set by the server after reading the membership in a DB transaction. */
  provenance: "CURRENT_DATABASE_MEMBERSHIP";
  capturedAt: string;
};
export type ExportEvidenceRecord = {
  evidenceId: string;
  organizationId: string;
  incidentId: string;
  tier: EvidenceTier;
  digest: string;
  /** A reference, never the sensitive data itself. */
  sourceReference: string;
  capturedAt: string;
  expiredAt: string | null;
  verifiedProviderEffect: false;
};
export type EvidenceExportIntent = {
  schema: "cyberpilot.incident.evidence.export.intent.v1";
  organizationId: string;
  incidentId: string;
  actorId: string;
  requestId: string;
  purpose: ExportPurpose;
  format: ExportFormat;
  evidenceIds: string[];
  maxTier: EvidenceTier;
  expectedIncidentRevision: number;
  incidentDigest: string;
  requestedAt: string;
  outboundDeliveryRequested: boolean;
};
export type EvidenceExportApproval = {
  approvalId: string;
  organizationId: string;
  incidentId: string;
  requestId: string;
  reviewerId: string;
  evidenceSetDigest: string;
  incidentDigest: string;
  approvedAt: string;
  expiresAt: string;
  decision: "APPROVE" | "REJECT";
};
export type EvidenceExportContext = {
  organizationId: string;
  incidentId: string;
  incidentRevision: number;
  incidentDigest: string;
  actorMembership: TrustedMembershipSnapshot | null;
  reviewerMemberships: TrustedMembershipSnapshot[];
  records: ExportEvidenceRecord[];
  approvals: EvidenceExportApproval[];
  consumedRequestIds: string[];
  evaluatedAt: string;
  contextExpiresAt: string;
};
export type EvidenceExportDecision = {
  schema: "cyberpilot.incident.evidence.export.decision.v1";
  organizationId: string;
  incidentId: string;
  requestId: string;
  actorId: string;
  purpose: ExportPurpose;
  disposition: ExportDisposition;
  reasons: ExportDenial[];
  evidenceIds: string[];
  evidenceSetDigest: string;
  acceptedApprovalIds: string[];
  evaluatedAt: string;
  expiresAt: string | null;
  incidentRevision: number;
  incidentDigest: string;
  /** No payload is exported by evaluating a decision. */
  authorizedPayloadIncluded: false;
  externalDeliveryAuthorized: false;
  providerEffectVerified: false;
  digest: string;
};
const tierOrder: EvidenceTier[] = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"];
const roles: IncidentRole[] = ["OWNER", "ADMIN", "AUDITOR", "RESPONDER", "REVIEWER"];
const privileges: IncidentPrivilege[] = [
  "INCIDENT_READ", "INCIDENT_TRIAGE", "EVIDENCE_SUBMIT",
  "EVIDENCE_REVIEW", "HANDOFF_ASSIGN", "HANDOFF_ACCEPT",
  "REMEDIATION_PROPOSE", "REMEDIATION_APPROVE",
  "REMEDIATION_EXECUTE", "EXPORT_INTERNAL", "AUDIT_READ",
];
const id = (x: unknown): x is string =>
  typeof x === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(x);
const hash = (x: unknown): x is string =>
  typeof x === "string" && /^[0-9a-f]{64}$/.test(x);
const iso = (x: unknown): x is string =>
  typeof x === "string" && Number.isFinite(Date.parse(x)) &&
  new Date(x).toISOString() === x;
const unique = (xs: string[]): boolean => new Set(xs).size === xs.length;
const fail = (code: string): never => { throw new Error(code); };
function canonical(input: unknown): unknown {
  if (Array.isArray(input)) return input.map(canonical);
  if (input && typeof input === "object") {
    const obj = input as Record<string, unknown>;
    return Object.fromEntries(Object.keys(obj).sort()
      .filter(k => obj[k] !== undefined)
      .map(k => [k, canonical(obj[k])]));
  }
  return input;
}
export function exportPolicyDigest(input: unknown): string {
  return createHash("sha256").update(JSON.stringify(canonical(input))).digest("hex");
}
export function exportEvidenceSetDigest(records: ExportEvidenceRecord[]): string {
  return exportPolicyDigest(records
    .map(r => ({ id: r.evidenceId, digest: r.digest, tier: r.tier,
      organizationId: r.organizationId, incidentId: r.incidentId }))
    .sort((a, b) => a.id.localeCompare(b.id)));
}
export function validateTrustedMembership(
  membership: TrustedMembershipSnapshot | null,
): string[] {
  if (!membership) return ["MEMBERSHIP_MISSING"];
  const issues: string[] = [];
  if (!id(membership.userId) || !id(membership.organizationId) ||
      !roles.includes(membership.role) || !Number.isSafeInteger(membership.revision) ||
      membership.revision < 1 || typeof membership.enabled !== "boolean")
    issues.push("MEMBERSHIP_IDENTITY");
  if (membership.provenance !== "CURRENT_DATABASE_MEMBERSHIP" ||
      !iso(membership.capturedAt)) issues.push("MEMBERSHIP_PROVENANCE");
  if (!Array.isArray(membership.privileges) ||
      membership.privileges.some(p => !privileges.includes(p)) ||
      !unique(membership.privileges))
    issues.push("MEMBERSHIP_PRIVILEGES");
  return issues;
}
export function validateEvidenceExportIntent(intent: EvidenceExportIntent): string[] {
  if (!intent || intent.schema !== "cyberpilot.incident.evidence.export.intent.v1")
    return ["INTENT_SCHEMA"];
  const issues: string[] = [];
  if (![intent.organizationId, intent.incidentId, intent.actorId, intent.requestId]
      .every(id) || !["INCIDENT_REVIEW", "AUDIT_HANDOFF", "LEGAL_HOLD"]
      .includes(intent.purpose) || !["JSON", "CSV", "JSONL"].includes(intent.format) ||
      !tierOrder.includes(intent.maxTier) || !iso(intent.requestedAt))
    issues.push("INTENT_HEADER");
  if (!Array.isArray(intent.evidenceIds) || intent.evidenceIds.length < 1 ||
      intent.evidenceIds.length > 100 || !intent.evidenceIds.every(id) ||
      !unique(intent.evidenceIds)) issues.push("INTENT_EVIDENCE_SET");
  if (!Number.isSafeInteger(intent.expectedIncidentRevision) ||
      intent.expectedIncidentRevision < 1 || !hash(intent.incidentDigest))
    issues.push("INTENT_REVISION");
  if (intent.outboundDeliveryRequested !== false)
    issues.push("INTENT_EXTERNAL_DELIVERY");
  return issues;
}
export function validateEvidenceExportContext(context: EvidenceExportContext): string[] {
  if (!context) return ["CONTEXT_MISSING"];
  const issues: string[] = [];
  if (![context.organizationId, context.incidentId].every(id) ||
      !hash(context.incidentDigest) || !Number.isSafeInteger(context.incidentRevision) ||
      context.incidentRevision < 1 || !iso(context.evaluatedAt) ||
      !iso(context.contextExpiresAt)) issues.push("CONTEXT_HEADER");
  if (!Array.isArray(context.records) || context.records.length > 100 ||
      !Array.isArray(context.approvals) || context.approvals.length > 100 ||
      !Array.isArray(context.reviewerMemberships) ||
      context.reviewerMemberships.length > 100 ||
      !Array.isArray(context.consumedRequestIds) ||
      context.consumedRequestIds.length > 10000 ||
      !context.consumedRequestIds.every(id))
    issues.push("CONTEXT_COLLECTIONS");
  if (validateTrustedMembership(context.actorMembership).some(x =>
      x !== "MEMBERSHIP_MISSING")) issues.push("CONTEXT_ACTOR_MEMBERSHIP");
  if (Array.isArray(context.reviewerMemberships) &&
      (context.reviewerMemberships.some(m => validateTrustedMembership(m).length) ||
      !unique(context.reviewerMemberships.map(m => m.userId))))
    issues.push("CONTEXT_REVIEWERS");
  return issues;
}
function validRecord(record: ExportEvidenceRecord): boolean {
  return Boolean(record && id(record.evidenceId) &&
    id(record.organizationId) && id(record.incidentId) &&
    tierOrder.includes(record.tier) && hash(record.digest) &&
    typeof record.sourceReference === "string" &&
    record.sourceReference.length > 0 && record.sourceReference.length <= 512 &&
    iso(record.capturedAt) && (record.expiredAt === null || iso(record.expiredAt)) &&
    record.verifiedProviderEffect === false);
}
function acceptedApprovals(
  intent: EvidenceExportIntent, context: EvidenceExportContext,
  setDigest: string,
): string[] {
  const accepted: string[] = [];
  const reviewers = new Set<string>();
  const approvalIds = new Set<string>();
  for (const approval of context.approvals) {
    if (!approval || !id(approval.approvalId) || !id(approval.reviewerId) ||
        approval.organizationId !== intent.organizationId ||
        approval.incidentId !== intent.incidentId ||
        approval.requestId !== intent.requestId ||
        approval.incidentDigest !== intent.incidentDigest ||
        approval.evidenceSetDigest !== setDigest ||
        approval.decision !== "APPROVE" || !iso(approval.approvedAt) ||
        !iso(approval.expiresAt) ||
        approval.approvedAt > context.evaluatedAt ||
        approval.expiresAt <= context.evaluatedAt ||
        approval.reviewerId === intent.actorId ||
        reviewers.has(approval.reviewerId) ||
        approvalIds.has(approval.approvalId)) continue;
    const reviewer = context.reviewerMemberships.find(m =>
      m.userId === approval.reviewerId && m.organizationId === intent.organizationId &&
      m.enabled && m.privileges.includes("EVIDENCE_REVIEW") &&
      m.capturedAt <= context.evaluatedAt);
    if (!reviewer) continue;
    accepted.push(approval.approvalId);
    reviewers.add(approval.reviewerId);
    approvalIds.add(approval.approvalId);
  }
  return accepted.sort();
}
/**
 * Deny by default; a high-sensitivity permit is only an internally scoped
 * snapshot. Persisting or using it must recheck current membership, revision,
 * request consumption and evidence digests transactionally.
 */
export function adjudicateEvidenceExport(
  intent: EvidenceExportIntent,
  context: EvidenceExportContext,
): EvidenceExportDecision {
  const errors = [...validateEvidenceExportIntent(intent),
    ...validateEvidenceExportContext(context)];
  if (errors.length) fail("EXPORT_INPUT_INVALID:" + errors.join(","));
  const reasons: ExportDenial[] = [];
  const add = (reason: ExportDenial) => {
    if (!reasons.includes(reason)) reasons.push(reason);
  };
  const now = context.evaluatedAt;
  if (intent.organizationId !== context.organizationId ||
      intent.incidentId !== context.incidentId) add("TENANT_BOUNDARY");
  if (intent.expectedIncidentRevision !== context.incidentRevision ||
      intent.incidentDigest !== context.incidentDigest) add("STALE_SNAPSHOT");
  if (context.consumedRequestIds.includes(intent.requestId)) add("REPLAY");
  if (intent.requestedAt > now) add("CLOCK_INVALID");
  if (context.contextExpiresAt <= now) add("EXPIRED_CONTEXT");
  const actor = context.actorMembership;
  if (!actor?.enabled || actor.userId !== intent.actorId) add("ACTOR_REVOKED");
  if (actor && (actor.organizationId !== intent.organizationId ||
      actor.capturedAt > now)) add("ACTOR_UNTRUSTED");
  if (actor && (!actor.privileges.includes("EXPORT_INTERNAL") ||
      !["OWNER", "ADMIN", "AUDITOR"].includes(actor.role)))
    add("ROLE_PRIVILEGE_DENIED");
  if (intent.outboundDeliveryRequested) add("OUTBOUND_DELIVERY_FORBIDDEN");
  const selected: ExportEvidenceRecord[] = [];
  const indexed = new Map<string, ExportEvidenceRecord[]>();
  for (const record of context.records) {
    if (!validRecord(record)) { add("UNCLASSIFIED_EVIDENCE"); continue; }
    const bucket = indexed.get(record.evidenceId) ?? [];
    bucket.push(record);
    indexed.set(record.evidenceId, bucket);
  }
  for (const evidenceId of intent.evidenceIds) {
    const bucket = indexed.get(evidenceId) ?? [];
    if (bucket.length !== 1) {
      add(bucket.length ? "UNCLASSIFIED_EVIDENCE" : "MISSING_EVIDENCE");
      continue;
    }
    const record = bucket[0]!;
    if (record.organizationId !== intent.organizationId ||
        record.incidentId !== intent.incidentId) {
      add("CROSS_INCIDENT");
      continue;
    }
    if (record.capturedAt > now || record.expiredAt !== null &&
        record.expiredAt <= now) {
      add("EXPIRED_CONTEXT");
      continue;
    }
    if (tierOrder.indexOf(record.tier) > tierOrder.indexOf(intent.maxTier)) {
      add("SCOPE_EXPANSION");
      continue;
    }
    selected.push(record);
  }
  const digest = exportEvidenceSetDigest(selected);
  const sensitive = selected.some(r =>
    r.tier === "CONFIDENTIAL" || r.tier === "RESTRICTED");
  if (sensitive && !["AUDIT_HANDOFF", "LEGAL_HOLD"].includes(intent.purpose))
    add("SENSITIVITY_NOT_ALLOWED");
  const accepted = acceptedApprovals(intent, context, digest);
  if (sensitive && accepted.length === 0) add("INSUFFICIENT_REVIEW");
  if (sensitive && context.approvals.some(a =>
    a.requestId === intent.requestId && a.reviewerId === intent.actorId))
    add("SELF_APPROVAL");
  const reviewable = reasons.every(r => r === "INSUFFICIENT_REVIEW");
  const disposition: ExportDisposition = reasons.length === 0
    ? "PERMIT_INTERNAL" : reviewable ? "REVIEW_REQUIRED" : "DENY";
  const base = {
    schema: "cyberpilot.incident.evidence.export.decision.v1" as const,
    organizationId: intent.organizationId, incidentId: intent.incidentId,
    requestId: intent.requestId, actorId: intent.actorId,
    purpose: intent.purpose, disposition, reasons,
    evidenceIds: selected.map(r => r.evidenceId).sort(),
    evidenceSetDigest: digest, acceptedApprovalIds: accepted,
    evaluatedAt: now, expiresAt: disposition === "PERMIT_INTERNAL"
      ? new Date(Math.min(Date.parse(now) + 60000,
        Date.parse(context.contextExpiresAt))).toISOString() : null,
    incidentRevision: context.incidentRevision,
    incidentDigest: context.incidentDigest,
    authorizedPayloadIncluded: false as const,
    externalDeliveryAuthorized: false as const,
    providerEffectVerified: false as const,
  };
  return { ...base, digest: exportPolicyDigest(base) };
}
export function verifyEvidenceExportDecision(
  decision: EvidenceExportDecision,
): boolean {
  if (!decision || decision.schema !==
      "cyberpilot.incident.evidence.export.decision.v1" ||
      !hash(decision.digest) || !hash(decision.evidenceSetDigest) ||
      decision.authorizedPayloadIncluded !== false ||
      decision.externalDeliveryAuthorized !== false ||
      decision.providerEffectVerified !== false ||
      !["DENY", "REVIEW_REQUIRED", "PERMIT_INTERNAL"]
        .includes(decision.disposition)) return false;
  return decision.digest === exportPolicyDigest({ ...decision, digest: undefined });
}
