import { recoveryDigest } from "./incident-recovery-drill-domain";
import type { RecoveryReadinessStatus } from "./incident-recovery-readiness-domain";
import type { IncidentRole } from "./incident-playbook-catalog";
import type { IncidentEvidenceClass } from "./incident-boundary-policy";

export type ReleaseKind = "DOSSIER_EXPORT" | "CUSTODY_REVIEW" | "RECOVERY_RELEASE";
export type ReleaseState = "REQUESTED" | "APPROVED" | "REJECTED" | "CONSUMED" | "REVOKED";
export type DossierFormat = "JSON" | "CSV" | "MARKDOWN";
export type ReleaseSelection =
  | { kind: "DOSSIER_EXPORT"; format: DossierFormat }
  | { kind: "CUSTODY_REVIEW"; attemptId: string }
  | { kind: "RECOVERY_RELEASE"; drillId: string };
export type ReleaseSource =
  | { kind: "DOSSIER_EXPORT"; format: DossierFormat; classification: IncidentEvidenceClass;
      historyDigest: string; historyValid: boolean }
  | { kind: "CUSTODY_REVIEW"; attemptId: string; receiptDigest: string;
      resultDigest: string; manifestDigest: string | null; receiptRevision: number;
      sourceRevision: number | null; sourceDigest: string | null;
      signatureStatus: "UNSIGNED" | "UNTRUSTED" | "INVALID" | "VERIFIED_TRUSTED_KEY";
      consistency: "REJECTED" | "INCOMPLETE" | "CONSISTENT_UNSIGNED";
      importerId: string | null; importerActive: boolean; trustCurrent: boolean;
      reconciliationStatus: "MATCH" | "DRIFT" | "NOT_CAPTURED";
      reconciliationDigest: string; currentInventoryDigest: string }
  | { kind: "RECOVERY_RELEASE"; drillId: string; drillDigest: string;
      observationDigest: string; operatorId: string; reviewerId: string | null;
      reviewAccepted: boolean; reviewerActive: boolean; environment: "CI_SIMULATED" | "MANAGED";
      readinessStatus: RecoveryReadinessStatus; rpoStatus: "MET" | "MISSED" | "UNKNOWN"; rtoStatus: "MET" | "MISSED" | "UNKNOWN" };
export type ReleaseScope = {
  organizationId: string; incidentId: string; incidentRevision: number;
  incidentDigest: string; source: ReleaseSource;
};
export type ReleaseMember = { organizationId: string; userId: string; role: IncidentRole };
export type ReleaseCommand =
  | { kind: "APPROVE"; scopeDigest: string; note: string }
  | { kind: "REJECT"; scopeDigest: string; note: string }
  | { kind: "REVOKE"; note: string }
  | { kind: "CONSUME"; scopeDigest: string };
export type ReleaseReview = { actorId: string; at: string; note: string; decision: "APPROVE" | "REJECT" };
export type ReleaseSnapshot = {
  schema: "cyberpilot.incident.release.v1"; id: string; scope: ReleaseScope;
  scopeDigest: string; revision: number; state: ReleaseState;
  requesterId: string; requestedAt: string; updatedAt: string; expiresAt: string;
  reason: string; review: ReleaseReview | null;
  consumedAt: string | null; revokedAt: string | null; revokedById: string | null;
  revocationNote: string | null; providerWritesAuthorized: false;
  providerEffectsVerified: false; managedRecoveryVerified: false;
};
export type ReleaseEvent = {
  schema: "cyberpilot.incident.release.event.v1"; releaseId: string;
  organizationId: string; incidentId: string; revision: number;
  operation: "REQUEST" | ReleaseCommand["kind"]; actorId: string;
  commandId: string; at: string; command: ReleaseCommand | null;
  previousDigest: string | null; previousSnapshotDigest: string | null;
  snapshotDigest: string; requestDigest: string; digest: string;
};
export type ReleaseEntry = {
  snapshot: ReleaseSnapshot; event: ReleaseEvent;
};
export const RELEASE_MAX_LIFETIME_MINUTES = 120;
export const RELEASE_MAX_EVENTS = 4;
export const RELEASE_MAX_PAGE_SIZE = 25;
export const releaseHash = recoveryDigest;
export const releaseId = (v: unknown): v is string => typeof v === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
export const releaseSha = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
export const releaseTime = (v: unknown): v is string => typeof v === "string" &&
  Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
export const releaseNote = (v: unknown): v is string => typeof v === "string" &&
  v.trim().length >= 15 && v.length <= 600 && !/[\u0000-\u001f\u007f]/.test(v);
function fail(code: string): never { throw Error("INCIDENT_RELEASE_" + code); }
export function activeReleaseManager(member: ReleaseMember | null, org: string, user: string) {
  return !!member && member.organizationId === org && member.userId === user &&
    (member.role === "OWNER" || member.role === "ADMIN");
}
export function releaseSelection(source: ReleaseSource): ReleaseSelection {
  switch (source.kind) {
    case "DOSSIER_EXPORT": return { kind: source.kind, format: source.format };
    case "CUSTODY_REVIEW": return { kind: source.kind, attemptId: source.attemptId };
    case "RECOVERY_RELEASE": return { kind: source.kind, drillId: source.drillId };
  }
}
export function validateReleaseScope(scope: ReleaseScope): string[] {
  if (!scope || !releaseId(scope.organizationId) || !releaseId(scope.incidentId) ||
      !Number.isSafeInteger(scope.incidentRevision) || scope.incidentRevision < 1 ||
      !releaseSha(scope.incidentDigest) || !scope.source) return ["SCOPE_INVALID"];
  const source = scope.source;
  switch (source.kind) {
    case "DOSSIER_EXPORT":
      return ["JSON", "CSV", "MARKDOWN"].includes(source.format) &&
        ["INTERNAL", "SENSITIVE", "RESTRICTED", "UNCLASSIFIED"].includes(source.classification) &&
        releaseSha(source.historyDigest) && typeof source.historyValid === "boolean" ? [] : ["DOSSIER_SOURCE_INVALID"];
    case "CUSTODY_REVIEW":
      return releaseId(source.attemptId) && releaseSha(source.receiptDigest) &&
        releaseSha(source.resultDigest) && (source.manifestDigest === null || releaseSha(source.manifestDigest)) &&
        Number.isSafeInteger(source.receiptRevision) && source.receiptRevision > 0 &&
        (source.sourceRevision === null || Number.isSafeInteger(source.sourceRevision) && source.sourceRevision > 0) &&
        (source.sourceDigest === null || releaseSha(source.sourceDigest)) &&
        ["UNSIGNED", "UNTRUSTED", "INVALID", "VERIFIED_TRUSTED_KEY"].includes(source.signatureStatus) &&
        ["REJECTED", "INCOMPLETE", "CONSISTENT_UNSIGNED"].includes(source.consistency) &&
        (source.importerId === null || releaseId(source.importerId)) &&
        typeof source.importerActive === "boolean" && typeof source.trustCurrent === "boolean" &&
        ["MATCH", "DRIFT", "NOT_CAPTURED"].includes(source.reconciliationStatus) &&
        releaseSha(source.reconciliationDigest) && releaseSha(source.currentInventoryDigest) ? [] : ["CUSTODY_SOURCE_INVALID"];
    case "RECOVERY_RELEASE":
      return releaseId(source.drillId) && releaseSha(source.drillDigest) &&
        releaseSha(source.observationDigest) && releaseId(source.operatorId) &&
        (source.reviewerId === null || releaseId(source.reviewerId)) &&
        typeof source.reviewAccepted === "boolean" && typeof source.reviewerActive === "boolean" &&
        ["CI_SIMULATED", "MANAGED"].includes(source.environment) &&
        ["MET", "MISSED", "UNKNOWN"].includes(source.rpoStatus) &&
        ["MET", "MISSED", "UNKNOWN"].includes(source.rtoStatus) &&
        ["NOT_EXERCISED", "INCOMPLETE", "OBJECTIVE_MISSED", "REVIEW_REQUIRED", "STALE", "CI_REVIEWED", "MANAGED_DECLARED"].includes(source.readinessStatus) ? [] : ["RECOVERY_SOURCE_INVALID"];
    default: return ["SOURCE_UNKNOWN"];
  }
}
export function releaseBlockers(scope: ReleaseScope): string[] {
  const invalid = validateReleaseScope(scope);
  if (invalid.length) return invalid;
  const source = scope.source;
  const issues: string[] = [];
  switch (source.kind) {
    case "DOSSIER_EXPORT":
      if (source.classification === "UNCLASSIFIED") issues.push("UNCLASSIFIED_EVIDENCE");
      if (!source.historyValid) issues.push("HISTORY_INTEGRITY_REQUIRED");
      break;
    case "CUSTODY_REVIEW":
      if (source.consistency === "REJECTED") issues.push("IMPORT_REJECTED");
      if (source.manifestDigest === null) issues.push("MANIFEST_DIGEST_REQUIRED");
      if (source.sourceRevision !== scope.incidentRevision || source.sourceDigest !== scope.incidentDigest ||
          source.receiptRevision !== scope.incidentRevision) issues.push("MANIFEST_INCIDENT_DRIFT");
      if (source.signatureStatus === "INVALID" || source.signatureStatus === "UNTRUSTED")
        issues.push("ATTESTATION_NOT_TRUSTED");
      if (!source.trustCurrent) issues.push("TRUST_STORE_CHANGED");
      if (source.reconciliationStatus !== "MATCH") issues.push("COORDINATION_INVENTORY_NOT_MATCHED");
      if (source.importerId === null || !source.importerActive) issues.push("IMPORTER_UNAVAILABLE");
      break;
    case "RECOVERY_RELEASE":
      if (!source.reviewAccepted || !source.reviewerActive || !source.reviewerId || source.reviewerId === source.operatorId)
        issues.push("INDEPENDENT_RECOVERY_REVIEW_REQUIRED");
      if (source.readinessStatus !== "CI_REVIEWED") issues.push("RECOVERY_READINESS_NOT_CURRENT");
      if (source.rpoStatus !== "MET") issues.push("RPO_NOT_MET");
      if (source.rtoStatus !== "MET") issues.push("RTO_NOT_MET");
      // The gate records internal acceptance only; managed drill declarations
      // cannot be promoted to managed recovery validation.
      if (source.environment !== "CI_SIMULATED") issues.push("MANAGED_RECOVERY_NOT_VERIFIED");
      break;
  }
  return issues;
}
function independentReviewer(scope: ReleaseScope, requesterId: string, reviewerId: string) {
  if (requesterId === reviewerId) return false;
  if (scope.source.kind === "CUSTODY_REVIEW" && scope.source.importerId === reviewerId) return false;
  if (scope.source.kind === "RECOVERY_RELEASE" &&
      (scope.source.operatorId === reviewerId || scope.source.reviewerId === reviewerId)) return false;
  return true;
}
export function validateReleaseSnapshot(snapshot: ReleaseSnapshot): string[] {
  const s = snapshot;
  if (!s || s.schema !== "cyberpilot.incident.release.v1" || !releaseId(s.id) ||
      !releaseId(s.requesterId) || !releaseNote(s.reason) || validateReleaseScope(s.scope).length ||
      s.scopeDigest !== releaseHash(s.scope) || !Number.isSafeInteger(s.revision) ||
      s.revision < 1 || s.revision > RELEASE_MAX_EVENTS ||
      !["REQUESTED", "APPROVED", "REJECTED", "CONSUMED", "REVOKED"].includes(s.state) ||
      !releaseTime(s.requestedAt) || !releaseTime(s.updatedAt) || !releaseTime(s.expiresAt) ||
      s.updatedAt < s.requestedAt || s.expiresAt <= s.requestedAt ||
      Date.parse(s.expiresAt) - Date.parse(s.requestedAt) > RELEASE_MAX_LIFETIME_MINUTES * 60000 ||
      s.providerWritesAuthorized !== false || s.providerEffectsVerified !== false ||
      s.managedRecoveryVerified !== false) return ["SNAPSHOT_INVALID"];
  const issues: string[] = [];
  if (s.review !== null && (!releaseId(s.review.actorId) || !releaseTime(s.review.at) ||
      !releaseNote(s.review.note) || !["APPROVE", "REJECT"].includes(s.review.decision) ||
      s.review.at < s.requestedAt || s.review.at > s.updatedAt || s.review.at >= s.expiresAt ||
      !independentReviewer(s.scope, s.requesterId, s.review.actorId))) issues.push("REVIEW_INVALID");
  if (s.state === "REQUESTED" && (s.revision !== 1 || s.review !== null)) issues.push("REQUEST_INVALID");
  if (["APPROVED", "CONSUMED"].includes(s.state) && s.review?.decision !== "APPROVE")
    issues.push("APPROVAL_REQUIRED");
  if (s.state === "REJECTED" && s.review?.decision !== "REJECT") issues.push("REJECTION_REQUIRED");
  if (s.state === "CONSUMED") {
    if (!releaseTime(s.consumedAt) || s.consumedAt !== s.updatedAt ||
        !s.review || s.consumedAt < s.review.at || s.consumedAt >= s.expiresAt) issues.push("CONSUMPTION_INVALID");
  } else if (s.consumedAt !== null) issues.push("CONSUMPTION_UNEXPECTED");
  if (s.state === "REVOKED") {
    if (!releaseTime(s.revokedAt) || s.revokedAt !== s.updatedAt ||
        !releaseId(s.revokedById) || !releaseNote(s.revocationNote)) issues.push("REVOCATION_INVALID");
  } else if (s.revokedAt !== null || s.revokedById !== null || s.revocationNote !== null)
    issues.push("REVOCATION_UNEXPECTED");
  return issues;
}
function event(snapshot: ReleaseSnapshot, actorId: string, commandId: string,
  command: ReleaseCommand | null, previous: ReleaseEntry | null, requestDigest: string): ReleaseEvent {
  const body = {
    schema: "cyberpilot.incident.release.event.v1" as const,
    releaseId: snapshot.id, organizationId: snapshot.scope.organizationId,
    incidentId: snapshot.scope.incidentId, revision: snapshot.revision,
    operation: command?.kind ?? "REQUEST" as const, actorId, commandId,
    at: snapshot.updatedAt, command, previousDigest: previous?.event.digest ?? null,
    previousSnapshotDigest: previous?.event.snapshotDigest ?? null,
    snapshotDigest: releaseHash(snapshot), requestDigest,
  };
  return { ...body, digest: releaseHash(body) };
}
export function createRelease(input: {
  id: string; commandId: string; scope: ReleaseScope; member: ReleaseMember;
  reason: string; lifetimeMinutes: number; at: string; requestDigest: string;
}): ReleaseEntry {
  if (!releaseId(input.id) || !releaseId(input.commandId) || !releaseSha(input.requestDigest) ||
      !releaseNote(input.reason) || !releaseTime(input.at) ||
      !Number.isSafeInteger(input.lifetimeMinutes) || input.lifetimeMinutes < 5 ||
      input.lifetimeMinutes > RELEASE_MAX_LIFETIME_MINUTES || validateReleaseScope(input.scope).length ||
      !activeReleaseManager(input.member, input.scope.organizationId, input.member.userId))
    fail("REQUEST_INVALID");
  const snapshot: ReleaseSnapshot = {
    schema: "cyberpilot.incident.release.v1", id: input.id, scope: input.scope,
    scopeDigest: releaseHash(input.scope), revision: 1, state: "REQUESTED",
    requesterId: input.member.userId, requestedAt: input.at, updatedAt: input.at,
    expiresAt: new Date(Date.parse(input.at) + input.lifetimeMinutes * 60000).toISOString(),
    reason: input.reason, review: null, consumedAt: null, revokedAt: null,
    revokedById: null, revocationNote: null, providerWritesAuthorized: false,
    providerEffectsVerified: false, managedRecoveryVerified: false,
  };
  if (validateReleaseSnapshot(snapshot).length) fail("REQUEST_INVALID");
  return { snapshot, event: event(snapshot, input.member.userId, input.commandId, null, null, input.requestDigest) };
}
export function transitionRelease(previous: ReleaseEntry, input: {
  member: ReleaseMember; currentRequester: ReleaseMember | null;
  currentReviewer: ReleaseMember | null; currentScope: ReleaseScope;
  commandId: string; expectedRevision: number; command: ReleaseCommand;
  at: string; requestDigest: string;
}): ReleaseEntry {
  const s = previous.snapshot, c = input.command, actor = input.member;
  if (validateReleaseSnapshot(s).length || !releaseId(input.commandId) ||
      !releaseSha(input.requestDigest) || !releaseTime(input.at) || input.at < s.updatedAt ||
      !activeReleaseManager(actor, s.scope.organizationId, actor.userId)) fail("COMMAND_DENIED");
  if (input.expectedRevision !== s.revision) fail("CAS_CONFLICT");
  if (["CONSUMED", "REJECTED", "REVOKED"].includes(s.state)) fail("TERMINAL_CONFLICT");
  const next: ReleaseSnapshot = { ...s, revision: s.revision + 1, updatedAt: input.at };
  if (c.kind === "REVOKE") {
    if (!releaseNote(c.note) || (actor.userId !== s.requesterId &&
        actor.userId !== s.review?.actorId && actor.role !== "OWNER")) fail("REVOKE_DENIED");
    next.state = "REVOKED"; next.revokedById = actor.userId;
    next.revokedAt = input.at; next.revocationNote = c.note;
  } else {
    if (input.at >= s.expiresAt) fail("EXPIRED_CONFLICT");
    if (!activeReleaseManager(input.currentRequester, s.scope.organizationId, s.requesterId))
      fail("REQUESTER_MEMBERSHIP_DENIED");
    if (validateReleaseScope(input.currentScope).length ||
        releaseHash(input.currentScope) !== s.scopeDigest || c.scopeDigest !== s.scopeDigest)
      fail("SOURCE_DRIFT_CONFLICT");
    if (c.kind === "APPROVE" || c.kind === "REJECT") {
      if (s.state !== "REQUESTED" || !releaseNote(c.note) ||
          !independentReviewer(s.scope, s.requesterId, actor.userId)) fail("INDEPENDENT_REVIEW_DENIED");
      if (c.kind === "APPROVE" && releaseBlockers(input.currentScope).length) fail("SOURCE_BLOCKED");
      next.state = c.kind === "APPROVE" ? "APPROVED" : "REJECTED";
      next.review = { actorId: actor.userId, at: input.at, note: c.note, decision: c.kind };
    } else if (c.kind === "CONSUME") {
      if (s.state !== "APPROVED" || actor.userId !== s.requesterId || !s.review ||
          !activeReleaseManager(input.currentReviewer, s.scope.organizationId, s.review.actorId))
        fail("CONSUME_DENIED");
      if (releaseBlockers(input.currentScope).length) fail("SOURCE_BLOCKED");
      next.state = "CONSUMED"; next.consumedAt = input.at;
    } else fail("COMMAND_UNKNOWN");
  }
  if (validateReleaseSnapshot(next).length) fail("TRANSITION_INVALID");
  return { snapshot: next, event: event(next, actor.userId, input.commandId, c, previous, input.requestDigest) };
}
/** Reconstruct every historical transition using historical actor identity.
 * Current memberships and source drift are checked separately on each live operation. */
export function verifyReleaseHistory(entries: ReleaseEntry[]): boolean {
  try {
    if (entries.length < 1 || entries.length > RELEASE_MAX_EVENTS) return false;
    const root = entries[0]!;
    const s = root.snapshot, e = root.event;
    const member = (userId: string): ReleaseMember => ({ organizationId: s.scope.organizationId, userId, role: "OWNER" });
    const recreated = createRelease({ id: s.id, commandId: e.commandId, scope: s.scope,
      member: member(e.actorId), reason: s.reason, at: e.at,
      lifetimeMinutes: (Date.parse(s.expiresAt) - Date.parse(s.requestedAt)) / 60000,
      requestDigest: e.requestDigest });
    if (releaseHash(recreated) !== releaseHash(root)) return false;
    const commands = new Set([e.commandId]);
    for (let i = 1; i < entries.length; i++) {
      const previous = entries[i - 1]!, current = entries[i]!, item = current.event;
      if (!item.command || commands.has(item.commandId)) return false;
      commands.add(item.commandId);
      const result = transitionRelease(previous, { member: member(item.actorId),
        currentRequester: member(previous.snapshot.requesterId),
        currentReviewer: previous.snapshot.review ? member(previous.snapshot.review.actorId) : null,
        currentScope: previous.snapshot.scope, commandId: item.commandId,
        expectedRevision: previous.snapshot.revision, command: item.command,
        at: item.at, requestDigest: item.requestDigest });
      if (releaseHash(result) !== releaseHash(current)) return false;
    }
    return true;
  } catch { return false; }
}
export function describeRelease(snapshot: ReleaseSnapshot, currentScope: ReleaseScope,
  member: ReleaseMember, requester: ReleaseMember | null, reviewer: ReleaseMember | null, at: string) {
  const stale = releaseHash(currentScope) !== snapshot.scopeDigest;
  const expired = at >= snapshot.expiresAt;
  const blockers = releaseBlockers(currentScope);
  if (stale) blockers.push("SOURCE_DRIFT");
  if (expired) blockers.push("EXPIRED");
  if (!activeReleaseManager(requester, snapshot.scope.organizationId, snapshot.requesterId))
    blockers.push("REQUESTER_MEMBERSHIP_REVOKED");
  if (snapshot.review && !activeReleaseManager(reviewer, snapshot.scope.organizationId, snapshot.review.actorId))
    blockers.push("REVIEWER_MEMBERSHIP_REVOKED");
  const manager = activeReleaseManager(member, snapshot.scope.organizationId, member.userId);
  const pending = snapshot.state === "REQUESTED";
  const approved = snapshot.state === "APPROVED";
  const independent = independentReviewer(snapshot.scope, snapshot.requesterId, member.userId);
  return {
    state: snapshot.state, stale, expired, blockers, canApprove: manager && pending && independent && blockers.length === 0,
    canReject: manager && pending && independent && !stale && !expired &&
      activeReleaseManager(requester, snapshot.scope.organizationId, snapshot.requesterId),
    canConsume: manager && approved && member.userId === snapshot.requesterId && blockers.length === 0,
    canRevoke: manager && (pending || approved) && (member.role === "OWNER" ||
      member.userId === snapshot.requesterId || member.userId === snapshot.review?.actorId),
    internalAcceptanceOnly: true as const, providerWritesAuthorized: false as const,
  };
}
