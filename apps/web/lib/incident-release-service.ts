import { db, type Prisma } from "@cyberpilot/database";
import { requireIncidentAccess } from "./incident-access-service";
import type { IncidentActor } from "./incident-case-service";
import { auditIncident, incidentDigest, validateIncidentSnapshot,
  type IncidentEvent, type IncidentSnapshot } from "./incident-case-domain";
import { incidentEvidenceCeiling } from "./incident-boundary-policy";
import { exportIncidentDossier } from "./incident-operations-domain";
import { readAssuranceReceiptForRelease } from "./incident-assurance-import-service";
import { reconcileAssuranceReceiptInTransaction } from "./incident-assurance-reconciliation-service";
import { classifyRecoveryReadiness } from "./incident-recovery-readiness-domain";
import { readRecoveryForRelease } from "./incident-recovery-drill-service";
import { activeReleaseManager, createRelease, describeRelease, releaseBlockers, releaseHash,
  releaseId, releaseSelection, releaseSha, transitionRelease, verifyReleaseHistory,
  RELEASE_MAX_EVENTS, RELEASE_MAX_PAGE_SIZE,
  type ReleaseCommand, type ReleaseEntry, type ReleaseMember, type ReleaseScope,
  type ReleaseSelection } from "./incident-release-domain";

const resourceType = "INCIDENT_OPERATIONAL_RELEASE_V1";
const fail = (code: string): never => { throw Error("INCIDENT_RELEASE_" + code); };
const resource = (org: string, incident: string, release: string) =>
  releaseHash([resourceType, org, incident, release]);
type Tx = Prisma.TransactionClient;

async function membership(tx: Tx, org: string, userId: string | null): Promise<ReleaseMember | null> {
  if (userId === null) return null;
  return tx.membership.findFirst({ where: { organizationId: org, userId },
    select: { organizationId: true, userId: true, role: true } });
}
async function authorize(tx: Tx, actor: IncidentActor, incidentId: string, write: boolean) {
  if (![actor.organizationId, actor.userId, incidentId].every(releaseId)) return fail("SCOPE_DENIED");
  const current = await membership(tx, actor.organizationId, actor.userId);
  if (!current || current.role !== actor.role ||
      !["OWNER", "ADMIN", "AUDITOR"].includes(current.role) ||
      (write && !activeReleaseManager(current, actor.organizationId, actor.userId))) return fail("ROLE_DENIED");
  return current;
}
async function incidentSource(tx: Tx, actor: IncidentActor, incidentId: string) {
  const row = await tx.guidedIncidentCase.findFirst({ where: { id: incidentId, organizationId: actor.organizationId } });
  if (!row) return fail("INCIDENT_NOT_FOUND");
  const snapshot = row.snapshot as unknown as IncidentSnapshot;
  try {
    if (validateIncidentSnapshot(snapshot).length || snapshot.id !== row.id ||
        snapshot.organizationId !== row.organizationId || snapshot.revision !== row.revision ||
        snapshot.status !== row.status || incidentDigest(snapshot) !== row.snapshotDigest)
      return fail("INCIDENT_INTEGRITY_DENIED");
  } catch { return fail("INCIDENT_INTEGRITY_DENIED"); }
  return snapshot;
}
async function historySource(tx: Tx, snapshot: IncidentSnapshot) {
  const rows = await tx.guidedIncidentEvent.findMany({ where: {
    organizationId: snapshot.organizationId, incidentId: snapshot.id,
  }, take: 2001, orderBy: { revision: "asc" } });
  const events: IncidentEvent[] = rows.slice(0, 2000).map(row => ({
    organizationId: row.organizationId, incidentId: row.incidentId, revision: row.revision,
    kind: row.command as IncidentEvent["kind"], actorUserId: row.actorUserId,
    occurredAt: row.occurredAt.toISOString(), previousState: row.previousState as IncidentEvent["previousState"],
    nextState: row.nextState as IncidentEvent["nextState"], snapshotDigest: row.snapshotDigest,
    providerWrite: false, independentlyClosed: false,
  }));
  const audit = auditIncident(snapshot, events, rows.length > 2000);
  const chronologyValid = events.every((e, i) => releaseId(e.actorUserId) && releaseSha(e.snapshotDigest) &&
    (i === 0 ? e.kind === "CREATE" && e.occurredAt === snapshot.createdAt :
      e.kind !== "CREATE" && e.occurredAt >= events[i - 1]!.occurredAt) &&
    e.occurredAt <= snapshot.updatedAt);
  return { events, historyValid: audit.valid && chronologyValid, historyDigest: releaseHash(events) };
}

async function resolveSource(tx: Tx, actor: IncidentActor, incidentId: string, selection: ReleaseSelection) {
  const snapshot = await incidentSource(tx, actor, incidentId);
  const common = { organizationId: actor.organizationId, incidentId, incidentRevision: snapshot.revision,
    incidentDigest: incidentDigest(snapshot) };
  let scope: ReleaseScope;
  let material: { snapshot: IncidentSnapshot; events: IncidentEvent[] } | null = null;
  switch (selection.kind) {
    case "DOSSIER_EXPORT": {
      const history = await historySource(tx, snapshot);
      scope = { ...common, source: { ...selection, classification: incidentEvidenceCeiling(snapshot),
        historyDigest: history.historyDigest, historyValid: history.historyValid } };
      material = { snapshot, events: history.events };
      break;
    }
    case "CUSTODY_REVIEW": {
      const { receipt, importerId, trustCurrent } = await readAssuranceReceiptForRelease(tx, actor, incidentId, selection.attemptId);
      const reconciliation = await reconcileAssuranceReceiptInTransaction(tx, actor, incidentId, receipt);
      const importer = await membership(tx, actor.organizationId, importerId);
      scope = { ...common, source: { ...selection, receiptDigest: receipt.digest,
        resultDigest: receipt.result.resultDigest, manifestDigest: receipt.result.manifestDigest,
        receiptRevision: receipt.incidentRevision, sourceRevision: receipt.sourceIncidentRevision ?? null,
        sourceDigest: receipt.sourceIncidentDigest ?? null, signatureStatus: receipt.attestation?.status ?? "UNSIGNED",
        consistency: receipt.result.status, importerId, trustCurrent,
        reconciliationStatus: reconciliation.status, reconciliationDigest: reconciliation.digest,
        currentInventoryDigest: reconciliation.currentDigest,
        importerActive: importerId !== null && activeReleaseManager(importer, actor.organizationId, importerId) } };
      break;
    }
    case "RECOVERY_RELEASE": {
      const detail = await readRecoveryForRelease(tx, actor, incidentId, selection.drillId);
      const drill = detail.snapshot;
      const reviewerId = drill.review?.reviewerId ?? null;
      const reviewer = await membership(tx, actor.organizationId, reviewerId);
      const reviewerActive = reviewerId !== null && activeReleaseManager(reviewer, actor.organizationId, reviewerId);
      const readiness = classifyRecoveryReadiness({ snapshot: drill, evidenceDigest: detail.digest,
        reviewerActive, asOf: new Date().toISOString() });
      scope = { ...common, source: { ...selection, drillDigest: detail.digest,
        observationDigest: detail.observationDigest, operatorId: drill.operatorId, reviewerId,
        reviewAccepted: drill.state === "REVIEWED" && drill.review?.decision === "ACCEPT" && detail.metrics.independentReview,
        reviewerActive, readinessStatus: readiness.status,
        environment: drill.environment, rpoStatus: detail.metrics.rpo.status, rtoStatus: detail.metrics.rto.status } };
      break;
    }
    default: return fail("SOURCE_UNKNOWN");
  }
  return { scope, material };
}
async function load(tx: Tx, actor: IncidentActor, incidentId: string, id: string) {
  if (!releaseId(id)) return fail("ID_INVALID");
  const resourceId = resource(actor.organizationId, incidentId, id);
  const rows = await tx.auditEvent.findMany({
    where: { organizationId: actor.organizationId, resourceType, resourceId },
    take: RELEASE_MAX_EVENTS + 1,
    select: { id: true, metadata: true, occurredAt: true, actorUserId: true, action: true },
  });
  if (rows.length > RELEASE_MAX_EVENTS) return fail("HISTORY_CORRUPT");
  const entries = rows.map(row => {
    if (!row.metadata || typeof row.metadata !== "object" || Array.isArray(row.metadata)) return fail("HISTORY_CORRUPT");
    const entry = row.metadata as unknown as ReleaseEntry;
    const e = entry.event;
    if (!e || !entry.snapshot || e.organizationId !== actor.organizationId || e.incidentId !== incidentId ||
        e.releaseId !== id || entry.snapshot.id !== id ||
        row.id !== releaseHash([resourceId, e.revision]) || row.action !== "RELEASE_" + e.operation ||
        row.actorUserId !== e.actorId || row.occurredAt.toISOString() !== e.at) return fail("HISTORY_CORRUPT");
    return entry;
  }).sort((a, b) => a.event.revision - b.event.revision);
  if (entries.length && !verifyReleaseHistory(entries)) return fail("HISTORY_CORRUPT");
  return { resourceId, entries, tip: entries.at(-1) };
}
async function append(tx: Tx, resourceId: string, entry: ReleaseEntry) {
  const e = entry.event;
  await tx.auditEvent.create({ data: {
    id: releaseHash([resourceId, e.revision]), organizationId: e.organizationId,
    actorType: "USER", actorUserId: e.actorId, action: "RELEASE_" + e.operation,
    resourceType, resourceId, occurredAt: new Date(e.at),
    metadata: entry as unknown as Prisma.InputJsonValue,
  } });
}
function checkReplay(entries: ReleaseEntry[], actor: IncidentActor, commandId: string, digest: string) {
  const previous = entries.find(row => row.event.commandId === commandId);
  if (previous && (previous.event.actorId !== actor.userId || previous.event.requestDigest !== digest))
    return fail("REPLAY_CONFLICT");
  return previous;
}
async function detail(tx: Tx, actor: IncidentActor, member: ReleaseMember, entry: ReleaseEntry, scope: ReleaseScope) {
  const s = entry.snapshot;
  const requester = await membership(tx, actor.organizationId, s.requesterId);
  const reviewer = await membership(tx, actor.organizationId, s.review?.actorId ?? null);
  return { snapshot: s, event: entry.event, currentScope: scope,
    availability: describeRelease(s, scope, member, requester, reviewer, new Date().toISOString()),
    providerWritesAuthorized: false as const, managedRecoveryVerified: false as const };
}
export async function previewIncidentRelease(actor: IncidentActor, incidentId: string, selection: ReleaseSelection) {
  return db.$transaction(async tx => {
    await authorize(tx, actor, incidentId, false);
    await requireIncidentAccess(tx, actor, incidentId, "RELEASE_DETAIL");
    const { scope } = await resolveSource(tx, actor, incidentId, selection);
    return { scope, scopeDigest: releaseHash(scope), blockers: releaseBlockers(scope),
      internalAcceptanceOnly: true as const, providerWritesAuthorized: false as const };
  }, { isolationLevel: "Serializable" });
}
export async function requestIncidentRelease(actor: IncidentActor, input: {
  incidentId: string; releaseId: string; commandId: string; scopeDigest: string;
  selection: ReleaseSelection; reason: string; lifetimeMinutes: number;
}) {
  if (!releaseId(input.commandId) || !releaseSha(input.scopeDigest)) return fail("REQUEST_INVALID");
  const requestDigest = releaseHash(input);
  return db.$transaction(async tx => {
    const member = await authorize(tx, actor, input.incidentId, true);
    await requireIncidentAccess(tx, actor, input.incidentId, "RELEASE_MUTATION");
    const history = await load(tx, actor, input.incidentId, input.releaseId);
    const previous = checkReplay(history.entries, actor, input.commandId, requestDigest);
    const { scope } = await resolveSource(tx, actor, input.incidentId, input.selection);
    if (previous && history.tip) return { ...await detail(tx, actor, member, history.tip, scope), replayed: true };
    if (history.tip) return fail("ALREADY_EXISTS_CONFLICT");
    if (releaseHash(scope) !== input.scopeDigest) return fail("SOURCE_DRIFT_CONFLICT");
    const existing = await tx.auditEvent.count({ where: { organizationId: actor.organizationId,
      resourceType, action: "RELEASE_REQUEST", metadata: { path: ["snapshot", "scope", "incidentId"], equals: input.incidentId } } });
    if (existing >= 200) return fail("INCIDENT_QUOTA_EXCEEDED");
    const created = createRelease({ id: input.releaseId, commandId: input.commandId, scope, member,
      reason: input.reason, lifetimeMinutes: input.lifetimeMinutes, at: new Date().toISOString(), requestDigest });
    await append(tx, history.resourceId, created);
    return { ...await detail(tx, actor, member, created, scope), replayed: false };
  }, { isolationLevel: "Serializable" });
}
export async function mutateIncidentRelease(actor: IncidentActor, input: {
  incidentId: string; releaseId: string; commandId: string;
  expectedRevision: number; command: ReleaseCommand;
}) {
  if (!releaseId(input.commandId)) return fail("COMMAND_INVALID");
  const requestDigest = releaseHash(input);
  return db.$transaction(async tx => {
    const member = await authorize(tx, actor, input.incidentId, true);
    await requireIncidentAccess(tx, actor, input.incidentId, "RELEASE_MUTATION");
    const history = await load(tx, actor, input.incidentId, input.releaseId);
    if (!history.tip) return fail("NOT_FOUND");
    const s = history.tip.snapshot;
    const previous = checkReplay(history.entries, actor, input.commandId, requestDigest);
    const { scope, material } = input.command.kind === "REVOKE" ?
      { scope: s.scope, material: null } : await resolveSource(tx, actor, input.incidentId, releaseSelection(s.scope.source));
    // Never re-emit a protected artifact on a retry. A lost download requires
    // a new approval and produces a separate auditable release.
    if (previous) return { ...await detail(tx, actor, member, history.tip, scope),
      artifact: null, replayed: true };
    const requester = await membership(tx, actor.organizationId, s.requesterId);
    const reviewer = await membership(tx, actor.organizationId, s.review?.actorId ?? null);
    const result = transitionRelease(history.tip, { member, currentRequester: requester,
      currentReviewer: reviewer, currentScope: scope, command: input.command,
      expectedRevision: input.expectedRevision, commandId: input.commandId,
      at: new Date().toISOString(), requestDigest });
    let artifact: ReturnType<typeof exportIncidentDossier> | null = null;
    if (input.command.kind === "CONSUME" && scope.source.kind === "DOSSIER_EXPORT") {
      if (!material || !scope.source.historyValid) return fail("SOURCE_BLOCKED");
      artifact = exportIncidentDossier(material.snapshot, material.events, scope.source.format);
    }
    await append(tx, history.resourceId, result);
    return { ...await detail(tx, actor, member, result, scope), artifact, replayed: false };
  }, { isolationLevel: "Serializable" });
}
export async function readIncidentRelease(actor: IncidentActor, incidentId: string, id: string) {
  return db.$transaction(async tx => {
    const member = await authorize(tx, actor, incidentId, false);
    await requireIncidentAccess(tx, actor, incidentId, "RELEASE_DETAIL");
    const history = await load(tx, actor, incidentId, id);
    if (!history.tip) return fail("NOT_FOUND");
    const { scope } = await resolveSource(tx, actor, incidentId, releaseSelection(history.tip.snapshot.scope.source));
    return { ...await detail(tx, actor, member, history.tip, scope), events: history.entries.map(e => e.event) };
  }, { isolationLevel: "Serializable" });
}
export async function listIncidentReleases(actor: IncidentActor, incidentId: string, offset = 0, limit = 20) {
  if (!Number.isSafeInteger(offset) || offset < 0 || offset > 10000 ||
      !Number.isSafeInteger(limit) || limit < 1 || limit > RELEASE_MAX_PAGE_SIZE) return fail("PAGE_INVALID");
  return db.$transaction(async tx => {
    const member = await authorize(tx, actor, incidentId, false);
    await requireIncidentAccess(tx, actor, incidentId, "RELEASE_INDEX");
    await incidentSource(tx, actor, incidentId);
    const roots = await tx.auditEvent.findMany({
      where: { organizationId: actor.organizationId, resourceType, action: "RELEASE_REQUEST",
        metadata: { path: ["snapshot", "scope", "incidentId"], equals: incidentId } },
      skip: offset, take: limit + 1, orderBy: [{ occurredAt: "desc" }, { id: "desc" }],
      select: { metadata: true, resourceId: true },
    });
    const releases = [];
    for (const row of roots.slice(0, limit)) {
      const root = row.metadata as unknown as ReleaseEntry;
      if (!root?.snapshot || !releaseId(root.snapshot.id) ||
          row.resourceId !== resource(actor.organizationId, incidentId, root.snapshot.id)) return fail("HISTORY_CORRUPT");
      const history = await load(tx, actor, incidentId, root.snapshot.id);
      if (!history.tip || history.entries[0]?.event.digest !== root.event?.digest) return fail("HISTORY_CORRUPT");
      const s = history.tip.snapshot;
      // This index is deliberately a historical index; each detail/preview
      // recomputes current source and current memberships before mutation.
      releases.push({ id: s.id, kind: s.scope.source.kind, state: s.state, revision: s.revision,
        requestedAt: s.requestedAt, updatedAt: s.updatedAt, expiresAt: s.expiresAt,
        requestedByCurrentUser: s.requesterId === member.userId, scopeDigest: s.scopeDigest,
        sourceRevalidated: false as const });
    }
    return { schema: "cyberpilot.incident.release.index.v1" as const, incidentId, releases,
      offset, nextOffset: roots.length > limit ? offset + limit : null, providerWritesAuthorized: false as const };
  }, { isolationLevel: "Serializable" });
}
