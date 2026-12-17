import { db, type Prisma } from "@cyberpilot/database";
import { buildRecoveryReadiness } from "./incident-recovery-readiness-domain";
import { requireIncidentAccess } from "./incident-access-service";
import type { IncidentActor } from "./incident-case-service";
import {
  createRecoveryDrill, applyRecoveryCommand, verifyRecoveryHistory,
  measureRecovery, exportRecoveryDrill, recoveryDigest, validateRecoveryDrill,
  type RecoveryDrill, type RecoveryEvent, type RecoveryAction,
  type RecoveryObjective, type RecoveryEnvironment,
} from "./incident-recovery-drill-domain";

const resourceType = "INCIDENT_RECOVERY_DRILL_V1";
const id = (v: unknown): v is string => typeof v === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
const fail = (code: string): never => { throw Error(code); };
const MAX_EVENTS = 1000;
type StoredEntry = {
  schema: "cyberpilot.recovery.persistence.v1";
  snapshot: RecoveryDrill;
  event: RecoveryEvent;
  requestDigest: string;
  digest: string;
};
async function authorize(tx: Prisma.TransactionClient, actor: IncidentActor,
  incidentId: string, write: boolean) {
  if (![actor.organizationId, actor.userId, incidentId].every(id))
    fail("RECOVERY_SCOPE_INVALID");
  const membership = await tx.membership.findFirst({
    where: { organizationId: actor.organizationId, userId: actor.userId },
    select: { role: true },
  });
  if (!membership || membership.role !== actor.role ||
      !["OWNER", "ADMIN", "AUDITOR"].includes(membership.role) ||
      (write && membership.role === "AUDITOR"))
    fail("RECOVERY_ROLE_DENIED");
  const incident = await tx.guidedIncidentCase.findFirst({
    where: { organizationId: actor.organizationId, id: incidentId },
    select: { id: true },
  });
  if (!incident) fail("RECOVERY_INCIDENT_NOT_FOUND");
}
function resource(actor: IncidentActor, incidentId: string, drillId: string) {
  if (!id(drillId)) fail("RECOVERY_RECORD_INVALID");
  return recoveryDigest([resourceType, actor.organizationId, incidentId, drillId]);
}
function unpack(value: unknown): StoredEntry {
  if (!value || typeof value !== "object" || Array.isArray(value))
    return fail("RECOVERY_HISTORY_CORRUPT");
  const entry = value as StoredEntry;
  if (entry.schema !== "cyberpilot.recovery.persistence.v1" ||
      !entry.snapshot || !entry.event ||
      !/^[a-f0-9]{64}$/.test(entry.requestDigest) ||
      entry.digest !== recoveryDigest({ ...entry, digest: undefined }))
    fail("RECOVERY_HISTORY_CORRUPT");
  return entry;
}
async function load(tx: Prisma.TransactionClient, actor: IncidentActor,
  incidentId: string, drillId: string) {
  const resourceId = resource(actor, incidentId, drillId);
  const rows = await tx.auditEvent.findMany({
    where: { organizationId: actor.organizationId, resourceType, resourceId },
    take: MAX_EVENTS + 1, select: {
      metadata: true, actorUserId: true, action: true, occurredAt: true,
    },
  });
  if (rows.length > MAX_EVENTS) fail("RECOVERY_HISTORY_LIMIT");
  const entries = rows.map(row => {
    const entry = unpack(row.metadata);
    const { snapshot, event } = entry;
    if (snapshot.organizationId !== actor.organizationId ||
        snapshot.incidentId !== incidentId || snapshot.id !== drillId ||
        event.actorId !== row.actorUserId ||
        row.action !== "RECOVERY_" + event.action ||
        row.occurredAt.toISOString() !== event.at ||
        snapshot.revision !== event.revision || snapshot.updatedAt !== event.at ||
        validateRecoveryDrill(snapshot).length !== 0 ||
        event.afterDigest !== recoveryDigest(snapshot))
      fail("RECOVERY_HISTORY_CORRUPT");
    return entry;
  }).sort((a, b) => a.event.revision - b.event.revision);
  for (const [index, entry] of entries.entries()) {
    const { snapshot, event } = entry;
    if (index === 0) {
      const root = createRecoveryDrill({
        id: snapshot.id, organizationId: snapshot.organizationId,
        incidentId: snapshot.incidentId, commandId: event.commandId,
        operatorId: event.actorId, at: event.at,
        objective: snapshot.objective, environment: snapshot.environment,
      });
      if (recoveryDigest(root.snapshot) !== recoveryDigest(snapshot) ||
          root.event.digest !== event.digest) fail("RECOVERY_HISTORY_CORRUPT");
      continue;
    }
    const previous = entries[index - 1]!;
    let action: RecoveryAction;
    switch (event.action) {
      case "START":
        if (!snapshot.disruptionAt || !snapshot.startEvidence)
          return fail("RECOVERY_HISTORY_CORRUPT");
        action = { kind: "START", backupAt: snapshot.backupAt,
          disruptionAt: snapshot.disruptionAt, backupEvidence: snapshot.backupEvidence,
          startEvidence: snapshot.startEvidence };
        break;
      case "COMPLETE":
        if (!snapshot.completionEvidence) return fail("RECOVERY_HISTORY_CORRUPT");
        action = { kind: "COMPLETE", completionEvidence: snapshot.completionEvidence };
        break;
      case "REVIEW":
        if (!snapshot.review) return fail("RECOVERY_HISTORY_CORRUPT");
        action = { kind: "REVIEW", decision: snapshot.review.decision,
          note: snapshot.review.note, expectedObservationDigest: snapshot.review.observationDigest };
        break;
      case "ABORT":
        if (!snapshot.abortReason) return fail("RECOVERY_HISTORY_CORRUPT");
        action = { kind: "ABORT", reason: snapshot.abortReason };
        break;
      default: return fail("RECOVERY_HISTORY_CORRUPT");
    }
    // Historical membership is not reinterpreted as current authorization.
    // Replay proves transition consistency; writes separately check current roles.
    const replayed = applyRecoveryCommand(previous.snapshot, {
      commandId: event.commandId, expectedRevision: previous.snapshot.revision,
      organizationId: actor.organizationId, incidentId, actorId: event.actorId,
      role: "ADMIN", at: event.at, action,
    }, previous.event.digest);
    if (recoveryDigest(replayed.snapshot) !== recoveryDigest(snapshot) ||
        replayed.event.digest !== event.digest)
      fail("RECOVERY_HISTORY_CORRUPT");
  }
  const tip = entries.at(-1);
  if (tip && verifyRecoveryHistory(tip.snapshot, entries.map(e => e.event)).length)
    fail("RECOVERY_HISTORY_CORRUPT");
  return { entries, tip, resourceId };
}
async function append(tx: Prisma.TransactionClient, actor: IncidentActor,
  resourceId: string, snapshot: RecoveryDrill, event: RecoveryEvent,
  requestDigest: string) {
  const base = {
    schema: "cyberpilot.recovery.persistence.v1" as const,
    snapshot, event, requestDigest,
  };
  const entry = { ...base, digest: recoveryDigest(base) };
  await tx.auditEvent.create({ data: {
    id: recoveryDigest([resourceId, event.revision]),
    organizationId: actor.organizationId, actorType: "USER",
    actorUserId: actor.userId, resourceType, resourceId,
    action: "RECOVERY_" + event.action,
    occurredAt: new Date(event.at),
    metadata: entry as unknown as Prisma.InputJsonValue,
  } });
  return entry;
}
function replay(entries: StoredEntry[], commandId: string,
  actor: IncidentActor, requestDigest: string) {
  const old = entries.find(e => e.event.commandId === commandId);
  if (old && (old.event.actorId !== actor.userId || old.requestDigest !== requestDigest))
    fail("RECOVERY_REPLAY_CONFLICT");
  return old;
}
function response(entry: StoredEntry, replayed: boolean) {
  return { snapshot: entry.snapshot, event: entry.event,
    metrics: measureRecovery(entry.snapshot), replayed,
    managedRecoveryVerified: false as const };
}
export async function createPersistedRecoveryDrill(actor: IncidentActor, input: {
  incidentId: string; drillId: string; commandId: string;
  objective: RecoveryObjective; environment: RecoveryEnvironment;
}) {
  if (!id(input.commandId)) fail("RECOVERY_COMMAND_INVALID");
  const requestDigest = recoveryDigest(input);
  return db.$transaction(async tx => {
    await authorize(tx, actor, input.incidentId, true);
    await requireIncidentAccess(tx, actor, input.incidentId, "RECOVERY_MUTATION");
    const history = await load(tx, actor, input.incidentId, input.drillId);
    const previous = replay(history.entries, input.commandId, actor, requestDigest);
    if (previous) return response(previous, true);
    if (history.tip) fail("RECOVERY_ALREADY_EXISTS_CONFLICT");
    const created = createRecoveryDrill({
      id: input.drillId, organizationId: actor.organizationId,
      incidentId: input.incidentId, commandId: input.commandId,
      operatorId: actor.userId, at: new Date().toISOString(),
      objective: input.objective, environment: input.environment,
    });
    return response(await append(tx, actor, history.resourceId,
      created.snapshot, created.event, requestDigest), false);
  }, { isolationLevel: "Serializable" });
}
export async function mutatePersistedRecoveryDrill(actor: IncidentActor, input: {
  incidentId: string; drillId: string; commandId: string;
  expectedRevision: number; action: RecoveryAction;
}) {
  if (!id(input.commandId)) fail("RECOVERY_COMMAND_INVALID");
  const requestDigest = recoveryDigest(input);
  return db.$transaction(async tx => {
    await authorize(tx, actor, input.incidentId, true);
    await requireIncidentAccess(tx, actor, input.incidentId, "RECOVERY_MUTATION");
    const history = await load(tx, actor, input.incidentId, input.drillId);
    const previous = replay(history.entries, input.commandId, actor, requestDigest);
    if (previous) return response(previous, true);
    if (!history.tip) return fail("RECOVERY_RECORD_NOT_FOUND");
    const next = applyRecoveryCommand(history.tip.snapshot, {
      commandId: input.commandId, expectedRevision: input.expectedRevision,
      organizationId: actor.organizationId, incidentId: input.incidentId,
      actorId: actor.userId, role: actor.role as "OWNER" | "ADMIN",
      at: new Date().toISOString(), action: input.action,
    }, history.tip.event.digest);
    return response(await append(tx, actor, history.resourceId,
      next.snapshot, next.event, requestDigest), false);
  }, { isolationLevel: "Serializable" });
}
export async function readPersistedRecoveryDrill(actor: IncidentActor,
  incidentId: string, drillId: string) {
  return db.$transaction(async tx => {
    await requireIncidentAccess(tx, actor, incidentId, "RECOVERY_DETAIL");
    return readRecoveryForRelease(tx, actor, incidentId, drillId);
  },
    { isolationLevel: "Serializable" });
}
export async function readRecoveryForRelease(tx: Prisma.TransactionClient, actor: IncidentActor,
  incidentId: string, drillId: string) {
  await authorize(tx, actor, incidentId, false);
  const history = await load(tx, actor, incidentId, drillId);
  if (!history.tip) return fail("RECOVERY_RECORD_NOT_FOUND");
  return exportRecoveryDrill(history.tip.snapshot, history.entries.map(e => e.event));
}


/** Discover drill IDs by incident without exposing other tenant records or
 * presenting a root row as the current state. Each returned tip is replayed. */
export async function listPersistedRecoveryDrills(actor: IncidentActor,
  incidentId: string, offset = 0, limit = 20) {
  if (!Number.isSafeInteger(offset) || offset < 0 || offset > 10000 ||
      !Number.isSafeInteger(limit) || limit < 1 || limit > 25)
    fail("RECOVERY_PAGING_INVALID");
  return db.$transaction(async tx => {
    await requireIncidentAccess(tx, actor, incidentId, "RECOVERY_DETAIL");
    const roots = await tx.auditEvent.findMany({
      where: { organizationId: actor.organizationId, resourceType,
        action: "RECOVERY_CREATE", metadata: { path: ["snapshot", "incidentId"], equals: incidentId } },
      orderBy: [{ occurredAt: "desc" }, { id: "desc" }],
      skip: offset, take: limit + 1,
      select: { id: true, resourceId: true, metadata: true, occurredAt: true, actorUserId: true },
    });
    const drills = [];
    const seen = new Set<string>();
    for (const row of roots.slice(0, limit)) {
      const root = unpack(row.metadata);
      const drillId = root.snapshot.id;
      const resourceId = resource(actor, incidentId, drillId);
      if (root.snapshot.organizationId !== actor.organizationId ||
          root.snapshot.incidentId !== incidentId || root.event.action !== "CREATE" ||
          root.event.revision !== 1 || root.snapshot.revision !== 1 ||
          row.resourceId !== resourceId || row.actorUserId !== root.event.actorId ||
          row.occurredAt.toISOString() !== root.event.at || seen.has(drillId))
        fail("RECOVERY_HISTORY_CORRUPT");
      seen.add(drillId);
      const history = await load(tx, actor, incidentId, drillId);
      if (!history.tip || history.entries[0]?.digest !== root.digest)
        return fail("RECOVERY_HISTORY_CORRUPT");
      const detail = exportRecoveryDrill(history.tip.snapshot, history.entries.map(entry => entry.event));
      const snapshot = detail.snapshot;
      drills.push({ id: snapshot.id, state: snapshot.state, revision: snapshot.revision,
        environment: snapshot.environment, objective: snapshot.objective,
        operatorId: snapshot.operatorId, createdAt: snapshot.createdAt, updatedAt: snapshot.updatedAt,
        metrics: detail.metrics, digest: detail.digest });
    }
    return { schema: "cyberpilot.incident.recovery.index.v1" as const,
      incidentId, offset, limit, nextOffset: roots.length > limit ? offset + limit : null,
      drills, managedRecoveryVerified: false as const, providerWrites: 0 as const };
  }, { isolationLevel: "Serializable" });
}

/** Bounded incident-level readiness, read in one serializable transaction.
 * A partially read inventory never becomes a complete readiness claim. */
export async function readRecoveryReadiness(actor: IncidentActor, incidentId: string) {
  return db.$transaction(async tx => {
    await requireIncidentAccess(tx, actor, incidentId, "RECOVERY_SUMMARY");
    const roots = await tx.auditEvent.findMany({
      where: { organizationId: actor.organizationId, resourceType, action: "RECOVERY_CREATE",
        metadata: { path: ["snapshot", "incidentId"], equals: incidentId } },
      take: 51, orderBy: [{ occurredAt: "desc" }, { id: "desc" }],
      select: { metadata: true, resourceId: true },
    });
    const seen = new Set<string>();
    const entries = [];
    // Inventory is deliberately bounded to 50 roots, 1000 events per history.
    for (const row of roots.slice(0, 50)) {
      const root = unpack(row.metadata);
      const drillId = root.snapshot.id;
      if (root.snapshot.organizationId !== actor.organizationId ||
          root.snapshot.incidentId !== incidentId || root.event.action !== "CREATE" ||
          row.resourceId !== resource(actor, incidentId, drillId) || seen.has(drillId)) return fail("RECOVERY_HISTORY_CORRUPT");
      seen.add(drillId);
      const history = await load(tx, actor, incidentId, drillId);
      if (!history.tip || history.entries[0]?.digest !== root.digest) return fail("RECOVERY_HISTORY_CORRUPT");
      const detail = exportRecoveryDrill(history.tip.snapshot, history.entries.map(entry => entry.event));
      entries.push({ snapshot: detail.snapshot, evidenceDigest: detail.digest });
    }
    const reviewers = [...new Set(entries.flatMap(row => row.snapshot.review ? [row.snapshot.review.reviewerId] : []))];
    const members = await tx.membership.findMany({ where: { organizationId: actor.organizationId,
      userId: { in: reviewers }, role: { in: ["OWNER", "ADMIN"] } }, select: { userId: true } });
    const active = new Set(members.map(m => m.userId));
    return buildRecoveryReadiness({ organizationId: actor.organizationId, incidentId,
      asOf: new Date().toISOString(), truncated: roots.length > 50,
      rows: entries.map(row => ({ ...row,
        reviewerActive: row.snapshot.review !== null && active.has(row.snapshot.review.reviewerId) })) });
  }, { isolationLevel: "Serializable", timeout: 15000 });
}
