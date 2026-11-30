import { db } from "@cyberpilot/database";
import type { IncidentActor } from "./incident-case-service";
import {
  authorizeCoordination, checkIncidentMembership, readCoordination,
} from "./incident-coordination-persistence-service";
import {
  defaultOperationsPolicy, validateOperationsPolicy,
  buildOperationsCommandCenter, operationsWorkQueue,
  operationsRoleLoad, operationsActivityFeed, exportOperationsCSV,
  operationsDigest, type OperationsKind,
  type OperationsPolicy,
} from "./incident-operations-center-domain";
import type { CoordinationEnvelope } from
  "./incident-coordination-ledger-domain";
const fail = (code: string): never => { throw Error(code); };
const ident = (x: unknown): x is string => typeof x === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(x);
const allowed: OperationsKind[] = [
  "INVESTIGATION", "CORRELATION", "SHIFT", "VERIFICATION",
];

/**
 * Every source is re-read by the audited, tenant-scoped ledger adapter.
 * An unverified record is never simply omitted from the command center.
 */
export async function readIncidentOperationsCenter(
  actor: IncidentActor, incidentId: string,
  policy: OperationsPolicy = defaultOperationsPolicy(),
) {
  await authorizeCoordination(actor);
  if (!ident(incidentId) || validateOperationsPolicy(policy).length)
    fail("OPERATIONS_QUERY_INVALID");
  const incident = await checkIncidentMembership(actor, incidentId);
  const rows = await db.incidentCoordinationRecord.findMany({
    where: {
      organizationId: actor.organizationId, incidentId,
      kind: { in: policy.includedKinds },
    },
    select: { id: true, kind: true, revision: true,
      snapshotDigest: true, updatedAt: true },
    orderBy: [{ updatedAt: "desc" }, { id: "asc" }],
    take: policy.maxRecords + 1,
  });
  if (rows.length > policy.maxRecords)
    fail("OPERATIONS_SOURCE_INVENTORY_EXCEEDS_LIMIT");
  const records: CoordinationEnvelope<unknown>[] = [];
  for (const row of rows) {
    if (!allowed.includes(row.kind as OperationsKind))
      fail("OPERATIONS_UNKNOWN_STORED_KIND");
    const read = await readCoordination<unknown>(
      actor, row.id, row.kind as OperationsKind);
    if (read.snapshot.organizationId !== actor.organizationId ||
        read.snapshot.incidentId !== incidentId ||
        read.snapshot.revision !== row.revision ||
        read.snapshot.kind !== row.kind)
      fail("OPERATIONS_SOURCE_SNAPSHOT_CHANGED");
    records.push(read.snapshot);
  }
  // Optimistically check the parent incident both before and after source
  // evaluation. We do not claim atomic cross-ledger snapshot isolation.
  const latest = await checkIncidentMembership(actor, incidentId);
  if (latest!.revision !== incident!.revision ||
      latest!.snapshotDigest !== incident!.snapshotDigest)
    fail("OPERATIONS_INCIDENT_CHANGED_DURING_READ");
  const center = buildOperationsCommandCenter({
    organizationId: actor.organizationId, incidentId,
    incidentRevision: latest!.revision,
    incidentDigest: latest!.snapshotDigest,
    recordedAt: new Date().toISOString(),
    records, inventoryComplete: true,
  }, policy);
  const activity = operationsActivityFeed(center);
  const roleLoad = operationsRoleLoad(center);
  const reviewQueue = operationsWorkQueue(center, {
    onlyReview: true, limit: 100,
  });
  return {
    center, activity, roleLoad, reviewQueue,
    readOnly: true as const,
    directProviderVerified: false as const,
    providerWrites: 0 as const,
    sourceLedgerCount: records.length,
    sourceSnapshotDigest: operationsDigest(
      records.map(r => [r.id, r.revision, r.updatedAt])),
  };
}
export async function exportIncidentOperationsCenter(
  actor: IncidentActor, incidentId: string,
  format: "json" | "csv" = "json",
) {
  const result = await readIncidentOperationsCenter(actor, incidentId);
  return {
    content: format === "csv" ?
      exportOperationsCSV(result.center) :
      JSON.stringify(result, null, 2),
    mime: format === "csv" ? "text/csv; charset=utf-8" :
      "application/json; charset=utf-8",
    digest: result.center.digest,
    providerActions: 0 as const,
  };
}
