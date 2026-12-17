import { db, type Prisma } from "@cyberpilot/database";
import type { IncidentActor } from "./incident-case-service";
import { readCoordinationInventoryForReconciliation } from "./incident-coordination-persistence-service";
import { requireIncidentAccess } from "./incident-access-service";
import { incidentDigest } from "./incident-case-domain";
import type { AccessOperation } from "./incident-access-matrix";
import {
  defaultOperationsPolicy, validateOperationsPolicy,
  buildOperationsCommandCenter, operationsWorkQueue,
  operationsRoleLoad, operationsActivityFeed, exportOperationsCSV,
  operationsDigest,
  type OperationsPolicy,
} from "./incident-operations-center-domain";

const fail = (code: string): never => { throw Error(code); };
const ident = (x: unknown): x is string => typeof x === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(x);


/**
 * Every source is re-read by the audited, tenant-scoped ledger adapter.
 * An unverified record is never simply omitted from the command center.
 */
export async function readOperationsSourceInTransaction(
  tx: Prisma.TransactionClient, actor: IncidentActor, incidentId: string,
  operation: AccessOperation, policy: OperationsPolicy = defaultOperationsPolicy(),
) {
  if (!ident(incidentId) || validateOperationsPolicy(policy).length)
    return fail("OPERATIONS_QUERY_INVALID");
  const { snapshot: incident, checkedAt } = await requireIncidentAccess(tx, actor, incidentId, operation);
  const inventory = await readCoordinationInventoryForReconciliation(tx, actor, incidentId);
  const records = inventory.filter(entry => policy.includedKinds.includes(entry.snapshot.kind)).map(entry => entry.snapshot);
  if (records.length > policy.maxRecords) return fail("OPERATIONS_SOURCE_INVENTORY_EXCEEDS_LIMIT");
  const center = buildOperationsCommandCenter({
    organizationId: actor.organizationId, incidentId,
    incidentRevision: incident.revision,
    incidentDigest: incidentDigest(incident),
    recordedAt: checkedAt,
    records, inventoryComplete: true,
  }, policy);
  const activity = operationsActivityFeed(center);
  const roleLoad = operationsRoleLoad(center);
  const reviewQueue = operationsWorkQueue(center, {
    onlyReview: true, limit: 100,
  });
  return { inventory, result: {
    center, activity, roleLoad, reviewQueue,
    readOnly: true as const,
    directProviderVerified: false as const,
    providerWrites: 0 as const,
    sourceLedgerCount: records.length,
    sourceSnapshotDigest: operationsDigest(
      records.map(r => [r.id, r.revision, r.updatedAt])),
  } };
}
export async function readIncidentOperationsCenter(actor: IncidentActor, incidentId: string,
  policy: OperationsPolicy = defaultOperationsPolicy()) {
  return db.$transaction(async tx => (await readOperationsSourceInTransaction(tx, actor, incidentId,
    "OPERATIONS_DETAIL", policy)).result, { isolationLevel: "Serializable" });
}
export async function readIncidentOperationsSummary(actor: IncidentActor, incidentId: string) {
  return db.$transaction(async tx => {
    const { result } = await readOperationsSourceInTransaction(tx, actor, incidentId, "OPERATIONS_SUMMARY");
    const { center } = result;
    return { schema: "cyberpilot.incident.operations.summary.v1" as const, incidentId,
      incidentRevision: center.incidentRevision, generatedAt: center.generatedAt, health: center.health,
      summary: center.summary, inventoryComplete: center.inventoryComplete,
      workTruncated: center.workTruncated, warningsTruncated: center.warningsTruncated,
      providerWrites: 0 as const, independentProviderVerification: false as const };
  }, { isolationLevel: "Serializable" });
}
export async function exportIncidentOperationsCenter(actor: IncidentActor, incidentId: string,
  format: "json" | "csv" = "json") {
  return db.$transaction(async tx => {
    const { result } = await readOperationsSourceInTransaction(tx, actor, incidentId, "OPERATIONS_EXPORT");
    return { content: format === "csv" ? exportOperationsCSV(result.center) : JSON.stringify(result, null, 2),
      mime: format === "csv" ? "text/csv; charset=utf-8" : "application/json; charset=utf-8",
      digest: result.center.digest, providerActions: 0 as const };
  }, { isolationLevel: "Serializable" });
}
