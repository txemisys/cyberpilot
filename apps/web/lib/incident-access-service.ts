import { db, type Prisma } from "@cyberpilot/database";
import { incidentDigest, validateIncidentSnapshot, type IncidentSnapshot } from "./incident-case-domain";
import { evaluateAccess, describeAccessMatrix, type AccessActor, type AccessOperation } from "./incident-access-matrix";
import { projectIncidentSummary } from "./incident-read-projection";

const id = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
export async function resolveIncidentAccess(tx: Prisma.TransactionClient, actor: AccessActor,
  incidentId: string, operation: AccessOperation) {
  if (!id(incidentId) || !id(actor.organizationId) || !id(actor.userId))
    throw Error("INCIDENT_ACCESS_SCOPE_DENIED");
  const member = await tx.membership.findFirst({ where: { organizationId: actor.organizationId, userId: actor.userId },
    select: { organizationId: true, userId: true, role: true } });
  if (!member || member.role !== actor.role) throw Error("INCIDENT_ACCESS_MEMBERSHIP_DENIED");
  const row = await tx.guidedIncidentCase.findFirst({ where: { organizationId: actor.organizationId, id: incidentId } });
  if (!row) throw Error("INCIDENT_ACCESS_NOT_FOUND");
  const snapshot = row.snapshot as unknown as IncidentSnapshot;
  if (validateIncidentSnapshot(snapshot).length || snapshot.id !== row.id || snapshot.organizationId !== row.organizationId ||
      snapshot.revision !== row.revision || snapshot.status !== row.status || incidentDigest(snapshot) !== row.snapshotDigest)
    throw Error("INCIDENT_ACCESS_SNAPSHOT_CORRUPT");
  const checkedAt = new Date().toISOString();
  const decision = evaluateAccess({ snapshot, actor, member, operation, checkedAt });
  return { snapshot, member, checkedAt, decision };
}
export async function requireIncidentAccess(tx: Prisma.TransactionClient, actor: AccessActor,
  incidentId: string, operation: AccessOperation) {
  const result = await resolveIncidentAccess(tx, actor, incidentId, operation);
  if (!result.decision.allowed) throw Error(result.decision.code);
  return result;
}
export async function readIncidentAccessReview(actor: AccessActor, incidentId: string) {
  return db.$transaction(async tx => {
    const context = await requireIncidentAccess(tx, actor, incidentId, "ACCESS_REVIEW");
    return { schema: "cyberpilot.incident.access.review.v1" as const,
      incident: projectIncidentSummary(context.snapshot),
      role: context.member.role, checkedAt: context.checkedAt,
      capabilities: describeAccessMatrix({ snapshot: context.snapshot, actor, member: context.member, checkedAt: context.checkedAt }),
      providerWritesAuthorized: false as const, internalPolicyOnly: true as const };
  }, { isolationLevel: "Serializable" });
}
