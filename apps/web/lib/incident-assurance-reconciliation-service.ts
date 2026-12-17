import { db, type Prisma } from "@cyberpilot/database";
import type { IncidentActor } from "./incident-case-service";
import { readCoordinationInventoryForReconciliation } from "./incident-coordination-persistence-service";
import { readAssuranceReceiptForRelease, type AssuranceImportReceipt } from "./incident-assurance-import-service";
import { captureCurrentCustodyInventory, reconcileCustodyInventory } from "./incident-assurance-reconciliation-domain";

export async function reconcileAssuranceReceiptInTransaction(tx: Prisma.TransactionClient,
  actor: IncidentActor, incidentId: string, receipt: AssuranceImportReceipt) {
  const entries = await readCoordinationInventoryForReconciliation(tx, actor, incidentId);
  const current = captureCurrentCustodyInventory(actor.organizationId, incidentId, entries);
  return reconcileCustodyInventory(receipt.inventory ?? null, current);
}
export async function readAssuranceReconciliation(actor: IncidentActor, incidentId: string, attemptId: string) {
  return db.$transaction(async tx => {
    const { receipt, trustCurrent } = await readAssuranceReceiptForRelease(tx, actor, incidentId, attemptId);
    const reconciliation = await reconcileAssuranceReceiptInTransaction(tx, actor, incidentId, receipt);
    const incident = await tx.guidedIncidentCase.findFirst({ where: {
      id: incidentId, organizationId: actor.organizationId,
    }, select: { revision: true, snapshotDigest: true } });
    if (!incident) throw Error("ASSURANCE_RECONCILIATION_INCIDENT_NOT_FOUND");
    const incidentMatches = incident.revision === receipt.sourceIncidentRevision &&
      incident.snapshotDigest === receipt.sourceIncidentDigest && incident.revision === receipt.incidentRevision;
    return { reconciliation, attemptId, receiptDigest: receipt.digest, receiptStatus: receipt.result.status,
      signatureStatus: receipt.attestation?.status ?? "UNSIGNED", trustCurrent, incidentMatches,
      currentIncidentRevision: incident.revision, importedIncidentRevision: receipt.sourceIncidentRevision ?? null,
      internalReviewEligible: reconciliation.status === "MATCH" && incidentMatches && trustCurrent &&
        receipt.result.status !== "REJECTED" && !["INVALID", "UNTRUSTED"].includes(receipt.attestation?.status ?? "UNSIGNED"),
      providerEffectsVerified: false as const };
  }, { isolationLevel: "Serializable" });
}
