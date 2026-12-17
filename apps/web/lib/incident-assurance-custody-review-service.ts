import { db } from "@cyberpilot/database";
import type { IncidentActor } from "./incident-case-service";
import { requireIncidentAccess } from "./incident-access-service";
import { incidentDigest } from "./incident-case-domain";
import { readCustodyReceiptsInTransaction } from "./incident-assurance-import-service";
import { readCoordinationInventoryForReconciliation } from "./incident-coordination-persistence-service";
import { captureCurrentCustodyInventory } from "./incident-assurance-reconciliation-domain";
import { buildCustodyReview } from "./incident-assurance-custody-review-domain";
export async function readCustodyReview(actor: IncidentActor, incidentId: string) {
  return db.$transaction(async tx => {
    const { snapshot, checkedAt } = await requireIncidentAccess(tx, actor, incidentId, "ASSURANCE_RECEIPTS");
    const { receipts, truncated } = await readCustodyReceiptsInTransaction(tx, actor, incidentId, checkedAt);
    const inventory = await readCoordinationInventoryForReconciliation(tx, actor, incidentId);
    return buildCustodyReview({ incidentRevision: snapshot.revision, incidentDigest: incidentDigest(snapshot),
      checkedAt, current: captureCurrentCustodyInventory(actor.organizationId, incidentId, inventory), receipts, truncated });
  }, { isolationLevel: "Serializable", timeout: 15000 });
}
