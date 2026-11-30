import { db } from "@cyberpilot/database";
import type { IncidentActor } from "./incident-case-service";
import {
  createVerificationRegister, applyVerificationCommand,
  verificationQueue, verificationProofMatrix,
  verificationOutstandingRequests, verificationCSV,
  type VerificationAction, type VerificationPayload,
} from "./incident-provider-proof-domain";
import {
  authorizeCoordination, checkIncidentMembership,
  createPersistedCoordination, mutatePersistedCoordination,
  readCoordination, listCoordinationRecords, exportCoordinationAudit,
} from "./incident-coordination-persistence-service";
import type { CoordinationCommand } from "./incident-coordination-ledger-domain";
const fail = (code: string): never => { throw Error(code); };
async function assertActiveMember(
  actor: IncidentActor, userId: string,
) {
  const membership = await db.membership.findFirst({
    where: { organizationId: actor.organizationId, userId },
    select: { role: true },
  });
  if (!membership || !["OWNER", "ADMIN"].includes(membership.role))
    fail("PROOF_ACTOR_MEMBERSHIP_DENIED");
}
export async function createPersistedProofRegister(
  actor: IncidentActor, input: {
    recordId: string; commandId: string; incidentId: string;
  },
) {
  await authorizeCoordination(actor, true);
  const incident = await checkIncidentMembership(actor, input.incidentId);
  const created = createVerificationRegister({
    recordId: input.recordId, commandId: input.commandId,
    organizationId: actor.organizationId, incidentId: input.incidentId,
    incidentRevision: incident!.revision,
    incidentDigest: incident!.snapshotDigest,
    actorId: actor.userId, at: new Date().toISOString(),
  });
  return createPersistedCoordination(actor,
    created.snapshot, created.event);
}
export async function mutatePersistedProofRegister(
  actor: IncidentActor,
  input: Omit<CoordinationCommand<VerificationAction>,
    "organizationId" | "incidentId" | "kind" |
    "actorId" | "role" | "at">,
) {
  await authorizeCoordination(actor, true);
  if (input.action.kind === "DECLARE_CLAIM")
    await assertActiveMember(actor, input.action.responsibleActorId);
  const history = await readCoordination<VerificationPayload>(
    actor, input.recordId, "VERIFICATION");
  await checkIncidentMembership(actor, history.snapshot.incidentId);
  const action = input.action;
  if (action.kind === "REVIEW") {
    const claim = history.snapshot.payload.claims.find(c =>
      c.id === action.claimId);
    if (!claim) return fail("PROOF_CLAIM_NOT_FOUND");
    // The reviewer and the proposing/executing actor must differ.
    if ([claim.responsibleActorId, claim.proposedBy].includes(actor.userId))
      fail("PROOF_SELF_REVIEW_FORBIDDEN");
    // A reviewer cannot just assert provider evidence: all referenced
    // receipts must have scoped provenance metadata and match this claim.
    if (action.decision === "ACCEPT_PROVIDER_RECEIPT") {
      const referenced = history.snapshot.payload.evidence.filter(e =>
        action.evidenceIds.includes(e.id) &&
        e.claimId === claim.id);
      if (!referenced.some(e =>
          e.source === "PROVIDER_RECEIPT_REFERENCE" &&
          e.provider === claim.externalProvider &&
          e.providerOperationId === claim.sourceOperationId &&
          e.targetFingerprint === claim.targetFingerprint))
        fail("PROOF_NO_SCOPED_RECEIPT");
    }
  }
  return mutatePersistedCoordination<VerificationPayload>(
    actor, "VERIFICATION", input.recordId,
    (current, lastEventDigest) => applyVerificationCommand(current, {
      ...input,
      organizationId: actor.organizationId,
      incidentId: current.incidentId,
      kind: "VERIFICATION", actorId: actor.userId,
      role: actor.role as "OWNER" | "ADMIN",
      at: new Date().toISOString(),
    }, lastEventDigest));
}
export async function readPersistedProofRegister(
  actor: IncidentActor, recordId: string,
) {
  const { snapshot, events } = await readCoordination<VerificationPayload>(
    actor, recordId, "VERIFICATION");
  const incident = await checkIncidentMembership(actor, snapshot.incidentId);
  return {
    snapshot, events, queue: verificationQueue(snapshot),
    proofMatrix: verificationProofMatrix(snapshot),
    outstanding: verificationOutstandingRequests(snapshot),
    incidentChanged: incident!.revision !==
      snapshot.payload.sourceIncidentRevision ||
      incident!.snapshotDigest !== snapshot.payload.sourceIncidentDigest,
    providerActionsExecuted: 0 as const,
    providerDirectlyQueried: false as const,
  };
}
export async function listPersistedProofRegisters(
  actor: IncidentActor, incidentId: string,
  offset = 0, limit = 30,
) {
  return listCoordinationRecords(
    actor, incidentId, "VERIFICATION", offset, limit);
}
export async function exportPersistedProofAudit(
  actor: IncidentActor, recordId: string,
) {
  const audit = await exportCoordinationAudit<VerificationPayload>(
    actor, recordId, "VERIFICATION");
  return {
    ...audit, proofType: "REVIEWED_REFERENCE_ONLY" as const,
    authenticatedDirectlyWithProvider: false as const,
  };
}
export async function exportPersistedProofCSV(
  actor: IncidentActor, recordId: string,
) {
  const { snapshot } = await readPersistedProofRegister(actor, recordId);
  return {
    content: verificationCSV(snapshot),
    digest: snapshot.sourceDigest,
    externalActions: 0 as const,
  };
}
