import { db, type Prisma } from "@cyberpilot/database";
import { requireIncidentAccess } from "./incident-access-service";
import type { IncidentActor } from "./incident-case-service";
import {
  parseAndVerifyAssurance, ASSURANCE_IMPORT_MAX_BYTES,
  type AssuranceImportResult,
} from "./incident-assurance-import-domain";
import { assuranceHash, type AssuranceManifest } from "./incident-assurance-bundle-domain";
import { verifyAssuranceAttestation, type AttestationResult } from "./incident-assurance-attestation-domain";
import { captureImportedCustodyInventory, verifyCustodyInventory,
  type CustodyInventory } from "./incident-assurance-reconciliation-domain";
import { loadAssuranceTrustStore } from "./incident-assurance-trust-store";

const id = (v: unknown): v is string => typeof v === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
const fail = (code: string): never => { throw new Error(code); };
const resourceType = "INCIDENT_ASSURANCE_IMPORT";
const action = "ASSURANCE_IMPORT_CHECKED";
const MAX_HISTORY = 100;
const reference = (organizationId: string, incidentId: string) =>
  assuranceHash(["assurance-import-v1", organizationId, incidentId]);
async function scope(tx: Prisma.TransactionClient, actor: IncidentActor,
  incidentId: string, write: boolean) {
  if (!id(incidentId) || !id(actor.organizationId) || !id(actor.userId))
    fail("ASSURANCE_IMPORT_SCOPE_INVALID");
  const member = await tx.membership.findFirst({
    where: { organizationId: actor.organizationId, userId: actor.userId },
    select: { role: true },
  });
  if (!member || member.role !== actor.role ||
      !["OWNER", "ADMIN", "AUDITOR"].includes(member.role) ||
      (write && member.role === "AUDITOR"))
    fail("ASSURANCE_IMPORT_ROLE_DENIED");
  const incident = await tx.guidedIncidentCase.findFirst({
    where: { organizationId: actor.organizationId, id: incidentId },
    select: { revision: true, snapshotDigest: true },
  });
  if (!incident) return fail("ASSURANCE_IMPORT_INCIDENT_NOT_FOUND");
  await requireIncidentAccess(tx, actor, incidentId, write ? "ASSURANCE_IMPORT" : "ASSURANCE_RECEIPTS");
  return incident;
}
export type AssuranceImportReceipt = {
  schema: "cyberpilot.assurance.import.receipt.v1";
  attemptId: string;
  incidentReference: string;
  actorReference: string;
  incidentRevision: number;
  checkedAt: string;
  inputDigest: string;
  result: AssuranceImportResult;
  attestation?: AttestationResult;
  trustStoreDigest?: string;
  verifierVersion: 1 | 2 | 3 | 4;
  inventory?: CustodyInventory | null;
  sourceIncidentRevision?: number | null;
  sourceIncidentDigest?: string | null;
  persisted: true;
  providerEffectsVerified: false;
  digest: string;
};
function receiptFromMetadata(value: unknown, context: {
  organizationId: string; incidentReference: string; actorUserId: string | null;
  occurredAt: Date;
}): AssuranceImportReceipt {
  if (!value || typeof value !== "object" || Array.isArray(value))
    return fail("ASSURANCE_IMPORT_RECEIPT_CORRUPT");
  const r = value as AssuranceImportReceipt;
  if (r.schema !== "cyberpilot.assurance.import.receipt.v1" ||
      ![1, 2, 3, 4].includes(r.verifierVersion) ||
      !id(r.attemptId) || !/^[a-f0-9]{64}$/.test(r.actorReference) ||
      r.incidentReference !== context.incidentReference ||
      (context.actorUserId !== null && (!id(context.actorUserId) ||
        r.actorReference !== assuranceHash([context.organizationId, context.actorUserId]))) ||
      r.checkedAt !== context.occurredAt.toISOString() ||
      r.result?.checkedAt !== r.checkedAt ||
      !Number.isSafeInteger(r.incidentRevision) || r.incidentRevision < 1 ||
      !/^[a-f0-9]{64}$/.test(r.inputDigest) ||
      (r.verifierVersion >= 2 && (!r.attestation ||
        r.attestation.providerEffectsVerified !== false ||
        r.attestation.manifestDigest !== r.result?.manifestDigest ||
        !/^[a-f0-9]{64}$/.test(r.trustStoreDigest ?? ""))) || r.persisted !== true ||
      (r.verifierVersion >= 3 && (
        (r.sourceIncidentRevision !== null && (!Number.isSafeInteger(r.sourceIncidentRevision) ||
          Number(r.sourceIncidentRevision) < 1)) ||
        (r.sourceIncidentDigest !== null && !/^[a-f0-9]{64}$/.test(r.sourceIncidentDigest ?? "")) ||
        ((r.sourceIncidentRevision === null) !== (r.sourceIncidentDigest === null)))) ||
      (r.verifierVersion === 4 && (r.inventory === undefined || r.inventory !== null &&
        (!verifyCustodyInventory(r.inventory) || r.result?.status === "REJECTED"))) ||
      r.providerEffectsVerified !== false || !r.result ||
      r.result.providerEffectsVerified !== false ||
      r.result.signatureVerified !== false ||
      r.result.resultDigest !== assuranceHash({ ...r.result, resultDigest: undefined }) ||
      r.digest !== assuranceHash({ ...r, digest: undefined }))
    fail("ASSURANCE_IMPORT_RECEIPT_CORRUPT");
  return r;
}
/** Store only bounded verification receipts, never uploaded content. */
export async function recordAssuranceImport(actor: IncidentActor, input: {
  incidentId: string; attemptId: string; raw: string;
}) {
  if (!id(input.attemptId) || typeof input.raw !== "string" ||
      Buffer.byteLength(input.raw, "utf8") > ASSURANCE_IMPORT_MAX_BYTES)
    fail("ASSURANCE_IMPORT_REQUEST_INVALID");
  const inputDigest = assuranceHash(input.raw);
  // The envelope carries a detached signature, not trust anchors.
  let manifestRaw = input.raw;
  let attestation: unknown = null;
  try {
    const parsed: unknown = JSON.parse(input.raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed) &&
        (parsed as Record<string, unknown>).schema === "cyberpilot.assurance.signed-package.v1") {
      const envelope = parsed as Record<string, unknown>;
      if (Object.keys(envelope).length !== 3 ||
          !Object.prototype.hasOwnProperty.call(envelope, "manifest") ||
          !Object.prototype.hasOwnProperty.call(envelope, "attestation"))
        fail("ASSURANCE_IMPORT_ENVELOPE_INVALID");
      manifestRaw = JSON.stringify(envelope.manifest);
      attestation = envelope.attestation;
    }
  } catch (e) {
    if (e instanceof Error && e.message === "ASSURANCE_IMPORT_ENVELOPE_INVALID") throw e;
    // Invalid JSON is recorded as a rejected verification.
  }
  const trust = loadAssuranceTrustStore(actor.organizationId);
  return db.$transaction(async tx => {
    const incident = await scope(tx, actor, input.incidentId, true);
    const incidentReference = reference(actor.organizationId, input.incidentId);
    const actorReference = assuranceHash([actor.organizationId, actor.userId]);
    const old = await tx.auditEvent.findFirst({
      where: { organizationId: actor.organizationId, resourceType,
        action, resourceId: incidentReference,
        metadata: { path: ["attemptId"], equals: input.attemptId } },
      select: { metadata: true, actorUserId: true, occurredAt: true },
    });
    if (old) {
      const receipt = receiptFromMetadata(old.metadata, { organizationId: actor.organizationId,
        incidentReference, actorUserId: old.actorUserId, occurredAt: old.occurredAt });
      if (old.actorUserId !== actor.userId ||
          receipt.inputDigest !== inputDigest ||
          receipt.incidentRevision !== incident.revision ||
          receipt.trustStoreDigest !== trust.digest)
        fail("ASSURANCE_IMPORT_REPLAY_CONFLICT");
      return { receipt, replayed: true as const };
    }
    const checkedAt = new Date().toISOString();
    const result = parseAndVerifyAssurance(manifestRaw, {
      organizationId: actor.organizationId, incidentId: input.incidentId,
      allowInternalIdentifiers: true, checkedAt,
    });
    // Bind the verified manifest's declared incident revision and digest.
    // A valid historic manifest is not proof of the current incident revision.
    let inventory: CustodyInventory | null = null;
    let sourceIncidentRevision: number | null = null;
    let sourceIncidentDigest: string | null = null;
    if (result.status !== "REJECTED") {
      const manifest = JSON.parse(manifestRaw) as AssuranceManifest;
      sourceIncidentRevision = manifest.sourceIncidentRevision;
      sourceIncidentDigest = manifest.sourceIncidentDigest;
      try { inventory = captureImportedCustodyInventory(manifest); }
      catch { inventory = null; } // Incomplete inventories remain non-promotable.
    }
    const signature = verifyAssuranceAttestation({
      attestation, verification: result, organizationId: actor.organizationId,
      incidentId: input.incidentId, checkedAt, trustKeys: trust.keys,
    });
    const base = {
      schema: "cyberpilot.assurance.import.receipt.v1" as const,
      attemptId: input.attemptId, incidentReference, actorReference,
      incidentRevision: incident.revision, checkedAt, inputDigest, result,
      attestation: signature, trustStoreDigest: trust.digest,
      verifierVersion: 4 as const, sourceIncidentRevision, sourceIncidentDigest, inventory, persisted: true as const,
      providerEffectsVerified: false as const,
    };
    const receipt: AssuranceImportReceipt = { ...base, digest: assuranceHash(base) };
    await tx.auditEvent.create({ data: {
      id: assuranceHash([resourceType, incidentReference, input.attemptId]),
      organizationId: actor.organizationId, actorType: "USER",
      actorUserId: actor.userId, action, resourceType,
      resourceId: incidentReference, occurredAt: new Date(checkedAt),
      metadata: receipt as unknown as Prisma.InputJsonValue,
    } });
    return { receipt, replayed: false as const };
  }, { isolationLevel: "Serializable" });
}
export async function listAssuranceImportReceipts(actor: IncidentActor,
  incidentId: string, offset = 0, limit = 25) {
  if (!Number.isSafeInteger(offset) || offset < 0 || offset > 10000 ||
      !Number.isSafeInteger(limit) || limit < 1 || limit > MAX_HISTORY)
    fail("ASSURANCE_IMPORT_PAGING_INVALID");
  return db.$transaction(async tx => {
    await scope(tx, actor, incidentId, false);
    const incidentReference = reference(actor.organizationId, incidentId);
    const where = { organizationId: actor.organizationId, resourceType,
      action, resourceId: incidentReference };
    const rows = await tx.auditEvent.findMany({
      where, orderBy: [{ occurredAt: "desc" }, { id: "desc" }],
      skip: offset, take: limit + 1, select: { metadata: true, actorUserId: true, occurredAt: true },
    });
    return {
      receipts: rows.slice(0, limit).map(row => receiptFromMetadata(row.metadata, {
        organizationId: actor.organizationId, incidentReference,
        actorUserId: row.actorUserId, occurredAt: row.occurredAt,
      })),
      nextOffset: rows.length > limit ? offset + limit : null,
      providerEffectsVerified: false as const,
    };
  }, { isolationLevel: "Serializable" });
}


/** Read a single receipt within the release authorization transaction. Legacy
 * receipts remain readable but cannot be promoted without re-importing. */
export async function readAssuranceReceiptForRelease(tx: Prisma.TransactionClient,
  actor: IncidentActor, incidentId: string, attemptId: string) {
  if (!id(attemptId)) fail("ASSURANCE_IMPORT_REQUEST_INVALID");
  await scope(tx, actor, incidentId, false);
  const incidentReference = reference(actor.organizationId, incidentId);
  const rows = await tx.auditEvent.findMany({
    where: { organizationId: actor.organizationId, resourceType, action, resourceId: incidentReference,
      metadata: { path: ["attemptId"], equals: attemptId } },
    take: 2, select: { metadata: true, actorUserId: true, occurredAt: true },
  });
  if (rows.length !== 1) return fail(rows.length ? "ASSURANCE_IMPORT_RECEIPT_CORRUPT" : "ASSURANCE_IMPORT_RECEIPT_NOT_FOUND");
  const row = rows[0]!;
  const receipt = receiptFromMetadata(row.metadata, { organizationId: actor.organizationId,
    incidentReference, actorUserId: row.actorUserId, occurredAt: row.occurredAt });
  const trust = loadAssuranceTrustStore(actor.organizationId);
  return { receipt, importerId: row.actorUserId,
    trustCurrent: receiptTrustCurrent(receipt, actor.organizationId, trust, new Date().toISOString()) };
}
function receiptTrustCurrent(receipt: AssuranceImportReceipt, organizationId: string,
  trust: ReturnType<typeof loadAssuranceTrustStore>, now: string) {
  const activeKey = receipt.attestation?.status !== "VERIFIED_TRUSTED_KEY" ||
    trust.keys.some(key => assuranceHash([organizationId, key.keyId]) === receipt.attestation?.keyReference &&
      key.revokedAt === null && key.notBefore <= now && key.notAfter > now);
  return receipt.trustStoreDigest === trust.digest && activeKey;
}
/** Obtain the bounded receipt inventory once, validating each persisted row and
 * calculating current trust and importer membership within the caller's transaction. */
export async function readCustodyReceiptsInTransaction(tx: Prisma.TransactionClient, actor: IncidentActor,
  incidentId: string, checkedAt: string) {
  await scope(tx, actor, incidentId, false);
  const incidentReference = reference(actor.organizationId, incidentId);
  const rows = await tx.auditEvent.findMany({ where: { organizationId: actor.organizationId, resourceType,
    action, resourceId: incidentReference }, take: MAX_HISTORY + 1,
    orderBy: [{ occurredAt: "desc" }, { id: "desc" }],
    select: { id: true, metadata: true, actorUserId: true, occurredAt: true } });
  const trust = loadAssuranceTrustStore(actor.organizationId);
  const actorIds = [...new Set(rows.flatMap(row => row.actorUserId ? [row.actorUserId] : []))];
  const active = new Set((await tx.membership.findMany({ where: { organizationId: actor.organizationId,
    userId: { in: actorIds }, role: { in: ["OWNER", "ADMIN"] } }, select: { userId: true } })).map(x => x.userId));
  const receipts = rows.slice(0, MAX_HISTORY).map(row => {
    const receipt = receiptFromMetadata(row.metadata, { organizationId: actor.organizationId,
      incidentReference, actorUserId: row.actorUserId, occurredAt: row.occurredAt });
    if (row.id !== assuranceHash([resourceType, incidentReference, receipt.attemptId]))
      return fail("ASSURANCE_IMPORT_RECEIPT_CORRUPT");
    return { receipt, importerActive: row.actorUserId !== null && active.has(row.actorUserId),
      trustCurrent: receiptTrustCurrent(receipt, actor.organizationId, trust, checkedAt) };
  });
  return { receipts, truncated: rows.length > MAX_HISTORY };
}
