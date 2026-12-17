import { assuranceHash } from "./incident-assurance-bundle-domain";
import { reconcileCustodyInventory, verifyCustodyInventory, type CustodyInventory, type CustodyReconciliation } from "./incident-assurance-reconciliation-domain";
import type { AssuranceImportReceipt } from "./incident-assurance-import-service";

export type CustodyReviewState = "REJECTED" | "INVENTORY_MISSING" | "SOURCE_DRIFT" | "TRUST_CHANGED" |
  "IMPORTER_UNAVAILABLE" | "INCOMPLETE" | "CURRENT_UNSIGNED" | "CURRENT_ATTESTED";
export type CustodyReviewInput = {
  receipt: AssuranceImportReceipt;
  importerActive: boolean;
  trustCurrent: boolean;
};
export type CustodyReviewRow = {
  attemptId: string; receiptDigest: string; manifestDigest: string | null; inputDigest: string;
  checkedAt: string; receiptRevision: number; sourceRevision: number | null;
  verification: AssuranceImportReceipt["result"]["status"]; attestation: string;
  status: CustodyReviewState; blockers: string[]; importerActive: boolean; trustCurrent: boolean;
  incidentMatches: boolean; inventoryMatches: boolean; sourceStatus: CustodyReconciliation["status"];
  sourceCounts: CustodyReconciliation["counts"]; reconciliationDigest: string;
  eligibleForInternalReview: boolean; providerEffectsVerified: false;
};
const sha = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
const iso = (v: string) => Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
const id = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
const states: CustodyReviewState[] = ["REJECTED","INVENTORY_MISSING","SOURCE_DRIFT","TRUST_CHANGED",
  "IMPORTER_UNAVAILABLE","INCOMPLETE","CURRENT_UNSIGNED","CURRENT_ATTESTED"];
function fail(code: string): never { throw Error("ASSURANCE_CUSTODY_REVIEW_" + code); }
export function classifyCustodyReview(input: CustodyReviewInput & {
  incidentRevision: number; incidentDigest: string; current: CustodyInventory; checkedAt: string;
}): CustodyReviewRow {
  const r = input.receipt;
  if (!r || !id(r.attemptId) || !sha(r.digest) || !sha(r.inputDigest) || !iso(r.checkedAt) ||
      !iso(input.checkedAt) || input.checkedAt < r.checkedAt || !sha(input.incidentDigest) ||
      !Number.isSafeInteger(input.incidentRevision) || input.incidentRevision < 1 ||
      typeof input.importerActive !== "boolean" || typeof input.trustCurrent !== "boolean" ||
      !["REJECTED","INCOMPLETE","CONSISTENT_UNSIGNED"].includes(r.result?.status) ||
      r.digest !== assuranceHash({ ...r, digest: undefined }) ||
      r.result.resultDigest !== assuranceHash({ ...r.result, resultDigest: undefined }) ||
      r.providerEffectsVerified !== false || r.result.providerEffectsVerified !== false)
    return fail("RECEIPT_INVALID");
  const reconciliation = reconcileCustodyInventory(r.inventory ?? null, input.current);
  const incidentMatches = r.incidentRevision === input.incidentRevision &&
    r.sourceIncidentRevision === input.incidentRevision && r.sourceIncidentDigest === input.incidentDigest;
  const inventoryMatches = reconciliation.status === "MATCH";
  const attestation = r.attestation?.status ?? "UNSIGNED";
  const blockers: string[] = [];
  if (r.result.status === "REJECTED") blockers.push("IMPORT_REJECTED");
  if (!r.inventory) blockers.push("INVENTORY_NOT_CAPTURED");
  if (!incidentMatches) blockers.push("INCIDENT_REVISION_DRIFT");
  if (!inventoryMatches) blockers.push("SOURCE_INVENTORY_NOT_MATCHED");
  if (!input.trustCurrent) blockers.push("TRUST_CONFIGURATION_CHANGED");
  if (["INVALID","UNTRUSTED"].includes(attestation)) blockers.push("ATTESTATION_NOT_TRUSTED");
  if (!input.importerActive) blockers.push("IMPORTER_MEMBERSHIP_UNAVAILABLE");
  if (r.result.status === "INCOMPLETE") blockers.push("MANIFEST_INCOMPLETE");
  let status: CustodyReviewState;
  if (r.result.status === "REJECTED") status = "REJECTED";
  else if (!r.inventory) status = "INVENTORY_MISSING";
  else if (!incidentMatches || !inventoryMatches) status = "SOURCE_DRIFT";
  else if (!input.trustCurrent || ["INVALID","UNTRUSTED"].includes(attestation)) status = "TRUST_CHANGED";
  else if (!input.importerActive) status = "IMPORTER_UNAVAILABLE";
  else if (r.result.status === "INCOMPLETE") status = "INCOMPLETE";
  else status = attestation === "VERIFIED_TRUSTED_KEY" ? "CURRENT_ATTESTED" : "CURRENT_UNSIGNED";
  return { attemptId: r.attemptId, receiptDigest: r.digest, manifestDigest: r.result.manifestDigest,
    inputDigest: r.inputDigest, checkedAt: r.checkedAt, receiptRevision: r.incidentRevision,
    sourceRevision: r.sourceIncidentRevision ?? null, verification: r.result.status, attestation,
    status, blockers, importerActive: input.importerActive, trustCurrent: input.trustCurrent,
    incidentMatches, inventoryMatches, sourceStatus: reconciliation.status, sourceCounts: reconciliation.counts,
    reconciliationDigest: reconciliation.digest,
    eligibleForInternalReview: blockers.every(code => code === "MANIFEST_INCOMPLETE"),
    providerEffectsVerified: false };
}
export function buildCustodyReview(input: {
  incidentRevision: number; incidentDigest: string; current: CustodyInventory;
  checkedAt: string; receipts: CustodyReviewInput[]; truncated: boolean;
}) {
  if (!verifyCustodyInventory(input.current) || !sha(input.incidentDigest) ||
      !Number.isSafeInteger(input.incidentRevision) || input.incidentRevision < 1 || !iso(input.checkedAt) ||
      input.receipts.length > 100 || typeof input.truncated !== "boolean") return fail("SCOPE_INVALID");
  const seen = new Set<string>();
  const rows = input.receipts.map(receipt => {
    const row = classifyCustodyReview({ ...input, ...receipt });
    if (seen.has(row.attemptId)) return fail("DUPLICATE_ATTEMPT");
    seen.add(row.attemptId);
    return row;
  }).sort((a,b) => b.checkedAt.localeCompare(a.checkedAt) || a.attemptId.localeCompare(b.attemptId));
  const groups = new Map<string, CustodyReviewRow[]>();
  for (const row of rows) {
    if (!row.manifestDigest) continue;
    const previous = groups.get(row.manifestDigest) ?? [];
    previous.push(row); groups.set(row.manifestDigest, previous);
  }
  const manifestGroups = [...groups].map(([manifestDigest, attempts]) => ({
    manifestDigest, attemptCount: attempts.length, latestAttempt: attempts[0]!.attemptId,
    latestStatus: attempts[0]!.status, hasRejectedAttempt: attempts.some(r => r.status === "REJECTED"),
    inputVariants: new Set(attempts.map(r => r.inputDigest)).size,
    currentlyEligible: attempts.filter(r => r.eligibleForInternalReview).length,
  })).sort((a,b) => a.manifestDigest.localeCompare(b.manifestDigest));
  const counts = Object.fromEntries(states.map(s => [s, rows.filter(r => r.status === s).length])) as Record<CustodyReviewState, number>;
  const base = { schema: "cyberpilot.assurance.custody.review.v1" as const, incidentReference: input.current.incidentReference,
    incidentRevision: input.incidentRevision, incidentDigest: input.incidentDigest, checkedAt: input.checkedAt,
    currentInventoryDigest: input.current.digest, currentSources: input.current.sources.length,
    truncated: input.truncated, counts, rows, manifestGroups,
    evaluated: rows.length, distinctManifests: groups.size, completeHistory: !input.truncated,
    currentReviewCandidates: rows.filter(r => r.eligibleForInternalReview).length,
    sourcePayloadsVerified: false as const, providerEffectsVerified: false as const,
    originalIdentifiersIncluded: false as const, providerWrites: 0 as const };
  return { ...base, digest: assuranceHash(base) };
}
export type CustodyReview = ReturnType<typeof buildCustodyReview>;
