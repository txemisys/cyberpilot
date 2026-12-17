import { db } from "@cyberpilot/database";
import type { IncidentActor } from "./incident-case-service";
import { readOperationsSourceInTransaction } from
  "./incident-operations-center-service";

import {
  buildAssuranceManifest, assuranceSourceCoverage,
  assuranceGapQueue, assuranceReportSummary,
  exportAssuranceManifestCSV, exportAssuranceGapCSV,
  exportAssuranceManifestJSON,
  defaultAssurancePackagePolicy, validateAssurancePolicy,
  type AssurancePackagePolicy,
} from "./incident-assurance-bundle-domain";
const fail = (code: string): never => { throw Error(code); };
const id = (x: unknown): x is string => typeof x === "string" &&
  /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{3,127}$/.test(x);
/**
 * Every source ledger is read through the durable CAS history verifier.
 * A changed record, an inconsistent root, or a foreign row rejects the
 * complete export. Pseudonymized manifests include no original payloads.
 */
export async function readIncidentAssuranceBundle(
  actor: IncidentActor, incidentId: string,
  policy: AssurancePackagePolicy = defaultAssurancePackagePolicy(),
) {
  if (!id(incidentId) || validateAssurancePolicy(policy).length)
    return fail("ASSURANCE_REQUEST_DENIED");
  return db.$transaction(async tx => {
  const { inventory: coordination, result: operations } = await readOperationsSourceInTransaction(tx, actor, incidentId,
    policy.privacy === "PSEUDONYMIZED" ? "ASSURANCE_PSEUDONYMIZED" : "ASSURANCE_IDENTIFIED");
  if (coordination.length > policy.maxSources) return fail("ASSURANCE_RECORD_INVENTORY_EXCEEDS_LIMIT");
  const manifest = buildAssuranceManifest({
    organizationId: actor.organizationId, incidentId,
    sourceIncidentRevision: operations.center.incidentRevision,
    sourceIncidentDigest: operations.center.incidentDigest,
    generatedAt: operations.center.generatedAt,
    coordination, operations: operations.center,
    policy, inventoryComplete: true,
  });
  return {
    manifest,
    summary: assuranceReportSummary(manifest),
    coverage: assuranceSourceCoverage(manifest),
    gapQueue: assuranceGapQueue(manifest),
    directProviderVerification: false as const,
    electronicallySigned: false as const,
    readOnly: true as const,
    limitations: [
      "All included records were verified against their local event chains",
      "No source payload is included in the exported manifest",
      "A checksum is not a third-party signature or authenticated receipt",
      "Pseudonymized references are scoped to the organization",
      "No LIVE remediation or notification occurs during export",
    ],
  };
  }, { isolationLevel: "Serializable" });
}
export async function exportIncidentAssuranceBundle(
  actor: IncidentActor, incidentId: string,
  format: "json" | "sources-csv" | "gaps-csv",
  privacy: "PSEUDONYMIZED" | "INTERNAL_IDENTIFIERS" =
    "PSEUDONYMIZED",
) {
  const policy = {
    ...defaultAssurancePackagePolicy(), privacy,
  };
  if (privacy === "INTERNAL_IDENTIFIERS" && actor.role === "AUDITOR")
    fail("ASSURANCE_INTERNAL_EXPORT_ROLE_DENIED");
  const result = await readIncidentAssuranceBundle(
    actor, incidentId, policy);
  return {
    content: format === "json" ?
      exportAssuranceManifestJSON(result.manifest) :
      format === "sources-csv" ?
        exportAssuranceManifestCSV(result.manifest) :
        exportAssuranceGapCSV(result.manifest),
    mime: format === "json" ?
      "application/json; charset=utf-8" :
      "text/csv; charset=utf-8",
    digest: result.manifest.digest,
    externalMutations: 0 as const,
    authenticity: "UNSIGNED_LOCAL_CHECKSUM_ONLY" as const,
  };
}

