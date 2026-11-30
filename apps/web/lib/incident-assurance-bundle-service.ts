import { db } from "@cyberpilot/database";
import type { IncidentActor } from "./incident-case-service";
import { readIncidentOperationsCenter } from
  "./incident-operations-center-service";
import {
  authorizeCoordination, checkIncidentMembership, readCoordination,
} from "./incident-coordination-persistence-service";
import {
  buildAssuranceManifest, assuranceSourceCoverage,
  assuranceGapQueue, assuranceReportSummary,
  exportAssuranceManifestCSV, exportAssuranceGapCSV,
  exportAssuranceManifestJSON,
  defaultAssurancePackagePolicy, validateAssurancePolicy,
  type AssurancePackagePolicy,
} from "./incident-assurance-bundle-domain";
import type {
  CoordinationEnvelope, CoordinationReceipt, CoordinationKind,
} from "./incident-coordination-ledger-domain";
const fail = (code: string): never => { throw Error(code); };
const id = (x: unknown): x is string => typeof x === "string" &&
  /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{3,127}$/.test(x);
const kinds: CoordinationKind[] = [
  "INVESTIGATION", "CORRELATION", "SHIFT", "VERIFICATION",
];
/**
 * Every source ledger is read through the durable CAS history verifier.
 * A changed record, an inconsistent root, or a foreign row rejects the
 * complete export. Pseudonymized manifests include no original payloads.
 */
export async function readIncidentAssuranceBundle(
  actor: IncidentActor, incidentId: string,
  policy: AssurancePackagePolicy = defaultAssurancePackagePolicy(),
) {
  await authorizeCoordination(actor);
  if (!id(incidentId) || validateAssurancePolicy(policy).length)
    fail("ASSURANCE_REQUEST_DENIED");
  const previous = await checkIncidentMembership(actor, incidentId);
  const operations = await readIncidentOperationsCenter(actor, incidentId);
  const rows = await db.incidentCoordinationRecord.findMany({
    where: { organizationId: actor.organizationId, incidentId,
      kind: { in: kinds } },
    select: { id: true, kind: true, revision: true },
    orderBy: [{ kind: "asc" }, { id: "asc" }],
    take: policy.maxSources + 1,
  });
  if (rows.length > policy.maxSources)
    fail("ASSURANCE_RECORD_INVENTORY_EXCEEDS_LIMIT");
  const coordination: Array<{
    snapshot: CoordinationEnvelope<unknown>;
    events: CoordinationReceipt[];
  }> = [];
  for (const row of rows) {
    if (!kinds.includes(row.kind as CoordinationKind))
      fail("ASSURANCE_UNKNOWN_LEDGER_KIND");
    const history = await readCoordination<unknown>(actor,
      row.id, row.kind as CoordinationKind);
    if (history.snapshot.organizationId !== actor.organizationId ||
        history.snapshot.incidentId !== incidentId ||
        history.snapshot.revision !== row.revision)
      fail("ASSURANCE_LEDGER_CHANGED");
    coordination.push(history);
  }
  const inventory = new Map(coordination.map(x =>
    [x.snapshot.id, x.snapshot.revision]));
  if (operations.center.records.length !== inventory.size ||
      operations.center.records.some(record =>
        inventory.get(record.id) !== record.revision))
    fail("ASSURANCE_OPERATIONS_SOURCE_SET_CHANGED");
  const current = await checkIncidentMembership(actor, incidentId);
  if (previous!.revision !== current!.revision ||
      previous!.snapshotDigest !== current!.snapshotDigest ||
      operations.center.incidentRevision !== current!.revision ||
      operations.center.incidentDigest !== current!.snapshotDigest)
    fail("ASSURANCE_INCIDENT_SOURCE_DRIFT");
  const manifest = buildAssuranceManifest({
    organizationId: actor.organizationId, incidentId,
    sourceIncidentRevision: current!.revision,
    sourceIncidentDigest: current!.snapshotDigest,
    generatedAt: new Date().toISOString(),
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
