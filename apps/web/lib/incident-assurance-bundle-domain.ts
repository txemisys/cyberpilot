import { createHash } from "node:crypto";
import {
  coordinationDigest, verifyCoordinationHistory,
  validateCoordinationEnvelope, type CoordinationEnvelope,
  type CoordinationReceipt, type CoordinationKind,
} from "./incident-coordination-ledger-domain";
import type {
  OperationsCommandCenter,
} from "./incident-operations-center-domain";

/**
 * Portable assurance manifest from persisted internal ledgers. No raw source
 * payload, message body, token or credential is ever included in the export.
 * Merkle hashes provide tamper evidence, NOT authenticity or legal signatures.
 */
export type AssurancePrivacy = "PSEUDONYMIZED" | "INTERNAL_IDENTIFIERS";
export type AssuranceBasis = "LOCAL_LEDGER" | "SOURCE_SNAPSHOT" |
  "HUMAN_REVIEWED_REFERENCE" | "UNKNOWN";
export type AssuranceIntegrity = "CONSISTENT_LOCAL" |
  "SOURCE_INCOMPLETE" | "CONFLICT";
export type AssuranceEvent = {
  id: string; recordId: string; kind: CoordinationKind;
  revision: number; occurredAt: string; action: string;
  actorReference: string; beforeDigest: string | null;
  afterDigest: string; previousEventDigest: string | null;
  eventDigest: string; providerOutcomeIndependentlyProven: false;
};
export type AssuranceSource = {
  recordId: string; kind: CoordinationKind; incidentId: string;
  firstEventAt: string | null; latestEventAt: string | null;
  recordRevision: number; eventCount: number;
  recordDigest: string; sourceDigest: string;
  rootEventDigest: string | null; tipEventDigest: string | null;
  eventInventoryDigest: string;
  chainIntegrity: AssuranceIntegrity; basis: AssuranceBasis;
  providerActionsPerformedByExport: 0; rawPayloadIncluded: false;
};
export type AssuranceProofNode = {
  index: number; hash: string;
  sourceIds: string[]; height: number;
};
export type AssuranceGap = {
  id: string; sourceId: string | null;
  kind: CoordinationKind | null;
  severity: "HIGH" | "MEDIUM" | "LOW";
  category: "SOURCE_ABSENT" | "UNVERIFIED_PROVIDER" |
    "UNKNOWN_COVERAGE" | "TIMELINE_CONFLICT" |
    "UNACKNOWLEDGED_SHIFT" | "PENDING_REVIEW" |
    "UNSIGNED_PACKAGE" | "UNREVIEWED_CLAIM";
  explanation: string; remediationNeeded: string;
  requiresIndependentEvidence: boolean;
};
export type AssurancePackagePolicy = {
  schema: "cyberpilot.incident.assurance.policy.v1";
  privacy: AssurancePrivacy;
  includeActions: boolean;
  maxSources: number; maxEvents: number; maxGaps: number;
  requireAllKnownSources: boolean;
  requireLocalChainVerification: true;
  rejectForeignTenant: true;
  includeRawPayload: false;
  externalActionsPermitted: false;
};
export type AssuranceBundleRequest = {
  organizationId: string; incidentId: string;
  generatedAt: string;
  sourceIncidentRevision: number;
  sourceIncidentDigest: string;
  coordination: Array<{
    snapshot: CoordinationEnvelope<unknown>;
    events: CoordinationReceipt[];
  }>;
  operations: OperationsCommandCenter;
  policy: AssurancePackagePolicy;
  inventoryComplete: boolean;
};
export type AssuranceManifest = {
  schema: "cyberpilot.incident.assurance.bundle.v1";
  organizationId: string; incidentId: string;
  generatedAt: string; sourceIncidentRevision: number;
  sourceIncidentDigest: string; operationsDigest: string;
  policyDigest: string; privacy: AssurancePrivacy;
  sources: AssuranceSource[]; events: AssuranceEvent[];
  gaps: AssuranceGap[]; merkleNodes: AssuranceProofNode[];
  merkleRoot: string; auditTrailDigest: string;
  recordCount: number; actionCount: number;
  conflictCount: number; missingSourceFamilies: CoordinationKind[];
  eventInventoryComplete: boolean; gapInventoryComplete: boolean;
  missingEvidenceCount: number;
  overallIntegrity: AssuranceIntegrity;
  authenticity: "UNSIGNED_LOCAL_CHECKSUM_ONLY";
  scope: "SINGLE_ORGANIZATION_SINGLE_INCIDENT";
  externalActions: 0;
  independentProviderProof: false;
  signatureVerified: false;
  digest: string;
};
export type AssuranceReceipt = {
  schema: "cyberpilot.incident.assurance.receipt.v1";
  organizationId: string; incidentId: string;
  manifestDigest: string; merkleRoot: string;
  reviewedBy: string; checkedAt: string; reviewNote: string;
  claimsAccepted: "LOCAL_CONSISTENCY_ONLY";
  independentProviderVerification: false;
  signed: false; persisted: false;
  digest: string;
};
export type AssuranceComparison = {
  schema: "cyberpilot.incident.assurance.diff.v1";
  organizationId: string; incidentId: string;
  previousDigest: string; currentDigest: string;
  addedSources: AssuranceSource[];
  disappearedSources: AssuranceSource[];
  advancedSources: Array<{
    recordId: string; oldRevision: number; newRevision: number;
    tipChanged: boolean;
  }>;
  newGaps: AssuranceGap[]; noLongerVisibleGaps: AssuranceGap[];
  sourceRegressions: string[]; evidenceMayBeIncomplete: boolean;
  providerContainmentProven: false;
};
const kinds: CoordinationKind[] = [
  "INVESTIGATION", "CORRELATION", "SHIFT", "VERIFICATION",
];
const privacy: AssurancePrivacy[] = ["PSEUDONYMIZED",
  "INTERNAL_IDENTIFIERS"];
const id = (v: unknown): v is string => typeof v === "string" &&
  /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{3,127}$/.test(v);
const sha = (v: unknown): v is string => typeof v === "string" &&
  /^[a-f0-9]{64}$/.test(v);
const iso = (v: unknown): v is string => typeof v === "string" &&
  Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
function canonical(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === "object") {
    const r = v as Record<string, unknown>;
    return Object.fromEntries(Object.keys(r).sort()
      .filter(k => r[k] !== undefined)
      .map(k => [k, canonical(r[k])]));
  }
  return v;
}
const fail = (code: string): never => { throw Error(code); };
export function assuranceHash(value: unknown) {
  return createHash("sha256").update(JSON.stringify(canonical(value)))
    .digest("hex");
}
export function defaultAssurancePackagePolicy(): AssurancePackagePolicy {
  return {
    schema: "cyberpilot.incident.assurance.policy.v1",
    privacy: "PSEUDONYMIZED", includeActions: true,
    maxSources: 200, maxEvents: 10000, maxGaps: 1500,
    requireAllKnownSources: false,
    requireLocalChainVerification: true, rejectForeignTenant: true,
    includeRawPayload: false, externalActionsPermitted: false,
  };
}
export function validateAssurancePolicy(policy: AssurancePackagePolicy) {
  const problems: string[] = [];
  if (!policy || policy.schema !==
      "cyberpilot.incident.assurance.policy.v1" ||
      !privacy.includes(policy.privacy))
    problems.push("ASSURANCE_POLICY_INVALID");
  if (![policy?.maxSources, policy?.maxEvents, policy?.maxGaps]
    .every(v => Number.isSafeInteger(v) && v >= 1 && v <= 10000))
    problems.push("ASSURANCE_POLICY_LIMIT_INVALID");
  if (typeof policy?.includeActions !== "boolean" ||
      typeof policy?.requireAllKnownSources !== "boolean" ||
      policy?.requireLocalChainVerification !== true ||
      policy?.rejectForeignTenant !== true ||
      policy?.includeRawPayload !== false ||
      policy?.externalActionsPermitted !== false)
    problems.push("ASSURANCE_POLICY_UNSAFE");
  return problems;
}
export function validateAssuranceInput(args: AssuranceBundleRequest) {
  if (!args || !id(args.organizationId) || !id(args.incidentId) ||
      !iso(args.generatedAt) ||
      !Number.isSafeInteger(args.sourceIncidentRevision) ||
      args.sourceIncidentRevision < 1 ||
      !sha(args.sourceIncidentDigest) ||
      typeof args.inventoryComplete !== "boolean")
    fail("ASSURANCE_REQUEST_INVALID");
  if (validateAssurancePolicy(args.policy).length)
    fail("ASSURANCE_POLICY_REJECTED");
  if (!Array.isArray(args.coordination) ||
      args.coordination.length > args.policy.maxSources)
    fail("ASSURANCE_SOURCE_BOUNDS");
  if (args.coordination.some(x => !x || !x.snapshot ||
      x.snapshot.organizationId !== args.organizationId ||
      x.snapshot.incidentId !== args.incidentId ||
      !Array.isArray(x.events) || x.events.some(e => !e ||
        e.organizationId !== args.organizationId ||
        e.incidentId !== args.incidentId)))
    fail("ASSURANCE_CROSS_TENANT_OR_INCIDENT");
  if (!args.operations ||
      args.operations.organizationId !== args.organizationId ||
      args.operations.incidentId !== args.incidentId ||
      args.operations.incidentRevision !== args.sourceIncidentRevision ||
      args.operations.incidentDigest !== args.sourceIncidentDigest ||
      args.operations.providerWrites !== 0 ||
      args.operations.independentProviderVerification !== false)
    fail("ASSURANCE_OPERATIONS_SCOPE_OR_PROOF_INVALID");
  const seen = new Set<string>();
  let total = 0;
  for (const entry of args.coordination) {
    const s = entry.snapshot;
    if (seen.has(s.id) || !kinds.includes(s.kind) ||
        validateCoordinationEnvelope(s).length)
      fail("ASSURANCE_DUPLICATE_OR_BAD_RECORD");
    seen.add(s.id);
    total += entry.events.length;
    if (total > args.policy.maxEvents)
      fail("ASSURANCE_EVENT_BOUNDS");
    if (verifyCoordinationHistory(s, entry.events).length)
      fail("ASSURANCE_LEDGER_CHAIN_INVALID");
  }
  if (args.policy.requireAllKnownSources && !args.inventoryComplete)
    fail("ASSURANCE_INVENTORY_INCOMPLETE");
}
function obfuscated(value: string, organizationId: string) {
  return "ref:" + assuranceHash([organizationId, value]).slice(0, 24);
}
function eventProjection(
  snapshot: CoordinationEnvelope<unknown>,
  events: CoordinationReceipt[], policy: AssurancePackagePolicy,
): AssuranceEvent[] {
  if (!policy.includeActions) return [];
  return events.map(e => ({
    id: obfuscated(e.commandId, snapshot.organizationId),
    recordId: policy.privacy === "PSEUDONYMIZED" ?
      obfuscated(snapshot.id, snapshot.organizationId) : snapshot.id,
    kind: e.kind, revision: e.revision, occurredAt: e.at,
    action: e.operation, actorReference:
      policy.privacy === "PSEUDONYMIZED" ?
        obfuscated(e.actorId, snapshot.organizationId) : e.actorId,
    beforeDigest: e.beforeDigest, afterDigest: e.afterDigest,
    previousEventDigest: e.previousEventDigest,
    eventDigest: e.eventDigest,
    providerOutcomeIndependentlyProven: false as const,
  }));
}
function sourceProjection(
  snapshot: CoordinationEnvelope<unknown>,
  events: CoordinationReceipt[], policy: AssurancePackagePolicy,
): AssuranceSource {
  const dates = events.map(x => x.at).sort();
  const recordId = policy.privacy === "PSEUDONYMIZED" ?
    obfuscated(snapshot.id, snapshot.organizationId) : snapshot.id;
  return {
    recordId, kind: snapshot.kind,
    incidentId: policy.privacy === "PSEUDONYMIZED" ?
      obfuscated(snapshot.incidentId, snapshot.organizationId) :
      snapshot.incidentId,
    firstEventAt: dates[0] ?? null, latestEventAt: dates.at(-1) ?? null,
    recordRevision: snapshot.revision, eventCount: events.length,
    recordDigest: coordinationDigest(snapshot),
    sourceDigest: snapshot.sourceDigest,
    rootEventDigest: events[0]?.eventDigest ?? null,
    tipEventDigest: events.at(-1)?.eventDigest ?? null,
    eventInventoryDigest: assuranceHash(events.map(e => e.eventDigest)),
    chainIntegrity: "CONSISTENT_LOCAL",
    basis: "LOCAL_LEDGER", providerActionsPerformedByExport: 0,
    rawPayloadIncluded: false,
  };
}
function gap(
  category: AssuranceGap["category"], recordId: string | null,
  kind: CoordinationKind | null, severity: AssuranceGap["severity"],
  explanation: string, remediationNeeded: string, independent: boolean,
): AssuranceGap {
  return {
    id: "gap-" + assuranceHash([category, recordId, kind,
      explanation]).slice(0, 36),
    sourceId: recordId, kind, severity, category,
    explanation, remediationNeeded,
    requiresIndependentEvidence: independent,
  };
}
function gapsFromInputs(
  sources: AssuranceSource[], operations: OperationsCommandCenter,
  inventoryComplete: boolean,
): AssuranceGap[] {
  const out: AssuranceGap[] = [];
  if (!inventoryComplete) {
    out.push(gap("UNKNOWN_COVERAGE", null, null, "HIGH",
      "Persisted source inventory is incomplete",
      "Expand source collection and reconcile boundaries", true));
  }
  for (const kind of kinds) {
    if (!sources.some(x => x.kind === kind)) {
      out.push(gap("SOURCE_ABSENT", null, kind, "MEDIUM",
        "No persisted " + kind + " ledger was included",
        "Confirm whether a source should exist before inferring absence",
        false));
    }
  }
  for (const w of operations.warnings) {
    if (w.code === "RECEIPT_UNCONFIRMED") {
      out.push(gap("UNVERIFIED_PROVIDER", w.recordId,
        w.kind, "HIGH", w.description,
        "Request a scoped independent receipt and separate review", true));
    } else if (w.code === "SHIFT_UNACCEPTED") {
      out.push(gap("UNACKNOWLEDGED_SHIFT", w.recordId,
        w.kind, "MEDIUM", w.description,
        "Record acceptance from the authorized incoming responder", false));
    } else if (w.code === "PENDING_REVIEW") {
      out.push(gap("PENDING_REVIEW", w.recordId,
        w.kind, "MEDIUM", w.description,
        "Assign a distinct qualified reviewer and record their decision",
        false));
    }
  }
  out.push(gap("UNSIGNED_PACKAGE", null, null, "LOW",
    "Manifest contains checksums but is not digitally signed",
    "Use an approved signing service before legal or third-party reliance",
    true));
  return out.sort((a, b) => {
    const order = { HIGH: 0, MEDIUM: 1, LOW: 2 };
    return order[a.severity] - order[b.severity] ||
      a.id.localeCompare(b.id);
  });
}
export function buildAssuranceMerkleTree(hashes: string[]) {
  if (!Array.isArray(hashes) || hashes.length > 10000 ||
      hashes.some(x => !sha(x)))
    fail("ASSURANCE_MERKLE_INPUT_INVALID");
  if (!hashes.length)
    return { root: assuranceHash([]),
      nodes: [] as AssuranceProofNode[] };
  let layer = [...hashes].map((hash, i) => ({
    index: i, hash, sourceIds: [String(i)], height: 0,
  }));
  const nodes: AssuranceProofNode[] = [...layer];
  let height = 1;
  while (layer.length > 1) {
    const next: AssuranceProofNode[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      const left = layer[i]!;
      const right = layer[i + 1] ?? left;
      const node = {
        index: next.length, hash: assuranceHash([
          left.hash, right.hash, height]),
        sourceIds: [...left.sourceIds, ...right.sourceIds],
        height,
      };
      nodes.push(node);
      next.push(node);
    }
    layer = next;
    height++;
  }
  return { root: layer[0]!.hash, nodes };
}
export function buildAssuranceManifest(
  args: AssuranceBundleRequest,
): AssuranceManifest {
  validateAssuranceInput(args);
  const sorted = [...args.coordination].sort((a, b) =>
    a.snapshot.kind.localeCompare(b.snapshot.kind) ||
    a.snapshot.id.localeCompare(b.snapshot.id));
  const sources = sorted.map(x => sourceProjection(
    x.snapshot, x.events, args.policy));
  const events = sorted.flatMap(x => eventProjection(
    x.snapshot, x.events, args.policy));
  const originalGaps = gapsFromInputs(
    sources, args.operations, args.inventoryComplete);
  const allGaps = args.policy.privacy === "PSEUDONYMIZED" ?
    originalGaps.map(g => ({
      ...g, sourceId: g.sourceId === null ? null :
        obfuscated(g.sourceId, args.organizationId),
    })) : originalGaps;
  const gaps = allGaps.slice(0, args.policy.maxGaps);
  const tree = buildAssuranceMerkleTree(sources.map(s =>
    assuranceHash([s.recordDigest, s.tipEventDigest,
      s.eventInventoryDigest])));
  const missingSourceFamilies = kinds.filter(k =>
    !sources.some(s => s.kind === k));
  const gapsComplete = gaps.length === allGaps.length;
  const overallIntegrity: AssuranceIntegrity =
    args.operations.health === "BLOCKED" ? "CONFLICT" :
    args.inventoryComplete && gapsComplete &&
      missingSourceFamilies.length === 0 ?
      "CONSISTENT_LOCAL" : "SOURCE_INCOMPLETE";
  const base = {
    schema: "cyberpilot.incident.assurance.bundle.v1" as const,
    organizationId: args.organizationId,
    incidentId: args.incidentId,
    generatedAt: args.generatedAt,
    sourceIncidentRevision: args.sourceIncidentRevision,
    sourceIncidentDigest: args.sourceIncidentDigest,
    operationsDigest: args.operations.digest,
    policyDigest: assuranceHash(args.policy),
    privacy: args.policy.privacy,
    sources, events, gaps, merkleNodes: tree.nodes,
    merkleRoot: tree.root,
    auditTrailDigest: assuranceHash(events),
    recordCount: sources.length,
    actionCount: sorted.reduce((n, s) => n + s.events.length, 0),
    conflictCount: sources.filter(s =>
      s.chainIntegrity === "CONFLICT").length,
    missingSourceFamilies,
    eventInventoryComplete: args.inventoryComplete,
    gapInventoryComplete: gapsComplete,
    missingEvidenceCount: args.operations.summary.missingEvidence,
    overallIntegrity,
    authenticity: "UNSIGNED_LOCAL_CHECKSUM_ONLY" as const,
    scope: "SINGLE_ORGANIZATION_SINGLE_INCIDENT" as const,
    externalActions: 0 as const,
    independentProviderProof: false as const,
    signatureVerified: false as const,
  };
  return { ...base, digest: assuranceHash(base) };
}
export function verifyAssuranceManifest(
  manifest: AssuranceManifest,
): string[] {
  const errors: string[] = [];
  if (!manifest || manifest.schema !==
      "cyberpilot.incident.assurance.bundle.v1" ||
      !id(manifest.organizationId) || !id(manifest.incidentId) ||
      !iso(manifest.generatedAt))
    errors.push("ASSURANCE_MANIFEST_HEADER_INVALID");
  if (!Array.isArray(manifest?.sources) ||
      !Array.isArray(manifest?.events) ||
      !Array.isArray(manifest?.gaps))
    return [...errors, "ASSURANCE_MANIFEST_ARRAY_INVALID"];
  if (manifest.externalActions !== 0 ||
      manifest.independentProviderProof !== false ||
      manifest.signatureVerified !== false ||
      manifest.authenticity !== "UNSIGNED_LOCAL_CHECKSUM_ONLY" ||
      manifest.scope !== "SINGLE_ORGANIZATION_SINGLE_INCIDENT")
    errors.push("ASSURANCE_MANIFEST_FALSE_PROVIDER_CLAIM");
  if (manifest.recordCount !== manifest.sources.length ||
      manifest.actionCount < manifest.events.length ||
      manifest.sources.some(x =>
        x.rawPayloadIncluded !== false ||
        x.providerActionsPerformedByExport !== 0) ||
      manifest.events.some(e =>
        e.providerOutcomeIndependentlyProven !== false))
    errors.push("ASSURANCE_MANIFEST_CONTENT_INVALID");
  const tree = buildAssuranceMerkleTree(manifest.sources.map(s =>
    assuranceHash([s.recordDigest, s.tipEventDigest,
      s.eventInventoryDigest])));
  if (tree.root !== manifest.merkleRoot ||
      !Array.isArray(manifest.merkleNodes) ||
      assuranceHash(tree.nodes) !== assuranceHash(manifest.merkleNodes) ||
      manifest.auditTrailDigest !== assuranceHash(manifest.events))
    errors.push("ASSURANCE_MANIFEST_MERKLE_INVALID");
  if (!sha(manifest.digest) ||
      manifest.digest !== assuranceHash({
        ...manifest, digest: undefined,
      })) errors.push("ASSURANCE_MANIFEST_DIGEST_INVALID");
  return [...new Set(errors)];
}
export function compareAssuranceManifests(
  before: AssuranceManifest, after: AssuranceManifest,
): AssuranceComparison {
  if (verifyAssuranceManifest(before).length ||
      verifyAssuranceManifest(after).length)
    fail("ASSURANCE_DIFF_MANIFEST_INVALID");
  if (before.organizationId !== after.organizationId ||
      before.incidentId !== after.incidentId ||
      before.privacy !== after.privacy)
    fail("ASSURANCE_DIFF_CROSS_SCOPE");
  const old = new Map(before.sources.map(s => [s.recordId, s]));
  const current = new Map(after.sources.map(s => [s.recordId, s]));
  const oldGaps = new Set(before.gaps.map(x => x.id));
  const newGaps = new Set(after.gaps.map(x => x.id));
  return {
    schema: "cyberpilot.incident.assurance.diff.v1",
    organizationId: before.organizationId, incidentId: before.incidentId,
    previousDigest: before.digest, currentDigest: after.digest,
    addedSources: after.sources.filter(s => !old.has(s.recordId)),
    disappearedSources: before.sources.filter(s =>
      !current.has(s.recordId)),
    advancedSources: after.sources.filter(s =>
      old.has(s.recordId) && (
        old.get(s.recordId)!.recordRevision !== s.recordRevision ||
        old.get(s.recordId)!.tipEventDigest !== s.tipEventDigest))
      .map(s => ({
        recordId: s.recordId,
        oldRevision: old.get(s.recordId)!.recordRevision,
        newRevision: s.recordRevision,
        tipChanged: old.get(s.recordId)!.tipEventDigest !==
          s.tipEventDigest,
      })),
    newGaps: after.gaps.filter(x => !oldGaps.has(x.id)),
    noLongerVisibleGaps: before.gaps.filter(x =>
      !newGaps.has(x.id)),
    sourceRegressions: after.sources.filter(s =>
      old.has(s.recordId) && old.get(s.recordId)!.recordRevision >
        s.recordRevision).map(s => s.recordId),
    evidenceMayBeIncomplete: !before.eventInventoryComplete ||
      !after.eventInventoryComplete,
    providerContainmentProven: false,
  };
}
export function previewAssuranceReceipt(args: {
  manifest: AssuranceManifest; reviewedBy: string;
  checkedAt: string; reviewNote: string;
}): AssuranceReceipt {
  if (verifyAssuranceManifest(args.manifest).length ||
      !id(args.reviewedBy) || !iso(args.checkedAt) ||
      typeof args.reviewNote !== "string" ||
      args.reviewNote.trim().length < 8 ||
      args.reviewNote.length > 2000 ||
      args.checkedAt < args.manifest.generatedAt)
    fail("ASSURANCE_RECEIPT_PREVIEW_INVALID");
  const base = {
    schema: "cyberpilot.incident.assurance.receipt.v1" as const,
    organizationId: args.manifest.organizationId,
    incidentId: args.manifest.incidentId,
    manifestDigest: args.manifest.digest,
    merkleRoot: args.manifest.merkleRoot,
    reviewedBy: args.reviewedBy, checkedAt: args.checkedAt,
    reviewNote: args.reviewNote,
    claimsAccepted: "LOCAL_CONSISTENCY_ONLY" as const,
    independentProviderVerification: false as const,
    signed: false as const, persisted: false as const,
  };
  return { ...base, digest: assuranceHash(base) };
}
export function assuranceSourceCoverage(
  manifest: AssuranceManifest,
) {
  if (verifyAssuranceManifest(manifest).length)
    fail("ASSURANCE_COVERAGE_INVALID");
  return kinds.map(kind => ({
    kind, records: manifest.sources.filter(x => x.kind === kind).length,
    events: manifest.sources.filter(x => x.kind === kind)
      .reduce((sum, row) => sum + row.eventCount, 0),
    localChainsConsistent: manifest.sources.filter(x =>
      x.kind === kind && x.chainIntegrity === "CONSISTENT_LOCAL").length,
    missing: manifest.missingSourceFamilies.includes(kind),
    providerProofIndependentlyVerified: false as const,
  }));
}
export function assuranceGapQueue(manifest: AssuranceManifest) {
  if (verifyAssuranceManifest(manifest).length)
    fail("ASSURANCE_GAP_QUEUE_INVALID");
  return [...manifest.gaps].sort((a, b) => {
    const rank = { HIGH: 0, MEDIUM: 1, LOW: 2 };
    return rank[a.severity] - rank[b.severity] ||
      a.id.localeCompare(b.id);
  });
}
function safeCsv(value: string) {
  const v = /^\s*[=+@-]/.test(value) ? "'" + value : value;
  return '"' + v.replace(/"/g, '""') + '"';
}
export function exportAssuranceManifestCSV(manifest: AssuranceManifest) {
  if (verifyAssuranceManifest(manifest).length)
    fail("ASSURANCE_EXPORT_INVALID");
  const fields = [
    "recordId", "kind", "revision", "events", "sourceDigest",
    "eventInventoryDigest", "localChain", "rawPayloadIncluded",
    "providerProof",
  ];
  return [fields.join(","), ...manifest.sources.map(x => [
    x.recordId, x.kind, String(x.recordRevision), String(x.eventCount),
    x.sourceDigest, x.eventInventoryDigest, x.chainIntegrity,
    "false", "false",
  ].map(safeCsv).join(","))].join("\r\n") + "\r\n";
}
export function exportAssuranceGapCSV(manifest: AssuranceManifest) {
  if (verifyAssuranceManifest(manifest).length)
    fail("ASSURANCE_EXPORT_INVALID");
  const fields = [
    "gapId", "severity", "category", "source", "explanation",
    "requiredResponse", "independentProofNeeded",
  ];
  return [fields.join(","), ...manifest.gaps.map(x => [
    x.id, x.severity, x.category, x.sourceId ?? "",
    x.explanation, x.remediationNeeded,
    String(x.requiresIndependentEvidence),
  ].map(safeCsv).join(","))].join("\r\n") + "\r\n";
}
export function exportAssuranceManifestJSON(manifest: AssuranceManifest) {
  if (verifyAssuranceManifest(manifest).length)
    fail("ASSURANCE_EXPORT_INVALID");
  return JSON.stringify(manifest, null, 2);
}
export function assuranceReportSummary(manifest: AssuranceManifest) {
  if (verifyAssuranceManifest(manifest).length)
    fail("ASSURANCE_SUMMARY_INVALID");
  return {
    schema: "cyberpilot.incident.assurance.summary.v1" as const,
    incidentId: manifest.incidentId,
    recordCount: manifest.recordCount,
    eventCount: manifest.actionCount,
    providerActions: 0 as const,
    signed: false as const,
    health: manifest.overallIntegrity,
    gaps: manifest.gaps.length,
    blockingGaps: manifest.gaps.filter(x =>
      x.severity === "HIGH").length,
    independentReceiptsValidatedByAPI: 0 as const,
    localChainChecked: true as const,
    sourceFamilies: assuranceSourceCoverage(manifest),
    manifestDigest: manifest.digest,
    merkleRoot: manifest.merkleRoot,
  };
}
