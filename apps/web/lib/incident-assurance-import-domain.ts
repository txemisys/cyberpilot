import {
  assuranceHash,
  verifyAssuranceManifest,
  type AssuranceManifest,
  type AssuranceSource,
  type AssuranceEvent,
} from "./incident-assurance-bundle-domain";

const families = ["INVESTIGATION", "CORRELATION", "SHIFT", "VERIFICATION"] as const;
const gapCategories = [
  "SOURCE_ABSENT", "UNVERIFIED_PROVIDER", "UNKNOWN_COVERAGE",
  "TIMELINE_CONFLICT", "UNACKNOWLEDGED_SHIFT", "PENDING_REVIEW",
  "UNSIGNED_PACKAGE", "UNREVIEWED_CLAIM",
] as const;
const integrityValues = ["CONSISTENT_LOCAL", "SOURCE_INCOMPLETE", "CONFLICT"] as const;
const basisValues = ["LOCAL_LEDGER", "SOURCE_SNAPSHOT", "HUMAN_REVIEWED_REFERENCE", "UNKNOWN"] as const;
const sha = (v: unknown): v is string =>
  typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
const id = (v: unknown): v is string =>
  typeof v === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
const iso = (v: unknown): v is string =>
  typeof v === "string" && Number.isFinite(Date.parse(v)) &&
  new Date(v).toISOString() === v;
const integer = (v: unknown, low: number, high: number): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= low && v <= high;
const nullable = (v: unknown, predicate: (x: unknown) => boolean) =>
  v === null || predicate(v);
const oneOf = (v: unknown, xs: readonly string[]) =>
  typeof v === "string" && xs.includes(v);
const text = (v: unknown, limit: number) =>
  typeof v === "string" && v.trim().length > 0 && v.length <= limit &&
  !/[\u0000-\u001f\u007f]/.test(v);
type Obj = Record<string, unknown>;
function object(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v) &&
    (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);
}
function exact(o: Obj, keys: readonly string[]): boolean {
  return Object.keys(o).length === keys.length &&
    keys.every(k => Object.prototype.hasOwnProperty.call(o, k));
}
const manifestKeys = [
  "schema", "organizationId", "incidentId", "generatedAt",
  "sourceIncidentRevision", "sourceIncidentDigest", "operationsDigest",
  "policyDigest", "privacy", "sources", "events", "gaps", "merkleNodes",
  "merkleRoot", "auditTrailDigest", "recordCount", "actionCount",
  "conflictCount", "missingSourceFamilies", "eventInventoryComplete",
  "gapInventoryComplete", "missingEvidenceCount", "overallIntegrity",
  "authenticity", "scope", "externalActions", "independentProviderProof",
  "signatureVerified", "digest",
] as const;
const sourceKeys = [
  "recordId", "kind", "incidentId", "firstEventAt", "latestEventAt",
  "recordRevision", "eventCount", "recordDigest", "sourceDigest",
  "rootEventDigest", "tipEventDigest", "eventInventoryDigest",
  "chainIntegrity", "basis", "providerActionsPerformedByExport", "rawPayloadIncluded",
] as const;
const eventKeys = [
  "id", "recordId", "kind", "revision", "occurredAt", "action",
  "actorReference", "beforeDigest", "afterDigest", "previousEventDigest",
  "eventDigest", "providerOutcomeIndependentlyProven",
] as const;
const gapKeys = [
  "id", "sourceId", "kind", "severity", "category", "explanation",
  "remediationNeeded", "requiresIndependentEvidence",
] as const;
const nodeKeys = ["index", "hash", "sourceIds", "height"] as const;

export const ASSURANCE_IMPORT_MAX_BYTES = 4 * 1024 * 1024;
export const ASSURANCE_IMPORT_MAX_SOURCES = 200;
export const ASSURANCE_IMPORT_MAX_EVENTS = 10000;
export const ASSURANCE_IMPORT_MAX_GAPS = 1500;
const MAX_NODES = 512;

export type AssuranceImportScope = {
  organizationId: string;
  incidentId: string;
  allowInternalIdentifiers: boolean;
  checkedAt: string;
};
export type AssuranceImportIssue = {
  code: string;
  sourceIndex: number | null;
  eventIndex: number | null;
};
export type AssuranceSourceCheck = {
  sourceIndex: number;
  kind: string;
  declaredEvents: number;
  includedEvents: number;
  chain: "LINKS_MATCH" | "OMITTED" | "INCONSISTENT";
};
export type AssuranceImportResult = {
  schema: "cyberpilot.assurance.import.result.v1";
  status: "REJECTED" | "INCOMPLETE" | "CONSISTENT_UNSIGNED";
  checkedAt: string;
  manifestDigest: string | null;
  merkleRoot: string | null;
  issues: AssuranceImportIssue[];
  sourceChecks: AssuranceSourceCheck[];
  declaredEvents: number;
  includedEvents: number;
  sourcePayloadsVerified: false;
  signatureVerified: false;
  providerEffectsVerified: false;
  externalActions: 0;
  resultDigest: string;
};
function header(o: Obj): boolean {
  return exact(o, manifestKeys) &&
    o.schema === "cyberpilot.incident.assurance.bundle.v1" &&
    id(o.organizationId) && id(o.incidentId) && iso(o.generatedAt) &&
    integer(o.sourceIncidentRevision, 1, Number.MAX_SAFE_INTEGER) &&
    sha(o.sourceIncidentDigest) && sha(o.operationsDigest) && sha(o.policyDigest) &&
    oneOf(o.privacy, ["PSEUDONYMIZED", "INTERNAL_IDENTIFIERS"]) &&
    sha(o.merkleRoot) && sha(o.auditTrailDigest) && sha(o.digest) &&
    integer(o.recordCount, 0, ASSURANCE_IMPORT_MAX_SOURCES) &&
    integer(o.actionCount, 0, ASSURANCE_IMPORT_MAX_EVENTS) &&
    integer(o.conflictCount, 0, ASSURANCE_IMPORT_MAX_SOURCES) &&
    integer(o.missingEvidenceCount, 0, Number.MAX_SAFE_INTEGER) &&
    typeof o.eventInventoryComplete === "boolean" &&
    typeof o.gapInventoryComplete === "boolean" &&
    oneOf(o.overallIntegrity, integrityValues) &&
    o.authenticity === "UNSIGNED_LOCAL_CHECKSUM_ONLY" &&
    o.scope === "SINGLE_ORGANIZATION_SINGLE_INCIDENT" &&
    o.externalActions === 0 && o.independentProviderProof === false &&
    o.signatureVerified === false;
}
function validSource(v: unknown): boolean {
  return object(v) && exact(v, sourceKeys) &&
    id(v.recordId) && id(v.incidentId) && oneOf(v.kind, families) &&
    nullable(v.firstEventAt, iso) && nullable(v.latestEventAt, iso) &&
    integer(v.recordRevision, 1, ASSURANCE_IMPORT_MAX_EVENTS) &&
    integer(v.eventCount, 1, ASSURANCE_IMPORT_MAX_EVENTS) &&
    sha(v.recordDigest) && sha(v.sourceDigest) &&
    sha(v.rootEventDigest) && sha(v.tipEventDigest) &&
    sha(v.eventInventoryDigest) && oneOf(v.chainIntegrity, integrityValues) &&
    oneOf(v.basis, basisValues) && v.providerActionsPerformedByExport === 0 &&
    v.rawPayloadIncluded === false;
}
function validEvent(v: unknown): boolean {
  return object(v) && exact(v, eventKeys) && id(v.id) && id(v.recordId) &&
    oneOf(v.kind, families) && integer(v.revision, 1, ASSURANCE_IMPORT_MAX_EVENTS) &&
    iso(v.occurredAt) && text(v.action, 128) && id(v.actorReference) &&
    nullable(v.beforeDigest, sha) && sha(v.afterDigest) &&
    nullable(v.previousEventDigest, sha) && sha(v.eventDigest) &&
    v.providerOutcomeIndependentlyProven === false;
}
function validGap(v: unknown): boolean {
  return object(v) && exact(v, gapKeys) && id(v.id) &&
    nullable(v.sourceId, id) && nullable(v.kind, x => oneOf(x, families)) &&
    oneOf(v.severity, ["LOW", "MEDIUM", "HIGH"]) &&
    oneOf(v.category, gapCategories) &&
    text(v.explanation, 4000) && text(v.remediationNeeded, 4000) &&
    typeof v.requiresIndependentEvidence === "boolean";
}
function validNode(v: unknown): boolean {
  return object(v) && exact(v, nodeKeys) &&
    integer(v.index, 0, ASSURANCE_IMPORT_MAX_SOURCES) &&
    integer(v.height, 0, 16) && sha(v.hash) &&
    Array.isArray(v.sourceIds) && v.sourceIds.length > 0 &&
    v.sourceIds.length <= 256 &&
    v.sourceIds.every(x => typeof x === "string" && /^\d{1,3}$/.test(x));
}
function boundedArray(v: unknown, limit: number): v is unknown[] {
  return Array.isArray(v) && v.length <= limit;
}
function checkShape(v: unknown): v is AssuranceManifest {
  if (!object(v) || !header(v)) return false;
  if (!boundedArray(v.sources, ASSURANCE_IMPORT_MAX_SOURCES) ||
      !boundedArray(v.events, ASSURANCE_IMPORT_MAX_EVENTS) ||
      !boundedArray(v.gaps, ASSURANCE_IMPORT_MAX_GAPS) ||
      !boundedArray(v.merkleNodes, MAX_NODES) ||
      !boundedArray(v.missingSourceFamilies, families.length)) return false;
  return v.sources.every(validSource) && v.events.every(validEvent) &&
    v.gaps.every(validGap) && v.merkleNodes.every(validNode) &&
    v.missingSourceFamilies.every(x => oneOf(x, families));
}
function pseudonym(organizationId: string, value: string) {
  return "ref:" + assuranceHash([organizationId, value]).slice(0, 24);
}
const isPseudonym = (value: string) => /^ref:[a-f0-9]{24}$/.test(value);
function issue(code: string, sourceIndex: number | null = null,
  eventIndex: number | null = null): AssuranceImportIssue {
  return { code, sourceIndex, eventIndex };
}
function inspectSource(
  source: AssuranceSource, events: Array<{ value: AssuranceEvent; index: number }>,
  index: number, generatedAt: string,
): { check: AssuranceSourceCheck; issues: AssuranceImportIssue[] } {
  const issues: AssuranceImportIssue[] = [];
  const add = (code: string, eventIndex: number | null = null) =>
    issues.push(issue(code, index, eventIndex));
  const check: AssuranceSourceCheck = {
    sourceIndex: index, kind: source.kind, declaredEvents: source.eventCount,
    includedEvents: events.length, chain: "INCONSISTENT",
  };
  if (source.recordRevision !== source.eventCount)
    add("SOURCE_REVISION_COUNT_MISMATCH");
  if (source.firstEventAt === null || source.latestEventAt === null ||
      source.firstEventAt > source.latestEventAt || source.latestEventAt > generatedAt)
    add("SOURCE_TIME_RANGE_INVALID");
  if (source.chainIntegrity !== "CONSISTENT_LOCAL" || source.basis !== "LOCAL_LEDGER")
    add("SOURCE_CHAIN_NOT_DECLARED_CONSISTENT");
  if (events.length === 0) {
    check.chain = issues.length ? "INCONSISTENT" : "OMITTED";
    return { check, issues };
  }
  if (events.length !== source.eventCount) add("SOURCE_EVENT_COUNT_MISMATCH");
  const hashes = new Set<string>();
  const ids = new Set<string>();
  let previous: AssuranceEvent | undefined;
  for (const [position, item] of events.entries()) {
    const event = item.value;
    if (event.kind !== source.kind) add("EVENT_KIND_MISMATCH", item.index);
    if (event.revision !== position + 1) add("EVENT_REVISION_GAP", item.index);
    if (ids.has(event.id) || hashes.has(event.eventDigest))
      add("EVENT_DUPLICATE", item.index);
    ids.add(event.id);
    hashes.add(event.eventDigest);
    if (event.previousEventDigest !== (previous?.eventDigest ?? null))
      add("EVENT_PREVIOUS_LINK_MISMATCH", item.index);
    if (event.beforeDigest !== (previous?.afterDigest ?? null))
      add("EVENT_SNAPSHOT_LINK_MISMATCH", item.index);
    if (event.occurredAt > generatedAt ||
        (previous && event.occurredAt < previous.occurredAt))
      add("EVENT_TIME_ORDER_INVALID", item.index);
    previous = event;
  }
  const first = events[0]?.value;
  const last = events.at(-1)?.value;
  if (source.rootEventDigest !== first?.eventDigest ||
      source.tipEventDigest !== last?.eventDigest)
    add("SOURCE_CHAIN_ENDPOINT_MISMATCH");
  if (source.recordDigest !== last?.afterDigest)
    add("SOURCE_SNAPSHOT_ENDPOINT_MISMATCH");
  if (source.firstEventAt !== first?.occurredAt ||
      source.latestEventAt !== last?.occurredAt)
    add("SOURCE_EVENT_TIME_MISMATCH");
  if (source.eventInventoryDigest !== assuranceHash(events.map(x => x.value.eventDigest)))
    add("SOURCE_EVENT_INVENTORY_DIGEST_MISMATCH");
  check.chain = issues.length ? "INCONSISTENT" : "LINKS_MATCH";
  return { check, issues };
}
function result(
  scope: AssuranceImportScope, manifest: AssuranceManifest | null,
  status: AssuranceImportResult["status"], issues: AssuranceImportIssue[],
  sourceChecks: AssuranceSourceCheck[],
): AssuranceImportResult {
  const base = {
    schema: "cyberpilot.assurance.import.result.v1" as const,
    status, checkedAt: scope.checkedAt,
    manifestDigest: manifest?.digest ?? null,
    merkleRoot: manifest?.merkleRoot ?? null,
    issues: issues.slice(0, 200),
    sourceChecks,
    declaredEvents: manifest?.actionCount ?? 0,
    includedEvents: manifest?.events.length ?? 0,
    sourcePayloadsVerified: false as const,
    signatureVerified: false as const,
    providerEffectsVerified: false as const,
    externalActions: 0 as const,
  };
  return { ...base, resultDigest: assuranceHash(base) };
}
/**
 * The projected event hashes cannot be recomputed from a pseudonymized package
 * because the original command IDs, actors and payloads are absent. This
 * verifier checks structural links and package checksums, never authenticity.
 */
export function verifyImportedAssurance(
  input: unknown, scope: AssuranceImportScope,
): AssuranceImportResult {
  if (!id(scope.organizationId) || !id(scope.incidentId) ||
      !iso(scope.checkedAt) || typeof scope.allowInternalIdentifiers !== "boolean")
    throw new Error("ASSURANCE_IMPORT_SCOPE_INVALID");
  if (!checkShape(input))
    return result(scope, null, "REJECTED", [issue("IMPORT_SHAPE_INVALID")], []);
  const m = input;
  if (m.organizationId !== scope.organizationId || m.incidentId !== scope.incidentId ||
      (m.privacy === "INTERNAL_IDENTIFIERS" && !scope.allowInternalIdentifiers))
    return result(scope, null, "REJECTED", [issue("IMPORT_SCOPE_DENIED")], []);
  const issues: AssuranceImportIssue[] = [];
  const add = (code: string, sourceIndex: number | null = null,
    eventIndex: number | null = null) => issues.push(issue(code, sourceIndex, eventIndex));
  if (m.generatedAt > scope.checkedAt) add("MANIFEST_FUTURE");
  try {
    for (const code of verifyAssuranceManifest(m)) add(code);
  } catch {
    add("MANIFEST_VERIFICATION_FAILED");
  }
  const expectedIncident = m.privacy === "PSEUDONYMIZED"
    ? pseudonym(m.organizationId, m.incidentId) : m.incidentId;
  const indexes = new Map<string, number>();
  const sourcesById = new Map<string, Array<{ value: AssuranceEvent; index: number }>>();
  for (const [i, s] of m.sources.entries()) {
    if (indexes.has(s.recordId)) add("SOURCE_DUPLICATE", i);
    indexes.set(s.recordId, i);
    if (s.incidentId !== expectedIncident) add("SOURCE_SCOPE_MISMATCH", i);
    if (m.privacy === "PSEUDONYMIZED" && !isPseudonym(s.recordId))
      add("SOURCE_PRIVACY_MISMATCH", i);
  }
  for (const [i, e] of m.events.entries()) {
    if (!indexes.has(e.recordId)) {
      add("EVENT_ORPHAN", null, i);
      continue;
    }
    if (!isPseudonym(e.id) ||
        (m.privacy === "PSEUDONYMIZED" && !isPseudonym(e.actorReference)))
      add("EVENT_PRIVACY_MISMATCH", indexes.get(e.recordId) ?? null, i);
    const bucket = sourcesById.get(e.recordId) ?? [];
    bucket.push({ value: e, index: i });
    sourcesById.set(e.recordId, bucket);
  }
  const sourceChecks: AssuranceSourceCheck[] = [];
  for (const [i, s] of m.sources.entries()) {
    const checked = inspectSource(s, sourcesById.get(s.recordId) ?? [], i, m.generatedAt);
    sourceChecks.push(checked.check);
    issues.push(...checked.issues);
  }
  if (m.actionCount !== m.sources.reduce((sum, s) => sum + s.eventCount, 0))
    add("MANIFEST_EVENT_TOTAL_MISMATCH");
  if (m.conflictCount !== m.sources.filter(s => s.chainIntegrity === "CONFLICT").length)
    add("MANIFEST_CONFLICT_TOTAL_MISMATCH");
  const expectedMissing = families.filter(k => !m.sources.some(s => s.kind === k));
  if (assuranceHash(expectedMissing) !== assuranceHash(m.missingSourceFamilies))
    add("MANIFEST_MISSING_FAMILIES_MISMATCH");
  const gaps = new Set<string>();
  for (const g of m.gaps) {
    if (gaps.has(g.id)) add("GAP_DUPLICATE");
    gaps.add(g.id);
    if (g.sourceId !== null && !indexes.has(g.sourceId)) add("GAP_ORPHAN");
    if (g.sourceId !== null && g.kind !== m.sources[indexes.get(g.sourceId) ?? -1]?.kind)
      add("GAP_KIND_MISMATCH");
  }
  if (m.gapInventoryComplete && !m.gaps.some(g => g.category === "UNSIGNED_PACKAGE"))
    add("UNSIGNED_WARNING_MISSING");
  const omitted = sourceChecks.some(s => s.chain === "OMITTED");
  if (m.events.length > 0 && omitted) add("PARTIAL_EVENT_PROJECTION");
  if (m.overallIntegrity === "CONSISTENT_LOCAL" &&
      (!m.eventInventoryComplete || !m.gapInventoryComplete || expectedMissing.length > 0))
    add("MANIFEST_INTEGRITY_OVERCLAIM");
  if (issues.length)
    return result(scope, m, "REJECTED", issues, sourceChecks);
  const complete = m.eventInventoryComplete && m.gapInventoryComplete &&
    !omitted && m.overallIntegrity === "CONSISTENT_LOCAL";
  return result(scope, m, complete ? "CONSISTENT_UNSIGNED" : "INCOMPLETE", [], sourceChecks);
}
export function parseAndVerifyAssurance(
  raw: string, scope: AssuranceImportScope,
): AssuranceImportResult {
  if (typeof raw !== "string" || Buffer.byteLength(raw, "utf8") > ASSURANCE_IMPORT_MAX_BYTES)
    return result(scope, null, "REJECTED", [issue("IMPORT_BYTE_LIMIT")], []);
  let parsed: unknown;
  try { parsed = JSON.parse(raw); }
  catch { return result(scope, null, "REJECTED", [issue("IMPORT_JSON_INVALID")], []); }
  return verifyImportedAssurance(parsed, scope);
}
