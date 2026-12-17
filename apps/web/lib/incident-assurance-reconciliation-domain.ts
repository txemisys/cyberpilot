import { assuranceHash, type AssuranceManifest, type AssuranceSource } from "./incident-assurance-bundle-domain";
import { coordinationDigest, verifyCoordinationHistory,
  type CoordinationEnvelope, type CoordinationReceipt, type CoordinationKind } from "./incident-coordination-ledger-domain";
import { ASSURANCE_IMPORT_MAX_EVENTS, ASSURANCE_IMPORT_MAX_SOURCES } from "./incident-assurance-import-domain";

export type InventorySource = {
  reference: string; kind: CoordinationKind; revision: number; events: number;
  snapshotDigest: string; sourceDigest: string; firstEventDigest: string | null;
  lastEventDigest: string | null; eventsDigest: string; firstAt: string | null; lastAt: string | null;
};
export type CustodyInventory = {
  schema: "cyberpilot.assurance.inventory.v1"; organizationReference: string;
  incidentReference: string; sources: InventorySource[]; digest: string;
};
export type ReconciliationStatus = "MATCH" | "CHANGED" | "ADDED" | "MISSING";
export type ReconciliationDifference = {
  reference: string; kind: CoordinationKind; status: ReconciliationStatus;
  importedRevision: number | null; currentRevision: number | null;
  importedEvents: number | null; currentEvents: number | null;
  changedFields: Array<"KIND" | "REVISION" | "EVENT_COUNT" | "SNAPSHOT_DIGEST" | "SOURCE_DIGEST" |
    "FIRST_EVENT" | "LAST_EVENT" | "EVENT_INVENTORY" | "FIRST_TIMESTAMP" | "LAST_TIMESTAMP">;
};
const kinds = ["INVESTIGATION", "CORRELATION", "SHIFT", "VERIFICATION"];
const ref = (v: unknown): v is string => typeof v === "string" && /^ref:[a-f0-9]{24}$/.test(v);
const hash = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
const timestamp = (v: unknown): v is string => typeof v === "string" &&
  Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
const nullable = (v: unknown, check: (v: unknown) => boolean) => v === null || check(v);
const count = (v: unknown, max: number): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v > 0 && v <= max;
function fail(code: string): never { throw Error("ASSURANCE_RECONCILIATION_" + code); }
export function reconciliationReference(org: string, value: string) {
  return "ref:" + assuranceHash([org, value]).slice(0, 24);
}
function sortSources(sources: InventorySource[]) {
  return [...sources].sort((a, b) => a.reference.localeCompare(b.reference));
}
export function verifyCustodyInventory(value: CustodyInventory): boolean {
  try {
    if (!value || value.schema !== "cyberpilot.assurance.inventory.v1" ||
        !ref(value.organizationReference) || !ref(value.incidentReference) ||
        !Array.isArray(value.sources) || value.sources.length > ASSURANCE_IMPORT_MAX_SOURCES ||
        value.digest !== assuranceHash({ ...value, digest: undefined })) return false;
    let previous = "", total = 0;
    for (const item of value.sources) {
      if (!item || !ref(item.reference) || item.reference <= previous ||
          !kinds.includes(item.kind) || !count(item.revision, ASSURANCE_IMPORT_MAX_EVENTS) ||
          !count(item.events, ASSURANCE_IMPORT_MAX_EVENTS) || item.events !== item.revision ||
          !hash(item.snapshotDigest) || !hash(item.sourceDigest) || !hash(item.eventsDigest) ||
          !nullable(item.firstEventDigest, hash) || !nullable(item.lastEventDigest, hash) ||
          !nullable(item.firstAt, timestamp) || !nullable(item.lastAt, timestamp) ||
          !item.firstEventDigest || !item.lastEventDigest || !item.firstAt || !item.lastAt ||
          item.firstAt > item.lastAt) return false;
      previous = item.reference; total += item.events;
    }
    return total <= ASSURANCE_IMPORT_MAX_EVENTS;
  } catch { return false; }
}
function inventory(org: string, incidentId: string, sources: InventorySource[]): CustodyInventory {
  const base = { schema: "cyberpilot.assurance.inventory.v1" as const,
    organizationReference: reconciliationReference(org, org),
    incidentReference: reconciliationReference(org, incidentId), sources: sortSources(sources) };
  const result = { ...base, digest: assuranceHash(base) };
  if (!verifyCustodyInventory(result)) return fail("INVENTORY_INVALID");
  return result;
}
function fromManifestSource(org: string, privacy: AssuranceManifest["privacy"], source: AssuranceSource): InventorySource {
  return { reference: privacy === "PSEUDONYMIZED" ? source.recordId : reconciliationReference(org, source.recordId),
    kind: source.kind, revision: source.recordRevision, events: source.eventCount,
    snapshotDigest: source.recordDigest, sourceDigest: source.sourceDigest,
    firstEventDigest: source.rootEventDigest, lastEventDigest: source.tipEventDigest,
    eventsDigest: source.eventInventoryDigest, firstAt: source.firstEventAt, lastAt: source.latestEventAt };
}
/** Called only after the strict manifest verifier has accepted the manifest shape.
 * No original source payload, event actor or customer title is retained. */
export function captureImportedCustodyInventory(manifest: AssuranceManifest) {
  if (!manifest || !Array.isArray(manifest.sources) || manifest.sources.length > ASSURANCE_IMPORT_MAX_SOURCES ||
      manifest.recordCount !== manifest.sources.length) return fail("MANIFEST_INVALID");
  return inventory(manifest.organizationId, manifest.incidentId,
    manifest.sources.map(source => fromManifestSource(manifest.organizationId, manifest.privacy, source)));
}
export function captureCurrentCustodyInventory(org: string, incidentId: string,
  entries: Array<{ snapshot: CoordinationEnvelope<unknown>; events: CoordinationReceipt[] }>) {
  if (entries.length > ASSURANCE_IMPORT_MAX_SOURCES) return fail("SOURCE_LIMIT");
  let total = 0;
  const sources = entries.map(({ snapshot, events }): InventorySource => {
    if (snapshot.organizationId !== org || snapshot.incidentId !== incidentId ||
        verifyCoordinationHistory(snapshot, events).length) return fail("SOURCE_INTEGRITY_INVALID");
    total += events.length;
    if (total > ASSURANCE_IMPORT_MAX_EVENTS) return fail("EVENT_LIMIT");
    const sorted = [...events].sort((a, b) => a.revision - b.revision);
    return { reference: reconciliationReference(org, snapshot.id), kind: snapshot.kind,
      revision: snapshot.revision, events: sorted.length, snapshotDigest: coordinationDigest(snapshot),
      sourceDigest: snapshot.sourceDigest, firstEventDigest: sorted[0]?.eventDigest ?? null,
      lastEventDigest: sorted.at(-1)?.eventDigest ?? null, eventsDigest: assuranceHash(sorted.map(e => e.eventDigest)),
      firstAt: sorted.map(e => e.at).sort()[0] ?? null, lastAt: sorted.map(e => e.at).sort().at(-1) ?? null };
  });
  return inventory(org, incidentId, sources);
}
export function reconcileCustodyInventory(imported: CustodyInventory | null, current: CustodyInventory) {
  if (!verifyCustodyInventory(current) || imported && !verifyCustodyInventory(imported))
    return fail("INVENTORY_INVALID");
  if (imported && (imported.organizationReference !== current.organizationReference ||
      imported.incidentReference !== current.incidentReference)) return fail("SCOPE_DENIED");
  const mapImported = new Map(imported?.sources.map(x => [x.reference, x]) ?? []);
  const mapCurrent = new Map(current.sources.map(x => [x.reference, x]));
  const differences: ReconciliationDifference[] = [];
  const refs = [...new Set([...mapImported.keys(), ...mapCurrent.keys()])].sort();
  if (imported) {
    for (const reference of refs) {
      const old = mapImported.get(reference), now = mapCurrent.get(reference);
      const changedFields: ReconciliationDifference["changedFields"] = [];
      if (old && now) {
        if (old.kind !== now.kind) changedFields.push("KIND");
        if (old.revision !== now.revision) changedFields.push("REVISION");
        if (old.events !== now.events) changedFields.push("EVENT_COUNT");
        if (old.snapshotDigest !== now.snapshotDigest) changedFields.push("SNAPSHOT_DIGEST");
        if (old.sourceDigest !== now.sourceDigest) changedFields.push("SOURCE_DIGEST");
        if (old.firstEventDigest !== now.firstEventDigest) changedFields.push("FIRST_EVENT");
        if (old.lastEventDigest !== now.lastEventDigest) changedFields.push("LAST_EVENT");
        if (old.eventsDigest !== now.eventsDigest) changedFields.push("EVENT_INVENTORY");
        if (old.firstAt !== now.firstAt) changedFields.push("FIRST_TIMESTAMP");
        if (old.lastAt !== now.lastAt) changedFields.push("LAST_TIMESTAMP");
      }
      differences.push({ reference, kind: (now ?? old)!.kind,
        status: !old ? "ADDED" : !now ? "MISSING" : changedFields.length ? "CHANGED" : "MATCH",
        importedRevision: old?.revision ?? null, currentRevision: now?.revision ?? null,
        importedEvents: old?.events ?? null, currentEvents: now?.events ?? null, changedFields });
    }
  }
  const counts = { MATCH: 0, CHANGED: 0, ADDED: 0, MISSING: 0 };
  for (const diff of differences) counts[diff.status]++;
  const status = !imported ? "NOT_CAPTURED" as const :
    counts.CHANGED || counts.ADDED || counts.MISSING ? "DRIFT" as const : "MATCH" as const;
  const base = { schema: "cyberpilot.assurance.reconciliation.v1" as const,
    status, incidentReference: current.incidentReference,
    importedDigest: imported?.digest ?? null, currentDigest: current.digest,
    importedCount: imported?.sources.length ?? null, currentCount: current.sources.length,
    counts, differences, sourcePayloadsVerified: false as const,
    providerEffectsVerified: false as const, originalIdentifiersIncluded: false as const };
  return { ...base, digest: assuranceHash(base) };
}
export type CustodyReconciliation = ReturnType<typeof reconcileCustodyInventory>;
