import { describe, expect, it } from "vitest";
import { createCoordination, coordinationDigest, makeCoordinationEvent } from "./incident-coordination-ledger-domain";
import { assuranceHash, type AssuranceManifest, type AssuranceSource } from "./incident-assurance-bundle-domain";
import { captureCurrentCustodyInventory, captureImportedCustodyInventory, reconcileCustodyInventory,
  reconciliationReference, verifyCustodyInventory } from "./incident-assurance-reconciliation-domain";

const org = "org-test", inc = "incident-test", at = "2026-12-17T12:00:00.000Z";
const sha = "a".repeat(64);
function fixture(id = "record-test", organizationId = org) {
  const root = createCoordination({ id, organizationId, incidentId: inc, kind: "INVESTIGATION",
    state: "OPEN", sourceDigest: sha, actorId: "actor-test", commandId: "create-test", at,
    payload: { privateText: "do not disclose" } });
  return { snapshot: root.snapshot, events: [root.event] };
}
function manifest(source: ReturnType<typeof fixture>, privacy: AssuranceManifest["privacy"] = "PSEUDONYMIZED") {
  const { snapshot, events } = source;
  const row: AssuranceSource = {
    recordId: privacy === "PSEUDONYMIZED" ? reconciliationReference(org, snapshot.id) : snapshot.id,
    incidentId: privacy === "PSEUDONYMIZED" ? reconciliationReference(org, inc) : inc,
    kind: snapshot.kind, recordRevision: snapshot.revision, eventCount: events.length,
    recordDigest: coordinationDigest(snapshot), sourceDigest: snapshot.sourceDigest,
    rootEventDigest: events[0]!.eventDigest, tipEventDigest: events.at(-1)!.eventDigest,
    eventInventoryDigest: assuranceHash(events.map(e => e.eventDigest)), firstEventAt: at, latestEventAt: at,
    chainIntegrity: "CONSISTENT_LOCAL", basis: "LOCAL_LEDGER", providerActionsPerformedByExport: 0, rawPayloadIncluded: false,
  };
  return { organizationId: org, incidentId: inc, sources: [row], recordCount: 1, privacy } as AssuranceManifest;
}
describe("custody current inventory reconciliation", () => {
  it("matches an authenticated local chain in both export privacy modes with no original payload", () => {
    const entry = fixture();
    const current = captureCurrentCustodyInventory(org, inc, [entry]);
    for (const privacy of ["PSEUDONYMIZED", "INTERNAL_IDENTIFIERS"] as const) {
      const imported = captureImportedCustodyInventory(manifest(entry, privacy));
      expect(imported.digest).toBe(current.digest);
      const result = reconcileCustodyInventory(imported, current);
      expect(result.status).toBe("MATCH");
      expect(result.counts.MATCH).toBe(1);
      expect(result.providerEffectsVerified).toBe(false);
      expect(JSON.stringify(imported).includes(entry.snapshot.id)).toBe(false);
      expect(JSON.stringify(imported).includes("do not disclose")).toBe(false);
    }
  });
  it("detects a changed ledger even at the same incident revision", () => {
    const entry = fixture(), imported = captureImportedCustodyInventory(manifest(entry));
    const next = { ...entry.snapshot, revision: 2, updatedAt: "2026-12-17T12:01:00.000Z",
      payload: { privateText: "changed" } };
    const event = makeCoordinationEvent({ snapshot: next, beforeDigest: coordinationDigest(entry.snapshot),
      afterDigest: coordinationDigest(next), commandId: "mutate-test", actorId: "actor-test",
      at: next.updatedAt, operation: "UPDATE", previousEventDigest: entry.events[0]!.eventDigest });
    const current = captureCurrentCustodyInventory(org, inc, [{ snapshot: next, events: [...entry.events, event] }]);
    const result = reconcileCustodyInventory(imported, current);
    expect(result.status).toBe("DRIFT");
    expect(result.differences[0]?.changedFields).toContain("REVISION");
    expect(result.differences[0]?.changedFields).toContain("EVENT_INVENTORY");
  });
  it("detects added and missing records and old receipts", () => {
    const imported = captureImportedCustodyInventory(manifest(fixture()));
    const current = captureCurrentCustodyInventory(org, inc, [fixture("record-new")]);
    const result = reconcileCustodyInventory(imported, current);
    expect(result.counts.ADDED).toBe(1);
    expect(result.counts.MISSING).toBe(1);
    expect(reconcileCustodyInventory(null, current).status).toBe("NOT_CAPTURED");
  });
  it("refuses altered fingerprints, duplicate references and foreign sources", () => {
    const current = captureCurrentCustodyInventory(org, inc, [fixture()]);
    expect(verifyCustodyInventory({ ...current, digest: "0".repeat(64) })).toBe(false);
    expect(() => captureCurrentCustodyInventory(org, inc, [fixture(), fixture()])).toThrow("INVENTORY_INVALID");
    expect(() => captureCurrentCustodyInventory(org, inc, [fixture("foreign-record", "foreign-org")])).toThrow("SOURCE_INTEGRITY");
    const corrupted = fixture();
    corrupted.events[0]!.eventDigest = "0".repeat(64);
    expect(() => captureCurrentCustodyInventory(org, inc, [corrupted])).toThrow("SOURCE_INTEGRITY");
  });
});
