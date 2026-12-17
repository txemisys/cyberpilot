import { describe, expect, it } from "vitest";
import { assuranceHash } from "./incident-assurance-bundle-domain";
import { captureCurrentCustodyInventory } from "./incident-assurance-reconciliation-domain";
import { buildCustodyReview, classifyCustodyReview } from "./incident-assurance-custody-review-domain";
import type { AssuranceImportReceipt } from "./incident-assurance-import-service";
const at = "2026-12-17T12:00:00.000Z", sha = "a".repeat(64);
const current = captureCurrentCustodyInventory("tenant-test", "incident-test", []);
function fixture(patch: Partial<AssuranceImportReceipt> = {}) {
  const result = { schema: "cyberpilot.assurance.import.result.v1" as const, status: "CONSISTENT_UNSIGNED" as const,
    checkedAt: at, manifestDigest: sha, merkleRoot: sha, issues: [], sourceChecks: [], declaredEvents: 0,
    includedEvents: 0, sourcePayloadsVerified: false as const, signatureVerified: false as const,
    providerEffectsVerified: false as const, externalActions: 0 as const };
  const base = { schema: "cyberpilot.assurance.import.receipt.v1" as const, attemptId: "attempt-test",
    incidentReference: sha, actorReference: sha, incidentRevision: 1, checkedAt: at, inputDigest: sha,
    result: { ...result, resultDigest: assuranceHash(result) }, verifierVersion: 4 as const, inventory: current,
    sourceIncidentRevision: 1, sourceIncidentDigest: sha, persisted: true as const, providerEffectsVerified: false as const,
    ...patch };
  return { receipt: { ...base, digest: assuranceHash(base) }, importerActive: true, trustCurrent: true };
}
const scope = { incidentRevision: 1, incidentDigest: sha, checkedAt: at, current };
describe("current custody review", () => {
  it("separates current unsigned checks from missing or stale sources", () => {
    expect(classifyCustodyReview({ ...scope, ...fixture() }).status).toBe("CURRENT_UNSIGNED");
    expect(classifyCustodyReview({ ...scope, ...fixture({ inventory: null }) }).status).toBe("INVENTORY_MISSING");
    expect(classifyCustodyReview({ ...scope, ...fixture({ sourceIncidentRevision: 2 }) }).status).toBe("SOURCE_DRIFT");
  });
  it("checks both current trust and active importer", () => {
    expect(classifyCustodyReview({ ...scope, ...fixture(), trustCurrent: false }).status).toBe("TRUST_CHANGED");
    expect(classifyCustodyReview({ ...scope, ...fixture(), importerActive: false }).status).toBe("IMPORTER_UNAVAILABLE");
  });
  it("groups manifest variants without overstating completeness", () => {
    const report = buildCustodyReview({ ...scope, receipts: [fixture(), fixture({ attemptId: "attempt-two", inputDigest: "b".repeat(64) })], truncated: true });
    expect(report.distinctManifests).toBe(1);
    expect(report.manifestGroups[0]?.inputVariants).toBe(2);
    expect(report.completeHistory).toBe(false);
    expect(report.providerEffectsVerified).toBe(false);
  });
  it("rejects duplicates and tampered receipt digests", () => {
    const row = fixture();
    expect(() => buildCustodyReview({ ...scope, receipts: [row, row], truncated: false })).toThrow("DUPLICATE_ATTEMPT");
    expect(() => classifyCustodyReview({ ...scope, ...row, receipt: { ...row.receipt, digest: "c".repeat(64) } })).toThrow("RECEIPT_INVALID");
  });
});
