import { describe, it, expect } from "vitest";
import { createCoordination, type CoordinationReceipt } from
  "./incident-coordination-ledger-domain";
import { buildOperationsCommandCenter } from
  "./incident-operations-center-domain";
import {
  buildAssuranceManifest, verifyAssuranceManifest,
  validateAssuranceInput, buildAssuranceMerkleTree,
  compareAssuranceManifests, previewAssuranceReceipt,
  assuranceSourceCoverage, assuranceGapQueue,
  assuranceReportSummary, exportAssuranceManifestCSV,
  exportAssuranceManifestJSON, exportAssuranceGapCSV,
  defaultAssurancePackagePolicy,
} from "./incident-assurance-bundle-domain";
const org = "assurance-test-org";
const incident = "assurance-test-incident";
const now = "2026-11-30T08:00:00.000Z";
const digest = "a".repeat(64);
function fixture() {
  const root = createCoordination({
    id: "investigation-assurance-test",
    kind: "INVESTIGATION", state: "OPEN",
    organizationId: org, incidentId: incident,
    actorId: "operator-test-owner", commandId: "root-command-test",
    sourceDigest: digest, at: now,
    payload: {
      schema: "cyberpilot.incident.investigation.work.v1",
      work: [{
        id: "work-assurance-test", sourceTaskId: "source-task-test",
        priority: "P1", status: "WAITING_EVIDENCE",
        assignedRole: "ADMIN", assignedUserId: null,
        evidenceRequestIds: ["req-test-0001"],
        attachedEvidenceIds: [],
      }],
      evidence: [],
    },
  });
  const operations = buildOperationsCommandCenter({
    organizationId: org, incidentId: incident,
    incidentRevision: 1, incidentDigest: digest,
    recordedAt: now, records: [root.snapshot],
    inventoryComplete: true,
  });
  return {
    organizationId: org, incidentId: incident, generatedAt: now,
    sourceIncidentRevision: 1, sourceIncidentDigest: digest,
    coordination: [{
      snapshot: root.snapshot, events: [root.event],
    }], operations,
    policy: defaultAssurancePackagePolicy(),
    inventoryComplete: true,
  };
}
describe("7A privacy-scoped incident assurance manifests", () => {
  it("verifies local source chain and produces reproducible Merkle root", () => {
    const result = buildAssuranceManifest(fixture());
    expect(verifyAssuranceManifest(result)).toEqual([]);
    expect(result.recordCount).toBe(1);
    expect(result.actionCount).toBe(1);
    expect(result.merkleRoot).toMatch(/^[a-f0-9]{64}$/);
    expect(result.authenticity).toBe("UNSIGNED_LOCAL_CHECKSUM_ONLY");
    expect(result.signatureVerified).toBe(false);
    expect(result.independentProviderProof).toBe(false);
    expect(result.externalActions).toBe(0);
  });
  it("pseudonymizes actor and record identifiers by default", () => {
    const request = fixture();
    const result = buildAssuranceManifest(request);
    expect(result.sources[0]?.recordId).toMatch(/^ref:/);
    expect(result.events[0]?.actorReference).toMatch(/^ref:/);
    const serialized = exportAssuranceManifestJSON(result);
    expect(serialized).not.toContain("operator-test-owner");
    expect(serialized).not.toContain("investigation-assurance-test");
    expect(serialized).not.toContain("source-task-test");
    expect(serialized).toContain("UNSIGNED_LOCAL_CHECKSUM_ONLY");
  });
  it("refuses foreign tenant or incident rows before checking hashes", () => {
    const request = fixture();
    request.coordination[0]!.snapshot = {
      ...request.coordination[0]!.snapshot,
      organizationId: "foreign-org",
    };
    expect(() => validateAssuranceInput(request)).toThrow(
      "ASSURANCE_CROSS_TENANT_OR_INCIDENT");
  });
  it("detects forged ledger event digest and broken history", () => {
    const request = fixture();
    request.coordination[0]!.events = [{
      ...request.coordination[0]!.events[0]!,
      eventDigest: "b".repeat(64),
    } as CoordinationReceipt];
    expect(() => buildAssuranceManifest(request)).toThrow(
      "ASSURANCE_LEDGER_CHAIN_INVALID");
  });
  it("uses deterministic binary tree hashing for odd/even leaves", () => {
    const leaves = ["a".repeat(64), "b".repeat(64), "c".repeat(64)];
    const left = buildAssuranceMerkleTree(leaves);
    const repeated = buildAssuranceMerkleTree(leaves);
    expect(left.root).toBe(repeated.root);
    expect(left.root).not.toBe(
      buildAssuranceMerkleTree(leaves.slice(0, 2)).root);
    expect(left.nodes.length).toBeGreaterThan(leaves.length);
    expect(() => buildAssuranceMerkleTree(["invalid"]))
      .toThrow("ASSURANCE_MERKLE_INPUT_INVALID");
  });
  it("refuses fake manifest signatures and Merkle tampering", () => {
    const manifest = buildAssuranceManifest(fixture());
    expect(verifyAssuranceManifest({
      ...manifest, signatureVerified: true as never,
    })).toContain("ASSURANCE_MANIFEST_FALSE_PROVIDER_CLAIM");
    expect(verifyAssuranceManifest({
      ...manifest, merkleRoot: "c".repeat(64),
    })).toContain("ASSURANCE_MANIFEST_MERKLE_INVALID");
    expect(verifyAssuranceManifest({
      ...manifest, merkleNodes: [{
        index: 0, hash: "e".repeat(64), sourceIds: ["0"], height: 0,
      }],
    })).toContain("ASSURANCE_MANIFEST_MERKLE_INVALID");
    expect(() => exportAssuranceManifestCSV({
      ...manifest, digest: "d".repeat(64),
    })).toThrow("ASSURANCE_EXPORT_INVALID");
  });
  it("reports missing source families as gaps without asserting security", () => {
    const manifest = buildAssuranceManifest(fixture());
    const categories = assuranceGapQueue(manifest).map(x => x.category);
    expect(categories).toContain("SOURCE_ABSENT");
    expect(categories).toContain("UNSIGNED_PACKAGE");
    expect(manifest.missingSourceFamilies).toContain("CORRELATION");
    expect(manifest.missingSourceFamilies).toContain("VERIFICATION");
    expect(assuranceSourceCoverage(manifest)).toHaveLength(4);
    expect(assuranceReportSummary(manifest).providerActions).toBe(0);
  });
  it("makes incomplete coverage explicit and enforces strict policies", () => {
    const request = fixture();
    request.inventoryComplete = false;
    const result = buildAssuranceManifest(request);
    expect(result.overallIntegrity).toBe("SOURCE_INCOMPLETE");
    expect(result.eventInventoryComplete).toBe(false);
    expect(() => buildAssuranceManifest({
      ...request, policy: {
        ...request.policy, requireAllKnownSources: true,
      },
    })).toThrow("ASSURANCE_INVENTORY_INCOMPLETE");
    expect(() => buildAssuranceManifest({
      ...request, policy: {
        ...request.policy, includeRawPayload: true as never,
      },
    })).toThrow("ASSURANCE_POLICY_REJECTED");
  });
  it("compares manifests without proving provider remediation", () => {
    const before = buildAssuranceManifest(fixture());
    const after = buildAssuranceManifest({
      ...fixture(),
      generatedAt: "2026-11-30T09:00:00.000Z",
    });
    const delta = compareAssuranceManifests(before, after);
    expect(delta.providerContainmentProven).toBe(false);
    expect(delta.sourceRegressions).toEqual([]);
    expect(() => compareAssuranceManifests(before, {
      ...after, incidentId: "foreign-incident",
    })).toThrow("ASSURANCE_DIFF_MANIFEST_INVALID");
  });
  it("previews receipts without claiming persistence or signature", () => {
    const manifest = buildAssuranceManifest(fixture());
    const preview = previewAssuranceReceipt({
      manifest, reviewedBy: "reviewer-assurance-test",
      checkedAt: "2026-11-30T09:00:00.000Z",
      reviewNote: "Local integrity verified, provider claims not validated",
    });
    expect(preview.signed).toBe(false);
    expect(preview.persisted).toBe(false);
    expect(preview.independentProviderVerification).toBe(false);
    expect(exportAssuranceGapCSV(manifest)).toContain("independentProofNeeded");
  });
});
