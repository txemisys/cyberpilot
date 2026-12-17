import { describe, it, expect } from "vitest";
import { createRelease, releaseHash, releaseBlockers, transitionRelease, verifyReleaseHistory,
  describeRelease, type ReleaseScope, type ReleaseMember, type ReleaseCommand,
  type ReleaseEntry } from "./incident-release-domain";
import { decodeReleaseInput } from "./incident-release-input";
import { createIncident, applyIncidentCommand } from "./incident-case-domain";
import { projectIncidentSummary } from "./incident-read-projection";

const org = "org-test", incidentId = "incident-test";
const owner: ReleaseMember = { organizationId: org, userId: "owner-test", role: "OWNER" };
const reviewer: ReleaseMember = { organizationId: org, userId: "reviewer-test", role: "ADMIN" };
const operator: ReleaseMember = { organizationId: org, userId: "operator-test", role: "ADMIN" };
const at = "2026-12-17T12:00:00.000Z", later = "2026-12-17T12:01:00.000Z";
const sha = "a".repeat(64);
const dossier: ReleaseScope = { organizationId: org, incidentId, incidentRevision: 1, incidentDigest: sha,
  source: { kind: "DOSSIER_EXPORT", classification: "RESTRICTED", historyDigest: sha, historyValid: true, format: "JSON" } };
const custody: ReleaseScope = { ...dossier, source: { kind: "CUSTODY_REVIEW", attemptId: "attempt-test",
  receiptDigest: sha, resultDigest: sha, manifestDigest: sha, receiptRevision: 1, sourceRevision: 1,
  sourceDigest: sha, signatureStatus: "UNSIGNED", consistency: "INCOMPLETE",
  importerId: owner.userId, importerActive: true, trustCurrent: true, reconciliationStatus: "MATCH", reconciliationDigest: sha, currentInventoryDigest: sha } };
const recovery: ReleaseScope = { ...dossier, source: { kind: "RECOVERY_RELEASE", drillId: "drill-test",
  drillDigest: sha, observationDigest: sha, operatorId: operator.userId, reviewerId: reviewer.userId,
  reviewAccepted: true, reviewerActive: true, environment: "CI_SIMULATED", readinessStatus: "CI_REVIEWED", rpoStatus: "MET", rtoStatus: "MET" } };
function request(scope = dossier) {
  return createRelease({ id: "release-test", commandId: "request-test", scope, member: owner,
    reason: "Review local evidence before distribution", lifetimeMinutes: 30, at, requestDigest: sha });
}
function go(previous: ReleaseEntry, member: ReleaseMember, command: ReleaseCommand,
  options: Partial<Parameters<typeof transitionRelease>[1]> = {}) {
  return transitionRelease(previous, { member, currentRequester: owner, currentReviewer: reviewer,
    currentScope: previous.snapshot.scope, commandId: "command-" + (previous.snapshot.revision + 1),
    expectedRevision: previous.snapshot.revision, command, at: later, requestDigest: sha, ...options });
}
function approve(entry: ReleaseEntry, actor = reviewer) {
  return go(entry, actor, { kind: "APPROVE", scopeDigest: entry.snapshot.scopeDigest,
    note: "Independent internal review completed" });
}
describe("operational release ledger", () => {
  it("binds one-time export to scope and replays every event", () => {
    const root = request(), approved = approve(root);
    const consumed = go(approved, owner, { kind: "CONSUME", scopeDigest: approved.snapshot.scopeDigest });
    expect(consumed.snapshot.state).toBe("CONSUMED");
    expect(consumed.snapshot.providerWritesAuthorized).toBe(false);
    expect(verifyReleaseHistory([root, approved, consumed])).toBe(true);
    expect(() => go(consumed, owner, { kind: "CONSUME", scopeDigest: consumed.snapshot.scopeDigest })).toThrow("TERMINAL");
  });
  it("rejects requester self-review and cross-tenant actors", () => {
    const root = request();
    expect(() => approve(root, owner)).toThrow("INDEPENDENT_REVIEW_DENIED");
    expect(() => approve(root, { ...reviewer, organizationId: "foreign-org" })).toThrow("COMMAND_DENIED");
    expect(() => approve(root, { ...reviewer, role: "AUDITOR" })).toThrow("COMMAND_DENIED");
  });
  it("checks active membership, changes to source and expiry at consumption", () => {
    const approved = approve(request());
    const command = { kind: "CONSUME" as const, scopeDigest: approved.snapshot.scopeDigest };
    expect(() => go(approved, owner, command, { currentReviewer: null })).toThrow("CONSUME_DENIED");
    expect(() => go(approved, owner, command, { currentRequester: null })).toThrow("REQUESTER_MEMBERSHIP_DENIED");
    expect(() => go(approved, owner, command, { currentScope: { ...dossier, incidentRevision: 2 } })).toThrow("SOURCE_DRIFT");
    expect(() => go(approved, owner, command, { at: "2026-12-17T12:30:00.000Z" })).toThrow("EXPIRED");
    expect(() => go(approved, reviewer, command)).toThrow("CONSUME_DENIED");
    expect(() => go(approved, owner, command, { expectedRevision: 1 })).toThrow("CAS");
  });
  it("allows revocation after expiry without granting release", () => {
    const root = request(), approved = approve(root);
    const revoked = go(approved, owner, { kind: "REVOKE", note: "Withdraw approval due to revised policy" },
      { at: "2026-12-17T14:00:00.000Z" });
    expect(revoked.snapshot.state).toBe("REVOKED");
    expect(verifyReleaseHistory([root, approved, revoked])).toBe(true);
    expect(() => go(revoked, owner, { kind: "CONSUME", scopeDigest: revoked.snapshot.scopeDigest },
      { at: "2026-12-17T14:00:00.000Z" })).toThrow("TERMINAL");
  });
  it("detects altered snapshots, events, missing history and duplicate command identities", () => {
    const root = request(), approved = approve(root);
    expect(verifyReleaseHistory([approved])).toBe(false);
    expect(verifyReleaseHistory([root, { ...approved, snapshot: { ...approved.snapshot, reason: "Forged release reason" } }])).toBe(false);
    expect(verifyReleaseHistory([root, { ...approved, event: { ...approved.event, commandId: root.event.commandId } }])).toBe(false);
  });
  it("blocks unclassified evidence and broken incident histories", () => {
    if (dossier.source.kind !== "DOSSIER_EXPORT") throw Error("fixture");
    const bad = { ...dossier, source: { ...dossier.source, classification: "UNCLASSIFIED" as const, historyValid: false } };
    expect(releaseBlockers(bad)).toEqual(["UNCLASSIFIED_EVIDENCE", "HISTORY_INTEGRITY_REQUIRED"]);
    expect(() => approve(request(bad))).toThrow("SOURCE_BLOCKED");
  });
  it("requires current incident binding and trust without confusing unsigned with signed", () => {
    if (custody.source.kind !== "CUSTODY_REVIEW") throw Error("fixture");
    expect(releaseBlockers(custody)).toEqual([]);
    const accepted = approve(request(custody));
    expect(accepted.snapshot.providerEffectsVerified).toBe(false);
    const invalid = { ...custody, source: { ...custody.source, sourceRevision: null,
      sourceDigest: null, trustCurrent: false, signatureStatus: "INVALID" as const } };
    expect(releaseBlockers(invalid)).toContain("MANIFEST_INCIDENT_DRIFT");
    expect(releaseBlockers(invalid)).toContain("TRUST_STORE_CHANGED");
    expect(releaseBlockers(invalid)).toContain("ATTESTATION_NOT_TRUSTED");
  });
  it("does not allow the original importer to act as independent reviewer", () => {
    if (custody.source.kind !== "CUSTODY_REVIEW") throw Error("fixture");
    const root = request({ ...custody, source: { ...custody.source, importerId: reviewer.userId } });
    expect(() => approve(root)).toThrow("INDEPENDENT_REVIEW_DENIED");
  });
  it("requires a third actor for recovery acceptance and refuses managed declarations", () => {
    if (recovery.source.kind !== "RECOVERY_RELEASE") throw Error("fixture");
    const root = request(recovery);
    expect(() => approve(root, operator)).toThrow("INDEPENDENT_REVIEW_DENIED");
    expect(() => approve(root, reviewer)).toThrow("INDEPENDENT_REVIEW_DENIED");
    const independent = { ...reviewer, userId: "independent-test" };
    expect(approve(root, independent).snapshot.managedRecoveryVerified).toBe(false);
    expect(releaseBlockers({ ...recovery, source: { ...recovery.source, readinessStatus: "STALE" } })).toContain("RECOVERY_READINESS_NOT_CURRENT");
    const managed = { ...recovery, source: { ...recovery.source, environment: "MANAGED" as const,
      rpoStatus: "UNKNOWN" as const, reviewerActive: false } };
    expect(releaseBlockers(managed)).toContain("MANAGED_RECOVERY_NOT_VERIFIED");
    expect(releaseBlockers(managed)).toContain("RPO_NOT_MET");
    expect(releaseBlockers(managed)).toContain("INDEPENDENT_RECOVERY_REVIEW_REQUIRED");
  });
  it("computes conservative availability after role and source drift", () => {
    const approved = approve(request());
    const availability = describeRelease(approved.snapshot, { ...dossier, incidentRevision: 2 },
      owner, owner, null, later);
    expect(availability.canConsume).toBe(false);
    expect(availability.blockers).toContain("SOURCE_DRIFT");
    expect(availability.blockers).toContain("REVIEWER_MEMBERSHIP_REVOKED");
  });
  it("rejects unexpected client-supplied member, source digest or provider fields", () => {
    const preview = { operation: "PREVIEW", incidentId, selection: { kind: "DOSSIER_EXPORT", format: "JSON" } };
    expect(decodeReleaseInput(preview).operation).toBe("PREVIEW");
    expect(() => decodeReleaseInput({ ...preview, actorId: owner.userId })).toThrow("FIELDS");
    expect(() => decodeReleaseInput({ ...preview, selection: { ...preview.selection, classification: "INTERNAL" } })).toThrow("FIELDS");
    expect(() => decodeReleaseInput({ ...preview, selection: { kind: "PROVIDER_EXECUTION" } })).toThrow("SOURCE_INVALID");
  });
  it("projects auditor summary without customer text or evidence reference", () => {
    let snapshot = createIncident({ id: incidentId, organizationId: org, type: "COMPROMISED_ACCOUNT",
      title: "private title", subjectReference: "private subject", ownerUserId: owner.userId, actorUserId: owner.userId, at });
    const stepId = snapshot.steps[0]!.stepId;
    snapshot = applyIncidentCommand(snapshot, { kind: "ATTACH_EVIDENCE", organizationId: org, incidentId,
      actorUserId: owner.userId, role: owner.role, at, expectedRevision: 1, stepId,
      evidence: { id: "evidence-test", stepId, source: "identity", sourceReference: "private reference",
        recordedAt: at, observedAt: null, verdict: "DECLARED", summary: "private evidence",
        independent: false, providerOperation: false } }).snapshot;
    const summary = projectIncidentSummary(snapshot);
    const serialized = JSON.stringify(summary);
    expect(serialized.includes("private")).toBe(false);
    expect(serialized.includes(owner.userId)).toBe(false);
    expect(summary.evidenceCounts.SENSITIVE).toBe(1);
    expect(summary.rawEvidenceIncluded).toBe(false);
  });
});
