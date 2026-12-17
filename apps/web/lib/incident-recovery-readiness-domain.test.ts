import { describe, expect, it } from "vitest";
import { createRecoveryDrill, applyRecoveryCommand, recoveryObservationDigest, type RecoveryAction,
  type RecoveryEnvironment, type RecoveryTier } from "./incident-recovery-drill-domain";
import { buildRecoveryReadiness, classifyRecoveryReadiness } from "./incident-recovery-readiness-domain";

const organizationId = "org-readiness", incidentId = "incident-readiness";
const start = "2026-10-01T10:00:00.000Z", finish = "2026-10-01T10:10:00.000Z";
const asOf = "2026-10-02T10:00:00.000Z";
const evidenceDigest = "a".repeat(64);
function fixture(tier: RecoveryTier = "CRITICAL", environment: RecoveryEnvironment = "CI_SIMULATED",
  id = "drill-readiness", review = true, rtoMinutes = 60) {
  const operatorId = "operator-readiness";
  const root = createRecoveryDrill({ id, organizationId, incidentId, operatorId,
    commandId: "create-readiness", at: start, objective: { tier, rpoMinutes: 15, rtoMinutes }, environment });
  const reference = (observedAt: string) => ({ observedAt, referenceDigest: evidenceDigest,
    source: environment === "CI_SIMULATED" ? "CI_LOG" as const : "OPERATOR_RECORD" as const });
  const change = (previous: typeof root, action: RecoveryAction, at: string, actorId = operatorId) =>
    applyRecoveryCommand(previous.snapshot, { organizationId, incidentId, actorId, role: "ADMIN",
      expectedRevision: previous.snapshot.revision, commandId: "command-" + previous.snapshot.revision,
      at, action }, previous.event.digest);
  const running = change(root, { kind: "START", backupAt: start, disruptionAt: start,
    backupEvidence: reference(start), startEvidence: reference(start) }, start);
  const completed = change(running, { kind: "COMPLETE", completionEvidence: reference(finish) }, finish);
  const final = review ? change(completed, { kind: "REVIEW", decision: "ACCEPT",
    note: "Independent verification of evidence", expectedObservationDigest: recoveryObservationDigest(completed.snapshot) },
    finish, "reviewer-readiness") : completed;
  return { snapshot: final.snapshot, evidenceDigest, reviewerActive: true };
}
const matrix = (rows: ReturnType<typeof fixture>[], truncated = false) =>
  buildRecoveryReadiness({ organizationId, incidentId, asOf, rows, truncated });
describe("recovery readiness", () => {
  it("classifies recent independently reviewed CI", () => {
    expect(classifyRecoveryReadiness({ ...fixture(), asOf }).status).toBe("CI_REVIEWED");
  });
  it("does not promote managed declarations", () => {
    const value = classifyRecoveryReadiness({ ...fixture("STANDARD", "MANAGED"), asOf });
    expect(value.status).toBe("MANAGED_DECLARED");
    expect(value.issues).toContain("MANAGED_RECOVERY_NOT_VERIFIED");
  });
  it("expires observed measurements according to tier", () => {
    const after = "2026-11-01T10:10:01.000Z";
    expect(classifyRecoveryReadiness({ ...fixture(), asOf: after }).status).toBe("STALE");
    expect(classifyRecoveryReadiness({ ...fixture("IMPORTANT"), asOf: after }).status).toBe("CI_REVIEWED");
  });
  it("does not count revoked reviewers", () => {
    expect(classifyRecoveryReadiness({ ...fixture(), reviewerActive: false, asOf }).status).toBe("REVIEW_REQUIRED");
  });
  it("does not count missed objectives even after review", () => {
    expect(classifyRecoveryReadiness({ ...fixture("CRITICAL", "CI_SIMULATED", "drill-missed", true, 1), asOf }).status).toBe("OBJECTIVE_MISSED");
  });
  it("requires full scope for coverage", () => {
    const rows = [fixture("CRITICAL", "CI_SIMULATED", "drill-critical"),
      fixture("IMPORTANT", "CI_SIMULATED", "drill-important"), fixture("STANDARD", "CI_SIMULATED", "drill-standard")];
    expect(matrix(rows).allCiTiersReviewed).toBe(true);
    expect(matrix(rows, true).allCiTiersReviewed).toBe(false);
    expect(matrix(rows.slice(0, 2)).allCiTiersReviewed).toBe(false);
    expect(matrix(rows).managedRecoveryVerified).toBe(false);
  });
  it("rejects duplicate and cross-scope records", () => {
    const row = fixture();
    expect(() => matrix([row, row])).toThrow("RECOVERY_READINESS_SCOPE_DENIED");
    expect(() => matrix([{ ...row, snapshot: { ...row.snapshot, incidentId: "other-incident" } }])).toThrow("RECOVERY_READINESS_SCOPE_DENIED");
  });
  it("never counts merely completed recovery", () => {
    expect(classifyRecoveryReadiness({ ...fixture("CRITICAL", "CI_SIMULATED", "drill-unreviewed", false), asOf }).status).toBe("REVIEW_REQUIRED");
  });
});
