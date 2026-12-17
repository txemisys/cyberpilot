import { describe, expect, it } from "vitest";
import {
  createRecoveryDrill, applyRecoveryCommand, measureRecovery,
  verifyRecoveryHistory, recoveryObservationDigest, exportRecoveryDrill,
  type RecoveryCommand, type RecoveryAction,
} from "./incident-recovery-drill-domain";
const org = "test-org-123";
const incident = "test-incident-123";
const operator = "test-operator-123";
const reviewer = "test-reviewer-123";
const t0 = "2026-12-01T10:00:00.000Z";
const t1 = "2026-12-01T10:05:00.000Z";
const t2 = "2026-12-01T10:20:00.000Z";
const t3 = "2026-12-01T10:25:00.000Z";
const evidence = (at: string) => ({
  source: "CI_LOG" as const, observedAt: at, referenceDigest: "a".repeat(64),
});
function initial() {
  return createRecoveryDrill({
    id: "test-drill-123", organizationId: org, incidentId: incident,
    commandId: "create-123", operatorId: operator, at: t0,
    objective: { tier: "CRITICAL", rpoMinutes: 15, rtoMinutes: 30 },
    environment: "CI_SIMULATED",
  });
}
function command(action: RecoveryAction, expectedRevision: number,
  at: string, actorId = operator): RecoveryCommand {
  return { action, organizationId: org, incidentId: incident,
    commandId: "command-" + expectedRevision, expectedRevision,
    at, actorId, role: "ADMIN" };
}
function running() {
  const root = initial();
  const started = applyRecoveryCommand(root.snapshot, command({
    kind: "START", backupAt: t0, disruptionAt: t1,
    backupEvidence: evidence(t0), startEvidence: evidence(t1),
  }, 1, t1), root.event.digest);
  return { root, started };
}
function completed() {
  const { root, started } = running();
  const done = applyRecoveryCommand(started.snapshot, command({
    kind: "COMPLETE", completionEvidence: evidence(t2),
  }, 2, t2), started.event.digest);
  return { root, started, done };
}
describe("recovery drill lifecycle", () => {
  it("reports unknown metrics before measurements", () => {
    const m = measureRecovery(initial().snapshot);
    expect(m.rpo.status).toBe("UNKNOWN");
    expect(m.rto.status).toBe("UNKNOWN");
  });
  it("computes RPO/RTO from timestamp evidence", () => {
    const { done } = completed();
    const m = measureRecovery(done.snapshot);
    expect(m.rpo.minutes).toBe(5);
    expect(m.rto.minutes).toBe(15);
    expect(m.managedRecoveryVerified).toBe(false);
  });
  it("rejects cross-tenant and stale commands", () => {
    const { snapshot, event } = initial();
    const cmd = command({ kind: "ABORT", reason: "Abort due to missing evidence" }, 1, t1);
    expect(() => applyRecoveryCommand(snapshot, { ...cmd, organizationId: "foreign-org" }, event.digest))
      .toThrow("RECOVERY_SCOPE_DENIED");
    expect(() => applyRecoveryCommand(snapshot, { ...cmd, expectedRevision: 2 }, event.digest))
      .toThrow("RECOVERY_CAS_CONFLICT");
  });
  it("rejects operator self-review", () => {
    const { done } = completed();
    expect(() => applyRecoveryCommand(done.snapshot, command({
      kind: "REVIEW", decision: "ACCEPT", note: "Reviewed all recorded observations",
      expectedObservationDigest: recoveryObservationDigest(done.snapshot),
    }, 3, t3), done.event.digest)).toThrow("RECOVERY_INDEPENDENT_REVIEW_REQUIRED");
  });
  it("binds independent review and exports a complete chain", () => {
    const { root, started, done } = completed();
    const reviewed = applyRecoveryCommand(done.snapshot, command({
      kind: "REVIEW", decision: "ACCEPT", note: "Reviewed all recorded observations",
      expectedObservationDigest: recoveryObservationDigest(done.snapshot),
    }, 3, t3, reviewer), done.event.digest);
    const history = [root.event, started.event, done.event, reviewed.event];
    expect(verifyRecoveryHistory(reviewed.snapshot, history)).toEqual([]);
    expect(exportRecoveryDrill(reviewed.snapshot, history).metrics.independentReview).toBe(true);
    expect(verifyRecoveryHistory(reviewed.snapshot, history.slice(1))).not.toEqual([]);
  });
  it("rejects backup timestamps after disruption", () => {
    const root = initial();
    expect(() => applyRecoveryCommand(root.snapshot, command({
      kind: "START", backupAt: t2, disruptionAt: t1,
      backupEvidence: evidence(t1), startEvidence: evidence(t1),
    }, 1, t1), root.event.digest)).toThrow("RECOVERY_TRANSITION_INVALID");
  });
  it("rejects mismatched observation digest", () => {
    const { done } = completed();
    expect(() => applyRecoveryCommand(done.snapshot, command({
      kind: "REVIEW", decision: "ACCEPT", note: "Reviewed all recorded observations",
      expectedObservationDigest: "b".repeat(64),
    }, 3, t3, reviewer), done.event.digest)).toThrow("RECOVERY_REVIEW_SCOPE_CONFLICT");
  });
});


describe("observed evidence timing", () => {
  it("does not count delayed submission as downtime", () => {
    const { started } = running();
    const done = applyRecoveryCommand(started.snapshot, command({
      kind: "COMPLETE", completionEvidence: evidence(t2),
    }, 2, t3), started.event.digest);
    expect(measureRecovery(done.snapshot).rto.minutes).toBe(15);
    expect(exportRecoveryDrill(done.snapshot, [initial().event, started.event, done.event]).timing.completionRecordingLagMinutes).toBe(5);
  });
  it("keeps time unknown when completion was observed before the start", () => {
    const { started } = running();
    const done = applyRecoveryCommand(started.snapshot, command({
      kind: "COMPLETE", completionEvidence: evidence(t0),
    }, 2, t3), started.event.digest);
    expect(measureRecovery(done.snapshot).rto.status).toBe("UNKNOWN");
  });
});
