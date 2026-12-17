import { describe, expect, it } from "vitest";
import { createIncident, applyIncidentCommand, incidentApprovalScope, incidentStepProvenance,
  incidentDigest, validateIncidentSnapshot, type IncidentSnapshot, type IncidentMutation } from "./incident-case-domain";
import { evaluateIncidentBoundary, type BoundaryActor, type IncidentBoundaryCommand,
  type IncidentAccessOperation } from "./incident-boundary-policy";

const initial = "2026-12-01T10:00:00.000Z";
const at = "2026-12-01T10:01:00.000Z";
const later = "2026-12-01T10:02:00.000Z";
const org = "tenant-test";
const operator: BoundaryActor = { organizationId: org, userId: "operator-test", role: "ADMIN" };
const approver: BoundaryActor = { organizationId: org, userId: "approver-test", role: "ADMIN" };
const reviewer: BoundaryActor = { organizationId: org, userId: "reviewer-test", role: "OWNER" };
const stepId = "wipe";
function sample() {
  return createIncident({ id: "incident-test", organizationId: org, type: "LOST_DEVICE",
    title: "Device loss review", subjectReference: "asset-test", ownerUserId: null,
    actorUserId: operator.userId, at: initial });
}
function command(s: IncidentSnapshot, kind: IncidentMutation["kind"], extra: Partial<IncidentBoundaryCommand> = {}) {
  return { incidentId: s.id, expectedRevision: s.revision, kind, stepId, ...extra };
}
function decision(s: IncidentSnapshot, actor: BoundaryActor, operation: IncidentAccessOperation,
  cmd?: IncidentBoundaryCommand, currentApprovers: BoundaryActor[] = [], membership: BoundaryActor | null = actor) {
  return evaluateIncidentBoundary({ snapshot: s, actor, membership, operation, ...(cmd ? { command: cmd } : {}),
    currentApprovers, checkedAt: later });
}
function apply(s: IncidentSnapshot, actor: BoundaryActor, cmd: IncidentBoundaryCommand, time = at) {
  const result = applyIncidentCommand(s, { ...cmd, actorUserId: actor.userId, role: actor.role,
    organizationId: org, at: time });
  expect(result.accepted, result.code).toBe(true);
  return result.snapshot;
}
function approve(s: IncidentSnapshot, actor = approver) {
  return command(s, "RECORD_APPROVAL", { approval: { stepId, approvedById: actor.userId,
    approvedAt: at, expiresAt: "2026-12-01T11:00:00.000Z", reason: "Independent administrative review",
    scopeDigest: incidentApprovalScope(s, stepId), forExecution: false } });
}
describe("incident boundary provenance", () => {
  it("rejects missing membership, stale roles, malformed commands and cross-tenant membership", () => {
    const s = sample();
    expect(decision(s, operator, "READ", undefined, [], null).code).toBe("INCIDENT_POLICY_MEMBERSHIP_DENIED");
    expect(decision(s, operator, "READ", undefined, [], { ...operator, role: "AUDITOR" }).allowed).toBe(false);
    expect(decision(s, operator, "READ", undefined, [], { ...operator, organizationId: "other-tenant" }).allowed).toBe(false);
    expect(decision(s, operator, "STEP_START").code).toBe("INCIDENT_POLICY_COMMAND_REQUIRED");
    expect(decision(s, operator, "STEP_START", command(s, "STEP_START", { expectedRevision: 0 })).code)
      .toBe("INCIDENT_POLICY_SCOPE_CONFLICT");
  });
  it("keeps all step operators attributable after another actor records an approval", () => {
    let s = sample();
    s = apply(s, operator, command(s, "STEP_START"));
    const a = approve(s);
    expect(decision(s, approver, "RECORD_APPROVAL", a).allowed).toBe(true);
    s = apply(s, approver, a, later);
    expect(s.steps.find(x => x.stepId === stepId)?.provenance?.contributors).toEqual([operator.userId]);
    expect(decision(s, operator, "STEP_VERIFY", command(s, "STEP_VERIFY"), [approver]).code)
      .toBe("INCIDENT_POLICY_SELF_REVIEW_DENIED");
    expect(decision(s, reviewer, "STEP_VERIFY", command(s, "STEP_VERIFY"), [approver]).allowed).toBe(true);
  });
  it("rejects expired, revoked, wrong-tenant or operator approvals", () => {
    let s = apply(sample(), operator, command(sample(), "STEP_START"));
    s = apply(s, approver, approve(s));
    const verify = command(s, "STEP_VERIFY");
    for (const memberships of [[], [{ ...approver, role: "MEMBER" as const }],
      [{ ...approver, organizationId: "other-tenant" }]]) {
      expect(decision(s, reviewer, "STEP_VERIFY", verify, memberships).code)
        .toBe("INCIDENT_POLICY_INDEPENDENT_APPROVAL_REQUIRED");
    }
    const stale = structuredClone(s);
    stale.approvals[0]!.expiresAt = later;
    expect(decision(stale, reviewer, "STEP_VERIFY", verify, [approver]).allowed).toBe(false);
    expect(decision(s, operator, "RECORD_APPROVAL", approve(s, operator)).allowed).toBe(false);
  });
  it("does not reuse approvals after a later operational change", () => {
    let s = apply(sample(), operator, command(sample(), "STEP_START"));
    s = apply(s, approver, approve(s));
    s = apply(s, operator, command(s, "STEP_BLOCK", { reason: "Additional evidence needed before review" }), later);
    expect(decision(s, reviewer, "STEP_VERIFY", command(s, "STEP_VERIFY"), [approver]).code)
      .toBe("INCIDENT_POLICY_INDEPENDENT_APPROVAL_REQUIRED");
    expect(decision(s, approver, "RECORD_APPROVAL", approve(s)).code).toBe("INCIDENT_POLICY_APPROVAL_INVALID");
  });
  it("preserves legacy digest and denies review when historical provenance is unavailable", () => {
    let s = apply(sample(), operator, command(sample(), "STEP_START"));
    s = structuredClone(s);
    for (const step of s.steps) delete step.provenance;
    const before = incidentDigest(s);
    expect(validateIncidentSnapshot(s)).toEqual([]);
    expect(incidentStepProvenance(s, s.steps.find(x => x.stepId === stepId)!).complete).toBe(false);
    expect(incidentDigest(s)).toBe(before);
    expect(decision(s, reviewer, "RECORD_APPROVAL", approve(s, reviewer)).code)
      .toBe("INCIDENT_POLICY_STEP_PROVENANCE_REQUIRED");
  });
  it("requires explicit reset before attaching evidence to a verified step", () => {
    const s = sample();
    const step = s.steps.find(x => x.stepId === stepId)!;
    step.status = "VERIFIED";
    step.verifiedById = reviewer.userId;
    step.provenance = { complete: true, contributors: [operator.userId], lastOperationalAt: initial };
    const result = applyIncidentCommand(s, { ...command(s, "ATTACH_EVIDENCE"),
      organizationId: org, actorUserId: operator.userId, role: operator.role, at,
      evidence: { id: "evidence-test", stepId, source: "mdm-readback", sourceReference: "reference-test",
        recordedAt: at, observedAt: null, verdict: "DECLARED", summary: "New declaration",
        independent: false, providerOperation: false },
    });
    expect(result.code).toBe("INCIDENT_VERIFIED_STEP_IMMUTABLE");
    expect(result.snapshot.revision).toBe(s.revision);
    expect(result.event).toBe(null);
  });
  it("denies auditor exports and member operations outside ownership", () => {
    const s = sample();
    expect(decision(s, { ...reviewer, role: "AUDITOR" }, "EXPORT").code).toBe("INCIDENT_POLICY_ROLE_DENIED");
    expect(decision(s, { ...operator, role: "MEMBER" }, "STEP_START", command(s, "STEP_START")).code)
      .toBe("INCIDENT_POLICY_OWNER_DENIED");
    const outcome = decision(s, reviewer, "EXPORT");
    expect(outcome.allowed).toBe(true);
    expect(outcome.providerWritesAuthorized).toBe(false);
    expect(outcome.policyVersion).toBe(2);
  });
});
