import { describe, it, expect } from "vitest";
import { accessOperations, evaluateAccess, describeAccessMatrix, verifyAccessDecision, type AccessActor } from "./incident-access-matrix";
import { createIncident, type IncidentSnapshot } from "./incident-case-domain";
const organizationId = "tenant-access";
const actor: AccessActor = { organizationId, userId: "owner-access", role: "OWNER" };
const at = "2026-12-01T10:00:00.000Z";
function snapshot() { return createIncident({ id: "incident-access", organizationId, type: "LOST_DEVICE",
  title: "Private case title", subjectReference: "Private asset", actorUserId: actor.userId, ownerUserId: null, at }); }
function decision(operation: Parameters<typeof evaluateAccess>[0]["operation"], role: AccessActor["role"] = "OWNER", s = snapshot()) {
  const current = { ...actor, role };
  return evaluateAccess({ snapshot: s, actor: current, member: current, operation, checkedAt: at });
}
describe("incident access matrix", () => {
  it("enumerates every operation and current role without granting provider writes", () => {
    expect(accessOperations.length).toBe(21);
    for (const role of ["OWNER", "ADMIN", "AUDITOR", "MEMBER"] as const) {
      for (const operation of accessOperations) {
        const value = decision(operation, role);
        expect(verifyAccessDecision(value)).toBe(true);
        expect(value.providerWritesAuthorized).toBe(false);
      }
    }
  });
  it("auditors receive only summary and pseudonymized views", () => {
    const current = { ...actor, role: "AUDITOR" as const };
    const matrix = describeAccessMatrix({ snapshot: snapshot(), actor: current, member: current, checkedAt: at });
    for (const c of matrix.filter(c => c.allowed)) expect(["SUMMARY", "PSEUDONYMIZED"]).toContain(c.mode);
    expect(decision("RELEASE_DETAIL", "AUDITOR").allowed).toBe(false);
    expect(decision("RECOVERY_DETAIL", "AUDITOR").allowed).toBe(false);
    expect(decision("OPERATIONS_EXPORT", "AUDITOR").allowed).toBe(false);
    expect(decision("COORDINATION_DETAIL", "AUDITOR").allowed).toBe(false);
    expect(decision("ASSURANCE_PSEUDONYMIZED", "AUDITOR").allowed).toBe(true);
  });
  it("rejects every operation after a role change or membership removal", () => {
    for (const operation of accessOperations) {
      for (const member of [null, { ...actor, role: "AUDITOR" as const }, { ...actor, organizationId: "foreign-tenant" }]) {
        expect(evaluateAccess({ snapshot: snapshot(), actor, member, operation, checkedAt: at }).allowed).toBe(false);
      }
      expect(decision(operation, "MEMBER").allowed).toBe(false);
    }
  });
  it("binds decision digest to scope and never includes customer title", () => {
    const value = decision("CASE_DETAIL");
    expect(JSON.stringify(value)).not.toContain("Private case title");
    expect(JSON.stringify(value)).not.toContain(actor.userId);
    expect(verifyAccessDecision({ ...value, revision: 2 })).toBe(false);
  });
});
