import { describe, expect, it } from "vitest";
import {
  adjudicateEvidenceExport, exportEvidenceSetDigest,
  exportPolicyDigest, validateEvidenceExportContext,
  verifyEvidenceExportDecision,
  type EvidenceExportContext, type EvidenceExportIntent,
} from "./incident-action-evidence-export-domain";

const org = "tenant-seven-b", incident = "incident-seven-b";
const actor = "auditor-seven-b", reviewer = "reviewer-seven-b";
const now = "2026-12-01T10:00:00.000Z";
const sha = "a".repeat(64);
function fixture(tier: "INTERNAL" | "RESTRICTED" = "INTERNAL"): {
  intent: EvidenceExportIntent; context: EvidenceExportContext;
} {
  const intent: EvidenceExportIntent = {
    schema: "cyberpilot.incident.evidence.export.intent.v1",
    organizationId: org, incidentId: incident, actorId: actor,
    requestId: "export-request-seven-b",
    purpose: "AUDIT_HANDOFF", format: "JSON",
    evidenceIds: ["evidence-seven-b"], maxTier: "RESTRICTED",
    expectedIncidentRevision: 7, incidentDigest: sha,
    requestedAt: "2026-12-01T09:55:00.000Z",
    outboundDeliveryRequested: false,
  };
  const context: EvidenceExportContext = {
    organizationId: org, incidentId: incident, incidentRevision: 7,
    incidentDigest: sha, evaluatedAt: now,
    contextExpiresAt: "2026-12-01T10:30:00.000Z",
    consumedRequestIds: [],
    actorMembership: {
      userId: actor, organizationId: org, role: "AUDITOR",
      enabled: true, privileges: ["EXPORT_INTERNAL"], revision: 9,
      provenance: "CURRENT_DATABASE_MEMBERSHIP",
      capturedAt: "2026-12-01T09:59:00.000Z",
    },
    reviewerMemberships: [{
      userId: reviewer, organizationId: org, role: "REVIEWER",
      enabled: true, privileges: ["EVIDENCE_REVIEW"], revision: 4,
      provenance: "CURRENT_DATABASE_MEMBERSHIP",
      capturedAt: "2026-12-01T09:59:00.000Z",
    }],
    records: [{
      evidenceId: "evidence-seven-b", organizationId: org,
      incidentId: incident, tier, digest: "b".repeat(64),
      sourceReference: "audit-local-ref-seven-b",
      capturedAt: "2026-12-01T09:50:00.000Z",
      expiredAt: null, verifiedProviderEffect: false,
    }],
    approvals: [],
  };
  return { intent, context };
}
describe("7B evidence export boundary", () => {
  it("permits internal low sensitivity without exporting payload", () => {
    const { intent, context } = fixture();
    const decision = adjudicateEvidenceExport(intent, context);
    expect(decision.disposition).toBe("PERMIT_INTERNAL");
    expect(decision.authorizedPayloadIncluded).toBe(false);
    expect(decision.externalDeliveryAuthorized).toBe(false);
    expect(decision.providerEffectVerified).toBe(false);
    expect(verifyEvidenceExportDecision(decision)).toBe(true);
    expect(verifyEvidenceExportDecision({
      ...decision, evidenceIds: ["different-evidence"],
    })).toBe(false);
  });
  it("requires independent evidence review for restricted data", () => {
    const { intent, context } = fixture("RESTRICTED");
    expect(adjudicateEvidenceExport(intent, context).disposition)
      .toBe("REVIEW_REQUIRED");
    context.approvals.push({
      approvalId: "approval-seven-b", organizationId: org,
      incidentId: incident, requestId: intent.requestId,
      reviewerId: reviewer, decision: "APPROVE",
      evidenceSetDigest: exportEvidenceSetDigest(context.records),
      incidentDigest: sha,
      approvedAt: "2026-12-01T09:58:00.000Z",
      expiresAt: "2026-12-01T10:10:00.000Z",
    });
    expect(adjudicateEvidenceExport(intent, context).disposition)
      .toBe("PERMIT_INTERNAL");
    context.reviewerMemberships[0]!.enabled = false;
    expect(adjudicateEvidenceExport(intent, context).disposition)
      .toBe("REVIEW_REQUIRED");
  });
  it("rejects self approval even with second reviewer", () => {
    const { intent, context } = fixture("RESTRICTED");
    context.approvals.push({
      approvalId: "self-approval-seven-b", organizationId: org,
      incidentId: incident, requestId: intent.requestId,
      reviewerId: actor, decision: "APPROVE",
      evidenceSetDigest: exportEvidenceSetDigest(context.records),
      incidentDigest: sha,
      approvedAt: now, expiresAt: "2026-12-01T10:10:00.000Z",
    });
    expect(adjudicateEvidenceExport(intent, context).reasons)
      .toContain("SELF_APPROVAL");
  });
  it("rejects cross-tenant evidence even with matching identifier", () => {
    const { intent, context } = fixture();
    context.records[0]!.organizationId = "foreign-seven-b";
    const decision = adjudicateEvidenceExport(intent, context);
    expect(decision.disposition).toBe("DENY");
    expect(decision.reasons).toContain("CROSS_INCIDENT");
  });
  it("rejects a broadened export sensitivity request", () => {
    const { intent, context } = fixture("RESTRICTED");
    intent.maxTier = "INTERNAL";
    expect(adjudicateEvidenceExport(intent, context).reasons)
      .toContain("SCOPE_EXPANSION");
  });
  it("rejects duplicate evidence identifiers from the source", () => {
    const { intent, context } = fixture();
    context.records.push({ ...context.records[0]! });
    expect(adjudicateEvidenceExport(intent, context).reasons)
      .toContain("UNCLASSIFIED_EVIDENCE");
  });
  it("fails closed on revoked or untrusted memberships", () => {
    const { intent, context } = fixture();
    context.actorMembership!.enabled = false;
    expect(adjudicateEvidenceExport(intent, context).reasons)
      .toContain("ACTOR_REVOKED");
    context.actorMembership!.enabled = true;
    context.actorMembership!.provenance = "CURRENT_DATABASE_MEMBERSHIP";
    context.actorMembership!.capturedAt = "2026-12-01T10:01:00.000Z";
    expect(adjudicateEvidenceExport(intent, context).reasons)
      .toContain("ACTOR_UNTRUSTED");
    context.actorMembership!.capturedAt = now;
    context.actorMembership!.privileges = [];
    expect(adjudicateEvidenceExport(intent, context).reasons)
      .toContain("ROLE_PRIVILEGE_DENIED");
  });
  it("rejects stale revisions, request replay and expired contexts", () => {
    const { intent, context } = fixture();
    context.incidentRevision++;
    expect(adjudicateEvidenceExport(intent, context).reasons)
      .toContain("STALE_SNAPSHOT");
    context.incidentRevision--;
    context.consumedRequestIds.push(intent.requestId);
    expect(adjudicateEvidenceExport(intent, context).reasons)
      .toContain("REPLAY");
    context.contextExpiresAt = now;
    expect(adjudicateEvidenceExport(intent, context).reasons)
      .toContain("EXPIRED_CONTEXT");
  });
  it("rejects outbound delivery before adjudication", () => {
    const { intent, context } = fixture();
    intent.outboundDeliveryRequested = true;
    expect(() => adjudicateEvidenceExport(intent, context))
      .toThrow("EXPORT_INPUT_INVALID");
  });
  it("requires trusted membership provenance", () => {
    const { context } = fixture();
    context.actorMembership!.provenance =
      "CLIENT_ASSERTION" as typeof context.actorMembership.provenance;
    expect(validateEvidenceExportContext(context))
      .toContain("CONTEXT_ACTOR_MEMBERSHIP");
  });
  it("binds approval to the exact canonical inventory", () => {
    const { intent, context } = fixture("RESTRICTED");
    context.approvals.push({
      approvalId: "approved-inventory", organizationId: org,
      incidentId: incident, requestId: intent.requestId,
      reviewerId: reviewer, decision: "APPROVE",
      evidenceSetDigest: exportEvidenceSetDigest(context.records),
      incidentDigest: sha, approvedAt: now,
      expiresAt: "2026-12-01T10:20:00.000Z",
    });
    context.records[0]!.digest = "c".repeat(64);
    expect(adjudicateEvidenceExport(intent, context).disposition)
      .toBe("REVIEW_REQUIRED");
  });
  it("canonical hashing is stable for object key order", () => {
    expect(exportPolicyDigest({ z: 1, a: 2 }))
      .toBe(exportPolicyDigest({ a: 2, z: 1 }));
  });
});
