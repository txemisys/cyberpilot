import {
  adjudicateIncidentAction, admissionDigest, verifyAdmissionDecision,
  type ActionIntent, type AdmissionContext, type AdmissionDecision,
} from "./incident-action-admission-domain";

/**
 * Bounded offline batch adjudication. Contexts must come from the trusted
 * membership and incident loaders, not arbitrary client JSON. No permits
 * are returned as executable credentials.
 */
export type AdmissionBatchRequest = {
  schema: "cyberpilot.incident.admission.batch.request.v1";
  organizationId: string; incidentId: string;
  batchId: string; expectedPolicyRevision: number;
  evaluatedAt: string; intents: ActionIntent[];
};
export type AdmissionBatchResult = {
  schema: "cyberpilot.incident.admission.batch.result.v1";
  organizationId: string; incidentId: string; batchId: string;
  expectedPolicyRevision: number; evaluatedAt: string;
  decisions: AdmissionDecision[];
  denied: number; reviewRequired: number;
  locallyPermitted: number; externalExecutionAuthorized: false;
  allDecisionsVerifiable: true; digest: string;
};
const id = (v: unknown): v is string => typeof v === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
const iso = (v: unknown): v is string => typeof v === "string" &&
  Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
const fail = (s: string): never => { throw Error(s); };
export function adjudicateIncidentBatch(
  request: AdmissionBatchRequest, trusted: AdmissionContext,
): AdmissionBatchResult {
  if (!request || request.schema !==
      "cyberpilot.incident.admission.batch.request.v1" ||
      !id(request.organizationId) || !id(request.incidentId) ||
      !id(request.batchId) || !iso(request.evaluatedAt) ||
      !Array.isArray(request.intents) ||
      request.intents.length < 1 || request.intents.length > 100 ||
      request.organizationId !== trusted.incidentOrganizationId ||
      request.incidentId !== trusted.incidentId ||
      request.expectedPolicyRevision !== trusted.policy.revision ||
      request.evaluatedAt !== trusted.evaluatedAt)
    fail("ADMISSION_BATCH_SCOPE_OR_LIMIT_INVALID");
  const requests = new Set<string>();
  const decisions: AdmissionDecision[] = [];
  for (const intent of request.intents) {
    if (!intent || intent.organizationId !== request.organizationId ||
        intent.incidentId !== request.incidentId ||
        intent.expectedPolicyRevision !== request.expectedPolicyRevision ||
        requests.has(intent.requestId))
      fail("ADMISSION_BATCH_DUPLICATE_OR_FOREIGN_INTENT");
    requests.add(intent.requestId);
    const decision = adjudicateIncidentAction(intent, trusted);
    if (!verifyAdmissionDecision(decision) ||
        decision.providerWritesAuthorized !== false)
      fail("ADMISSION_BATCH_UNVERIFIABLE_DECISION");
    decisions.push(decision);
  }
  const base = {
    schema: "cyberpilot.incident.admission.batch.result.v1" as const,
    organizationId: request.organizationId,
    incidentId: request.incidentId, batchId: request.batchId,
    expectedPolicyRevision: request.expectedPolicyRevision,
    evaluatedAt: request.evaluatedAt, decisions,
    denied: decisions.filter(d => d.outcome === "DENY").length,
    reviewRequired: decisions.filter(d =>
      d.outcome === "REVIEW_REQUIRED").length,
    locallyPermitted: decisions.filter(d =>
      d.outcome === "PERMIT_INTERNAL").length,
    externalExecutionAuthorized: false as const,
    allDecisionsVerifiable: true as const,
  };
  return { ...base, digest: admissionDigest(base) };
}
export function validateAdmissionBatchResult(
  result: AdmissionBatchResult,
): string[] {
  const errors: string[] = [];
  if (!result || result.schema !==
      "cyberpilot.incident.admission.batch.result.v1" ||
      !id(result.organizationId) || !id(result.incidentId) ||
      !id(result.batchId) || !iso(result.evaluatedAt) ||
      !Number.isSafeInteger(result.expectedPolicyRevision) ||
      result.expectedPolicyRevision < 1 ||
      result.externalExecutionAuthorized !== false ||
      result.allDecisionsVerifiable !== true ||
      !Array.isArray(result.decisions) ||
      result.decisions.length < 1 || result.decisions.length > 100)
    return ["ADMISSION_BATCH_RESULT_HEADER_INVALID"];
  const seen = new Set<string>();
  for (const decision of result.decisions) {
    if (!verifyAdmissionDecision(decision) ||
        decision.organizationId !== result.organizationId ||
        decision.incidentId !== result.incidentId ||
        decision.policyRevision !== result.expectedPolicyRevision ||
        decision.evaluatedAt !== result.evaluatedAt ||
        seen.has(decision.requestId))
      errors.push("ADMISSION_BATCH_RESULT_DECISION_INVALID");
    seen.add(decision.requestId);
  }
  if (result.denied !== result.decisions.filter(d =>
      d.outcome === "DENY").length ||
      result.reviewRequired !== result.decisions.filter(d =>
        d.outcome === "REVIEW_REQUIRED").length ||
      result.locallyPermitted !== result.decisions.filter(d =>
        d.outcome === "PERMIT_INTERNAL").length)
    errors.push("ADMISSION_BATCH_RESULT_TOTALS_INVALID");
  if (result.digest !== admissionDigest({
    ...result, digest: undefined,
  })) errors.push("ADMISSION_BATCH_RESULT_DIGEST_INVALID");
  return [...new Set(errors)];
}
export function compareAdmissionBatches(
  before: AdmissionBatchResult, after: AdmissionBatchResult,
) {
  if (validateAdmissionBatchResult(before).length ||
      validateAdmissionBatchResult(after).length)
    fail("ADMISSION_BATCH_COMPARE_CORRUPT");
  if (before.organizationId !== after.organizationId ||
      before.incidentId !== after.incidentId)
    fail("ADMISSION_BATCH_COMPARE_FOREIGN_SCOPE");
  const previous = new Map(before.decisions.map(d => [d.requestId, d]));
  const current = new Map(after.decisions.map(d => [d.requestId, d]));
  return {
    previousDigest: before.digest, currentDigest: after.digest,
    added: after.decisions.filter(d => !previous.has(d.requestId)),
    removed: before.decisions.filter(d => !current.has(d.requestId)),
    changed: after.decisions.filter(d => previous.has(d.requestId) &&
      previous.get(d.requestId)!.digest !== d.digest),
    disappearedIsNotVerifiedCompletion: true as const,
    providerOperationsVerified: false as const,
  };
}
