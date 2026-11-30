import {
  createCoordination, evolveCoordination, coordinationDigest,
  assertCoordinationPreconditions, type CoordinationEnvelope,
  type CoordinationCommand,
} from "./incident-coordination-ledger-domain";

/**
 * Independent proof review register. This is a LOCAL evidence adjudication,
 * not direct verification of Microsoft Graph, EDR or a banking provider.
 * Promotion to VERIFIED_PROVIDER requires a receipt with an identified
 * independent reviewer; that classification is always explicitly scoped.
 */
export type ProofClaimKind =
  "SESSION_REVOKED" | "PASSWORD_RESET" | "MAIL_RULE_REMOVED" |
  "MAIL_PURGED" | "DEVICE_ISOLATED" | "DEVICE_WIPED" |
  "BACKUP_RESTORED" | "TRANSACTION_BLOCKED" |
  "RECIPIENT_BLOCKED" | "DELEGATION_REVOKED" | "OTHER";
export type ProofStatus = "UNASSESSED" | "EVIDENCE_REQUESTED" |
  "EVIDENCE_SUBMITTED" | "REVIEW_REQUIRED" | "REJECTED" |
  "VERIFIED_INTERNAL" | "RECEIPT_REVIEWED_INTERNAL" | "REOPENED";
export type ProofSource = "OPERATOR_NOTE" | "CYBERPILOT_AUDIT" |
  "PROVIDER_RECEIPT_REFERENCE" | "THIRD_PARTY_ATTESTATION";
export type ProofStrength = "CLAIM_ONLY" | "LOCAL_CORROBORATION" |
  "INDEPENDENT_RECEIPT_REVIEWED";
export type ProofEvidence = {
  id: string; claimId: string; source: ProofSource; reference: string;
  digest: string; provider: string | null; providerOperationId: string | null;
  sourceTenantId: string | null; targetFingerprint: string | null;
  observedAt: string; recordedAt: string; recordedBy: string;
  description: string; immutable: true; copiedSecret: false;
};
export type ProofReviewerDecision = {
  id: string; claimId: string; reviewerId: string; at: string;
  evidenceIds: string[]; decision: "ACCEPT_LOCAL" |
    "ACCEPT_PROVIDER_RECEIPT" | "REJECT" | "REQUEST_MORE";
  explanation: string; independenceChecked: boolean;
  scopeChecked: boolean; providerReceiptAuthenticated: boolean;
  actorAndReviewerSeparated: boolean;
};
export type ProofClaim = {
  id: string; kind: ProofClaimKind; incidentId: string;
  proposedBy: string; proposedAt: string; responsibleActorId: string;
  externalProvider: string | null; targetFingerprint: string;
  sourceOperationId: string | null; claimedAt: string;
  dueAt: string | null; status: ProofStatus; revision: number;
  evidenceIds: string[]; decisionIds: string[]; lastReviewedAt: string | null;
  closedAt: string | null; reopened: number; risk:
    "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  basis: string; observedOutcome:
    "UNKNOWN" | "INTERNAL_ONLY" | "RECEIPT_REVIEWED";
  providerActionExecutedByCyberPilot: false;
};
export type VerificationPayload = {
  schema: "cyberpilot.incident.proof.register.v1";
  sourceIncidentRevision: number; sourceIncidentDigest: string;
  claims: ProofClaim[]; evidence: ProofEvidence[];
  decisions: ProofReviewerDecision[];
  policy: {
    separateReviewerRequired: true; receiptBeforeProviderVerification: true;
    prohibitRawSecrets: true; maxClaims: 200; maxEvidence: 1000;
    maxDecisions: 1500;
  };
  pendingReview: number; verifiedInternal: number;
  providerReceiptsReviewed: number; rejected: number;
  providerWrites: 0; directProviderVerificationPerformed: false;
};
export type VerificationAction =
  | { kind: "DECLARE_CLAIM"; claimId: string; type: ProofClaimKind;
      targetFingerprint: string; responsibleActorId: string;
      externalProvider: string | null; sourceOperationId: string | null;
      claimedAt: string; dueAt: string | null;
      risk: ProofClaim["risk"]; basis: string }
  | { kind: "REQUEST_EVIDENCE"; claimId: string; reason: string }
  | { kind: "ADD_EVIDENCE"; evidenceId: string; claimId: string;
      source: ProofSource; reference: string; digest: string;
      provider: string | null; providerOperationId: string | null;
      sourceTenantId: string | null; targetFingerprint: string | null;
      observedAt: string; description: string }
  | { kind: "SUBMIT_REVIEW"; claimId: string; reason: string }
  | { kind: "REVIEW"; claimId: string; decisionId: string;
      evidenceIds: string[]; decision: ProofReviewerDecision["decision"];
      explanation: string; independenceChecked: boolean;
      scopeChecked: boolean; providerReceiptAuthenticated: boolean }
  | { kind: "REOPEN"; claimId: string; reason: string }
  | { kind: "CLOSE_INTERNAL"; claimId: string; reason: string };
const kinds: ProofClaimKind[] = [
  "SESSION_REVOKED", "PASSWORD_RESET", "MAIL_RULE_REMOVED",
  "MAIL_PURGED", "DEVICE_ISOLATED", "DEVICE_WIPED",
  "BACKUP_RESTORED", "TRANSACTION_BLOCKED", "RECIPIENT_BLOCKED",
  "DELEGATION_REVOKED", "OTHER",
];
const sources: ProofSource[] = [
  "OPERATOR_NOTE", "CYBERPILOT_AUDIT",
  "PROVIDER_RECEIPT_REFERENCE", "THIRD_PARTY_ATTESTATION",
];
const statuses: ProofStatus[] = [
  "UNASSESSED", "EVIDENCE_REQUESTED", "EVIDENCE_SUBMITTED",
  "REVIEW_REQUIRED", "REJECTED", "VERIFIED_INTERNAL",
  "RECEIPT_REVIEWED_INTERNAL", "REOPENED",
];
const ident = (v: unknown): v is string =>
  typeof v === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{3,127}$/.test(v);
const sha = (v: unknown): v is string =>
  typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
const iso = (v: unknown): v is string =>
  typeof v === "string" && Number.isFinite(Date.parse(v)) &&
  new Date(v).toISOString() === v;
const fail = (code: string): never => { throw Error(code); };
const emptyPolicy = {
  separateReviewerRequired: true as const,
  receiptBeforeProviderVerification: true as const,
  prohibitRawSecrets: true as const,
  maxClaims: 200 as const, maxEvidence: 1000 as const,
  maxDecisions: 1500 as const,
};
const maxText = (v: unknown, length = 2000): v is string =>
  typeof v === "string" && v.trim().length > 0 && v.length <= length;
const noSecrets = (s: string) => !/-----BEGIN .*PRIVATE KEY|Bearer\s+[A-Za-z0-9._-]+|password\s*[:=]|client_secret\s*[:=]/i.test(s);
function recompute(payload: VerificationPayload): VerificationPayload {
  return {
    ...payload,
    pendingReview: payload.claims.filter(c =>
      ["UNASSESSED", "EVIDENCE_REQUESTED", "EVIDENCE_SUBMITTED",
        "REVIEW_REQUIRED", "REOPENED"].includes(c.status)).length,
    verifiedInternal: payload.claims.filter(c =>
      c.status === "VERIFIED_INTERNAL").length,
    providerReceiptsReviewed: payload.claims.filter(c =>
      c.status === "RECEIPT_REVIEWED_INTERNAL").length,
    rejected: payload.claims.filter(c => c.status === "REJECTED").length,
    providerWrites: 0, directProviderVerificationPerformed: false,
  };
}
export function validateVerificationPayload(
  payload: VerificationPayload,
): string[] {
  const errors: string[] = [];
  if (!payload || payload.schema !== "cyberpilot.incident.proof.register.v1" ||
      !Number.isSafeInteger(payload.sourceIncidentRevision) ||
      payload.sourceIncidentRevision < 1 || !sha(payload.sourceIncidentDigest))
    errors.push("PROOF_HEADER_INVALID");
  if (!payload || !Array.isArray(payload.claims) ||
      !Array.isArray(payload.evidence) || !Array.isArray(payload.decisions) ||
      payload.claims.length > 200 || payload.evidence.length > 1000 ||
      payload.decisions.length > 1500)
    return [...errors, "PROOF_BOUNDS_INVALID"];
  if (!payload.policy ||
      Object.entries(emptyPolicy).some(([key, value]) =>
        (payload.policy as unknown as Record<string, unknown>)[key] !== value) ||
      Object.keys(payload.policy).length !== Object.keys(emptyPolicy).length ||
      payload.providerWrites !== 0 ||
      payload.directProviderVerificationPerformed !== false)
    errors.push("PROOF_POLICY_UNSAFE");
  const claimIds = new Set<string>();
  for (const claim of payload.claims) {
    if (!claim || !ident(claim.id) || claimIds.has(claim.id) ||
        !kinds.includes(claim.kind) || !ident(claim.incidentId) ||
        !ident(claim.proposedBy) || !ident(claim.responsibleActorId) ||
        !iso(claim.proposedAt) || !iso(claim.claimedAt) ||
        claim.dueAt !== null && !iso(claim.dueAt) ||
        !sha(claim.targetFingerprint) || !maxText(claim.basis) ||
        !statuses.includes(claim.status) ||
        !Number.isSafeInteger(claim.revision) || claim.revision < 1 ||
        !Number.isSafeInteger(claim.reopened) || claim.reopened < 0 ||
        !["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(claim.risk) ||
        !Array.isArray(claim.evidenceIds) ||
        !Array.isArray(claim.decisionIds) ||
        claim.providerActionExecutedByCyberPilot !== false)
      errors.push("PROOF_CLAIM_INVALID");
    claimIds.add(claim.id);
  }
  const evidIds = new Set<string>();
  for (const entry of payload.evidence) {
    if (!entry || !ident(entry.id) || evidIds.has(entry.id) ||
        !claimIds.has(entry.claimId) || !sources.includes(entry.source) ||
        !maxText(entry.reference, 512) || !noSecrets(entry.reference) ||
        !sha(entry.digest) || !iso(entry.observedAt) ||
        !iso(entry.recordedAt) || !ident(entry.recordedBy) ||
        !maxText(entry.description) || !noSecrets(entry.description) ||
        entry.immutable !== true || entry.copiedSecret !== false)
      errors.push("PROOF_EVIDENCE_INVALID");
    evidIds.add(entry.id);
  }
  const decisionIds = new Set<string>();
  for (const decision of payload.decisions) {
    if (!decision || !ident(decision.id) || decisionIds.has(decision.id) ||
        !claimIds.has(decision.claimId) || !ident(decision.reviewerId) ||
        !iso(decision.at) || !maxText(decision.explanation) ||
        !Array.isArray(decision.evidenceIds) ||
        decision.evidenceIds.some(id => !evidIds.has(id) ||
          payload.evidence.find(e => e.id === id)?.claimId !==
            decision.claimId) ||
        decision.reviewerId === payload.claims.find(c =>
          c.id === decision.claimId)?.responsibleActorId ||
        decision.reviewerId === payload.claims.find(c =>
          c.id === decision.claimId)?.proposedBy ||
        decision.actorAndReviewerSeparated !== true ||
        !["ACCEPT_LOCAL", "ACCEPT_PROVIDER_RECEIPT", "REJECT",
          "REQUEST_MORE"].includes(decision.decision))
      errors.push("PROOF_DECISION_INVALID");
    decisionIds.add(decision.id);
  }
  for (const claim of payload.claims) {
    if (claim.evidenceIds.some(id => !evidIds.has(id)) ||
        claim.decisionIds.some(id => !decisionIds.has(id)) ||
        claim.evidenceIds.some(id =>
          payload.evidence.find(e => e.id === id)?.claimId !== claim.id) ||
        claim.decisionIds.some(id =>
          payload.decisions.find(d => d.id === id)?.claimId !== claim.id))
      errors.push("PROOF_RELATION_INVALID");
    const latest = payload.decisions.find(d =>
      d.id === claim.decisionIds.at(-1));
    if (claim.status === "RECEIPT_REVIEWED_INTERNAL") {
      const matchingReceipt = latest?.evidenceIds.some(id => {
        const evidence = payload.evidence.find(e => e.id === id);
        return evidence?.claimId === claim.id &&
          evidence.source === "PROVIDER_RECEIPT_REFERENCE" &&
          evidence.provider === claim.externalProvider &&
          evidence.providerOperationId === claim.sourceOperationId &&
          evidence.sourceTenantId !== null &&
          evidence.targetFingerprint === claim.targetFingerprint;
      });
      if (!latest || latest.decision !== "ACCEPT_PROVIDER_RECEIPT" ||
          !latest.independenceChecked || !latest.scopeChecked ||
          !latest.providerReceiptAuthenticated ||
          !latest.actorAndReviewerSeparated || !matchingReceipt)
        errors.push("PROOF_PROVIDER_STATUS_UNSUPPORTED");
    }
    if (claim.status === "VERIFIED_INTERNAL" &&
        latest?.decision !== "ACCEPT_LOCAL")
      errors.push("PROOF_INTERNAL_REVIEW_UNSUPPORTED");
    if (claim.status === "REJECTED" &&
        latest?.decision !== "REJECT")
      errors.push("PROOF_REJECTION_UNSUPPORTED");
  }
  const computed = recompute(payload);
  if (computed.pendingReview !== payload.pendingReview ||
      computed.verifiedInternal !== payload.verifiedInternal ||
      computed.providerReceiptsReviewed !== payload.providerReceiptsReviewed ||
      computed.rejected !== payload.rejected)
    errors.push("PROOF_COUNTERS_INVALID");
  return [...new Set(errors)];
}
export function createVerificationRegister(args: {
  recordId: string; organizationId: string; incidentId: string;
  incidentRevision: number; incidentDigest: string;
  actorId: string; commandId: string; at: string;
}) {
  const payload = recompute({
    schema: "cyberpilot.incident.proof.register.v1",
    sourceIncidentRevision: args.incidentRevision,
    sourceIncidentDigest: args.incidentDigest,
    policy: emptyPolicy, claims: [], evidence: [], decisions: [],
    pendingReview: 0, verifiedInternal: 0,
    providerReceiptsReviewed: 0, rejected: 0,
    providerWrites: 0, directProviderVerificationPerformed: false,
  });
  return createCoordination({
    id: args.recordId, organizationId: args.organizationId,
    incidentId: args.incidentId, kind: "VERIFICATION",
    state: "OPEN", sourceDigest: args.incidentDigest,
    actorId: args.actorId, at: args.at, commandId: args.commandId,
    payload,
  });
}
function claimById(payload: VerificationPayload, id: string) {
  const claim = payload.claims.find(c => c.id === id);
  if (!claim) fail("PROOF_CLAIM_NOT_FOUND");
  return claim!;
}
export function applyVerificationCommand(
  current: CoordinationEnvelope<VerificationPayload>,
  command: CoordinationCommand<VerificationAction>,
  lastEventDigest: string,
) {
  assertCoordinationPreconditions(current, command);
  if (current.kind !== "VERIFICATION" ||
      validateVerificationPayload(current.payload).length)
    fail("PROOF_REGISTER_CORRUPT");
  if (command.role === "AUDITOR")
    fail("PROOF_AUDITOR_READ_ONLY");
  const action = command.action;
  if (!action || typeof action.kind !== "string")
    fail("PROOF_COMMAND_INVALID");
  const payload: VerificationPayload = structuredClone(current.payload);
  const actor = command.actorId;
  switch (action.kind) {
    case "DECLARE_CLAIM": {
      if (!ident(action.claimId) || !kinds.includes(action.type) ||
          !sha(action.targetFingerprint) ||
          !ident(action.responsibleActorId) ||
          !iso(action.claimedAt) ||
          action.dueAt !== null && !iso(action.dueAt) ||
          !maxText(action.basis) || !noSecrets(action.basis) ||
          !["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(action.risk) ||
          action.externalProvider !== null &&
            !maxText(action.externalProvider, 120) ||
          action.sourceOperationId !== null &&
            !ident(action.sourceOperationId))
        fail("PROOF_DECLARE_INVALID");
      if (payload.claims.some(c => c.id === action.claimId) ||
          payload.claims.length >= 200)
        fail("PROOF_CLAIM_DUPLICATE_OR_LIMIT");
      payload.claims.push({
        id: action.claimId, kind: action.type,
        incidentId: current.incidentId, proposedBy: actor,
        proposedAt: command.at, responsibleActorId: action.responsibleActorId,
        externalProvider: action.externalProvider,
        sourceOperationId: action.sourceOperationId,
        targetFingerprint: action.targetFingerprint,
        claimedAt: action.claimedAt, dueAt: action.dueAt,
        risk: action.risk, basis: action.basis,
        status: "UNASSESSED", revision: 1, evidenceIds: [],
        decisionIds: [], lastReviewedAt: null, closedAt: null, reopened: 0,
        observedOutcome: "UNKNOWN",
        providerActionExecutedByCyberPilot: false,
      });
      break;
    }
    case "REQUEST_EVIDENCE": {
      const claim = claimById(payload, action.claimId);
      if (!maxText(action.reason) ||
          ["RECEIPT_REVIEWED_INTERNAL"].includes(claim.status))
        fail("PROOF_REQUEST_INVALID");
      claim.status = "EVIDENCE_REQUESTED";
      claim.revision++;
      break;
    }
    case "ADD_EVIDENCE": {
      const claim = claimById(payload, action.claimId);
      if (!ident(action.evidenceId) ||
          payload.evidence.some(e => e.id === action.evidenceId) ||
          payload.evidence.length >= 1000 ||
          !sources.includes(action.source) ||
          !maxText(action.reference, 512) ||
          !maxText(action.description) ||
          !noSecrets(action.reference) || !noSecrets(action.description) ||
          !sha(action.digest) || !iso(action.observedAt) ||
          action.provider !== null && !maxText(action.provider, 120) ||
          action.providerOperationId !== null &&
            !ident(action.providerOperationId) ||
          action.sourceTenantId !== null && !ident(action.sourceTenantId) ||
          action.targetFingerprint !== null && !sha(action.targetFingerprint))
        fail("PROOF_EVIDENCE_INPUT_INVALID");
      if (claim.status === "RECEIPT_REVIEWED_INTERNAL")
        fail("PROOF_VERIFIED_IMMUTABLE_REOPEN_REQUIRED");
      if (action.targetFingerprint !== null &&
          action.targetFingerprint !== claim.targetFingerprint)
        fail("PROOF_EVIDENCE_TARGET_MISMATCH");
      payload.evidence.push({
        id: action.evidenceId, claimId: claim.id,
        source: action.source, reference: action.reference,
        digest: action.digest, provider: action.provider,
        providerOperationId: action.providerOperationId,
        sourceTenantId: action.sourceTenantId,
        targetFingerprint: action.targetFingerprint,
        observedAt: action.observedAt,
        recordedAt: command.at, recordedBy: actor,
        description: action.description, immutable: true, copiedSecret: false,
      });
      claim.evidenceIds.push(action.evidenceId);
      claim.status = "EVIDENCE_SUBMITTED";
      claim.revision++;
      break;
    }
    case "SUBMIT_REVIEW": {
      const claim = claimById(payload, action.claimId);
      if (!maxText(action.reason) || claim.evidenceIds.length === 0 ||
          !["EVIDENCE_SUBMITTED", "REOPENED",
            "REJECTED"].includes(claim.status))
        fail("PROOF_REVIEW_SUBMIT_INVALID");
      claim.status = "REVIEW_REQUIRED";
      claim.revision++;
      break;
    }
    case "REVIEW": {
      const claim = claimById(payload, action.claimId);
      if (claim.status !== "REVIEW_REQUIRED" ||
          !ident(action.decisionId) ||
          payload.decisions.some(d => d.id === action.decisionId) ||
          payload.decisions.length >= 1500 ||
          !maxText(action.explanation) ||
          !["ACCEPT_LOCAL", "ACCEPT_PROVIDER_RECEIPT",
            "REJECT", "REQUEST_MORE"].includes(action.decision) ||
          !Array.isArray(action.evidenceIds) ||
          action.evidenceIds.length < 1 ||
          new Set(action.evidenceIds).size !== action.evidenceIds.length ||
          action.evidenceIds.some(id => !claim.evidenceIds.includes(id)))
        fail("PROOF_REVIEW_INVALID");
      const separated = actor !== claim.responsibleActorId &&
        actor !== claim.proposedBy;
      if (!separated) fail("PROOF_SELF_APPROVAL_FORBIDDEN");
      if (action.decision === "ACCEPT_PROVIDER_RECEIPT") {
        if (!action.independenceChecked || !action.scopeChecked ||
            !action.providerReceiptAuthenticated)
          fail("PROOF_PROVIDER_RECEIPT_CHECKS_REQUIRED");
        const receipts = payload.evidence.filter(e =>
          action.evidenceIds.includes(e.id) &&
          e.source === "PROVIDER_RECEIPT_REFERENCE" &&
          e.provider && e.providerOperationId &&
          e.sourceTenantId && e.targetFingerprint === claim.targetFingerprint &&
          e.provider === claim.externalProvider &&
          e.providerOperationId === claim.sourceOperationId);
        if (!receipts.length || !claim.externalProvider ||
            !claim.sourceOperationId)
          fail("PROOF_RECEIPT_SCOPE_NOT_DEMONSTRATED");
        // Receipt authentication is a reviewer attestation. No API call to
        // the provider occurs here: expose the provenance limit in reports.
      }
      payload.decisions.push({
        id: action.decisionId, claimId: claim.id, reviewerId: actor,
        at: command.at, evidenceIds: [...action.evidenceIds],
        decision: action.decision, explanation: action.explanation,
        independenceChecked: action.independenceChecked,
        scopeChecked: action.scopeChecked,
        providerReceiptAuthenticated: action.providerReceiptAuthenticated,
        actorAndReviewerSeparated: separated,
      });
      claim.decisionIds.push(action.decisionId);
      claim.lastReviewedAt = command.at;
      claim.status = action.decision === "ACCEPT_PROVIDER_RECEIPT" ?
        "RECEIPT_REVIEWED_INTERNAL" :
        action.decision === "ACCEPT_LOCAL" ? "VERIFIED_INTERNAL" :
        action.decision === "REJECT" ? "REJECTED" :
        "EVIDENCE_REQUESTED";
      claim.observedOutcome = action.decision === "ACCEPT_PROVIDER_RECEIPT" ?
        "RECEIPT_REVIEWED" :
        action.decision === "ACCEPT_LOCAL" ? "INTERNAL_ONLY" : "UNKNOWN";
      claim.revision++;
      break;
    }
    case "REOPEN": {
      const claim = claimById(payload, action.claimId);
      if (!maxText(action.reason) ||
          !["VERIFIED_INTERNAL", "RECEIPT_REVIEWED_INTERNAL",
            "REJECTED"].includes(claim.status))
        fail("PROOF_REOPEN_INVALID");
      claim.status = "REOPENED"; claim.reopened++;
      claim.closedAt = null; claim.observedOutcome = "UNKNOWN";
      claim.revision++;
      break;
    }
    case "CLOSE_INTERNAL": {
      const claim = claimById(payload, action.claimId);
      if (!maxText(action.reason) ||
          !["VERIFIED_INTERNAL", "RECEIPT_REVIEWED_INTERNAL",
            "REJECTED"].includes(claim.status))
        fail("PROOF_CLOSE_INVALID");
      claim.closedAt = command.at;
      claim.revision++;
      break;
    }
    default: fail("PROOF_ACTION_UNSUPPORTED");
  }
  const next = recompute(payload);
  if (validateVerificationPayload(next).length)
    fail("PROOF_NEXT_STATE_INVALID");
  const state = next.claims.some(c => c.status === "REVIEW_REQUIRED") ?
    "PENDING_REVIEW" as const :
    next.claims.some(c => !c.closedAt) ? "ACTIVE" as const :
    next.claims.length ? "CLOSED_INTERNAL" as const : "OPEN" as const;
  return evolveCoordination({
    current, command, lastEventDigest, nextPayload: next,
    nextState: state, operation: action.kind,
  });
}
export function verificationQueue(
  snapshot: CoordinationEnvelope<VerificationPayload>,
) {
  if (validateVerificationPayload(snapshot.payload).length)
    fail("PROOF_QUEUE_CORRUPT");
  const urgency: Record<ProofClaim["risk"], number> = {
    CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3,
  };
  return [...snapshot.payload.claims].sort((a, b) =>
    urgency[a.risk] - urgency[b.risk] ||
    (a.dueAt ?? "9999").localeCompare(b.dueAt ?? "9999") ||
    a.id.localeCompare(b.id));
}
export function verificationProofMatrix(
  snapshot: CoordinationEnvelope<VerificationPayload>,
) {
  if (validateVerificationPayload(snapshot.payload).length)
    fail("PROOF_MATRIX_CORRUPT");
  return snapshot.payload.claims.map(claim => {
    const evid = snapshot.payload.evidence.filter(e =>
      claim.evidenceIds.includes(e.id));
    const decisions = snapshot.payload.decisions.filter(d =>
      claim.decisionIds.includes(d.id));
    const independent = decisions.find(d =>
      d.decision === "ACCEPT_PROVIDER_RECEIPT" &&
      d.independenceChecked && d.scopeChecked &&
      d.providerReceiptAuthenticated && d.actorAndReviewerSeparated);
    return {
      claimId: claim.id, kind: claim.kind, status: claim.status,
      risk: claim.risk, targetFingerprint: claim.targetFingerprint,
      evidenceCount: evid.length, reviewCount: decisions.length,
      localAuditEntries: evid.filter(e =>
        e.source === "CYBERPILOT_AUDIT").length,
      externalReferences: evid.filter(e =>
        e.source === "PROVIDER_RECEIPT_REFERENCE").length,
      receiptReviewed: !!independent &&
        claim.status === "RECEIPT_REVIEWED_INTERNAL",
      providerApiQueriedByThisModule: false,
      proofLimitation: independent ?
        "Reviewer attested receipt authenticity; provider not queried" :
        "No independently reviewed provider receipt available",
    };
  });
}
export function verificationOutstandingRequests(
  snapshot: CoordinationEnvelope<VerificationPayload>,
) {
  if (validateVerificationPayload(snapshot.payload).length)
    fail("PROOF_REQUESTS_CORRUPT");
  return snapshot.payload.claims.filter(c =>
    !c.closedAt && !["RECEIPT_REVIEWED_INTERNAL"].includes(c.status))
    .map(c => ({
      claimId: c.id, requiredSource:
        c.externalProvider ? "PROVIDER_RECEIPT_REFERENCE" as const :
          "CYBERPILOT_AUDIT" as const,
      targetFingerprint: c.targetFingerprint,
      responsibleActorId: c.responsibleActorId,
      dueAt: c.dueAt,
      missingChecks: [
        "Confirm identity of reviewer distinct from action owner",
        "Verify tenant and target without copying secrets",
        "Match operation, outcome and timestamp in independent source",
      ],
      notProviderRemediation: true as const,
    }));
}
export function compareVerificationRegisters(
  prior: CoordinationEnvelope<VerificationPayload>,
  current: CoordinationEnvelope<VerificationPayload>,
) {
  if (validateVerificationPayload(prior.payload).length ||
      validateVerificationPayload(current.payload).length ||
      prior.organizationId !== current.organizationId ||
      prior.incidentId !== current.incidentId ||
      prior.id !== current.id)
    fail("PROOF_COMPARE_SCOPE_INVALID");
  const old = new Map(prior.payload.claims.map(c => [c.id, c]));
  const now = new Map(current.payload.claims.map(c => [c.id, c]));
  return {
    schema: "cyberpilot.incident.proof.diff.v1" as const,
    recordId: current.id,
    added: [...now.values()].filter(c => !old.has(c.id)),
    removed: [...old.values()].filter(c => !now.has(c.id)),
    transitioned: [...now.values()].filter(c =>
      old.has(c.id) && old.get(c.id)!.status !== c.status)
      .map(c => ({
        id: c.id, before: old.get(c.id)!.status, after: c.status,
      })),
    priorDigest: coordinationDigest(prior),
    currentDigest: coordinationDigest(current),
    providerWrites: 0 as const,
  };
}
function csv(v: string) {
  const safe = /^\s*[=+@-]/.test(v) ? "'" + v : v;
  return '"' + safe.replace(/"/g, '""') + '"';
}
export function verificationCSV(
  snapshot: CoordinationEnvelope<VerificationPayload>,
) {
  if (validateVerificationPayload(snapshot.payload).length)
    fail("PROOF_CSV_CORRUPT");
  const columns = [
    "id", "kind", "risk", "status", "targetFingerprint", "proposedBy",
    "responsibleActorId", "evidenceCount", "lastReviewedAt",
    "providerReceiptReviewed", "externalWrites",
  ];
  return [columns.join(","), ...verificationProofMatrix(snapshot)
    .map(x => {
      const claim = snapshot.payload.claims.find(c => c.id === x.claimId)!;
      return [claim.id, claim.kind, claim.risk, claim.status,
        claim.targetFingerprint, claim.proposedBy, claim.responsibleActorId,
        String(x.evidenceCount), claim.lastReviewedAt ?? "",
        String(x.receiptReviewed), "0"].map(csv).join(",");
    })].join("\r\n") + "\r\n";
}
