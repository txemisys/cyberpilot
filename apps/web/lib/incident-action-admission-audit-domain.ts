import {
  admissionDigest, verifyAdmissionDecision,
  type AdmissionDecision, type AdmissionPolicy,
} from "./incident-action-admission-domain";

/**
 * Offline action-decision audit inventory. Every append is scoped to one
 * incident and policy revision and is hash-chained. This is NOT a signature,
 * proof of provider execution, or an autonomous approval authority.
 */
export type AdmissionAuditEntry = {
  schema: "cyberpilot.incident.admission.audit.entry.v1";
  organizationId: string; incidentId: string;
  sequence: number; recordedAt: string; actorId: string;
  requestId: string; decisionDigest: string;
  outcome: AdmissionDecision["outcome"];
  reasonCodes: string[]; policyRevision: number;
  incidentRevision: number; previousDigest: string | null;
  entryDigest: string; providerExecutionObserved: false;
};
export type AdmissionAuditLedger = {
  schema: "cyberpilot.incident.admission.audit.ledger.v1";
  organizationId: string; incidentId: string;
  createdAt: string; revision: number;
  entries: AdmissionAuditEntry[];
  policyDigest: string; rootDigest: string | null;
  tipDigest: string | null; manifestDigest: string;
  externallySigned: false; externalProviderWrites: 0;
};
export type AdmissionAuditAppend = {
  organizationId: string; incidentId: string;
  expectedRevision: number; expectedTipDigest: string | null;
  recordedAt: string; decision: AdmissionDecision;
};
export type AdmissionAuditDiff = {
  schema: "cyberpilot.incident.admission.audit.diff.v1";
  organizationId: string; incidentId: string;
  beforeRevision: number; afterRevision: number;
  addedEntries: AdmissionAuditEntry[];
  removedEntries: AdmissionAuditEntry[];
  mutatedEntries: number[];
  commonPrefixLength: number;
  tamperingSuspected: boolean; externalProofEstablished: false;
};
export type AdmissionAuditRollup = {
  schema: "cyberpilot.incident.admission.audit.summary.v1";
  organizationId: string; incidentId: string; revision: number;
  total: number; denied: number; awaitingReview: number;
  internalPermits: number; externalOperations: 0;
  firstDecisionAt: string | null; lastDecisionAt: string | null;
  decisionsByAction: Record<string, number>;
  reasonsByCode: Record<string, number>;
  distinctActorCount: number; distinctRequestCount: number;
  localChainValid: boolean; providerProofEstablished: false;
  digest: string;
};
const ident = (x: unknown): x is string =>
  typeof x === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(x);
const sha = (x: unknown): x is string =>
  typeof x === "string" && /^[0-9a-f]{64}$/.test(x);
const iso = (x: unknown): x is string =>
  typeof x === "string" && Number.isFinite(Date.parse(x)) &&
  new Date(x).toISOString() === x;
const fail = (code: string): never => { throw new Error(code); };
function withoutDigest(ledger: AdmissionAuditLedger) {
  return { ...ledger, manifestDigest: undefined };
}
function ledgerHash(ledger: AdmissionAuditLedger) {
  return admissionDigest(withoutDigest(ledger));
}
function recordBase(entry: AdmissionAuditEntry) {
  return { ...entry, entryDigest: undefined };
}
export function createAdmissionAuditLedger(args: {
  organizationId: string; incidentId: string; createdAt: string;
  policy: AdmissionPolicy;
}): AdmissionAuditLedger {
  if (!ident(args?.organizationId) || !ident(args?.incidentId) ||
      !iso(args?.createdAt) || !args.policy ||
      args.policy.organizationId !== args.organizationId)
    fail("ADMISSION_AUDIT_CREATE_INVALID");
  const value: AdmissionAuditLedger = {
    schema: "cyberpilot.incident.admission.audit.ledger.v1",
    organizationId: args.organizationId, incidentId: args.incidentId,
    createdAt: args.createdAt, revision: 0, entries: [],
    policyDigest: admissionDigest(args.policy), rootDigest: null,
    tipDigest: null, manifestDigest: "", externallySigned: false,
    externalProviderWrites: 0,
  };
  return { ...value, manifestDigest: ledgerHash(value) };
}
export function validateAdmissionAuditLedger(
  ledger: AdmissionAuditLedger, maxEntries = 10000,
): string[] {
  const issues: string[] = [];
  if (!ledger || ledger.schema !==
      "cyberpilot.incident.admission.audit.ledger.v1" ||
      !ident(ledger.organizationId) || !ident(ledger.incidentId) ||
      !iso(ledger.createdAt) || !sha(ledger.policyDigest) ||
      !sha(ledger.manifestDigest) ||
      ledger.externallySigned !== false ||
      ledger.externalProviderWrites !== 0)
    issues.push("AUDIT_HEADER_INVALID");
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 ||
      maxEntries > 100000 || !Array.isArray(ledger?.entries) ||
      ledger.entries.length > maxEntries ||
      ledger.revision !== ledger.entries.length)
    return [...issues, "AUDIT_BOUNDS_INVALID"];
  const ids = new Set<string>();
  let previous: AdmissionAuditEntry | null = null;
  for (let i = 0; i < ledger.entries.length; i++) {
    const entry = ledger.entries[i]!;
    if (!entry || entry.schema !==
        "cyberpilot.incident.admission.audit.entry.v1" ||
        entry.organizationId !== ledger.organizationId ||
        entry.incidentId !== ledger.incidentId ||
        entry.sequence !== i + 1 || !ident(entry.actorId) ||
        !ident(entry.requestId) || ids.has(entry.requestId) ||
        !sha(entry.decisionDigest) || !sha(entry.entryDigest) ||
        !iso(entry.recordedAt) ||
        entry.providerExecutionObserved !== false ||
        !["DENY", "REVIEW_REQUIRED", "PERMIT_INTERNAL"]
          .includes(entry.outcome) ||
        !Number.isSafeInteger(entry.policyRevision) ||
        entry.policyRevision < 1 ||
        !Number.isSafeInteger(entry.incidentRevision) ||
        entry.incidentRevision < 1 ||
        !Array.isArray(entry.reasonCodes) ||
        entry.reasonCodes.length > 40 ||
        entry.reasonCodes.some(r => !/^[A-Z_]{3,64}$/.test(r)))
      issues.push("AUDIT_EVENT_INVALID:" + i);
    if (entry && entry.previousDigest !==
        (previous?.entryDigest ?? null))
      issues.push("AUDIT_CHAIN_BROKEN:" + i);
    if (entry && entry.entryDigest !== admissionDigest(recordBase(entry)))
      issues.push("AUDIT_EVENT_TAMPERED:" + i);
    if (entry && (entry.recordedAt < (previous?.recordedAt ??
        ledger.createdAt) || entry.recordedAt < ledger.createdAt))
      issues.push("AUDIT_TIME_REGRESSION:" + i);
    ids.add(entry?.requestId ?? "");
    previous = entry;
  }
  if (ledger.rootDigest !== (ledger.entries[0]?.entryDigest ?? null) ||
      ledger.tipDigest !== (previous?.entryDigest ?? null))
    issues.push("AUDIT_ROOT_OR_TIP_MISMATCH");
  if (ledger.manifestDigest !== ledgerHash(ledger))
    issues.push("AUDIT_MANIFEST_TAMPERED");
  return issues;
}
export function appendAdmissionAudit(
  current: AdmissionAuditLedger, command: AdmissionAuditAppend,
): AdmissionAuditLedger {
  const errors = validateAdmissionAuditLedger(current);
  if (errors.length)
    fail("ADMISSION_AUDIT_INVALID:" + errors.join(","));
  if (!command || command.organizationId !== current.organizationId ||
      command.incidentId !== current.incidentId ||
      !verifyAdmissionDecision(command.decision) ||
      command.decision.organizationId !== current.organizationId ||
      command.decision.incidentId !== current.incidentId ||
      command.expectedRevision !== current.revision ||
      command.expectedTipDigest !== current.tipDigest ||
      !iso(command.recordedAt) ||
      command.recordedAt < (current.entries.at(-1)?.recordedAt ??
        current.createdAt) ||
      command.recordedAt < command.decision.evaluatedAt)
    fail("ADMISSION_AUDIT_APPEND_CONFLICT");
  if (current.entries.some(e => e.requestId === command.decision.requestId))
    fail("ADMISSION_AUDIT_DUPLICATE_REQUEST");
  if (current.revision >= 10000)
    fail("ADMISSION_AUDIT_FULL");
  const base = {
    schema: "cyberpilot.incident.admission.audit.entry.v1" as const,
    organizationId: current.organizationId,
    incidentId: current.incidentId, sequence: current.revision + 1,
    recordedAt: command.recordedAt, actorId: command.decision.actorId,
    requestId: command.decision.requestId,
    decisionDigest: command.decision.digest,
    outcome: command.decision.outcome,
    reasonCodes: [...command.decision.reasons],
    policyRevision: command.decision.policyRevision,
    incidentRevision: command.decision.incidentRevision,
    previousDigest: current.tipDigest,
    providerExecutionObserved: false as const,
  };
  const entry: AdmissionAuditEntry = {
    ...base, entryDigest: admissionDigest(base),
  };
  const value: AdmissionAuditLedger = {
    ...current, revision: current.revision + 1,
    entries: [...current.entries, entry],
    rootDigest: current.rootDigest ?? entry.entryDigest,
    tipDigest: entry.entryDigest, manifestDigest: "",
  };
  return { ...value, manifestDigest: ledgerHash(value) };
}
export function compareAdmissionAuditLedgers(
  before: AdmissionAuditLedger, after: AdmissionAuditLedger,
): AdmissionAuditDiff {
  if (validateAdmissionAuditLedger(before).length ||
      validateAdmissionAuditLedger(after).length)
    fail("ADMISSION_AUDIT_COMPARE_INVALID");
  if (before.organizationId !== after.organizationId ||
      before.incidentId !== after.incidentId ||
      before.createdAt !== after.createdAt ||
      before.policyDigest !== after.policyDigest)
    fail("ADMISSION_AUDIT_COMPARE_SCOPE");
  let prefix = 0;
  while (prefix < Math.min(before.entries.length, after.entries.length) &&
    before.entries[prefix]!.entryDigest ===
      after.entries[prefix]!.entryDigest) prefix++;
  const mutatedEntries: number[] = [];
  for (let i = prefix; i < Math.min(before.entries.length,
      after.entries.length); i++) {
    if (before.entries[i]!.entryDigest !== after.entries[i]!.entryDigest)
      mutatedEntries.push(i + 1);
  }
  return {
    schema: "cyberpilot.incident.admission.audit.diff.v1",
    organizationId: before.organizationId, incidentId: before.incidentId,
    beforeRevision: before.revision, afterRevision: after.revision,
    addedEntries: after.entries.slice(prefix),
    removedEntries: before.entries.slice(prefix),
    mutatedEntries, commonPrefixLength: prefix,
    tamperingSuspected: prefix < before.entries.length,
    externalProofEstablished: false,
  };
}
export function admissionAuditSummary(
  ledger: AdmissionAuditLedger,
  knownDecisions: AdmissionDecision[],
): AdmissionAuditRollup {
  if (validateAdmissionAuditLedger(ledger).length)
    fail("ADMISSION_AUDIT_SUMMARY_CORRUPT");
  if (!Array.isArray(knownDecisions) || knownDecisions.length !== ledger.revision)
    fail("ADMISSION_AUDIT_INVENTORY_INCOMPLETE");
  const byRequest = new Map<string, AdmissionDecision>();
  for (const decision of knownDecisions) {
    if (!verifyAdmissionDecision(decision) ||
        decision.organizationId !== ledger.organizationId ||
        decision.incidentId !== ledger.incidentId ||
        byRequest.has(decision.requestId))
      fail("ADMISSION_AUDIT_SUMMARY_DECISION_INVALID");
    byRequest.set(decision.requestId, decision);
  }
  const byAction: Record<string, number> = {};
  const reasons: Record<string, number> = {};
  const actorIds = new Set<string>();
  for (const entry of ledger.entries) {
    const decision = byRequest.get(entry.requestId);
    if (!decision) throw new Error("ADMISSION_AUDIT_SUMMARY_MISSING_DECISION");
    if (decision.digest !== entry.decisionDigest ||
        decision.actorId !== entry.actorId ||
        decision.outcome !== entry.outcome ||
        decision.policyRevision !== entry.policyRevision ||
        decision.incidentRevision !== entry.incidentRevision)
      fail("ADMISSION_AUDIT_SUMMARY_MISMATCH");
    actorIds.add(entry.actorId);
    byAction[decision.action] = (byAction[decision.action] ?? 0) + 1;
    for (const reason of entry.reasonCodes)
      reasons[reason] = (reasons[reason] ?? 0) + 1;
  }
  const base = {
    schema: "cyberpilot.incident.admission.audit.summary.v1" as const,
    organizationId: ledger.organizationId, incidentId: ledger.incidentId,
    revision: ledger.revision, total: ledger.entries.length,
    denied: ledger.entries.filter(e => e.outcome === "DENY").length,
    awaitingReview: ledger.entries.filter(e =>
      e.outcome === "REVIEW_REQUIRED").length,
    internalPermits: ledger.entries.filter(e =>
      e.outcome === "PERMIT_INTERNAL").length,
    externalOperations: 0 as const,
    firstDecisionAt: ledger.entries[0]?.recordedAt ?? null,
    lastDecisionAt: ledger.entries.at(-1)?.recordedAt ?? null,
    decisionsByAction: byAction, reasonsByCode: reasons,
    distinctActorCount: actorIds.size, distinctRequestCount: byRequest.size,
    localChainValid: true,
    providerProofEstablished: false as const,
  };
  return { ...base, digest: admissionDigest(base) };
}
export function exportAdmissionAuditJsonl(
  ledger: AdmissionAuditLedger,
): string {
  if (validateAdmissionAuditLedger(ledger).length)
    fail("ADMISSION_AUDIT_EXPORT_CORRUPT");
  return ledger.entries.map(entry => JSON.stringify({
    schema: entry.schema, organizationId: entry.organizationId,
    incidentId: entry.incidentId, sequence: entry.sequence,
    recordedAt: entry.recordedAt, requestId: entry.requestId,
    outcome: entry.outcome, reasonCodes: entry.reasonCodes,
    decisionDigest: entry.decisionDigest,
    previousDigest: entry.previousDigest,
    entryDigest: entry.entryDigest, independentProviderProof: false,
  })).join("\n") + (ledger.entries.length ? "\n" : "");
}
export function exportAdmissionAuditCsv(
  ledger: AdmissionAuditLedger,
): string {
  if (validateAdmissionAuditLedger(ledger).length)
    fail("ADMISSION_AUDIT_EXPORT_CORRUPT");
  const columns = ["sequence", "recorded_at", "request_id", "outcome",
    "reason_codes", "decision_digest", "event_digest"];
  const safe = (value: unknown) => {
    let s = String(value ?? "");
    if (/^[=+@\-\t\r]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  };
  const rows = ledger.entries.map(e => [
    e.sequence, e.recordedAt, e.requestId, e.outcome,
    e.reasonCodes.join("|"), e.decisionDigest, e.entryDigest,
  ].map(safe).join(","));
  return [columns.join(","), ...rows].join("\n") + "\n";
}
