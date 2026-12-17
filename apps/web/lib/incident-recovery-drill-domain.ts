import { createHash } from "node:crypto";

export type RecoveryTier = "CRITICAL" | "IMPORTANT" | "STANDARD";
export type RecoveryEnvironment = "CI_SIMULATED" | "MANAGED";
export type RecoveryState = "PLANNED" | "RUNNING" | "COMPLETED" | "REVIEWED" | "ABORTED";
export type RecoveryObjective = {
  tier: RecoveryTier; rpoMinutes: number; rtoMinutes: number;
};
export type RecoveryObservation = {
  source: "CI_LOG" | "OPERATOR_RECORD";
  referenceDigest: string;
  observedAt: string;
};
export type RecoveryReview = {
  reviewerId: string;
  at: string;
  decision: "ACCEPT" | "REJECT";
  observationDigest: string;
  note: string;
};
export type RecoveryDrill = {
  schema: "cyberpilot.incident.recovery.drill.v1";
  id: string; organizationId: string; incidentId: string;
  revision: number; state: RecoveryState;
  objective: RecoveryObjective;
  environment: RecoveryEnvironment;
  operatorId: string;
  createdAt: string; updatedAt: string;
  backupAt: string | null;
  disruptionAt: string | null;
  startedAt: string | null;
  completedAt: string | null;
  backupEvidence: RecoveryObservation | null;
  startEvidence: RecoveryObservation | null;
  completionEvidence: RecoveryObservation | null;
  review: RecoveryReview | null;
  abortReason: string | null;
  providerWrites: 0;
  managedRecoveryVerified: false;
};
export type RecoveryMeasurement = {
  minutes: number | null;
  objectiveMinutes: number;
  status: "MET" | "MISSED" | "UNKNOWN";
};
export type RecoveryMetrics = {
  rpo: RecoveryMeasurement;
  rto: RecoveryMeasurement;
  provenance: "CI_SIMULATED" | "MANAGED_DECLARED";
  independentReview: boolean;
  managedRecoveryVerified: false;
};
export type RecoveryCommand = {
  commandId: string;
  expectedRevision: number;
  organizationId: string;
  incidentId: string;
  actorId: string;
  role: "OWNER" | "ADMIN";
  at: string;
  action: RecoveryAction;
};
export type RecoveryAction =
  | { kind: "START"; backupAt: string | null; disruptionAt: string;
      backupEvidence: RecoveryObservation | null; startEvidence: RecoveryObservation }
  | { kind: "COMPLETE"; completionEvidence: RecoveryObservation }
  | { kind: "REVIEW"; decision: "ACCEPT" | "REJECT"; note: string;
      expectedObservationDigest: string }
  | { kind: "ABORT"; reason: string };
export type RecoveryEvent = {
  schema: "cyberpilot.incident.recovery.event.v1";
  recordId: string; organizationId: string; incidentId: string;
  revision: number; commandId: string; actorId: string;
  action: "CREATE" | RecoveryAction["kind"];
  at: string;
  beforeDigest: string | null; afterDigest: string;
  previousEventDigest: string | null;
  digest: string;
};
const fail = (code: string): never => { throw Error(code); };
const id = (v: unknown): v is string => typeof v === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
const sha = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
const iso = (v: unknown): v is string => typeof v === "string" &&
  Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
const bounded = (v: unknown, min: number, max: number): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= min && v <= max;
const note = (v: unknown): v is string => typeof v === "string" &&
  v.trim().length >= 15 && v.length <= 1000 && !/[\u0000-\u001f\u007f]/.test(v);
function canonical(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === "object") {
    const obj = v as Record<string, unknown>;
    return Object.fromEntries(Object.keys(obj).sort().filter(k => obj[k] !== undefined)
      .map(k => [k, canonical(obj[k])]));
  }
  return v;
}
export function recoveryDigest(v: unknown) {
  return createHash("sha256").update(JSON.stringify(canonical(v))).digest("hex");
}
export function validRecoveryObjective(v: RecoveryObjective): boolean {
  return !!v && ["CRITICAL", "IMPORTANT", "STANDARD"].includes(v.tier) &&
    bounded(v.rpoMinutes, 0, 43200) && bounded(v.rtoMinutes, 1, 43200);
}
function observation(v: RecoveryObservation | null, environment: RecoveryEnvironment,
  latest: string): boolean {
  return !!v && sha(v.referenceDigest) && iso(v.observedAt) &&
    v.observedAt <= latest &&
    v.source === (environment === "CI_SIMULATED" ? "CI_LOG" : "OPERATOR_RECORD");
}
export function recoveryObservationDigest(s: RecoveryDrill): string {
  return recoveryDigest({
    id: s.id, organizationId: s.organizationId, incidentId: s.incidentId,
    objective: s.objective, environment: s.environment, operatorId: s.operatorId,
    backupAt: s.backupAt, disruptionAt: s.disruptionAt,
    startedAt: s.startedAt, completedAt: s.completedAt,
    backupEvidence: s.backupEvidence, startEvidence: s.startEvidence,
    completionEvidence: s.completionEvidence,
  });
}
export function validateRecoveryDrill(s: RecoveryDrill): string[] {
  const errors: string[] = [];
  if (!s || s.schema !== "cyberpilot.incident.recovery.drill.v1")
    return ["RECOVERY_SCHEMA_INVALID"];
  if (![s.id, s.organizationId, s.incidentId, s.operatorId].every(id) ||
      !bounded(s.revision, 1, 1000) || !validRecoveryObjective(s.objective) ||
      !["CI_SIMULATED", "MANAGED"].includes(s.environment) ||
      !["PLANNED", "RUNNING", "COMPLETED", "REVIEWED", "ABORTED"].includes(s.state))
    errors.push("RECOVERY_HEADER_INVALID");
  if (!iso(s.createdAt) || !iso(s.updatedAt) || s.updatedAt < s.createdAt ||
      ![s.backupAt, s.disruptionAt, s.startedAt, s.completedAt].every(t => t === null || iso(t)))
    errors.push("RECOVERY_TIME_INVALID");
  if (s.providerWrites !== 0 || s.managedRecoveryVerified !== false)
    errors.push("RECOVERY_EXTERNAL_CLAIM_INVALID");
  if (s.backupAt !== null && (!s.disruptionAt || s.backupAt > s.disruptionAt ||
      !observation(s.backupEvidence, s.environment, s.updatedAt)) ||
      s.backupAt === null && s.backupEvidence !== null)
    errors.push("RECOVERY_BACKUP_INVALID");
  if (s.startedAt !== null && (!s.disruptionAt || s.disruptionAt > s.startedAt ||
      s.startedAt < s.createdAt || s.startedAt > s.updatedAt ||
      !observation(s.startEvidence, s.environment, s.startedAt)) ||
      s.startedAt === null && (s.startEvidence !== null || s.disruptionAt !== null))
    errors.push("RECOVERY_START_INVALID");
  if (s.completedAt !== null && (!s.startedAt || s.completedAt < s.startedAt ||
      s.completedAt > s.updatedAt ||
      !observation(s.completionEvidence, s.environment, s.completedAt)) ||
      s.completedAt === null && s.completionEvidence !== null)
    errors.push("RECOVERY_COMPLETION_INVALID");
  if (s.state === "PLANNED" && (s.startedAt !== null || s.completedAt !== null) ||
      s.state === "RUNNING" && (!s.startedAt || s.completedAt !== null) ||
      ["COMPLETED", "REVIEWED"].includes(s.state) && !s.completedAt)
    errors.push("RECOVERY_STATE_TIME_MISMATCH");
  if (s.state === "ABORTED" ? !note(s.abortReason) : s.abortReason !== null)
    errors.push("RECOVERY_ABORT_INVALID");
  if (s.state === "REVIEWED") {
    const r = s.review;
    if (!r || !id(r.reviewerId) || r.reviewerId === s.operatorId ||
        !iso(r.at) || !s.completedAt || r.at < s.completedAt || r.at > s.updatedAt ||
        !["ACCEPT", "REJECT"].includes(r.decision) || !note(r.note) ||
        r.observationDigest !== recoveryObservationDigest(s))
      errors.push("RECOVERY_REVIEW_INVALID");
  } else if (s.review !== null) errors.push("RECOVERY_REVIEW_UNEXPECTED");
  return errors;
}
function metric(start: string | null, end: string | null, objectiveMinutes: number): RecoveryMeasurement {
  if (!start || !end || !iso(start) || !iso(end) || end < start)
    return { minutes: null, objectiveMinutes, status: "UNKNOWN" };
  const minutes = (Date.parse(end) - Date.parse(start)) / 60000;
  return { minutes, objectiveMinutes, status: minutes <= objectiveMinutes ? "MET" : "MISSED" };
}
export type RecoveryTimingAssessment = {
  schema: "cyberpilot.recovery.timing.v1";
  backupObservedAt: string | null; disruptionObservedAt: string | null; completionObservedAt: string | null;
  backupSourceUsable: boolean; disruptionSourceUsable: boolean; completionSourceUsable: boolean;
  backupRecordingLagMinutes: number | null;
  startRecordingLagMinutes: number | null; completionRecordingLagMinutes: number | null;
  issues: string[]; policyVersion: 1; managedRecoveryVerified: false;
};
/** The ledger records when an operator submitted a command. That timestamp
 * must not be substituted for the time asserted by the attached observation. */
export function assessRecoveryTiming(s: RecoveryDrill): RecoveryTimingAssessment {
  if (validateRecoveryDrill(s).length) fail("RECOVERY_SNAPSHOT_INVALID");
  const issues: string[] = [];
  const active = s.state !== "ABORTED";
  if (!active) issues.push("DRILL_ABORTED");
  const backupObservedAt = s.backupEvidence?.observedAt ?? null;
  const disruptionObservedAt = s.startEvidence?.observedAt ?? null;
  const completionObservedAt = s.completionEvidence?.observedAt ?? null;
  const backupSourceUsable = active && !!s.backupAt && !!s.disruptionAt && !!backupObservedAt &&
    backupObservedAt >= s.backupAt && backupObservedAt <= s.disruptionAt;
  const disruptionSourceUsable = active && !!s.disruptionAt && !!disruptionObservedAt &&
    disruptionObservedAt >= s.disruptionAt;
  const completionSourceUsable = active && disruptionSourceUsable && !!completionObservedAt &&
    !!disruptionObservedAt && !!s.startedAt &&
    completionObservedAt >= disruptionObservedAt && completionObservedAt >= s.startedAt;
  if (active) {
    if (!s.backupAt || !backupObservedAt) issues.push("BACKUP_OBSERVATION_MISSING");
    else if (!backupSourceUsable) issues.push("BACKUP_OBSERVATION_OUTSIDE_WINDOW");
    if (!s.disruptionAt || !disruptionObservedAt) issues.push("DISRUPTION_OBSERVATION_MISSING");
    else if (!disruptionSourceUsable) issues.push("DISRUPTION_OBSERVATION_PRECEDES_DISRUPTION");
    if (!s.completedAt || !completionObservedAt) issues.push("COMPLETION_OBSERVATION_MISSING");
    else if (!completionSourceUsable) issues.push("COMPLETION_OBSERVATION_PRECEDES_START");
  }
  const lag = (earlier: string | null, later: string | null) =>
    earlier && later && later >= earlier ? (Date.parse(later) - Date.parse(earlier)) / 60000 : null;
  return { schema: "cyberpilot.recovery.timing.v1", backupObservedAt, disruptionObservedAt,
    completionObservedAt, backupSourceUsable, disruptionSourceUsable, completionSourceUsable,
    backupRecordingLagMinutes: lag(s.backupAt, backupObservedAt),
    startRecordingLagMinutes: lag(disruptionObservedAt, s.startedAt),
    completionRecordingLagMinutes: lag(completionObservedAt, s.completedAt),
    issues, policyVersion: 1, managedRecoveryVerified: false };
}
export function measureRecovery(s: RecoveryDrill): RecoveryMetrics {
  const timing = assessRecoveryTiming(s);
  return {
    rpo: metric(timing.backupSourceUsable ? s.backupAt : null,
      timing.disruptionSourceUsable ? s.disruptionAt : null, s.objective.rpoMinutes),
    rto: metric(timing.disruptionSourceUsable ? s.disruptionAt : null,
      timing.completionSourceUsable ? timing.completionObservedAt : null, s.objective.rtoMinutes),
    provenance: s.environment === "CI_SIMULATED" ? "CI_SIMULATED" : "MANAGED_DECLARED",
    independentReview: s.state === "REVIEWED" && s.review?.decision === "ACCEPT",
    managedRecoveryVerified: false,
  };
}
function event(s: RecoveryDrill, commandId: string, actorId: string,
  action: RecoveryEvent["action"], beforeDigest: string | null,
  previousEventDigest: string | null): RecoveryEvent {
  const base = {
    schema: "cyberpilot.incident.recovery.event.v1" as const,
    recordId: s.id, organizationId: s.organizationId, incidentId: s.incidentId,
    revision: s.revision, commandId, actorId, action, at: s.updatedAt,
    beforeDigest, afterDigest: recoveryDigest(s), previousEventDigest,
  };
  return { ...base, digest: recoveryDigest(base) };
}
export function createRecoveryDrill(input: {
  id: string; organizationId: string; incidentId: string; commandId: string;
  operatorId: string; at: string; objective: RecoveryObjective;
  environment: RecoveryEnvironment;
}): { snapshot: RecoveryDrill; event: RecoveryEvent } {
  if (!id(input.commandId)) fail("RECOVERY_COMMAND_INVALID");
  const snapshot: RecoveryDrill = {
    schema: "cyberpilot.incident.recovery.drill.v1",
    id: input.id, organizationId: input.organizationId, incidentId: input.incidentId,
    revision: 1, state: "PLANNED", objective: input.objective,
    environment: input.environment, operatorId: input.operatorId,
    createdAt: input.at, updatedAt: input.at,
    backupAt: null, disruptionAt: null, startedAt: null, completedAt: null,
    backupEvidence: null, startEvidence: null, completionEvidence: null,
    review: null, abortReason: null, providerWrites: 0, managedRecoveryVerified: false,
  };
  if (validateRecoveryDrill(snapshot).length) fail("RECOVERY_CREATE_INVALID");
  return { snapshot, event: event(snapshot, input.commandId, input.operatorId, "CREATE", null, null) };
}
export function applyRecoveryCommand(s: RecoveryDrill, c: RecoveryCommand,
  lastEventDigest: string): { snapshot: RecoveryDrill; event: RecoveryEvent } {
  if (validateRecoveryDrill(s).length || !sha(lastEventDigest))
    fail("RECOVERY_SNAPSHOT_INVALID");
  if (c.organizationId !== s.organizationId || c.incidentId !== s.incidentId ||
      !id(c.commandId) || !id(c.actorId) || !["OWNER", "ADMIN"].includes(c.role))
    fail("RECOVERY_SCOPE_DENIED");
  if (c.expectedRevision !== s.revision) fail("RECOVERY_CAS_CONFLICT");
  if (!iso(c.at) || c.at < s.updatedAt || s.revision >= 1000)
    fail("RECOVERY_COMMAND_TIME_OR_REVISION_INVALID");
  if (!c.action || !["START", "COMPLETE", "REVIEW", "ABORT"].includes(c.action.kind))
    fail("RECOVERY_ACTION_INVALID");
  const a = c.action;
  const next: RecoveryDrill = { ...s, revision: s.revision + 1, updatedAt: c.at };
  if (a.kind === "REVIEW") {
    if (s.state !== "COMPLETED" || c.actorId === s.operatorId)
      fail("RECOVERY_INDEPENDENT_REVIEW_REQUIRED");
    if (a.expectedObservationDigest !== recoveryObservationDigest(s))
      fail("RECOVERY_REVIEW_SCOPE_CONFLICT");
    next.state = "REVIEWED";
    next.review = { reviewerId: c.actorId, at: c.at, decision: a.decision,
      observationDigest: a.expectedObservationDigest, note: a.note };
  } else {
    if (c.actorId !== s.operatorId) fail("RECOVERY_OPERATOR_DENIED");
    if (a.kind === "START") {
      if (s.state !== "PLANNED") fail("RECOVERY_TRANSITION_INVALID");
      next.state = "RUNNING";
      next.backupAt = a.backupAt;
      next.backupEvidence = a.backupEvidence;
      next.disruptionAt = a.disruptionAt;
      next.startedAt = c.at;
      next.startEvidence = a.startEvidence;
    } else if (a.kind === "COMPLETE") {
      if (s.state !== "RUNNING") fail("RECOVERY_TRANSITION_INVALID");
      next.state = "COMPLETED";
      next.completedAt = c.at;
      next.completionEvidence = a.completionEvidence;
    } else {
      if (!["PLANNED", "RUNNING"].includes(s.state)) fail("RECOVERY_TRANSITION_INVALID");
      next.state = "ABORTED";
      next.abortReason = a.reason;
    }
  }
  if (validateRecoveryDrill(next).length) fail("RECOVERY_TRANSITION_INVALID");
  return { snapshot: next, event: event(next, c.commandId, c.actorId,
    a.kind, recoveryDigest(s), lastEventDigest) };
}
export function verifyRecoveryHistory(s: RecoveryDrill, history: RecoveryEvent[]): string[] {
  const issues = validateRecoveryDrill(s);
  if (!Array.isArray(history) || history.length !== s.revision || history.length > 1000)
    return [...issues, "RECOVERY_HISTORY_LENGTH"];
  const seen = new Set<string>();
  let previous: RecoveryEvent | null = null;
  for (const [i, e] of history.entries()) {
    if (!e || e.schema !== "cyberpilot.incident.recovery.event.v1" ||
        e.recordId !== s.id || e.organizationId !== s.organizationId ||
        e.incidentId !== s.incidentId || e.revision !== i + 1 ||
        !id(e.commandId) || !id(e.actorId) || seen.has(e.commandId) ||
        !iso(e.at) || !sha(e.afterDigest) ||
        e.digest !== recoveryDigest({ ...e, digest: undefined }))
      return [...issues, "RECOVERY_EVENT_INVALID"];
    if (e.beforeDigest !== (previous?.afterDigest ?? null) ||
        e.previousEventDigest !== (previous?.digest ?? null) ||
        (previous ? e.at < previous.at || e.action === "CREATE" :
          e.action !== "CREATE" || e.actorId !== s.operatorId))
      issues.push("RECOVERY_HISTORY_CHAIN_INVALID");
    seen.add(e.commandId);
    previous = e;
  }
  if (previous?.afterDigest !== recoveryDigest(s) || previous?.at !== s.updatedAt)
    issues.push("RECOVERY_HISTORY_TIP_INVALID");
  return [...new Set(issues)];
}
export function exportRecoveryDrill(s: RecoveryDrill, events: RecoveryEvent[]) {
  if (verifyRecoveryHistory(s, events).length) fail("RECOVERY_EXPORT_DENIED");
  const base = {
    schema: "cyberpilot.incident.recovery.export.v1" as const,
    snapshot: s, events, metrics: measureRecovery(s), timing: assessRecoveryTiming(s),
    observationDigest: recoveryObservationDigest(s),
    providerWrites: 0 as const, managedRecoveryVerified: false as const,
  };
  return { ...base, digest: recoveryDigest(base) };
}

