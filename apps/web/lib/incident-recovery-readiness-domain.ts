import { assessRecoveryTiming, measureRecovery, recoveryDigest, validateRecoveryDrill,
  type RecoveryDrill, type RecoveryTier, type RecoveryEnvironment,
  type RecoveryMetrics, type RecoveryTimingAssessment } from "./incident-recovery-drill-domain";

export type RecoveryReadinessStatus = "NOT_EXERCISED" | "INCOMPLETE" | "OBJECTIVE_MISSED" |
  "REVIEW_REQUIRED" | "STALE" | "CI_REVIEWED" | "MANAGED_DECLARED";
export type RecoveryReadinessRow = {
  id: string; tier: RecoveryTier; environment: RecoveryEnvironment; state: RecoveryDrill["state"];
  revision: number; updatedAt: string; reviewedAt: string | null; status: RecoveryReadinessStatus;
  metrics: RecoveryMetrics; timing: RecoveryTimingAssessment; issues: string[];
  evidenceDigest: string; reviewerActive: boolean;
};
export const recoveryFreshnessPolicy: Record<RecoveryTier, number> = { CRITICAL: 30, IMPORTANT: 90, STANDARD: 180 };
const tiers: RecoveryTier[] = ["CRITICAL", "IMPORTANT", "STANDARD"];
const environments: RecoveryEnvironment[] = ["CI_SIMULATED", "MANAGED"];
const statuses: RecoveryReadinessStatus[] = ["NOT_EXERCISED", "INCOMPLETE", "OBJECTIVE_MISSED",
  "REVIEW_REQUIRED", "STALE", "CI_REVIEWED", "MANAGED_DECLARED"];
const iso = (v: unknown): v is string => typeof v === "string" &&
  Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
const sha = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
const id = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
function fail(code: string): never { throw Error("RECOVERY_READINESS_" + code); }
export function classifyRecoveryReadiness(input: { snapshot: RecoveryDrill; evidenceDigest: string;
  reviewerActive: boolean; asOf: string }): RecoveryReadinessRow {
  const s = input.snapshot;
  if (validateRecoveryDrill(s).length || !iso(input.asOf) || input.asOf < s.updatedAt ||
      !sha(input.evidenceDigest) || typeof input.reviewerActive !== "boolean") return fail("SOURCE_INVALID");
  const metrics = measureRecovery(s), timing = assessRecoveryTiming(s);
  const issues = [...timing.issues];
  let status: RecoveryReadinessStatus = "NOT_EXERCISED";
  if (s.state === "ABORTED" || s.state === "RUNNING") status = "INCOMPLETE";
  else if (s.state === "COMPLETED" || s.state === "REVIEWED") {
    if (metrics.rpo.status === "UNKNOWN" || metrics.rto.status === "UNKNOWN") status = "INCOMPLETE";
    else if (metrics.rpo.status === "MISSED" || metrics.rto.status === "MISSED") status = "OBJECTIVE_MISSED";
    else if (!metrics.independentReview || !input.reviewerActive) status = "REVIEW_REQUIRED";
    else if (!timing.completionObservedAt || Date.parse(input.asOf) - Date.parse(timing.completionObservedAt) >
        recoveryFreshnessPolicy[s.objective.tier] * 86400000) status = "STALE";
    else status = s.environment === "CI_SIMULATED" ? "CI_REVIEWED" : "MANAGED_DECLARED";
  }
  if (s.state === "REVIEWED" && !input.reviewerActive) issues.push("REVIEWER_MEMBERSHIP_REVOKED");
  if (s.review?.decision === "REJECT") issues.push("REVIEW_REJECTED");
  if (status === "STALE") issues.push("FRESHNESS_POLICY_EXCEEDED");
  if (metrics.rpo.status === "MISSED") issues.push("RPO_OBJECTIVE_MISSED");
  if (metrics.rto.status === "MISSED") issues.push("RTO_OBJECTIVE_MISSED");
  if (s.environment === "MANAGED") issues.push("MANAGED_RECOVERY_NOT_VERIFIED");
  return { id: s.id, tier: s.objective.tier, environment: s.environment, state: s.state,
    revision: s.revision, updatedAt: s.updatedAt, reviewedAt: s.review?.at ?? null,
    status, metrics, timing, issues, evidenceDigest: input.evidenceDigest, reviewerActive: input.reviewerActive };
}
export function buildRecoveryReadiness(input: { organizationId: string; incidentId: string;
  asOf: string; truncated: boolean; rows: Array<{ snapshot: RecoveryDrill; evidenceDigest: string; reviewerActive: boolean }> }) {
  if (!id(input.organizationId) || !id(input.incidentId) || !iso(input.asOf) ||
      typeof input.truncated !== "boolean" || input.rows.length > 100) return fail("SCOPE_INVALID");
  const ids = new Set<string>();
  const rows = input.rows.map(row => {
    if (row.snapshot.organizationId !== input.organizationId || row.snapshot.incidentId !== input.incidentId ||
        ids.has(row.snapshot.id)) return fail("SCOPE_DENIED");
    ids.add(row.snapshot.id);
    return classifyRecoveryReadiness({ ...row, asOf: input.asOf });
  }).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt) || a.id.localeCompare(b.id));
  const counts = Object.fromEntries(statuses.map(s => [s, rows.filter(row => row.status === s).length])) as
    Record<RecoveryReadinessStatus, number>;
  const matrix = tiers.flatMap(tier => environments.map(environment => {
    const matching = rows.filter(row => row.tier === tier && row.environment === environment);
    const latest = matching[0] ?? null;
    return { tier, environment, attempts: matching.length,
      latestDrillId: latest?.id ?? null, latestStatus: latest?.status ?? "NOT_EXERCISED" as const,
      latestUpdatedAt: latest?.updatedAt ?? null, freshnessDays: recoveryFreshnessPolicy[tier],
      rpo: latest?.metrics.rpo ?? null, rto: latest?.metrics.rto ?? null,
      observedScopeComplete: !input.truncated };
  }));
  // Prefer the newest attempt per tier/environment, not the best historical
  // outcome. A missing or truncated tier cannot be marked ready.
  const ciCoverage = matrix.filter(row => row.environment === "CI_SIMULATED" &&
    row.latestStatus === "CI_REVIEWED").length;
  const base = { schema: "cyberpilot.recovery.readiness.v1" as const,
    organizationId: input.organizationId, incidentId: input.incidentId, asOf: input.asOf,
    truncated: input.truncated, evaluated: rows.length, counts, matrix, rows,
    ciTierCoverage: ciCoverage, ciTierTotal: tiers.length, allCiTiersReviewed: !input.truncated && ciCoverage === tiers.length,
    managedRecoveryVerified: false as const, providerWrites: 0 as const,
    policyVersion: 1 as const, internalReviewOnly: true as const };
  return { ...base, digest: recoveryDigest(base) };
}
export type RecoveryReadiness = ReturnType<typeof buildRecoveryReadiness>;
