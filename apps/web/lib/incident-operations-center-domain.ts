import { createHash } from "node:crypto";
import {
  coordinationDigest, validateCoordinationEnvelope,
  type CoordinationEnvelope, type CoordinationKind,
} from "./incident-coordination-ledger-domain";
import type { InvestigationReviewPayload } from
  "./incident-persisted-investigation-domain";
import type { CorrelationBoardPayload } from
  "./incident-persisted-correlation-domain";
import type { ShiftHandoffPayload } from
  "./incident-persisted-shift-handoff-domain";
import type { VerificationPayload } from
  "./incident-provider-proof-domain";

/** Read-only command center projection of persisted incident coordination. */
export type OperationsKind = CoordinationKind;
export type OperationsPriority = "P0" | "P1" | "P2" | "P3";
export type OperationsHealth = "BLOCKED" | "ACTION_REQUIRED" |
  "IN_REVIEW" | "TRACKED_INTERNAL" | "UNKNOWN";
export type OperationsWarningCode =
  "NO_REGISTERED_EVIDENCE" | "PENDING_REVIEW" | "SHIFT_UNACCEPTED" |
  "RECEIPT_UNCONFIRMED" | "CORRELATION_UNRESOLVED" |
  "STALE_SOURCE" | "NO_ACTIVE_OWNER" | "UNVERIFIED_PROVIDER_OUTCOME" |
  "SOURCE_CONFLICT" | "RECORD_LIMIT" | "MISSING_RECORD_FAMILY";
export type OperationsWarning = {
  id: string; code: OperationsWarningCode;
  priority: OperationsPriority; kind: OperationsKind | null;
  recordId: string | null; sourceId: string | null;
  description: string; recommendedRole: "OWNER" | "ADMIN" | "AUDITOR";
  requiresHumanReview: true; providerExecutionAllowed: false;
};
export type OperationsWork = {
  id: string; recordId: string; kind: OperationsKind;
  sourceId: string; priority: OperationsPriority;
  state: string; title: string; recommendedRole:
    "OWNER" | "ADMIN" | "AUDITOR";
  assigneeId: string | null; evidenceDebt: number;
  revision: number; updatedAt: string;
  needsReview: boolean; externallyVerified: false;
};
export type OperationsRecord = {
  id: string; kind: OperationsKind; incidentId: string;
  revision: number; sourceDigest: string; updatedAt: string;
  state: string; workCount: number; reviewCount: number;
  blockedCount: number; completedInternally: number;
  evidenceCount: number; externallyVerified: false;
};
export type OperationsSourceInput = {
  incidentId: string; organizationId: string;
  incidentRevision: number; incidentDigest: string;
  recordedAt: string; records: CoordinationEnvelope<unknown>[];
  inventoryComplete: boolean;
};
export type OperationsPolicy = {
  schema: "cyberpilot.incident.operations.policy.v1";
  maxRecords: number; maxWork: number; maxWarnings: number;
  maxOutstandingMinutes: number;
  includedKinds: OperationsKind[];
  requireCompleteInventory: boolean;
  preventProviderClaimPromotion: true;
  requireExplicitIncident: true;
};
export type OperationsSummary = {
  totalRecords: number; totalWork: number; incompleteWork: number;
  dueReview: number; blocked: number; internalCompleted: number;
  missingEvidence: number; unverifiedProviderClaims: number;
  activeOwners: number; unassignedWork: number;
  recordsByKind: Record<OperationsKind, number>;
  workByPriority: Record<OperationsPriority, number>;
  latestActivityAt: string | null;
  oldestOutstandingAt: string | null;
};
export type OperationsCommandCenter = {
  schema: "cyberpilot.incident.operations.center.v1";
  organizationId: string; incidentId: string;
  incidentRevision: number; incidentDigest: string;
  generatedAt: string; policyDigest: string;
  inventoryComplete: boolean;
  health: OperationsHealth; summary: OperationsSummary;
  records: OperationsRecord[]; work: OperationsWork[];
  warnings: OperationsWarning[];
  workTruncated: boolean; warningsTruncated: boolean;
  sourceLimitations: string[];
  digest: string; providerWrites: 0;
  independentProviderVerification: false;
  canAuthorizeRemediation: false;
};
export type OperationsDelta = {
  schema: "cyberpilot.incident.operations.delta.v1";
  organizationId: string; incidentId: string;
  priorDigest: string; currentDigest: string;
  newWork: OperationsWork[]; noLongerVisible: OperationsWork[];
  changedWork: Array<{
    id: string; before: string; after: string;
    previousEvidenceDebt: number; nextEvidenceDebt: number;
  }>;
  newlyRaisedWarnings: OperationsWarning[];
  removedWarnings: OperationsWarning[];
  sourceRevisionsChanged: boolean;
  absenceNotEvidenceOfResolution: true;
  providerOutcomesConfirmed: false;
};
const kinds: OperationsKind[] = [
  "INVESTIGATION", "CORRELATION", "SHIFT", "VERIFICATION",
];
const priorities: OperationsPriority[] = ["P0", "P1", "P2", "P3"];
const id = (x: unknown): x is string => typeof x === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(x);
const sha = (x: unknown): x is string => typeof x === "string" &&
  /^[0-9a-f]{64}$/.test(x);
const iso = (x: unknown): x is string => typeof x === "string" &&
  Number.isFinite(Date.parse(x)) && new Date(x).toISOString() === x;
const fail = (code: string): never => { throw Error(code); };
function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    const r = value as Record<string, unknown>;
    return Object.fromEntries(Object.keys(r).sort()
      .filter(k => r[k] !== undefined)
      .map(k => [k, canonical(r[k])]));
  }
  return value;
}
export function operationsDigest(value: unknown) {
  return createHash("sha256")
    .update(JSON.stringify(canonical(value))).digest("hex");
}
export function defaultOperationsPolicy(): OperationsPolicy {
  return {
    schema: "cyberpilot.incident.operations.policy.v1",
    maxRecords: 200, maxWork: 1000, maxWarnings: 500,
    maxOutstandingMinutes: 2880,
    includedKinds: [...kinds],
    requireCompleteInventory: false,
    preventProviderClaimPromotion: true,
    requireExplicitIncident: true,
  };
}
export function validateOperationsPolicy(policy: OperationsPolicy) {
  const problems: string[] = [];
  if (!policy || policy.schema !==
      "cyberpilot.incident.operations.policy.v1")
    problems.push("OPERATIONS_POLICY_SCHEMA_INVALID");
  if (![policy?.maxRecords, policy?.maxWork,
      policy?.maxWarnings, policy?.maxOutstandingMinutes]
    .every(v => Number.isSafeInteger(v) && v >= 1 && v <= 10000))
    problems.push("OPERATIONS_POLICY_BOUNDS_INVALID");
  if (!Array.isArray(policy?.includedKinds) ||
      policy.includedKinds.length < 1 ||
      new Set(policy.includedKinds).size !== policy.includedKinds.length ||
      policy.includedKinds.some(k => !kinds.includes(k)))
    problems.push("OPERATIONS_POLICY_KINDS_INVALID");
  if (policy?.preventProviderClaimPromotion !== true ||
      policy?.requireExplicitIncident !== true)
    problems.push("OPERATIONS_POLICY_UNSAFE");
  if (typeof policy?.requireCompleteInventory !== "boolean")
    problems.push("OPERATIONS_POLICY_COVERAGE_INVALID");
  return problems;
}
function workItem(args: {
  id: string; sourceId: string; record: CoordinationEnvelope<unknown>;
  priority: OperationsPriority; state: string; title: string;
  role: "OWNER" | "ADMIN" | "AUDITOR"; assignee: string | null;
  debt: number; review: boolean;
}): OperationsWork {
  return {
    id: args.record.id + "/" + args.sourceId,
    recordId: args.record.id, kind: args.record.kind,
    sourceId: args.sourceId, priority: args.priority,
    state: args.state, title: args.title,
    recommendedRole: args.role, assigneeId: args.assignee,
    evidenceDebt: args.debt, revision: args.record.revision,
    updatedAt: args.record.updatedAt,
    needsReview: args.review, externallyVerified: false,
  };
}
function digestId(prefix: string, source: unknown) {
  return prefix + "-" + operationsDigest(source).slice(0, 32);
}
function priorityFrom(
  priority: string | null | undefined,
): OperationsPriority {
  if (priority === "P0" || priority === "CRITICAL") return "P0";
  if (priority === "P1" || priority === "HIGH") return "P1";
  if (priority === "P2" || priority === "MEDIUM") return "P2";
  return "P3";
}
function workForInvestigation(
  record: CoordinationEnvelope<unknown>,
): OperationsWork[] {
  const payload = record.payload as InvestigationReviewPayload;
  if (payload?.schema !== "cyberpilot.incident.investigation.work.v1" ||
      !Array.isArray(payload.work) || !Array.isArray(payload.evidence))
    fail("OPERATIONS_INVESTIGATION_PAYLOAD_INVALID");
  return payload.work.map(item => workItem({
    record, id: item.id, sourceId: item.id,
    priority: priorityFrom(item.priority), state: item.status,
    title: "Investigación " + item.sourceTaskId,
    role: item.assignedRole, assignee: item.assignedUserId,
    debt: item.evidenceRequestIds.filter(requestId =>
      !payload.evidence.some(e =>
        e.requestId === requestId &&
        item.attachedEvidenceIds.includes(e.id))).length,
    review: ["READY_FOR_REVIEW", "RETURNED",
      "WAITING_EVIDENCE"].includes(item.status),
  }));
}
function workForCorrelation(
  record: CoordinationEnvelope<unknown>,
): OperationsWork[] {
  const payload = record.payload as CorrelationBoardPayload;
  if (payload?.schema !== "cyberpilot.incident.correlation.review-board.v1" ||
      !Array.isArray(payload.hypotheses) ||
      !Array.isArray(payload.evidence))
    fail("OPERATIONS_CORRELATION_PAYLOAD_INVALID");
  return payload.hypotheses.map(h => workItem({
    record, id: h.id, sourceId: h.id,
    priority: priorityFrom(h.priority), state: h.state,
    title: "Hipótesis interna " + h.kind,
    role: h.ownerRole, assignee: h.assignedUserId,
    debt: h.attachedEvidenceIds.length === 0 ? 1 : 0,
    review: ["READY_FOR_REVIEW", "EVIDENCE_REQUIRED",
      "INCONCLUSIVE"].includes(h.state),
  }));
}
function workForShift(
  record: CoordinationEnvelope<unknown>,
): OperationsWork[] {
  const payload = record.payload as ShiftHandoffPayload;
  if (payload?.schema !== "cyberpilot.incident.shift.handoff.v1" ||
      !Array.isArray(payload.workItems))
    fail("OPERATIONS_SHIFT_PAYLOAD_INVALID");
  return payload.workItems.map(w => workItem({
    record, id: w.id, sourceId: w.id,
    priority: priorityFrom(w.priority),
    state: payload.status,
    title: "Relevo pendiente " + w.category,
    role: w.assignedRole,
    assignee: payload.status === "ACCEPTED_INTERNAL" ?
      payload.incomingUserId : null,
    debt: payload.acknowledgedWorkIds.includes(w.id) ? 0 : 1,
    review: payload.status !== "ACCEPTED_INTERNAL" &&
      payload.status !== "CLOSED_INTERNAL",
  }));
}
function workForProof(
  record: CoordinationEnvelope<unknown>,
): OperationsWork[] {
  const payload = record.payload as VerificationPayload;
  if (payload?.schema !== "cyberpilot.incident.proof.register.v1" ||
      !Array.isArray(payload.claims) ||
      !Array.isArray(payload.evidence))
    fail("OPERATIONS_PROOF_PAYLOAD_INVALID");
  return payload.claims.map(claim => workItem({
    record, id: claim.id, sourceId: claim.id,
    priority: priorityFrom(claim.risk), state: claim.status,
    title: "Verificar acción declarada " + claim.kind,
    role: "AUDITOR", assignee: null,
    debt: claim.evidenceIds.length ? 0 : 1,
    review: ["REVIEW_REQUIRED", "EVIDENCE_REQUESTED",
      "EVIDENCE_SUBMITTED"].includes(claim.status),
  }));
}
function extractWork(
  record: CoordinationEnvelope<unknown>,
): OperationsWork[] {
  switch (record.kind) {
    case "INVESTIGATION": return workForInvestigation(record);
    case "CORRELATION": return workForCorrelation(record);
    case "SHIFT": return workForShift(record);
    case "VERIFICATION": return workForProof(record);
    default: return fail("OPERATIONS_KIND_UNKNOWN");
  }
}
function warning(args: {
  code: OperationsWarningCode; kind: OperationsKind | null;
  recordId: string | null; sourceId: string | null;
  priority: OperationsPriority; description: string;
  role: "OWNER" | "ADMIN" | "AUDITOR";
}): OperationsWarning {
  return {
    id: digestId("warning", args),
    code: args.code, kind: args.kind, recordId: args.recordId,
    sourceId: args.sourceId, priority: args.priority,
    description: args.description, recommendedRole: args.role,
    requiresHumanReview: true, providerExecutionAllowed: false,
  };
}
function workWarnings(work: OperationsWork[]): OperationsWarning[] {
  const out: OperationsWarning[] = [];
  for (const item of work) {
    if (item.evidenceDebt) {
      out.push(warning({
        code: "NO_REGISTERED_EVIDENCE", kind: item.kind,
        recordId: item.recordId, sourceId: item.sourceId,
        priority: item.priority, role: item.recommendedRole,
        description: "Evidence required before internal closure",
      }));
    }
    if (item.needsReview) {
      out.push(warning({
        code: "PENDING_REVIEW", kind: item.kind,
        recordId: item.recordId, sourceId: item.sourceId,
        priority: item.priority, role: item.recommendedRole,
        description: "Pending independent human review",
      }));
    }
    if (item.assigneeId === null && item.state !==
        "REVIEWED_INTERNAL" && item.kind !== "VERIFICATION") {
      out.push(warning({
        code: "NO_ACTIVE_OWNER", kind: item.kind,
        recordId: item.recordId, sourceId: item.sourceId,
        priority: item.priority, role: "OWNER",
        description: "No confirmed assignee in internal record",
      }));
    }
    if (item.kind === "CORRELATION" &&
        !["REJECTED_INTERNAL", "SUPPORTED_INTERNAL"].includes(item.state)) {
      out.push(warning({
        code: "CORRELATION_UNRESOLVED", kind: item.kind,
        recordId: item.recordId, sourceId: item.sourceId,
        priority: item.priority, role: "AUDITOR",
        description: "Candidate relationship is not established",
      }));
    }
    if (item.kind === "VERIFICATION" &&
        item.state !== "RECEIPT_REVIEWED_INTERNAL") {
      out.push(warning({
        code: "RECEIPT_UNCONFIRMED", kind: item.kind,
        recordId: item.recordId, sourceId: item.sourceId,
        priority: item.priority, role: "AUDITOR",
        description: "Independent provider receipt has not been reviewed",
      }));
    }
    if (item.kind === "SHIFT" &&
        item.state !== "ACCEPTED_INTERNAL" &&
        item.state !== "CLOSED_INTERNAL") {
      out.push(warning({
        code: "SHIFT_UNACCEPTED", kind: item.kind,
        recordId: item.recordId, sourceId: item.sourceId,
        priority: item.priority, role: "OWNER",
        description: "Internal handoff not yet accepted",
      }));
    }
  }
  return out;
}
function aggregate(
  records: OperationsRecord[], work: OperationsWork[],
): OperationsSummary {
  const completed = (w: OperationsWork) => [
    "REVIEWED_INTERNAL", "ACCEPTED_INTERNAL", "CLOSED_INTERNAL",
    "SUPPORTED_INTERNAL", "REJECTED_INTERNAL", "VERIFIED_INTERNAL",
    "RECEIPT_REVIEWED_INTERNAL",
  ].includes(w.state);
  const incomplete = work.filter(w => !completed(w));
  const latest = records.map(r => r.updatedAt).sort().at(-1) ?? null;
  const oldest = incomplete.map(w => w.updatedAt).sort()[0] ?? null;
  const owners = new Set(work.filter(w => w.assigneeId)
    .map(w => w.assigneeId!));
  return {
    totalRecords: records.length, totalWork: work.length,
    incompleteWork: incomplete.length,
    dueReview: work.filter(w => w.needsReview).length,
    blocked: work.filter(w => w.evidenceDebt > 0).length,
    internalCompleted: work.filter(completed).length,
    missingEvidence: work.reduce((sum, w) => sum + w.evidenceDebt, 0),
    unverifiedProviderClaims: work.filter(w =>
      w.kind === "VERIFICATION" &&
      w.state !== "RECEIPT_REVIEWED_INTERNAL").length,
    activeOwners: owners.size,
    unassignedWork: incomplete.filter(w => !w.assigneeId).length,
    recordsByKind: Object.fromEntries(kinds.map(k =>
      [k, records.filter(r => r.kind === k).length])) as
      Record<OperationsKind, number>,
    workByPriority: Object.fromEntries(priorities.map(p =>
      [p, work.filter(w => w.priority === p).length])) as
      Record<OperationsPriority, number>,
    latestActivityAt: latest, oldestOutstandingAt: oldest,
  };
}
export function validateOperationsInput(
  args: OperationsSourceInput, policy: OperationsPolicy,
) {
  if (!args || !id(args.organizationId) || !id(args.incidentId) ||
      !Number.isSafeInteger(args.incidentRevision) ||
      args.incidentRevision < 1 ||
      !sha(args.incidentDigest) || !iso(args.recordedAt) ||
      typeof args.inventoryComplete !== "boolean")
    fail("OPERATIONS_CONTEXT_INVALID");
  if (validateOperationsPolicy(policy).length)
    fail("OPERATIONS_POLICY_INVALID");
  if (!Array.isArray(args.records) ||
      args.records.length > policy.maxRecords)
    fail("OPERATIONS_INVENTORY_BOUNDS");
  if (args.records.some(r => !r ||
      r.organizationId !== args.organizationId ||
      r.incidentId !== args.incidentId))
    fail("OPERATIONS_CROSS_TENANT_OR_INCIDENT");
  if (policy.requireCompleteInventory && !args.inventoryComplete)
    fail("OPERATIONS_INVENTORY_INCOMPLETE");
  const seen = new Set<string>();
  for (const r of args.records) {
    if (validateCoordinationEnvelope(r).length ||
        !policy.includedKinds.includes(r.kind) ||
        seen.has(r.id))
      fail("OPERATIONS_RECORD_INVALID");
    seen.add(r.id);
  }
}
export function buildOperationsCommandCenter(
  args: OperationsSourceInput,
  policy: OperationsPolicy = defaultOperationsPolicy(),
): OperationsCommandCenter {
  validateOperationsInput(args, policy);
  const allWork = args.records.flatMap(extractWork);
  const work = [...allWork].sort((a, b) =>
    priorities.indexOf(a.priority) -
      priorities.indexOf(b.priority) ||
    a.updatedAt.localeCompare(b.updatedAt) ||
    a.id.localeCompare(b.id));
  const allWarnings = workWarnings(work);
  if (args.records.length > 0 &&
      !args.records.some(r => r.kind === "INVESTIGATION")) {
    allWarnings.push(warning({
      code: "MISSING_RECORD_FAMILY", kind: "INVESTIGATION",
      recordId: null, sourceId: null, priority: "P2",
      description: "No persisted investigation registered",
      role: "OWNER",
    }));
  }
  if (!args.inventoryComplete) {
    allWarnings.push(warning({
      code: "RECORD_LIMIT", kind: null, recordId: null,
      sourceId: null, priority: "P1",
      description: "Persisted coordination inventory is incomplete",
      role: "AUDITOR",
    }));
  }
  const records: OperationsRecord[] = args.records.map(r => {
    const own = work.filter(x => x.recordId === r.id);
    return {
      id: r.id, kind: r.kind, incidentId: r.incidentId,
      revision: r.revision, sourceDigest: r.sourceDigest,
      updatedAt: r.updatedAt, state: r.state,
      workCount: own.length,
      reviewCount: own.filter(x => x.needsReview).length,
      blockedCount: own.filter(x => x.evidenceDebt > 0).length,
      completedInternally: own.filter(x =>
        !x.needsReview && x.evidenceDebt === 0).length,
      evidenceCount: own.length -
        own.filter(x => x.evidenceDebt > 0).length,
      externallyVerified: false as const,
    };
  }).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt) ||
    a.id.localeCompare(b.id));
  const summary = aggregate(records, work);
  const allWarningsSorted = allWarnings.sort((a, b) =>
    priorities.indexOf(a.priority) -
      priorities.indexOf(b.priority) || a.id.localeCompare(b.id));
  const health: OperationsHealth =
    allWarnings.some(w => w.priority === "P0") ? "BLOCKED" :
    summary.dueReview > 0 ? "ACTION_REQUIRED" :
    summary.incompleteWork > 0 ? "IN_REVIEW" :
    summary.totalWork ? "TRACKED_INTERNAL" : "UNKNOWN";
  const base = {
    schema: "cyberpilot.incident.operations.center.v1" as const,
    organizationId: args.organizationId, incidentId: args.incidentId,
    incidentRevision: args.incidentRevision,
    incidentDigest: args.incidentDigest,
    generatedAt: args.recordedAt, policyDigest: operationsDigest(policy),
    inventoryComplete: args.inventoryComplete,
    health, summary, records,
    work: work.slice(0, policy.maxWork),
    warnings: allWarningsSorted.slice(0, policy.maxWarnings),
    workTruncated: work.length > policy.maxWork,
    warningsTruncated: allWarningsSorted.length > policy.maxWarnings,
    sourceLimitations: [
      "All statuses refer to internal persisted coordination records",
      "No external remediation is performed by this projection",
      "Provider receipt review is not direct provider API verification",
      "Missing data and missing records never establish incident closure",
      ...(args.inventoryComplete ? [] :
        ["Source inventory bounded; unknown records may exist"]),
      ...(work.length > policy.maxWork ?
        ["Work list truncated; summary counts include full inventory"] : []),
    ],
    providerWrites: 0 as const,
    independentProviderVerification: false as const,
    canAuthorizeRemediation: false as const,
  };
  return { ...base, digest: operationsDigest(base) };
}
export function verifyOperationsCommandCenter(
  center: OperationsCommandCenter,
): string[] {
  const errors: string[] = [];
  if (!center || center.schema !==
      "cyberpilot.incident.operations.center.v1" ||
      !id(center.organizationId) || !id(center.incidentId) ||
      !iso(center.generatedAt))
    errors.push("OPERATIONS_CENTER_HEADER_INVALID");
  if (!sha(center?.digest) ||
      center.digest !== operationsDigest({
        ...center, digest: undefined,
      })) errors.push("OPERATIONS_CENTER_DIGEST_INVALID");
  if (center?.providerWrites !== 0 ||
      center?.independentProviderVerification !== false ||
      center?.canAuthorizeRemediation !== false)
    errors.push("OPERATIONS_PROVIDER_ASSERTION_FORGED");
  if (!Array.isArray(center?.records) ||
      !Array.isArray(center?.work) ||
      !Array.isArray(center?.warnings))
    errors.push("OPERATIONS_CENTER_ARRAYS_INVALID");
  else {
    if (center.work.some(w => w.externallyVerified !== false))
      errors.push("OPERATIONS_WORK_EXTERNAL_CLAIM");
    if (center.warnings.some(w =>
      w.providerExecutionAllowed !== false ||
      w.requiresHumanReview !== true))
      errors.push("OPERATIONS_WARNING_UNSAFE");
    if (new Set(center.records.map(r => r.id)).size !==
        center.records.length)
      errors.push("OPERATIONS_RECORD_DUPLICATE");
  }
  return [...new Set(errors)];
}
export function compareOperationsCenters(
  prior: OperationsCommandCenter,
  current: OperationsCommandCenter,
): OperationsDelta {
  if (verifyOperationsCommandCenter(prior).length ||
      verifyOperationsCommandCenter(current).length)
    fail("OPERATIONS_DIFF_REPORT_INVALID");
  if (prior.organizationId !== current.organizationId ||
      prior.incidentId !== current.incidentId)
    fail("OPERATIONS_DIFF_SCOPE_INVALID");
  const oldWork = new Map(prior.work.map(w => [w.id, w]));
  const newWork = new Map(current.work.map(w => [w.id, w]));
  const oldWarn = new Set(prior.warnings.map(w => w.id));
  const newWarn = new Set(current.warnings.map(w => w.id));
  return {
    schema: "cyberpilot.incident.operations.delta.v1",
    organizationId: prior.organizationId, incidentId: prior.incidentId,
    priorDigest: prior.digest, currentDigest: current.digest,
    newWork: current.work.filter(w => !oldWork.has(w.id)),
    noLongerVisible: prior.work.filter(w => !newWork.has(w.id)),
    changedWork: current.work.filter(w => oldWork.has(w.id) &&
      (w.state !== oldWork.get(w.id)!.state ||
       w.evidenceDebt !== oldWork.get(w.id)!.evidenceDebt))
      .map(w => ({
        id: w.id, before: oldWork.get(w.id)!.state,
        after: w.state,
        previousEvidenceDebt: oldWork.get(w.id)!.evidenceDebt,
        nextEvidenceDebt: w.evidenceDebt,
      })),
    newlyRaisedWarnings: current.warnings.filter(w => !oldWarn.has(w.id)),
    removedWarnings: prior.warnings.filter(w => !newWarn.has(w.id)),
    sourceRevisionsChanged: prior.incidentRevision !==
      current.incidentRevision || prior.incidentDigest !==
      current.incidentDigest,
    absenceNotEvidenceOfResolution: true,
    providerOutcomesConfirmed: false,
  };
}
export function operationsWorkQueue(
  center: OperationsCommandCenter,
  filters: {
    priority?: OperationsPriority[];
    kind?: OperationsKind[];
    assigned?: boolean; onlyReview?: boolean;
    includeCompleted?: boolean; limit?: number;
  } = {},
) {
  if (verifyOperationsCommandCenter(center).length)
    fail("OPERATIONS_QUEUE_INVALID");
  const keys = [
    "priority", "kind", "assigned", "onlyReview", "includeCompleted", "limit",
  ];
  if (Object.keys(filters).some(k => !keys.includes(k)))
    fail("OPERATIONS_FILTER_UNKNOWN");
  if (filters.priority?.some(p => !priorities.includes(p)) ||
      filters.kind?.some(k => !kinds.includes(k)) ||
      filters.limit !== undefined &&
      (!Number.isSafeInteger(filters.limit) ||
       filters.limit < 1 || filters.limit > 1000))
    fail("OPERATIONS_FILTER_INVALID");
  return center.work.filter(w =>
    (!filters.priority || filters.priority.includes(w.priority)) &&
    (!filters.kind || filters.kind.includes(w.kind)) &&
    (filters.assigned === undefined ||
      !!w.assigneeId === filters.assigned) &&
    (!filters.onlyReview || w.needsReview) &&
    (filters.includeCompleted ||
      !["REVIEWED_INTERNAL", "ACCEPTED_INTERNAL",
        "VERIFIED_INTERNAL", "RECEIPT_REVIEWED_INTERNAL"].includes(w.state)))
    .slice(0, filters.limit ?? 100);
}
export function operationsRoleLoad(
  center: OperationsCommandCenter,
) {
  if (verifyOperationsCommandCenter(center).length)
    fail("OPERATIONS_ROLE_LOAD_INVALID");
  const roles = ["OWNER", "ADMIN", "AUDITOR"] as const;
  return roles.map(role => {
    const own = center.work.filter(w => w.recommendedRole === role);
    return {
      role, total: own.length,
      urgent: own.filter(w => ["P0", "P1"].includes(w.priority)).length,
      unassigned: own.filter(w => w.assigneeId === null).length,
      review: own.filter(w => w.needsReview).length,
      evidenceDebt: own.reduce((n, w) => n + w.evidenceDebt, 0),
      confirmedOwnerCount: new Set(own.filter(w => w.assigneeId)
        .map(w => w.assigneeId!)).size,
    };
  });
}
function csv(value: string) {
  const v = /^\s*[=+@-]/.test(value) ? "'" + value : value;
  return '"' + v.replace(/"/g, '""') + '"';
}
export function exportOperationsCSV(center: OperationsCommandCenter) {
  if (verifyOperationsCommandCenter(center).length)
    fail("OPERATIONS_CSV_INVALID");
  const head = [
    "workId", "recordId", "kind", "priority", "state",
    "assignedRole", "assignedUser", "evidenceDebt", "needsReview",
    "externalAction",
  ];
  return [head.join(","), ...center.work.map(w => [
    w.id, w.recordId, w.kind, w.priority, w.state,
    w.recommendedRole, w.assigneeId ?? "",
    String(w.evidenceDebt), String(w.needsReview), "false",
  ].map(csv).join(","))].join("\r\n") + "\r\n";
}
export function operationsActivityFeed(center: OperationsCommandCenter) {
  if (verifyOperationsCommandCenter(center).length)
    fail("OPERATIONS_ACTIVITY_INVALID");
  return center.records.map(record => ({
    recordId: record.id, kind: record.kind,
    at: record.updatedAt, revision: record.revision,
    state: record.state, modifiedInternally: true,
    providerOutcomeEstablished: false,
  })).sort((a, b) => b.at.localeCompare(a.at) ||
    a.recordId.localeCompare(b.recordId));
}
