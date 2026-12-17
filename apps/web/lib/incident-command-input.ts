import { INCIDENT_TYPES, type IncidentType, type IncidentCommand } from "./incident-playbook-catalog";
import type { IncidentEvidence, IncidentApproval, IncidentMutation } from "./incident-case-domain";

type ObjectInput = Record<string, unknown>;
type Update = Omit<IncidentMutation, "organizationId" | "actorUserId" | "role" | "at">;
export type IncidentCommandInput =
  | { operation: "CREATE"; input: { type: IncidentType; title: string; subjectReference: string;
      ownerUserId: string | null; relatedDecisionCaseId: string | null } }
  | { operation: "UPDATE"; input: Update };

export class IncidentInputError extends Error {
  readonly code: string;
  constructor(code: string) { super(code); this.code = code; }
}
function fail(code: string): never { throw new IncidentInputError(code); }
const id = (v: unknown): v is string => typeof v === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
const stepId = (v: unknown): v is string => typeof v === "string" && /^[a-z][a-z0-9-]{1,79}$/.test(v);
const text = (v: unknown, max: number): v is string => typeof v === "string" &&
  v.trim().length > 0 && v.length <= max && !/[\u0000-\u001f\u007f]/.test(v);
const iso = (v: unknown): v is string => typeof v === "string" &&
  Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
const digest = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
function object(v: unknown): ObjectInput {
  if (v === null || typeof v !== "object" || Array.isArray(v) ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(v)))
    return fail("INCIDENT_COMMAND_INVALID");
  return v as ObjectInput;
}
function exact(o: ObjectInput, required: readonly string[], optional: readonly string[] = []) {
  if (required.some(k => !Object.hasOwn(o, k)) ||
      Object.keys(o).some(k => !required.includes(k) && !optional.includes(k)))
    fail("INCIDENT_UNKNOWN_OR_MISSING_FIELD");
}
const rules: Record<IncidentCommand, { required: readonly string[]; optional: readonly string[] }> = {
  START_TRIAGE: { required: [], optional: ["reason"] },
  START_CONTAINMENT: { required: [], optional: ["reason"] },
  START_RECOVERY: { required: [], optional: ["reason"] },
  REQUEST_REVIEW: { required: ["reason"], optional: [] },
  CLOSE: { required: ["reason"], optional: [] },
  REOPEN: { required: ["reason"], optional: [] },
  ASSIGN: { required: ["ownerUserId"], optional: ["reason"] },
  COMMENT: { required: ["reason"], optional: [] },
  STEP_START: { required: ["stepId"], optional: ["reason"] },
  STEP_BLOCK: { required: ["stepId", "reason"], optional: [] },
  STEP_REPORT: { required: ["stepId"], optional: ["reason"] },
  STEP_VERIFY: { required: ["stepId"], optional: ["reason"] },
  STEP_RESET: { required: ["stepId", "reason"], optional: [] },
  ATTACH_EVIDENCE: { required: ["stepId", "evidence"], optional: [] },
  RECORD_APPROVAL: { required: ["stepId", "approval"], optional: [] },
};
function evidence(v: unknown, expectedStepId: string): IncidentEvidence {
  const o = object(v);
  exact(o, ["id", "stepId", "source", "sourceReference", "observedAt", "recordedAt",
    "verdict", "summary", "independent", "providerOperation"]);
  if (!id(o.id) || o.stepId !== expectedStepId || !text(o.source, 100) ||
      !text(o.sourceReference, 300) || !text(o.summary, 1000) ||
      (o.observedAt !== null && !iso(o.observedAt)) || !iso(o.recordedAt) ||
      typeof o.verdict !== "string" ||
      !["OBSERVED", "DECLARED", "UNKNOWN", "ERROR"].includes(o.verdict) || o.independent !== false || o.providerOperation !== false)
    return fail("INCIDENT_CLIENT_EVIDENCE_INVALID");
  return { id: o.id, stepId: expectedStepId, source: o.source, sourceReference: o.sourceReference,
    observedAt: o.observedAt, recordedAt: o.recordedAt, summary: o.summary,
    verdict: o.verdict as IncidentEvidence["verdict"], independent: false, providerOperation: false };
}
function approval(v: unknown, expectedStepId: string): IncidentApproval {
  const o = object(v);
  exact(o, ["stepId", "approvedById", "approvedAt", "expiresAt", "reason", "scopeDigest", "forExecution"]);
  if (o.stepId !== expectedStepId || !id(o.approvedById) || !iso(o.approvedAt) ||
      !iso(o.expiresAt) || o.expiresAt <= o.approvedAt || !text(o.reason, 2000) ||
      !digest(o.scopeDigest) || o.forExecution !== false)
    return fail("INCIDENT_CLIENT_APPROVAL_INVALID");
  return { stepId: expectedStepId, approvedById: o.approvedById, approvedAt: o.approvedAt,
    expiresAt: o.expiresAt, reason: o.reason, scopeDigest: o.scopeDigest, forExecution: false };
}
export function decodeIncidentCommand(value: unknown): IncidentCommandInput {
  const o = object(value);
  if (o.operation === "CREATE") {
    exact(o, ["operation", "type", "title", "subjectReference", "ownerUserId", "relatedDecisionCaseId"]);
    if (typeof o.type !== "string" || !INCIDENT_TYPES.includes(o.type as IncidentType) ||
        !text(o.title, 180) || !text(o.subjectReference, 220) ||
        (o.ownerUserId !== null && !id(o.ownerUserId)) ||
        (o.relatedDecisionCaseId !== null && !id(o.relatedDecisionCaseId)))
      return fail("INCIDENT_CREATE_INPUT_INVALID");
    return { operation: "CREATE", input: { type: o.type as IncidentType, title: o.title,
      subjectReference: o.subjectReference, ownerUserId: o.ownerUserId,
      relatedDecisionCaseId: o.relatedDecisionCaseId } };
  }
  if (o.operation !== "UPDATE" || typeof o.kind !== "string" ||
      !Object.hasOwn(rules, o.kind) || !id(o.incidentId) ||
      typeof o.expectedRevision !== "number" || !Number.isSafeInteger(o.expectedRevision) ||
      o.expectedRevision < 1)
    return fail("INCIDENT_UPDATE_INPUT_INVALID");
  const kind = o.kind as IncidentCommand;
  const rule = rules[kind];
  exact(o, ["operation", "kind", "incidentId", "expectedRevision", ...rule.required], rule.optional);
  const input: Update = { kind, incidentId: o.incidentId, expectedRevision: o.expectedRevision };
  if (Object.hasOwn(o, "stepId")) {
    if (!stepId(o.stepId)) return fail("INCIDENT_STEP_ID_INVALID");
    input.stepId = o.stepId;
  }
  if (Object.hasOwn(o, "reason")) {
    if (!text(o.reason, 4000)) return fail("INCIDENT_REASON_INVALID");
    input.reason = o.reason;
  }
  if (Object.hasOwn(o, "ownerUserId")) {
    if (o.ownerUserId !== null && !id(o.ownerUserId)) return fail("INCIDENT_OWNER_INVALID");
    input.ownerUserId = o.ownerUserId;
  }
  if (kind === "ATTACH_EVIDENCE") input.evidence = evidence(o.evidence, input.stepId!);
  if (kind === "RECORD_APPROVAL") input.approval = approval(o.approval, input.stepId!);
  return { operation: "UPDATE", input };
}

export const INCIDENT_BODY_LIMIT = 16000;
/** Count actual UTF-8 bytes, including chunked requests; never buffer an unlimited body. */
export async function readIncidentCommandBody(body: ReadableStream<Uint8Array> | null): Promise<IncidentCommandInput> {
  if (!body) return fail("INCIDENT_INVALID_JSON");
  const reader = body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let raw = "", size = 0;
  try {
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      size += part.value.byteLength;
      if (size > INCIDENT_BODY_LIMIT) {
        await reader.cancel();
        return fail("INCIDENT_BODY_TOO_LARGE");
      }
      raw += decoder.decode(part.value, { stream: true });
    }
    raw += decoder.decode();
  } catch (error) {
    if (error instanceof IncidentInputError) throw error;
    return fail("INCIDENT_INVALID_JSON");
  } finally { reader.releaseLock(); }
  let parsed: unknown;
  try { parsed = JSON.parse(raw); } catch { return fail("INCIDENT_INVALID_JSON"); }
  return decodeIncidentCommand(parsed);
}
