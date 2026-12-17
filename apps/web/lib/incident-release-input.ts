import { releaseId, releaseSha, releaseNote, RELEASE_MAX_LIFETIME_MINUTES,
  type ReleaseSelection, type ReleaseCommand } from "./incident-release-domain";

type Obj = Record<string, unknown>;
const fail = (code: string): never => { throw Error("INCIDENT_RELEASE_" + code); };
const bodyLimit = 12000;
function object(v: unknown): Obj {
  if (!v || typeof v !== "object" || Array.isArray(v) ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(v))) return fail("BODY_INVALID");
  return v as Obj;
}
function exact(o: Obj, fields: string[]) {
  if (Object.keys(o).length !== fields.length || fields.some(k => !Object.hasOwn(o, k)))
    fail("BODY_FIELDS_INVALID");
}
export function parseReleaseSelection(v: unknown): ReleaseSelection {
  const o = object(v);
  switch (o.kind) {
    case "DOSSIER_EXPORT":
      exact(o, ["kind", "format"]);
      if (o.format !== "JSON" && o.format !== "CSV" && o.format !== "MARKDOWN") return fail("FORMAT_INVALID");
      return { kind: o.kind, format: o.format };
    case "CUSTODY_REVIEW":
      exact(o, ["kind", "attemptId"]);
      if (!releaseId(o.attemptId)) return fail("SOURCE_INVALID");
      return { kind: o.kind, attemptId: o.attemptId };
    case "RECOVERY_RELEASE":
      exact(o, ["kind", "drillId"]);
      if (!releaseId(o.drillId)) return fail("SOURCE_INVALID");
      return { kind: o.kind, drillId: o.drillId };
    default: return fail("SOURCE_INVALID");
  }
}
export function parseReleaseCommand(v: unknown): ReleaseCommand {
  const o = object(v);
  switch (o.kind) {
    case "APPROVE": case "REJECT":
      exact(o, ["kind", "scopeDigest", "note"]);
      if (!releaseSha(o.scopeDigest) || !releaseNote(o.note)) return fail("COMMAND_INVALID");
      return { kind: o.kind, scopeDigest: o.scopeDigest, note: o.note };
    case "REVOKE":
      exact(o, ["kind", "note"]);
      if (!releaseNote(o.note)) return fail("COMMAND_INVALID");
      return { kind: o.kind, note: o.note };
    case "CONSUME":
      exact(o, ["kind", "scopeDigest"]);
      if (!releaseSha(o.scopeDigest)) return fail("COMMAND_INVALID");
      return { kind: o.kind, scopeDigest: o.scopeDigest };
    default: return fail("COMMAND_INVALID");
  }
}
export type ReleaseInput =
  | { operation: "PREVIEW"; incidentId: string; selection: ReleaseSelection }
  | { operation: "REQUEST"; incidentId: string; releaseId: string; commandId: string;
      scopeDigest: string; selection: ReleaseSelection; reason: string; lifetimeMinutes: number }
  | { operation: "MUTATE"; incidentId: string; releaseId: string; commandId: string;
      expectedRevision: number; command: ReleaseCommand };
export function decodeReleaseInput(v: unknown): ReleaseInput {
  const o = object(v);
  if (!releaseId(o.incidentId)) return fail("SCOPE_INVALID");
  const incidentId = o.incidentId;
  if (o.operation === "PREVIEW") {
    exact(o, ["operation", "incidentId", "selection"]);
    return { operation: "PREVIEW", incidentId, selection: parseReleaseSelection(o.selection) };
  }
  if (!releaseId(o.releaseId) || !releaseId(o.commandId)) return fail("COMMAND_INVALID");
  const common = { incidentId, releaseId: o.releaseId, commandId: o.commandId };
  if (o.operation === "REQUEST") {
    exact(o, ["operation", "incidentId", "releaseId", "commandId", "scopeDigest", "selection", "reason", "lifetimeMinutes"]);
    if (!releaseSha(o.scopeDigest) || !releaseNote(o.reason) || typeof o.lifetimeMinutes !== "number" ||
        !Number.isSafeInteger(o.lifetimeMinutes) || o.lifetimeMinutes < 5 ||
        o.lifetimeMinutes > RELEASE_MAX_LIFETIME_MINUTES) return fail("REQUEST_INVALID");
    return { operation: o.operation, ...common, scopeDigest: o.scopeDigest,
      selection: parseReleaseSelection(o.selection), reason: o.reason, lifetimeMinutes: o.lifetimeMinutes };
  }
  if (o.operation === "MUTATE") {
    exact(o, ["operation", "incidentId", "releaseId", "commandId", "expectedRevision", "command"]);
    if (typeof o.expectedRevision !== "number" || !Number.isSafeInteger(o.expectedRevision) ||
        o.expectedRevision < 1 || o.expectedRevision > 4) return fail("COMMAND_INVALID");
    return { operation: o.operation, ...common, expectedRevision: o.expectedRevision,
      command: parseReleaseCommand(o.command) };
  }
  return fail("OPERATION_INVALID");
}
export async function readReleaseBody(request: Request) {
  if (request.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json")
    return fail("CONTENT_TYPE_INVALID");
  const length = request.headers.get("content-length");
  if (length !== null && (!/^\d+$/.test(length) || Number(length) > bodyLimit)) return fail("BODY_LIMIT");
  const reader = request.body?.getReader();
  if (!reader) return fail("BODY_INVALID");
  let raw = "", size = 0;
  const decoder = new TextDecoder("utf-8", { fatal: true });
  try {
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      size += part.value.byteLength;
      if (size > bodyLimit) { await reader.cancel(); return fail("BODY_LIMIT"); }
      raw += decoder.decode(part.value, { stream: true });
    }
    raw += decoder.decode();
  } catch (error) {
    if (error instanceof Error && error.message === "INCIDENT_RELEASE_BODY_LIMIT") throw error;
    return fail("BODY_INVALID");
  } finally { reader.releaseLock(); }
  let parsed: unknown;
  try { parsed = JSON.parse(raw); } catch { return fail("BODY_INVALID"); }
  return decodeReleaseInput(parsed);
}
