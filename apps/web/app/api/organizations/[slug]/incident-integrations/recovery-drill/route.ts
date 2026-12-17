import { NextRequest, NextResponse } from "next/server";
import { requireOrganizationAccess } from "../../../../../../lib/organizations";
import {
  createPersistedRecoveryDrill, mutatePersistedRecoveryDrill,
  readPersistedRecoveryDrill, listPersistedRecoveryDrills,
} from "../../../../../../lib/incident-recovery-drill-service";
import type {
  RecoveryAction, RecoveryObjective, RecoveryEnvironment,
} from "../../../../../../lib/incident-recovery-drill-domain";

type Context = { params: Promise<{ slug: string }> };
const headers = { "Cache-Control": "private, no-store",
  "X-Content-Type-Options": "nosniff" };
const id = (v: unknown): v is string => typeof v === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
function fail(code: string): never { throw Error(code); }
function errorResponse(e: unknown) {
  const code = e instanceof Error && /^(RECOVERY_|INCIDENT_ACCESS_)[A-Z_]+$/.test(e.message)
    ? e.message : "RECOVERY_UNAVAILABLE";
  const status = /DENIED/.test(code) ? 403 : /NOT_FOUND/.test(code) ? 404 :
    /CONFLICT/.test(code) ? 409 : /CORRUPT|UNAVAILABLE/.test(code) ? 503 : 400;
  return NextResponse.json({ code }, { status, headers });
}
async function actor(context: Context) {
  const { membership, session } = await requireOrganizationAccess((await context.params).slug);
  return { organizationId: membership.organization.id, userId: session.user.id,
    role: membership.role };
}
function query(req: NextRequest) {
  const q = req.nextUrl.searchParams;
  for (const key of q.keys()) {
    if (!["incidentId", "drillId"].includes(key) || q.getAll(key).length !== 1)
      fail("RECOVERY_QUERY_INVALID");
  }
  const incidentId = q.get("incidentId"), drillId = q.get("drillId");
  if (!id(incidentId) || !id(drillId)) return fail("RECOVERY_QUERY_INVALID");
  return { incidentId, drillId };
}
async function body(req: NextRequest): Promise<Record<string, unknown>> {
  if (req.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json")
    fail("RECOVERY_CONTENT_TYPE_INVALID");
  const reader = req.body?.getReader();
  if (!reader) return fail("RECOVERY_BODY_INVALID");
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0, raw = "";
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > 16384) {
        await reader.cancel();
        fail("RECOVERY_BODY_LIMIT");
      }
      raw += decoder.decode(chunk.value, { stream: true });
    }
    raw += decoder.decode();
  } finally { reader.releaseLock(); }
  let value: unknown;
  try { value = JSON.parse(raw); } catch { return fail("RECOVERY_BODY_INVALID"); }
  if (!value || typeof value !== "object" || Array.isArray(value))
    return fail("RECOVERY_BODY_INVALID");
  return value as Record<string, unknown>;
}
function exact(o: Record<string, unknown>, keys: string[]) {
  if (Object.keys(o).length !== keys.length ||
      keys.some(k => !Object.prototype.hasOwnProperty.call(o, k)))
    fail("RECOVERY_BODY_FIELDS_INVALID");
}
function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value))
    return fail("RECOVERY_BODY_INVALID");
  return value as Record<string, unknown>;
}
function observation(value: unknown) {
  const o = object(value);
  exact(o, ["source", "referenceDigest", "observedAt"]);
}
function action(value: unknown): RecoveryAction {
  const a = object(value);
  switch (a.kind) {
    case "START":
      exact(a, ["kind", "backupAt", "disruptionAt", "backupEvidence", "startEvidence"]);
      if (a.backupEvidence !== null) observation(a.backupEvidence);
      observation(a.startEvidence);
      break;
    case "COMPLETE":
      exact(a, ["kind", "completionEvidence"]);
      observation(a.completionEvidence);
      break;
    case "REVIEW":
      exact(a, ["kind", "decision", "note", "expectedObservationDigest"]);
      break;
    case "ABORT":
      exact(a, ["kind", "reason"]);
      break;
    default: return fail("RECOVERY_ACTION_INVALID");
  }
  return a as unknown as RecoveryAction;
}
export async function GET(req: NextRequest, context: Context) {
  try {
    const user = await actor(context);
    const params = req.nextUrl.searchParams;
    if (!params.has("drillId")) {
      for (const key of params.keys()) {
        if (!["incidentId", "offset", "limit"].includes(key) || params.getAll(key).length !== 1)
          fail("RECOVERY_QUERY_INVALID");
      }
      const incidentId = params.get("incidentId");
      const offset = params.get("offset") ?? "0", limit = params.get("limit") ?? "20";
      if (!id(incidentId) || !/^\d+$/.test(offset) || !/^\d+$/.test(limit))
        return fail("RECOVERY_QUERY_INVALID");
      return NextResponse.json(await listPersistedRecoveryDrills(user, incidentId,
        Number(offset), Number(limit)), { headers });
    }
    const q = query(req);
    return NextResponse.json(await readPersistedRecoveryDrill(user, q.incidentId, q.drillId), { headers });
  } catch (e) { return errorResponse(e); }
}
export async function POST(req: NextRequest, context: Context) {
  try {
    const user = await actor(context);
    if (!["OWNER", "ADMIN"].includes(user.role)) fail("RECOVERY_ROLE_DENIED");
    const q = query(req);
    const b = await body(req);
    if (!id(b.commandId)) return fail("RECOVERY_COMMAND_INVALID");
    if (b.operation === "CREATE") {
      exact(b, ["operation", "commandId", "objective", "environment"]);
      const objective = object(b.objective);
      exact(objective, ["tier", "rpoMinutes", "rtoMinutes"]);
      const result = await createPersistedRecoveryDrill(user, {
        ...q, commandId: b.commandId, objective: objective as unknown as RecoveryObjective,
        environment: b.environment as RecoveryEnvironment,
      });
      return NextResponse.json(result, { status: result.replayed ? 200 : 201, headers });
    }
    if (b.operation !== "MUTATE") fail("RECOVERY_ACTION_INVALID");
    exact(b, ["operation", "commandId", "expectedRevision", "action"]);
    if (typeof b.expectedRevision !== "number" || !Number.isSafeInteger(b.expectedRevision))
      return fail("RECOVERY_COMMAND_INVALID");
    return NextResponse.json(await mutatePersistedRecoveryDrill(user, {
      ...q, commandId: b.commandId, expectedRevision: b.expectedRevision,
      action: action(b.action),
    }), { headers });
  } catch (e) { return errorResponse(e); }
}

