import { NextRequest, NextResponse } from "next/server";
import { requireOrganizationAccess } from
  "../../../../../../lib/organizations";
import {
  createPersistedProofRegister, mutatePersistedProofRegister,
  readPersistedProofRegister, listPersistedProofRegisters,
  exportPersistedProofAudit, exportPersistedProofCSV,
} from "../../../../../../lib/incident-provider-proof-service";
import type { VerificationAction } from
  "../../../../../../lib/incident-provider-proof-domain";
type Context = { params: Promise<{ slug: string }> };
const headers = { "Cache-Control": "private, no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer" };
function reject(code: string, status: number) {
  return NextResponse.json({
    code, externalActions: 0, providerVerifiedByAPI: false,
  }, { status, headers });
}
async function actor(context: Context) {
  const { membership, session } = await requireOrganizationAccess(
    (await context.params).slug);
  return { organizationId: membership.organization.id,
    userId: session.user.id, role: membership.role };
}
function query(req: NextRequest) {
  const q = req.nextUrl.searchParams;
  const fields = ["recordId", "incidentId", "offset", "limit", "format"];
  if ([...q.keys()].some(k => !fields.includes(k)) ||
      fields.some(k => q.getAll(k).length > 1))
    throw Error("PROOF_QUERY_INVALID");
  const recordId = q.get("recordId");
  const incidentId = q.get("incidentId");
  if ((!recordId && !incidentId) || (recordId && incidentId))
    throw Error("PROOF_QUERY_SELECTION_INVALID");
  const offset = q.get("offset") ?? "0";
  const limit = q.get("limit") ?? "30";
  if (!/^\d{1,5}$/.test(offset) || !/^\d{1,3}$/.test(limit))
    throw Error("PROOF_QUERY_PAGINATION_INVALID");
  const format = q.get("format") ?? "page";
  if (!["page", "audit", "csv"].includes(format))
    throw Error("PROOF_FORMAT_INVALID");
  return { recordId, incidentId, format,
    offset: Number(offset), limit: Number(limit) };
}
function errorResult(error: unknown) {
  const code = error instanceof Error &&
    /^(PROOF_|COORDINATION_)/.test(error.message) ?
      error.message : "PROOF_SERVICE_UNAVAILABLE";
  const status = /DENIED|ROLE|MEMBERSHIP|FORBIDDEN/.test(code) ? 403 :
    /NOT_FOUND/.test(code) ? 404 :
    /CAS|STALE|REPLAY|CONFLICT|CORRUPT|CHANGED/.test(code) ? 409 :
    /UNAVAILABLE/.test(code) ? 503 : 400;
  return reject(code, status);
}
export async function GET(req: NextRequest, context: Context) {
  try {
    const user = await actor(context);
    if (!["OWNER", "ADMIN", "AUDITOR"].includes(user.role))
      return reject("PROOF_ROLE_DENIED", 403);
    const q = query(req);
    if (q.recordId) {
      if (q.format === "audit") {
        const audit = await exportPersistedProofAudit(user, q.recordId);
        return new NextResponse(JSON.stringify(audit), {
          headers: { ...headers, "Content-Type": "application/json",
            "Content-Disposition":
              'attachment; filename="cyberpilot-proof-audit.json"' },
        });
      }
      if (q.format === "csv") {
        const result = await exportPersistedProofCSV(user, q.recordId);
        return new NextResponse(result.content, {
          headers: { ...headers, "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition":
              'attachment; filename="cyberpilot-proof-register.csv"',
            "X-Proof-Source-Digest": result.digest },
        });
      }
      return NextResponse.json(
        await readPersistedProofRegister(user, q.recordId), { headers });
    }
    if (q.format !== "page")
      return reject("PROOF_FORMAT_INVALID", 400);
    return NextResponse.json(await listPersistedProofRegisters(
      user, q.incidentId!, q.offset, q.limit), { headers });
  } catch (error) { return errorResult(error); }
}
export async function POST(req: NextRequest, context: Context) {
  try {
    const user = await actor(context);
    if (!["OWNER", "ADMIN"].includes(user.role))
      return reject("PROOF_ROLE_DENIED", 403);
    const value: unknown = await req.json();
    if (!value || typeof value !== "object" || Array.isArray(value))
      return reject("PROOF_COMMAND_INVALID", 400);
    const d = value as Record<string, unknown>;
    if (!["CREATE", "MUTATE"].includes(String(d.operation)) ||
        typeof d.recordId !== "string" ||
        typeof d.commandId !== "string")
      return reject("PROOF_COMMAND_INVALID", 400);
    if (d.operation === "CREATE") {
      if (typeof d.incidentId !== "string")
        return reject("PROOF_INCIDENT_REQUIRED", 400);
      return NextResponse.json(await createPersistedProofRegister(user, {
        recordId: d.recordId, incidentId: d.incidentId,
        commandId: d.commandId,
      }), { status: 201, headers });
    }
    if (!Number.isSafeInteger(d.expectedRevision) || !d.action ||
        typeof d.action !== "object" || Array.isArray(d.action))
      return reject("PROOF_MUTATION_INVALID", 400);
    return NextResponse.json(await mutatePersistedProofRegister(user, {
      recordId: d.recordId, commandId: d.commandId,
      expectedRevision: d.expectedRevision as number,
      action: d.action as VerificationAction,
    }), { headers });
  } catch (error) { return errorResult(error); }
}
export async function PATCH() { return reject("PROOF_POST_ONLY", 405); }
export async function PUT() { return reject("PROOF_POST_ONLY", 405); }
export async function DELETE() { return reject("PROOF_DELETE_DENIED", 405); }
