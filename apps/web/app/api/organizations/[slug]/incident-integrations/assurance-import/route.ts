import { NextRequest, NextResponse } from "next/server";
import { requireOrganizationAccess } from "../../../../../../lib/organizations";
import { recordAssuranceImport, listAssuranceImportReceipts } from
  "../../../../../../lib/incident-assurance-import-service";
import { ASSURANCE_IMPORT_MAX_BYTES } from
  "../../../../../../lib/incident-assurance-import-domain";

type Context = { params: Promise<{ slug: string }> };
const headers = {
  "Cache-Control": "private, no-store",
  "X-Content-Type-Options": "nosniff",
};
function errorResponse(error: unknown) {
  const code = error instanceof Error &&
    /^(ASSURANCE_IMPORT_|INCIDENT_ACCESS_)[A-Z_]+$/.test(error.message)
    ? error.message : "ASSURANCE_IMPORT_UNAVAILABLE";
  const status = code.includes("DENIED") ? 403 :
    code.includes("NOT_FOUND") ? 404 :
    code.includes("CONFLICT") ? 409 :
    code.includes("UNAVAILABLE") || code.includes("CORRUPT") ? 503 : 400;
  return NextResponse.json({ code }, { status, headers });
}
async function actor(context: Context) {
  const { membership, session } = await requireOrganizationAccess(
    (await context.params).slug);
  return { organizationId: membership.organization.id,
    userId: session.user.id, role: membership.role };
}
function query(req: NextRequest, allowed: string[]) {
  const q = req.nextUrl.searchParams;
  for (const key of q.keys()) {
    if (!allowed.includes(key) || q.getAll(key).length !== 1)
      throw Error("ASSURANCE_IMPORT_QUERY_INVALID");
  }
  const incidentId = q.get("incidentId");
  if (!incidentId) throw Error("ASSURANCE_IMPORT_QUERY_INVALID");
  return { q, incidentId };
}
async function boundedBody(req: NextRequest): Promise<string> {
  if (req.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json")
    throw Error("ASSURANCE_IMPORT_CONTENT_TYPE_INVALID");
  const length = req.headers.get("content-length");
  if (length !== null && (!/^\d+$/.test(length) ||
      Number(length) > ASSURANCE_IMPORT_MAX_BYTES))
    throw Error("ASSURANCE_IMPORT_REQUEST_INVALID");
  const reader = req.body?.getReader();
  if (!reader) throw Error("ASSURANCE_IMPORT_REQUEST_INVALID");
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  let raw = "";
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > ASSURANCE_IMPORT_MAX_BYTES) {
        await reader.cancel();
        throw Error("ASSURANCE_IMPORT_REQUEST_INVALID");
      }
      raw += decoder.decode(chunk.value, { stream: true });
    }
    return raw + decoder.decode();
  } finally {
    reader.releaseLock();
  }
}
export async function POST(req: NextRequest, context: Context) {
  try {
    const user = await actor(context);
    if (!["OWNER", "ADMIN"].includes(user.role))
      throw Error("ASSURANCE_IMPORT_ROLE_DENIED");
    const { q, incidentId } = query(req, ["incidentId", "attemptId"]);
    const attemptId = q.get("attemptId");
    if (!attemptId) throw Error("ASSURANCE_IMPORT_QUERY_INVALID");
    const raw = await boundedBody(req);
    const result = await recordAssuranceImport(user, { incidentId, attemptId, raw });
    return NextResponse.json(result, { status: result.replayed ? 200 : 201, headers });
  } catch (error) { return errorResponse(error); }
}
export async function GET(req: NextRequest, context: Context) {
  try {
    const user = await actor(context);
    const { q, incidentId } = query(req, ["incidentId", "offset", "limit"]);
    const offset = q.get("offset") ?? "0";
    const limit = q.get("limit") ?? "25";
    if (!/^\d+$/.test(offset) || !/^\d+$/.test(limit))
      throw Error("ASSURANCE_IMPORT_PAGING_INVALID");
    return NextResponse.json(await listAssuranceImportReceipts(
      user, incidentId, Number(offset), Number(limit)), { headers });
  } catch (error) { return errorResponse(error); }
}

