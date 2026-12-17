import { NextRequest, NextResponse } from "next/server";
import { requireOrganizationAccess } from "../../../../../../lib/organizations";
import { releaseId } from "../../../../../../lib/incident-release-domain";
import { readReleaseBody } from "../../../../../../lib/incident-release-input";
import { listIncidentReleases, mutateIncidentRelease, previewIncidentRelease,
  readIncidentRelease, requestIncidentRelease } from "../../../../../../lib/incident-release-service";

type Context = { params: Promise<{ slug: string }> };
const headers = { "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" };
function json(data: unknown, status = 200) { return NextResponse.json(data, { status, headers }); }
function error(e: unknown) {
  const code = e instanceof Error && /^(INCIDENT_RELEASE_|INCIDENT_ACCESS_)[A-Z_]+$/.test(e.message) ?
    e.message : "INCIDENT_RELEASE_UNAVAILABLE";
  return json({ code, providerWritesAuthorized: false }, code.includes("DENIED") ? 403 :
    code.includes("NOT_FOUND") ? 404 : code.includes("CONFLICT") ? 409 :
    code.includes("BODY_LIMIT") ? 413 : /CORRUPT|UNAVAILABLE/.test(code) ? 503 : 400);
}
async function actor(context: Context) {
  const { membership, session } = await requireOrganizationAccess((await context.params).slug);
  return { organizationId: membership.organization.id, userId: session.user.id, role: membership.role };
}
function originOk(req: NextRequest) {
  const origin = req.headers.get("origin");
  return !origin || origin === new URL(req.url).origin;
}
export async function GET(req: NextRequest, context: Context) {
  if (!originOk(req)) return json({ code: "INCIDENT_RELEASE_ORIGIN_DENIED" }, 403);
  try {
    const user = await actor(context);
    const q = req.nextUrl.searchParams;
    for (const key of q.keys()) {
      if (!["incidentId", "releaseId", "offset", "limit"].includes(key) || q.getAll(key).length !== 1)
        return json({ code: "INCIDENT_RELEASE_QUERY_INVALID" }, 400);
    }
    const incidentId = q.get("incidentId"), id = q.get("releaseId");
    if (!releaseId(incidentId)) return json({ code: "INCIDENT_RELEASE_QUERY_INVALID" }, 400);
    if (id !== null) {
      if (!releaseId(id) || q.has("offset") || q.has("limit"))
        return json({ code: "INCIDENT_RELEASE_QUERY_INVALID" }, 400);
      return json(await readIncidentRelease(user, incidentId, id));
    }
    const offset = q.get("offset") ?? "0", limit = q.get("limit") ?? "20";
    if (!/^\d+$/.test(offset) || !/^\d+$/.test(limit)) return json({ code: "INCIDENT_RELEASE_QUERY_INVALID" }, 400);
    return json(await listIncidentReleases(user, incidentId, Number(offset), Number(limit)));
  } catch (e) { return error(e); }
}
export async function POST(req: NextRequest, context: Context) {
  if (!originOk(req)) return json({ code: "INCIDENT_RELEASE_ORIGIN_DENIED" }, 403);
  try {
    const user = await actor(context);
    const input = await readReleaseBody(req);
    if (input.operation === "PREVIEW") return json(await previewIncidentRelease(user, input.incidentId, input.selection));
    if (input.operation === "REQUEST") {
      const result = await requestIncidentRelease(user, input);
      return json(result, result.replayed ? 200 : 201);
    }
    return json(await mutateIncidentRelease(user, input));
  } catch (e) { return error(e); }
}
