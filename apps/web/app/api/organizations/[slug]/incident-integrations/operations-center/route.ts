import { NextRequest, NextResponse } from "next/server";
import { requireOrganizationAccess } from
  "../../../../../../lib/organizations";
import {
  readIncidentOperationsCenter, exportIncidentOperationsCenter, readIncidentOperationsSummary,
} from "../../../../../../lib/incident-operations-center-service";
type Context = { params: Promise<{ slug: string }> };
const headers = { "Cache-Control": "private, no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer" };
function denied(code: string, status: number) {
  return NextResponse.json({
    code, providerWrites: 0, providerVerified: false,
  }, { status, headers });
}
function parse(req: NextRequest) {
  const q = req.nextUrl.searchParams;
  if ([...q.keys()].some(x => !["incidentId", "format", "download"]
      .includes(x)) || [...new Set(q.keys())].some(x =>
        q.getAll(x).length !== 1))
    throw Error("OPERATIONS_QUERY_INVALID");
  const incidentId = q.get("incidentId");
  if (!incidentId ||
      !/^[a-zA-Z0-9][a-zA-Z0-9_.:-]{3,127}$/.test(incidentId))
    throw Error("OPERATIONS_INCIDENT_REQUIRED");
  const format = q.get("format") ?? "page";
  if (!["page", "json", "csv"].includes(format))
    throw Error("OPERATIONS_FORMAT_INVALID");
  if (q.has("download") && !["0", "1"].includes(q.get("download")!))
    throw Error("OPERATIONS_DOWNLOAD_INVALID");
  return { incidentId, format: format as "page" | "json" | "csv",
    download: q.get("download") === "1" };
}
export async function GET(req: NextRequest, context: Context) {
  try {
    const { membership, session } = await requireOrganizationAccess(
      (await context.params).slug);
    if (!["OWNER", "ADMIN", "AUDITOR"].includes(membership.role))
      return denied("OPERATIONS_ROLE_DENIED", 403);
    const q = parse(req);
    const actor = {
      organizationId: membership.organization.id,
      userId: session.user.id, role: membership.role,
    };
    if (q.format !== "page") {
      const exported = await exportIncidentOperationsCenter(
        actor, q.incidentId, q.format);
      return new NextResponse(exported.content, {
        headers: { ...headers, "Content-Type": exported.mime,
          "Content-Disposition": (q.download ?
            "attachment" : "inline") +
            '; filename="cyberpilot-operations.' + q.format + '"',
          "X-Operations-Digest": exported.digest },
      });
    }
    return NextResponse.json(membership.role === "AUDITOR" ? await readIncidentOperationsSummary(actor, q.incidentId) :
      await readIncidentOperationsCenter(actor, q.incidentId), { headers });
  } catch (error) {
    const code = error instanceof Error &&
      /^(OPERATIONS_|COORDINATION_|INCIDENT_ACCESS_)/.test(error.message) ?
        error.message : "OPERATIONS_SERVICE_UNAVAILABLE";
    const status = /DENIED|MEMBERSHIP|ROLE/.test(code) ? 403 :
      /NOT_FOUND/.test(code) ? 404 :
      /CORRUPT|CONFLICT|CHANGED/.test(code) ? 409 :
      /UNAVAILABLE/.test(code) ? 503 : 400;
    return denied(code, status);
  }
}
export async function POST() { return denied("OPERATIONS_READ_ONLY", 405); }
export async function PUT() { return denied("OPERATIONS_READ_ONLY", 405); }
export async function PATCH() { return denied("OPERATIONS_READ_ONLY", 405); }
export async function DELETE() { return denied("OPERATIONS_READ_ONLY", 405); }

