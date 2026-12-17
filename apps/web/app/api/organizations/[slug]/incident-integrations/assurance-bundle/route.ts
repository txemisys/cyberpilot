import { NextRequest, NextResponse } from "next/server";
import { requireOrganizationAccess } from
  "../../../../../../lib/organizations";
import {
  readIncidentAssuranceBundle, exportIncidentAssuranceBundle,
} from "../../../../../../lib/incident-assurance-bundle-service";
type Context = { params: Promise<{ slug: string }> };
const headers = { "Cache-Control": "private, no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer" };
function reject(code: string, status: number) {
  return NextResponse.json({
    code, externalActions: 0, signatureVerified: false,
  }, { status, headers });
}
function parse(req: NextRequest) {
  const q = req.nextUrl.searchParams;
  if ([...q.keys()].some(x =>
      !["incidentId", "format", "privacy", "download"].includes(x)) ||
      [...new Set(q.keys())].some(x => q.getAll(x).length !== 1))
    throw Error("ASSURANCE_QUERY_FIELD_INVALID");
  const incidentId = q.get("incidentId");
  if (!incidentId ||
      !/^[a-zA-Z0-9][a-zA-Z0-9_.:-]{3,127}$/.test(incidentId))
    throw Error("ASSURANCE_INCIDENT_REQUIRED");
  const format = q.get("format") ?? "page";
  if (!["page", "json", "sources-csv", "gaps-csv"].includes(format))
    throw Error("ASSURANCE_FORMAT_INVALID");
  const privacy = q.get("privacy") ?? "PSEUDONYMIZED";
  if (!["PSEUDONYMIZED", "INTERNAL_IDENTIFIERS"].includes(privacy))
    throw Error("ASSURANCE_PRIVACY_INVALID");
  if (q.has("download") && !["0", "1"].includes(q.get("download")!))
    throw Error("ASSURANCE_DOWNLOAD_INVALID");
  return { incidentId, format: format as "page" | "json" |
    "sources-csv" | "gaps-csv",
    privacy: privacy as "PSEUDONYMIZED" | "INTERNAL_IDENTIFIERS",
    download: q.get("download") === "1" };
}
export async function GET(req: NextRequest, context: Context) {
  try {
    const { membership, session } = await requireOrganizationAccess(
      (await context.params).slug);
    if (!["OWNER", "ADMIN", "AUDITOR"].includes(membership.role))
      return reject("ASSURANCE_ROLE_DENIED", 403);
    const q = parse(req);
    const actor = {
      organizationId: membership.organization.id,
      userId: session.user.id, role: membership.role,
    };
    if (q.format === "page") {
      return NextResponse.json(await readIncidentAssuranceBundle(
        actor, q.incidentId), { headers });
    }
    const exported = await exportIncidentAssuranceBundle(
      actor, q.incidentId, q.format, q.privacy);
    const name = q.format === "json" ? "json" : "csv";
    return new NextResponse(exported.content, {
      headers: {
        ...headers, "Content-Type": exported.mime,
        "Content-Disposition": (q.download ? "attachment" : "inline") +
          '; filename="cyberpilot-assurance-' + q.format + '.' + name + '"',
        "X-Assurance-Manifest-Digest": exported.digest,
        "X-Assurance-Signature": "unsigned",
      },
    });
  } catch (error) {
    const code = error instanceof Error &&
      /^(ASSURANCE_|COORDINATION_|OPERATIONS_|INCIDENT_ACCESS_)/.test(error.message) ?
        error.message : "ASSURANCE_SERVICE_UNAVAILABLE";
    const status = /DENIED|MEMBERSHIP|ROLE/.test(code) ? 403 :
      /NOT_FOUND/.test(code) ? 404 :
      /CORRUPT|CONFLICT|DRIFT|CHANGED/.test(code) ? 409 :
      /UNAVAILABLE/.test(code) ? 503 : 400;
    return reject(code, status);
  }
}
export async function POST() { return reject("ASSURANCE_READ_ONLY", 405); }
export async function PATCH() { return reject("ASSURANCE_READ_ONLY", 405); }
export async function PUT() { return reject("ASSURANCE_READ_ONLY", 405); }
export async function DELETE() { return reject("ASSURANCE_READ_ONLY", 405); }

