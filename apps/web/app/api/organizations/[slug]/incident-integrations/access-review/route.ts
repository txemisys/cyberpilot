import { NextRequest, NextResponse } from "next/server";
import { requireOrganizationAccess } from "../../../../../../lib/organizations";
import { readIncidentAccessReview } from "../../../../../../lib/incident-access-service";
type Context = { params: Promise<{ slug: string }> };
const headers = { "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" };
export async function GET(req: NextRequest, context: Context) {
  try {
    const { session, membership } = await requireOrganizationAccess((await context.params).slug);
    const q = req.nextUrl.searchParams, incidentId = q.get("incidentId");
    if (!incidentId || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(incidentId) || [...q.keys()].length !== 1)
      return NextResponse.json({ code: "INCIDENT_ACCESS_QUERY_INVALID" }, { status: 400, headers });
    return NextResponse.json(await readIncidentAccessReview({ organizationId: membership.organization.id,
      userId: session.user.id, role: membership.role }, incidentId), { headers });
  } catch (e) {
    const code = e instanceof Error && /^INCIDENT_ACCESS_[A-Z_]+$/.test(e.message) ? e.message : "INCIDENT_ACCESS_UNAVAILABLE";
    return NextResponse.json({ code }, { status: /DENIED/.test(code) ? 403 : /NOT_FOUND/.test(code) ? 404 : 503, headers });
  }
}
