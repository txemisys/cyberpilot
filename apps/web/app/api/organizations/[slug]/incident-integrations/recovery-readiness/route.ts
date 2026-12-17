import { NextRequest, NextResponse } from "next/server";
import { requireOrganizationAccess } from "../../../../../../lib/organizations";
import { readRecoveryReadiness } from "../../../../../../lib/incident-recovery-drill-service";
type Context = { params: Promise<{ slug: string }> };
const headers = { "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" };
export async function GET(req: NextRequest, context: Context) {
  try {
    const { membership, session } = await requireOrganizationAccess((await context.params).slug);
    if (!["OWNER", "ADMIN", "AUDITOR"].includes(membership.role))
      return NextResponse.json({ code: "RECOVERY_ROLE_DENIED" }, { status: 403, headers });
    const q = req.nextUrl.searchParams, incidentId = q.get("incidentId");
    if (!incidentId || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(incidentId) || [...q.keys()].length !== 1)
      return NextResponse.json({ code: "RECOVERY_READINESS_QUERY_INVALID" }, { status: 400, headers });
    return NextResponse.json(await readRecoveryReadiness({ organizationId: membership.organization.id,
      userId: session.user.id, role: membership.role }, incidentId), { headers });
  } catch (e) {
    const code = e instanceof Error && /^(RECOVERY_|INCIDENT_ACCESS_)[A-Z_]+$/.test(e.message) ? e.message : "RECOVERY_READINESS_UNAVAILABLE";
    return NextResponse.json({ code, managedRecoveryVerified: false },
      { status: /DENIED/.test(code) ? 403 : /NOT_FOUND/.test(code) ? 404 : /INVALID/.test(code) ? 400 : 503, headers });
  }
}
