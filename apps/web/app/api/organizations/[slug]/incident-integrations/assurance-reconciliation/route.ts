import { NextRequest, NextResponse } from "next/server";
import { requireOrganizationAccess } from "../../../../../../lib/organizations";
import { readAssuranceReconciliation } from "../../../../../../lib/incident-assurance-reconciliation-service";
type Context = { params: Promise<{ slug: string }> };
const headers = { "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" };
const id = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
export async function GET(req: NextRequest, context: Context) {
  try {
    const { membership, session } = await requireOrganizationAccess((await context.params).slug);
    const q = req.nextUrl.searchParams;
    const incidentId = q.get("incidentId"), attemptId = q.get("attemptId");
    if (!id(incidentId) || !id(attemptId) || [...q.keys()].length !== 2 ||
        q.getAll("incidentId").length !== 1 || q.getAll("attemptId").length !== 1)
      return NextResponse.json({ code: "ASSURANCE_RECONCILIATION_QUERY_INVALID" }, { status: 400, headers });
    if (!["OWNER", "ADMIN", "AUDITOR"].includes(membership.role))
      return NextResponse.json({ code: "ASSURANCE_RECONCILIATION_ROLE_DENIED" }, { status: 403, headers });
    const result = await readAssuranceReconciliation({ organizationId: membership.organization.id,
      userId: session.user.id, role: membership.role }, incidentId, attemptId);
    return NextResponse.json(result, { headers });
  } catch (e) {
    const code = e instanceof Error && /^(ASSURANCE_RECONCILIATION|ASSURANCE_IMPORT|COORDINATION|INCIDENT_ACCESS)_[A-Z_]+$/.test(e.message) ?
      e.message : "ASSURANCE_RECONCILIATION_UNAVAILABLE";
    const status = /DENIED|REVOKED/.test(code) ? 403 : /NOT_FOUND/.test(code) ? 404 : /INVALID|LIMIT/.test(code) ? 400 : 503;
    return NextResponse.json({ code, providerEffectsVerified: false }, { status, headers });
  }
}
