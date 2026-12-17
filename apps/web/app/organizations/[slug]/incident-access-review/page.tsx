import Link from "next/link";
import { requireOrganizationAccess } from "../../../../lib/organizations";
import { IncidentAccessReviewWorkspace } from "../../../../components/incident-access-review-workspace";
export const dynamic = "force-dynamic";
type Props = { params: Promise<{ slug: string }>; searchParams: Promise<{ incidentId?: string }> };
export default async function Page({ params, searchParams }: Props) {
  const { slug } = await params, { incidentId } = await searchParams;
  const { membership } = await requireOrganizationAccess(slug);
  return <main className="shell"><section className="dashboard">
    <h1>Control de acceso y revisión de incidentes</h1>
    <p><Link href={"/organizations/" + encodeURIComponent(slug) + "/guided-incidents"}>Volver a incidentes</Link></p>
    {["OWNER", "ADMIN", "AUDITOR"].includes(membership.role) ?
      <IncidentAccessReviewWorkspace slug={slug} initialIncidentId={incidentId ?? ""} auditOnly={membership.role === "AUDITOR"} /> :
      <p role="alert">Acceso restringido.</p>}
  </section></main>;
}
