import Link from "next/link";
import { IncidentAccessReviewWorkspace } from "../../../../components/incident-access-review-workspace";
import { requireOrganizationAccess } from "../../../../lib/organizations";
import { IncidentOperationalReleaseWorkspace } from "../../../../components/incident-operational-release-workspace";
export const dynamic = "force-dynamic";
type Props = { params: Promise<{ slug: string }>; searchParams: Promise<{ incidentId?: string }> };
export default async function IncidentOperationalReleasePage({ params, searchParams }: Props) {
  const { slug } = await params;
  const { incidentId } = await searchParams;
  const { membership, session } = await requireOrganizationAccess(slug);
  const canRead = ["OWNER", "ADMIN", "AUDITOR"].includes(membership.role);
  const canWrite = ["OWNER", "ADMIN"].includes(membership.role);
  const base = "/organizations/" + encodeURIComponent(slug);
  return <main className="shell"><section className="dashboard">
    <h1>Liberación operativa y reconciliación</h1>
    <p>Autorizaciones internas de un solo uso, vinculadas a una revisión concreta del incidente.
      No permiten ejecutar acciones en proveedores ni certificar recuperación gestionada.</p>
    <p><Link href={base + "/guided-incidents"}>Incidentes</Link>{" · "}
      <Link href={base + "/incident-assurance-bundle"}>Custodia assurance</Link>{" · "}
      <Link href={base + "/incident-recovery-drill"}>Recuperación</Link></p>
    {membership.role === "AUDITOR" ? <IncidentAccessReviewWorkspace slug={slug} auditOnly /> : canRead ? <IncidentOperationalReleaseWorkspace slug={slug} userId={session.user.id}
      initialIncidentId={incidentId ?? ""} canWrite={canWrite} /> :
      <p role="alert">Acceso restringido.</p>}
  </section></main>;
}
