import Link from "next/link";
import { IncidentAccessReviewWorkspace } from "../../../../components/incident-access-review-workspace";
import { requireOrganizationAccess } from "../../../../lib/organizations";
import { IncidentOperationsCenterWorkspace } from
  "../../../../components/incident-operations-center-workspace";
export const dynamic = "force-dynamic";
type Props = { params: Promise<{ slug: string }> };
export default async function IncidentOperationsCenterPage({ params }: Props) {
  const { slug } = await params;
  const { membership } = await requireOrganizationAccess(slug);
  const permitted = ["OWNER", "ADMIN", "AUDITOR"].includes(membership.role);
  return <main className="shell"><section className="dashboard">
    <p className="eyebrow">CyberPilot · Fase 6Z</p>
    <h1>Centro de operaciones de incidentes</h1>
    <p>Vista unificada de los expedientes persistidos de investigaciones,
      correlación de incidentes, relevos y revisión de pruebas. Todos los
      indicadores describen actividad interna, nunca remediación acreditada.</p>
    <p><Link href={"/organizations/" + encodeURIComponent(slug) +
      "/incident-operational-timeline"}>Línea temporal detallada</Link></p>
    {membership.role === "AUDITOR" ? <IncidentAccessReviewWorkspace slug={slug} auditOnly /> : permitted ? <IncidentOperationsCenterWorkspace slug={slug} /> :
      <p role="alert">Acceso restringido a propietarios,
        administradores y auditores de esta organización.</p>}
  </section></main>;
}

