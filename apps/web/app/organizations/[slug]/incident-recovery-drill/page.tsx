import Link from "next/link";
import { IncidentAccessReviewWorkspace } from "../../../../components/incident-access-review-workspace";
import { requireOrganizationAccess } from "../../../../lib/organizations";
import { IncidentRecoveryDrillWorkspace } from "../../../../components/incident-recovery-drill-workspace";

export const dynamic = "force-dynamic";
type Props = { params: Promise<{ slug: string }> };

export default async function IncidentRecoveryDrillPage({ params }: Props) {
  const { slug } = await params;
  const { membership, session } = await requireOrganizationAccess(slug);
  const canWrite = ["OWNER", "ADMIN"].includes(membership.role);
  const canRead = canWrite || membership.role === "AUDITOR";
  const base = "/organizations/" + encodeURIComponent(slug);
  return <main className="shell"><section className="dashboard">
    <p className="eyebrow">CyberPilot · Fase 7D</p>
    <h1>Expedientes de recuperación RPO/RTO</h1>
    <p>Planificación y medición interna de ensayos de recuperación.
      Las evidencias declaradas y simuladas no acreditan recuperación
      gestionada real ni autorizan acciones de proveedor.</p>
    <p><Link href={base + "/incident-assurance-bundle"}>Volver a assurance</Link>
      {" · "}<Link href={base + "/incident-operations-center"}>Centro operativo</Link></p>
    <p><Link href={base + "/incident-operational-release"}>Liberación operativa y reconciliación</Link></p>
    {membership.role === "AUDITOR" ? <IncidentAccessReviewWorkspace slug={slug} auditOnly /> : canRead ? <IncidentRecoveryDrillWorkspace slug={slug} userId={session.user.id}
      canWrite={canWrite} /> :
      <p role="alert">Acceso restringido a propietarios, administradores y auditores.</p>}
  </section></main>;
}

