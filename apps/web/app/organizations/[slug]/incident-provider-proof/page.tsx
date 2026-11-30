import Link from "next/link";
import { requireOrganizationAccess } from "../../../../lib/organizations";
import { IncidentProviderProofWorkspace } from
  "../../../../components/incident-provider-proof-workspace";
export const dynamic = "force-dynamic";
type Props = { params: Promise<{ slug: string }> };
export default async function IncidentProviderProofPage({ params }: Props) {
  const { slug } = await params;
  const { membership } = await requireOrganizationAccess(slug);
  const role = membership.role;
  const canRead = ["OWNER", "ADMIN", "AUDITOR"].includes(role);
  return <main className="shell"><section className="dashboard">
    <p className="eyebrow">CyberPilot · Fase 6Y</p>
    <h1>Revisión independiente de evidencias de remediación</h1>
    <p>Registro interno de afirmaciones de acciones, referencias, recibos
      y decisiones de revisión. Las verificaciones requieren identidad y
      separación entre ejecutor y revisor; no constituyen una llamada al
      proveedor ni prueba de que CyberPilot ejecutó la operación.</p>
    <p><Link href={"/organizations/" + encodeURIComponent(slug) +
      "/incident-operational-timeline"}>Volver al centro de incidentes</Link></p>
    {canRead ?
      <IncidentProviderProofWorkspace slug={slug}
        canWrite={role !== "AUDITOR"} /> :
      <p role="alert">Acceso restringido a propietarios, administradores
        y auditores de esta organización.</p>}
  </section></main>;
}
