import Link from "next/link";
import { requireOrganizationAccess } from "../../../../lib/organizations";
import { IncidentAssuranceBundleWorkspace } from
  "../../../../components/incident-assurance-bundle-workspace";
import { IncidentAssuranceImportWorkspace } from "../../../../components/incident-assurance-import-workspace";
export const dynamic = "force-dynamic";
type Props = { params: Promise<{ slug: string }> };
export default async function IncidentAssuranceBundlePage({ params }: Props) {
  const { slug } = await params;
  const { membership } = await requireOrganizationAccess(slug);
  const canRead = ["OWNER", "ADMIN", "AUDITOR"].includes(membership.role);
  return <main className="shell"><section className="dashboard">
    <p className="eyebrow">CyberPilot · Fase 7A</p>
    <h1>Manifiesto de auditoría del incidente</h1>
    <p>Paquete de evidencias internas con comprobación de cadenas
      persistidas, procedencia, árbol de hashes y brechas. Sin
      contenidos originales, firmas externas ni resultados LIVE
      declarados. El informe es unsigned y su autenticidad no está
      certificada por un proveedor.</p>
    <p><Link href={"/organizations/" + encodeURIComponent(slug) +
      "/incident-operations-center"}>Volver al centro operativo</Link></p>
    {canRead ? <>
      <IncidentAssuranceBundleWorkspace slug={slug} canInternal={membership.role !== "AUDITOR"} />
      <IncidentAssuranceImportWorkspace slug={slug} canWrite={membership.role !== "AUDITOR"} />
      <p><Link href={"/organizations/" + encodeURIComponent(slug) + "/incident-operational-release"}>Liberación operativa y reconciliación</Link></p>
      <p><Link href={"/organizations/" + encodeURIComponent(slug) + "/incident-recovery-drill"}>Expedientes de recuperación RPO/RTO</Link></p>
    </> :
      <p role="alert">Acceso restringido a propietarios,
        administradores y auditores de esta organización.</p>}
  </section></main>;
}

