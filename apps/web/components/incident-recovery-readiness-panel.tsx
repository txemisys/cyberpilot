"use client";
import { useState } from "react";
import type { RecoveryReadiness, RecoveryReadinessStatus } from "../lib/incident-recovery-readiness-domain";

const labels: Record<RecoveryReadinessStatus, string> = {
  NOT_EXERCISED: "Sin ensayo", INCOMPLETE: "Incompleto", OBJECTIVE_MISSED: "Objetivo incumplido",
  REVIEW_REQUIRED: "Revisión pendiente", STALE: "Caducado", CI_REVIEWED: "CI revisado",
  MANAGED_DECLARED: "Gestionado declarado",
};
const sha = (v: unknown) => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
function valid(value: unknown, incidentId: string): value is RecoveryReadiness {
  if (!value || typeof value !== "object") return false;
  const x = value as RecoveryReadiness;
  return x.schema === "cyberpilot.recovery.readiness.v1" && x.incidentId === incidentId &&
    x.managedRecoveryVerified === false && x.providerWrites === 0 && x.internalReviewOnly === true &&
    typeof x.truncated === "boolean" && sha(x.digest) && Array.isArray(x.matrix) &&
    x.matrix.length === 6 && Array.isArray(x.rows) && x.rows.length === x.evaluated && x.rows.length <= 50 &&
    x.matrix.every(row => Object.hasOwn(labels, row.latestStatus)) &&
    x.rows.every(row => Object.hasOwn(labels, row.status) && sha(row.evidenceDigest) && Array.isArray(row.issues));
}
export function IncidentRecoveryReadinessPanel({ slug, incidentId }: { slug: string; incidentId: string }) {
  const [data, setData] = useState<RecoveryReadiness | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState<RecoveryReadinessStatus | "ALL">("ALL");
  async function load() {
    if (busy) return;
    setBusy(true); setError(""); setData(null);
    try {
      const response = await fetch("/api/organizations/" + encodeURIComponent(slug) +
        "/incident-integrations/recovery-readiness?" + new URLSearchParams({ incidentId }), { cache: "no-store" });
      const value: unknown = await response.json();
      if (!response.ok || !valid(value, incidentId)) throw Error("No se pudo verificar la cobertura.");
      setData(value);
    } catch (e) { setError(e instanceof Error ? e.message : "Error de consulta"); }
    finally { setBusy(false); }
  }
  function download() {
    if (!data) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url; link.download = "recovery-readiness-" + incidentId + ".json"; link.click();
    URL.revokeObjectURL(url);
  }
  return <section aria-label="Cobertura de recuperación">
    <h2>Cobertura de recuperación por criticidad</h2>
    <button type="button" disabled={busy} onClick={() => void load()}>{busy ? "Verificando…" : "Evaluar cobertura"}</button>
    {error && <p role="alert">{error}</p>}
    {data && <>
      <p>Evaluados: {data.evaluated}. Niveles CI revisados: {data.ciTierCoverage}/{data.ciTierTotal}.
        Fecha de evaluación: {data.asOf}.</p>
      {data.truncated && <p role="alert">Inventario parcial: no acredita cobertura completa.</p>}
      <p>{data.allCiTiersReviewed ? "Cobertura interna CI completa." : "Cobertura interna CI no acreditada."}
        {" "}Recuperación gestionada real no verificada.</p>
      <table><thead><tr><th>Criticidad</th><th>Entorno</th><th>Ensayos</th><th>Último resultado</th>
        <th>Vigencia (días)</th><th>RPO / RTO</th></tr></thead>
        <tbody>{data.matrix.map(row => <tr key={row.tier + row.environment}>
          <td>{row.tier}</td><td>{row.environment}</td><td>{row.attempts}</td><td>{labels[row.latestStatus]}</td>
          <td>{row.freshnessDays}</td><td>{row.rpo?.status ?? "—"} / {row.rto?.status ?? "—"}</td>
        </tr>)}</tbody></table>
      <label>Resultado
        <select value={filter} onChange={event => setFilter(event.target.value as typeof filter)}>
          <option value="ALL">Todos</option>
          {Object.entries(labels).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
        </select>
      </label>
      <ul>{data.rows.filter(row => filter === "ALL" || row.status === filter).map(row => <li key={row.id}>
        <details><summary>{row.id} — {labels[row.status]} — {row.tier}</summary>
          <p>Revisión {row.revision} · {row.updatedAt}</p>
          <p>Revisor autorizado actualmente: {row.reviewerActive ? "Sí" : "No"}</p>
          <ul>{row.issues.map(issue => <li key={issue}>{issue}</li>)}</ul>
          <p>Huella: <code>{row.evidenceDigest}</code></p>
        </details>
      </li>)}</ul>
      <button type="button" onClick={download}>Exportar evaluación JSON</button>
      <p>Huella de evaluación: <code>{data.digest}</code></p>
    </>}
  </section>;
}
