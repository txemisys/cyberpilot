"use client";
import { useState } from "react";
import type { CustodyReview, CustodyReviewState, CustodyReviewRow } from "../lib/incident-assurance-custody-review-domain";

const labels: Record<CustodyReviewState, string> = {
  REJECTED: "Rechazado", INVENTORY_MISSING: "Sin inventario", SOURCE_DRIFT: "Fuentes modificadas",
  TRUST_CHANGED: "Confianza no vigente", IMPORTER_UNAVAILABLE: "Importador no autorizado",
  INCOMPLETE: "Incompleto", CURRENT_UNSIGNED: "Vigente sin firma", CURRENT_ATTESTED: "Atestación vigente",
};
const sha = (v: unknown) => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
const isRow = (r: CustodyReviewRow) => !!r && Object.hasOwn(labels, r.status) && sha(r.receiptDigest) &&
  sha(r.inputDigest) && sha(r.reconciliationDigest) && Array.isArray(r.blockers) &&
  r.providerEffectsVerified === false;
function valid(value: unknown): value is CustodyReview {
  if (!value || typeof value !== "object") return false;
  const x = value as CustodyReview;
  return x.schema === "cyberpilot.assurance.custody.review.v1" && sha(x.digest) &&
    sha(x.currentInventoryDigest) && x.providerEffectsVerified === false && x.providerWrites === 0 &&
    x.originalIdentifiersIncluded === false && x.sourcePayloadsVerified === false &&
    Array.isArray(x.rows) && x.rows.length === x.evaluated && x.rows.length <= 100 &&
    x.rows.every(isRow) && Array.isArray(x.manifestGroups) && x.manifestGroups.length <= x.rows.length;
}
export function IncidentAssuranceCustodyReviewPanel({ slug, incidentId }: { slug: string; incidentId: string }) {
  const [report, setReport] = useState<CustodyReview | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<CustodyReviewState | "ALL">("ALL");
  const [search, setSearch] = useState("");
  const [view, setView] = useState<"ATTEMPTS" | "MANIFESTS">("ATTEMPTS");
  async function load() {
    if (busy) return;
    setBusy(true); setReport(null); setError("");
    try {
      const r = await fetch("/api/organizations/" + encodeURIComponent(slug) + "/incident-integrations/custody-review?" +
        new URLSearchParams({ incidentId }), { cache: "no-store" });
      const data: unknown = await r.json();
      if (!r.ok || !valid(data)) throw Error("ASSURANCE_CUSTODY_REVIEW_RESPONSE_INVALID");
      setReport(data);
    } catch (e) { setError(e instanceof Error ? e.message : "Consulta no disponible"); }
    finally { setBusy(false); }
  }
  function download() {
    if (!report) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
    const a = document.createElement("a"); a.href = url; a.download = "custody-review-" + incidentId + ".json";
    a.click(); URL.revokeObjectURL(url);
  }
  const rows = report?.rows.filter(r => (filter === "ALL" || r.status === filter) &&
    (!search || r.attemptId.includes(search) || r.manifestDigest?.includes(search))) ?? [];
  return <section aria-label="Estado de custodia">
    <h3>Estado actual de la custodia</h3>
    <button type="button" disabled={busy} onClick={() => void load()}>{busy ? "Conciliando…" : "Evaluar historial de custodia"}</button>
    {error && <p role="alert">{error}</p>}
    {report && <>
      <p>{report.evaluated} intentos, {report.distinctManifests} manifiestos distintos, {report.currentSources} fuentes actuales.</p>
      <p>Revisión de incidente: {report.incidentRevision}. Evaluado: {report.checkedAt}.</p>
      <p>{report.currentReviewCandidates} candidatos para revisión interna; no implica autorización ni validación de proveedores.</p>
      {report.truncated && <p role="alert">Historial limitado a los últimos 100 intentos. No acredita cobertura completa.</p>}
      <table><thead><tr><th>Situación</th><th>Intentos</th></tr></thead><tbody>
        {Object.entries(labels).map(([state, label]) => <tr key={state}><td>{label}</td><td>{report.counts[state as CustodyReviewState]}</td></tr>)}
      </tbody></table>
      <label>Vista<select value={view} onChange={e => setView(e.target.value as typeof view)}>
        <option value="ATTEMPTS">Intentos</option><option value="MANIFESTS">Manifiestos agrupados</option></select></label>
      {view === "ATTEMPTS" ? <>
        <label>Situación<select value={filter} onChange={e => setFilter(e.target.value as typeof filter)}>
          <option value="ALL">Todas</option>{Object.entries(labels).map(([s,l]) => <option key={s} value={s}>{l}</option>)}</select></label>
        <label>Buscar intento o huella<input value={search} maxLength={128} onChange={e => setSearch(e.target.value)} /></label>
        {rows.length === 0 && <p>No hay intentos coincidentes.</p>}
        <ul>{rows.map(r => <li key={r.attemptId}><details><summary>{r.attemptId} — {labels[r.status]}</summary>
          <dl><dt>Fecha</dt><dd>{r.checkedAt}</dd><dt>Firma</dt><dd>{r.attestation}</dd>
            <dt>Revisión importada</dt><dd>{r.sourceRevision ?? "No consta"}</dd>
            <dt>Inventario</dt><dd>{r.sourceStatus}</dd><dt>Coincidentes</dt><dd>{r.sourceCounts.MATCH}</dd>
            <dt>Modificados / añadidos / ausentes</dt><dd>{r.sourceCounts.CHANGED} / {r.sourceCounts.ADDED} / {r.sourceCounts.MISSING}</dd>
            <dt>Importador autorizado</dt><dd>{r.importerActive ? "Sí" : "No"}</dd>
            <dt>Confianza vigente</dt><dd>{r.trustCurrent ? "Sí" : "No"}</dd></dl>
          <ul>{r.blockers.map(code => <li key={code}>{code}</li>)}</ul>
          <p>Huella del recibo: <code>{r.receiptDigest}</code></p>
        </details></li>)}</ul>
      </> : <table><thead><tr><th>Manifiesto</th><th>Intentos</th><th>Variantes</th><th>Último estado</th><th>Candidatos</th></tr></thead>
        <tbody>{report.manifestGroups.map(g => <tr key={g.manifestDigest}><td><code>{g.manifestDigest}</code></td>
          <td>{g.attemptCount}</td><td>{g.inputVariants}</td><td>{labels[g.latestStatus]}</td><td>{g.currentlyEligible}</td></tr>)}</tbody></table>}
      <button type="button" onClick={download}>Exportar revisión de custodia JSON</button>
      <p>Huella: <code>{report.digest}</code></p>
    </>}
  </section>;
}
