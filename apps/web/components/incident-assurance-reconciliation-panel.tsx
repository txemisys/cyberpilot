"use client";
import { useState } from "react";
import type { CustodyReconciliation, ReconciliationStatus } from "../lib/incident-assurance-reconciliation-domain";
type Result = {
  reconciliation: CustodyReconciliation; attemptId: string; receiptDigest: string;
  receiptStatus: string; signatureStatus: string; trustCurrent: boolean; incidentMatches: boolean;
  currentIncidentRevision: number; importedIncidentRevision: number | null;
  internalReviewEligible: boolean; providerEffectsVerified: false;
};
const statuses: Record<ReconciliationStatus, string> = {
  MATCH: "Coincidente", ADDED: "Añadida", MISSING: "Ausente", CHANGED: "Modificada",
};
function validResult(value: unknown, attempt: string): value is Result {
  if (!value || typeof value !== "object") return false;
  const r = value as Result;
  return r.attemptId === attempt && r.providerEffectsVerified === false &&
    r.reconciliation?.schema === "cyberpilot.assurance.reconciliation.v1" &&
    ["MATCH", "DRIFT", "NOT_CAPTURED"].includes(r.reconciliation.status) &&
    Array.isArray(r.reconciliation.differences) && r.reconciliation.differences.length <= 400 &&
    r.reconciliation.originalIdentifiersIncluded === false && r.reconciliation.providerEffectsVerified === false;
}
export function IncidentAssuranceReconciliationPanel({ slug, incidentId, attemptId }: {
  slug: string; incidentId: string; attemptId: string;
}) {
  const [result, setResult] = useState<Result | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<"ALL" | ReconciliationStatus>("ALL");
  const [page, setPage] = useState(0);
  async function refresh() {
    if (busy) return;
    setBusy(true); setError(""); setResult(null); setPage(0);
    try {
      const url = "/api/organizations/" + encodeURIComponent(slug) + "/incident-integrations/assurance-reconciliation?" +
        new URLSearchParams({ incidentId, attemptId });
      const response = await fetch(url, { cache: "no-store" });
      const value: unknown = await response.json();
      if (!response.ok) throw Error(value && typeof value === "object" && "code" in value ?
        String(value.code) : "ASSURANCE_RECONCILIATION_UNAVAILABLE");
      if (!validResult(value, attemptId)) throw Error("ASSURANCE_RECONCILIATION_RESPONSE_INVALID");
      setResult(value);
    } catch (e) { setError(e instanceof Error ? e.message : "ASSURANCE_RECONCILIATION_UNAVAILABLE"); }
    finally { setBusy(false); }
  }
  const rows = result?.reconciliation.differences.filter(row => filter === "ALL" || row.status === filter) ?? [];
  function download() {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob), a = document.createElement("a");
    a.href = url; a.download = "reconciliation-" + attemptId + ".json"; a.click(); URL.revokeObjectURL(url);
  }
  return <section aria-label="Reconciliación del recibo con registros actuales">
    <h3>Conciliación con inventario actual</h3>
    <p>Compara los hashes y secuencias del manifiesto con las cadenas duraderas actuales;
      no vuelve a autenticar el contenido original ni demuestra efectos externos.</p>
    <button type="button" disabled={busy} onClick={() => void refresh()}>Reconciliar fuentes actuales</button>
    {error && <p role="alert">{error}</p>}
    {result && <>
      <p role="status">Resultado: {result.reconciliation.status === "MATCH" ? "Inventario coincidente" :
        result.reconciliation.status === "DRIFT" ? "Inventario modificado" : "Inventario histórico no capturado"}</p>
      <dl><dt>Revisión importada / actual</dt>
        <dd>{result.importedIncidentRevision ?? "Desconocida"} / {result.currentIncidentRevision}</dd>
        <dt>Revisión coincidente</dt><dd>{result.incidentMatches ? "Sí" : "No"}</dd>
        <dt>Confianza vigente</dt><dd>{result.trustCurrent ? "Sí" : "No"}</dd>
        <dt>Revisión interna posible</dt><dd>{result.internalReviewEligible ? "Sí, requiere aprobación independiente" : "No"}</dd>
        <dt>Fuentes importadas / actuales</dt><dd>{result.reconciliation.importedCount ?? "Desconocidas"} / {result.reconciliation.currentCount}</dd>
        <dt>Huella de comparación</dt><dd><code>{result.reconciliation.digest}</code></dd>
      </dl>
      <label>Filtrar diferencias<select value={filter} onChange={e => { setFilter(e.target.value as typeof filter); setPage(0); }}>
        <option value="ALL">Todas ({result.reconciliation.differences.length})</option>
        {Object.entries(statuses).map(([key, label]) =>
          <option key={key} value={key}>{label} ({result.reconciliation.counts[key as ReconciliationStatus]})</option>)}
      </select></label>
      {rows.length === 0 ? <p>No hay filas para este filtro.</p> :
        <table><thead><tr><th>Referencia</th><th>Tipo</th><th>Resultado</th>
          <th>Revisión anterior / actual</th><th>Cambios</th></tr></thead>
          <tbody>{rows.slice(page * 20, (page + 1) * 20).map(row => <tr key={row.reference}>
            <td><code>{row.reference}</code></td><td>{row.kind}</td><td>{statuses[row.status]}</td>
            <td>{row.importedRevision ?? "—"} / {row.currentRevision ?? "—"}</td>
            <td>{row.changedFields.join(", ") || "—"}</td>
          </tr>)}</tbody></table>}
      <button type="button" disabled={page === 0} onClick={() => setPage(page - 1)}>Anterior</button>
      <button type="button" disabled={(page + 1) * 20 >= rows.length} onClick={() => setPage(page + 1)}>Siguiente</button>
      <button type="button" onClick={download}>Exportar comparación JSON</button>
      <p><a href={"/organizations/" + encodeURIComponent(slug) + "/incident-operational-release?incidentId=" +
        encodeURIComponent(incidentId)}>Solicitar liberación interna</a></p>
    </>}
  </section>;
}
