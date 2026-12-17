"use client";
import { useState } from "react";
import type { AccessMode, AccessOperation } from "../lib/incident-access-matrix";
import type { IncidentSummary } from "../lib/incident-read-projection";
import type { OperationsSummary } from "../lib/incident-operations-center-domain";
import { IncidentRecoveryReadinessPanel } from "./incident-recovery-readiness-panel";

type Capability = { operation: AccessOperation; mode: AccessMode; allowed: boolean; code: string;
  description: string; decisionDigest: string };
type Review = { schema: "cyberpilot.incident.access.review.v1"; incident: IncidentSummary;
  role: string; checkedAt: string; capabilities: Capability[]; providerWritesAuthorized: false; internalPolicyOnly: true };
type Operations = { schema: "cyberpilot.incident.operations.summary.v1"; incidentId: string;
  incidentRevision: number; health: string; summary: OperationsSummary; inventoryComplete: boolean;
  workTruncated: boolean; warningsTruncated: boolean; providerWrites: 0; independentProviderVerification: false };
type ReleaseIndex = { schema: "cyberpilot.incident.release.index.v1"; incidentId: string;
  releases: Array<{ id: string; state: string; kind: string; revision: number; expiresAt: string; updatedAt: string }>;
  nextOffset: number | null; providerWritesAuthorized: false };
const labels: Record<AccessMode, string> = { DENIED: "Denegado", SUMMARY: "Resumen", PSEUDONYMIZED: "Seudonimizado",
  FULL: "Detalle", MUTATION: "Operación interna", RELEASE_REQUIRED: "Liberación requerida" };
const validId = (v: string) => /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
function isReview(value: unknown, incidentId: string): value is Review {
  if (!value || typeof value !== "object") return false;
  const x = value as Review;
  return x.schema === "cyberpilot.incident.access.review.v1" && x.incident?.id === incidentId &&
    x.incident?.rawEvidenceIncluded === false && x.internalPolicyOnly === true && x.providerWritesAuthorized === false &&
    Array.isArray(x.capabilities) && x.capabilities.length === 21 &&
    x.capabilities.every(c => Object.hasOwn(labels, c.mode) && typeof c.allowed === "boolean" &&
      /^[a-f0-9]{64}$/.test(c.decisionDigest));
}
export function IncidentAccessReviewWorkspace({ slug, initialIncidentId = "", auditOnly = false }: {
  slug: string; initialIncidentId?: string; auditOnly?: boolean;
}) {
  const [incidentId, setIncidentId] = useState(initialIncidentId);
  const [review, setReview] = useState<Review | null>(null);
  const [ops, setOps] = useState<Operations | null>(null);
  const [releases, setReleases] = useState<ReleaseIndex | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [mode, setMode] = useState<AccessMode | "ALL">("ALL");
  const endpoint = "/api/organizations/" + encodeURIComponent(slug) + "/incident-integrations/";
  const scope = incidentId.trim();
  async function get(path: string, extra = "") {
    const response = await fetch(endpoint + path + "?incidentId=" + encodeURIComponent(scope) + extra, { cache: "no-store" });
    const data: unknown = await response.json();
    if (!response.ok) throw Error(data && typeof data === "object" && "code" in data ? String(data.code) : "Consulta no disponible");
    return data;
  }
  async function load() {
    if (busy || !validId(scope)) return;
    setBusy(true); setError(""); setReview(null); setOps(null); setReleases(null);
    try {
      const value = await get("access-review");
      if (!isReview(value, scope)) throw Error("INCIDENT_ACCESS_RESPONSE_INVALID");
      setReview(value);
      if (auditOnly) {
        const [operations, release] = await Promise.all([get("operations-center"), get("operational-release")]);
        const o = operations as Operations, r = release as ReleaseIndex;
        if (o.schema !== "cyberpilot.incident.operations.summary.v1" || o.incidentId !== scope ||
            o.providerWrites !== 0 || o.independentProviderVerification !== false ||
            r.schema !== "cyberpilot.incident.release.index.v1" || r.incidentId !== scope ||
            r.providerWritesAuthorized !== false || !Array.isArray(r.releases))
          throw Error("INCIDENT_AUDIT_SUMMARY_INVALID");
        setOps(o); setReleases(r);
      }
    } catch (e) { setReview(null); setOps(null); setReleases(null); setError(e instanceof Error ? e.message : "Error de consulta"); }
    finally { setBusy(false); }
  }
  async function next() {
    if (!releases || releases.nextOffset === null || busy) return;
    setBusy(true); setError("");
    try {
      const r = await get("operational-release", "&offset=" + releases.nextOffset) as ReleaseIndex;
      if (r.schema !== releases.schema || r.incidentId !== scope || r.providerWritesAuthorized !== false || !Array.isArray(r.releases))
        throw Error("INCIDENT_AUDIT_SUMMARY_INVALID");
      setReleases(r);
    } catch (e) { setReleases(null); setError(e instanceof Error ? e.message : "Error de consulta"); }
    finally { setBusy(false); }
  }
  return <section aria-label="Revisión de permisos de incidente">
    <label>Identificador del incidente
      <input value={incidentId} disabled={busy} maxLength={128} onChange={e => {
        setIncidentId(e.target.value); setReview(null); setOps(null); setReleases(null); setError("");
      }} />
    </label>
    <button type="button" disabled={busy || !validId(scope)} onClick={() => void load()}>
      {busy ? "Verificando acceso…" : "Consultar permisos vigentes"}</button>
    {error && <p role="alert">{error}</p>}
    {review && <>
      <h2>Permisos efectivos del incidente</h2>
      <p>Rol: {review.role} · Revisión {review.incident.revision} · Clasificación: {review.incident.classification}</p>
      <p>Comprobado: {review.checkedAt}. La evaluación no sustituye la autorización al ejecutar cada operación.</p>
      <label>Filtrar permisos
        <select value={mode} onChange={e => setMode(e.target.value as typeof mode)}>
          <option value="ALL">Todos</option>
          {Object.entries(labels).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
        </select>
      </label>
      <table><thead><tr><th>Operación</th><th>Acceso</th><th>Motivo</th></tr></thead><tbody>
        {review.capabilities.filter(c => mode === "ALL" || c.mode === mode).map(c => <tr key={c.operation}>
          <th>{c.operation}</th><td>{labels[c.mode]}</td><td><details><summary>{c.code}</summary>
            <p>{c.description}</p><code>{c.decisionDigest}</code></details></td>
        </tr>)}</tbody></table>
      {ops && <section><h2>Resumen operativo</h2><p>Estado: {ops.health}. Revisión: {ops.incidentRevision}.</p>
        <dl><dt>Expedientes</dt><dd>{ops.summary.totalRecords}</dd><dt>Trabajo pendiente</dt><dd>{ops.summary.incompleteWork}</dd>
          <dt>Revisiones pendientes</dt><dd>{ops.summary.dueReview}</dd><dt>Pruebas pendientes</dt><dd>{ops.summary.missingEvidence}</dd></dl>
        {(!ops.inventoryComplete || ops.workTruncated || ops.warningsTruncated) && <p role="alert">Cobertura limitada.</p>}
      </section>}
      {releases && <section><h2>Autorizaciones internas</h2>
        <table><thead><tr><th>Referencia</th><th>Tipo</th><th>Estado</th><th>Vigencia</th></tr></thead><tbody>
          {releases.releases.map(r => <tr key={r.id}><td>{r.id}</td><td>{r.kind}</td><td>{r.state}</td><td>{r.expiresAt}</td></tr>)}
        </tbody></table>
        <button type="button" disabled={busy || releases.nextOffset === null} onClick={() => void next()}>Siguiente página</button>
      </section>}
      {auditOnly && <IncidentRecoveryReadinessPanel key={scope} slug={slug} incidentId={scope} />}
    </>}
  </section>;
}
