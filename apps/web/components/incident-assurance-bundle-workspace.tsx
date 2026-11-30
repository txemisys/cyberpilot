"use client";

import { useMemo, useState } from "react";
import type {
  AssuranceManifest, AssuranceGap,
  AssuranceSource, AssurancePrivacy,
} from "../lib/incident-assurance-bundle-domain";
type Result = {
  manifest: AssuranceManifest;
  summary: {
    recordCount: number; eventCount: number; health: string;
    gaps: number; blockingGaps: number; merkleRoot: string;
    signed: false; independentReceiptsValidatedByAPI: 0;
  };
  coverage: Array<{ kind: string; records: number; events: number;
    localChainsConsistent: number; missing: boolean }>;
  gapQueue: AssuranceGap[];
  directProviderVerification: false;
  electronicallySigned: false; readOnly: true;
  limitations: string[];
};
function validResponse(value: unknown): value is Result {
  if (!value || typeof value !== "object") return false;
  const o = value as Partial<Result>;
  return o.manifest?.schema === "cyberpilot.incident.assurance.bundle.v1" &&
    Array.isArray(o.manifest.sources) &&
    Array.isArray(o.manifest.gaps) &&
    o.directProviderVerification === false &&
    o.electronicallySigned === false &&
    o.readOnly === true;
}
const titles: Record<string, string> = {
  INVESTIGATION: "Investigaciones",
  CORRELATION: "Hipótesis correlacionadas",
  SHIFT: "Relevos internos",
  VERIFICATION: "Registro de comprobaciones",
};
export function IncidentAssuranceBundleWorkspace({ slug, canInternal }: {
  slug: string; canInternal: boolean;
}) {
  const [incidentId, setIncidentId] = useState("");
  const [result, setResult] = useState<Result | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [privacy, setPrivacy] = useState<AssurancePrivacy>(
    "PSEUDONYMIZED");
  const [selectedKind, setSelectedKind] = useState("ALL");
  const [severity, setSeverity] = useState(
    "ALL" as "ALL" | "HIGH" | "MEDIUM" | "LOW");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [tab, setTab] = useState(
    "GAPS" as "GAPS" | "SOURCES" | "EVENTS");
  const endpoint = "/api/organizations/" + encodeURIComponent(slug) +
    "/incident-integrations/assurance-bundle";
  const valid = /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{3,127}$/.test(
    incidentId.trim());
  function query(format?: "json" | "sources-csv" | "gaps-csv") {
    const q = new URLSearchParams();
    q.set("incidentId", incidentId.trim());
    if (format) {
      q.set("format", format);
      q.set("download", "1");
    }
    q.set("privacy", format ? privacy : "PSEUDONYMIZED");
    return endpoint + "?" + q.toString();
  }
  async function load() {
    if (!valid || pending) return;
    setPending(true); setError(""); setResult(null);
    try {
      const response = await fetch(query(), {
        cache: "no-store", headers: { Accept: "application/json" },
      });
      const payload: unknown = await response.json();
      if (!response.ok) {
        const message = payload && typeof payload === "object" &&
          "code" in payload ? String(payload.code) :
          "ASSURANCE_READ_FAILED";
        throw Error(message);
      }
      if (!validResponse(payload))
        throw Error("ASSURANCE_RESPONSE_INVALID");
      if (payload.manifest.incidentId !== incidentId.trim())
        throw Error("ASSURANCE_RESPONSE_SCOPE_MISMATCH");
      setResult(payload);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message :
        "ASSURANCE_SERVICE_UNAVAILABLE");
    } finally { setPending(false); }
  }
  function download(format: "json" | "sources-csv" | "gaps-csv") {
    if (!valid || pending) return;
    window.location.assign(query(format));
  }
  const gaps = useMemo(() =>
    (result?.gapQueue ?? []).filter(x =>
      (selectedKind === "ALL" || x.kind === selectedKind) &&
      (severity === "ALL" || x.severity === severity)),
    [result, selectedKind, severity]);
  const sources = useMemo(() =>
    (result?.manifest.sources ?? []).filter(x =>
      selectedKind === "ALL" || x.kind === selectedKind),
    [result, selectedKind]);
  return <section aria-label="Paquete de auditoría del incidente">
    <h2>Generar paquete de garantías internas</h2>
    <p>Se comprueban las cadenas de eventos de los expedientes persistidos
      y se crea un manifiesto con huellas, cobertura y limitaciones.
      No se incluye el payload original y el resultado NO está firmado.</p>
    <label>Identificador del incidente
      <input value={incidentId} maxLength={128}
        onChange={e => { setIncidentId(e.target.value); setResult(null); }}
        placeholder="Identificador de caso" />
    </label>
    <button type="button" disabled={!valid || pending}
      onClick={() => void load()}>
      {pending ? "Verificando cadenas..." : "Generar manifiesto"}
    </button>
    {error && <p role="alert">{error}</p>}
    {result && <section aria-label="Resultado del manifiesto de auditoría">
      <h2>Resumen de consistencia local</h2>
      <p role="status">{result.summary.recordCount} registros,
        {result.summary.eventCount} eventos,
        {result.summary.gaps} brechas identificadas.</p>
      <p><strong>Integridad:</strong> {result.summary.health}.
        <strong> Brechas altas:</strong> {result.summary.blockingGaps}.
        <strong> Firma digital:</strong> no disponible.</p>
      <p>Digest del manifiesto: <code>{result.manifest.digest}</code></p>
      <p>Raíz Merkle: <code>{result.summary.merkleRoot}</code></p>
      <p>Las cadenas verificadas son internas. Una cadena consistente
        no demuestra que un proveedor ejecutara la remediación.</p>
      {!result.manifest.eventInventoryComplete &&
        <p role="alert">Inventario incompleto: el manifiesto no ofrece
          cobertura total del incidente.</p>}
      {!result.manifest.gapInventoryComplete &&
        <p role="alert">Se ha truncado el listado de brechas.</p>}
      <h3>Exportación controlada</h3>
      <label>Nivel de privacidad
        <select value={privacy} onChange={e =>
          setPrivacy(e.target.value as AssurancePrivacy)}>
          <option value="PSEUDONYMIZED">
            Referencias seudonimizadas</option>
          {canInternal && <option value="INTERNAL_IDENTIFIERS">
            Identificadores internos</option>}
        </select>
      </label>
      <div className="actions">
        <button type="button" onClick={() => download("json")}>
          Exportar manifiesto JSON
        </button>
        <button type="button" onClick={() => download("sources-csv")}>
          Exportar fuentes CSV
        </button>
        <button type="button" onClick={() => download("gaps-csv")}>
          Exportar brechas CSV
        </button>
      </div>
      <h3>Cobertura</h3>
      <table><thead><tr><th>Fuente</th><th>Registros</th>
        <th>Eventos</th><th>Cadenas consistentes</th>
      </tr></thead><tbody>{result.coverage.map(x => <tr key={x.kind}>
        <td>{titles[x.kind] ?? x.kind}</td>
        <td>{x.records}</td><td>{x.events}</td>
        <td>{x.localChainsConsistent}</td>
      </tr>)}</tbody></table>
      <h3>Explorar procedencia y brechas</h3>
      <div className="actions">
        {(["GAPS", "SOURCES", "EVENTS"] as const).map(x =>
          <button type="button" key={x} aria-pressed={tab === x}
            onClick={() => setTab(x)}>
            {x === "GAPS" ? "Brechas" :
              x === "SOURCES" ? "Fuentes" : "Eventos auditados"}
          </button>)}
      </div>
      <label>Filtrar por familia
        <select value={selectedKind} onChange={e =>
          setSelectedKind(e.target.value)}>
          <option value="ALL">Todas</option>
          {result.coverage.map(x =>
            <option key={x.kind} value={x.kind}>
              {titles[x.kind] ?? x.kind}</option>)}
        </select>
      </label>
      {tab === "GAPS" && <section>
        <label>Severidad
          <select value={severity} onChange={e =>
            setSeverity(e.target.value as typeof severity)}>
            <option value="ALL">Todas</option>
            <option value="HIGH">Alta</option>
            <option value="MEDIUM">Media</option>
            <option value="LOW">Baja</option>
          </select></label>
        <ol>{gaps.map(g => <li key={g.id}>
          <strong>{g.severity} · {g.category}</strong>
          <p>{g.explanation}</p>
          <button type="button" aria-expanded={expanded === g.id}
            onClick={() => setExpanded(old => old === g.id ? null : g.id)}>
            {expanded === g.id ? "Ocultar requisitos" : "Ver requisitos"}
          </button>
          {expanded === g.id && <p>{g.remediationNeeded}.
            Evidencia independiente:
            {g.requiresIndependentEvidence ? " requerida" :
              " revisar según contexto"}.</p>}
        </li>)}</ol>
      </section>}
      {tab === "SOURCES" && <table>
        <thead><tr><th>Expediente</th><th>Revisión</th>
          <th>Eventos</th><th>Integridad</th><th>Digest</th>
        </tr></thead><tbody>
          {sources.map((x: AssuranceSource) =>
            <tr key={x.recordId}><td>{x.recordId}</td>
              <td>{x.recordRevision}</td><td>{x.eventCount}</td>
              <td>{x.chainIntegrity}</td>
              <td><code>{x.recordDigest}</code></td></tr>)}
        </tbody></table>}
      {tab === "EVENTS" && <ol>
        {result.manifest.events.slice(0, 200).map(e =>
          <li key={e.id + "/" + e.revision}>
            {e.kind} · {e.action} · revisión {e.revision}
            <p>Actor: {e.actorReference}.
              Fecha: {e.occurredAt}</p>
          </li>)}
      </ol>}
      {tab === "EVENTS" && result.manifest.events.length > 200 &&
        <p role="status">Solo se muestran 200 eventos en pantalla.
          La exportación contiene todo el inventario verificado.</p>}
      <details><summary>Límites de autenticidad y privacidad</summary>
        <ul>{result.limitations.map((x, i) =>
          <li key={i}>{x}</li>)}</ul>
        <p>Las huellas no sustituyen una firma criptográfica externa,
          ni acreditan restauración, revocación o aislamiento real.</p>
      </details>
    </section>}
  </section>;
}
