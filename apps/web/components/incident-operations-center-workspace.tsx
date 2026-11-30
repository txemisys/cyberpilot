"use client";

import { useMemo, useState } from "react";
import type {
  OperationsCommandCenter, OperationsWork,
  OperationsPriority, OperationsKind, OperationsWarning,
} from "../lib/incident-operations-center-domain";
type Result = {
  center: OperationsCommandCenter;
  activity: Array<{
    recordId: string; kind: string; at: string;
    revision: number; state: string;
  }>;
  roleLoad: Array<{
    role: string; total: number; urgent: number;
    unassigned: number; review: number; evidenceDebt: number;
  }>;
  reviewQueue: OperationsWork[];
  providerWrites: 0; readOnly: true;
  directProviderVerified: false;
};
const priorities: OperationsPriority[] = ["P0", "P1", "P2", "P3"];
const kinds: OperationsKind[] = [
  "INVESTIGATION", "CORRELATION", "SHIFT", "VERIFICATION",
];
const titles: Record<OperationsKind, string> = {
  INVESTIGATION: "Investigaciones",
  CORRELATION: "Correlaciones",
  SHIFT: "Relevos",
  VERIFICATION: "Verificación de pruebas",
};
const urls: Record<OperationsKind, string> = {
  INVESTIGATION: "incident-persisted-investigations",
  CORRELATION: "incident-persisted-correlations",
  SHIFT: "incident-persisted-shift-handoffs",
  VERIFICATION: "incident-provider-proof",
};
function isResult(value: unknown): value is Result {
  if (!value || typeof value !== "object") return false;
  const o = value as Partial<Result>;
  return o.center?.schema === "cyberpilot.incident.operations.center.v1" &&
    Array.isArray(o.center.work) && Array.isArray(o.center.warnings) &&
    o.readOnly === true && o.providerWrites === 0 &&
    o.directProviderVerified === false;
}
function formatTime(v: string | null) {
  if (!v) return "Sin datos";
  const date = new Date(v);
  return Number.isFinite(date.getTime()) ?
    date.toLocaleString("es-ES") : "Fecha no disponible";
}
export function IncidentOperationsCenterWorkspace({ slug }: {
  slug: string;
}) {
  const [incidentId, setIncidentId] = useState("");
  const [result, setResult] = useState<Result | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [filterPriority, setFilterPriority] =
    useState<OperationsPriority[]>(priorities);
  const [filterKinds, setFilterKinds] =
    useState<OperationsKind[]>(kinds);
  const [filterReview, setFilterReview] = useState(false);
  const [filterAssigned, setFilterAssigned] = useState(
    "ALL" as "ALL" | "ASSIGNED" | "UNASSIGNED");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [warningsOnly, setWarningsOnly] = useState(false);
  const [view, setView] = useState(
    "WORK" as "WORK" | "RECORDS" | "ACTIVITY");
  const endpoint = "/api/organizations/" + encodeURIComponent(slug) +
    "/incident-integrations/operations-center";
  const valid = /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{3,127}$/.test(
    incidentId.trim());
  function query(format?: "csv" | "json") {
    const q = new URLSearchParams();
    q.set("incidentId", incidentId.trim());
    if (format) {
      q.set("format", format);
      q.set("download", "1");
    }
    return endpoint + "?" + q.toString();
  }
  async function load() {
    if (!valid || pending) return;
    setPending(true); setError(null);
    try {
      const response = await fetch(query(), { cache: "no-store",
        headers: { Accept: "application/json" } });
      const data: unknown = await response.json();
      if (!response.ok) {
        const code = data && typeof data === "object" &&
          "code" in data ? String(data.code) : "OPERATIONS_READ_FAILED";
        throw Error(code);
      }
      if (!isResult(data)) throw Error("OPERATIONS_RESPONSE_INVALID");
      if (data.center.incidentId !== incidentId.trim())
        throw Error("OPERATIONS_RESPONSE_CROSS_INCIDENT");
      setResult(data);
      setExpanded(null);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message :
        "OPERATIONS_SERVICE_UNAVAILABLE");
    } finally { setPending(false); }
  }
  function download(format: "csv" | "json") {
    if (!valid || pending) return;
    window.location.assign(query(format));
  }
  const filtered = useMemo(() =>
    (result?.center.work ?? []).filter(item =>
      filterPriority.includes(item.priority) &&
      filterKinds.includes(item.kind) &&
      (!filterReview || item.needsReview) &&
      (filterAssigned === "ALL" ||
        (filterAssigned === "ASSIGNED") === !!item.assigneeId)),
    [result, filterPriority, filterKinds, filterReview, filterAssigned]);
  const activeWarnings = useMemo(() =>
    (result?.center.warnings ?? []).filter(w => !warningsOnly ||
      ["P0", "P1"].includes(w.priority)),
    [result, warningsOnly]);
  return <section aria-label="Centro operativo de incidentes">
    <h2>Seleccionar incidente</h2>
    <p>El tablero resume expedientes persistidos. No autoriza
      operaciones externas ni deduce que una amenaza esté contenida.</p>
    <div className="form-grid">
      <label>Identificador del incidente
        <input value={incidentId} onChange={e => {
          setIncidentId(e.target.value); setResult(null);
        }} maxLength={128} placeholder="ID del incidente" />
      </label>
    </div>
    <div className="actions">
      <button type="button" disabled={!valid || pending}
        onClick={() => void load()}>
        {pending ? "Conciliando fuentes..." : "Consultar operaciones"}
      </button>
      <button type="button" disabled={!result || pending}
        onClick={() => download("csv")}>Exportar trabajo CSV</button>
      <button type="button" disabled={!result || pending}
        onClick={() => download("json")}>Exportar informe JSON</button>
    </div>
    {error && <p role="alert">{error}</p>}
    {result && <section aria-label="Estado de operaciones internas">
      <h2>Situación operativa</h2>
      <p role="status">{result.center.summary.totalRecords} expedientes;
        {result.center.summary.totalWork} acciones internas;
        {result.center.summary.dueReview} pendientes de revisión.</p>
      <p><strong>Estado:</strong> {result.center.health}.
        <strong> Revisión del incidente:</strong>
        {result.center.incidentRevision}.
        <strong> Cobertura:</strong>
        {result.center.inventoryComplete ?
          "Inventario interno recorrido" : "Desconocida"}.</p>
      <p>Huella de esta lectura: <code>{result.center.digest}</code></p>
      {(result.center.workTruncated ||
        result.center.warningsTruncated) && <p role="alert">
        Algunas entradas fueron truncadas por límites de capacidad.
        Las cifras agregadas corresponden al inventario recorrido.</p>}
      <h3>Indicadores internos</h3>
      <dl>
        <dt>Trabajo pendiente</dt>
        <dd>{result.center.summary.incompleteWork}</dd>
        <dt>Sin responsable confirmado</dt>
        <dd>{result.center.summary.unassignedWork}</dd>
        <dt>Requisitos de evidencia no satisfechos</dt>
        <dd>{result.center.summary.missingEvidence}</dd>
        <dt>Afirmaciones de proveedor no revisadas</dt>
        <dd>{result.center.summary.unverifiedProviderClaims}</dd>
        <dt>Última actividad interna</dt>
        <dd>{formatTime(result.center.summary.latestActivityAt)}</dd>
      </dl>
      <h3>Distribución de trabajo</h3>
      <table><thead><tr><th>Área</th><th>Expedientes</th>
      </tr></thead><tbody>
        {kinds.map(k => <tr key={k}>
          <td>{titles[k]}</td>
          <td>{result.center.summary.recordsByKind[k]}</td>
        </tr>)}
      </tbody></table>
      <h3>Alertas y riesgos pendientes</h3>
      <label><input type="checkbox" checked={warningsOnly}
        onChange={e => setWarningsOnly(e.target.checked)} />
        Mostrar solo P0 y P1</label>
      <ol>{activeWarnings.map((w: OperationsWarning) => <li key={w.id}>
        <strong>{w.priority} · {w.code}</strong>
        <p>{w.description}</p>
        <p>Revisor sugerido: {w.recommendedRole}.
          Registro: {w.recordId ?? "General"}.</p>
      </li>)}</ol>
      {!activeWarnings.length && <p>No hay avisos que coincidan
        con este filtro. No implica contención demostrada.</p>}
      <h3>Carga por rol</h3>
      <table><thead><tr><th>Rol</th><th>Total</th>
        <th>Urgentes</th><th>Sin asignar</th>
        <th>Revisión</th></tr></thead><tbody>
        {result.roleLoad.map(x => <tr key={x.role}>
          <td>{x.role}</td><td>{x.total}</td>
          <td>{x.urgent}</td><td>{x.unassigned}</td>
          <td>{x.review}</td>
        </tr>)}
      </tbody></table>
      <h3>Exploración</h3>
      <div className="actions">
        {(["WORK", "RECORDS", "ACTIVITY"] as const).map(x =>
          <button type="button" key={x}
            aria-pressed={view === x}
            onClick={() => setView(x)}>
            {x === "WORK" ? "Cola de trabajo" :
              x === "RECORDS" ? "Expedientes" : "Actividad"}
          </button>)}
      </div>
      {view === "WORK" && <section>
        <fieldset><legend>Prioridades</legend>
          {priorities.map(p => <label key={p}>
            <input type="checkbox" checked={filterPriority.includes(p)}
              onChange={e => setFilterPriority(old => e.target.checked ?
                [...old, p] : old.filter(x => x !== p))} />
            {p}</label>)}
        </fieldset>
        <fieldset><legend>Tipos de expediente</legend>
          {kinds.map(k => <label key={k}>
            <input type="checkbox" checked={filterKinds.includes(k)}
              onChange={e => setFilterKinds(old => e.target.checked ?
                [...old, k] : old.filter(x => x !== k))} />
            {titles[k]}</label>)}
        </fieldset>
        <label><input type="checkbox" checked={filterReview}
          onChange={e => setFilterReview(e.target.checked)} />
          Solo pendientes de revisión</label>
        <label>Asignación
          <select value={filterAssigned}
            onChange={e => setFilterAssigned(
              e.target.value as typeof filterAssigned)}>
            <option value="ALL">Todas</option>
            <option value="ASSIGNED">Asignadas</option>
            <option value="UNASSIGNED">Sin asignar</option>
          </select></label>
        <p role="status">{filtered.length} trabajos coincidentes.</p>
        <ol>{filtered.map(item => <li key={item.id}>
          <strong>{item.priority} · {item.title}</strong>
          <p>{item.state} · {titles[item.kind]} ·
            {item.assigneeId ?? "Sin responsable confirmado"}</p>
          <button type="button"
            aria-expanded={expanded === item.id}
            onClick={() => setExpanded(old =>
              old === item.id ? null : item.id)}>
            {expanded === item.id ? "Ocultar" : "Ver procedencia"}
          </button>
          {expanded === item.id && <dl>
            <dt>Registro persistido</dt><dd>{item.recordId}</dd>
            <dt>Fuente</dt><dd>{item.sourceId}</dd>
            <dt>Revisión</dt><dd>{item.revision}</dd>
            <dt>Evidencia pendiente</dt><dd>{item.evidenceDebt}</dd>
            <dt>Último cambio</dt><dd>{formatTime(item.updatedAt)}</dd>
            <dt>Proveedor confirmado</dt><dd>No</dd>
          </dl>}
        </li>)}</ol>
      </section>}
      {view === "RECORDS" && <table>
        <thead><tr><th>Expediente</th><th>Tipo</th>
          <th>Estado</th><th>Revisión</th>
          <th>Pendientes</th></tr></thead><tbody>
          {result.center.records.map(record => <tr key={record.id}>
            <td>{record.id}</td><td>{titles[record.kind]}</td>
            <td>{record.state}</td><td>{record.revision}</td>
            <td>{record.reviewCount + record.blockedCount}</td>
          </tr>)}
        </tbody></table>}
      {view === "ACTIVITY" && <ol>
        {result.activity.map(entry =>
          <li key={entry.recordId}>
            <strong>{titles[entry.kind as OperationsKind] ??
              entry.kind}</strong>
            <p>{entry.recordId} · {entry.state} ·
              revisión {entry.revision}</p>
            <p>{formatTime(entry.at)}</p>
          </li>)}
      </ol>}
      <details><summary>Alcance y limitaciones</summary>
        <ul>{result.center.sourceLimitations.map((x, i) =>
          <li key={i}>{x}</li>)}</ul>
        <p>No se han ejecutado operaciones del proveedor ni
          comprobado resultados LIVE en esta lectura.</p>
      </details>
      <h3>Expedientes especializados</h3>
      <ul>{kinds.map(k => <li key={k}>
        <a href={"/organizations/" + encodeURIComponent(slug) +
          "/" + urls[k]}>{titles[k]}</a>
      </li>)}</ul>
    </section>}
  </section>;
}
