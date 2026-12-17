"use client";
import { useState } from "react";
import type { IncidentSummary } from "../lib/incident-read-projection";
import type { ReleaseCommand, ReleaseEvent, ReleaseKind, ReleaseScope, ReleaseSelection,
  ReleaseSnapshot, DossierFormat } from "../lib/incident-release-domain";

type Preview = { scope: ReleaseScope; scopeDigest: string; blockers: string[]; internalAcceptanceOnly: true };
type Detail = { snapshot: ReleaseSnapshot; event: ReleaseEvent; currentScope: ReleaseScope;
  availability: { stale: boolean; expired: boolean; blockers: string[]; canApprove: boolean;
    canReject: boolean; canConsume: boolean; canRevoke: boolean };
  artifact?: { filename: string; mime: string; content: string } | null;
  replayed?: boolean; events?: ReleaseEvent[] };
type Index = { releases: Array<{ id: string; kind: ReleaseKind; state: string; revision: number;
  expiresAt: string; requestedByCurrentUser: boolean }>; nextOffset: number | null };
const labels: Record<ReleaseKind, string> = {
  DOSSIER_EXPORT: "Exportación de expediente",
  CUSTODY_REVIEW: "Reconciliación de custodia",
  RECOVERY_RELEASE: "Aceptación interna del ensayo de recuperación",
};
const validId = (s: string) => /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(s);
function download(artifact: NonNullable<Detail["artifact"]>) {
  const blob = new Blob([artifact.content], { type: artifact.mime });
  const href = URL.createObjectURL(blob);
  const a = document.createElement("a"); a.href = href; a.download = artifact.filename;
  a.click(); URL.revokeObjectURL(href);
}
function Source({ scope }: { scope: ReleaseScope }) {
  const s = scope.source;
  return <dl>
    <dt>Incidente</dt><dd>{scope.incidentId} · revisión {scope.incidentRevision}</dd>
    <dt>Huella de revisión</dt><dd><code>{scope.incidentDigest}</code></dd>
    <dt>Tipo</dt><dd>{labels[s.kind]}</dd>
    {s.kind === "DOSSIER_EXPORT" && <>
      <dt>Clasificación</dt><dd>{s.classification}</dd><dt>Formato</dt><dd>{s.format}</dd>
      <dt>Historial</dt><dd>{s.historyValid ? "Íntegro" : "No verificable"}</dd>
    </>}
    {s.kind === "CUSTODY_REVIEW" && <>
      <dt>Intento de importación</dt><dd>{s.attemptId}</dd>
      <dt>Consistencia</dt><dd>{s.consistency}</dd><dt>Atestación</dt><dd>{s.signatureStatus}</dd>
      <dt>Revisión declarada</dt><dd>{s.sourceRevision ?? "No registrada (reimportar)"}</dd>
      <dt>Conciliación de fuentes actuales</dt><dd>{s.reconciliationStatus}</dd>
      <dt>Configuración de confianza vigente</dt><dd>{s.trustCurrent ? "Sí" : "No"}</dd>
    </>}
    {s.kind === "RECOVERY_RELEASE" && <>
      <dt>Expediente</dt><dd>{s.drillId}</dd><dt>Entorno</dt><dd>{s.environment}</dd>
      <dt>Objetivos RPO / RTO</dt><dd>{s.rpoStatus} / {s.rtoStatus}</dd>
      <dt>Vigencia de recuperación</dt><dd>{s.readinessStatus}</dd>
      <dt>Revisión independiente</dt><dd>{s.reviewAccepted && s.reviewerActive ? "Aceptada" : "Pendiente"}</dd>
    </>}
  </dl>;
}
export function IncidentOperationalReleaseWorkspace({ slug, userId, initialIncidentId, canWrite }: {
  slug: string; userId: string; initialIncidentId: string; canWrite: boolean;
}) {
  const [incidentId, setIncidentId] = useState(initialIncidentId);
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [incidentOffset, setIncidentOffset] = useState<number | null>(0);
  const [kind, setKind] = useState<ReleaseKind>("DOSSIER_EXPORT");
  const [format, setFormat] = useState<DossierFormat>("JSON");
  const [sourceId, setSourceId] = useState("");
  const [sources, setSources] = useState<Array<{ id: string; description: string }>>([]);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [detail, setDetail] = useState<Detail | null>(null);
  const [index, setIndex] = useState<Index | null>(null);
  const [offset, setOffset] = useState(0);
  const [note, setNote] = useState("");
  const [lifetime, setLifetime] = useState("30");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [retry, setRetry] = useState<Record<string, unknown> | null>(null);
  const api = "/api/organizations/" + encodeURIComponent(slug);
  const endpoint = api + "/incident-integrations/operational-release";
  const valid = validId(incidentId.trim());
  function selection(): ReleaseSelection {
    return kind === "DOSSIER_EXPORT" ? { kind, format } :
      kind === "CUSTODY_REVIEW" ? { kind, attemptId: sourceId.trim() } :
        { kind, drillId: sourceId.trim() };
  }
  function resetScope() {
    setPreview(null); setDetail(null); setIndex(null); setOffset(0); setSources([]);
    setSourceId(""); setRetry(null); setMessage(""); setError("");
  }
  async function request(url: string, body?: Record<string, unknown>) {
    const response = await fetch(url, { cache: "no-store", ...(body ? {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    } : {}) });
    const value = await response.json();
    if (!response.ok) throw Error(value.code ?? "INCIDENT_RELEASE_UNAVAILABLE");
    return value;
  }
  async function work(task: () => Promise<void>) {
    if (busy) return;
    setBusy(true); setError(""); setMessage("");
    try { await task(); }
    catch (e) { setError(e instanceof Error ? e.message : "INCIDENT_RELEASE_UNAVAILABLE"); }
    finally { setBusy(false); }
  }
  async function listIncidents() {
    if (incidentOffset === null) return;
    const value = await request(api + "/guided-incidents?limit=30&offset=" + incidentOffset);
    const data = value.data as { summaries: IncidentSummary[]; nextOffset: number | null };
    if (!Array.isArray(data.summaries)) throw Error("INCIDENT_RELEASE_RESPONSE_INVALID");
    setIncidents(previous => [...previous, ...data.summaries.filter(x => !previous.some(y => y.id === x.id))]);
    setIncidentOffset(data.nextOffset);
  }
  async function listSources() {
    if (kind === "DOSSIER_EXPORT") return;
    const suffix = kind === "CUSTODY_REVIEW" ? "assurance-import" : "recovery-drill";
    const value = await request(api + "/incident-integrations/" + suffix + "?" +
      new URLSearchParams({ incidentId: incidentId.trim(), limit: "25" }));
    if (kind === "CUSTODY_REVIEW") {
      const rows = value.receipts as Array<{ attemptId: string; result: { status: string }; checkedAt: string }>;
      setSources(rows.map(row => ({ id: row.attemptId, description: row.result.status + " · " + row.checkedAt })));
    } else {
      const rows = value.drills as Array<{ id: string; state: string; environment: string }>;
      setSources(rows.map(row => ({ id: row.id, description: row.state + " · " + row.environment })));
    }
    setMessage("Fuentes consultadas (hasta 25).");
  }
  async function previewSource() {
    const result = await request(endpoint, { operation: "PREVIEW", incidentId: incidentId.trim(), selection: selection() });
    setPreview(result as Preview); setDetail(null); setRetry(null);
    setMessage("Ámbito calculado desde registros persistidos.");
  }
  async function list(next = 0) {
    const data = await request(endpoint + "?" + new URLSearchParams({
      incidentId: incidentId.trim(), offset: String(next), limit: "20",
    }));
    setIndex(data as Index); setOffset(next);
  }
  async function open(id: string) {
    const result = await request(endpoint + "?" + new URLSearchParams({ incidentId: incidentId.trim(), releaseId: id }));
    setDetail(result as Detail); setPreview(null); setRetry(null); setNote("");
  }
  async function send(body: Record<string, unknown>) {
    setRetry(body);
    const result = await request(endpoint, body) as Detail;
    setDetail({ ...result, artifact: null }); setPreview(null); setRetry(null); setNote("");
    if (result.artifact) {
      download(result.artifact);
      setMessage("Expediente descargado. La autorización de un solo uso ha sido consumida.");
    } else setMessage(result.replayed ? "Comando ya registrado; no se ha reemitido ningún expediente." :
      "Cambio persistido y verificado.");
    await list();
  }
  function requestRelease() {
    if (!preview || !canWrite) return;
    void work(() => send({ operation: "REQUEST", incidentId: incidentId.trim(), releaseId: crypto.randomUUID(),
      commandId: crypto.randomUUID(), scopeDigest: preview.scopeDigest, selection: selection(),
      reason: note, lifetimeMinutes: Number(lifetime) }));
  }
  function mutate(kind: ReleaseCommand["kind"]) {
    if (!detail || !canWrite) return;
    let command: ReleaseCommand;
    if (kind === "REVOKE") command = { kind, note };
    else if (kind === "CONSUME") command = { kind, scopeDigest: detail.snapshot.scopeDigest };
    else command = { kind, scopeDigest: detail.snapshot.scopeDigest, note };
    void work(() => send({ operation: "MUTATE", incidentId: incidentId.trim(), releaseId: detail.snapshot.id,
      commandId: crypto.randomUUID(), expectedRevision: detail.snapshot.revision, command }));
  }
  return <section aria-label="Autorizaciones internas de liberación">
    <fieldset disabled={busy}><legend>Seleccionar incidente</legend>
      <label>Identificador del incidente para liberación<input value={incidentId} maxLength={128}
        onChange={e => { setIncidentId(e.target.value); resetScope(); }} /></label>
      <button type="button" disabled={incidentOffset === null} onClick={() => void work(listIncidents)}>
        Consultar incidentes</button>
      {incidents.length > 0 && <label>Incidentes disponibles<select value={incidentId}
        onChange={e => { setIncidentId(e.target.value); resetScope(); }}>
        <option value="">Seleccionar</option>{incidents.map(i =>
          <option key={i.id} value={i.id}>{i.type} · {i.status} · {i.id}</option>)}</select></label>}
      <button type="button" disabled={!valid} onClick={() => void work(() => list())}>Consultar autorizaciones</button>
    </fieldset>
    {index && <section><h2>Autorizaciones registradas</h2>
      {index.releases.length === 0 ? <p>No hay solicitudes.</p> :
        <table><thead><tr><th>Tipo</th><th>Estado</th><th>Caducidad</th><th>Detalle</th></tr></thead>
          <tbody>{index.releases.map(row => <tr key={row.id}>
            <td>{labels[row.kind]}</td><td>{row.state} · r{row.revision}</td><td>{row.expiresAt}</td>
            <td><button type="button" disabled={busy} onClick={() => void work(() => open(row.id))}>
              {row.id}{row.requestedByCurrentUser ? " (propia)" : ""}</button></td>
          </tr>)}</tbody></table>}
      <button type="button" disabled={busy || offset === 0} onClick={() => void work(() => list(Math.max(0, offset - 20)))}>Anterior</button>
      <button type="button" disabled={busy || index.nextOffset === null}
        onClick={() => { if (index.nextOffset !== null) void work(() => list(index.nextOffset!)); }}>Siguiente</button>
    </section>}
    <fieldset disabled={busy || !valid}><legend>Preparar ámbito de autorización</legend>
      <label>Tipo de liberación<select value={kind} onChange={e => {
        setKind(e.target.value as ReleaseKind); setPreview(null); setSourceId(""); setSources([]); setRetry(null);
      }}>{Object.entries(labels).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></label>
      {kind === "DOSSIER_EXPORT" ? <label>Formato<select value={format} onChange={e => {
        setFormat(e.target.value as DossierFormat); setPreview(null); setRetry(null);
      }}>{["JSON", "CSV", "MARKDOWN"].map(x => <option key={x}>{x}</option>)}</select></label> : <>
        <label>{kind === "CUSTODY_REVIEW" ? "Identificador de intento de custodia" : "Identificador de ensayo"}
          <input value={sourceId} maxLength={128} onChange={e => { setSourceId(e.target.value); setPreview(null); setRetry(null); }} /></label>
        <button type="button" onClick={() => void work(listSources)}>Consultar fuentes disponibles</button>
        {sources.length > 0 && <label>Fuentes<select value={sourceId} onChange={e => {
          setSourceId(e.target.value); setPreview(null); setRetry(null);
        }}><option value="">Seleccionar</option>{sources.map(s => <option key={s.id} value={s.id}>{s.id} · {s.description}</option>)}</select></label>}
      </>}
      <button type="button" disabled={kind !== "DOSSIER_EXPORT" && !validId(sourceId.trim())}
        onClick={() => void work(previewSource)}>Calcular ámbito</button>
    </fieldset>
    {preview && <section><h2>Ámbito de solicitud</h2><Source scope={preview.scope} />
      <p>Huella: <code>{preview.scopeDigest}</code></p>
      {!!preview.blockers.length && <ul>{preview.blockers.map(x => <li key={x}>{x}</li>)}</ul>}
      {canWrite && <fieldset disabled={busy}><legend>Solicitar revisión independiente</legend>
        <label>Motivo interno (sin secretos)<textarea value={note} maxLength={600} onChange={e => setNote(e.target.value)} /></label>
        <label>Vigencia (minutos)<input type="number" min="5" max="120" value={lifetime} onChange={e => setLifetime(e.target.value)} /></label>
        <button type="button" disabled={note.trim().length < 15 || !/^\d+$/.test(lifetime) ||
          Number(lifetime) < 5 || Number(lifetime) > 120} onClick={requestRelease}>Crear solicitud</button>
      </fieldset>}
    </section>}
    {detail && <section aria-label="Detalle de autorización">
      <h2>Autorización: {detail.snapshot.state}</h2>
      <p>ID: {detail.snapshot.id} · revisión {detail.snapshot.revision} ·
        {detail.snapshot.requesterId === userId ? " solicitud propia" : " otro solicitante"}</p>
      <p>Caduca: {detail.snapshot.expiresAt}</p>
      <Source scope={detail.snapshot.scope} />
      <p>Motivo: {detail.snapshot.reason}</p>
      {detail.snapshot.review && <p>Revisión: {detail.snapshot.review.decision} · {detail.snapshot.review.note}</p>}
      {detail.availability.blockers.length > 0 && <ul>{detail.availability.blockers.map(x => <li key={x}>{x}</li>)}</ul>}
      {detail.events && <details><summary>Historial ({detail.events.length})</summary>
        <ol>{detail.events.map(e => <li key={e.digest}>{e.operation} · {e.at} · <code>{e.digest}</code></li>)}</ol></details>}
      {canWrite && <fieldset disabled={busy}><legend>Decisiones autorizadas</legend>
        {(detail.availability.canApprove || detail.availability.canReject || detail.availability.canRevoke) &&
          <label>Justificación de la decisión<textarea value={note} maxLength={600} onChange={e => setNote(e.target.value)} /></label>}
        <button type="button" disabled={!detail.availability.canApprove || note.trim().length < 15}
          onClick={() => mutate("APPROVE")}>Aprobar independientemente</button>
        <button type="button" disabled={!detail.availability.canReject || note.trim().length < 15}
          onClick={() => mutate("REJECT")}>Rechazar</button>
        <button type="button" disabled={!detail.availability.canRevoke || note.trim().length < 15}
          onClick={() => mutate("REVOKE")}>Revocar</button>
        <button type="button" disabled={!detail.availability.canConsume}
          onClick={() => mutate("CONSUME")}>{detail.snapshot.scope.source.kind === "DOSSIER_EXPORT" ?
          "Consumir y descargar expediente" : "Registrar aceptación interna"}</button>
      </fieldset>}
      <button type="button" disabled={busy} onClick={() => void work(() => open(detail.snapshot.id))}>Revalidar estado actual</button>
    </section>}
    {error && <p role="alert">{error}</p>}
    {message && <p role="status">{message}</p>}
    {retry && <button type="button" disabled={busy} onClick={() => void work(() => send(retry))}>Reintentar mismo comando</button>}
  </section>;
}
