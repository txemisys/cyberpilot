"use client";

import { useState } from "react";
import { IncidentRecoveryReadinessPanel } from "./incident-recovery-readiness-panel";
import type {
  RecoveryAction, RecoveryDrill, RecoveryEnvironment, RecoveryEvent,
  RecoveryMeasurement, RecoveryMetrics, RecoveryObjective, RecoveryObservation,
  RecoveryTier, RecoveryTimingAssessment,
} from "../lib/incident-recovery-drill-domain";

type RecoveryDetail = {
  schema: "cyberpilot.incident.recovery.export.v1";
  snapshot: RecoveryDrill;
  events: RecoveryEvent[];
  metrics: RecoveryMetrics;
  timing: RecoveryTimingAssessment;
  observationDigest: string;
  providerWrites: 0;
  managedRecoveryVerified: false;
  digest: string;
};
type RecoveryIndex = {
  schema: "cyberpilot.incident.recovery.index.v1";
  incidentId: string;
  offset: number;
  nextOffset: number | null;
  drills: Array<Pick<RecoveryDrill, "id" | "state" | "revision" | "environment" | "objective" |
    "operatorId" | "createdAt" | "updatedAt"> & { metrics: RecoveryMetrics; digest: string }>;
  managedRecoveryVerified: false;
  providerWrites: 0;
};
const validId = (v: string) => /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
const validDigest = (v: string) => /^[a-f0-9]{64}$/.test(v);
const tiers: RecoveryTier[] = ["CRITICAL", "IMPORTANT", "STANDARD"];
const objectives: Record<RecoveryTier, RecoveryObjective> = {
  CRITICAL: { tier: "CRITICAL", rpoMinutes: 15, rtoMinutes: 60 },
  IMPORTANT: { tier: "IMPORTANT", rpoMinutes: 60, rtoMinutes: 240 },
  STANDARD: { tier: "STANDARD", rpoMinutes: 1440, rtoMinutes: 1440 },
};
function isDetail(v: unknown): v is RecoveryDetail {
  if (!v || typeof v !== "object") return false;
  const x = v as RecoveryDetail;
  return x.schema === "cyberpilot.incident.recovery.export.v1" &&
    x.snapshot?.schema === "cyberpilot.incident.recovery.drill.v1" &&
    Number.isSafeInteger(x.snapshot.revision) &&
    Array.isArray(x.events) && x.events.length === x.snapshot.revision &&
    x.providerWrites === 0 && x.managedRecoveryVerified === false &&
    x.snapshot.managedRecoveryVerified === false &&
    x.metrics?.managedRecoveryVerified === false &&
    !!x.metrics.rpo && !!x.metrics.rto && x.timing?.schema === "cyberpilot.recovery.timing.v1" &&
    validDigest(x.digest) && validDigest(x.observationDigest);
}
function dateValue(value: string): string {
  if (!value || !Number.isFinite(Date.parse(value))) throw Error("RECOVERY_TIMESTAMP_INVALID");
  return new Date(value).toISOString();
}
function localTime(): string {
  const d = new Date();
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
function measurement(m: RecoveryMeasurement) {
  return m.minutes === null ? "Desconocido" : m.minutes.toFixed(2) + " min";
}
function Metrics({ metrics }: { metrics: RecoveryMetrics }) {
  return <section aria-label="Mediciones de recuperación">
    <h3>RPO y RTO</h3>
    <table><thead><tr><th>Indicador</th><th>Objetivo</th><th>Observado</th><th>Resultado</th></tr></thead>
      <tbody><tr><td>RPO</td><td>{metrics.rpo.objectiveMinutes} min</td>
        <td>{measurement(metrics.rpo)}</td><td>{metrics.rpo.status}</td></tr>
      <tr><td>RTO</td><td>{metrics.rto.objectiveMinutes} min</td>
        <td>{measurement(metrics.rto)}</td><td>{metrics.rto.status}</td></tr></tbody>
    </table>
    <p>Procedencia: {metrics.provenance}. Revisión independiente interna:
      {metrics.independentReview ? " aceptada" : " no acreditada"}.</p>
    <p>La medición de un ensayo no demuestra recuperación gestionada real.</p>
  </section>;
}
function Timing({ timing }: { timing: RecoveryTimingAssessment }) {
  const rows = [
    ["Backup", timing.backupObservedAt, timing.backupSourceUsable, timing.backupRecordingLagMinutes],
    ["Interrupción", timing.disruptionObservedAt, timing.disruptionSourceUsable, timing.startRecordingLagMinutes],
    ["Recuperación", timing.completionObservedAt, timing.completionSourceUsable, timing.completionRecordingLagMinutes],
  ] as const;
  return <section aria-label="Calidad temporal">
    <h3>Observaciones y registro</h3>
    <table><thead><tr><th>Evidencia</th><th>Hora observada</th><th>Utilizable</th><th>Desfase (min)</th></tr></thead>
      <tbody>{rows.map(([label, at, usable, delay]) => <tr key={label}>
        <th>{label}</th><td>{at ?? "Sin observación"}</td><td>{usable ? "Sí" : "No"}</td>
        <td>{delay === null ? "—" : delay.toFixed(2)}</td>
      </tr>)}</tbody></table>
    {timing.issues.length > 0 && <ul>{timing.issues.map(issue => <li key={issue}>{issue}</li>)}</ul>}
    <p>Una hora de registro no sustituye a la observación del resultado.</p>
  </section>;
}
function History({ detail }: { detail: RecoveryDetail }) {
  return <details><summary>Historial encadenado ({detail.events.length})</summary>
    <table><thead><tr><th>Revisión</th><th>Acción</th><th>Fecha</th><th>Actor</th><th>Huella</th></tr></thead>
      <tbody>{detail.events.map(e => <tr key={e.revision}>
        <td>{e.revision}</td><td>{e.action}</td><td>{e.at}</td><td>{e.actorId}</td>
        <td><code>{e.digest}</code></td>
      </tr>)}</tbody></table>
    <p>Huella del expediente: <code>{detail.digest}</code></p>
  </details>;
}
export function IncidentRecoveryDrillWorkspace({ slug, userId, canWrite }: {
  slug: string; userId: string; canWrite: boolean;
}) {
  const [incidentId, setIncidentId] = useState("");
  const [drillId, setDrillId] = useState("");
  const [index, setIndex] = useState<RecoveryIndex | null>(null);
  const [detail, setDetail] = useState<RecoveryDetail | null>(null);
  const [tier, setTier] = useState<RecoveryTier>("CRITICAL");
  const [rpo, setRpo] = useState("15");
  const [rto, setRto] = useState("60");
  const [environment, setEnvironment] = useState<RecoveryEnvironment>("CI_SIMULATED");
  const [backupAt, setBackupAt] = useState("");
  const [backupDigest, setBackupDigest] = useState("");
  const [disruptionAt, setDisruptionAt] = useState("");
  const [observationAt, setObservationAt] = useState("");
  const [referenceDigest, setReferenceDigest] = useState("");
  const [note, setNote] = useState("");
  const [decision, setDecision] = useState<"ACCEPT" | "REJECT">("ACCEPT");
  const [readinessVersion, setReadinessVersion] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [retry, setRetry] = useState<{ path: string; body: string } | null>(null);
  const scopeValid = validId(incidentId.trim()) && validId(drillId.trim());
  const endpoint = "/api/organizations/" + encodeURIComponent(slug) + "/incident-integrations/recovery-drill";
  function path() {
    return endpoint + "?" + new URLSearchParams({
      incidentId: incidentId.trim(), drillId: drillId.trim(),
    });
  }
  function reset() {
    setDetail(null); setError(""); setStatus(""); setRetry(null);
    setBackupAt(""); setBackupDigest(""); setDisruptionAt("");
    setObservationAt(""); setReferenceDigest(""); setNote("");
  }
  async function request(url: string, init?: RequestInit) {
    const response = await fetch(url, { ...init, cache: "no-store" });
    const data: unknown = await response.json();
    if (!response.ok) {
      throw Error(data && typeof data === "object" && "code" in data ?
        String(data.code) : "RECOVERY_REQUEST_FAILED");
    }
    return data;
  }
  async function refresh(url: string) {
    const data = await request(url);
    if (!isDetail(data) || data.snapshot.incidentId !== incidentId.trim() ||
        data.snapshot.id !== drillId.trim()) throw Error("RECOVERY_RESPONSE_INVALID");
    setDetail(data);
  }
  async function list(offset = 0) {
    if (!validId(incidentId.trim()) || busy) return;
    setBusy(true); setError(""); setStatus("");
    try {
      const data = await request(endpoint + "?" + new URLSearchParams({
        incidentId: incidentId.trim(), offset: String(offset), limit: "20",
      })) as RecoveryIndex;
      if (data?.schema !== "cyberpilot.incident.recovery.index.v1" ||
          data.incidentId !== incidentId.trim() || data.offset !== offset ||
          !Array.isArray(data.drills) || data.drills.length > 20 ||
          data.managedRecoveryVerified !== false || data.providerWrites !== 0 ||
          data.drills.some(row => !validId(row.id) || !validDigest(row.digest) ||
            !Number.isSafeInteger(row.revision) || row.metrics?.managedRecoveryVerified !== false))
        throw Error("RECOVERY_INDEX_INVALID");
      setIndex(data);
      setStatus(data.drills.length ? "Expedientes encontrados y verificados." : "No hay expedientes en esta página.");
    } catch (e) {
      setIndex(null);
      setError(e instanceof Error ? e.message : "RECOVERY_INDEX_FAILED");
    } finally { setBusy(false); }
  }
  async function selectDrill(id: string) {
    if (busy || !validId(id)) return;
    reset(); setDrillId(id); setBusy(true);
    try {
      const data = await request(endpoint + "?" + new URLSearchParams({
        incidentId: incidentId.trim(), drillId: id,
      }));
      if (!isDetail(data) || data.snapshot.id !== id || data.snapshot.incidentId !== incidentId.trim())
        throw Error("RECOVERY_RESPONSE_INVALID");
      setDetail(data); setStatus("Expediente verificado y cargado.");
    } catch (e) { setError(e instanceof Error ? e.message : "RECOVERY_READ_FAILED"); }
    finally { setBusy(false); }
  }
  async function load() {
    if (!scopeValid || busy) return;
    setBusy(true); setError(""); setStatus("");
    try { await refresh(path()); setStatus("Expediente verificado y cargado."); }
    catch (e) { setError(e instanceof Error ? e.message : "RECOVERY_READ_FAILED"); }
    finally { setBusy(false); }
  }
  async function send(command: { path: string; body: string }) {
    if (!canWrite || busy || !scopeValid) return;
    setBusy(true); setError(""); setStatus(""); setRetry(command);
    try {
      await request(command.path, { method: "POST",
        headers: { "Content-Type": "application/json" }, body: command.body });
      setRetry(null);
      setReadinessVersion(v => v + 1);
      setIndex(null);
      await refresh(command.path);
      setStatus("Cambio registrado y expediente actualizado.");
      setReferenceDigest(""); setObservationAt(""); setNote("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "RECOVERY_WRITE_FAILED");
    } finally { setBusy(false); }
  }
  function create() {
    if (!canWrite || !scopeValid || detail || busy ||
        !/^\d+$/.test(rpo) || !/^\d+$/.test(rto) ||
        Number(rpo) > 43200 || Number(rto) < 1 || Number(rto) > 43200) return;
    void send({ path: path(), body: JSON.stringify({
      operation: "CREATE", commandId: crypto.randomUUID(),
      objective: { tier, rpoMinutes: Number(rpo), rtoMinutes: Number(rto) }, environment,
    }) });
  }
  function observation(digest: string, observed: string): RecoveryObservation {
    if (!detail || !validDigest(digest)) throw Error("RECOVERY_EVIDENCE_DIGEST_INVALID");
    return { referenceDigest: digest, observedAt: dateValue(observed),
      source: detail.snapshot.environment === "CI_SIMULATED" ? "CI_LOG" : "OPERATOR_RECORD" };
  }
  function mutate(kind: RecoveryAction["kind"]) {
    if (!detail || !canWrite || busy || !scopeValid) return;
    try {
      let action: RecoveryAction;
      if (kind === "START") {
        action = { kind, backupAt: backupAt ? dateValue(backupAt) : null,
          disruptionAt: dateValue(disruptionAt),
          backupEvidence: backupAt ? observation(backupDigest, backupAt) : null,
          startEvidence: observation(referenceDigest, observationAt) };
      } else if (kind === "COMPLETE") {
        action = { kind, completionEvidence: observation(referenceDigest, observationAt) };
      } else if (kind === "REVIEW") {
        action = { kind, decision, note, expectedObservationDigest: detail.observationDigest };
      } else {
        action = { kind, reason: note };
      }
      void send({ path: path(), body: JSON.stringify({
        operation: "MUTATE", commandId: crypto.randomUUID(),
        expectedRevision: detail.snapshot.revision, action,
      }) });
    } catch (e) { setError(e instanceof Error ? e.message : "RECOVERY_COMMAND_INVALID"); }
  }
  function download() {
    if (!detail) return;
    const blob = new Blob([JSON.stringify(detail, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = "recovery-" + detail.snapshot.id + ".json";
    a.click(); URL.revokeObjectURL(url);
  }
  const operator = detail?.snapshot.operatorId === userId;
  const active = detail?.snapshot.state === "PLANNED" || detail?.snapshot.state === "RUNNING";
  return <section aria-label="Expedientes de recuperación">
    <p>Registra objetivos, observaciones fechadas y una revisión por otro administrador.
      No ejecuta backups ni restaura sistemas externos.</p>
    <label>Incidente de recuperación
      <input value={incidentId} maxLength={128} disabled={busy}
        onChange={e => { setIncidentId(e.target.value); setDrillId(""); setIndex(null); reset(); }} />
    </label>
    <button type="button" disabled={!validId(incidentId.trim()) || busy}
      onClick={() => void list()}>Buscar expedientes del incidente</button>
    {validId(incidentId.trim()) && <IncidentRecoveryReadinessPanel key={incidentId.trim() + ":" + readinessVersion}
      slug={slug} incidentId={incidentId.trim()} />}
    {index && <section aria-label="Listado de expedientes de recuperación">
      <h2>Ensayos registrados</h2>
      {index.drills.length === 0 ? <p>No hay expedientes en esta página.</p> :
        <table><thead><tr><th>Expediente</th><th>Estado</th><th>Entorno</th>
          <th>RPO</th><th>RTO</th><th>Último cambio</th></tr></thead>
          <tbody>{index.drills.map(row => <tr key={row.id}>
            <td><button type="button" disabled={busy} onClick={() => void selectDrill(row.id)}>
              {row.id}</button></td><td>{row.state} · r{row.revision}</td>
            <td>{row.environment}</td><td>{measurement(row.metrics.rpo)}</td>
            <td>{measurement(row.metrics.rto)}</td><td>{row.updatedAt}</td>
          </tr>)}</tbody></table>}
      <button type="button" disabled={busy || index.offset === 0}
        onClick={() => void list(Math.max(0, index.offset - 20))}>Página anterior</button>
      <button type="button" disabled={busy || index.nextOffset === null}
        onClick={() => { if (index.nextOffset !== null) void list(index.nextOffset); }}>Página siguiente</button>
    </section>}
    <label>Identificador del expediente de recuperación
      <input value={drillId} maxLength={128} disabled={busy}
        onChange={e => { setDrillId(e.target.value); reset(); }} />
    </label>
    {canWrite && <button type="button" disabled={busy}
      onClick={() => { setDrillId(crypto.randomUUID()); reset(); }}>Nuevo identificador</button>}
    <button type="button" disabled={!scopeValid || busy} onClick={() => void load()}>Consultar expediente</button>
    {canWrite && !detail && <fieldset disabled={busy || !scopeValid}>
      <legend>Planificar ensayo</legend>
      <label>Criticidad<select value={tier} onChange={e => {
        const t = e.target.value as RecoveryTier;
        setTier(t); setRpo(String(objectives[t].rpoMinutes)); setRto(String(objectives[t].rtoMinutes));
      }}>{tiers.map(t => <option key={t} value={t}>{t}</option>)}</select></label>
      <label>Objetivo RPO (minutos)<input type="number" min="0" max="43200" value={rpo}
        onChange={e => setRpo(e.target.value)} /></label>
      <label>Objetivo RTO (minutos)<input type="number" min="1" max="43200" value={rto}
        onChange={e => setRto(e.target.value)} /></label>
      <label>Entorno<select value={environment} onChange={e => setEnvironment(e.target.value as RecoveryEnvironment)}>
        <option value="CI_SIMULATED">Simulación CI</option>
        <option value="MANAGED">Gestionado (declarado, no verificado)</option>
      </select></label>
      <button type="button" onClick={create}>Crear expediente</button>
    </fieldset>}
    {error && <p role="alert">{error}</p>}
    {status && <p role="status">{status}</p>}
    {retry && <button type="button" disabled={busy} onClick={() => void send(retry)}>
      Reintentar el mismo comando</button>}
    {detail && <article>
      <h2>Estado: {detail.snapshot.state}</h2>
      <p>Revisión {detail.snapshot.revision} · Operador: {detail.snapshot.operatorId}</p>
      <dl><dt>Backup registrado</dt><dd>{detail.snapshot.backupAt ?? "Desconocido"}</dd>
        <dt>Interrupción</dt><dd>{detail.snapshot.disruptionAt ?? "Desconocida"}</dd>
        <dt>Inicio registrado por servidor</dt><dd>{detail.snapshot.startedAt ?? "Pendiente"}</dd>
        <dt>Final registrado por servidor</dt><dd>{detail.snapshot.completedAt ?? "Pendiente"}</dd>
      </dl>
      <Metrics metrics={detail.metrics} />
      <Timing timing={detail.timing} />
      {canWrite && operator && active && <fieldset disabled={busy}>
        <legend>Registrar observaciones</legend>
        {detail.snapshot.state === "PLANNED" && <>
          <label>Fecha del backup (opcional)<input type="datetime-local" value={backupAt}
            onChange={e => setBackupAt(e.target.value)} /></label>
          {backupAt && <label>SHA-256 evidencia backup<input maxLength={64} value={backupDigest}
            onChange={e => setBackupDigest(e.target.value)} /></label>}
          <label>Fecha de interrupción<input type="datetime-local" value={disruptionAt}
            onChange={e => setDisruptionAt(e.target.value)} /></label>
        </>}
        <label>Fecha observada<input type="datetime-local" value={observationAt}
          onChange={e => setObservationAt(e.target.value)} /></label>
        <button type="button" onClick={() => setObservationAt(localTime())}>Usar hora actual</button>
        <label>SHA-256 de referencia de evidencia<input value={referenceDigest} maxLength={64}
          onChange={e => setReferenceDigest(e.target.value)} /></label>
        <button type="button" disabled={!validDigest(referenceDigest) || !observationAt}
          onClick={() => mutate(detail.snapshot.state === "PLANNED" ? "START" : "COMPLETE")}>
          {detail.snapshot.state === "PLANNED" ? "Registrar inicio" : "Registrar finalización"}
        </button>
        <label>Motivo de cancelación<textarea value={note} maxLength={1000}
          onChange={e => setNote(e.target.value)} /></label>
        <button type="button" disabled={note.trim().length < 15} onClick={() => mutate("ABORT")}>Abortar ensayo</button>
      </fieldset>}
      {canWrite && !operator && detail.snapshot.state === "COMPLETED" && <fieldset disabled={busy}>
        <legend>Revisión independiente</legend>
        <p>Huella de las observaciones: <code>{detail.observationDigest}</code></p>
        <label>Decisión<select value={decision} onChange={e => setDecision(e.target.value as "ACCEPT" | "REJECT")}>
          <option value="ACCEPT">Aceptar revisión interna</option><option value="REJECT">Rechazar</option>
        </select></label>
        <label>Justificación<textarea value={note} maxLength={1000} onChange={e => setNote(e.target.value)} /></label>
        <button type="button" disabled={note.trim().length < 15} onClick={() => mutate("REVIEW")}>Registrar revisión</button>
      </fieldset>}
      {detail.snapshot.review && <p>Revisión: {detail.snapshot.review.decision} ·
        {detail.snapshot.review.reviewerId} · {detail.snapshot.review.note}</p>}
      <History detail={detail} />
      <button type="button" disabled={busy} onClick={download}>Exportar expediente JSON</button>
    </article>}
  </section>;
}

