"use client";

import { useState } from "react";
import { IncidentAssuranceCustodyReviewPanel } from "./incident-assurance-custody-review-panel";
import { IncidentAssuranceReconciliationPanel } from "./incident-assurance-reconciliation-panel";
import type { AssuranceImportReceipt } from "../lib/incident-assurance-import-service";

const MAX_BYTES = 4 * 1024 * 1024;
const validId = (value: string) => /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(value);
function receipt(value: unknown): value is AssuranceImportReceipt {
  if (!value || typeof value !== "object") return false;
  const r = value as AssuranceImportReceipt;
  return r.schema === "cyberpilot.assurance.import.receipt.v1" &&
    [1, 2, 3, 4].includes(r.verifierVersion) && r.persisted === true &&
    r.providerEffectsVerified === false && !!r.result &&
    ["REJECTED", "INCOMPLETE", "CONSISTENT_UNSIGNED"].includes(r.result.status) &&
    Array.isArray(r.result.issues) && Array.isArray(r.result.sourceChecks) &&
    r.result.providerEffectsVerified === false && typeof r.digest === "string";
}
function ReceiptDetails({ item }: { item: AssuranceImportReceipt }) {
  return <article>
    <h3>Intento {item.attemptId}</h3>
    <p>Comprobado: {item.checkedAt} · Revisión del incidente: {item.incidentRevision}</p>
    <p><strong>Integridad estructural:</strong> {item.result.status}</p>
    <p><strong>Autenticidad:</strong> {item.attestation?.status ?? "UNSIGNED"} —
      {item.attestation?.reason ?? "Verificador anterior sin atestación"}</p>
    <p>Eventos incluidos: {item.result.includedEvents} de {item.result.declaredEvents}</p>
    <p>Huella del recibo: <code>{item.digest}</code></p>
    {item.result.manifestDigest && <p>Manifiesto: <code>{item.result.manifestDigest}</code></p>}
    {item.trustStoreDigest && <p>Configuración de confianza:
      <code>{item.trustStoreDigest}</code></p>}
    {item.result.issues.length > 0 && <details>
      <summary>Incidencias ({item.result.issues.length})</summary>
      <ul>{item.result.issues.map((issue, i) => <li key={i}>
        {issue.code}{issue.sourceIndex !== null ? " · fuente " + issue.sourceIndex : ""}
        {issue.eventIndex !== null ? " · evento " + issue.eventIndex : ""}
      </li>)}</ul>
    </details>}
    <details><summary>Comprobación de fuentes</summary>
      <table><thead><tr><th>Familia</th><th>Declarados</th><th>Incluidos</th>
        <th>Cadena</th></tr></thead><tbody>
        {item.result.sourceChecks.map((s, i) => <tr key={i}>
          <td>{s.kind}</td><td>{s.declaredEvents}</td>
          <td>{s.includedEvents}</td><td>{s.chain}</td>
        </tr>)}
      </tbody></table>
    </details>
    <p>No acredita ejecución ni resultado de un proveedor.</p>
  </article>;
}
export function IncidentAssuranceImportWorkspace({ slug, canWrite }: {
  slug: string; canWrite: boolean;
}) {
  const [incidentId, setIncidentId] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [attemptId, setAttemptId] = useState("");
  const [items, setItems] = useState<AssuranceImportReceipt[]>([]);
  const [selected, setSelected] = useState<AssuranceImportReceipt | null>(null);
  const [next, setNext] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const valid = validId(incidentId.trim());
  const endpoint = "/api/organizations/" + encodeURIComponent(slug) +
    "/incident-integrations/assurance-import";
  function url(extra: Record<string, string>) {
    return endpoint + "?" + new URLSearchParams({ incidentId: incidentId.trim(), ...extra });
  }
  async function request(path: string, init?: RequestInit) {
    const response = await fetch(path, { ...init, cache: "no-store" });
    const value: unknown = await response.json();
    if (!response.ok) {
      const code = value && typeof value === "object" && "code" in value
        ? String(value.code) : "ASSURANCE_IMPORT_FAILED";
      throw Error(code);
    }
    return value;
  }
  async function history(offset = 0) {
    if (!valid || busy) return;
    setBusy(true); setError(""); setStatus("");
    try {
      const data = await request(url({ offset: String(offset), limit: "25" }));
      if (!data || typeof data !== "object" || !("receipts" in data) ||
          !Array.isArray(data.receipts) || !data.receipts.every(receipt) ||
          !("nextOffset" in data) ||
          !(data.nextOffset === null || typeof data.nextOffset === "number"))
        throw Error("ASSURANCE_HISTORY_RESPONSE_INVALID");
      const page = data.receipts as AssuranceImportReceipt[];
      setItems(old => offset === 0 ? page : [...old, ...page]);
      setNext(data.nextOffset);
      setStatus("Historial actualizado");
    } catch (e) { setError(e instanceof Error ? e.message : "ASSURANCE_IMPORT_FAILED"); }
    finally { setBusy(false); }
  }
  async function submit() {
    if (!canWrite || !valid || busy || !file || file.size > MAX_BYTES || !attemptId) return;
    setBusy(true); setError(""); setStatus(""); setSelected(null);
    try {
      const raw = await file.text();
      if (new TextEncoder().encode(raw).length > MAX_BYTES)
        throw Error("ASSURANCE_IMPORT_FILE_LIMIT");
      const data = await request(url({ attemptId }), {
        method: "POST", headers: { "Content-Type": "application/json" }, body: raw,
      });
      if (!data || typeof data !== "object" || !("receipt" in data) || !receipt(data.receipt))
        throw Error("ASSURANCE_IMPORT_RESPONSE_INVALID");
      const r = data.receipt;
      setSelected(r);
      setItems(old => [r, ...old.filter(x => x.attemptId !== r.attemptId)]);
      setStatus("Resultado registrado. No se ha almacenado el paquete original.");
    } catch (e) { setError(e instanceof Error ? e.message : "ASSURANCE_IMPORT_FAILED"); }
    finally { setBusy(false); }
  }
  function reset() {
    setItems([]); setSelected(null); setNext(null); setStatus(""); setError("");
    setAttemptId(crypto.randomUUID());
  }
  return <section aria-label="Custodia y verificación de paquetes assurance">
    <h2>Importación y custodia de assurance</h2>
    <p>Comprueba un manifiesto JSON o un paquete firmado con claves de confianza
      configuradas por el servidor. La firma no demuestra remediación externa.</p>
    <label>Incidente para importar assurance
      <input value={incidentId} maxLength={128} disabled={busy}
        onChange={e => { setIncidentId(e.target.value); reset(); }} />
    </label>
    {canWrite && <>
      <label>Paquete JSON (máximo 4 MiB)
        <input type="file" accept=".json,application/json" disabled={busy}
          onChange={e => {
            setFile(e.target.files?.[0] ?? null); setSelected(null);
            setAttemptId(crypto.randomUUID()); setError(""); setStatus("");
          }} />
      </label>
      {file && file.size > MAX_BYTES && <p role="alert">El archivo supera 4 MiB.</p>}
      <button type="button" disabled={!valid || !file || file.size > MAX_BYTES || busy || !attemptId}
        onClick={() => void submit()}>Verificar y registrar</button>
      <button type="button" disabled={busy || !file}
        onClick={() => { setAttemptId(crypto.randomUUID()); setSelected(null); }}>
        Nuevo intento</button>
    </>}
    <button type="button" disabled={!valid || busy} onClick={() => void history()}>
      Consultar historial</button>
    {error && <p role="alert">{error}</p>}
    {status && <p role="status">{status}</p>}
    {selected && <>
      <ReceiptDetails item={selected} />
      <IncidentAssuranceReconciliationPanel key={selected.digest} slug={slug}
        incidentId={incidentId.trim()} attemptId={selected.attemptId} />
    </>}
    {valid && <IncidentAssuranceCustodyReviewPanel key={incidentId.trim() + ":" + items[0]?.digest} slug={slug} incidentId={incidentId.trim()} />}
    {items.length > 0 && <table><thead><tr><th>Fecha</th><th>Integridad</th>
      <th>Autenticidad</th><th>Detalle</th></tr></thead><tbody>
      {items.map(r => <tr key={r.attemptId}><td>{r.checkedAt}</td>
        <td>{r.result.status}</td><td>{r.attestation?.status ?? "UNSIGNED"}</td>
        <td><button type="button" onClick={() => setSelected(r)}>Ver recibo</button></td></tr>)}
    </tbody></table>}
    {next !== null && <button type="button" disabled={busy} onClick={() => void history(next)}>
      Más resultados</button>}
  </section>;
}

