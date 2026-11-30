"use client";

import { useCallback, useState } from "react";
import type { CoordinationEnvelope } from
  "../lib/incident-coordination-ledger-domain";
import type {
  VerificationPayload, ProofClaim, ProofEvidence, ProofClaimKind,
  VerificationAction,
} from "../lib/incident-provider-proof-domain";
type Details = {
  snapshot: CoordinationEnvelope<VerificationPayload>;
  queue: ProofClaim[];
  proofMatrix: Array<{
    claimId: string; status: string; receiptReviewed: boolean;
    evidenceCount: number; proofLimitation: string;
  }>;
  outstanding: Array<{ claimId: string; dueAt: string | null;
    requiredSource: string; missingChecks: string[] }>;
  incidentChanged: boolean;
  providerActionsExecuted: 0;
  providerDirectlyQueried: false;
};
const categories: ProofClaimKind[] = [
  "SESSION_REVOKED", "PASSWORD_RESET", "MAIL_RULE_REMOVED",
  "MAIL_PURGED", "DEVICE_ISOLATED", "DEVICE_WIPED",
  "BACKUP_RESTORED", "TRANSACTION_BLOCKED", "RECIPIENT_BLOCKED",
  "DELEGATION_REVOKED", "OTHER",
];
const sha = /^[a-f0-9]{64}$/;
function generatedId(prefix: string) {
  return prefix + "-" + crypto.randomUUID();
}
export function IncidentProviderProofWorkspace({ slug, canWrite }: {
  slug: string; canWrite: boolean;
}) {
  const [incidentId, setIncidentId] = useState("");
  const [recordId, setRecordId] = useState("");
  const [records, setRecords] = useState<Array<{
    id: string; revision: number; state: string;
  }>>([]);
  const [details, setDetails] = useState<Details | null>(null);
  const [selectedClaim, setSelectedClaim] = useState("");
  const [type, setType] = useState<ProofClaimKind>("SESSION_REVOKED");
  const [risk, setRisk] = useState<ProofClaim["risk"]>("HIGH");
  const [fingerprint, setFingerprint] = useState("");
  const [target, setTarget] = useState("");
  const [basis, setBasis] = useState("");
  const [provider, setProvider] = useState("");
  const [operationId, setOperationId] = useState("");
  const [evidenceRef, setEvidenceRef] = useState("");
  const [evidenceDigest, setEvidenceDigest] = useState("");
  const [evidenceProviderTenant, setEvidenceProviderTenant] = useState("");
  const [evidenceDescription, setEvidenceDescription] = useState("");
  const [evidenceSource, setEvidenceSource] =
    useState<ProofEvidence["source"]>("OPERATOR_NOTE");
  const [checkedIndependence, setCheckedIndependence] = useState(false);
  const [checkedScope, setCheckedScope] = useState(false);
  const [checkedAuthentication, setCheckedAuthentication] = useState(false);
  const [reviewDecision, setReviewDecision] =
    useState<"ACCEPT_LOCAL" | "ACCEPT_PROVIDER_RECEIPT" |
      "REJECT" | "REQUEST_MORE">("REQUEST_MORE");
  const [reason, setReason] = useState("");
  const [pending, setPending] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const endpoint = "/api/organizations/" + encodeURIComponent(slug) +
    "/incident-integrations/provider-proof";
  const fetchDetails = useCallback(async (id: string) => {
    const response = await fetch(endpoint + "?recordId=" +
      encodeURIComponent(id), { cache: "no-store" });
    const body = await response.json() as Details & { code?: string };
    if (!response.ok) throw Error(body.code ?? "PROOF_FETCH_FAILED");
    if (body.snapshot.kind !== "VERIFICATION" ||
        body.providerActionsExecuted !== 0 ||
        body.providerDirectlyQueried !== false)
      throw Error("PROOF_RESPONSE_CONTRACT_INVALID");
    setDetails(body);
    setRecordId(id);
    setSelectedClaim("");
  }, [endpoint]);
  const listRecords = async () => {
    if (!incidentId.trim()) return;
    setPending(true); setError("");
    try {
      const r = await fetch(endpoint + "?incidentId=" +
        encodeURIComponent(incidentId.trim()), { cache: "no-store" });
      const value = await r.json() as { data?: typeof records; code?: string };
      if (!r.ok) throw Error(value.code ?? "PROOF_LIST_FAILED");
      setRecords(value.data ?? []);
    } catch (e) { setError(String(e)); }
    finally { setPending(false); }
  };
  async function send(command: Record<string, unknown>) {
    if (!canWrite || pending) return;
    setPending(true); setError(""); setStatus("");
    try {
      const response = await fetch(endpoint, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(command),
      });
      const value = await response.json() as {
        code?: string; snapshot?: CoordinationEnvelope<VerificationPayload>;
      };
      if (!response.ok) throw Error(value.code ?? "PROOF_COMMAND_FAILED");
      const id = value.snapshot?.id ?? String(command.recordId);
      await fetchDetails(id);
      setStatus("Cambio persistido y conciliado en el registro interno.");
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setPending(false); }
  }
  function create() {
    const id = generatedId("proof");
    void send({ operation: "CREATE", recordId: id,
      commandId: generatedId("cmd"), incidentId: incidentId.trim() });
  }
  function mutate(action: VerificationAction) {
    if (!details) return;
    void send({ operation: "MUTATE", recordId: details.snapshot.id,
      commandId: generatedId("cmd"),
      expectedRevision: details.snapshot.revision, action });
  }
  const chosen = details?.snapshot.payload.claims.find(x =>
    x.id === selectedClaim);
  const evidences = details?.snapshot.payload.evidence.filter(x =>
    x.claimId === selectedClaim) ?? [];
  function download(format: "audit" | "csv") {
    if (!details) return;
    window.location.assign(endpoint + "?recordId=" +
      encodeURIComponent(details.snapshot.id) + "&format=" + format);
  }
  return <section aria-label="Validación de evidencias del incidente">
    <h2>Registro de pruebas</h2>
    <p>Esta función registra afirmaciones, pruebas y revisiones. Una
      referencia a un proveedor no implica consulta directa ni resultado
      validado mediante su API.</p>
    <label>Identificador del incidente
      <input value={incidentId} maxLength={128} onChange={e =>
        setIncidentId(e.target.value)} placeholder="Incidente" />
    </label>
    <div className="actions">
      <button type="button" disabled={pending || !incidentId.trim()}
        onClick={() => void listRecords()}>Consultar registros</button>
      {canWrite && <button type="button"
        disabled={pending || !incidentId.trim()} onClick={create}>
        Crear registro de verificación
      </button>}
    </div>
    <ul>{records.map(record =>
      <li key={record.id}><button type="button" disabled={pending}
        onClick={() => void fetchDetails(record.id)}>
        {record.id} · revisión {record.revision} · {record.state}
      </button></li>)}</ul>
    <label>Registro existente
      <input value={recordId} onChange={e => setRecordId(e.target.value)}
        maxLength={128} />
    </label>
    <button type="button" onClick={() => void fetchDetails(recordId)}
      disabled={!recordId || pending}>Abrir registro</button>
    {error && <p role="alert">{error}</p>}
    {status && <p role="status">{status}</p>}
    {details && <section>
      <h2>Revisión de pruebas · {details.snapshot.id}</h2>
      <p><strong>Revisión CAS:</strong> {details.snapshot.revision}.
        <strong> Estado interno:</strong> {details.snapshot.state}.</p>
      {details.incidentChanged && <p role="alert">
        El incidente ha cambiado desde la creación del registro.
        Revise las evidencias antes de declarar resultados.</p>}
      <p>Pruebas pendientes: {details.outstanding.length}.
        Referencias de proveedor revisadas:
        {details.snapshot.payload.providerReceiptsReviewed}.</p>
      <div className="actions">
        <button type="button" onClick={() => download("audit")}>
          Exportar auditoría</button>
        <button type="button" onClick={() => download("csv")}>
          Exportar resumen CSV</button>
      </div>
      {canWrite && <fieldset>
        <legend>Declarar una acción para verificar</legend>
        <label>Clase <select value={type} onChange={e =>
          setType(e.target.value as ProofClaimKind)}>
          {categories.map(x => <option key={x} value={x}>{x}</option>)}
        </select></label>
        <label>Criticidad <select value={risk} onChange={e =>
          setRisk(e.target.value as ProofClaim["risk"])}>
          {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map(x =>
            <option key={x} value={x}>{x}</option>)}
        </select></label>
        <label>Hash SHA-256 del destino (sin secretos)
          <input value={fingerprint} maxLength={64}
            onChange={e => setFingerprint(e.target.value)} />
        </label>
        <label>Usuario responsable de la acción
          <input value={target} onChange={e => setTarget(e.target.value)}
            maxLength={128} />
        </label>
        <label>Proveedor (opcional)
          <input value={provider} onChange={e => setProvider(e.target.value)}
            maxLength={120} />
        </label>
        <label>ID de operación del proveedor
          <input value={operationId} onChange={e =>
            setOperationId(e.target.value)} maxLength={128} />
        </label>
        <label>Fundamento de la afirmación
          <textarea value={basis} maxLength={2000} onChange={e =>
            setBasis(e.target.value)} />
        </label>
        <button type="button" disabled={!sha.test(fingerprint) ||
          !target || !basis.trim() || pending}
          onClick={() => mutate({
            kind: "DECLARE_CLAIM", claimId: generatedId("claim"),
            type, targetFingerprint: fingerprint, risk, basis,
            responsibleActorId: target, externalProvider: provider || null,
            sourceOperationId: operationId || null,
            claimedAt: new Date().toISOString(), dueAt: null,
          })}>Registrar afirmación sin confirmar</button>
      </fieldset>}
      <h3>Afirmaciones y estados</h3>
      <table><thead><tr><th>Clase</th><th>Riesgo</th>
        <th>Estado</th><th>Evidencias</th><th>Revisión</th>
      </tr></thead><tbody>
        {details.queue.map(c => <tr key={c.id}>
          <td>{c.kind}</td><td>{c.risk}</td><td>{c.status}</td>
          <td>{c.evidenceIds.length}</td><td>
            <button type="button" onClick={() => setSelectedClaim(c.id)}>
              Inspeccionar</button></td>
        </tr>)}
      </tbody></table>
      {chosen && <section>
        <h3>Revisión: {chosen.id}</h3>
        <p>Responsable: {chosen.responsibleActorId}.
          Resultados verificados automáticamente: ninguno.</p>
        <p>Estado: {chosen.status}. Fuente:
          {chosen.externalProvider ?? "Solo interno"}.</p>
        <ul>{evidences.map(e => <li key={e.id}>
          {e.source} · {e.reference} · {e.digest}</li>)}</ul>
        {canWrite && <fieldset>
          <legend>Evidencia y decisión</legend>
          <label>Tipo de fuente
            <select value={evidenceSource} onChange={e =>
              setEvidenceSource(e.target.value as ProofEvidence["source"])}>
              {["OPERATOR_NOTE", "CYBERPILOT_AUDIT",
                "PROVIDER_RECEIPT_REFERENCE",
                "THIRD_PARTY_ATTESTATION"].map(x =>
                <option key={x} value={x}>{x}</option>)}
            </select></label>
          <label>Referencia (sin credenciales)
            <input value={evidenceRef} maxLength={512} onChange={e =>
              setEvidenceRef(e.target.value)} />
          </label>
          <label>Digest SHA-256 de evidencia
            <input value={evidenceDigest} maxLength={64} onChange={e =>
              setEvidenceDigest(e.target.value)} />
          </label>
          <label>Identificador de tenant externo (si corresponde)
            <input value={evidenceProviderTenant} maxLength={128}
              onChange={e => setEvidenceProviderTenant(e.target.value)} />
          </label>
          <label>Descripción
            <textarea value={evidenceDescription} maxLength={2000}
              onChange={e => setEvidenceDescription(e.target.value)} />
          </label>
          <button type="button" disabled={pending || !sha.test(evidenceDigest) ||
            !evidenceRef.trim() || !evidenceDescription.trim()}
            onClick={() => mutate({
              kind: "ADD_EVIDENCE", claimId: chosen.id,
              evidenceId: generatedId("evidence"),
              source: evidenceSource, reference: evidenceRef,
              digest: evidenceDigest, observedAt: new Date().toISOString(),
              description: evidenceDescription,
              provider: evidenceSource === "PROVIDER_RECEIPT_REFERENCE" ?
                chosen.externalProvider : null,
              providerOperationId:
                evidenceSource === "PROVIDER_RECEIPT_REFERENCE" ?
                  chosen.sourceOperationId : null,
              sourceTenantId: evidenceProviderTenant || null,
              targetFingerprint: chosen.targetFingerprint,
            })}>Adjuntar referencia auditada</button>
          <button type="button" disabled={pending ||
            chosen.evidenceIds.length === 0}
            onClick={() => mutate({ kind: "SUBMIT_REVIEW",
              claimId: chosen.id, reason: "Solicitar revisión independiente" })}>
            Solicitar revisión</button>
          <label>Decisión
            <select value={reviewDecision} onChange={e =>
              setReviewDecision(e.target.value as typeof reviewDecision)}>
              {["REQUEST_MORE", "REJECT", "ACCEPT_LOCAL",
                "ACCEPT_PROVIDER_RECEIPT"].map(x =>
                <option key={x} value={x}>{x}</option>)}
            </select></label>
          <label>Justificación
            <textarea value={reason} onChange={e => setReason(e.target.value)}
              maxLength={2000} />
          </label>
          <label><input type="checkbox" checked={checkedIndependence}
            onChange={e => setCheckedIndependence(e.target.checked)} />
            He comprobado la independencia del revisor</label>
          <label><input type="checkbox" checked={checkedScope}
            onChange={e => setCheckedScope(e.target.checked)} />
            He comprobado tenant, destino y operación</label>
          <label><input type="checkbox" checked={checkedAuthentication}
            onChange={e => setCheckedAuthentication(e.target.checked)} />
            He contrastado la autenticidad de la referencia</label>
          <button type="button" disabled={pending || !reason.trim() ||
            chosen.status !== "REVIEW_REQUIRED"}
            onClick={() => mutate({
              kind: "REVIEW", claimId: chosen.id,
              decisionId: generatedId("decision"),
              evidenceIds: [...chosen.evidenceIds], decision: reviewDecision,
              explanation: reason, independenceChecked: checkedIndependence,
              scopeChecked: checkedScope,
              providerReceiptAuthenticated: checkedAuthentication,
            })}>Guardar decisión interna del revisor</button>
          <button type="button" disabled={pending ||
            !["REJECTED", "VERIFIED_INTERNAL",
              "VERIFIED_PROVIDER_RECEIPT"].includes(chosen.status)}
            onClick={() => mutate({ kind: "REOPEN",
              claimId: chosen.id, reason: reason || "Revisión adicional" })}>
            Reabrir para nueva revisión</button>
        </fieldset>}
      </section>}
      <details><summary>Limitaciones</summary>
        <p>La verificación de recibos es una atestación manual del revisor.
          Este módulo no consulta proveedores ni ejecuta la acción alegada.</p>
        <p>Las referencias no incluyen contraseñas, tokens ni evidencias
          originales; solo metadatos y digests auditables.</p>
      </details>
    </section>}
  </section>;
}
