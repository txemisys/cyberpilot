import { createPublicKey, verify } from "node:crypto";
import { assuranceHash, verifyAssuranceManifest,
  type AssuranceManifest } from "./incident-assurance-bundle-domain";

export type CustodyKey = {
  keyId: string;
  publicKeyPem: string;
  validFrom: string;
  validUntil: string;
  revokedAt: string | null;
};
export type CustodyAttestation = {
  schema: "cyberpilot.assurance.attestation.v1";
  algorithm: "Ed25519";
  keyId: string;
  organizationId: string;
  incidentId: string;
  manifestDigest: string;
  signedAt: string;
  signature: string;
};
export type CustodyResult = {
  schema: "cyberpilot.assurance.custody.v1";
  organizationId: string;
  incidentId: string;
  checkedAt: string;
  manifestDigest: string | null;
  integrity: "CONSISTENT" | "INVALID";
  authenticity: "UNSIGNED" | "UNTRUSTED" | "INVALID" | "TRUSTED_KEY_SIGNATURE";
  issues: string[];
  keyId: string | null;
  providerOutcomeVerified: false;
  legalCertification: false;
  digest: string;
};
const id = (v: unknown): v is string => typeof v === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
const sha = (v: unknown): v is string => typeof v === "string" &&
  /^[a-f0-9]{64}$/.test(v);
const iso = (v: unknown): v is string => typeof v === "string" &&
  Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
const object = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === "object" && !Array.isArray(v);
const bounded = (v: unknown, n: number): v is unknown[] =>
  Array.isArray(v) && v.length <= n;
const knownKinds = ["INVESTIGATION", "CORRELATION", "SHIFT", "VERIFICATION"];
const isCount = (v: unknown, max: number): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= max;

export function parseCustodyManifest(text: string): unknown {
  if (typeof text !== "string" || Buffer.byteLength(text, "utf8") > 4_000_000)
    throw Error("CUSTODY_INPUT_TOO_LARGE");
  let value: unknown;
  try { value = JSON.parse(text); }
  catch { throw Error("CUSTODY_JSON_INVALID"); }
  if (!object(value)) throw Error("CUSTODY_MANIFEST_INVALID");
  return value;
}

export function inspectCustodyStructure(value: unknown): string[] {
  if (!object(value)) return ["CUSTODY_MANIFEST_INVALID"];
  const errors = new Set<string>();
  if (!id(value.organizationId) || !id(value.incidentId) ||
      !iso(value.generatedAt) || !sha(value.digest) ||
      !sha(value.sourceIncidentDigest) || !sha(value.operationsDigest) ||
      !sha(value.policyDigest) || !sha(value.merkleRoot) ||
      !sha(value.auditTrailDigest))
    errors.add("CUSTODY_HEADER_INVALID");
  if (!bounded(value.sources, 1000) || !bounded(value.events, 10000) ||
      !bounded(value.gaps, 10000) || !bounded(value.merkleNodes, 4000))
    return [...errors, "CUSTODY_INVENTORY_LIMIT"];
  const records = new Map<string, Record<string, unknown>>();
  for (const source of value.sources) {
    if (!object(source) || !id(source.recordId) ||
        typeof source.kind !== "string" || !knownKinds.includes(source.kind) ||
        source.incidentId !== value.incidentId ||
        !sha(source.recordDigest) || !sha(source.sourceDigest) ||
        !sha(source.eventInventoryDigest) ||
        !isCount(source.recordRevision, 10000) ||
        !isCount(source.eventCount, 10000) ||
        source.recordRevision !== source.eventCount ||
        !(source.rootEventDigest === null || sha(source.rootEventDigest)) ||
        !(source.tipEventDigest === null || sha(source.tipEventDigest))) {
      errors.add("CUSTODY_SOURCE_INVALID");
      continue;
    }
    if (records.has(source.recordId)) errors.add("CUSTODY_SOURCE_DUPLICATE");
    records.set(source.recordId, source);
  }
  const eventIds = new Set<string>();
  const revisions = new Set<string>();
  const byRecord = new Map<string, Record<string, unknown>[]>();
  for (const event of value.events) {
    if (!object(event) || !id(event.id) || !id(event.recordId) ||
        !records.has(event.recordId) || !isCount(event.revision, 10000) ||
        event.revision === 0 || !iso(event.occurredAt) ||
        !sha(event.eventDigest) || !sha(event.afterDigest) ||
        !(event.beforeDigest === null || sha(event.beforeDigest)) ||
        !(event.previousEventDigest === null || sha(event.previousEventDigest))) {
      errors.add("CUSTODY_EVENT_INVALID");
      continue;
    }
    const source = records.get(event.recordId)!;
    if (source.kind !== event.kind) errors.add("CUSTODY_EVENT_KIND_CONFLICT");
    if (eventIds.has(event.id)) errors.add("CUSTODY_EVENT_DUPLICATE");
    eventIds.add(event.id);
    const revisionKey = event.recordId + ":" + event.revision;
    if (revisions.has(revisionKey)) errors.add("CUSTODY_REVISION_DUPLICATE");
    revisions.add(revisionKey);
    const list = byRecord.get(event.recordId) ?? [];
    list.push(event);
    byRecord.set(event.recordId, list);
  }
  for (const [recordId, source] of records) {
    const events = (byRecord.get(recordId) ?? []).sort((a, b) =>
      Number(a.revision) - Number(b.revision));
    if (events.length > Number(source.eventCount))
      errors.add("CUSTODY_EVENT_COUNT_CONFLICT");
    if (value.eventInventoryComplete === true &&
        events.length !== Number(source.eventCount))
      errors.add("CUSTODY_EVENT_MISSING");
    for (let i = 0; i < events.length; i++) {
      const current = events[i]!;
      const prior = events[i - 1];
      if (current.revision === 1 &&
          (current.beforeDigest !== null || current.previousEventDigest !== null ||
           current.eventDigest !== source.rootEventDigest))
        errors.add("CUSTODY_ROOT_CONFLICT");
      if (prior && Number(current.revision) === Number(prior.revision) + 1 &&
          (current.beforeDigest !== prior.afterDigest ||
           current.previousEventDigest !== prior.eventDigest ||
           String(current.occurredAt) < String(prior.occurredAt)))
        errors.add("CUSTODY_CHAIN_CONFLICT");
      if (current.revision === source.recordRevision &&
          (current.eventDigest !== source.tipEventDigest ||
           current.afterDigest !== source.recordDigest))
        errors.add("CUSTODY_TIP_CONFLICT");
      if (value.eventInventoryComplete === true && current.revision !== i + 1)
        errors.add("CUSTODY_REVISION_GAP");
    }
  }
  const gapIds = new Set<string>();
  for (const gap of value.gaps) {
    if (!object(gap) || !id(gap.id)) {
      errors.add("CUSTODY_GAP_INVALID");
      continue;
    }
    if (gapIds.has(gap.id)) errors.add("CUSTODY_GAP_DUPLICATE");
    gapIds.add(gap.id);
  }
  return [...errors].sort();
}

export function custodySigningBytes(attestation: Omit<CustodyAttestation, "signature">) {
  return Buffer.from(JSON.stringify([
    attestation.schema, attestation.algorithm, attestation.keyId,
    attestation.organizationId, attestation.incidentId,
    attestation.manifestDigest, attestation.signedAt,
  ]), "utf8");
}

/** Trust keys are supplied by a trusted server-side registry, never the upload. */
export function inspectAssuranceCustody(args: {
  manifest: unknown;
  attestation?: unknown;
  trustedKeys: readonly CustodyKey[];
  organizationId: string;
  incidentId: string;
  checkedAt: string;
}): CustodyResult {
  if (!id(args.organizationId) || !id(args.incidentId) || !iso(args.checkedAt))
    throw Error("CUSTODY_SCOPE_INVALID");
  const issues = inspectCustodyStructure(args.manifest);
  const manifest = object(args.manifest) ? args.manifest : {};
  if (manifest.organizationId !== args.organizationId ||
      manifest.incidentId !== args.incidentId)
    issues.push("CUSTODY_SCOPE_MISMATCH");
  if (iso(manifest.generatedAt) && manifest.generatedAt > args.checkedAt)
    issues.push("CUSTODY_FUTURE_MANIFEST");
  if (!issues.length) {
    try { issues.push(...verifyAssuranceManifest(args.manifest as AssuranceManifest)); }
    catch { issues.push("CUSTODY_MANIFEST_INVALID"); }
  }
  const integrity = issues.length ? "INVALID" as const : "CONSISTENT" as const;
  let authenticity: CustodyResult["authenticity"] = "UNSIGNED";
  let keyId: string | null = null;
  if (integrity === "INVALID") authenticity = "INVALID";
  else if (args.attestation !== undefined && args.attestation !== null) {
    const a = args.attestation;
    if (!object(a) || a.schema !== "cyberpilot.assurance.attestation.v1" ||
        a.algorithm !== "Ed25519" || !id(a.keyId) ||
        a.organizationId !== args.organizationId ||
        a.incidentId !== args.incidentId || a.manifestDigest !== manifest.digest ||
        !iso(a.signedAt) || a.signedAt < String(manifest.generatedAt) ||
        a.signedAt > args.checkedAt || typeof a.signature !== "string" ||
        !/^[A-Za-z0-9_-]{86}$/.test(a.signature)) {
      authenticity = "INVALID";
      issues.push("CUSTODY_ATTESTATION_INVALID");
    } else {
      keyId = a.keyId;
      const matches = args.trustedKeys.filter(k => k.keyId === a.keyId);
      const key = matches.length === 1 ? matches[0] : undefined;
      if (!key || !iso(key.validFrom) || !iso(key.validUntil) ||
          key.validFrom > a.signedAt || key.validUntil < a.signedAt ||
          key.revokedAt !== null ||
          typeof key.publicKeyPem !== "string" || key.publicKeyPem.length > 4096) {
        authenticity = "UNTRUSTED";
        issues.push("CUSTODY_KEY_NOT_TRUSTED");
      } else {
        try {
          const publicKey = createPublicKey(key.publicKeyPem);
          const signature = Buffer.from(a.signature, "base64url");
          if (publicKey.asymmetricKeyType !== "ed25519" ||
              signature.length !== 64 || signature.toString("base64url") !== a.signature ||
              !verify(null, custodySigningBytes(a as unknown as CustodyAttestation),
                publicKey, signature)) {
            authenticity = "INVALID";
            issues.push("CUSTODY_SIGNATURE_INVALID");
          } else authenticity = "TRUSTED_KEY_SIGNATURE";
        } catch {
          authenticity = "INVALID";
          issues.push("CUSTODY_SIGNATURE_INVALID");
        }
      }
    }
  }
  const base: Omit<CustodyResult, "digest"> = {
    schema: "cyberpilot.assurance.custody.v1",
    organizationId: args.organizationId, incidentId: args.incidentId,
    checkedAt: args.checkedAt,
    manifestDigest: sha(manifest.digest) ? manifest.digest : null,
    integrity, authenticity, issues: [...new Set(issues)].sort(), keyId,
    providerOutcomeVerified: false, legalCertification: false,
  };
  return { ...base, digest: assuranceHash(base) };
}
