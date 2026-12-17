import { createPublicKey, verify } from "node:crypto";
import { assuranceHash } from "./incident-assurance-bundle-domain";
import type { AssuranceImportResult } from "./incident-assurance-import-domain";

export type AssuranceTrustKey = {
  keyId: string;
  organizationId: string;
  algorithm: "Ed25519";
  publicKeyPem: string;
  notBefore: string;
  notAfter: string;
  revokedAt: string | null;
};
export type AssuranceAttestation = {
  schema: "cyberpilot.assurance.attestation.v1";
  organizationId: string;
  incidentId: string;
  manifestDigest: string;
  merkleRoot: string;
  keyId: string;
  algorithm: "Ed25519";
  signedAt: string;
  signature: string;
};
const id = (x: unknown): x is string => typeof x === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(x);
const iso = (x: unknown): x is string => typeof x === "string" &&
  Number.isFinite(Date.parse(x)) && new Date(x).toISOString() === x;
const hash = (x: unknown): x is string =>
  typeof x === "string" && /^[a-f0-9]{64}$/.test(x);
export type AttestationResult = {
  status: "UNSIGNED" | "UNTRUSTED" | "INVALID" | "VERIFIED_TRUSTED_KEY";
  reason: string;
  keyReference: string | null;
  checkedAt: string;
  manifestDigest: string | null;
  providerEffectsVerified: false;
};
const fields = [
  "schema", "organizationId", "incidentId", "manifestDigest", "merkleRoot",
  "keyId", "algorithm", "signedAt", "signature",
];
export function attestationSigningBytes(a: Omit<AssuranceAttestation, "signature">) {
  return Buffer.from(JSON.stringify([
    a.schema, a.organizationId, a.incidentId, a.manifestDigest,
    a.merkleRoot, a.keyId, a.algorithm, a.signedAt,
  ]), "utf8");
}
/** Trust keys must be obtained from a server-managed configuration, not an
 * uploaded package. A trusted signature authenticates only these bytes. */
export function verifyAssuranceAttestation(input: {
  attestation: unknown;
  verification: AssuranceImportResult;
  organizationId: string;
  incidentId: string;
  checkedAt: string;
  trustKeys: readonly AssuranceTrustKey[];
}): AttestationResult {
  const result = (status: AttestationResult["status"], reason: string,
    keyReference: string | null = null): AttestationResult => ({
    status, reason, keyReference, checkedAt: input.checkedAt,
    manifestDigest: input.verification.manifestDigest,
    providerEffectsVerified: false,
  });
  if (!id(input.organizationId) || !id(input.incidentId) ||
      !iso(input.checkedAt) || input.verification.status === "REJECTED" ||
      input.verification.resultDigest !== assuranceHash({
        ...input.verification, resultDigest: undefined,
      }))
    return result("INVALID", "VERIFICATION_INVALID");
  if (input.attestation === null || input.attestation === undefined)
    return result("UNSIGNED", "NO_ATTESTATION");
  if (typeof input.attestation !== "object" || Array.isArray(input.attestation))
    return result("INVALID", "ATTESTATION_SHAPE");
  const a = input.attestation as AssuranceAttestation;
  if (Object.keys(a).length !== fields.length ||
      fields.some(k => !Object.prototype.hasOwnProperty.call(a, k)) ||
      a.schema !== "cyberpilot.assurance.attestation.v1" ||
      !id(a.keyId) || !hash(a.manifestDigest) || !hash(a.merkleRoot) ||
      !iso(a.signedAt) || a.signedAt > input.checkedAt ||
      typeof a.signature !== "string" ||
      !/^[A-Za-z0-9+/]{86}==$/.test(a.signature))
    return result("INVALID", "ATTESTATION_SHAPE");
  if (a.algorithm !== "Ed25519") return result("INVALID", "ALGORITHM_DENIED");
  if (a.organizationId !== input.organizationId || a.incidentId !== input.incidentId ||
      a.manifestDigest !== input.verification.manifestDigest ||
      a.merkleRoot !== input.verification.merkleRoot)
    return result("INVALID", "ATTESTATION_SCOPE_MISMATCH");
  if (!Array.isArray(input.trustKeys) || input.trustKeys.length > 100)
    return result("UNTRUSTED", "TRUST_STORE_INVALID");
  const candidates = input.trustKeys.filter(k =>
    k.keyId === a.keyId && k.organizationId === input.organizationId);
  if (candidates.length !== 1)
    return result("UNTRUSTED", "KEY_NOT_UNIQUELY_TRUSTED");
  const key = candidates[0]!;
  const keyReference = assuranceHash([key.organizationId, key.keyId]);
  if (key.algorithm !== "Ed25519" || !iso(key.notBefore) || !iso(key.notAfter) ||
      key.notBefore >= key.notAfter || a.signedAt < key.notBefore ||
      a.signedAt >= key.notAfter || input.checkedAt >= key.notAfter ||
      key.revokedAt !== null ||
      typeof key.publicKeyPem !== "string" || key.publicKeyPem.length > 2048 ||
      !key.publicKeyPem.startsWith("-----BEGIN PUBLIC KEY-----"))
    return result("UNTRUSTED", "KEY_OUTSIDE_TRUST_WINDOW", keyReference);
  try {
    const publicKey = createPublicKey(key.publicKeyPem);
    if (publicKey.asymmetricKeyType !== "ed25519")
      return result("INVALID", "KEY_ALGORITHM_MISMATCH", keyReference);
    const signature = Buffer.from(a.signature, "base64");
    if (signature.length !== 64 || signature.toString("base64") !== a.signature)
      return result("INVALID", "SIGNATURE_ENCODING", keyReference);
    const valid = verify(null, attestationSigningBytes(a), publicKey, signature);
    return valid ? result("VERIFIED_TRUSTED_KEY", "SIGNATURE_VALID", keyReference)
      : result("INVALID", "SIGNATURE_INVALID", keyReference);
  } catch {
    return result("INVALID", "CRYPTOGRAPHIC_VERIFICATION_FAILED", keyReference);
  }
}
