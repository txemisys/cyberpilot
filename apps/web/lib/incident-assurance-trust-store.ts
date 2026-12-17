import { createPublicKey } from "node:crypto";
import { assuranceHash } from "./incident-assurance-bundle-domain";
import type { AssuranceTrustKey } from "./incident-assurance-attestation-domain";

const id = (v: unknown): v is string => typeof v === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
const iso = (v: unknown): v is string => typeof v === "string" &&
  Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
const fields = ["keyId", "organizationId", "algorithm", "publicKeyPem",
  "notBefore", "notAfter", "revokedAt"];
export type AssuranceTrustStore = {
  keys: AssuranceTrustKey[];
  digest: string;
};
/** Only deployment configuration can establish trust. Never load keys
 * from uploaded manifests, request headers, or remote key URLs. */
export function parseAssuranceTrustStore(raw: string | undefined): AssuranceTrustStore {
  if (!raw) return { keys: [], digest: assuranceHash([]) };
  if (Buffer.byteLength(raw, "utf8") > 262144)
    throw Error("ASSURANCE_IMPORT_TRUST_CONFIG_INVALID");
  let parsed: unknown;
  try { parsed = JSON.parse(raw); }
  catch { throw Error("ASSURANCE_IMPORT_TRUST_CONFIG_INVALID"); }
  if (!Array.isArray(parsed) || parsed.length > 100)
    throw Error("ASSURANCE_IMPORT_TRUST_CONFIG_INVALID");
  const seen = new Set<string>();
  const keys: AssuranceTrustKey[] = [];
  for (const value of parsed) {
    if (!value || typeof value !== "object" || Array.isArray(value) ||
        Object.keys(value).length !== fields.length ||
        fields.some(k => !Object.prototype.hasOwnProperty.call(value, k)))
      throw Error("ASSURANCE_IMPORT_TRUST_CONFIG_INVALID");
    const key = value as AssuranceTrustKey;
    if (!id(key.keyId) || !id(key.organizationId) ||
        key.algorithm !== "Ed25519" || !iso(key.notBefore) ||
        !iso(key.notAfter) || key.notBefore >= key.notAfter ||
        (key.revokedAt !== null && !iso(key.revokedAt)) ||
        typeof key.publicKeyPem !== "string" || key.publicKeyPem.length > 2048 ||
        !/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\s*$/.test(key.publicKeyPem))
      throw Error("ASSURANCE_IMPORT_TRUST_CONFIG_INVALID");
    const scope = JSON.stringify([key.organizationId, key.keyId]);
    if (seen.has(scope)) throw Error("ASSURANCE_IMPORT_TRUST_CONFIG_INVALID");
    seen.add(scope);
    try {
      const publicKey = createPublicKey(key.publicKeyPem);
      if (publicKey.asymmetricKeyType !== "ed25519") throw Error("algorithm");
      keys.push({ ...key, publicKeyPem: publicKey.export({
        type: "spki", format: "pem",
      }).toString() });
    } catch { throw Error("ASSURANCE_IMPORT_TRUST_CONFIG_INVALID"); }
  }
  keys.sort((a, b) => a.organizationId.localeCompare(b.organizationId) ||
    a.keyId.localeCompare(b.keyId));
  return { keys, digest: assuranceHash(keys) };
}
export function organizationTrustStore(store: AssuranceTrustStore, organizationId: string) {
  if (!id(organizationId)) throw Error("ASSURANCE_IMPORT_SCOPE_INVALID");
  const keys = store.keys.filter(k => k.organizationId === organizationId);
  return { keys, digest: assuranceHash(keys) };
}
export function loadAssuranceTrustStore(organizationId: string) {
  return organizationTrustStore(
    parseAssuranceTrustStore(process.env.CYBERPILOT_ASSURANCE_TRUST_KEYS_JSON),
    organizationId,
  );
}
