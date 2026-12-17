import { incidentDigest, validateIncidentSnapshot, type IncidentSnapshot } from "./incident-case-domain";
import { incidentEvidenceCeiling, type IncidentEvidenceClass } from "./incident-boundary-policy";
import type { IncidentRole } from "./incident-playbook-catalog";
import { admissionDigest } from "./incident-action-admission-domain";

export type AccessOperation =
  | "CASE_SUMMARY" | "CASE_DETAIL" | "CASE_MUTATION" | "DOSSIER_EXPORT"
  | "COORDINATION_DETAIL" | "COORDINATION_MUTATION" | "COORDINATION_EXPORT"
  | "OPERATIONS_SUMMARY" | "OPERATIONS_DETAIL" | "OPERATIONS_EXPORT"
  | "ASSURANCE_PSEUDONYMIZED" | "ASSURANCE_IDENTIFIED" | "ASSURANCE_IMPORT" | "ASSURANCE_RECEIPTS"
  | "RECOVERY_SUMMARY" | "RECOVERY_DETAIL" | "RECOVERY_MUTATION"
  | "RELEASE_INDEX" | "RELEASE_DETAIL" | "RELEASE_MUTATION" | "ACCESS_REVIEW";
export type AccessMode = "DENIED" | "SUMMARY" | "PSEUDONYMIZED" | "FULL" | "MUTATION" | "RELEASE_REQUIRED";
export type AccessActor = { organizationId: string; userId: string; role: IncidentRole };
type Rule = { owner: AccessMode; admin: AccessMode; auditor: AccessMode; member: AccessMode;
  classified: boolean; export: boolean; description: string };
const managers = (mode: AccessMode, description: string, options: Partial<Pick<Rule, "classified" | "export">> = {}): Rule =>
  ({ owner: mode, admin: mode, auditor: "DENIED", member: "DENIED", classified: false, export: false, description, ...options });
const review = (mode: AccessMode, description: string): Rule =>
  ({ ...managers(mode, description), auditor: mode });
const rules: Record<AccessOperation, Rule> = {
  CASE_SUMMARY: review("SUMMARY", "Incident summary without free text or evidence references"),
  CASE_DETAIL: managers("FULL", "Incident case and original evidence"),
  CASE_MUTATION: managers("MUTATION", "Incident changes; individual commands have independent checks"),
  DOSSIER_EXPORT: managers("FULL", "Original case dossier; sensitive evidence requires release", { classified: true, export: true }),
  COORDINATION_DETAIL: managers("FULL", "Original coordination ledger and actor references"),
  COORDINATION_MUTATION: managers("MUTATION", "Coordination updates"),
  COORDINATION_EXPORT: managers("FULL", "Original coordination audit; sensitive content is not directly exportable", { classified: true, export: true }),
  OPERATIONS_SUMMARY: review("SUMMARY", "Aggregate operational workload and gaps"),
  OPERATIONS_DETAIL: managers("FULL", "Operational work and assigned actors"),
  OPERATIONS_EXPORT: managers("FULL", "Operational work export", { classified: true, export: true }),
  ASSURANCE_PSEUDONYMIZED: review("PSEUDONYMIZED", "Assurance manifest with scoped references and no payload"),
  ASSURANCE_IDENTIFIED: managers("FULL", "Assurance manifest with original references", { classified: true, export: true }),
  ASSURANCE_IMPORT: managers("MUTATION", "Record an independent local verification receipt"),
  ASSURANCE_RECEIPTS: review("PSEUDONYMIZED", "Local import receipts and custody fingerprints"),
  RECOVERY_SUMMARY: review("SUMMARY", "Recovery metrics and reviewed coverage"),
  RECOVERY_DETAIL: managers("FULL", "Recovery observations, operator and reviewer"),
  RECOVERY_MUTATION: managers("MUTATION", "Recovery drill changes with separate independent review"),
  RELEASE_INDEX: review("SUMMARY", "Release states without approval notes or identities"),
  RELEASE_DETAIL: managers("FULL", "Release scope, original approval notes and identities"),
  RELEASE_MUTATION: managers("MUTATION", "Release transitions; independent approval and source revalidation required"),
  ACCESS_REVIEW: review("SUMMARY", "Review currently available capabilities and decisions"),
};
const roles: IncidentRole[] = ["OWNER", "ADMIN", "AUDITOR", "MEMBER"];
const modeKey = { OWNER: "owner", ADMIN: "admin", AUDITOR: "auditor", MEMBER: "member" } as const;
const id = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{3,127}$/.test(v);
const iso = (v: unknown): v is string => typeof v === "string" && Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
export const accessOperations = Object.keys(rules) as AccessOperation[];
export type AccessDecision = {
  schema: "cyberpilot.incident.access.v1"; operation: AccessOperation; mode: AccessMode; allowed: boolean;
  code: string; organizationReference: string; incidentReference: string; actorReference: string;
  classification: IncidentEvidenceClass; revision: number; snapshotDigest: string;
  checkedAt: string; policyVersion: 1; providerWritesAuthorized: false; digest: string;
};
export function evaluateAccess(input: { actor: AccessActor; member: AccessActor | null;
  snapshot: IncidentSnapshot; operation: AccessOperation; checkedAt: string }): AccessDecision {
  const { actor, member, snapshot, operation, checkedAt } = input;
  if (validateIncidentSnapshot(snapshot).length) throw Error("INCIDENT_ACCESS_SNAPSHOT_CORRUPT");
  const classification = incidentEvidenceCeiling(snapshot);
  let mode: AccessMode = "DENIED", code = "INCIDENT_ACCESS_ROLE_DENIED";
  if (!id(actor.userId) || actor.organizationId !== snapshot.organizationId || !member ||
      member.organizationId !== snapshot.organizationId || member.userId !== actor.userId ||
      member.role !== actor.role || !roles.includes(actor.role)) code = "INCIDENT_ACCESS_MEMBERSHIP_DENIED";
  else if (!iso(checkedAt) || checkedAt < snapshot.updatedAt) code = "INCIDENT_ACCESS_CLOCK_INVALID";
  else if (!Object.hasOwn(rules, operation)) code = "INCIDENT_ACCESS_OPERATION_DENIED";
  else {
    const rule = rules[operation];
    mode = rule[modeKey[actor.role]];
    if (mode !== "DENIED" && rule.classified && classification === "UNCLASSIFIED") {
      mode = "DENIED"; code = "INCIDENT_ACCESS_CLASSIFICATION_DENIED";
    } else if (mode !== "DENIED" && rule.export && classification !== "INTERNAL") {
      // Only the dossier has a corresponding independently approved release
      // artifact today. All other original exports remain blocked.
      mode = operation === "DOSSIER_EXPORT" ? "RELEASE_REQUIRED" : "DENIED";
      code = operation === "DOSSIER_EXPORT" ? "INCIDENT_SENSITIVE_EXPORT_RELEASE_REQUIRED" : "INCIDENT_ACCESS_SENSITIVE_EXPORT_DENIED";
    } else if (mode !== "DENIED") code = "INCIDENT_ACCESS_ALLOWED";
  }
  const base = { schema: "cyberpilot.incident.access.v1" as const, operation, mode,
    allowed: mode !== "DENIED" && mode !== "RELEASE_REQUIRED", code,
    organizationReference: admissionDigest(["org", snapshot.organizationId]),
    incidentReference: admissionDigest([snapshot.organizationId, snapshot.id]),
    actorReference: admissionDigest([snapshot.organizationId, actor.userId]),
    classification, revision: snapshot.revision, snapshotDigest: incidentDigest(snapshot),
    checkedAt, policyVersion: 1 as const, providerWritesAuthorized: false as const };
  return { ...base, digest: admissionDigest(base) };
}
export function describeAccessMatrix(input: Omit<Parameters<typeof evaluateAccess>[0], "operation">) {
  return accessOperations.map(operation => {
    const decision = evaluateAccess({ ...input, operation });
    return { operation, mode: decision.mode, allowed: decision.allowed, code: decision.code,
      description: rules[operation].description, decisionDigest: decision.digest };
  });
}
export function verifyAccessDecision(value: AccessDecision) {
  try {
    if (value.schema !== "cyberpilot.incident.access.v1" || !accessOperations.includes(value.operation) ||
        value.policyVersion !== 1 || value.providerWritesAuthorized !== false || !iso(value.checkedAt) ||
        !Number.isSafeInteger(value.revision) || value.revision < 1 ||
        !["INTERNAL", "SENSITIVE", "RESTRICTED", "UNCLASSIFIED"].includes(value.classification) ||
        !["DENIED", "SUMMARY", "PSEUDONYMIZED", "FULL", "MUTATION", "RELEASE_REQUIRED"].includes(value.mode) ||
        value.allowed !== (value.mode !== "DENIED" && value.mode !== "RELEASE_REQUIRED") ||
        ![value.organizationReference, value.incidentReference, value.actorReference, value.snapshotDigest, value.digest]
          .every(x => typeof x === "string" && /^[a-f0-9]{64}$/.test(x))) return false;
    const { digest, ...body } = value;
    return digest === admissionDigest(body);
  } catch { return false; }
}
