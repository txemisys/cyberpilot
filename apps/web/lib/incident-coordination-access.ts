import type { CoordinationKind } from "./incident-coordination-ledger-domain";

export type IncidentAccessRole = "OWNER" | "ADMIN" | "AUDITOR" | "MEMBER";
export type IncidentCapability = "READ" | "CREATE" | "ASSIGN" | "CONTRIBUTE" |
  "SUBMIT" | "REVIEW" | "CLOSE" | "REOPEN" | "EXPORT";
const operators: readonly IncidentAccessRole[] = ["OWNER", "ADMIN"];
const readers: readonly IncidentAccessRole[] = [...operators, "AUDITOR"];
const policies: Record<CoordinationKind, Readonly<Record<string, IncidentCapability>>> = {
  INVESTIGATION: {
    CREATE: "CREATE", ASSIGN: "ASSIGN", START: "CONTRIBUTE",
    REQUEST_EVIDENCE: "CONTRIBUTE", ADD_EVIDENCE: "CONTRIBUTE",
    ADD_NOTE: "CONTRIBUTE", SUBMIT_REVIEW: "SUBMIT", REVIEW: "REVIEW",
    REOPEN: "REOPEN", CLOSE: "CLOSE",
  },
  CORRELATION: {
    CREATE: "CREATE", ASSIGN: "ASSIGN", START: "CONTRIBUTE",
    ALTERNATIVE: "CONTRIBUTE", ADD_EVIDENCE: "CONTRIBUTE",
    REQUIRE_EVIDENCE: "CONTRIBUTE", SUBMIT: "SUBMIT", DECIDE: "REVIEW",
    REOPEN: "REOPEN", CLOSE: "CLOSE",
  },
  SHIFT: {
    CREATE: "CREATE", ADD_NOTE: "CONTRIBUTE", MARK_REVIEWED: "CONTRIBUTE",
    RAISE_CONCERN: "CONTRIBUTE", CLEAR_CONCERN: "CONTRIBUTE",
    SUBMIT: "SUBMIT", ACCEPT: "REVIEW", RETURN: "REVIEW",
    REOPEN: "REOPEN", CLOSE: "CLOSE",
  },
  VERIFICATION: {
    CREATE: "CREATE", DECLARE_CLAIM: "CONTRIBUTE",
    REQUEST_EVIDENCE: "CONTRIBUTE", ADD_EVIDENCE: "CONTRIBUTE",
    SUBMIT_REVIEW: "SUBMIT", REVIEW: "REVIEW", REOPEN: "REOPEN",
    CLOSE_INTERNAL: "CLOSE",
  },
};

export function coordinationCapability(kind: CoordinationKind, operation: string):
  IncidentCapability | null {
  if (!Object.hasOwn(policies, kind)) return null;
  if (operation === "READ" || operation === "EXPORT") return operation;
  const policy = policies[kind];
  return Object.hasOwn(policy, operation) ? policy[operation]! : null;
}

export function canAccessCoordination(
  role: IncidentAccessRole, kind: CoordinationKind, operation: string,
): boolean {
  const capability = coordinationCapability(kind, operation);
  if (!capability) return false;
  return (capability === "READ" ? readers : operators).includes(role);
}

export function assertCoordinationAccess(
  role: IncidentAccessRole, kind: CoordinationKind, operation: string,
): void {
  if (!canAccessCoordination(role, kind, operation))
    throw Error("COORDINATION_CAPABILITY_DENIED");
}

/** The membership read must use the same transaction as the protected mutation.
 * Role changes concurrent with the write participate in serializable isolation.
 * This does not grant permissions beyond the existing organization membership.
 */
export async function assertCurrentCoordinationMembership(
  lookup: () => Promise<{ role: string } | null>,
  assertedRole: IncidentAccessRole,
  kind: CoordinationKind,
  operation: string,
): Promise<void> {
  assertCoordinationAccess(assertedRole, kind, operation);
  const membership = await lookup();
  if (!membership || membership.role !== assertedRole)
    throw Error("COORDINATION_MEMBERSHIP_REVOKED");
}
