import { incidentDigest, type IncidentSnapshot } from "./incident-case-domain";
import { classifyIncidentEvidence, incidentEvidenceCeiling, type IncidentEvidenceClass } from "./incident-boundary-policy";
import { getIncidentPlaybook } from "./incident-playbook-catalog";
/** No customer text, subject reference, raw evidence IDs, provenance user IDs,
 * or approval notes are copied into the auditor-facing case overview. */
export function projectIncidentSummary(s: IncidentSnapshot) {
  const book = getIncidentPlaybook(s.type);
  const counts: Record<IncidentEvidenceClass, number> = {
    INTERNAL: 0, SENSITIVE: 0, RESTRICTED: 0, UNCLASSIFIED: 0,
  };
  for (const item of s.evidence) counts[classifyIncidentEvidence(s, item.stepId, item.source)]++;
  return { schema: "cyberpilot.incident.summary.v1" as const, id: s.id,
    type: s.type, severity: s.severity, status: s.status, revision: s.revision,
    createdAt: s.createdAt, updatedAt: s.updatedAt, snapshotDigest: incidentDigest(s),
    classification: incidentEvidenceCeiling(s), evidenceCounts: counts,
    assigned: s.ownerUserId !== null,
    steps: s.steps.map(step => {
      const spec = book.steps.find(x => x.id === step.stepId)!;
      const linked = s.evidence.filter(x => step.evidenceIds.includes(x.id));
      return { stepId: step.stepId, title: spec.title, status: step.status,
        evidenceCount: linked.length,
        declarations: linked.filter(x => !x.independent).length,
        observedIndependent: linked.filter(x => x.verdict === "OBSERVED" && x.independent).length,
        classificationCounts: linked.reduce((acc, item) => {
          acc[classifyIncidentEvidence(s, item.stepId, item.source)]++;
          return acc;
        }, { INTERNAL: 0, SENSITIVE: 0, RESTRICTED: 0, UNCLASSIFIED: 0 }),
        approvalRequired: spec.requiresApproval,
        approvalCount: s.approvals.filter(x => x.stepId === step.stepId).length };
    }),
    providerOperations: 0 as const, containmentVerified: false as const,
    rawEvidenceIncluded: false as const,
  };
}
export type IncidentSummary = ReturnType<typeof projectIncidentSummary>;
