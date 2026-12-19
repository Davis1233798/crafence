import { computeCvss31 } from "./cvss";
import type { SrpDeadlineWindow, SrpEvaluation, SrpIncident } from "./types";

const HOUR_MS = 3600 * 1000;
const DAY_MS = 24 * HOUR_MS;

export function addDaysUtc(iso: string, days: number): string {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return "";
  return new Date(ms + days * DAY_MS).toISOString();
}

export function addHoursUtc(iso: string, hours: number): string {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return "";
  return new Date(ms + hours * HOUR_MS).toISOString();
}

export function addOneMonthUtc(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const copy = new Date(d.getTime());
  copy.setUTCMonth(copy.getUTCMonth() + 1);
  return copy.toISOString();
}

export function formatRemainingDuration(ms: number): string {
  const abs = Math.abs(ms);
  const days = Math.floor(abs / DAY_MS);
  const hours = Math.floor((abs % DAY_MS) / HOUR_MS);
  const minutes = Math.floor((abs % HOUR_MS) / 60000);
  const seconds = Math.floor((abs % 60000) / 1000);
  const prefix = ms < 0 ? "OVERDUE " : "";
  if (days > 0) return `${prefix}${days}d ${hours}h ${minutes}m`;
  return `${prefix}${String(hours).padStart(2, "0")}h ${String(minutes).padStart(2, "0")}m ${String(seconds).padStart(2, "0")}s`;
}

export function evaluateSrpIncident(incident: SrpIncident, nowIso = new Date().toISOString()): SrpEvaluation {
  const nowMs = Date.parse(nowIso);
  const cvss = computeCvss31(incident.cvss);

  const blockers: string[] = [];
  const warnings: string[] = [];

  if (!incident.awarenessTimestampUtc || Number.isNaN(Date.parse(incident.awarenessTimestampUtc))) {
    blockers.push("Valid UTC awareness timestamp is required to start the statutory Art. 14 clock.");
  }
  if (!incident.euLoginMfaReady) {
    warnings.push("Assigned Representative EU Login + MFA account is marked NOT READY for portal.cra-srp.enisa.europa.eu.");
  }
  if (incident.requestArt16CvdDelay && !incident.art16DelayJustification.trim()) {
    blockers.push("Article 16 justified dissemination delay requested without written justification.");
  }

  // Stage 1: 24h Early Warning
  const stage1Missing: string[] = [];
  if (!incident.organizationName.trim()) stage1Missing.push("Manufacturer legal name");
  if (!incident.assignedRepresentativeName.trim()) stage1Missing.push("Assigned Representative name");
  if (!incident.assignedRepresentativeEmail.trim()) stage1Missing.push("Assigned Representative email");
  if (!incident.mainEstablishmentCountry.trim()) stage1Missing.push("Main EU establishment country");
  if (!incident.productName.trim()) stage1Missing.push("Product name");
  if (!incident.productVersion.trim()) stage1Missing.push("Affected product version");
  if (incident.affectedMemberStates.length === 0) stage1Missing.push("Affected EU Member States");
  if (!incident.awarenessTimestampUtc) stage1Missing.push("UTC awareness timestamp");

  // Stage 2: 72h Detailed Notification
  const stage2Missing: string[] = [...stage1Missing];
  if (!incident.summaryTitle.trim()) stage2Missing.push("Notification title");
  if (!incident.exploitNature.trim()) stage2Missing.push("Nature of vulnerability/exploit");
  if (!incident.impactDescription.trim()) stage2Missing.push("Initial CIA impact assessment");
  if (!incident.mitigationOrPatch.trim()) stage2Missing.push("Mitigation / interim workaround status");

  // Stage 3: Final Report
  const stage3Missing: string[] = [];
  if (!incident.rootCauseAnalysis.trim()) stage3Missing.push("Root-cause analysis");
  if (!incident.mitigationOrPatch.trim()) stage3Missing.push("Corrective measure description");
  if (incident.eventType === "actively_exploited_vulnerability" && !incident.patchAvailableTimestampUtc) {
    stage3Missing.push("Patch availability UTC timestamp");
  }
  if (!incident.patchArtifactSha512.trim()) {
    warnings.push("Adding the SHA-512 hash of the final patch artifact strengthens Art. 14 final report verifiability.");
  }

  const due24h = addHoursUtc(incident.awarenessTimestampUtc, 24);
  const due72h = addHoursUtc(incident.awarenessTimestampUtc, 72);
  const isVuln = incident.eventType === "actively_exploited_vulnerability";
  const finalBase = isVuln
    ? incident.patchAvailableTimestampUtc || due72h
    : incident.notification72hSubmittedUtc || due72h;
  const dueFinal = isVuln ? addDaysUtc(finalBase, 14) : addOneMonthUtc(finalBase);

  const windows: SrpDeadlineWindow[] = [
    {
      stage: "early_warning_24h",
      label: "Stage 1 — Early Warning (24h)",
      statutoryRef: isVuln ? "Art. 14(2)(a)" : "Art. 14(4)(a)",
      dueUtc: due24h,
      remainingMs: due24h ? Date.parse(due24h) - nowMs : 0,
      isOverdue: due24h ? nowMs > Date.parse(due24h) : false,
      requiredFieldsComplete: stage1Missing.length === 0,
      missingFields: stage1Missing,
    },
    {
      stage: "notification_72h",
      label: "Stage 2 — Detailed Notification (72h)",
      statutoryRef: isVuln ? "Art. 14(2)(b)" : "Art. 14(4)(b)",
      dueUtc: due72h,
      remainingMs: due72h ? Date.parse(due72h) - nowMs : 0,
      isOverdue: due72h ? nowMs > Date.parse(due72h) : false,
      requiredFieldsComplete: stage2Missing.length === 0,
      missingFields: stage2Missing,
    },
    {
      stage: "final_report",
      label: isVuln ? "Stage 3 — Final Report (14d post-patch)" : "Stage 3 — Final Report (1m post-72h)",
      statutoryRef: isVuln ? "Art. 14(2)(c)" : "Art. 14(4)(c)",
      dueUtc: dueFinal,
      remainingMs: dueFinal ? Date.parse(dueFinal) - nowMs : 0,
      isOverdue: dueFinal ? nowMs > Date.parse(dueFinal) : false,
      requiredFieldsComplete: stage3Missing.length === 0,
      missingFields: stage3Missing,
    },
  ];

  const totalChecks = 15;
  const uniqueMissing = new Set([...stage1Missing, ...stage2Missing, ...stage3Missing]);
  const readinessPct = Math.max(0, Math.min(100, Math.round(((totalChecks - uniqueMissing.size) / totalChecks) * 100)));

  return { windows, cvss, readinessPct, blockers, warnings };
}

export function renderSrpFieldSheetMarkdown(incident: SrpIncident, evaluation: SrpEvaluation): string {
  const lines: string[] = [
    `# ENISA Single Reporting Platform (SRP) — Article 14 Field Sheet`,
    ``,
    `> Generated locally by CRAFence. Submit manually via \`https://portal.cra-srp.enisa.europa.eu\` (EU Login + MFA required).`,
    `> **Important:** Verify legal wording with your Assigned Representative / counsel prior to submission.`,
    ``,
    `## Event & Statutory Clocks`,
    `- **Tracking ID:** ${incident.id}`,
    `- **Event Type:** ${incident.eventType === "actively_exploited_vulnerability" ? "Actively Exploited Vulnerability (Art. 14(2))" : "Severe Incident (Art. 14(4))"}`,
    `- **Awareness Timestamp (UTC):** ${incident.awarenessTimestampUtc}`,
    `- **TLP Classification:** TLP:${incident.tlpLevel}`,
    `- **CVSS v3.1 Base:** ${evaluation.cvss.score.toFixed(1)} (${evaluation.cvss.severity}) — \`${evaluation.cvss.vectorString}\``,
    `- **24h Early Warning Due:** ${evaluation.windows[0].dueUtc} (${evaluation.windows[0].requiredFieldsComplete ? "READY" : "MISSING FIELDS"})`,
    `- **72h Notification Due:** ${evaluation.windows[1].dueUtc} (${evaluation.windows[1].requiredFieldsComplete ? "READY" : "MISSING FIELDS"})`,
    `- **Final Report Due:** ${evaluation.windows[2].dueUtc} (${evaluation.windows[2].requiredFieldsComplete ? "READY" : "MISSING FIELDS"})`,
    ``,
    `## Stage 1 — 24h Early Warning`,
    `- **Organization:** ${incident.organizationName || "MISSING"}`,
    `- **Assigned Representative:** ${incident.assignedRepresentativeName || "MISSING"} <${incident.assignedRepresentativeEmail || "MISSING"}>`,
    `- **EU Login + MFA Ready:** ${incident.euLoginMfaReady ? "Yes" : "NO — set up immediately"}`,
    `- **Main EU Establishment:** ${incident.mainEstablishmentCountry || "MISSING"}`,
    `- **Product & Version:** ${incident.productName} ${incident.productVersion}`,
    `- **Package URL / CPE:** ${incident.affectedPurl || "N/A"} | ${incident.affectedCpe || "N/A"}`,
    `- **Affected EU Member States:** ${incident.affectedMemberStates.join(", ") || "MISSING"}`,
    `- **Suspected Unlawful/Malicious Act:** ${incident.suspectedMaliciousAct ? "Yes" : "No / Unknown"}`,
    `- **Cross-Border Impact:** ${incident.crossBorderImpact ? "Yes" : "No / Under evaluation"}`,
    ``,
    `## Stage 2 — 72h Detailed Notification`,
    `- **Title:** ${incident.summaryTitle}`,
    `- **CVE / CWE:** ${incident.cveId || "Pending assignment"} / ${incident.cweId || "N/A"}`,
    `- **Exploit Nature:** ${incident.exploitNature || "MISSING"}`,
    `- **Impact Assessment:** ${incident.impactDescription || "MISSING"}`,
    `- **Indicators of Compromise (IoCs):**`,
    incident.indicatorsOfCompromise || "None observed / under triage",
    `- **Mitigation / Interim Workaround:** ${incident.mitigationOrPatch || "MISSING"}`,
    `- **Art. 16 Dissemination Delay Requested:** ${incident.requestArt16CvdDelay ? `YES — ${incident.art16DelayJustification}` : "No"}`,
    ``,
    `## Stage 3 — Final Report`,
    `- **Root-Cause Analysis:** ${incident.rootCauseAnalysis || "Pending"}`,
    `- **Patch Available (UTC):** ${incident.patchAvailableTimestampUtc || "Pending"}`,
    `- **Patch Artifact SHA-512:** ${incident.patchArtifactSha512 || "Pending"}`,
  ];
  return lines.join("\n");
}
