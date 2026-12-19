import { classifyProduct } from "./classifier";
import { ANNEX_I_REQUIREMENTS } from "./craCatalog";
import type { AnnexVIIReport, BsiAuditReport, EvidenceStatus, ProductProfile, ScanReport } from "./types";

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function evaluateAnnexVII(
  profile: ProductProfile,
  bsiReport: BsiAuditReport | null,
  scanReport: ScanReport | null
): AnnexVIIReport {
  const classification = classifyProduct(profile);

  const annexIMatrix = ANNEX_I_REQUIREMENTS.map((req) => {
    const manual = profile.evidenceStatuses[req.id];
    const matchingFindings =
      scanReport?.findings.filter((f) => req.autoRuleIds.includes(f.ruleId)) ?? [];
    let status: EvidenceStatus = manual ?? "unreviewed";
    let autoDetected = false;

    if (!manual || manual === "unreviewed") {
      if (req.id === "p2-1" && bsiReport) {
        status = bsiReport.bsiTr03183Compliant ? "pass" : bsiReport.craMinimumMet ? "partial" : "fail";
        autoDetected = true;
      } else if (matchingFindings.length > 0) {
        const hasSevere = matchingFindings.some((f) => f.severity === "critical" || f.severity === "high");
        status = hasSevere ? "fail" : "partial";
        autoDetected = true;
      } else if (scanReport && req.autoRuleIds.length > 0) {
        status = "pass";
        autoDetected = true;
      }
    }

    return {
      requirement: req,
      status,
      autoDetected,
      findingCount: matchingFindings.length,
      note:
        profile.evidenceNotes[req.id] ||
        (matchingFindings.length > 0
          ? `${matchingFindings.length} scanner finding(s) linked.`
          : autoDetected
            ? "Auto-evaluated from loaded SBOM / repository scan."
            : "Pending manual engineering evidence review."),
    };
  });

  const makeSection = (
    id: string,
    number: string,
    title: string,
    citation: string,
    items: { label: string; ok: boolean; detail: string }[]
  ) => {
    const passed = items.filter((i) => i.ok).length;
    const score = Math.round((passed / Math.max(items.length, 1)) * 100);
    const status: "complete" | "partial" | "missing" =
      score === 100 ? "complete" : score > 0 ? "partial" : "missing";
    return { id, number, title, citation, score, status, items };
  };

  const part1 = annexIMatrix.filter((r) => r.requirement.part === "Part I");
  const part1Pass = part1.filter((r) => r.status === "pass" || r.status === "not_applicable").length;
  const part2 = annexIMatrix.filter((r) => r.requirement.part === "Part II");
  const part2Pass = part2.filter((r) => r.status === "pass" || r.status === "not_applicable").length;

  const sections = [
    makeSection("sec-1", "1", "General Product Description & Annex II User Info", "Annex VII(1)", [
      { label: "Unique product identification & version", ok: Boolean(profile.name && profile.uniqueId && profile.version), detail: `${profile.name} (${profile.uniqueId}) v${profile.version}` },
      { label: "Intended purpose documented", ok: profile.intendedPurpose.trim().length >= 20, detail: profile.intendedPurpose ? "Provided" : "Missing" },
      { label: "Manufacturer legal name & address", ok: Boolean(profile.manufacturerName && profile.manufacturerAddress), detail: profile.manufacturerName || "Missing" },
      {
        label: "EU Authorised Rep (required if non-EU)",
        ok: !classification.requiresEuAuthorizedRep || Boolean(profile.euAuthorizedRepName && profile.euAuthorizedRepAddress),
        detail: classification.requiresEuAuthorizedRep ? profile.euAuthorizedRepName || "Required — missing" : "Not required (EU-based)",
      },
    ]),
    makeSection("sec-2", "2", "Design, Development, Production & Vulnerability Handling", "Annex VII(2)", [
      { label: "System architecture description", ok: profile.architectureSummary.trim().length >= 20, detail: profile.architectureSummary ? "Provided" : "Missing" },
      { label: "Machine-readable SBOM (Annex I Part II(1))", ok: Boolean(bsiReport?.craMinimumMet), detail: bsiReport ? `${bsiReport.formatLabel} — BSI score ${bsiReport.score}/100` : "No SBOM loaded" },
      { label: "Coordinated Vulnerability Disclosure (CVD) policy & contact", ok: Boolean(profile.contactEmail && profile.cvdPolicySummary.trim().length >= 15), detail: profile.contactEmail || "Missing" },
      { label: "Secure update distribution design", ok: profile.updateMechanismSummary.trim().length >= 20, detail: profile.updateMechanismSummary ? "Provided" : "Missing" },
      { label: "Production & monitoring validation", ok: profile.productionValidationSummary.trim().length >= 15, detail: profile.productionValidationSummary ? "Provided" : "Missing" },
    ]),
    makeSection("sec-3", "3", "Cybersecurity Risk Assessment & Annex I Mapping", "Annex VII(3)", [
      { label: "Annex I Part I essential properties addressed", ok: part1Pass === part1.length, detail: `${part1Pass}/${part1.length} properties verified` },
      { label: "Annex I Part II vulnerability handling addressed", ok: part2Pass === part2.length, detail: `${part2Pass}/${part2.length} obligations verified` },
      { label: "Zero open critical/high scanner findings", ok: Boolean(scanReport && scanReport.counts.critical === 0 && scanReport.counts.high === 0), detail: scanReport ? `${scanReport.counts.critical} critical, ${scanReport.counts.high} high` : "No repository scan run" },
    ]),
    makeSection("sec-4", "4", "Support Period Determination & Justification", "Annex VII(4) & Art. 13(8)", [
      { label: "Support period duration & end month disclosed", ok: Boolean(profile.supportPeriodYears > 0 && profile.supportPeriodEndMonth), detail: `${profile.supportPeriodYears}y (until ${profile.supportPeriodEndMonth || "unset"})` },
      { label: "No Art. 13(8) 5-year floor warning", ok: !classification.supportPeriodWarning, detail: classification.supportPeriodWarning ?? "Compliant with Art. 13(8)" },
      { label: "Written support-period justification", ok: profile.supportJustification.trim().length >= 20, detail: profile.supportJustification ? "Provided" : "Missing" },
    ]),
    makeSection("sec-5", "5", "Harmonized Standards & Common Specifications", "Annex VII(5)", [
      { label: "Applied standards / solutions listed", ok: profile.appliedStandards.length > 0, detail: `${profile.appliedStandards.length} standard(s) listed` },
      {
        label: "Notified Body certificate (if Class II / Critical / non-harmonized Class I)",
        ok: !classification.requiresNotifiedBody || Boolean(profile.notifiedBodyName && profile.notifiedBodyNumber && profile.certificateId),
        detail: classification.requiresNotifiedBody ? profile.certificateId || "Mandatory — pending Notified Body" : "Not required (Module A)",
      },
    ]),
    makeSection("sec-6", "6", "Test Reports & Verification Evidence", "Annex VII(6)", [
      { label: "Static Annex I scan report attached", ok: Boolean(scanReport && scanReport.filesScanned > 0), detail: scanReport ? `${scanReport.filesScanned} file(s), score ${scanReport.score}/100` : "Not run" },
      { label: "BSI TR-03183-2 SBOM verification complete", ok: Boolean(bsiReport?.bsiTr03183Compliant), detail: bsiReport ? (bsiReport.bsiTr03183Compliant ? "Compliant" : `${bsiReport.rules.filter((r) => r.status !== "pass").length} gap(s) remaining`) : "Not run" },
    ]),
  ];

  const overallScore = Math.round(sections.reduce((acc, s) => acc + s.score, 0) / sections.length);
  const grade: AnnexVIIReport["grade"] =
    overallScore >= 90 ? "A" : overallScore >= 75 ? "B" : overallScore >= 60 ? "C" : overallScore >= 40 ? "D" : "F";
  const readyForSelfAssessment = !classification.requiresNotifiedBody && overallScore >= 85;

  return { overallScore, grade, readyForSelfAssessment, sections, annexIMatrix };
}

export function renderAnnexVDeclarationHtml(profile: ProductProfile): string {
  const cls = classifyProduct(profile);
  const today = new Date().toISOString().slice(0, 10);
  const standardsList =
    profile.appliedStandards.length > 0
      ? profile.appliedStandards.map((s) => `<li>${escapeHtml(s)}</li>`).join("\n")
      : "<li>None specified — document alternative solutions per Annex VII(5).</li>";

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>EU Declaration of Conformity — ${escapeHtml(profile.name)}</title>
<style>
  body { font-family: Georgia, "Times New Roman", serif; color: #0B1F3A; max-width: 820px; margin: 40px auto; padding: 0 24px; line-height: 1.55; }
  h1 { font-size: 24px; border-bottom: 2px solid #0B1F3A; padding-bottom: 8px; margin-bottom: 6px; }
  .sub { font-family: system-ui, sans-serif; font-size: 12px; color: #475569; margin-bottom: 24px; text-transform: uppercase; letter-spacing: 0.08em; }
  h2 { font-family: system-ui, sans-serif; font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; color: #1D4ED8; margin-top: 22px; margin-bottom: 6px; }
  .box { border: 1px solid #CBD5E1; padding: 12px 16px; border-radius: 4px; background: #F8FAFC; }
  .sig { margin-top: 32px; display: flex; justify-content: space-between; border-top: 1px solid #94A3B8; padding-top: 14px; }
  .warn { margin-top: 24px; font-family: system-ui, sans-serif; font-size: 11px; color: #92400E; background: #FEF3C7; padding: 10px 12px; border-radius: 4px; }
</style>
</head>
<body>
  <h1>EU DECLARATION OF CONFORMITY</h1>
  <div class="sub">Regulation (EU) 2024/2847 — Cyber Resilience Act (Annex V)</div>

  <h2>1. Product with Digital Elements (Unique Identification)</h2>
  <div class="box">
    <strong>Name:</strong> ${escapeHtml(profile.name)}<br/>
    <strong>Type / Version:</strong> ${escapeHtml(profile.type)} — v${escapeHtml(profile.version)}<br/>
    <strong>Unique Identifier:</strong> ${escapeHtml(profile.uniqueId)}<br/>
    <strong>CRA Classification:</strong> ${escapeHtml(cls.annexReference)} (${escapeHtml(cls.label)})
  </div>

  <h2>2. Manufacturer & Authorised Representative</h2>
  <div class="box">
    <strong>Manufacturer:</strong> ${escapeHtml(profile.manufacturerName)}<br/>
    <strong>Address:</strong> ${escapeHtml(profile.manufacturerAddress)}
    ${
      cls.requiresEuAuthorizedRep
        ? `<br/><strong>EU Authorised Representative:</strong> ${escapeHtml(profile.euAuthorizedRepName || "REQUIRED")} — ${escapeHtml(profile.euAuthorizedRepAddress || "REQUIRED")}`
        : ""
    }
  </div>

  <h2>3. Responsibility Statement</h2>
  <p>This EU declaration of conformity is issued under the sole responsibility of the manufacturer named above.</p>

  <h2>4. Object of the Declaration</h2>
  <p>${escapeHtml(profile.intendedPurpose)} (Traceability ID: <code>${escapeHtml(profile.uniqueId)}</code>, Version <code>${escapeHtml(profile.version)}</code>, Support Period End: <strong>${escapeHtml(profile.supportPeriodEndMonth || "UNSET")}</strong>).</p>

  <h2>5. Union Harmonisation Legislation</h2>
  <p>The object of the declaration described above is in conformity with <strong>Regulation (EU) 2024/2847 of the European Parliament and of the Council of 23 October 2024 on horizontal cybersecurity requirements for products with digital elements (Cyber Resilience Act)</strong>.</p>

  <h2>6. Relevant Harmonised Standards / Common Specifications Used</h2>
  <ul>${standardsList}</ul>

  <h2>7. Conformity Assessment Procedure / Notified Body</h2>
  <div class="box">
    <strong>Procedure:</strong> ${escapeHtml(cls.conformityModule)}<br/>
    ${
      cls.requiresNotifiedBody
        ? `<strong>Notified Body:</strong> ${escapeHtml(profile.notifiedBodyName || "PENDING")} (No. ${escapeHtml(profile.notifiedBodyNumber || "PENDING")})<br/><strong>Certificate ID:</strong> ${escapeHtml(profile.certificateId || "PENDING")}`
        : "Notified body involvement: Not applicable (internal control Module A)."
    }
  </div>

  <h2>8. Additional Information & Signature</h2>
  <div class="sig">
    <div>
      <strong>Signed for and on behalf of:</strong><br/>
      ${escapeHtml(profile.manufacturerName)}<br/>
      Place & Date: ${escapeHtml(profile.placeOfIssue || "City, Country")}, ${today}
    </div>
    <div>
      <strong>Name & Function:</strong><br/>
      ${escapeHtml(profile.signatoryName || "Authorized Signatory")}<br/>
      ${escapeHtml(profile.signatoryFunction || "Managing Director / CISO")}
    </div>
  </div>

  <div class="warn">
    <strong>Draft Template Notice:</strong> Generated locally by CRAFence. Review with qualified EU regulatory counsel prior to affixing the CE mark or executing this declaration legally. Retain with Annex VII technical documentation for at least 10 years or the support period (whichever is longer).
  </div>
</body>
</html>`;
}

export function renderAnnexVIIMarkdown(
  profile: ProductProfile,
  report: AnnexVIIReport,
  bsiReport: BsiAuditReport | null,
  scanReport: ScanReport | null
): string {
  const cls = classifyProduct(profile);
  const lines: string[] = [
    `# Annex VII Technical Documentation Dossier — ${profile.name} v${profile.version}`,
    ``,
    `> Generated locally by CRAFence | Regulation (EU) 2024/2847 | Overall Readiness: **${report.overallScore}/100 (Grade ${report.grade})**`,
    ``,
    `## Classification & Statutory Summary`,
    `- **Unique ID:** ${profile.uniqueId}`,
    `- **Manufacturer:** ${profile.manufacturerName} (${profile.manufacturerAddress})`,
    `- **Risk Tier:** ${cls.label} (${cls.annexReference})`,
    `- **Conformity Procedure:** ${cls.conformityModule}`,
    `- **Support Period (Art. 13(8)):** ${profile.supportPeriodYears} years (ends ${profile.supportPeriodEndMonth || "UNSET"})`,
    `- **Retention Requirement (Art. 13(13)):** Retain for at least 10 years after placing on the market, or the support period if longer.`,
    ``,
    `## Readiness Breakdown`,
    ...report.sections.flatMap((s) => [
      `### ${s.number}. ${s.title} (${s.citation}) — ${s.score}%`,
      ...s.items.map((i) => `- [${i.ok ? "x" : " "}] ${i.label} — *${i.detail}*`),
      ``,
    ]),
    `## Automated Technical Evidence`,
    `- **BSI TR-03183-2 SBOM Audit:** ${bsiReport ? `${bsiReport.score}/100 (${bsiReport.grade}), ${bsiReport.componentCount} components (${bsiReport.withSha512Count} with SHA-512)` : "Not run"}`,
    `- **Static Annex I Repo Scan:** ${scanReport ? `${scanReport.score}/100 (${scanReport.grade}), ${scanReport.filesScanned} files, ${scanReport.counts.critical} critical / ${scanReport.counts.high} high / ${scanReport.counts.medium} medium / ${scanReport.counts.low} low` : "Not run"}`,
    ``,
    `## Annex I Essential Requirements Traceability Matrix`,
    `| Ref | Title | Status | Notes |`,
    `| --- | --- | --- | --- |`,
    ...report.annexIMatrix.map(
      (row) => `| ${row.requirement.citation} | ${row.requirement.title} | ${row.status.toUpperCase()}${row.autoDetected ? " (auto)" : ""} | ${row.note.replace(/\|/g, "/")} |`
    ),
  ];
  return lines.join("\n");
}
