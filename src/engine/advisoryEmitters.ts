import { computeCvss31 } from "./cvss";
import type { ProductProfile, SrpIncident } from "./types";

const CSAF_STATUS_MAP: Record<SrpIncident["vexStatus"], string> = {
  affected: "known_affected",
  not_affected: "known_not_affected",
  fixed: "fixed",
  under_investigation: "under_investigation",
};

const CSAF_JUSTIFICATION_MAP: Record<SrpIncident["vexJustification"], string> = {
  component_not_present: "component_not_present",
  vulnerable_code_not_present: "vulnerable_code_not_present",
  vulnerable_code_cannot_be_controlled_by_adversary: "vulnerable_code_cannot_be_controlled_by_adversary",
  vulnerable_code_not_in_execute_path: "vulnerable_code_not_in_execute_path",
  inline_mitigations_already_exist: "inline_mitigations_already_exist",
};

function resolveAdvisoryNamespace(incident: SrpIncident, profile?: Partial<ProductProfile>): string {
  const orgMatches =
    !profile?.manufacturerName ||
    !incident.organizationName ||
    profile.manufacturerName.trim().toLowerCase() === incident.organizationName.trim().toLowerCase();
  if (orgMatches && profile?.csafBaseUrl) {
    return profile.csafBaseUrl.replace(/\/+$/, "");
  }
  return `https://${(incident.organizationName || "vendor").toLowerCase().replace(/[^a-z0-9]+/g, "-")}.example`;
}

export function buildCsaf20(incident: SrpIncident, profile?: Partial<ProductProfile>): Record<string, unknown> {
  const nowIso = new Date().toISOString();
  const cvss = computeCvss31(incident.cvss);
  const productId = "CSAFPID-0001";
  const namespace = resolveAdvisoryNamespace(incident, profile);
  const category = incident.vexStatus === "not_affected" ? "csaf_vex" : "csaf_security_advisory";
  const csafStatusKey = CSAF_STATUS_MAP[incident.vexStatus];

  const productIdentificationHelper: Record<string, unknown> = {};
  if (incident.affectedPurl) productIdentificationHelper.purl = incident.affectedPurl;
  if (incident.affectedCpe) productIdentificationHelper.cpe = incident.affectedCpe;

  const vulnerability: Record<string, unknown> = {
    ids: [
      {
        system_name: `${incident.organizationName || "Vendor"} Advisory`,
        text: incident.id,
      },
    ],
    notes: [
      {
        category: "description",
        title: "Summary",
        text: incident.exploitNature || incident.summaryTitle || "Vulnerability under triage per CRA Art. 14.",
      },
      ...(incident.impactDescription
        ? [{ category: "summary", title: "Impact Assessment", text: incident.impactDescription }]
        : []),
    ],
    product_status: {
      [csafStatusKey]: [productId],
    },
    scores: [
      {
        products: [productId],
        cvss_v3: {
          version: "3.1",
          vectorString: cvss.vectorString,
          baseScore: cvss.score,
          baseSeverity: cvss.severity,
        },
      },
    ],
  };

  if (/^CVE-\d{4}-\d{4,}$/.test(incident.cveId.trim())) {
    vulnerability.cve = incident.cveId.trim();
  }
  if (/^CWE-\d+$/.test(incident.cweId.trim())) {
    vulnerability.cwe = { id: incident.cweId.trim(), name: incident.summaryTitle || "Weakness" };
  }

  if (incident.vexStatus === "not_affected") {
    vulnerability.flags = [
      {
        label: CSAF_JUSTIFICATION_MAP[incident.vexJustification],
        product_ids: [productId],
      },
    ];
    vulnerability.threats = [
      {
        category: "impact",
        details: incident.vexImpactStatement || "Vulnerable code path is not exploitable in this product configuration.",
        product_ids: [productId],
      },
    ];
  } else {
    vulnerability.remediations = [
      {
        category: incident.vexStatus === "fixed" ? "vendor_fix" : "mitigation",
        details: incident.mitigationOrPatch || "Remediation pending — monitor vendor security channel.",
        product_ids: [productId],
        ...(incident.patchAvailableTimestampUtc ? { date: incident.patchAvailableTimestampUtc } : {}),
      },
    ];
  }

  return {
    document: {
      category,
      csaf_version: "2.0",
      title: incident.summaryTitle || `${incident.productName} Security Advisory`,
      lang: "en",
      publisher: {
        category: "vendor",
        name: incident.organizationName || profile?.manufacturerName || "Manufacturer",
        namespace,
        contact_details: incident.assignedRepresentativeEmail || profile?.contactEmail || "security@example.com",
      },
      tracking: {
        id: incident.id,
        status: incident.trackingStatus,
        version: incident.advisoryVersion || "1",
        initial_release_date: incident.awarenessTimestampUtc || nowIso,
        current_release_date: nowIso,
        generator: {
          engine: {
            name: "CRAFence",
            version: "1.0.0",
          },
          date: nowIso,
        },
        revision_history: [
          {
            date: nowIso,
            number: incident.advisoryVersion || "1",
            summary: `Generated under EU CRA Art. 14 / Annex I Part II (${incident.trackingStatus}).`,
          },
        ],
      },
      distribution: {
        tlp: {
          label: incident.tlpLevel,
          url: "https://www.first.org/tlp/",
        },
      },
    },
    product_tree: {
      branches: [
        {
          category: "vendor",
          name: incident.organizationName || profile?.manufacturerName || "Manufacturer",
          branches: [
            {
              category: "product_name",
              name: incident.productName || "Product",
              branches: [
                {
                  category: "product_version",
                  name: incident.productVersion || "1.0.0",
                  product: {
                    name: `${incident.productName || "Product"} ${incident.productVersion || "1.0.0"}`,
                    product_id: productId,
                    ...(Object.keys(productIdentificationHelper).length > 0
                      ? { product_identification_helper: productIdentificationHelper }
                      : {}),
                  },
                },
              ],
            },
          ],
        },
      ],
    },
    vulnerabilities: [vulnerability],
  };
}

export function buildOpenVex020(incident: SrpIncident, profile?: Partial<ProductProfile>): Record<string, unknown> {
  const nowIso = new Date().toISOString();
  const baseUrl = resolveAdvisoryNamespace(incident, profile);
  const productId =
    incident.affectedPurl ||
    incident.affectedCpe ||
    `pkg:generic/${incident.productName.toLowerCase().replace(/[^a-z0-9._-]+/g, "-")}@${incident.productVersion || "1.0.0"}`;

  const statement: Record<string, unknown> = {
    vulnerability: {
      name: incident.cveId.trim() || incident.id,
      description: incident.summaryTitle || incident.exploitNature || "Security vulnerability statement",
    },
    timestamp: nowIso,
    products: [{ "@id": productId }],
    status: incident.vexStatus,
  };

  if (incident.vexStatus === "not_affected") {
    statement.justification = incident.vexJustification;
    statement.impact_statement =
      incident.vexImpactStatement || "Product configuration eliminates exploitability of this vulnerability.";
  } else if (incident.vexStatus === "affected") {
    statement.action_statement =
      incident.mitigationOrPatch || "Apply vendor-issued mitigation or upgrade once available.";
    statement.action_statement_timestamp = nowIso;
  } else if (incident.vexStatus === "fixed") {
    statement.status_notes = incident.mitigationOrPatch || `Resolved in release ${incident.productVersion}.`;
  } else {
    statement.status_notes = "Active triage underway per EU Cyber Resilience Act Article 14.";
  }

  return {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": `${baseUrl}/vex/${encodeURIComponent(incident.id)}`,
    author: incident.organizationName || profile?.manufacturerName || "Manufacturer Security Team",
    role: "manufacturer",
    timestamp: nowIso,
    version: Number.parseInt(incident.advisoryVersion || "1", 10) || 1,
    statements: [statement],
  };
}

export function buildCycloneDx16Vex(incident: SrpIncident, profile?: Partial<ProductProfile>): Record<string, unknown> {
  const nowIso = new Date().toISOString();
  const cvss = computeCvss31(incident.cvss);
  const stateMap: Record<SrpIncident["vexStatus"], string> = {
    affected: "exploitable",
    not_affected: "not_affected",
    fixed: "resolved",
    under_investigation: "in_triage",
  };
  const cdxJustificationMap: Record<SrpIncident["vexJustification"], string> = {
    component_not_present: "requires_dependency",
    vulnerable_code_not_present: "code_not_present",
    vulnerable_code_cannot_be_controlled_by_adversary: "code_not_reachable",
    vulnerable_code_not_in_execute_path: "code_not_reachable",
    inline_mitigations_already_exist: "protected_by_mitigating_control",
  };
  const ref =
    incident.affectedPurl ||
    `pkg:generic/${incident.productName.toLowerCase().replace(/[^a-z0-9._-]+/g, "-")}@${incident.productVersion || "1.0.0"}`;

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${globalThis.crypto?.randomUUID ? globalThis.crypto.randomUUID() : "00000000-0000-4000-8000-000000000001"}`,
    version: 1,
    metadata: {
      timestamp: nowIso,
      authors: [{ name: incident.organizationName || profile?.manufacturerName || "Manufacturer" }],
      component: {
        type: "application",
        "bom-ref": ref,
        name: incident.productName,
        version: incident.productVersion,
        ...(incident.affectedPurl ? { purl: incident.affectedPurl } : {}),
      },
    },
    vulnerabilities: [
      {
        id: incident.cveId.trim() || incident.id,
        source: { name: "Manufacturer", url: profile?.csafBaseUrl || "https://example.com/.well-known/csaf" },
        ratings: [
          {
            score: cvss.score,
            severity: cvss.severity.toLowerCase(),
            method: "CVSSv31",
            vector: cvss.vectorString,
          },
        ],
        cwes: incident.cweId ? [Number.parseInt(incident.cweId.replace(/\D/g, ""), 10)].filter((n) => !Number.isNaN(n)) : [],
        description: incident.exploitNature || incident.summaryTitle,
        analysis: {
          state: stateMap[incident.vexStatus],
          ...(incident.vexStatus === "not_affected"
            ? {
                justification: cdxJustificationMap[incident.vexJustification],
                detail: incident.vexImpactStatement,
              }
            : { detail: incident.mitigationOrPatch }),
        },
        affects: [{ ref }],
      },
    ],
  };
}

export function buildSecurityTxt(profile: ProductProfile): string {
  const expires = new Date();
  expires.setUTCFullYear(expires.getUTCFullYear() + 1);
  const base = profile.csafBaseUrl?.replace(/\/+$/, "") || "https://example.com";
  const lines = [
    `# RFC 9116 security.txt — EU Cyber Resilience Act Annex I, Part II(5)`,
    `Contact: mailto:${profile.contactEmail || "security@example.com"}`,
    `Expires: ${expires.toISOString()}`,
    `Preferred-Languages: en, de, fr`,
    `Canonical: ${base}/.well-known/security.txt`,
    `Policy: ${base}/security-policy`,
    `CSAF: ${base}/.well-known/csaf/provider-metadata.json`,
  ];
  return lines.join("\n") + "\n";
}

export function buildSecurityMd(profile: ProductProfile): string {
  const email = profile.contactEmail || "security@example.com";
  const base = profile.csafBaseUrl?.replace(/\/+$/, "") || "https://example.com";
  const org = profile.manufacturerName || "Manufacturer";
  return `# Security Policy & Coordinated Vulnerability Disclosure (CVD)

> Prepared for **${profile.name} v${profile.version}** (${org}) pursuant to **EU Cyber Resilience Act (Regulation (EU) 2024/2847), Annex I, Part II(5)**.

## Reporting a Vulnerability
- **Security Contact:** [${email}](mailto:${email})
- **RFC 9116 Metadata:** \`${base}/.well-known/security.txt\`
- **CSAF 2.0 Advisories:** \`${base}/.well-known/csaf/provider-metadata.json\`
- **Supported Until (Art. 13(8)):** \`${profile.supportPeriodEndMonth || "TBD"}\` (${profile.supportPeriodYears} years)

Please include affected product version, reproduction steps, proof-of-concept details, and any suspected active exploitation indicators. Do **not** publish exploit details publicly before coordinated remediation.

## Response & Remediation SLAs
| Milestone | Target |
| --- | --- |
| Initial acknowledgement | Within 48 hours |
| Severity triage (CVSS v3.1) & Article 14 assessment | Within 24 hours of confirmed active exploitation |
| ENISA SRP Early Warning (Art. 14(2)(a)) | Within 24 hours of awareness |
| ENISA SRP Detailed Notification (Art. 14(2)(b)) | Within 72 hours of awareness |
| Final Report (Art. 14(2)(c)) | Within 14 days after corrective patch release |
| Coordinated public disclosure embargo | Default 90 days (or earlier upon patch release) |

## Safe Harbor
We authorize good-faith security research conducted on authorized instances without exfiltrating customer data, disrupting service availability, or performing social engineering. We will not initiate legal action against researchers who follow this policy.

## Scope & Software Supply Chain
- Security updates are distributed free of charge throughout the disclosed support period (Annex I, Part II(8)).
- Machine-readable advisories and VEX statements are published in **OASIS CSAF 2.0** / **OpenVEX v0.2.0**.
`;
}

export function buildCompleteComplianceBundle(input: {
  profile: ProductProfile;
  classification: Record<string, unknown>;
  bsiReport: Record<string, unknown>;
  upgradedCycloneDx16: Record<string, unknown>;
  scanReport: Record<string, unknown>;
  sarif: Record<string, unknown>;
  annexVII: Record<string, unknown>;
  annexVIIMarkdown: string;
  annexVHtml: string;
  securityTxt: string;
  securityMd: string;
  csafProviderMetadata: Record<string, unknown>;
  incident?: SrpIncident;
}): Record<string, unknown> {
  return {
    bundleFormat: "crafence-compliance-bundle/v1",
    regulation: "Regulation (EU) 2024/2847 (Cyber Resilience Act)",
    generatedAt: new Date().toISOString(),
    product: {
      id: input.profile.id,
      name: input.profile.name,
      uniqueId: input.profile.uniqueId,
      version: input.profile.version,
      manufacturer: input.profile.manufacturerName,
      supportPeriodEndMonth: input.profile.supportPeriodEndMonth,
    },
    classification: input.classification,
    sbomAuditBsiTr03183: input.bsiReport,
    annexIScan: input.scanReport,
    annexVII: input.annexVII,
    artifacts: {
      "sbom.cdx-1.6.json": input.upgradedCycloneDx16,
      "crafence.sarif": input.sarif,
      "annex-vii-dossier.md": input.annexVIIMarkdown,
      "eu-declaration-of-conformity.html": input.annexVHtml,
      ".well-known/security.txt": input.securityTxt,
      "SECURITY.md": input.securityMd,
      ".well-known/csaf/provider-metadata.json": input.csafProviderMetadata,
      ...(input.incident
        ? {
            "active-incident.csaf.json": buildCsaf20(input.incident, input.profile),
            "active-incident.openvex.json": buildOpenVex020(input.incident, input.profile),
            "active-incident.vex.cdx.json": buildCycloneDx16Vex(input.incident, input.profile),
          }
        : {}),
    },
  };
}

export function buildCsafProviderMetadata(profile: ProductProfile): Record<string, unknown> {
  const base = profile.csafBaseUrl?.replace(/\/+$/, "") || "https://example.com";
  const nowIso = new Date().toISOString();
  return {
    canonical_url: `${base}/.well-known/csaf/provider-metadata.json`,
    csaf_version: "2.0",
    last_updated: nowIso,
    list_on_CSAF_aggregators: true,
    mirror_on_CSAF_aggregators: false,
    metadata_version: "2.0",
    publisher: {
      category: "vendor",
      contact_details: `Email: ${profile.contactEmail || "security@example.com"}`,
      issuing_authority: `${profile.manufacturerName || "Manufacturer"} Product Security Incident Response Team (PSIRT)`,
      name: profile.manufacturerName || "Manufacturer",
      namespace: base,
    },
    role: "csaf_trusted_provider",
    distributions: [
      {
        directory_url: `${base}/.well-known/csaf/`,
        rolie: {
          feeds: [
            {
              summary: `${profile.name} Security Advisories & VEX`,
              tlp_label: "WHITE",
              url: `${base}/.well-known/csaf/rolie-feed.json`,
            },
          ],
        },
      },
    ],
  };
}
