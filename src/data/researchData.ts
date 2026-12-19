export interface PricingTier {
  id: "community" | "pro" | "team" | "enterprise";
  name: string;
  priceMonthly: string;
  priceAnnual: string;
  billingNote: string;
  ctaLabel: string;
  highlighted?: boolean;
  features: string[];
  limitations?: string[];
}

export const PRICING_TIERS: PricingTier[] = [
  {
    id: "community",
    name: "Community",
    priceMonthly: "$0",
    priceAnnual: "$0",
    billingNote: "Free forever · MIT-licensed CLI & core engine",
    ctaLabel: "Open Workbench",
    features: [
      "Full CRA Risk Classifier (Annex III Class I/II & Annex IV)",
      "Local-first BSI TR-03183-2 v2.1.0 SBOM auditor",
      "Lockfile converter (package-lock, Cargo.lock, go.sum, pip, pom.xml)",
      "Article 14 ENISA SRP deadline clock & CVSS v3.1 calculator",
      "RFC 9116 security.txt & Annex I static scanner",
      "Zero-dep Node CLI & SARIF v2.1.0 export",
    ],
  },
  {
    id: "pro",
    name: "Pro",
    priceMonthly: "$49",
    priceAnnual: "$490",
    billingNote: "Up to 5 digital products · Save 17% annually",
    ctaLabel: "Start Pro Checkout",
    highlighted: true,
    features: [
      "Everything in Community",
      "Multi-product Annex VII Technical File workspace",
      "Full OASIS CSAF 2.0, OpenVEX v0.2.0 & CycloneDX 1.6 VEX exports",
      "Printable Annex V EU Declaration of Conformity (HTML/PDF)",
      "Saved Article 14 SRP multi-stage incident history",
      "Email & advisory template updates as EN 40000 standards finalize",
    ],
  },
  {
    id: "team",
    name: "Team",
    priceMonthly: "$199",
    priceAnnual: "$1,990",
    billingNote: "Unlimited products · CI/CD & PSIRT teams",
    ctaLabel: "Start Team Checkout",
    features: [
      "Everything in Pro across unlimited product lines",
      "Offline Ed25519-signed license key for GitHub Actions / GitLab CI",
      "Multi-repo Annex I & BSI TR-03183-2 policy baselines",
      "Exportable audit-evidence packs for Notified Body prep",
      "CSAF 2.0 provider metadata & ROLIE feed scaffolding",
      "Priority email engineering support",
    ],
  },
  {
    id: "enterprise",
    name: "Air-Gapped Perpetual",
    priceMonthly: "Custom",
    priceAnnual: "$4,900",
    billingNote: "One-time org license · Self-hosted · PO / Invoice",
    ctaLabel: "Request Enterprise PO",
    features: [
      "Perpetual Ed25519 offline license (zero external callbacks)",
      "Self-hostable Cloudflare Pages / Docker static bundle",
      "Custom internal Annex I & supplier-assurance rules",
      "12 months of regulatory catalog & standard updates",
      "Direct onboarding session for PSIRT / German Mittelstand OEMs",
    ],
  },
];

export const MARKET_BENCHMARKS = [
  {
    approach: "External Consultants / Notified Body Prep",
    annualCost: "€18,400 – €96,000 / product",
    localFirst: "No (PDFs/email)",
    enisaSrpWarRoom: "Manual spreadsheet",
    bsiSbomAudit: "Periodic snapshot",
    source: "EC SWD(2022) 282 & industry SME models",
  },
  {
    approach: "Enterprise GRC / CRA SaaS Suites",
    annualCost: "€6,000 – €36,000+ / yr",
    localFirst: "No (cloud upload required)",
    enisaSrpWarRoom: "Form trackers",
    bsiSbomAudit: "Add-on module",
    source: "Public vendor pricing bands (2026)",
  },
  {
    approach: "Basic Developer Contact / Logger Tools",
    annualCost: "$240 – $540 / yr",
    localFirst: "No (SaaS-hosted)",
    enisaSrpWarRoom: "Checklist only",
    bsiSbomAudit: "Basic import",
    source: "Public SaaS pricing (2026)",
  },
  {
    approach: "CRAFence (Community / Pro / Team / Perpetual)",
    annualCost: "$0 – $4,900",
    localFirst: "Yes (100% browser + CLI)",
    enisaSrpWarRoom: "Live 24h/72h/14d + CSAF 2.0 + OpenVEX",
    bsiSbomAudit: "Full BSI TR-03183-2 v2.1.0 + CDX 1.6 upgrade",
    source: "This platform",
  },
];

export const RESEARCH_SOURCES = [
  {
    title: "Regulation (EU) 2024/2847 — Cyber Resilience Act (EUR-Lex)",
    category: "Primary Law",
    url: "https://eur-lex.europa.eu/eli/reg/2024/2847/oj",
    summary: "Binding horizontal EU cybersecurity law covering products with digital elements. Art. 14 live Sept 11, 2026; full Annex I & CE marking Dec 11, 2027; penalties up to €15M / 2.5% global turnover (Art. 64).",
  },
  {
    title: "European Commission Impact Assessment SWD(2022) 282",
    category: "Economic Data",
    url: "https://digital-strategy.ec.europa.eu/en/library/cyber-resilience-act-impact-assessment",
    summary: "Estimates up to €1,485B EU digital products market value covered and ~€29B aggregate compliance effort across secure dev (€13.1B), conformity assessment (€8.1B), and documentation/reporting (€7.8B).",
  },
  {
    title: "ENISA Single Reporting Platform (CRA SRP Portal)",
    category: "Reporting Infrastructure",
    url: "https://portal.cra-srp.enisa.europa.eu",
    summary: "Mandatory EU reporting portal for Art. 14 actively exploited vulnerabilities and severe incidents (24h early warning, 72h notification, 14d/1m final report). Requires EU Login + MFA under Assigned Representative role.",
  },
  {
    title: "BSI TR-03183 Part 2 v2.1.0 — SBOM Requirements",
    category: "Technical Guideline",
    url: "https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr03183/tr03183_node.html",
    summary: "German Federal Office for Information Security specification defining CycloneDX ≥ 1.6 or SPDX ≥ 3.0.1 (JSON/XML), recursive transitive dependencies, purl/CPE, SHA-512 hashes, license/supplier disclosures, and decoupling live CVEs.",
  },
  {
    title: "OASIS CSAF 2.0 Standard",
    category: "Advisory Standard",
    url: "https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html",
    summary: "Machine-readable JSON standard for security advisories and VEX profiles, enabling automated ingestion by CSIRTs, enterprise integrators, and Secvisogram workflows.",
  },
  {
    title: "OpenVEX v0.2.0 Specification",
    category: "VEX Standard",
    url: "https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md",
    summary: "Lightweight Vulnerability Exploitability eXchange format with four statuses (not_affected, affected, fixed, under_investigation) and five statutory justification labels.",
  },
  {
    title: "FIRST CVSS v3.1 Specification",
    category: "Scoring Standard",
    url: "https://www.first.org/cvss/v3.1/specification-document",
    summary: "Industry standard mathematical base-score calculation implemented natively inside CRAFence's SRP War-Room.",
  },
  {
    title: "IETF RFC 9116 — security.txt",
    category: "CVD Standard",
    url: "https://www.rfc-editor.org/rfc/rfc9116",
    summary: "Standardized /.well-known/security.txt metadata enabling researchers and authorities to reach your CVD intake address per Annex I Part II(5).",
  },
];

export const BSI_CHECKLIST_REFERENCE = [
  { rule: "BSI-FMT-01", req: "CycloneDX ≥ 1.6 or SPDX ≥ 3.0.1 (JSON/XML)", craLink: "Annex I, Part II(1)", why: "Ensures schema support for modern supply-chain metadata and tooling interoperability." },
  { rule: "BSI-META-01", req: "Author, UTC timestamp, tool name, UUID serial", craLink: "Annex VII(2)", why: "Proves provenance, recency, and traceability during market surveillance audits." },
  { rule: "BSI-COMP-01", req: "Component name & exact pinned version", craLink: "Annex I, Part II(1)", why: "Required to correlate deployed versions against EUVD and NVD advisories." },
  { rule: "BSI-ID-01", req: "Unique identifier (purl or CPE)", craLink: "Annex I, Part II(1)", why: "Eliminates ambiguous package-name collisions across ecosystems." },
  { rule: "BSI-HASH-01", req: "SHA-512 hash per deployable component", craLink: "Annex I, Part I(2)(f)", why: "BSI v2.1.0 integrity requirement detecting tampered upstream binaries." },
  { rule: "BSI-SUP-01", req: "Creator / supplier identity", craLink: "Annex I, Part II(6)", why: "Supports upstream vulnerability notification across the supply chain." },
  { rule: "BSI-LIC-01", req: "SPDX license expression", craLink: "Annex VII(2)", why: "Clarifies redistribution and compliance rights per component." },
  { rule: "BSI-DEP-01", req: "Recursive transitive dependency graph", craLink: "Annex I, Part II(1)", why: "Goes beyond CRA top-level minimum so hidden transitive CVEs stay visible." },
  { rule: "BSI-VULN-01", req: "Decoupled vulnerability statuses (separate VEX)", craLink: "Annex I, Part II(4)", why: "Keeps static build SBOM immutable while CVE triage updates continuously." },
];
