import type { BsiAuditReport, BsiRuleResult, ProductProfile, SbomDocument } from "./types";

function compareSemverLoose(version: string, minMajor: number, minMinor: number, minPatch = 0): boolean {
  const m = version.match(/(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!m) return false;
  const maj = Number(m[1]);
  const min = Number(m[2]);
  const pat = Number(m[3] ?? 0);
  if (maj !== minMajor) return maj > minMajor;
  if (min !== minMinor) return min > minMinor;
  return pat >= minPatch;
}

function formatLabelOf(doc: SbomDocument): string {
  switch (doc.format) {
    case "cyclonedx-json":
      return `CycloneDX JSON (${doc.specVersion})`;
    case "spdx-json":
      return `SPDX JSON (${doc.specVersion})`;
    case "package-lock":
      return `npm package-lock.json (${doc.specVersion})`;
    case "cargo-lock":
      return "Cargo.lock (Rust)";
    case "go-sum":
      return "go.sum (Go)";
    case "requirements-txt":
      return "requirements.txt (Python)";
    case "pom-xml":
      return "pom.xml (Maven)";
    default:
      return "Unknown format";
  }
}

export function auditSbomAgainstBsi(doc: SbomDocument): BsiAuditReport {
  const total = doc.components.length;
  const topLevelCount = doc.components.filter((c) => c.isTopLevel).length;
  const transitiveCount = total - topLevelCount;
  const withPurlOrCpe = doc.components.filter((c) => Boolean(c.purl || c.cpe)).length;
  const withPurlCount = doc.components.filter((c) => Boolean(c.purl)).length;
  const withSha512Count = doc.components.filter((c) =>
    Object.keys(c.hashes).some((k) => k.toUpperCase().replace(/-/g, "") === "SHA512")
  ).length;
  const withAnyHashCount = doc.components.filter((c) => Object.keys(c.hashes).length > 0).length;
  const withLicenseCount = doc.components.filter((c) => Boolean(c.license)).length;
  const withSupplierCount = doc.components.filter((c) => Boolean(c.supplier)).length;
  const withVersionCount = doc.components.filter((c) => Boolean(c.version)).length;

  const isCycloneValid = doc.format === "cyclonedx-json" && compareSemverLoose(doc.specVersion, 1, 6, 0);
  const isSpdxValid = doc.format === "spdx-json" && compareSemverLoose(doc.specVersion, 3, 0, 1);
  const specCompliant = isCycloneValid || isSpdxValid;

  const rules: BsiRuleResult[] = [
    {
      id: "BSI-FMT-01",
      reference: "BSI TR-03183-2 §5.1",
      title: "Standard format & minimum schema version (CycloneDX ≥ 1.6 / SPDX ≥ 3.0.1)",
      severity: "critical",
      status: specCompliant ? "pass" : doc.format === "cyclonedx-json" || doc.format === "spdx-json" ? "warn" : "fail",
      passedCount: specCompliant ? 1 : 0,
      totalCount: 1,
      details: specCompliant
        ? `Compliant machine-readable format detected: ${formatLabelOf(doc)}.`
        : `Detected ${formatLabelOf(doc)}. BSI TR-03183-2 v2.1.0 requires CycloneDX ≥ 1.6 or SPDX ≥ 3.0.1 in JSON/XML.`,
      remediation: "Export or upgrade this SBOM to CycloneDX 1.6 JSON (or SPDX 3.0.1 JSON) using CRAFence's converter.",
    },
    {
      id: "BSI-META-01",
      reference: "BSI TR-03183-2 §5.2.1",
      title: "Document metadata (author, ISO-8601 timestamp, serial number)",
      severity: "medium",
      status:
        doc.author && doc.timestamp
          ? "pass"
          : doc.author || doc.timestamp
            ? "warn"
            : "fail",
      passedCount: [doc.author, doc.timestamp, doc.serialNumber].filter(Boolean).length,
      totalCount: 3,
      details: `author: ${doc.author || "missing"}, timestamp: ${doc.timestamp || "missing"}, serial: ${doc.serialNumber ? "present" : "missing"}.`,
      remediation: "Populate metadata.authors / metadata.supplier, metadata.timestamp (UTC ISO-8601), and a UUID URN serialNumber.",
    },
    {
      id: "BSI-COMP-01",
      reference: "CRA Annex I, Part II(1) & BSI §5.2.2",
      title: "Component names and versions populated",
      severity: "high",
      status: total > 0 && withVersionCount === total ? "pass" : total > 0 && withVersionCount > 0 ? "warn" : "fail",
      passedCount: withVersionCount,
      totalCount: Math.max(total, 1),
      details: `${withVersionCount}/${total} components include explicit version identifiers.`,
      remediation: "Pin exact resolved versions for every top-level and transitive component.",
    },
    {
      id: "BSI-ID-01",
      reference: "BSI TR-03183-2 §5.2.2",
      title: "Unique identifiers (purl or CPE)",
      severity: "high",
      status: total > 0 && withPurlOrCpe === total ? "pass" : withPurlOrCpe > 0 ? "warn" : "fail",
      passedCount: withPurlOrCpe,
      totalCount: Math.max(total, 1),
      details: `${withPurlOrCpe}/${total} components carry a purl or CPE identifier (${withPurlCount} with purl).`,
      remediation: "Assign canonical Package URLs (pkg:npm/..., pkg:cargo/..., pkg:oci/...) for deterministic EUVD/CVE matching.",
    },
    {
      id: "BSI-HASH-01",
      reference: "BSI TR-03183-2 §5.2.2 (v2.1.0)",
      title: "SHA-512 cryptographic integrity hashes",
      severity: "high",
      status:
        total > 0 && withSha512Count === total
          ? "pass"
          : withSha512Count > 0 || withAnyHashCount > 0
            ? "warn"
            : "fail",
      passedCount: withSha512Count,
      totalCount: Math.max(total, 1),
      details: `${withSha512Count}/${total} components include SHA-512 digests (${withAnyHashCount}/${total} have any hash).`,
      remediation: "Compute and embed SHA-512 digests for all deployable artifacts during CI builds.",
    },
    {
      id: "BSI-SUP-01",
      reference: "BSI TR-03183-2 §5.2.2",
      title: "Component creator / supplier disclosed",
      severity: "medium",
      status: total > 0 && withSupplierCount === total ? "pass" : withSupplierCount > 0 ? "warn" : "fail",
      passedCount: withSupplierCount,
      totalCount: Math.max(total, 1),
      details: `${withSupplierCount}/${total} components identify their creator or supplier.`,
      remediation: "Populate component.supplier.name (or publisher) for every dependency to satisfy supply-chain traceability.",
    },
    {
      id: "BSI-LIC-01",
      reference: "BSI TR-03183-2 §5.2.2",
      title: "License disclosure per component",
      severity: "medium",
      status: total > 0 && withLicenseCount === total ? "pass" : withLicenseCount > 0 ? "warn" : "fail",
      passedCount: withLicenseCount,
      totalCount: Math.max(total, 1),
      details: `${withLicenseCount}/${total} components declare an SPDX license ID/expression.`,
      remediation: "Record accurate SPDX license expressions for all shipped software components.",
    },
    {
      id: "BSI-DEP-01",
      reference: "BSI TR-03183-2 §4 / §5.2.2",
      title: "Recursive dependency relationship graph",
      severity: "high",
      status: doc.hasDependencyGraph && transitiveCount > 0 ? "pass" : doc.hasDependencyGraph ? "warn" : "fail",
      passedCount: doc.hasDependencyGraph ? 1 : 0,
      totalCount: 1,
      details: doc.hasDependencyGraph
        ? `Dependency graph present (${topLevelCount} top-level, ${transitiveCount} transitive components).`
        : "No dependency graph edges (`dependencies` / `relationships`) found.",
      remediation: "Include full transitive dependency edges from root product down to external boundaries.",
    },
    {
      id: "BSI-VULN-01",
      reference: "BSI TR-03183-2 §4 (Decoupling)",
      title: "Vulnerability data decoupled from static SBOM",
      severity: "low",
      status: doc.hasEmbeddedVulnerabilities ? "warn" : "pass",
      passedCount: doc.hasEmbeddedVulnerabilities ? 0 : 1,
      totalCount: 1,
      details: doc.hasEmbeddedVulnerabilities
        ? "SBOM contains an embedded `vulnerabilities` array. BSI TR-03183-2 recommends keeping live CVE triage in separate VEX/CSAF documents."
        : "Clean static inventory — no stale embedded CVE statuses inside the core SBOM.",
      remediation: "Emit vulnerability statuses separately using OpenVEX v0.2.0 or CSAF 2.0 VEX.",
    },
  ];

  // Weighted score 0–100
  const weights: Record<string, number> = {
    "BSI-FMT-01": 18,
    "BSI-META-01": 10,
    "BSI-COMP-01": 12,
    "BSI-ID-01": 14,
    "BSI-HASH-01": 14,
    "BSI-SUP-01": 8,
    "BSI-LIC-01": 8,
    "BSI-DEP-01": 12,
    "BSI-VULN-01": 4,
  };
  let earned = 0;
  for (const r of rules) {
    const w = weights[r.id] ?? 0;
    if (r.status === "pass") earned += w;
    else if (r.status === "warn") earned += w * 0.5;
  }
  const score = total === 0 ? 0 : Math.round(earned);
  const grade: BsiAuditReport["grade"] =
    score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";

  const craMinimumMet =
    total > 0 &&
    (doc.format === "cyclonedx-json" || doc.format === "spdx-json") &&
    withVersionCount === total;
  const bsiTr03183Compliant =
    specCompliant &&
    Boolean(doc.author && doc.timestamp) &&
    withPurlOrCpe === total &&
    withSha512Count === total &&
    withLicenseCount === total &&
    withSupplierCount === total &&
    doc.hasDependencyGraph &&
    !doc.hasEmbeddedVulnerabilities;

  return {
    score,
    grade,
    craMinimumMet,
    bsiTr03183Compliant,
    componentCount: total,
    topLevelCount,
    transitiveCount,
    withPurlCount,
    withSha512Count,
    withLicenseCount,
    withSupplierCount,
    formatLabel: formatLabelOf(doc),
    specVersion: doc.specVersion,
    rules,
  };
}

export function generateCycloneDx16(doc: SbomDocument, product?: Partial<ProductProfile>): Record<string, unknown> {
  const rootName = product?.name || doc.rootName || "product";
  const rootVersion = product?.version || doc.rootVersion || "1.0.0";
  const rootRef = `pkg:generic/${rootName.toLowerCase().replace(/[^a-z0-9._-]+/g, "-")}@${rootVersion}`;
  const nowIso = new Date().toISOString();
  const serial = doc.serialNumber?.startsWith("urn:uuid:")
    ? doc.serialNumber
    : `urn:uuid:${globalThis.crypto?.randomUUID ? globalThis.crypto.randomUUID() : "00000000-0000-4000-8000-000000000000"}`;

  const components = doc.components.map((c) => {
    const hashes = Object.entries(c.hashes).map(([alg, content]) => ({
      alg: alg.toUpperCase().replace(/^SHA(\d+)$/, "SHA-$1"),
      content,
    }));
    const entry: Record<string, unknown> = {
      type: c.type,
      "bom-ref": c.id,
      name: c.name,
      version: c.version || "0.0.0-UNPINNED",
    };
    if (c.supplier) entry.supplier = { name: c.supplier };
    if (c.purl) entry.purl = c.purl;
    if (c.cpe) entry.cpe = c.cpe;
    if (c.license) entry.licenses = [{ expression: c.license }];
    if (hashes.length > 0) entry.hashes = hashes;
    return entry;
  });

  const dependencies: Record<string, unknown>[] = [
    {
      ref: rootRef,
      dependsOn: doc.components.filter((c) => c.isTopLevel).map((c) => c.id),
    },
    ...doc.components.map((c) => ({
      ref: c.id,
      dependsOn: c.dependencies,
    })),
  ];

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: serial,
    version: 1,
    metadata: {
      timestamp: nowIso,
      tools: {
        components: [
          {
            type: "application",
            author: "CRAFence",
            name: "crafence-sbom-converter",
            version: "1.0.0",
          },
        ],
      },
      authors: [
        {
          name: product?.manufacturerName || doc.author || "REQUIRED: Manufacturer Name",
          email: product?.contactEmail || undefined,
        },
      ],
      component: {
        type: product?.type === "hardware_iot" ? "device" : product?.type === "firmware_embedded" ? "firmware" : "application",
        "bom-ref": rootRef,
        name: rootName,
        version: rootVersion,
        supplier: product?.manufacturerName ? { name: product.manufacturerName } : undefined,
      },
    },
    components,
    dependencies,
  };
}
