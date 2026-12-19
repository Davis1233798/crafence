import type { CheckSeverity, ScanFinding, ScanReport, ScanRuleMeta, ScannableFile } from "./types";

interface RegexRule extends ScanRuleMeta {
  pattern: RegExp;
  fileFilter?: RegExp;
  excludeCommentLines?: boolean;
}

export const SCAN_RULE_CATALOG: ScanRuleMeta[] = [
  {
    id: "CRA-CRED-01",
    title: "Default or weak hardcoded password",
    severity: "critical",
    citation: "Annex I, Part I(2)(b)",
    cwe: "CWE-798",
    description: "Detects hardcoded default credentials such as admin/admin, password=..., or root passwords.",
    remediation: "Remove default passwords; require unique per-device credentials or first-boot provisioning.",
  },
  {
    id: "CRA-CRED-02",
    title: "Hardcoded API key or private key material",
    severity: "critical",
    citation: "Annex I, Part I(2)(b) & (e)",
    cwe: "CWE-321",
    description: "Detects embedded PEM private keys, AWS/Stripe/GitHub tokens, or signing secrets.",
    remediation: "Load secrets at runtime from a hardware keystore, TPM, or secrets manager and rotate exposed keys.",
  },
  {
    id: "CRA-TLS-01",
    title: "TLS certificate verification disabled",
    severity: "critical",
    citation: "Annex I, Part I(2)(e)",
    cwe: "CWE-295",
    description: "Detects rejectUnauthorized: false, InsecureSkipVerify: true, verify=False, or curl -k.",
    remediation: "Enable strict X.509 certificate and hostname verification with pinned/trusted CA stores.",
  },
  {
    id: "CRA-TLS-02",
    title: "Plaintext HTTP or legacy Telnet/FTP endpoint",
    severity: "high",
    citation: "Annex I, Part I(2)(e)",
    cwe: "CWE-319",
    description: "Detects plaintext remote endpoints or unencrypted management protocols (telnet, ftp, port 23).",
    remediation: "Enforce TLS 1.2+/1.3 (HTTPS/SSH/SFTP/MQTTS) for all external and control-plane links.",
  },
  {
    id: "CRA-CRYPTO-01",
    title: "Weak/deprecated hash or cipher (MD5/SHA-1/RC4/DES)",
    severity: "high",
    citation: "Annex I, Part I(2)(e) & (f)",
    cwe: "CWE-327",
    description: "Flags deprecated cryptographic primitives unsuitable for integrity or confidentiality.",
    remediation: "Migrate to SHA-256/SHA-512, AES-256-GCM, ChaCha20-Poly1305, and Ed25519/ECDSA P-256+.",
  },
  {
    id: "CRA-CRYPTO-02",
    title: "Deprecated TLS 1.0/1.1 protocol allowed",
    severity: "high",
    citation: "Annex I, Part I(2)(e)",
    cwe: "CWE-326",
    description: "Detects explicit configuration enabling TLSv1.0, TLSv1.1, or SSLv3.",
    remediation: "Restrict minimum protocol version to TLS 1.2 (prefer TLS 1.3).",
  },
  {
    id: "CRA-UPD-01",
    title: "Unsigned or unverified firmware/software update",
    severity: "critical",
    citation: "Annex I, Part I(2)(c) & Part II(7)",
    cwe: "CWE-494",
    description: "Detects OTA/auto-update routines disabling signature checks or piping curl directly to sh.",
    remediation: "Verify detached cryptographic signatures (Ed25519/RSA-PSS/Sigstore) and SHA-512 before applying updates.",
  },
  {
    id: "CRA-UPD-02",
    title: "Insecure container/dependency floating tag (:latest)",
    severity: "medium",
    citation: "Annex I, Part I(2)(f) & Part II(1)",
    cwe: "CWE-1104",
    description: "Detects Dockerfile FROM ...:latest without digest pinning, impeding SBOM reproducibility.",
    remediation: "Pin base images to immutable SHA-256 digests and track them in the product SBOM.",
  },
  {
    id: "CRA-AUTH-01",
    title: "Unauthenticated bind to 0.0.0.0 or PermitRootLogin yes",
    severity: "high",
    citation: "Annex I, Part I(2)(d) & (b)",
    cwe: "CWE-306",
    description: "Detects insecure SSH root login or password-less admin/API bindings exposed globally.",
    remediation: "Disable root SSH login, enforce MFA/key auth, and bind internal services to loopback/private VLANs.",
  },
  {
    id: "CRA-AUTH-02",
    title: "Permissive wildcard CORS with credentials",
    severity: "medium",
    citation: "Annex I, Part I(2)(d)",
    cwe: "CWE-942",
    description: "Detects Access-Control-Allow-Origin: * or overly permissive origin callbacks.",
    remediation: "Restrict allowed origins to an explicit allowlist.",
  },
  {
    id: "CRA-INJ-01",
    title: "Dynamic code execution or shell interpolation",
    severity: "high",
    citation: "Annex I, Part I(2)(f)",
    cwe: "CWE-78",
    description: "Detects eval(), new Function(), shell: true, or os.system() risks.",
    remediation: "Use parameterized subprocess arrays (execFile without shell) and eliminate dynamic eval.",
  },
  {
    id: "CRA-INJ-02",
    title: "Unsafe deserialization primitive",
    severity: "high",
    citation: "Annex I, Part I(2)(f)",
    cwe: "CWE-502",
    description: "Detects yaml.load (unsafe), pickle.loads, or BinaryFormatter usage.",
    remediation: "Use safe parsers (yaml.safe_load, JSON schemas, typed protobufs).",
  },
  {
    id: "CRA-DBG-01",
    title: "Debug / dev endpoint enabled in config",
    severity: "medium",
    citation: "Annex I, Part I(2)(b) & (j)",
    cwe: "CWE-489",
    description: "Detects DEBUG=true, debug: true, or exposed telnet/gdb/pprof diagnostic flags.",
    remediation: "Disable debug mode and strip diagnostic interfaces from production release builds.",
  },
  {
    id: "CRA-NET-01",
    title: "Broad network exposure / container privileged mode",
    severity: "high",
    citation: "Annex I, Part I(2)(j)",
    cwe: "CWE-250",
    description: "Detects privileged: true, network_mode: host, or CAP_ALL in deployment manifests.",
    remediation: "Drop unnecessary Linux capabilities, avoid privileged containers, and isolate namespaces.",
  },
  {
    id: "CRA-PRIV-02",
    title: "Container or service running as root user",
    severity: "medium",
    citation: "Annex I, Part I(2)(k)",
    cwe: "CWE-250",
    description: "Detects explicit USER root or User=root configurations.",
    remediation: "Run services under dedicated non-root, least-privilege UIDs.",
  },
  {
    id: "CRA-CFG-01",
    title: "Insecure world-writable file permissions (chmod 777)",
    severity: "medium",
    citation: "Annex I, Part I(2)(b)",
    cwe: "CWE-732",
    description: "Detects chmod 777 / 0777 granting arbitrary write/execute permissions.",
    remediation: "Restrict file permissions to least privilege (e.g., 0640 for configs, 0750 for binaries).",
  },
  {
    id: "CRA-LOG-01",
    title: "Access/security logging explicitly disabled",
    severity: "medium",
    citation: "Annex I, Part I(2)(l)",
    cwe: "CWE-778",
    description: "Detects access_log off or audit logging explicitly disabled in server/gateway configs.",
    remediation: "Enable structured security event logging with opt-out controls and tamper-evident retention.",
  },
  {
    id: "CRA-CVD-01",
    title: "Missing RFC 9116 /.well-known/security.txt",
    severity: "high",
    citation: "Annex I, Part II(5)",
    description: "No security.txt file detected in scanned repository for public vulnerability intake.",
    remediation: "Publish /.well-known/security.txt with Contact, Expires, Policy, and CSAF fields (export via CRAFence).",
  },
  {
    id: "CRA-CVD-02",
    title: "Missing SECURITY.md / Coordinated Vulnerability Disclosure policy",
    severity: "medium",
    citation: "Annex I, Part II(5)",
    description: "No SECURITY.md or CVD policy file detected in repository root.",
    remediation: "Add SECURITY.md describing coordinated disclosure channels, triage SLAs, and safe harbor terms.",
  },
  {
    id: "CRA-SBOM-01",
    title: "Missing machine-readable SBOM artifact",
    severity: "high",
    citation: "Annex I, Part II(1)",
    description: "No CycloneDX or SPDX SBOM file detected in repository.",
    remediation: "Generate and version a CycloneDX 1.6+ or SPDX 3.0.1+ SBOM in CI.",
  },
  {
    id: "CRA-CSAF-01",
    title: "Missing CSAF 2.0 provider metadata",
    severity: "low",
    citation: "Annex I, Part II(4)",
    description: "No /.well-known/csaf/provider-metadata.json found for machine-readable advisories.",
    remediation: "Host CSAF 2.0 provider metadata alongside published security advisories.",
  },
];

const REGEX_RULES: RegexRule[] = [
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-CRED-01")!,
    pattern: /(?:password|passwd|default_pass|admin_pass|ADMIN_PASSWORD|DB_PASSWORD)\s*[:=]\s*["']?(?:admin|password|123456|root|changeme|default|toor|pass1234)["']?/i,
    excludeCommentLines: true,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-CRED-02")!,
    pattern: /(?:-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{30,})/,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-TLS-01")!,
    pattern: /(?:rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|curl\s+[^#\n]*\s-(?:k|-insecure)\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0)/i,
    excludeCommentLines: true,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-TLS-02")!,
    pattern: /(?:http:\/\/(?!127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|example\.com|openvex\.dev|schemas\.|www\.w3\.org|cyclonedx\.org)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|telnet\s+\d|telnetd\b|enable_telnet\s*[:=]\s*true|ftp:\/\/)/i,
    excludeCommentLines: true,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-CRYPTO-01")!,
    pattern: /(?:createHash\(\s*["'](?:md5|sha1)["']\s*\)|hashlib\.(?:md5|sha1)\(|DES-CBC|RC4\b|cipher\s*[:=]\s*["']?(?:des|rc4|ecb))/i,
    excludeCommentLines: true,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-CRYPTO-02")!,
    pattern: /\b(?:TLSv1(?:\.0|\.1)?|SSLv[23]|tls1_0|tls1_1|MinVersion:\s*tls\.VersionTLS1[01])\b/,
    excludeCommentLines: true,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-UPD-01")!,
    pattern: /(?:verify_signature\s*[:=]\s*false|skip_sig_check\s*[:=]\s*true|ALLOW_UNSIGNED_OTA\s*[:=]\s*(?:true|1)|curl\s+[^|\n]+\|\s*(?:sh|bash)\b|ota_verify\s*[:=]\s*0)/i,
    excludeCommentLines: true,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-UPD-02")!,
    fileFilter: /dockerfile/i,
    pattern: /^\s*FROM\s+\S+:latest\b/i,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-AUTH-01")!,
    pattern: /(?:PermitRootLogin\s+yes|PasswordAuthentication\s+yes|auth_required\s*[:=]\s*false|disable_auth\s*[:=]\s*true|anonymous_access\s*[:=]\s*true)/i,
    excludeCommentLines: true,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-AUTH-02")!,
    pattern: /Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*["']/i,
    excludeCommentLines: true,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-INJ-01")!,
    pattern: /(?:\beval\s*\(|new\s+Function\s*\(|subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True|\bos\.system\s*\()/i,
    excludeCommentLines: true,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-INJ-02")!,
    pattern: /(?:pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)|BinaryFormatter)/,
    excludeCommentLines: true,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-DBG-01")!,
    pattern: /(?:^|\s|["'])(?:DEBUG|APP_DEBUG|FLASK_DEBUG|ENABLE_DEBUG_PORT)\s*["']?\s*[:=]\s*["']?(?:true|1|yes)\b/i,
    excludeCommentLines: true,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-NET-01")!,
    pattern: /(?:privileged\s*:\s*true|network_mode\s*:\s*["']?host["']?|cap_add\s*:[\s\S]{0,40}\bALL\b)/i,
    excludeCommentLines: true,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-PRIV-02")!,
    fileFilter: /(?:dockerfile|\.service$|\.ya?ml$)/i,
    pattern: /^\s*(?:USER\s+root|User\s*=\s*root|runAsUser\s*:\s*0)\b/,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-CFG-01")!,
    pattern: /\bchmod\s+(?:-[A-Za-z]+\s+)?0?777\b/,
    excludeCommentLines: true,
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-LOG-01")!,
    pattern: /(?:access_log\s+off|audit_log\s*[:=]\s*false|disable_logging\s*[:=]\s*true)/i,
    excludeCommentLines: true,
  },
];

const SEVERITY_DEDUCTION: Record<CheckSeverity, number> = {
  critical: 18,
  high: 10,
  medium: 5,
  low: 2,
};

function isCommentLine(line: string): boolean {
  const t = line.trim();
  return t.startsWith("//") || t.startsWith("#") || t.startsWith("/*") || t.startsWith("*") || t.startsWith("--");
}

function redactSecret(snippet: string): string {
  return snippet
    .replace(/sk_live_[A-Za-z0-9]{12,}/g, "sk_live_***REDACTED***")
    .replace(/AKIA[0-9A-Z]{16}/g, "AKIA***REDACTED***")
    .replace(/ghp_[A-Za-z0-9]{20,}/g, "ghp_***REDACTED***");
}

export function scanFiles(
  files: ScannableFile[],
  options?: { skipMissingDocs?: boolean; externalSbomProvided?: boolean }
): ScanReport {
  const findings: ScanFinding[] = [];
  let linesScanned = 0;
  let hasSecurityTxt = false;
  let hasSecurityMd = false;
  let hasSbomFile = Boolean(options?.externalSbomProvided);
  let hasCsafMetadata = false;

  const triggeredRules = new Set<string>();

  for (const file of files) {
    const normPath = file.path.replace(/\\/g, "/");
    const lowerPath = normPath.toLowerCase();

    if (lowerPath.endsWith("security.txt")) hasSecurityTxt = true;
    if (lowerPath.endsWith("security.md") || lowerPath.includes("cvd-policy")) hasSecurityMd = true;
    if (lowerPath.includes("provider-metadata.json") && lowerPath.includes("csaf")) hasCsafMetadata = true;
    if (
      lowerPath.includes("sbom") ||
      lowerPath.includes("cyclonedx") ||
      lowerPath.includes("spdx") ||
      file.content.includes('"bomFormat": "CycloneDX"') ||
      file.content.includes('"spdxVersion"')
    ) {
      hasSbomFile = true;
    }

    const lines = file.content.split(/\r?\n/);
    linesScanned += lines.length;

    for (const rule of REGEX_RULES) {
      if (rule.fileFilter && !rule.fileFilter.test(lowerPath)) continue;
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (rule.excludeCommentLines && isCommentLine(line)) continue;
        if (rule.pattern.test(line)) {
          triggeredRules.add(rule.id);
          findings.push({
            id: `${rule.id}-${normPath}:${i + 1}`,
            ruleId: rule.id,
            title: rule.title,
            severity: rule.severity,
            citation: rule.citation,
            filePath: normPath,
            line: i + 1,
            snippet: redactSecret(line.trim().slice(0, 140)),
            message: rule.description,
            remediation: rule.remediation,
            cwe: rule.cwe,
          });
        }
      }
    }
  }

  if (!options?.skipMissingDocs && files.length > 0) {
    const addMissing = (id: string, filePath: string) => {
      const meta = SCAN_RULE_CATALOG.find((r) => r.id === id);
      if (!meta) return;
      triggeredRules.add(id);
      findings.push({
        id: `${id}-missing`,
        ruleId: id,
        title: meta.title,
        severity: meta.severity,
        citation: meta.citation,
        filePath,
        line: 1,
        snippet: "(missing repository artifact)",
        message: meta.description,
        remediation: meta.remediation,
      });
    };

    if (!hasSecurityTxt) addMissing("CRA-CVD-01", ".well-known/security.txt");
    if (!hasSecurityMd) addMissing("CRA-CVD-02", "SECURITY.md");
    if (!hasSbomFile) addMissing("CRA-SBOM-01", "sbom.cdx.json");
    if (!hasCsafMetadata) addMissing("CRA-CSAF-01", ".well-known/csaf/provider-metadata.json");
  }

  const counts: Record<CheckSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  let deduction = 0;
  for (const f of findings) {
    counts[f.severity]++;
    deduction += SEVERITY_DEDUCTION[f.severity];
  }
  const score = Math.max(0, Math.min(100, 100 - deduction));
  const grade: ScanReport["grade"] =
    score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";

  const passedControls = SCAN_RULE_CATALOG.filter((r) => !triggeredRules.has(r.id)).map((r) => r.id);

  // Sort findings by severity then filePath
  const sevOrder: Record<CheckSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity] || a.filePath.localeCompare(b.filePath) || a.line - b.line);

  return {
    filesScanned: files.length,
    linesScanned,
    score,
    grade,
    counts,
    findings,
    passedControls,
    hasSecurityTxt,
    hasSecurityMd,
    hasSbomFile,
    hasCsafMetadata,
  };
}

export function generateSarif(report: ScanReport, toolVersion = "1.0.0"): Record<string, unknown> {
  const sarifLevel = (sev: CheckSeverity): string =>
    sev === "critical" || sev === "high" ? "error" : sev === "medium" ? "warning" : "note";

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "CRAFence",
            informationUri: "https://crafence.pages.dev",
            version: toolVersion,
            rules: SCAN_RULE_CATALOG.map((r) => ({
              id: r.id,
              name: r.id.replace(/[^A-Za-z0-9]/g, ""),
              shortDescription: { text: r.title },
              fullDescription: { text: `${r.description} (${r.citation})` },
              help: { text: r.remediation },
              defaultConfiguration: { level: sarifLevel(r.severity) },
              properties: {
                tags: ["cra", "eu-2024-2847", r.citation, ...(r.cwe ? [r.cwe] : [])],
              },
            })),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: { text: `${f.title} [${f.citation}]: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.filePath },
                region: {
                  startLine: Math.max(1, f.line),
                  snippet: { text: f.snippet },
                },
              },
            },
          ],
        })),
      },
    ],
  };
}
