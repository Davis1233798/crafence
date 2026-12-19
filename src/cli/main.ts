import fs from "node:fs";
import path from "node:path";
import {
  auditSbomAgainstBsi,
  buildCsaf20,
  buildOpenVex020,
  buildSecurityTxt,
  evaluateSrpIncident,
  generateCycloneDx16,
  generateSarif,
  parseSbom,
  renderSrpFieldSheetMarkdown,
  scanFiles,
  verifyLicenseToken,
  type CheckSeverity,
  type ProductProfile,
  type ScannableFile,
  type SrpIncident,
} from "../engine/index";

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "dist-worker",
  "build",
  "target",
  ".next",
  "coverage",
  "__pycache__",
  ".venv",
  "venv",
]);

const MAX_FILE_BYTES = 512 * 1024;
const MAX_FILES = 1500;
const SCANNABLE_EXTS = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
  ".py", ".go", ".rs", ".java", ".kt", ".c", ".h", ".cpp", ".hpp", ".cs",
  ".sh", ".bash", ".env", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf",
  ".json", ".xml", ".txt", ".md", ".service", ".properties", ".gradle",
]);

function walkFiles(rootDir: string): ScannableFile[] {
  const results: ScannableFile[] = [];
  const stack: string[] = [rootDir];
  while (stack.length > 0 && results.length < MAX_FILES) {
    const current = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (results.length >= MAX_FILES) break;
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) stack.push(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const ext = path.extname(entry.name).toLowerCase();
      const lower = entry.name.toLowerCase();
      const special =
        lower === "dockerfile" ||
        lower.startsWith("dockerfile.") ||
        lower === "cargo.lock" ||
        lower === "go.sum" ||
        lower === "security.txt" ||
        lower === "sshd_config" ||
        lower === "nginx.conf" ||
        lower.endsWith(".env");
      if (!SCANNABLE_EXTS.has(ext) && !special) continue;
      try {
        const stat = fs.statSync(full);
        if (stat.size > MAX_FILE_BYTES) continue;
        const content = fs.readFileSync(full, "utf8");
        results.push({ path: path.relative(rootDir, full).replace(/\\/g, "/"), content });
      } catch {
        continue;
      }
    }
  }
  return results;
}

function getFlag(args: string[], name: string): string | undefined {
  const idx = args.indexOf(name);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function severityRank(sev: CheckSeverity): number {
  return sev === "critical" ? 3 : sev === "high" ? 2 : sev === "medium" ? 1 : 0;
}

function writeOut(outPath: string | undefined, content: string): void {
  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(outPath, content, "utf8");
    console.log(`Wrote output to ${outPath}`);
  } else {
    console.log(content);
  }
}

function appendGithubOutput(key: string, value: string): void {
  const ghOut = process.env.GITHUB_OUTPUT;
  if (ghOut) {
    fs.appendFileSync(ghOut, `${key}=${value}\n`, "utf8");
  }
}

function printHelp(): void {
  console.log(`CRAFence CLI v1.0.0 — Local-First EU Cyber Resilience Act (2024/2847) Auditor

Usage:
  crafence audit [dir] [--sbom <file>] [--format summary|json|sarif] [--output <file>] [--fail-on critical|high|medium|none]
  crafence sbom <file> [--format summary|json|cdx16] [--output <file>]
  crafence srp <incident.json> [--format md|csaf|openvex|json] [--output <file>]
  crafence init-security-txt --email <email> --url <base-url> [--output <file>]
  crafence license verify <token> --pubkey <base64url-ed25519-raw>
  crafence help
`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h") {
    printHelp();
    process.exit(0);
  }

  if (cmd === "audit") {
    const target = args[1] && !args[1].startsWith("--") ? args[1] : ".";
    const format = getFlag(args, "--format") ?? "summary";
    const output = getFlag(args, "--output");
    const sbomPath = getFlag(args, "--sbom");
    const failOn = (getFlag(args, "--fail-on") ?? "high").toLowerCase();

    const files = walkFiles(path.resolve(target));
    const bsiReport = sbomPath
      ? auditSbomAgainstBsi(parseSbom(fs.readFileSync(path.resolve(sbomPath), "utf8"), path.basename(sbomPath)))
      : null;
    const report = scanFiles(files, { externalSbomProvided: Boolean(bsiReport?.craMinimumMet) });

    appendGithubOutput("score", String(report.score));
    appendGithubOutput("findings", String(report.findings.length));

    if (format === "sarif") {
      writeOut(output, JSON.stringify(generateSarif(report), null, 2));
    } else if (format === "json") {
      writeOut(output, JSON.stringify({ scan: report, sbom: bsiReport }, null, 2));
    } else {
      const lines = [
        `CRAFence EU CRA Audit — ${path.resolve(target)}`,
        `Files scanned: ${report.filesScanned} (${report.linesScanned} lines)`,
        `Annex I readiness score: ${report.score}/100 (Grade ${report.grade})`,
        `Findings: ${report.counts.critical} critical, ${report.counts.high} high, ${report.counts.medium} medium, ${report.counts.low} low`,
        ...(bsiReport ? [`BSI TR-03183-2 SBOM score: ${bsiReport.score}/100 (${bsiReport.grade}) — ${bsiReport.componentCount} components`] : []),
        "",
        ...report.findings.slice(0, 25).map(
          (f) => `  [${f.severity.toUpperCase()}] ${f.ruleId} (${f.citation}) ${f.filePath}:${f.line} — ${f.title}`
        ),
        ...(report.findings.length > 25 ? [`  ... and ${report.findings.length - 25} more finding(s)`] : []),
      ];
      writeOut(output, lines.join("\n"));
    }

    if (failOn !== "none") {
      const threshold = severityRank(failOn as CheckSeverity);
      const shouldFail = report.findings.some((f) => severityRank(f.severity) >= threshold);
      if (shouldFail) process.exit(1);
    }
    return;
  }

  if (cmd === "sbom") {
    const file = args[1];
    if (!file) throw new Error("Missing SBOM file path.");
    const format = getFlag(args, "--format") ?? "summary";
    const output = getFlag(args, "--output");
    const doc = parseSbom(fs.readFileSync(path.resolve(file), "utf8"), path.basename(file));
    const report = auditSbomAgainstBsi(doc);

    if (format === "cdx16") {
      writeOut(output, JSON.stringify(generateCycloneDx16(doc), null, 2));
    } else if (format === "json") {
      writeOut(output, JSON.stringify({ document: { ...doc, components: doc.components.length }, audit: report }, null, 2));
    } else {
      const lines = [
        `CRAFence BSI TR-03183-2 v2.1.0 SBOM Audit — ${doc.sourceFileName}`,
        `Format: ${report.formatLabel}`,
        `Score: ${report.score}/100 (Grade ${report.grade}) | CRA min: ${report.craMinimumMet ? "YES" : "NO"} | BSI compliant: ${report.bsiTr03183Compliant ? "YES" : "NO"}`,
        `Components: ${report.componentCount} (${report.topLevelCount} top-level, ${report.transitiveCount} transitive, ${report.withSha512Count} SHA-512)`,
        "",
        ...report.rules.map((r) => `  [${r.status.toUpperCase()}] ${r.id} — ${r.title}: ${r.details}`),
      ];
      writeOut(output, lines.join("\n"));
    }
    return;
  }

  if (cmd === "srp") {
    const file = args[1];
    if (!file) throw new Error("Missing incident JSON file path.");
    const format = getFlag(args, "--format") ?? "md";
    const output = getFlag(args, "--output");
    const incident = JSON.parse(fs.readFileSync(path.resolve(file), "utf8")) as SrpIncident;
    const evaluation = evaluateSrpIncident(incident);

    if (format === "csaf") {
      writeOut(output, JSON.stringify(buildCsaf20(incident), null, 2));
    } else if (format === "openvex") {
      writeOut(output, JSON.stringify(buildOpenVex020(incident), null, 2));
    } else if (format === "json") {
      writeOut(output, JSON.stringify({ incident, evaluation }, null, 2));
    } else {
      writeOut(output, renderSrpFieldSheetMarkdown(incident, evaluation));
    }
    return;
  }

  if (cmd === "init-security-txt") {
    const email = getFlag(args, "--email") ?? "security@example.com";
    const url = getFlag(args, "--url") ?? "https://example.com";
    const output = getFlag(args, "--output");
    const txt = buildSecurityTxt({ contactEmail: email, csafBaseUrl: url } as ProductProfile);
    writeOut(output, txt);
    return;
  }

  if (cmd === "license" && args[1] === "verify") {
    const token = args[2];
    const pubkey = getFlag(args, "--pubkey");
    if (!token) throw new Error("Missing license token.");
    const result = await verifyLicenseToken(token, pubkey);
    console.log(JSON.stringify(result, null, 2));
    if (!result.valid) process.exit(1);
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(2);
}

main().catch((err) => {
  console.error(`crafence error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
