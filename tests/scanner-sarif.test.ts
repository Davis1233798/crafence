import { describe, expect, it } from "vitest";
import { generateSarif, scanFiles } from "../src/engine";
import { DEMO_REPO_FILES } from "../src/data/demoProducts";

describe("Annex I Repo Scanner & SARIF 2.1.0", () => {
  it("detects critical/high CRA findings across demo firmware repo and missing docs", () => {
    const report = scanFiles(DEMO_REPO_FILES);
    const ids = new Set(report.findings.map((f) => f.ruleId));
    expect(ids.has("CRA-TLS-01")).toBe(true);
    expect(ids.has("CRA-UPD-01")).toBe(true);
    expect(ids.has("CRA-INJ-02")).toBe(true);
    expect(ids.has("CRA-AUTH-01")).toBe(true);
    expect(ids.has("CRA-CRED-01")).toBe(true);
    expect(ids.has("CRA-DBG-01")).toBe(true);
    expect(ids.has("CRA-UPD-02")).toBe(true);
    expect(ids.has("CRA-PRIV-02")).toBe(true);
    expect(ids.has("CRA-CFG-01")).toBe(true);
    expect(ids.has("CRA-CRYPTO-02")).toBe(true);
    expect(ids.has("CRA-LOG-01")).toBe(true);
    expect(ids.has("CRA-CVD-01")).toBe(true);
    expect(ids.has("CRA-SBOM-01")).toBe(true);
    expect(report.counts.critical).toBeGreaterThanOrEqual(3);
  });

  it("suppresses CRA-SBOM-01 when externalSbomProvided is true", () => {
    const report = scanFiles(DEMO_REPO_FILES, { externalSbomProvided: true });
    expect(report.findings.some((f) => f.ruleId === "CRA-SBOM-01")).toBe(false);
    expect(report.hasSbomFile).toBe(true);
  });

  it("produces clean score when repository ships required artifacts and secure code", () => {
    const report = scanFiles([
      { path: ".well-known/security.txt", content: "Contact: mailto:sec@example.com\n" },
      { path: "SECURITY.md", content: "# Vulnerability Policy\n" },
      { path: "sbom.cdx.json", content: `{"bomFormat": "CycloneDX", "specVersion": "1.6"}` },
      { path: ".well-known/csaf/provider-metadata.json", content: `{}` },
      { path: "src/main.rs", content: `fn main() { println!("hardened"); }\n` },
    ]);
    expect(report.findings).toHaveLength(0);
    expect(report.score).toBe(100);
    expect(report.grade).toBe("A");
  });

  it("exports valid SARIF v2.1.0 structure", () => {
    const report = scanFiles(DEMO_REPO_FILES);
    const sarif = generateSarif(report) as { version: string; runs: { tool: { driver: { rules: unknown[] } }; results: unknown[] }[] };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].tool.driver.rules.length).toBeGreaterThanOrEqual(18);
    expect(sarif.runs[0].results.length).toBe(report.findings.length);
  });

  it("redacts sensitive key patterns in finding snippets", () => {
    const fakeKey = "sk_live_" + "A1b2C3d4E5f6G7h8I9j0";
    const report = scanFiles([{ path: "config.ts", content: `export const k = "${fakeKey}";\n` }], { skipMissingDocs: true });
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0].snippet).not.toContain("A1b2C3d4E5f6G7h8I9j0");
    expect(report.findings[0].snippet).toContain("REDACTED");
  });
});
