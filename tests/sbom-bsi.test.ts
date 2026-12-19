import { describe, expect, it } from "vitest";
import { auditSbomAgainstBsi, generateCycloneDx16, parseSbom } from "../src/engine";
import { DEMO_PACKAGE_LOCK, DEMO_SBOM_CDX_15_GAPS, DEMO_SBOM_CDX_16 } from "../src/data/demoProducts";

describe("SBOM Parser & BSI TR-03183-2 v2.1.0 Validator", () => {
  it("scores compliant CycloneDX 1.6 SBOM as 100/100 BSI compliant", () => {
    const doc = parseSbom(DEMO_SBOM_CDX_16, "gw420.cdx.json");
    expect(doc.format).toBe("cyclonedx-json");
    expect(doc.specVersion).toBe("1.6");
    expect(doc.components).toHaveLength(4);
    const report = auditSbomAgainstBsi(doc);
    expect(report.score).toBe(100);
    expect(report.bsiTr03183Compliant).toBe(true);
    expect(report.craMinimumMet).toBe(true);
    expect(report.transitiveCount).toBe(1);
  });

  it("flags CycloneDX 1.5 gaps, missing SHA-512, and embedded vulnerabilities", () => {
    const doc = parseSbom(DEMO_SBOM_CDX_15_GAPS, "legacy.cdx.json");
    const report = auditSbomAgainstBsi(doc);
    expect(report.bsiTr03183Compliant).toBe(false);
    expect(report.rules.find((r) => r.id === "BSI-FMT-01")?.status).toBe("warn");
    expect(report.rules.find((r) => r.id === "BSI-VULN-01")?.status).toBe("warn");
    expect(report.rules.find((r) => r.id === "BSI-DEP-01")?.status).toBe("fail");
  });

  it("parses npm package-lock.json and upgrades to valid CycloneDX 1.6", () => {
    const doc = parseSbom(DEMO_PACKAGE_LOCK, "package-lock.json");
    expect(doc.format).toBe("package-lock");
    expect(doc.components).toHaveLength(3);
    expect(doc.components[0].hashes["SHA-512"]).toBeDefined();

    const upgraded = generateCycloneDx16(doc, { name: "VaultKey", version: "2.8.0", manufacturerName: "Helios" });
    expect(upgraded.bomFormat).toBe("CycloneDX");
    expect(upgraded.specVersion).toBe("1.6");
    expect((upgraded.components as unknown[]).length).toBe(3);
  });

  it("parses Cargo.lock, go.sum, requirements.txt, SPDX 3.0.1, and pom.xml", () => {
    const cargo = parseSbom(`[[package]]\nname = "serde"\nversion = "1.0.210"\nchecksum = "abc123"\n`, "Cargo.lock");
    expect(cargo.format).toBe("cargo-lock");
    expect(cargo.components[0].purl).toBe("pkg:cargo/serde@1.0.210");

    const goSum = parseSbom(`golang.org/x/crypto v0.31.0 h1:xyz123=\n`, "go.sum");
    expect(goSum.format).toBe("go-sum");
    expect(goSum.components[0].name).toBe("golang.org/x/crypto");

    const pip = parseSbom(`cryptography==44.0.0\nrequests==2.32.3\n`, "requirements.txt");
    expect(pip.format).toBe("requirements-txt");
    expect(pip.components).toHaveLength(2);

    const spdx3 = parseSbom(
      JSON.stringify({
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [
          { type: "CreationInfo", created: "2026-12-01T00:00:00Z", createdBy: ["Org"] },
          {
            type: "software_Package",
            spdxId: "urn:pkg:1",
            name: "zlib",
            packageVersion: "1.3.1",
            packageUrl: "pkg:generic/zlib@1.3.1",
            suppliedBy: "zlib.net",
            declaredLicense: "Zlib",
            verifiedUsing: [{ algorithm: "sha512", hashValue: "deadbeef" }],
          },
        ],
      }),
      "spdx3.json"
    );
    expect(spdx3.format).toBe("spdx-json");
    expect(spdx3.specVersion).toBe("3.0.1");
    expect(spdx3.components[0].hashes["SHA-512"]).toBe("deadbeef");

    const pom = parseSbom(`<project><dependencies><dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.16</version></dependency></dependencies></project>`, "pom.xml");
    expect(pom.format).toBe("pom-xml");
    expect(pom.components[0].purl).toBe("pkg:maven/org.slf4j/slf4j-api@2.0.16");
  });
});
