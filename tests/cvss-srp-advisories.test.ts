import { describe, expect, it } from "vitest";
import {
  buildCompleteComplianceBundle,
  buildCsaf20,
  buildCycloneDx16Vex,
  buildOpenVex020,
  buildSecurityMd,
  buildSecurityTxt,
  computeCvss31,
  evaluateSrpIncident,
  renderSrpFieldSheetMarkdown,
} from "../src/engine";
import { createDemoIncident, DEMO_PRODUCTS } from "../src/data/demoProducts";

describe("CVSS v3.1, Article 14 SRP & Advisory Emitters", () => {
  it("computes exact FIRST CVSS v3.1 base scores", () => {
    // Log4Shell vector: AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H -> 10.0 CRITICAL
    const crit = computeCvss31({ AV: "N", AC: "L", PR: "N", UI: "N", S: "C", C: "H", I: "H", A: "H" });
    expect(crit.score).toBe(10.0);
    expect(crit.severity).toBe("CRITICAL");

    // AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L -> 9.4 CRITICAL
    const sample = computeCvss31({ AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "H", I: "H", A: "L" });
    expect(sample.score).toBe(9.4);
    expect(sample.vectorString).toBe("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L");

    // Zero impact -> 0.0 NONE
    const none = computeCvss31({ AV: "L", AC: "H", PR: "H", UI: "R", S: "U", C: "N", I: "N", A: "N" });
    expect(none.score).toBe(0);
    expect(none.severity).toBe("NONE");
  });

  it("computes 24h / 72h / 14d statutory windows and validates Art. 16 delay blocker", () => {
    const inc = createDemoIncident();
    inc.awarenessTimestampUtc = "2026-12-19T00:00:00Z";
    inc.patchAvailableTimestampUtc = "2026-12-20T00:00:00Z";
    inc.requestArt16CvdDelay = true;
    inc.art16DelayJustification = "";

    const evalRes = evaluateSrpIncident(inc, "2026-12-19T12:00:00Z");
    expect(evalRes.windows[0].dueUtc).toBe("2026-12-20T00:00:00.000Z");
    expect(evalRes.windows[1].dueUtc).toBe("2026-12-22T00:00:00.000Z");
    expect(evalRes.windows[2].dueUtc).toBe("2027-01-03T00:00:00.000Z");
    expect(evalRes.windows[0].isOverdue).toBe(false);
    expect(evalRes.blockers.length).toBe(1);

    const md = renderSrpFieldSheetMarkdown(inc, evalRes);
    expect(md).toContain("portal.cra-srp.enisa.europa.eu");
    expect(md).toContain("CVE-2026-48102");
  });

  it("emits valid CSAF 2.0, OpenVEX v0.2.0, CycloneDX 1.6 VEX, and RFC 9116 security.txt", () => {
    const inc = createDemoIncident();
    inc.vexStatus = "not_affected";
    inc.vexJustification = "vulnerable_code_not_present";

    const csaf = buildCsaf20(inc, DEMO_PRODUCTS[0]) as {
      document: { csaf_version: string; category: string; tracking: { id: string } };
      vulnerabilities: { flags: { label: string }[] }[];
    };
    expect(csaf.document.csaf_version).toBe("2.0");
    expect(csaf.document.category).toBe("csaf_vex");
    expect(csaf.document.tracking.id).toBe(inc.id);
    expect(csaf.vulnerabilities[0].flags[0].label).toBe("vulnerable_code_not_present");

    const openvex = buildOpenVex020(inc, DEMO_PRODUCTS[0]) as {
      "@context": string;
      statements: { status: string; justification: string }[];
    };
    expect(openvex["@context"]).toBe("https://openvex.dev/ns/v0.2.0");
    expect(openvex.statements[0].status).toBe("not_affected");
    expect(openvex.statements[0].justification).toBe("vulnerable_code_not_present");

    const cdxVex = buildCycloneDx16Vex(inc, DEMO_PRODUCTS[0]) as {
      bomFormat: string;
      specVersion: string;
      vulnerabilities: { analysis: { state: string; justification: string } }[];
    };
    expect(cdxVex.bomFormat).toBe("CycloneDX");
    expect(cdxVex.specVersion).toBe("1.6");
    expect(cdxVex.vulnerabilities[0].analysis.justification).toBe("code_not_present");

    const secTxt = buildSecurityTxt(DEMO_PRODUCTS[0]);
    expect(secTxt).toContain("Contact: mailto:psirt@nordicedge.example");
    expect(secTxt).toContain("CSAF:");

    // Ensure mismatched Workbench product never contaminates CSAF/OpenVEX namespace
    const otherCsaf = buildCsaf20(inc, DEMO_PRODUCTS[2]) as { document: { publisher: { namespace: string } } };
    expect(otherCsaf.document.publisher.namespace).toBe("https://nordicedge-gmbh.example");
    const otherVex = buildOpenVex020(inc, DEMO_PRODUCTS[2]) as { "@id": string };
    expect(otherVex["@id"]).toContain("https://nordicedge-gmbh.example/vex/");

    const secMd = buildSecurityMd(DEMO_PRODUCTS[0]);
    expect(secMd).toContain("Safe Harbor");
    expect(secMd).toContain("ENISA SRP Early Warning");

    const bundle = buildCompleteComplianceBundle({
      profile: DEMO_PRODUCTS[0],
      classification: { tier: "default" },
      bsiReport: { score: 100 },
      upgradedCycloneDx16: { bomFormat: "CycloneDX" },
      scanReport: { score: 80 },
      sarif: { version: "2.1.0" },
      annexVII: { overallScore: 90 },
      annexVIIMarkdown: "# Dossier",
      annexVHtml: "<html></html>",
      securityTxt: secTxt,
      securityMd: secMd,
      csafProviderMetadata: { csaf_version: "2.0" },
      incident: inc,
    }) as { bundleFormat: string; artifacts: Record<string, unknown> };
    expect(bundle.bundleFormat).toBe("crafence-compliance-bundle/v1");
    expect(bundle.artifacts["SECURITY.md"]).toBe(secMd);
    expect(bundle.artifacts["active-incident.csaf.json"]).toBeDefined();
  });
});
