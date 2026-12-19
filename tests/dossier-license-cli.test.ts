import { describe, expect, it } from "vitest";
import {
  auditSbomAgainstBsi,
  bytesToBase64Url,
  evaluateAnnexVII,
  parseSbom,
  renderAnnexVDeclarationHtml,
  renderAnnexVIIMarkdown,
  scanFiles,
  signLicenseToken,
  verifyLicenseToken,
} from "../src/engine";
import { DEMO_PRODUCTS, DEMO_SBOM_CDX_16 } from "../src/data/demoProducts";

describe("Annex VII Dossier, Annex V DoC & Ed25519 Licensing", () => {
  it("evaluates full Annex VII readiness and renders Annex V HTML escaping", () => {
    const bsi = auditSbomAgainstBsi(parseSbom(DEMO_SBOM_CDX_16, "sbom.json"));
    const scan = scanFiles([
      { path: ".well-known/security.txt", content: "Contact: mailto:sec@helios.example\n" },
      { path: "SECURITY.md", content: "# Policy\n" },
      { path: "sbom.cdx.json", content: DEMO_SBOM_CDX_16 },
      { path: ".well-known/csaf/provider-metadata.json", content: "{}" },
    ]);
    const report = evaluateAnnexVII(DEMO_PRODUCTS[1], bsi, scan);
    expect(report.overallScore).toBe(100);
    expect(report.readyForSelfAssessment).toBe(true);

    const md = renderAnnexVIIMarkdown(DEMO_PRODUCTS[1], report, bsi, scan);
    expect(md).toContain("Annex VII Technical Documentation Dossier");

    const html = renderAnnexVDeclarationHtml({ ...DEMO_PRODUCTS[1], name: "Vault<script>x</script>" });
    expect(html).toContain("EU DECLARATION OF CONFORMITY");
    expect(html).not.toContain("<script>x</script>");
    expect(html).toContain("&lt;script&gt;");
  });

  it("signs, verifies, rejects tampering, and catches expiration with Web Crypto Ed25519", async () => {
    const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
    const pubB64u = bytesToBase64Url(rawPub);

    const token = await signLicenseToken(
      {
        plan: "team",
        org: "NordicEdge GmbH",
        email: "ciso@nordicedge.example",
        maxProducts: 9999,
        issuedAt: "2026-12-19T00:00:00Z",
        expiresAt: "2027-12-19T00:00:00Z",
        licenseId: "cf-test-1",
        features: ["ci_license"],
      },
      pair.privateKey
    );

    const valid = await verifyLicenseToken(token, pubB64u, "2026-12-20T00:00:00Z");
    expect(valid.valid).toBe(true);
    expect(valid.payload?.org).toBe("NordicEdge GmbH");

    const expired = await verifyLicenseToken(token, pubB64u, "2028-01-01T00:00:00Z");
    expect(expired.valid).toBe(false);
    expect(expired.expired).toBe(true);

    const tampered = token.slice(0, -3) + (token.endsWith("aaa") ? "bbb" : "aaa");
    const bad = await verifyLicenseToken(tampered, pubB64u, "2026-12-20T00:00:00Z");
    expect(bad.valid).toBe(false);
  });
});
