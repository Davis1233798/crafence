# Show HN Draft (Honest, Technical, Zero-Hype)

**Title:** Show HN: CRAFence – Local-first EU Cyber Resilience Act (CRA) SBOM & Art. 14 SRP workbench

**Body:**
Hi HN,

The EU Cyber Resilience Act's Article 14 reporting rules (24h early warning / 72h notification / 14d final report via ENISA's Single Reporting Platform) went live on September 11, 2026 — including for legacy products already on the market. Full Annex I, SBOM, Annex VII technical documentation, and CE marking follow on December 11, 2027.

Most CRA tools we looked at expect you to upload SBOMs, firmware configs, and embargoed vulnerability details to a third-party SaaS. We built CRAFence to run 100% locally in the browser and as a zero-dependency Node CLI:

- Live workbench: https://crafence.pages.dev (mirror: https://davis1233798.github.io/crafence/)
- Source (MIT core + CLI + GH Action): https://github.com/Davis1233798/crafence

What it actually does today:
- **BSI TR-03183-2 v2.1.0 SBOM auditor & converter:** parses CycloneDX 1.4–1.7, SPDX 2.3/3.0.1, `package-lock.json`, `Cargo.lock`, `go.sum`, `requirements.txt`, and `pom.xml`. Flags missing SHA-512 digests, purl/CPE, recursive dependency edges, metadata, and embedded CVEs, and upgrades to CycloneDX 1.6 JSON.
- **Article 14 ENISA SRP war-room:** since ENISA's SRP portal relies on web forms rather than an open API at launch, it tracks the 24h / 72h / 14d (or 1m severe incident) UTC clocks, calculates FIRST CVSS v3.1 base scores, checks Art. 16 dissemination delay flags, and outputs copy-ready field sheets.
- **Advisory emitters:** OASIS CSAF 2.0 JSON, OpenVEX v0.2.0 JSON, CycloneDX 1.6 VEX JSON, RFC 9116 `security.txt`, and CSAF provider metadata.
- **Annex I static scanner (21 rules):** checks firmware/backend/Docker configs for disabled TLS verification, unsigned OTA checks, default creds, weak crypto, root containers, and missing CVD/SBOM artifacts. Exports SARIF v2.1.0.
- **Product classifier & Annex VII dossier:** covers all 19 Annex III Class I, 4 Class II, and 3 Annex IV Critical categories, OSS steward duties (Art. 24), Art. 13(8) 5-year support checks, and printable Annex V EU Declaration of Conformity HTML.

Zero data leaves your machine. We'd genuinely appreciate technical feedback on our BSI TR-03183-2 rule weights, edge cases in SPDX 3.0.1 JSON-LD parsing, or Annex I scanner rules you'd want in CI.
