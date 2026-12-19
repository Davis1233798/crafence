# CRAFence — Local-First EU Cyber Resilience Act (CRA) Engineering Workbench

> **Regulation (EU) 2024/2847** · Article 14 ENISA SRP reporting is live since **September 11, 2026**. Full Annex I, Annex VII technical files, and CE marking hit **December 11, 2027**.

CRAFence is a zero-upload, local-first engineering workbench, zero-dependency Node CLI, GitHub Action, and Cloudflare Workers API shell for **EU Cyber Resilience Act (CRA)** readiness.

## Why Local-First?
SBOMs, firmware configurations, and embargoed 24-hour Article 14 vulnerability notifications should never be uploaded to an external SaaS before disclosure. CRAFence runs 100% locally in your browser or CI runner.

## Capabilities
- **CRA Risk Classifier & Art. 13(8) Support Clock** — Covers all 19 Annex III Class I categories, 4 Class II categories, 3 Annex IV Critical categories, OSS steward exemptions (Art. 24), non-EU Authorised Representative checks (Art. 15), and the 5-year support period rule.
- **BSI TR-03183-2 v2.1.0 SBOM Auditor & CycloneDX 1.6 Converter** — Parses CycloneDX 1.4–1.7 JSON, SPDX 2.3/3.0.1 JSON, `package-lock.json`, `Cargo.lock`, `go.sum`, `requirements.txt`, and `pom.xml`. Checks SHA-512 digests, `purl`/`CPE`, recursive dependency graphs, metadata, licenses, suppliers, and decoupled vulnerability hygiene.
- **Article 14 ENISA SRP Incident War-Room** — Tracks UTC countdown clocks for the 24h Early Warning, 72h Detailed Notification, and 14d post-patch (or 1m post-72h severe incident) Final Report; computes exact FIRST CVSS v3.1 Base Scores; validates required fields and Art. 16 CVD delay justifications; outputs copy-ready field sheets for `portal.cra-srp.enisa.europa.eu`.
- **Advisory & VEX Emitters** — Generates schema-aligned **OASIS CSAF 2.0** JSON, **OpenVEX v0.2.0** JSON, **CycloneDX 1.6 VEX** JSON, **RFC 9116 `/.well-known/security.txt`**, and **`/.well-known/csaf/provider-metadata.json`**.
- **Annex I Static Code & Firmware Scanner** — 21 deterministic rules detecting default/hardcoded secrets, disabled TLS verification, unsigned OTA updates, weak crypto, root containers, debug flags, and missing CVD/SBOM artifacts. Emits **SARIF v2.1.0** for GitHub Code Scanning.
- **Annex VII Technical Documentation & Annex V EU DoC** — Auto-populates all 21 Annex I requirements and exports Markdown dossiers and printable HTML/PDF EU Declarations of Conformity.
- **Ed25519 Offline Licensing & Stripe Backend** — Zero-dependency Web Crypto Ed25519 license verification (`CRAFENCE1.<payload>.<sig>`) plus a production-ready Cloudflare Worker/Pages Function backend (`src/worker.ts`) with timing-safe HMAC-SHA256 Stripe webhook validation and structured JSON observability.

## Quickstart

```bash
npm install
npm run typecheck
npm test
npm run build
```

### Zero-Dep CLI
```bash
# Audit repository + SBOM
node ./cli/crafence.mjs audit ./examples/sample-edge-gateway \
  --sbom ./examples/sample-cyclonedx-1.6.json \
  --format summary --fail-on none

# Export GitHub Code Scanning SARIF v2.1.0
node ./cli/crafence.mjs audit . --format sarif --output crafence.sarif

# Audit or upgrade SBOM to CycloneDX 1.6 JSON
node ./cli/crafence.mjs sbom ./package-lock.json --format cdx16 --output sbom.cdx.json

# Generate Article 14 SRP field sheet, CSAF 2.0, or OpenVEX v0.2.0
node ./cli/crafence.mjs srp ./examples/sample-incident.json --format csaf
node ./cli/crafence.mjs srp ./examples/sample-incident.json --format openvex

# Generate RFC 9116 security.txt
node ./cli/crafence.mjs init-security-txt --email psirt@example.com --url https://example.com
```

### GitHub Action
```yaml
- uses: Davis1233798/crafence/action@main
  with:
    target: .
    sbom: sbom.cdx.json
    fail-on: high
    sarif-output: crafence.sarif
```

## Billing & Cloudflare Deployment
See [gtm-launch-kit/STRIPE_SETUP.md](./gtm-launch-kit/STRIPE_SETUP.md) for wiring live Stripe Checkout, HMAC webhook secrets, Ed25519 signing keys, and `LEADS_KV`. Until Stripe keys are configured, `/api/checkout` returns HTTP `501` transparently and never fakes payments.

## Disclaimer
CRAFence is an engineering and documentation preparation tool — not legal advice or a Notified Body conformity certificate. Verify all statutory filings with qualified EU regulatory counsel and your Assigned Representative before submitting to ENISA or affixing the CE mark.

## License
MIT (core workbench, engine, CLI, and action). Commercial multi-product & perpetual offline license options are documented in the app.
