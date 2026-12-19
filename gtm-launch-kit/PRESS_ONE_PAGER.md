# CRAFence — Product & Media One-Pager

**Headline:** Local-First EU Cyber Resilience Act (Regulation (EU) 2024/2847) Engineering Workbench

**The Problem:**
- **€1,485B** EU market of digital products is subject to the Cyber Resilience Act (EC SWD(2022) 282).
- **Article 14 reporting** via ENISA's Single Reporting Platform (24h / 72h / 14d) went live **September 11, 2026** — covering both new and legacy deployed products.
- **Full Annex I, SBOM, Annex VII technical documentation, and CE marking** become mandatory **December 11, 2027**.
- **Fines:** Up to **€15M or 2.5% of global annual turnover** (Art. 64).
- Existing compliance SaaS platforms cost €6,000–€36,000+/yr (or €18,400–€96,000/product manually) and demand cloud uploads of sensitive SBOMs and unpublished vulnerability reports.

**The Solution:**
CRAFence runs **100% locally** inside the browser and as a zero-dependency Node CLI / GitHub Action:
- **Classifier:** All 26 Annex III / IV categories, Art. 24 OSS steward rules, Art. 15 non-EU Auth Rep checks, Art. 13(8) 5-year support clock.
- **SBOM Engine:** BSI TR-03183-2 v2.1.0 validation + CycloneDX 1.6 upgrade across 7 formats/ecosystems.
- **ENISA SRP War-Room:** Live 24h / 72h / 14d UTC countdowns, CVSS v3.1 calculator, multi-incident history, copy-ready SRP field sheets.
- **Machine-Readable Exports:** OASIS CSAF 2.0, OpenVEX v0.2.0, CycloneDX 1.6 VEX, SARIF v2.1.0, RFC 9116 `security.txt`, `SECURITY.md`, provider metadata, complete `.json` compliance bundle.
- **Legal Dossier Templates:** Annex VII readiness file & printable Annex V EU Declaration of Conformity (HTML/PDF).

**Pricing:**
- **Community:** \$0 (free forever, MIT core + CLI + Action)
- **Pro:** \$49/mo or \$490/yr (up to 5 products)
- **Team:** \$199/mo or \$1,990/yr (unlimited products + CI Ed25519 keys)
- **Air-Gapped Perpetual:** \$4,900 one-time org license (self-hosted, zero phone-home)

**Links:**
- Repository: https://github.com/Davis1233798/crafence
- Live App: https://crafence.pages.dev | https://davis1233798.github.io/crafence/
- API: https://crafence-api.davis1233798.workers.dev/api/health
