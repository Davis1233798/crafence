# Cold Outbound Templates (GDPR-Mindful B2B)

## Email 1 — IoT / Industrial Firmware OEM (Germany / EU)
**Subject:** Article 14 ENISA SRP & BSI TR-03183-2 prep for {{ProductName}}

Hi {{FirstName}},

Quick engineering note — since Article 14 ENISA SRP reporting went live on Sept 11, 2026 (including legacy products), several embedded teams told us their biggest bottleneck isn't policy PDFs — it's auditing transitive SBOMs for SHA-512/purl gaps and preparing 24h/72h SRP + CSAF 2.0 advisories without uploading embargoed details to a SaaS.

We built **CRAFence**, a local-first EU CRA workbench (runs 100% in-browser or as a zero-dep CI CLI):
- Live demo (no signup, zero upload): https://davis1233798.github.io/crafence/
- Checks CycloneDX/SPDX/lockfiles against BSI TR-03183-2 v2.1.0
- Emits ENISA SRP field sheets, OASIS CSAF 2.0, OpenVEX v0.2.0, SARIF, and Annex VII / Annex V drafts

Happy to send our 1-page Annex III & Art. 14 technical checklist or run a 15-minute walkthrough if helpful. If this isn't on your roadmap, just reply "skip" and I won't follow up.

Best,
{{YourName}}

## Email 2 — Non-EU Hardware / Desktop Software Vendor Selling into EU
**Subject:** CRA Dec 2027 technical file + Art. 15 Auth Rep check for {{Company}}

Hi {{FirstName}},

Does {{Company}} ship {{ProductName}} to EU customers? If so, Article 14 vulnerability reporting is already in scope and Annex I / CE marking hits Dec 11, 2027 (with Art. 15 EU Authorised Representative disclosure required for non-EU vendors).

CRAFence gives engineering teams a free local-first classifier, BSI TR-03183-2 SBOM auditor, and printable Annex V EU Declaration of Conformity template — no data leaves your laptop: https://davis1233798.github.io/crafence/.

For teams wanting multi-product dossiers, CI Ed25519 offline licenses, or air-gapped self-hosting, plans run $490/yr to $4,900 perpetual (vs €18k–€96k manual consulting baselines). Open to a quick look?

Best,
{{YourName}}
