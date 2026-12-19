# Reddit Launch Drafts (Zero-Spam, Value-First)

## r/netsec & r/devops
**Title:** Built a local-first EU Cyber Resilience Act (CRA) workbench: BSI TR-03183-2 SBOM auditor, Art. 14 ENISA SRP war-room, CSAF 2.0 / OpenVEX emitter, and zero-dep SARIF CLI

**Body:**
Sharing an MIT-licensed engineering tool we built after dealing with EU CRA Article 14 requirements (live since Sept 11, 2026) and BSI TR-03183-2 v2.1.0 SBOM checks.

Because nobody wants to upload firmware configs or embargoed 24h incident drafts to an external SaaS, everything runs locally in the browser or via a single 79 kB zero-dep Node CLI (`cli/crafence.mjs`).

- Supports CycloneDX 1.4–1.7, SPDX 2.3/3.0.1 JSON, `package-lock.json`, `Cargo.lock`, `go.sum`, `requirements.txt`, `pom.xml`
- Exports OASIS CSAF 2.0, OpenVEX v0.2.0, CycloneDX 1.6 VEX, SARIF 2.1.0, `security.txt`, `SECURITY.md`, and printable Annex V EU DoC
- Live workbench: https://crafence.pages.dev (GitHub Pages mirror: https://davis1233798.github.io/crafence/)
- Source: https://github.com/Davis1233798/crafence

Feedback welcome on additional Annex I scanner rules for embedded Linux / RTOS / Zephyr / FreeRTOS configs.

## r/embedded
**Title:** Free local-first EU CRA Annex I & SBOM checker for firmware/IoT teams (zero cloud upload)

**Body:**
If you ship connected hardware into Europe, Article 14 24h/72h reporting is already active and full Annex I / CE marking hits Dec 11, 2027. We put together a local browser workbench + CI scanner specifically targeting OT/IoT pitfalls (`verify=False`, unsigned OTA flags, `PermitRootLogin yes`, missing `security.txt`, Art. 13(8) 5-year support disclosures, and Annex III Class I/II hardware categories). No signup or upload required: https://crafence.pages.dev.
