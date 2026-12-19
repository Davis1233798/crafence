# LinkedIn Launch Threads & Posts (Founder-Led)

## Post 1 — Launch Announcement (Technical / Product Security Audience)
Most companies shipping connected hardware or software into the EU still treat the Cyber Resilience Act (Regulation (EU) 2024/2847) as a "December 2027 problem."

It isn't.

Article 14 vulnerability & severe incident reporting through ENISA's Single Reporting Platform went live on **September 11, 2026** — including for legacy products already in the field.

The uncomfortable part? Most CRA platforms want you to upload SBOMs, firmware configs, and embargoed 24-hour exploit details to a third-party SaaS.

We built **CRAFence** to run 100% locally in your browser and as a zero-dependency Node CLI:
→ BSI TR-03183-2 v2.1.0 SBOM auditor & CycloneDX 1.6 converter (supports CDX 1.4–1.7, SPDX 2.3/3.0.1, npm, Cargo, Go, pip, Maven)
→ Live Article 14 ENISA SRP 24h / 72h / 14d war-room + FIRST CVSS v3.1 calculator
→ One-click OASIS CSAF 2.0, OpenVEX v0.2.0, CycloneDX 1.6 VEX, RFC 9116 `security.txt`, and `SECURITY.md`
→ 21-rule Annex I static scanner exporting SARIF v2.1.0 for GitHub Code Scanning
→ Annex VII technical file + printable Annex V EU Declaration of Conformity

Free to use, zero signup, zero uploads:
- App: https://crafence.pages.dev (mirror: https://davis1233798.github.io/crafence/)
- Repo (MIT core + CLI + GH Action): https://github.com/Davis1233798/crafence

#CyberResilienceAct #ENISA #SBOM #CycloneDX #CSAF #ProductSecurity #IoT #DevSecOps

## Post 2 — DACH / BSI TR-03183-2 Technical Deep-Dive
Why does a CycloneDX 1.5 SBOM pass basic checks yet fail **BSI TR-03183-2 v2.1.0**?

Four concrete gaps we see repeatedly:
1. Schema version below CycloneDX 1.6 / SPDX 3.0.1
2. Flat top-level list without recursive transitive dependency edges
3. Missing SHA-512 digests for deployable components
4. Live CVE findings embedded directly inside the static SBOM instead of decoupled into OpenVEX / CSAF 2.0

Drop any SBOM or lockfile (`package-lock.json`, `Cargo.lock`, `go.sum`, `requirements.txt`) into CRAFence locally and see your exact BSI score in under a second — nothing leaves your laptop.
