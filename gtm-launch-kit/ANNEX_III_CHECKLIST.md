# EU CRA Annex III & Annex IV Quick-Reference Checklist

Use this 1-page printable checklist during product discovery or customer demos (aligned with Regulation (EU) 2024/2847).

## Step 1 — In-Scope Check
- [ ] Hardware or software with digital elements placed on the EU market?
- [ ] Commercial / monetized (if free & open-source non-commercial → verify Art. 24 OSS steward rules)?
- [ ] Non-EU manufacturer → designate EU Authorised Representative (Art. 15)?
- [ ] Legacy product already on EU market → **Article 14 reporting ALREADY active since Sept 11, 2026**?

## Step 2 — Risk Tier (Art. 32)
- **Default (Art. 32(1)):** Not listed in Annex III or IV → **Module A self-assessment**.
- **Annex III Class I (19 categories):** e.g., password managers, browsers, VPNs, IAM/PAM, boot managers, smart home locks/cameras, wearables (non-medical), connected interactive toys → **Module A *only if* harmonized standards applied in full**, else Notified Body.
- **Annex III Class II (4 categories):** server/desktop/mobile OS, hypervisors/container runtimes, commercial PKI/CA issuers, industrial firewalls/IDS/IPS → **Mandatory Notified Body**.
- **Annex IV Critical (3 categories):** HSMs/TPMs/security boxes, smart meter gateways, smartcards/secure elements → **EUCC certification scheme / Notified Body**.

## Step 3 — Mandatory Artifacts Before Dec 11, 2027
- [ ] CycloneDX ≥ 1.6 or SPDX ≥ 3.0.1 SBOM with `purl`/`CPE`, licenses, suppliers, transitive graph, SHA-512 (BSI TR-03183-2 v2.1.0)
- [ ] `/.well-known/security.txt` (RFC 9116) & `SECURITY.md` CVD policy (Annex I, Part II(5))
- [ ] `/.well-known/csaf/provider-metadata.json` + CSAF 2.0 / OpenVEX workflow (Annex I, Part II(4))
- [ ] Signed update mechanism & Annex I security test reports / SARIF logs (Annex I, Part II(3) & (7))
- [ ] Disclosed support period ≥ 5 years (or justified shorter lifetime, Art. 13(8)) ending YYYY-MM
- [ ] Annex VII Technical Documentation File (retained ≥ 10 years or support period)
- [ ] Annex V EU Declaration of Conformity + CE mark
- [ ] ENISA SRP EU Login + MFA Assigned Representative verified on `portal.cra-srp.enisa.europa.eu`
