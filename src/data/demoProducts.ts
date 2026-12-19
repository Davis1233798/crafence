import type { ProductProfile, ScannableFile, SrpIncident } from "../engine/types";

export const DEMO_SBOM_CDX_16 = JSON.stringify(
  {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: "urn:uuid:7c3f09b2-61a4-4f42-b1a1-95c8c2a01024",
    version: 1,
    metadata: {
      timestamp: "2026-12-10T09:15:00Z",
      tools: {
        components: [
          { type: "application", author: "NordicEdge GmbH", name: "edge-sbom-gen", version: "2.4.1" },
        ],
      },
      authors: [{ name: "NordicEdge GmbH Product Security", email: "psirt@nordicedge.example" }],
      component: {
        type: "device",
        "bom-ref": "pkg:generic/nordicedge/gw-420@3.4.2",
        name: "NordicEdge GW-420 Industrial Gateway",
        version: "3.4.2",
        supplier: { name: "NordicEdge GmbH" },
      },
    },
    components: [
      {
        type: "library",
        "bom-ref": "pkg:cargo/rustls@0.23.20",
        name: "rustls",
        version: "0.23.20",
        supplier: { name: "Rustls Project" },
        purl: "pkg:cargo/rustls@0.23.20",
        licenses: [{ expression: "Apache-2.0 OR MIT" }],
        hashes: [
          {
            alg: "SHA-512",
            content: "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
          },
        ],
      },
      {
        type: "library",
        "bom-ref": "pkg:cargo/ed25519-dalek@2.1.1",
        name: "ed25519-dalek",
        version: "2.1.1",
        supplier: { name: "dalek-cryptography" },
        purl: "pkg:cargo/ed25519-dalek@2.1.1",
        licenses: [{ expression: "BSD-3-Clause" }],
        hashes: [
          {
            alg: "SHA-512",
            content: "b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86",
          },
        ],
      },
      {
        type: "library",
        "bom-ref": "pkg:cargo/tokio@1.42.0",
        name: "tokio",
        version: "1.42.0",
        supplier: { name: "Tokio Contributors" },
        purl: "pkg:cargo/tokio@1.42.0",
        licenses: [{ expression: "MIT" }],
        hashes: [
          {
            alg: "SHA-512",
            content: "ee26b0dd4af7e749aa1a8ee3c10ae9923f618980772e473f8819a5d4940e0db27ac185f8a0e1d5f84f88bc887fd67b143732c304cc5fa9ad8e6f57f50028a8ff",
          },
        ],
      },
      {
        type: "library",
        "bom-ref": "pkg:cargo/ring@0.17.8",
        name: "ring",
        version: "0.17.8",
        supplier: { name: "Brian Smith" },
        purl: "pkg:cargo/ring@0.17.8",
        licenses: [{ expression: "ISC" }],
        hashes: [
          {
            alg: "SHA-512",
            content: "3c9909afec25354d551dae21590bb26e38d53f2173b8d3dc3eee4c047e7ab1c1eb8b85103e3be7ba613b31bb5c9c36214dc9f14a42fd7a2fdb84856bca5c44c2",
          },
        ],
      },
    ],
    dependencies: [
      {
        ref: "pkg:generic/nordicedge/gw-420@3.4.2",
        dependsOn: ["pkg:cargo/rustls@0.23.20", "pkg:cargo/ed25519-dalek@2.1.1", "pkg:cargo/tokio@1.42.0"],
      },
      {
        ref: "pkg:cargo/rustls@0.23.20",
        dependsOn: ["pkg:cargo/ring@0.17.8"],
      },
      { ref: "pkg:cargo/ed25519-dalek@2.1.1", dependsOn: [] },
      { ref: "pkg:cargo/tokio@1.42.0", dependsOn: [] },
      { ref: "pkg:cargo/ring@0.17.8", dependsOn: [] },
    ],
  },
  null,
  2
);

export const DEMO_SBOM_CDX_15_GAPS = JSON.stringify(
  {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    components: [
      {
        type: "library",
        name: "openssl",
        version: "3.0.13",
        purl: "pkg:generic/openssl@3.0.13",
        hashes: [{ alg: "SHA-256", content: "88525753f79d3bec27d2fa7c66aa0b92b3be9417af3e8b96a1c82b621c5f9b4a" }],
      },
      {
        type: "library",
        name: "busybox",
        version: "1.36.1",
      },
      {
        type: "library",
        name: "mosquitto",
        version: "2.0.18",
        licenses: [{ license: { id: "EPL-2.0" } }],
      },
    ],
    vulnerabilities: [
      {
        id: "CVE-2024-5535",
        description: "Embedded live CVE inside static SBOM (should be decoupled into VEX/CSAF).",
      },
    ],
  },
  null,
  2
);

export const DEMO_PACKAGE_LOCK = JSON.stringify(
  {
    name: "vaultkey-desktop",
    version: "2.8.0",
    lockfileVersion: 3,
    packages: {
      "": {
        name: "vaultkey-desktop",
        version: "2.8.0",
        dependencies: {
          "argon2": "0.41.1",
          "react": "19.1.0",
        },
      },
      "node_modules/argon2": {
        version: "0.41.1",
        license: "MIT",
        integrity: "sha512-x9k8ExampleDigestValueForDemoOnly====",
        dependencies: { "node-gyp-build": "4.8.4" },
      },
      "node_modules/node-gyp-build": {
        version: "4.8.4",
        license: "MIT",
        integrity: "sha512-y2m1ExampleDigestValueForDemoOnly====",
      },
      "node_modules/react": {
        version: "19.1.0",
        license: "MIT",
        integrity: "sha512-z1p9ExampleDigestValueForDemoOnly====",
      },
    },
  },
  null,
  2
);

export const DEMO_SPDX_301 = JSON.stringify(
  {
    "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
    "@graph": [
      {
        type: "CreationInfo",
        created: "2026-12-15T10:00:00Z",
        createdBy: ["NordicEdge GmbH"],
        createdUsing: ["crafence-spdx-sample/1.0"],
      },
      {
        type: "software_Package",
        spdxId: "urn:spdx:pkg:rustls-0.23.20",
        name: "rustls",
        packageVersion: "0.23.20",
        packageUrl: "pkg:cargo/rustls@0.23.20",
        suppliedBy: "Rustls Project",
        declaredLicense: "Apache-2.0 OR MIT",
        verifiedUsing: [
          {
            algorithm: "sha512",
            hashValue: "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
          },
        ],
      },
      {
        type: "software_Package",
        spdxId: "urn:spdx:pkg:ring-0.17.8",
        name: "ring",
        packageVersion: "0.17.8",
        packageUrl: "pkg:cargo/ring@0.17.8",
        suppliedBy: "Brian Smith",
        declaredLicense: "ISC",
        verifiedUsing: [
          {
            algorithm: "sha512",
            hashValue: "3c9909afec25354d551dae21590bb26e38d53f2173b8d3dc3eee4c047e7ab1c1eb8b85103e3be7ba613b31bb5c9c36214dc9f14a42fd7a2fdb84856bca5c44c2",
          },
        ],
      },
      {
        type: "Relationship",
        from: "urn:spdx:pkg:rustls-0.23.20",
        to: ["urn:spdx:pkg:ring-0.17.8"],
      },
    ],
  },
  null,
  2
);

export const DEMO_CARGO_LOCK = `# Sample Rust Cargo.lock
[[package]]
name = "edge-daemon"
version = "3.4.2"
dependencies = [
  "rustls",
  "tokio",
]

[[package]]
name = "rustls"
version = "0.23.20"
checksum = "b2f8d9c47f9e1a32e149c136f3894b8c3b55f4c12a7e5c4a1b7a9d3f2e4c6b80"
dependencies = ["ring"]

[[package]]
name = "ring"
version = "0.17.8"
checksum = "91a4d3f2e4c6b80b2f8d9c47f9e1a32e149c136f3894b8c3b55f4c12a7e5c4a1"

[[package]]
name = "tokio"
version = "1.42.0"
checksum = "c12a7e5c4a1b7a9d3f2e4c6b80b2f8d9c47f9e1a32e149c136f3894b8c3b55f4aa"
`;

export const DEMO_GO_SUM = `golang.org/x/crypto v0.31.0 h1:ihby2vG9zSpN8M5qE5a+n8R2tD4t6H0vZ+example=
golang.org/x/net v0.33.0 h1:7vN8qE5a+n8R2tD4t6H0vZ+example2=
github.com/eclipse/paho.mqtt.golang v1.5.0 h1:pahoExampleDigest1234567890=
`;

export const DEMO_REQUIREMENTS_TXT = `# Embedded gateway helper dependencies
cryptography==44.0.0 --hash=sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789
requests==2.32.3
pyyaml==6.0.2
`;

export const DEMO_REPO_FILES: ScannableFile[] = [
  {
    path: "firmware/ota_updater.py",
    content: `import requests
import yaml

def fetch_firmware(url):
    # Legacy fallback left enabled
    resp = requests.get(url, verify=False, timeout=15)
    meta = yaml.load(resp.text)
    verify_signature = False
    return resp.content, meta
`,
  },
  {
    path: "config/sshd_config",
    content: `Port 22
PermitRootLogin yes
PasswordAuthentication yes
KexAlgorithms curve25519-sha256
`,
  },
  {
    path: "config/device.env",
    content: `DEVICE_MODEL=GW-420
ADMIN_PASSWORD="changeme"
TELEMETRY_ENDPOINT=http://telemetry.nordicedge-iot.example/v1/metrics
DEBUG=true
`,
  },
  {
    path: "deploy/Dockerfile",
    content: `FROM alpine:latest
USER root
COPY dist/gw-daemon /usr/local/bin/gw-daemon
RUN chmod 777 /etc/gw-config
CMD ["/usr/local/bin/gw-daemon"]
`,
  },
  {
    path: "config/nginx.conf",
    content: `server {
    listen 443 ssl;
    ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;
    access_log off;
    add_header Access-Control-Allow-Origin "*";
}
`,
  },
];

export const DEMO_PRODUCTS: ProductProfile[] = [
  {
    id: "prod-gw420",
    name: "NordicEdge GW-420 Industrial Gateway",
    type: "hardware_iot",
    version: "3.4.2",
    uniqueId: "NE-GW420-REV3-2026",
    intendedPurpose: "Industrial OT-to-cloud telemetry gateway supporting MQTT over TLS 1.3 and local Modbus TCP buffering across EU factory installations.",
    manufacturerName: "NordicEdge GmbH",
    manufacturerAddress: "Industriestraße 18, 80339 München, Germany",
    euAuthorizedRepName: "",
    euAuthorizedRepAddress: "",
    contactEmail: "psirt@nordicedge.example",
    securityTxtUrl: "https://nordicedge.example/.well-known/security.txt",
    csafBaseUrl: "https://nordicedge.example",
    role: "manufacturer_eu",
    placedOnEuMarket: true,
    isOpenSource: false,
    monetizedOrCommercial: true,
    isLegacyProduct: true,
    expectedLifetimeYears: 8,
    supportPeriodYears: 5,
    supportPeriodEndMonth: "2031-12",
    supportJustification: "Baseline 5-year CRA minimum committed per release; extended 8-year industrial LTS contracts offered separately. Expected active field lifetime is 8 years — verify alignment in Annex VII.",
    selectedCategoryId: null,
    appliesHarmonizedStandardsFull: false,
    appliedStandards: [
      "BSI TR-03183-2 v2.1.0 (SBOM technical guideline)",
      "IEC 62443-4-1 / 4-2 (Industrial product SDL & security)",
      "OASIS CSAF 2.0 (Security advisories & VEX)",
      "RFC 9116 (security.txt vulnerability contact)",
    ],
    notifiedBodyName: "",
    notifiedBodyNumber: "",
    certificateId: "",
    memberStates: ["DE", "AT", "NL", "FR", "IT", "PL"],
    signatoryName: "Dr. Hannah Bergmann",
    signatoryFunction: "VP Engineering & Product Security",
    placeOfIssue: "Munich, Germany",
    architectureSummary: "Dual-core ARM Cortex-A53 running hardened Linux RT, Rust telemetry daemon (rustls + ring), hardware TPM 2.0 key storage, and isolated OT/IT Ethernet interfaces.",
    updateMechanismSummary: "A/B rootfs atomic OTA updates signed with offline Ed25519 keys, delivered via mutual TLS 1.3 with automatic rollback on failed health checks.",
    cvdPolicySummary: "Public PGP-signed disclosure intake at psirt@nordicedge.example with 48h acknowledgement SLA, coordinated 90-day embargo policy, and CSAF 2.0 advisories.",
    productionValidationSummary: "CI pipeline executes cargo-audit, clippy, CRAFence Annex I static checks, and reproducible SHA-512 image signing before release.",
    evidenceStatuses: {
      "p1-9": "pass",
      "p1-13": "partial",
      "p2-2": "pass",
      "p2-3": "pass",
      "p2-6": "partial",
      "p2-8": "pass",
    },
    evidenceNotes: {
      "p1-13": "Factory zeroization wipes /data and TPM transient keys; eMMC TRIM verification report pending Q1.",
    },
  },
  {
    id: "prod-vaultkey",
    name: "VaultKey Desktop Password Manager",
    type: "software_desktop",
    version: "2.8.0",
    uniqueId: "VK-DESKTOP-280",
    intendedPurpose: "Cross-platform local-first encrypted password manager and passkey vault distributed to EU enterprise teams and consumers.",
    manufacturerName: "Helios Labs Inc.",
    manufacturerAddress: "548 Market St, San Francisco, CA 94104, USA",
    euAuthorizedRepName: "Helios EU Compliance B.V.",
    euAuthorizedRepAddress: "Herengracht 420, 1017 BZ Amsterdam, Netherlands",
    contactEmail: "security@helioslabs.example",
    securityTxtUrl: "https://helioslabs.example/.well-known/security.txt",
    csafBaseUrl: "https://helioslabs.example",
    role: "manufacturer_non_eu",
    placedOnEuMarket: true,
    isOpenSource: false,
    monetizedOrCommercial: true,
    isLegacyProduct: false,
    expectedLifetimeYears: 6,
    supportPeriodYears: 6,
    supportPeriodEndMonth: "2032-12",
    supportJustification: "Six-year security maintenance window aligned with enterprise licensing commitments and OS support horizons.",
    selectedCategoryId: "c1-3", // Annex III Class I #3 Password managers
    appliesHarmonizedStandardsFull: true,
    appliedStandards: [
      "EN 40000-1 (Horizontal CRA framework draft)",
      "BSI TR-03183-2 v2.1.0 (SBOM technical guideline)",
      "ISO/IEC 29147 (Vulnerability disclosure)",
      "ISO/IEC 30111 (Vulnerability handling processes)",
      "CycloneDX 1.6 / SPDX 3.0.1 (Machine-readable SBOM)",
    ],
    notifiedBodyName: "",
    notifiedBodyNumber: "",
    certificateId: "",
    memberStates: ["NL", "DE", "FR", "SE", "IE", "ES"],
    signatoryName: "Lukas Meyer",
    signatoryFunction: "Chief Information Security Officer",
    placeOfIssue: "Amsterdam, Netherlands",
    architectureSummary: "Rust core encryption engine (Argon2id + XChaCha20-Poly1305) inside signed Electron/Tauri shell with OS keychain integration and zero-knowledge sync.",
    updateMechanismSummary: "Automatic delta updates signed via Sigstore + hardware-backed Ed25519 keys with user opt-out toggle in Settings.",
    cvdPolicySummary: "Public SECURITY.md, HackerOne intake bridge, RFC 9116 security.txt, and quarterly external cryptography audits.",
    productionValidationSummary: "Deterministic builds, unit/fuzz tests across vault parser, automated SBOM emission per tag, and SARIF gating on main.",
    evidenceStatuses: {
      "p1-1": "pass",
      "p1-2": "pass",
      "p1-3": "pass",
      "p1-4": "pass",
      "p1-5": "pass",
      "p1-6": "pass",
      "p1-7": "pass",
      "p1-8": "pass",
      "p1-9": "not_applicable",
      "p1-10": "pass",
      "p1-11": "pass",
      "p1-12": "pass",
      "p1-13": "pass",
      "p2-2": "pass",
      "p2-3": "pass",
      "p2-4": "pass",
      "p2-5": "pass",
      "p2-6": "pass",
      "p2-7": "pass",
      "p2-8": "pass",
    },
    evidenceNotes: {},
  },
  {
    id: "prod-smartlock",
    name: "LockFrame Pro Smart Door Lock",
    type: "firmware_embedded",
    version: "1.9.4",
    uniqueId: "LF-PRO-LOCK-194",
    intendedPurpose: "Connected residential and hospitality smart door lock using BLE 5.3 and Thread with local PIN keypad and audit logging.",
    manufacturerName: "Bauer Access Systems AG",
    manufacturerAddress: "Bahnhofstrasse 42, 70173 Stuttgart, Germany",
    euAuthorizedRepName: "",
    euAuthorizedRepAddress: "",
    contactEmail: "security@bauer-access.example",
    securityTxtUrl: "",
    csafBaseUrl: "https://bauer-access.example",
    role: "manufacturer_eu",
    placedOnEuMarket: true,
    isOpenSource: false,
    monetizedOrCommercial: true,
    isLegacyProduct: true,
    expectedLifetimeYears: 10,
    supportPeriodYears: 3,
    supportPeriodEndMonth: "2029-12",
    supportJustification: "",
    selectedCategoryId: "c1-17", // Annex III Class I #17 Smart home security products
    appliesHarmonizedStandardsFull: false,
    appliedStandards: ["EN 303 645 (Consumer IoT baseline cybersecurity)"],
    notifiedBodyName: "",
    notifiedBodyNumber: "",
    certificateId: "",
    memberStates: ["DE", "CH", "AT", "FR"],
    signatoryName: "",
    signatoryFunction: "",
    placeOfIssue: "Stuttgart, Germany",
    architectureSummary: "nRF5340 MCU with TrustZone-M and external secure element; Thread border router companion app.",
    updateMechanismSummary: "Signed DFU over BLE.",
    cvdPolicySummary: "",
    productionValidationSummary: "",
    evidenceStatuses: {},
    evidenceNotes: {},
  },
];

export function createDemoIncident(): SrpIncident {
  const awareness = new Date(Date.now() - 6 * 3600 * 1000).toISOString();
  return {
    id: "NE-SA-2026-0042",
    eventType: "actively_exploited_vulnerability",
    awarenessTimestampUtc: awareness,
    patchAvailableTimestampUtc: "",
    notification72hSubmittedUtc: "",
    organizationName: "NordicEdge GmbH",
    assignedRepresentativeName: "Dr. Hannah Bergmann",
    assignedRepresentativeEmail: "psirt@nordicedge.example",
    euLoginMfaReady: true,
    mainEstablishmentCountry: "DE",
    affectedMemberStates: ["DE", "AT", "NL", "FR"],
    productName: "NordicEdge GW-420 Industrial Gateway",
    productVersion: "3.4.2",
    affectedPurl: "pkg:generic/nordicedge/gw-420@3.4.2",
    affectedCpe: "cpe:2.3:h:nordicedge:gw-420:3.4.2:*:*:*:*:*:*:*",
    cveId: "CVE-2026-48102",
    cvss: {
      AV: "N",
      AC: "L",
      PR: "N",
      UI: "N",
      S: "U",
      C: "H",
      I: "H",
      A: "L",
    },
    cweId: "CWE-295",
    summaryTitle: "Improper TLS Certificate Validation in GW-420 OTA Updater",
    exploitNature: "Unauthenticated network attacker on adjacent OT/IT segment can spoof OTA update manifest server when verify=False fallback is reached.",
    suspectedMaliciousAct: true,
    crossBorderImpact: true,
    impactDescription: "Potential integrity compromise of OTA firmware update channel affecting confidentiality and integrity of gateway configuration.",
    indicatorsOfCompromise: "DNS spoof targeting ota.nordicedge.example; unexpected HTTP 200 manifest with mismatched SHA-512.",
    mitigationOrPatch: "Hotfix v3.4.3 enforces strict rustls certificate pinning and detached Ed25519 signature verification. Interim mitigation: isolate OTA egress to static IP allowlist.",
    rootCauseAnalysis: "Legacy fallback HTTP client in firmware/ota_updater.py retained verify=False path.",
    patchArtifactSha512: "",
    requestArt16CvdDelay: false,
    art16DelayJustification: "",
    vexStatus: "affected",
    vexJustification: "inline_mitigations_already_exist",
    vexImpactStatement: "Unpatched deployments running v3.4.2 with fallback OTA enabled remain vulnerable until upgraded to v3.4.3.",
    tlpLevel: "AMBER",
    trackingStatus: "interim",
    advisoryVersion: "1",
  };
}
