import { useMemo, useState } from "react";
import {
  ArrowRight,
  Clock,
  FileCheck2,
  FileCode2,
  Lock,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { CRA_DATES, CRA_PENALTIES, daysBetweenUtc } from "../engine";
import { Badge, Card, CopyButton, MetricTile, SectionHeader } from "./ui";

interface LandingViewProps {
  onNavigate: (tab: "workbench" | "srp" | "research" | "pricing", subTab?: string) => void;
}

export function LandingView({ onNavigate }: LandingViewProps) {
  const [productCount, setProductCount] = useState(3);
  const daysLeft = useMemo(
    () => daysBetweenUtc(new Date().toISOString(), CRA_DATES.fullCompliance),
    []
  );

  const manualLow = productCount * 18400;
  const manualHigh = productCount * 78000;
  const crafenceCost = productCount <= 5 ? 490 : 1990;
  const cliSnippet = `node ./cli/crafence.mjs audit ./firmware --format sarif`;

  return (
    <div className="space-y-16 pb-12">
      {/* Hero */}
      <section className="relative overflow-hidden rounded-2xl border border-slate-200 bg-white bg-blueprint px-6 py-12 sm:px-10 sm:py-16">
        <div className="grid items-center gap-10 lg:grid-cols-12">
          <div className="lg:col-span-7">
            <div className="mb-4 flex flex-wrap items-center gap-2">
              <Badge tone="red">
                <span className="h-1.5 w-1.5 rounded-full bg-red-600 animate-pulse" />
                ART. 14 ENISA SRP LIVE SINCE SEPT 11, 2026
              </Badge>
              <Badge tone="blue">FULL CRA: {daysLeft} DAYS LEFT</Badge>
            </div>
            <h1 className="text-4xl font-extrabold tracking-tight text-[#0B1F3A] sm:text-5xl lg:leading-[1.08]">
              Ship EU Cyber Resilience Act evidence before the{" "}
              <span className="text-[#1D4ED8]">24-hour clock</span> runs out.
            </h1>
            <p className="mt-5 max-w-2xl text-base leading-relaxed text-slate-600 sm:text-lg">
              Local-first engineering workbench for <strong>Regulation (EU) 2024/2847</strong>. Audit SBOMs against{" "}
              <strong>BSI TR-03183-2 v2.1.0</strong>, run your <strong>Article 14 ENISA SRP</strong> war-room, emit{" "}
              <strong>CSAF 2.0 &amp; OpenVEX</strong>, scan firmware/repos to <strong>SARIF</strong>, and export{" "}
              <strong>Annex VII</strong> technical files — with <strong>zero cloud uploads</strong>.
            </p>
            <div className="mt-7 flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                onClick={() => onNavigate("workbench")}
                className="inline-flex items-center gap-2 rounded-xl bg-[#0B1F3A] px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-[#16345E] cursor-pointer whitespace-nowrap"
              >
                Launch Workbench Free
                <ArrowRight className="h-4 w-4" />
              </button>
              <button
                type="button"
                onClick={() => onNavigate("srp")}
                className="inline-flex items-center gap-2 rounded-xl border border-amber-300 bg-amber-50 px-4 py-2.5 text-sm font-semibold text-amber-900 transition hover:bg-amber-100 cursor-pointer whitespace-nowrap"
              >
                <ShieldAlert className="h-4 w-4" />
                Open SRP War-Room
              </button>
              <button
                type="button"
                onClick={() => onNavigate("pricing")}
                className="inline-flex items-center gap-1.5 px-2.5 py-2.5 text-sm font-semibold text-[#1D4ED8] hover:underline cursor-pointer whitespace-nowrap"
              >
                Pricing ($0–$4,900)
              </button>
            </div>
            <div className="mt-6 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs font-medium text-slate-500">
              <span className="inline-flex items-center gap-1.5">
                <Lock className="h-3.5 w-3.5 text-emerald-700" />
                100% browser &amp; CLI local processing
              </span>
              <span className="inline-flex items-center gap-1.5">
                <FileCode2 className="h-3.5 w-3.5 text-[#1D4ED8]" />
                Zero-dep Node CLI &amp; GitHub Action
              </span>
              <span className="inline-flex items-center gap-1.5">
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-700" />
                CycloneDX 1.6 · SPDX 3.0.1 · CSAF 2.0 · OpenVEX
              </span>
            </div>
          </div>

          {/* Right: Live Statutory Dossier Preview Card */}
          <div className="lg:col-span-5">
            <div className="overflow-hidden rounded-2xl border border-slate-300 bg-[#0B1F3A] text-white shadow-xl">
              <div className="flex items-center justify-between border-b border-slate-700 bg-[#0E2646] px-4 py-2.5">
                <span className="font-mono text-xs text-slate-300">crafence audit ./gateway-v3.4.2</span>
                <Badge tone="amber" className="!bg-amber-400/20 !text-amber-200 !border-amber-400/40">
                  LIVE DEMO OUTPUT
                </Badge>
              </div>
              <div className="space-y-4 p-5 font-mono text-xs leading-relaxed">
                <div className="grid grid-cols-3 gap-2 text-center">
                  <div className="rounded-lg border border-slate-700 bg-slate-900/60 p-2.5">
                    <div className="text-[10px] text-slate-400">BSI SBOM</div>
                    <div className="mt-0.5 text-lg font-bold text-emerald-400">100/100</div>
                  </div>
                  <div className="rounded-lg border border-slate-700 bg-slate-900/60 p-2.5">
                    <div className="text-[10px] text-slate-400">ANNEX I</div>
                    <div className="mt-0.5 text-lg font-bold text-amber-400">Grade F</div>
                  </div>
                  <div className="rounded-lg border border-slate-700 bg-slate-900/60 p-2.5">
                    <div className="text-[10px] text-slate-400">SRP CLOCK</div>
                    <div className="mt-0.5 text-lg font-bold text-blue-300">24h/72h</div>
                  </div>
                </div>
                <div className="space-y-1.5 text-[11px]">
                  <div className="text-red-300">[CRITICAL] CRA-TLS-01 ota_updater.py:5 · verify=False</div>
                  <div className="text-red-300">[CRITICAL] CRA-UPD-01 ota_updater.py:7 · verify_signature = False</div>
                  <div className="text-amber-300">[HIGH]     CRA-AUTH-01 sshd_config:2 · PermitRootLogin yes</div>
                  <div className="text-amber-300">[HIGH]     CRA-CVD-01  .well-known/security.txt · missing</div>
                  <div className="text-emerald-300">[PASS]     BSI-HASH-01 4/4 components carry SHA-512</div>
                  <div className="text-blue-200">[EMIT]     CSAF 2.0 + OpenVEX v0.2.0 + Annex V DoC ready</div>
                </div>
                <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-700 bg-[#0E2646] px-3 py-2 text-[11px]">
                  <span className="break-all text-slate-200 leading-snug">{cliSnippet}</span>
                  <CopyButton
                    text={cliSnippet}
                    className="shrink-0 !border-slate-600 !bg-slate-800 !text-slate-100 !py-1"
                  />
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Key Metrics */}
      <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Covered EU Market"
          value="€1,485B"
          sub="EC Impact Assessment SWD(2022) 282"
          tone="navy"
        />
        <MetricTile
          label="Art. 14 SRP Status"
          value="ACTIVE"
          sub="Live since Sept 11, 2026 (incl. legacy)"
          tone="red"
        />
        <MetricTile
          label="Full CRA Deadline"
          value={`${daysLeft}d`}
          sub="Dec 11, 2027 · Annex I, VII & CE"
          tone="blue"
        />
        <MetricTile
          label="Tier 1 Max Fine"
          value="€15M"
          sub="Or 2.5% global annual turnover (Art. 64)"
          tone="amber"
        />
      </section>

      {/* Statutory Timeline */}
      <section className="space-y-6">
        <SectionHeader
          eyebrow="Enforcement Timeline"
          title="Why engineering teams are shipping CRA evidence now"
          subtitle="Even products shipped years ago fall under Article 14 reporting today. Full Annex I, SBOM, and CE marking hit in December 2027."
        />
        <div className="grid gap-4 md:grid-cols-4">
          {[
            { date: "Dec 10, 2024", title: "Entered into Force", desc: "Regulation (EU) 2024/2847 published and started 36-month transition clock.", tone: "slate" as const, status: "COMPLETE" },
            { date: "Jun 11, 2026", title: "Notified Bodies Open", desc: "Chapter IV rules active for designating conformity assessment bodies.", tone: "emerald" as const, status: "ACTIVE" },
            { date: "Sep 11, 2026", title: "Art. 14 Reporting Live", desc: "24h / 72h / 14d ENISA SRP reporting mandatory — including legacy products.", tone: "red" as const, status: "ENFORCED NOW" },
            { date: "Dec 11, 2027", title: "Full Compliance & CE", desc: "Annex I, SBOM, Annex VII technical files, Annex V DoC, and OSS steward duties.", tone: "blue" as const, status: `${daysLeft} DAYS LEFT` },
          ].map((m) => (
            <Card key={m.date} className="p-5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-slate-500">{m.date}</span>
                <Badge tone={m.tone}>{m.status}</Badge>
              </div>
              <h3 className="mt-3 text-base font-bold text-[#0B1F3A]">{m.title}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-slate-600">{m.desc}</p>
            </Card>
          ))}
        </div>
      </section>

      {/* 6 Pillars */}
      <section className="space-y-6">
        <SectionHeader
          eyebrow="Engineering Architecture"
          title="Everything needed for Annex I, Annex VII, and Article 14 — zero uploads"
          subtitle="Sensitive SBOMs, firmware code, and embargoed 24-hour vulnerability advisories stay strictly inside your browser or CI runner."
        />
        <div className="grid gap-5 md:grid-cols-2 lg:grid-cols-3">
          {[
            {
              icon: ShieldCheck,
              title: "BSI TR-03183-2 SBOM Auditor",
              desc: "Parse CycloneDX 1.4–1.7, SPDX 2.3/3.0.1, package-lock.json, Cargo.lock, go.sum, pip, and pom.xml. Check SHA-512, purl/CPE, recursive graphs, and upgrade to CycloneDX 1.6 JSON.",
              action: () => onNavigate("workbench", "sbom"),
              cta: "Audit an SBOM",
            },
            {
              icon: Clock,
              title: "Article 14 ENISA SRP War-Room",
              desc: "ENISA's SRP has no universal API at launch. Track live 24h / 72h / 14d UTC clocks, compute CVSS v3.1, check Art. 16 delay flags, and generate copy-ready SRP field sheets.",
              action: () => onNavigate("srp"),
              cta: "Open War-Room",
            },
            {
              icon: FileCode2,
              title: "CSAF 2.0 & OpenVEX v0.2.0 Emitter",
              desc: "Emit schema-aligned OASIS CSAF 2.0 advisories, OpenVEX v0.2.0 statements, CycloneDX 1.6 VEX, RFC 9116 security.txt, and provider-metadata.json with one click.",
              action: () => onNavigate("srp"),
              cta: "Generate Advisories",
            },
            {
              icon: ScanSearch,
              title: "Annex I Code & Firmware Scanner",
              desc: "21 static rules checking hardcoded defaults, disabled TLS verification, unsigned OTA updates, weak crypto, root containers, debug flags, and missing CVD/SBOM artifacts. Exports SARIF v2.1.0.",
              action: () => onNavigate("workbench", "scanner"),
              cta: "Run Repo Scan",
            },
            {
              icon: ShieldAlert,
              title: "Risk Classifier & Art. 13(8) Clock",
              desc: "Deterministic decision tree spanning all 19 Annex III Class I, 4 Class II, and 3 Annex IV Critical categories, OSS steward exemptions, non-EU Auth Rep checks, and 5-year support period flags.",
              action: () => onNavigate("workbench", "classifier"),
              cta: "Classify Product",
            },
            {
              icon: FileCheck2,
              title: "Annex VII & Annex V DoC Builder",
              desc: "Auto-populate all 21 Annex I requirements from your SBOM and scan results. Export Markdown technical files and printable EU Declaration of Conformity HTML/PDF drafts.",
              action: () => onNavigate("workbench", "dossier"),
              cta: "Build Technical File",
            },
          ].map((f) => (
            <Card key={f.title} className="flex flex-col p-5 transition hover:border-[#1D4ED8]/40">
              <div className="mb-3 inline-flex h-10 w-10 items-center justify-center rounded-lg bg-blue-50 text-[#1D4ED8]">
                <f.icon className="h-5 w-5" />
              </div>
              <h3 className="text-base font-bold text-[#0B1F3A]">{f.title}</h3>
              <p className="mt-2 flex-1 text-sm leading-relaxed text-slate-600">{f.desc}</p>
              <button
                type="button"
                onClick={f.action}
                className="mt-4 inline-flex items-center gap-1 text-xs font-semibold text-[#1D4ED8] hover:underline cursor-pointer"
              >
                {f.cta}
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </Card>
          ))}
        </div>
      </section>

      {/* ROI Calculator + Penalties */}
      <section className="grid gap-6 lg:grid-cols-12">
        <Card className="p-6 lg:col-span-7">
          <div className="text-[11px] font-bold uppercase tracking-[0.14em] text-[#1D4ED8]">ROI Estimator</div>
          <h3 className="mt-1 text-xl font-bold text-[#0B1F3A]">Compare manual CRA prep vs. local-first automation</h3>
          <p className="mt-1 text-sm text-slate-600">
            Based on EC SWD(2022) 282 baseline self-assessment (€18,400/product) and SME end-to-end compliance models (up to €78,000–€96,000/product).
          </p>
          <div className="mt-5">
            <label htmlFor="product-slider" className="flex items-center justify-between text-xs font-semibold text-slate-700">
              <span>Digital product lines placed on EU market</span>
              <span className="font-mono text-sm text-[#1D4ED8]">{productCount} product{productCount > 1 ? "s" : ""}</span>
            </label>
            <input
              id="product-slider"
              type="range"
              min={1}
              max={20}
              value={productCount}
              onChange={(e) => setProductCount(Number(e.target.value))}
              className="mt-2 w-full accent-[#1D4ED8]"
            />
          </div>
          <div className="mt-5 grid gap-3 sm:grid-cols-3">
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5">
              <div className="text-[11px] font-medium text-slate-500">EC Baseline Manual</div>
              <div className="mt-1 font-mono text-lg font-bold text-[#0B1F3A]">€{manualLow.toLocaleString()}</div>
            </div>
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5">
              <div className="text-[11px] font-medium text-slate-500">Full SME Manual Range</div>
              <div className="mt-1 font-mono text-lg font-bold text-[#0B1F3A]">€{manualHigh.toLocaleString()}</div>
            </div>
            <div className="rounded-lg border border-emerald-200 bg-emerald-50 p-3.5">
              <div className="text-[11px] font-medium text-emerald-800">CRAFence Tooling / yr</div>
              <div className="mt-1 font-mono text-lg font-bold text-emerald-800">${crafenceCost.toLocaleString()}</div>
            </div>
          </div>
          <p className="mt-3 text-[11px] text-slate-500">
            Note: Software automates documentation, scanning, SBOM validation, and advisory generation; it does not replace engineering remediation or mandatory Notified Body fees for Annex III Class II / Annex IV products.
          </p>
        </Card>

        <Card className="p-6 lg:col-span-5">
          <div className="text-[11px] font-bold uppercase tracking-[0.14em] text-red-700">Article 64 Penalties</div>
          <h3 className="mt-1 text-xl font-bold text-[#0B1F3A]">Maximum administrative fines</h3>
          <div className="mt-4 space-y-3">
            {CRA_PENALTIES.map((p) => (
              <div key={p.tier} className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-bold text-[#0B1F3A]">
                    {p.tier} · <span className="font-mono text-slate-500">{p.article}</span>
                  </span>
                  <span className="font-mono text-xs font-bold text-red-700">
                    {p.maxFixed} / {p.maxTurnoverPct}
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-600">{p.scope}</p>
              </div>
            ))}
          </div>
        </Card>
      </section>

      {/* CLI Callout */}
      <section className="rounded-2xl border border-[#0B1F3A] bg-[#0B1F3A] p-6 text-white sm:p-8">
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
          <div className="max-w-xl">
            <div className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-widest text-blue-300">
              <Terminal className="h-4 w-4" />
              CI/CD Gate &amp; Zero-Dep CLI
            </div>
            <h3 className="mt-2 text-2xl font-bold">Block non-compliant firmware PRs before release</h3>
            <p className="mt-2 text-sm text-slate-300">
              Runs on Node 20+ with zero runtime dependencies. Emit SARIF v2.1.0 directly into GitHub Code Scanning, audit CycloneDX/lockfiles against BSI TR-03183-2, and generate RFC 9116 security.txt.
            </p>
          </div>
          <div className="w-full max-w-lg rounded-xl border border-slate-700 bg-slate-950/60 p-4 font-mono text-xs text-emerald-300">
            <div>$ node ./cli/crafence.mjs audit ./firmware --sbom ./sbom.cdx.json</div>
            <div className="mt-1 text-slate-400"># Export GitHub Code Scanning SARIF:</div>
            <div className="text-blue-200">$ node ./cli/crafence.mjs audit . --format sarif --output crafence.sarif</div>
            <div className="mt-1 text-slate-400"># Generate Art. 14 CSAF 2.0 + OpenVEX:</div>
            <div className="text-amber-200">$ node ./cli/crafence.mjs srp incident.json --format csaf</div>
          </div>
        </div>
      </section>
    </div>
  );
}
