import { ExternalLink } from "lucide-react";
import { CLASSIFICATION_CATEGORIES, CRA_PENALTIES } from "../engine";
import { BSI_CHECKLIST_REFERENCE, MARKET_BENCHMARKS, RESEARCH_SOURCES } from "../data/researchData";
import { Badge, Card, SectionHeader } from "./ui";

export function ResearchView() {
  const c1 = CLASSIFICATION_CATEGORIES.filter((c) => c.tier === "important_class_1");
  const c2 = CLASSIFICATION_CATEGORIES.filter((c) => c.tier === "important_class_2");
  const cr = CLASSIFICATION_CATEGORIES.filter((c) => c.tier === "critical");

  return (
    <div className="space-y-12 pb-12">
      <SectionHeader
        eyebrow="Verified Regulatory Reference"
        title="EU Cyber Resilience Act (2024/2847) Research Library"
        subtitle="All statutory thresholds, deadlines, schemas, and economic estimates implemented inside CRAFence trace directly to primary EU law and published technical standards."
      />

      {/* Primary Sources */}
      <section className="grid gap-4 md:grid-cols-2">
        {RESEARCH_SOURCES.map((src) => (
          <Card key={src.url} className="flex flex-col p-5">
            <div className="flex items-start justify-between gap-2">
              <Badge tone="blue">{src.category}</Badge>
              <a
                href={src.url}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 text-xs font-semibold text-[#1D4ED8] hover:underline"
              >
                Source
                <ExternalLink className="h-3 w-3" />
              </a>
            </div>
            <h3 className="mt-2.5 text-sm font-bold text-[#0B1F3A]">{src.title}</h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-600">{src.summary}</p>
          </Card>
        ))}
      </section>

      {/* BSI TR-03183-2 Matrix */}
      <section className="space-y-4">
        <SectionHeader
          eyebrow="Technical Guideline"
          title="BSI TR-03183-2 v2.1.0 SBOM Check Matrix"
          subtitle="Germany's BSI guideline goes beyond the CRA's top-level minimum to define verifiable, transitive SBOM hygiene."
        />
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="px-4 py-3 font-semibold">Rule ID</th>
                  <th className="px-4 py-3 font-semibold">Requirement</th>
                  <th className="px-4 py-3 font-semibold">CRA Link</th>
                  <th className="px-4 py-3 font-semibold">Rationale</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {BSI_CHECKLIST_REFERENCE.map((row) => (
                  <tr key={row.rule} className="hover:bg-slate-50/70">
                    <td className="px-4 py-3 font-mono font-semibold text-[#1D4ED8] whitespace-nowrap">{row.rule}</td>
                    <td className="px-4 py-3 font-medium text-[#0B1F3A]">{row.req}</td>
                    <td className="px-4 py-3 font-mono text-slate-600 whitespace-nowrap">{row.craLink}</td>
                    <td className="px-4 py-3 text-slate-600">{row.why}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </section>

      {/* Market & Competitor Benchmark */}
      <section className="space-y-4">
        <SectionHeader
          eyebrow="Market Benchmark"
          title="Compliance cost & architecture comparison"
          subtitle="Why local-first tooling fits security-sensitive engineering teams better than upload-based GRC portals."
        />
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="px-4 py-3 font-semibold">Approach</th>
                  <th className="px-4 py-3 font-semibold">Typical Cost</th>
                  <th className="px-4 py-3 font-semibold">Local-First</th>
                  <th className="px-4 py-3 font-semibold">ENISA SRP</th>
                  <th className="px-4 py-3 font-semibold">BSI SBOM Audit</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {MARKET_BENCHMARKS.map((b) => (
                  <tr key={b.approach} className={b.approach.startsWith("CRAFence") ? "bg-blue-50/60" : ""}>
                    <td className="px-4 py-3 font-semibold text-[#0B1F3A]">{b.approach}</td>
                    <td className="px-4 py-3 font-mono text-slate-700 whitespace-nowrap">{b.annualCost}</td>
                    <td className="px-4 py-3 text-slate-700">{b.localFirst}</td>
                    <td className="px-4 py-3 text-slate-700">{b.enisaSrpWarRoom}</td>
                    <td className="px-4 py-3 text-slate-700">{b.bsiSbomAudit}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </section>

      {/* Penalties & Product Categories Summary */}
      <section className="grid gap-6 lg:grid-cols-2">
        <Card className="p-5">
          <h3 className="text-base font-bold text-[#0B1F3A]">Article 64 Administrative Penalties</h3>
          <div className="mt-3 space-y-2.5">
            {CRA_PENALTIES.map((p) => (
              <div key={p.tier} className="rounded-lg border border-slate-200 p-3 text-xs">
                <div className="flex items-center justify-between font-semibold">
                  <span className="text-[#0B1F3A]">{p.tier} ({p.article})</span>
                  <span className="font-mono text-red-700">Up to {p.maxFixed} or {p.maxTurnoverPct}</span>
                </div>
                <p className="mt-1 text-slate-600">{p.scope}</p>
              </div>
            ))}
          </div>
          <p className="mt-3 text-[11px] text-slate-500">
            Beyond fines, market surveillance authorities may restrict, withdraw, or recall non-compliant products from the EU market.
          </p>
        </Card>

        <Card className="p-5">
          <h3 className="text-base font-bold text-[#0B1F3A]">Annex III &amp; IV Product Categories ({c1.length + c2.length + cr.length} total)</h3>
          <div className="mt-3 space-y-3 text-xs">
            <div>
              <Badge tone="amber" className="mb-1.5">Annex III Class I ({c1.length})</Badge>
              <p className="leading-relaxed text-slate-600">
                {c1.map((c) => `${c.number}. ${c.title}`).join(" · ")}
              </p>
            </div>
            <div>
              <Badge tone="red" className="mb-1.5">Annex III Class II ({c2.length})</Badge>
              <p className="leading-relaxed text-slate-600">
                {c2.map((c) => `${c.number}. ${c.title}`).join(" · ")}
              </p>
            </div>
            <div>
              <Badge tone="navy" className="mb-1.5">Annex IV Critical ({cr.length})</Badge>
              <p className="leading-relaxed text-slate-600">
                {cr.map((c) => `${c.number}. ${c.title}`).join(" · ")}
              </p>
            </div>
          </div>
        </Card>
      </section>
    </div>
  );
}
