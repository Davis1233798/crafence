import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, CheckCircle2, Clock, ExternalLink, Plus, ShieldAlert, Trash2 } from "lucide-react";
import {
  buildCsaf20,
  buildCycloneDx16Vex,
  buildOpenVex020,
  EU_MEMBER_STATES,
  evaluateSrpIncident,
  formatRemainingDuration,
  renderSrpFieldSheetMarkdown,
  type CvssVector,
  type OpenVexJustification,
  type ProductProfile,
  type SbomDocument,
  type SrpIncident,
  type VexStatus,
} from "../engine";
import { Badge, Card, CodePreview, MetricTile, SectionHeader } from "./ui";

interface SrpWarRoomViewProps {
  incidents: SrpIncident[];
  activeIncidentId: string;
  onSelectIncident: (id: string) => void;
  onNewIncident: () => void;
  onDeleteIncident: (id: string) => void;
  incident: SrpIncident;
  onChange: (next: SrpIncident) => void;
  activeProduct: ProductProfile;
  loadedSbom: SbomDocument | null;
}

const JUSTIFICATIONS: { value: OpenVexJustification; label: string }[] = [
  { value: "component_not_present", label: "component_not_present" },
  { value: "vulnerable_code_not_present", label: "vulnerable_code_not_present" },
  { value: "vulnerable_code_cannot_be_controlled_by_adversary", label: "vulnerable_code_cannot_be_controlled_by_adversary" },
  { value: "vulnerable_code_not_in_execute_path", label: "vulnerable_code_not_in_execute_path" },
  { value: "inline_mitigations_already_exist", label: "inline_mitigations_already_exist" },
];

export function SrpWarRoomView({
  incidents,
  activeIncidentId,
  onSelectIncident,
  onNewIncident,
  onDeleteIncident,
  incident,
  onChange,
  activeProduct,
  loadedSbom,
}: SrpWarRoomViewProps) {
  const [nowIso, setNowIso] = useState(() => new Date().toISOString());
  const [outputTab, setOutputTab] = useState<"srp" | "csaf" | "openvex" | "cdxvex">("srp");

  useEffect(() => {
    const timer = setInterval(() => setNowIso(new Date().toISOString()), 1000);
    return () => clearInterval(timer);
  }, []);

  const evaluation = useMemo(() => evaluateSrpIncident(incident, nowIso), [incident, nowIso]);
  const srpMarkdown = useMemo(() => renderSrpFieldSheetMarkdown(incident, evaluation), [incident, evaluation]);
  const csafJson = useMemo(() => JSON.stringify(buildCsaf20(incident, activeProduct), null, 2), [incident, activeProduct]);
  const openVexJson = useMemo(() => JSON.stringify(buildOpenVex020(incident, activeProduct), null, 2), [incident, activeProduct]);
  const cdxVexJson = useMemo(() => JSON.stringify(buildCycloneDx16Vex(incident, activeProduct), null, 2), [incident, activeProduct]);

  const update = <K extends keyof SrpIncident>(key: K, val: SrpIncident[K]) => {
    onChange({ ...incident, [key]: val });
  };

  const updateCvss = <K extends keyof CvssVector>(key: K, val: CvssVector[K]) => {
    onChange({ ...incident, cvss: { ...incident.cvss, [key]: val } });
  };

  const toggleMemberState = (code: string) => {
    const next = incident.affectedMemberStates.includes(code)
      ? incident.affectedMemberStates.filter((c) => c !== code)
      : [...incident.affectedMemberStates, code];
    update("affectedMemberStates", next);
  };

  return (
    <div className="space-y-8 pb-12">
      <SectionHeader
        eyebrow="Article 14 · Enforced Since Sept 11, 2026"
        title="ENISA Single Reporting Platform (SRP) War-Room"
        subtitle="Prepare, validate, and clock statutory 24-hour, 72-hour, and 14-day/1-month notifications locally before pasting into portal.cra-srp.enisa.europa.eu. Zero unpublished exploit details leave your browser."
        right={
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Select saved SRP incident"
              value={activeIncidentId}
              onChange={(e) => onSelectIncident(e.target.value)}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-2 font-mono text-xs font-semibold text-[#0B1F3A]"
            >
              {incidents.map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.id} · {inc.trackingStatus.toUpperCase()}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={onNewIncident}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs font-semibold text-[#0B1F3A] hover:bg-slate-50 cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              New
            </button>
            {incidents.length > 1 && (
              <button
                type="button"
                aria-label="Delete active incident"
                onClick={() => onDeleteIncident(incident.id)}
                className="inline-flex items-center rounded-lg border border-red-200 bg-red-50 px-2.5 py-2 text-xs font-semibold text-red-700 hover:bg-red-100 cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            )}
            <a
              href="https://portal.cra-srp.enisa.europa.eu"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-[#0B1F3A] hover:bg-slate-50"
            >
              Open ENISA SRP
              <ExternalLink className="h-3.5 w-3.5" />
            </a>
          </div>
        }
      />

      {/* Live Clocks */}
      <div className="grid gap-4 md:grid-cols-3">
        {evaluation.windows.map((w) => (
          <Card
            key={w.stage}
            className={`p-5 border-l-4 ${
              w.isOverdue ? "border-l-red-600" : w.requiredFieldsComplete ? "border-l-emerald-600" : "border-l-amber-500"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-bold text-[#0B1F3A]">{w.label}</span>
              <Badge tone={w.isOverdue ? "red" : w.requiredFieldsComplete ? "emerald" : "amber"}>
                {w.isOverdue ? "OVERDUE" : w.requiredFieldsComplete ? "READY" : `${w.missingFields.length} MISSING`}
              </Badge>
            </div>
            <div className={`mt-2 font-mono text-2xl font-extrabold tracking-tight ${w.isOverdue ? "text-red-700" : "text-[#0B1F3A]"}`}>
              {w.dueUtc ? formatRemainingDuration(w.remainingMs) : "Set timestamp"}
            </div>
            <div className="mt-1 flex items-center gap-1.5 text-[11px] text-slate-500 font-mono">
              <Clock className="h-3 w-3" />
              {w.dueUtc ? w.dueUtc.replace("T", " ").slice(0, 19) + " UTC" : "—"} · {w.statutoryRef}
            </div>
            {w.missingFields.length > 0 && (
              <div className="mt-2.5 text-[11px] text-amber-800">
                Missing: {w.missingFields.join(", ")}
              </div>
            )}
          </Card>
        ))}
      </div>

      {/* Blockers / Warnings */}
      {(evaluation.blockers.length > 0 || evaluation.warnings.length > 0) && (
        <div className="space-y-2">
          {evaluation.blockers.map((b) => (
            <div key={b} className="flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-800">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
              <span><strong>Blocker:</strong> {b}</span>
            </div>
          ))}
          {evaluation.warnings.map((w) => (
            <div key={w} className="flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 px-4 py-2.5 text-xs text-amber-900">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{w}</span>
            </div>
          ))}
        </div>
      )}

      {/* Metrics Strip */}
      <div className="grid gap-4 sm:grid-cols-4">
        <MetricTile label="SRP Readiness" value={`${evaluation.readinessPct}%`} sub="Required Stage 1–3 fields" tone={evaluation.readinessPct >= 85 ? "emerald" : "amber"} />
        <MetricTile label="CVSS v3.1 Base" value={evaluation.cvss.score.toFixed(1)} sub={evaluation.cvss.severity} tone={evaluation.cvss.score >= 7 ? "red" : evaluation.cvss.score >= 4 ? "amber" : "emerald"} />
        <MetricTile label="EU States Affected" value={String(incident.affectedMemberStates.length)} sub={incident.crossBorderImpact ? "Cross-border flagged" : "Single / evaluating"} tone="blue" />
        <MetricTile label="TLP Handling" value={`TLP:${incident.tlpLevel}`} sub={`Status: ${incident.trackingStatus}`} tone="navy" />
      </div>

      {/* Two-Column Editor & Output */}
      <div className="grid gap-6 xl:grid-cols-12">
        <Card className="p-5 space-y-5 xl:col-span-6">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
            <h3 className="text-sm font-bold text-[#0B1F3A]">Incident &amp; Vulnerability Details</h3>
            <button
              type="button"
              onClick={() => update("awarenessTimestampUtc", new Date().toISOString())}
              className="rounded-md border border-slate-300 bg-slate-50 px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-100 cursor-pointer"
            >
              Reset Clock to Now (UTC)
            </button>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Event Trigger Type</label>
              <select
                value={incident.eventType}
                onChange={(e) => update("eventType", e.target.value as SrpIncident["eventType"])}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
              >
                <option value="actively_exploited_vulnerability">Actively Exploited Vulnerability (14d post-patch)</option>
                <option value="severe_incident">Severe Incident (1m post-72h)</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Tracking / Advisory ID</label>
              <input value={incident.id} onChange={(e) => update("id", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs" />
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Awareness Timestamp (ISO UTC)</label>
              <input value={incident.awarenessTimestampUtc} onChange={(e) => update("awarenessTimestampUtc", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs" />
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Patch Available (UTC, optional)</label>
              <input value={incident.patchAvailableTimestampUtc} onChange={(e) => update("patchAvailableTimestampUtc", e.target.value)} placeholder="2026-12-21T12:00:00Z" className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs" />
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Manufacturer Legal Name</label>
              <input value={incident.organizationName} onChange={(e) => update("organizationName", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Main EU Establishment Country</label>
              <select value={incident.mainEstablishmentCountry} onChange={(e) => update("mainEstablishmentCountry", e.target.value)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs">
                {EU_MEMBER_STATES.map((m) => (
                  <option key={m.code} value={m.code}>{m.code} — {m.name}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Assigned Representative Name</label>
              <input value={incident.assignedRepresentativeName} onChange={(e) => update("assignedRepresentativeName", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Assigned Representative Email</label>
              <input value={incident.assignedRepresentativeEmail} onChange={(e) => update("assignedRepresentativeEmail", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Product Name</label>
              <input value={incident.productName} onChange={(e) => update("productName", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Version</label>
              <input value={incident.productVersion} onChange={(e) => update("productVersion", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs" />
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">CVE ID</label>
              <input value={incident.cveId} onChange={(e) => update("cveId", e.target.value)} placeholder="CVE-2026-XXXXX" className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs" />
            </div>
          </div>

          {loadedSbom && loadedSbom.components.length > 0 && (
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Link Component PURL from Loaded SBOM</label>
              <select
                value={incident.affectedPurl}
                onChange={(e) => update("affectedPurl", e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs"
              >
                <option value={incident.affectedPurl}>Current: {incident.affectedPurl || "(none)"}</option>
                {loadedSbom.components.filter((c) => c.purl).map((c) => (
                  <option key={c.id} value={c.purl}>{c.name}@{c.version} — {c.purl}</option>
                ))}
              </select>
            </div>
          )}

          <div>
            <label className="mb-1 block text-[11px] font-semibold text-slate-700">Advisory Title</label>
            <input value={incident.summaryTitle} onChange={(e) => update("summaryTitle", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Exploit / Vulnerability Nature</label>
              <textarea rows={2} value={incident.exploitNature} onChange={(e) => update("exploitNature", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">CIA Impact Assessment</label>
              <textarea rows={2} value={incident.impactDescription} onChange={(e) => update("impactDescription", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Mitigation / Patch Status</label>
              <textarea rows={2} value={incident.mitigationOrPatch} onChange={(e) => update("mitigationOrPatch", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Root Cause Analysis (Final Report)</label>
              <textarea rows={2} value={incident.rootCauseAnalysis} onChange={(e) => update("rootCauseAnalysis", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
            </div>
          </div>

          {/* VEX + TLP */}
          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">VEX Status</label>
              <select value={incident.vexStatus} onChange={(e) => update("vexStatus", e.target.value as VexStatus)} className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs">
                <option value="affected">affected</option>
                <option value="not_affected">not_affected</option>
                <option value="fixed">fixed</option>
                <option value="under_investigation">under_investigation</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">TLP Label</label>
              <select value={incident.tlpLevel} onChange={(e) => update("tlpLevel", e.target.value as SrpIncident["tlpLevel"])} className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs">
                <option value="RED">TLP:RED</option>
                <option value="AMBER">TLP:AMBER</option>
                <option value="GREEN">TLP:GREEN</option>
                <option value="WHITE">TLP:WHITE</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">CSAF Status</label>
              <select value={incident.trackingStatus} onChange={(e) => update("trackingStatus", e.target.value as SrpIncident["trackingStatus"])} className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs">
                <option value="draft">draft</option>
                <option value="interim">interim</option>
                <option value="final">final</option>
              </select>
            </div>
          </div>

          {incident.vexStatus === "not_affected" && (
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-700">OpenVEX Justification Label</label>
                <select value={incident.vexJustification} onChange={(e) => update("vexJustification", e.target.value as OpenVexJustification)} className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 font-mono text-[11px]">
                  {JUSTIFICATIONS.map((j) => (
                    <option key={j.value} value={j.value}>{j.label}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-700">Impact Statement</label>
                <input value={incident.vexImpactStatement} onChange={(e) => update("vexImpactStatement", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
              </div>
            </div>
          )}

          {/* Checkboxes */}
          <div className="flex flex-wrap gap-x-5 gap-y-2 text-xs text-slate-700">
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input type="checkbox" checked={incident.euLoginMfaReady} onChange={(e) => update("euLoginMfaReady", e.target.checked)} className="accent-[#1D4ED8]" />
              EU Login + MFA ready
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input type="checkbox" checked={incident.suspectedMaliciousAct} onChange={(e) => update("suspectedMaliciousAct", e.target.checked)} className="accent-[#1D4ED8]" />
              Suspected malicious act
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input type="checkbox" checked={incident.crossBorderImpact} onChange={(e) => update("crossBorderImpact", e.target.checked)} className="accent-[#1D4ED8]" />
              Cross-border impact
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input type="checkbox" checked={incident.requestArt16CvdDelay} onChange={(e) => update("requestArt16CvdDelay", e.target.checked)} className="accent-[#1D4ED8]" />
              Request Art. 16 delay
            </label>
          </div>
          {incident.requestArt16CvdDelay && (
            <input
              value={incident.art16DelayJustification}
              onChange={(e) => update("art16DelayJustification", e.target.value)}
              placeholder="Document justified cybersecurity grounds for Art. 16 dissemination delay"
              className="w-full rounded-lg border border-amber-300 bg-amber-50/50 px-3 py-2 text-xs"
            />
          )}

          {/* EU Member States Picker */}
          <div>
            <div className="mb-1.5 text-[11px] font-semibold text-slate-700">Affected EU Member States ({incident.affectedMemberStates.length})</div>
            <div className="flex flex-wrap gap-1.5">
              {EU_MEMBER_STATES.map((m) => {
                const active = incident.affectedMemberStates.includes(m.code);
                return (
                  <button
                    key={m.code}
                    type="button"
                    onClick={() => toggleMemberState(m.code)}
                    className={`rounded-md border px-2 py-1 font-mono text-[11px] font-semibold cursor-pointer ${
                      active ? "border-[#1D4ED8] bg-[#1D4ED8] text-white" : "border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100"
                    }`}
                  >
                    {m.code}
                  </button>
                );
              })}
            </div>
          </div>

          {/* CVSS v3.1 Calculator */}
          <div className="rounded-xl border border-slate-200 bg-slate-50/80 p-3.5">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-bold text-[#0B1F3A]">CVSS v3.1 Base Calculator</span>
              <span className="font-mono text-[11px] font-semibold text-slate-600">{evaluation.cvss.vectorString}</span>
            </div>
            <div className="grid grid-cols-4 gap-2 text-[11px]">
              {(
                [
                  ["AV", ["N", "A", "L", "P"]],
                  ["AC", ["L", "H"]],
                  ["PR", ["N", "L", "H"]],
                  ["UI", ["N", "R"]],
                  ["S", ["U", "C"]],
                  ["C", ["N", "L", "H"]],
                  ["I", ["N", "L", "H"]],
                  ["A", ["N", "L", "H"]],
                ] as [keyof CvssVector, string[]][]
              ).map(([metric, opts]) => (
                <div key={metric}>
                  <label className="mb-0.5 block font-mono font-bold text-slate-500">{metric}</label>
                  <select
                    value={incident.cvss[metric]}
                    onChange={(e) => updateCvss(metric, e.target.value as CvssVector[typeof metric])}
                    className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[11px]"
                  >
                    {opts.map((o) => (
                      <option key={o} value={o}>{o}</option>
                    ))}
                  </select>
                </div>
              ))}
            </div>
          </div>
        </Card>

        {/* Right: Generated Standard Artifacts */}
        <div className="space-y-4 xl:col-span-6">
          <div className="flex flex-wrap gap-2">
            {(
              [
                ["srp", "ENISA SRP Field Sheet"],
                ["csaf", "OASIS CSAF 2.0"],
                ["openvex", "OpenVEX v0.2.0"],
                ["cdxvex", "CycloneDX 1.6 VEX"],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setOutputTab(key)}
                className={`rounded-lg border px-3.5 py-2 text-xs font-semibold transition cursor-pointer ${
                  outputTab === key
                    ? "border-[#0B1F3A] bg-[#0B1F3A] text-white"
                    : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {outputTab === "srp" && (
            <CodePreview
              title={`${incident.id}-enisa-srp-fields.md`}
              content={srpMarkdown}
              filename={`${incident.id}-enisa-srp-fields.md`}
              mime="text/markdown;charset=utf-8"
              maxHeightClass="max-h-[620px]"
            />
          )}
          {outputTab === "csaf" && (
            <CodePreview
              title={`${incident.id}.csaf.json (OASIS CSAF 2.0)`}
              content={csafJson}
              filename={`${incident.id}.csaf.json`}
              maxHeightClass="max-h-[620px]"
            />
          )}
          {outputTab === "openvex" && (
            <CodePreview
              title={`${incident.id}.openvex.json (v0.2.0)`}
              content={openVexJson}
              filename={`${incident.id}.openvex.json`}
              maxHeightClass="max-h-[620px]"
            />
          )}
          {outputTab === "cdxvex" && (
            <CodePreview
              title={`${incident.id}.vex.cdx.json (CycloneDX 1.6)`}
              content={cdxVexJson}
              filename={`${incident.id}.vex.cdx.json`}
              maxHeightClass="max-h-[620px]"
            />
          )}

          <Card className="p-4 flex items-start gap-3 bg-emerald-50/60 border-emerald-200">
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" />
            <p className="text-xs leading-relaxed text-emerald-900">
              <strong>Zero-Upload Guarantee:</strong> All incident details, CVSS vectors, IoCs, CSAF 2.0 advisories, and OpenVEX statements are computed in your browser and saved only to local storage. Nothing is transmitted externally.
            </p>
          </Card>
        </div>
      </div>
    </div>
  );
}
