import { useMemo, useRef, useState, type ChangeEvent } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  FileCode2,
  FileText,
  Plus,
  Printer,
  ScanSearch,
  ShieldCheck,
  Upload,
} from "lucide-react";
import {
  auditSbomAgainstBsi,
  buildCompleteComplianceBundle,
  buildCsafProviderMetadata,
  buildSecurityMd,
  buildSecurityTxt,
  CLASSIFICATION_CATEGORIES,
  classifyProduct,
  COMMON_STANDARDS,
  evaluateAnnexVII,
  generateCycloneDx16,
  generateSarif,
  parseSbom,
  renderAnnexVDeclarationHtml,
  renderAnnexVIIMarkdown,
  scanFiles,
  type EvidenceStatus,
  type ProductProfile,
  type SbomDocument,
  type ScannableFile,
  type SrpIncident,
} from "../engine";
import {
  DEMO_CARGO_LOCK,
  DEMO_GO_SUM,
  DEMO_PACKAGE_LOCK,
  DEMO_REQUIREMENTS_TXT,
  DEMO_SBOM_CDX_15_GAPS,
  DEMO_SBOM_CDX_16,
  DEMO_SPDX_301,
} from "../data/demoProducts";
import { Badge, Card, CodePreview, DownloadButton, gradeTone, MetricTile, SectionHeader } from "./ui";

export type WorkbenchSubTab = "classifier" | "sbom" | "scanner" | "matrix" | "dossier";

interface WorkbenchViewProps {
  products: ProductProfile[];
  activeProductId: string;
  onSelectProduct: (id: string) => void;
  onUpdateProduct: (next: ProductProfile) => void;
  onAddProduct: () => void;
  sbomText: string;
  sbomFileName: string;
  onLoadSbom: (text: string, fileName: string) => void;
  repoFiles: ScannableFile[];
  onLoadRepoFiles: (files: ScannableFile[]) => void;
  subTab: WorkbenchSubTab;
  onSubTabChange: (tab: WorkbenchSubTab) => void;
  activeIncident?: SrpIncident;
}

export function WorkbenchView({
  products,
  activeProductId,
  onSelectProduct,
  onUpdateProduct,
  onAddProduct,
  sbomText,
  sbomFileName,
  onLoadSbom,
  repoFiles,
  onLoadRepoFiles,
  subTab,
  onSubTabChange,
  activeIncident,
}: WorkbenchViewProps) {
  const activeProduct = products.find((p) => p.id === activeProductId) ?? products[0];
  const [pastePath, setPastePath] = useState("config/app.env");
  const [pasteContent, setPasteContent] = useState("DEBUG=true\nverify=False\n");
  const [showConvertedCdx, setShowConvertedCdx] = useState(false);
  const [dossierPreview, setDossierPreview] = useState<"annex7" | "doc" | "doc-print" | "securitytxt" | "securitymd" | "csafmeta">("annex7");
  const docIframeRef = useRef<HTMLIFrameElement>(null);

  const sbomInputRef = useRef<HTMLInputElement>(null);
  const repoInputRef = useRef<HTMLInputElement>(null);

  const classification = useMemo(() => classifyProduct(activeProduct), [activeProduct]);
  const sbomDoc: SbomDocument = useMemo(() => parseSbom(sbomText, sbomFileName), [sbomText, sbomFileName]);
  const bsiReport = useMemo(() => auditSbomAgainstBsi(sbomDoc), [sbomDoc]);
  const scanReport = useMemo(() => scanFiles(repoFiles), [repoFiles]);
  const annexVII = useMemo(
    () => evaluateAnnexVII(activeProduct, bsiReport, scanReport),
    [activeProduct, bsiReport, scanReport]
  );

  const convertedCdx16 = useMemo(
    () => JSON.stringify(generateCycloneDx16(sbomDoc, activeProduct), null, 2),
    [sbomDoc, activeProduct]
  );
  const sarifJson = useMemo(() => JSON.stringify(generateSarif(scanReport), null, 2), [scanReport]);
  const annexVIIMd = useMemo(
    () => renderAnnexVIIMarkdown(activeProduct, annexVII, bsiReport, scanReport),
    [activeProduct, annexVII, bsiReport, scanReport]
  );
  const annexVHtml = useMemo(() => renderAnnexVDeclarationHtml(activeProduct), [activeProduct]);
  const securityTxt = useMemo(() => buildSecurityTxt(activeProduct), [activeProduct]);
  const securityMd = useMemo(() => buildSecurityMd(activeProduct), [activeProduct]);
  const csafMetadata = useMemo(
    () => JSON.stringify(buildCsafProviderMetadata(activeProduct), null, 2),
    [activeProduct]
  );
  const completeBundleJson = useMemo(
    () =>
      JSON.stringify(
        buildCompleteComplianceBundle({
          profile: activeProduct,
          classification: classification as unknown as Record<string, unknown>,
          bsiReport: bsiReport as unknown as Record<string, unknown>,
          upgradedCycloneDx16: generateCycloneDx16(sbomDoc, activeProduct),
          scanReport: scanReport as unknown as Record<string, unknown>,
          sarif: generateSarif(scanReport),
          annexVII: annexVII as unknown as Record<string, unknown>,
          annexVIIMarkdown: annexVIIMd,
          annexVHtml,
          securityTxt,
          securityMd,
          csafProviderMetadata: buildCsafProviderMetadata(activeProduct),
          incident: activeIncident,
        }),
        null,
        2
      ),
    [activeProduct, classification, bsiReport, sbomDoc, scanReport, annexVII, annexVIIMd, annexVHtml, securityTxt, securityMd, activeIncident]
  );

  const updateField = <K extends keyof ProductProfile>(key: K, val: ProductProfile[K]) => {
    onUpdateProduct({ ...activeProduct, [key]: val });
  };

  const handleSbomFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    onLoadSbom(text, file.name);
    e.target.value = "";
  };

  const handleRepoUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const list = e.target.files;
    if (!list || list.length === 0) return;
    const next: ScannableFile[] = [];
    for (let i = 0; i < Math.min(list.length, 80); i++) {
      const f = list[i];
      if (f.size > 512 * 1024) continue;
      next.push({ path: (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name, content: await f.text() });
    }
    onLoadRepoFiles(next);
    e.target.value = "";
  };

  const handleAddSnippet = () => {
    if (!pastePath.trim() || !pasteContent.trim()) return;
    const filtered = repoFiles.filter((f) => f.path !== pastePath.trim());
    onLoadRepoFiles([...filtered, { path: pastePath.trim(), content: pasteContent }]);
  };

  const toggleStandard = (std: string) => {
    const next = activeProduct.appliedStandards.includes(std)
      ? activeProduct.appliedStandards.filter((s) => s !== std)
      : [...activeProduct.appliedStandards, std];
    updateField("appliedStandards", next);
  };

  const setEvidenceStatus = (id: string, status: EvidenceStatus) => {
    updateField("evidenceStatuses", { ...activeProduct.evidenceStatuses, [id]: status });
  };

  const tabs: { id: WorkbenchSubTab; label: string }[] = [
    { id: "classifier", label: "1. Classifier & Scope" },
    { id: "sbom", label: `2. SBOM Auditor (${bsiReport.score})` },
    { id: "scanner", label: `3. Annex I Scanner (${scanReport.findings.length})` },
    { id: "matrix", label: "4. Annex I Matrix" },
    { id: "dossier", label: `5. Annex VII & DoC (${annexVII.overallScore}%)` },
  ];

  return (
    <div className="space-y-6 pb-12">
      {/* Portfolio Bar */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="text-[11px] font-bold uppercase tracking-[0.14em] text-[#1D4ED8]">Local-First CRA Workbench</div>
          <h2 className="text-2xl font-bold tracking-tight text-[#0B1F3A]">{activeProduct.name}</h2>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Select product profile"
            value={activeProduct.id}
            onChange={(e) => onSelectProduct(e.target.value)}
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-[#0B1F3A]"
          >
            {products.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} (v{p.version})
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={onAddProduct}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-[#0B1F3A] hover:bg-slate-50 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            New Product
          </button>
        </div>
      </div>

      {/* Live Summary KPIs */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="CRA Risk Class"
          value={
            classification.tier === "default"
              ? "Default"
              : classification.tier === "important_class_1"
                ? "Class I"
                : classification.tier === "important_class_2"
                  ? "Class II"
                  : classification.tier === "critical"
                    ? "Critical"
                    : "OSS"
          }
          sub={classification.requiresNotifiedBody ? "Notified Body required" : "Module A eligible"}
          tone={classification.requiresNotifiedBody ? "amber" : "emerald"}
        />
        <MetricTile
          label="BSI SBOM Score"
          value={`${bsiReport.score}/100`}
          sub={`Grade ${bsiReport.grade} · ${bsiReport.componentCount} components`}
          tone={bsiReport.score >= 80 ? "emerald" : bsiReport.score >= 60 ? "amber" : "red"}
        />
        <MetricTile
          label="Repo Scan Score"
          value={`${scanReport.score}/100`}
          sub={`${scanReport.counts.critical} crit · ${scanReport.counts.high} high`}
          tone={scanReport.counts.critical > 0 ? "red" : scanReport.counts.high > 0 ? "amber" : "emerald"}
        />
        <MetricTile
          label="Annex VII Ready"
          value={`${annexVII.overallScore}%`}
          sub={annexVII.readyForSelfAssessment ? "Ready for self-assessment" : "Gaps remaining"}
          tone={annexVII.overallScore >= 85 ? "emerald" : annexVII.overallScore >= 60 ? "amber" : "red"}
        />
      </div>

      {/* Sub-navigation */}
      <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-3">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => onSubTabChange(t.id)}
            className={`rounded-lg px-3.5 py-2 text-xs font-semibold cursor-pointer ${
              subTab === t.id
                ? "bg-[#0B1F3A] text-white"
                : "border border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* TAB 1: CLASSIFIER & SCOPE */}
      {subTab === "classifier" && (
        <div className="grid gap-6 lg:grid-cols-12">
          <Card className="p-5 space-y-4 lg:col-span-7">
            <h3 className="text-sm font-bold text-[#0B1F3A]">Product Identity &amp; Regulatory Scope</h3>
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-700">Product Name</label>
                <input value={activeProduct.name} onChange={(e) => updateField("name", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-700">Version</label>
                <input value={activeProduct.version} onChange={(e) => updateField("version", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs" />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-700">Unique Traceability ID</label>
                <input value={activeProduct.uniqueId} onChange={(e) => updateField("uniqueId", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs" />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-700">Economic Operator Role</label>
                <select value={activeProduct.role} onChange={(e) => updateField("role", e.target.value as ProductProfile["role"])} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs">
                  <option value="manufacturer_eu">Manufacturer (EU-established)</option>
                  <option value="manufacturer_non_eu">Manufacturer (Non-EU — Art. 15 Auth Rep)</option>
                  <option value="oss_commercial">Commercial Open-Source Software</option>
                  <option value="oss_steward">Open-Source Software Steward (Art. 24)</option>
                  <option value="importer">Importer (Art. 19)</option>
                  <option value="distributor">Distributor (Art. 20)</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-700">Manufacturer Name</label>
                <input value={activeProduct.manufacturerName} onChange={(e) => updateField("manufacturerName", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-700">Manufacturer Address</label>
                <input value={activeProduct.manufacturerAddress} onChange={(e) => updateField("manufacturerAddress", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-700">Security / CVD Contact Email</label>
                <input value={activeProduct.contactEmail} onChange={(e) => updateField("contactEmail", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-700">Base Website URL (for security.txt / CSAF)</label>
                <input value={activeProduct.csafBaseUrl} onChange={(e) => updateField("csafBaseUrl", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs" />
              </div>
            </div>

            {classification.requiresEuAuthorizedRep && (
              <div className="grid gap-3 rounded-lg border border-amber-200 bg-amber-50/70 p-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-[11px] font-semibold text-amber-900">EU Authorised Rep Name (Art. 15)</label>
                  <input value={activeProduct.euAuthorizedRepName} onChange={(e) => updateField("euAuthorizedRepName", e.target.value)} className="w-full rounded-lg border border-amber-300 bg-white px-3 py-2 text-xs" />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] font-semibold text-amber-900">EU Authorised Rep Address</label>
                  <input value={activeProduct.euAuthorizedRepAddress} onChange={(e) => updateField("euAuthorizedRepAddress", e.target.value)} className="w-full rounded-lg border border-amber-300 bg-white px-3 py-2 text-xs" />
                </div>
              </div>
            )}

            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Annex III / Annex IV Product Category</label>
              <select
                value={activeProduct.selectedCategoryId ?? ""}
                onChange={(e) => updateField("selectedCategoryId", e.target.value || null)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
              >
                <option value="">None — Default Product with Digital Elements (Art. 32(1))</option>
                <optgroup label="Annex III — Class I (19 categories)">
                  {CLASSIFICATION_CATEGORIES.filter((c) => c.tier === "important_class_1").map((c) => (
                    <option key={c.id} value={c.id}>#{c.number} {c.title}</option>
                  ))}
                </optgroup>
                <optgroup label="Annex III — Class II (4 categories, mandatory Notified Body)">
                  {CLASSIFICATION_CATEGORIES.filter((c) => c.tier === "important_class_2").map((c) => (
                    <option key={c.id} value={c.id}>#{c.number} {c.title}</option>
                  ))}
                </optgroup>
                <optgroup label="Annex IV — Critical (3 categories, EUCC / Notified Body)">
                  {CLASSIFICATION_CATEGORIES.filter((c) => c.tier === "critical").map((c) => (
                    <option key={c.id} value={c.id}>#{c.number} {c.title}</option>
                  ))}
                </optgroup>
              </select>
            </div>

            <div className="flex flex-wrap gap-x-5 gap-y-2 text-xs text-slate-700">
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={activeProduct.placedOnEuMarket} onChange={(e) => updateField("placedOnEuMarket", e.target.checked)} className="accent-[#1D4ED8]" />
                Placed on EU market
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={activeProduct.appliesHarmonizedStandardsFull} onChange={(e) => updateField("appliesHarmonizedStandardsFull", e.target.checked)} className="accent-[#1D4ED8]" />
                Applies harmonized standards in full
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={activeProduct.isLegacyProduct} onChange={(e) => updateField("isLegacyProduct", e.target.checked)} className="accent-[#1D4ED8]" />
                Legacy product already on market
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={activeProduct.isOpenSource} onChange={(e) => updateField("isOpenSource", e.target.checked)} className="accent-[#1D4ED8]" />
                Open-source
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={activeProduct.monetizedOrCommercial} onChange={(e) => updateField("monetizedOrCommercial", e.target.checked)} className="accent-[#1D4ED8]" />
                Commercial / monetized
              </label>
            </div>

            {/* Support Period Art 13(8) */}
            <div className="grid gap-3 rounded-lg border border-slate-200 bg-slate-50/70 p-3.5 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-700">Expected Lifetime (yrs)</label>
                <input type="number" min={1} max={30} value={activeProduct.expectedLifetimeYears} onChange={(e) => updateField("expectedLifetimeYears", Number(e.target.value))} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs" />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-700">Support Period (yrs)</label>
                <input type="number" min={1} max={30} value={activeProduct.supportPeriodYears} onChange={(e) => updateField("supportPeriodYears", Number(e.target.value))} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs" />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-700">Disclosed End (YYYY-MM)</label>
                <input type="text" placeholder="2031-12" value={activeProduct.supportPeriodEndMonth} onChange={(e) => updateField("supportPeriodEndMonth", e.target.value)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs" />
              </div>
            </div>

            <div>
              <label className="mb-1 block text-[11px] font-semibold text-slate-700">Intended Purpose (Annex VII(1))</label>
              <textarea rows={2} value={activeProduct.intendedPurpose} onChange={(e) => updateField("intendedPurpose", e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs" />
            </div>
            <div>
              <label className="mb-1.5 block text-[11px] font-semibold text-slate-700">Applied Standards / Specifications (Annex VII(5))</label>
              <div className="flex flex-wrap gap-1.5">
                {COMMON_STANDARDS.map((s) => {
                  const active = activeProduct.appliedStandards.includes(s);
                  return (
                    <button
                      key={s}
                      type="button"
                      onClick={() => toggleStandard(s)}
                      className={`rounded-md border px-2.5 py-1 text-[11px] font-medium cursor-pointer ${
                        active ? "border-[#1D4ED8] bg-blue-50 text-[#1D4ED8]" : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
                      }`}
                    >
                      {s}
                    </button>
                  );
                })}
              </div>
            </div>
          </Card>

          <Card className="p-5 space-y-4 lg:col-span-5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-bold text-[#0B1F3A]">Deterministic Conformity Output</h3>
              <Badge tone={classification.requiresNotifiedBody ? "amber" : "emerald"}>
                {classification.requiresNotifiedBody ? "NOTIFIED BODY" : "SELF-ASSESSMENT"}
              </Badge>
            </div>
            <div className="rounded-xl border border-slate-200 bg-[#0B1F3A] p-4 text-white">
              <div className="text-[11px] uppercase tracking-widest text-blue-300">{classification.annexReference}</div>
              <div className="mt-1 text-base font-bold">{classification.label}</div>
              <div className="mt-2 font-mono text-xs text-emerald-300">{classification.conformityModule}</div>
            </div>

            {classification.supportPeriodWarning && (
              <div className="flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{classification.supportPeriodWarning}</span>
              </div>
            )}

            <div className="space-y-2 text-xs text-slate-700">
              {classification.rationale.map((line) => (
                <div key={line} className="flex items-start gap-2 rounded-lg border border-slate-100 bg-slate-50 p-2.5">
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#1D4ED8]" />
                  <span>{line}</span>
                </div>
              ))}
            </div>

            <div className="grid grid-cols-2 gap-2 text-[11px]">
              {[
                ["Art. 14 SRP Reporting", classification.requiresArticle14Reporting],
                ["Annex VII Tech File", classification.requiresAnnexVIITechFile],
                ["Annex V EU DoC", classification.requiresAnnexVDoC],
                ["Support Disclosure", classification.requiresSupportDisclosure],
              ].map(([lbl, required]) => (
                <div key={lbl as string} className="flex items-center justify-between rounded-lg border border-slate-200 px-3 py-2">
                  <span className="font-medium text-slate-700">{lbl as string}</span>
                  <Badge tone={required ? "blue" : "slate"}>{required ? "YES" : "NO"}</Badge>
                </div>
              ))}
            </div>
          </Card>
        </div>
      )}

      {/* TAB 2: BSI TR-03183-2 SBOM AUDITOR */}
      {subTab === "sbom" && (
        <div className="space-y-6">
          <SectionHeader
            title="BSI TR-03183-2 v2.1.0 SBOM Auditor & CycloneDX 1.6 Converter"
            subtitle="Drop CycloneDX 1.4–1.7 JSON, SPDX 2.3/3.0.1 JSON, package-lock.json, Cargo.lock, go.sum, requirements.txt, or pom.xml. Parsed 100% locally."
            right={
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="Load sample SBOM or lockfile"
                  defaultValue=""
                  onChange={(e) => {
                    const v = e.target.value;
                    if (v === "cdx16") onLoadSbom(DEMO_SBOM_CDX_16, "nordicedge-gw420.cdx-1.6.json");
                    else if (v === "cdx15") onLoadSbom(DEMO_SBOM_CDX_15_GAPS, "legacy-gateway.cdx-1.5.json");
                    else if (v === "spdx3") onLoadSbom(DEMO_SPDX_301, "nordicedge.spdx-3.0.1.json");
                    else if (v === "npm") onLoadSbom(DEMO_PACKAGE_LOCK, "package-lock.json");
                    else if (v === "cargo") onLoadSbom(DEMO_CARGO_LOCK, "Cargo.lock");
                    else if (v === "gosum") onLoadSbom(DEMO_GO_SUM, "go.sum");
                    else if (v === "pip") onLoadSbom(DEMO_REQUIREMENTS_TXT, "requirements.txt");
                    e.target.value = "";
                  }}
                  className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-[#0B1F3A]"
                >
                  <option value="" disabled>Load Ecosystem Sample…</option>
                  <option value="cdx16">CycloneDX 1.6 (BSI Pass)</option>
                  <option value="cdx15">CycloneDX 1.5 (Gaps)</option>
                  <option value="spdx3">SPDX 3.0.1 JSON-LD</option>
                  <option value="npm">npm package-lock.json</option>
                  <option value="cargo">Rust Cargo.lock</option>
                  <option value="gosum">Go go.sum</option>
                  <option value="pip">Python requirements.txt</option>
                </select>
                <button type="button" onClick={() => onLoadSbom(DEMO_SBOM_CDX_16, "nordicedge-gw420.cdx-1.6.json")} className="rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-xs font-semibold text-emerald-800 hover:bg-emerald-100 cursor-pointer">
                  Load CDX 1.6 (Pass)
                </button>
                <button type="button" onClick={() => onLoadSbom(DEMO_SBOM_CDX_15_GAPS, "legacy-gateway.cdx-1.5.json")} className="rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-xs font-semibold text-amber-900 hover:bg-amber-100 cursor-pointer">
                  Load CDX 1.5 (Gaps)
                </button>
                <input ref={sbomInputRef} type="file" accept=".json,.xml,.lock,.sum,.txt" className="hidden" onChange={(e) => void handleSbomFileUpload(e)} />
                <button type="button" onClick={() => sbomInputRef.current?.click()} className="inline-flex items-center gap-1.5 rounded-lg bg-[#0B1F3A] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#16345E] cursor-pointer">
                  <Upload className="h-3.5 w-3.5" />
                  Upload File
                </button>
              </div>
            }
          />

          <div className="grid gap-4 sm:grid-cols-4">
            <MetricTile label="BSI Score" value={`${bsiReport.score}/100`} sub={`Grade ${bsiReport.grade} · ${bsiReport.formatLabel}`} tone={bsiReport.score >= 85 ? "emerald" : bsiReport.score >= 60 ? "amber" : "red"} />
            <MetricTile label="Components" value={String(bsiReport.componentCount)} sub={`${bsiReport.topLevelCount} direct · ${bsiReport.transitiveCount} transitive`} tone="navy" />
            <MetricTile label="SHA-512 Coverage" value={`${bsiReport.withSha512Count}/${bsiReport.componentCount}`} sub="BSI v2.1.0 integrity mandate" tone={bsiReport.withSha512Count === bsiReport.componentCount && bsiReport.componentCount > 0 ? "emerald" : "amber"} />
            <MetricTile label="BSI Compliant" value={bsiReport.bsiTr03183Compliant ? "PASS" : "GAPS"} sub={`CRA min: ${bsiReport.craMinimumMet ? "Met" : "Not met"}`} tone={bsiReport.bsiTr03183Compliant ? "emerald" : "red"} />
          </div>

          <Card className="overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-4 py-3">
              <div className="flex items-center gap-2 text-xs font-bold text-[#0B1F3A]">
                <ShieldCheck className="h-4 w-4 text-[#1D4ED8]" />
                {sbomFileName}
                <Badge tone={gradeTone(bsiReport.grade)}>Grade {bsiReport.grade}</Badge>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setShowConvertedCdx((v) => !v)}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 cursor-pointer"
                >
                  <FileCode2 className="h-3.5 w-3.5" />
                  {showConvertedCdx ? "Hide CDX 1.6 Output" : "Preview CDX 1.6 Upgrade"}
                </button>
                <DownloadButton filename={`${activeProduct.uniqueId.toLowerCase()}.cdx-1.6.json`} content={convertedCdx16} label="Export CDX 1.6" />
              </div>
            </div>
            <div className="divide-y divide-slate-100">
              {bsiReport.rules.map((r) => (
                <div key={r.id} className="flex flex-col gap-1 px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
                  <div>
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <Badge tone={r.status === "pass" ? "emerald" : r.status === "warn" ? "amber" : "red"}>{r.status.toUpperCase()}</Badge>
                      <span className="font-mono font-semibold text-[#1D4ED8]">{r.id}</span>
                      <span className="font-semibold text-[#0B1F3A]">{r.title}</span>
                    </div>
                    <p className="mt-1 text-xs text-slate-600">{r.details}</p>
                    {r.status !== "pass" && <p className="mt-0.5 text-[11px] text-amber-800">Fix: {r.remediation}</p>}
                  </div>
                  <span className="shrink-0 font-mono text-[11px] text-slate-400">{r.reference}</span>
                </div>
              ))}
            </div>
          </Card>

          {showConvertedCdx && (
            <CodePreview
              title="Upgraded CycloneDX 1.6 JSON (ready for Annex VII)"
              content={convertedCdx16}
              filename={`${activeProduct.uniqueId.toLowerCase()}.cdx-1.6.json`}
            />
          )}

          <Card className="p-4">
            <label className="mb-1.5 block text-xs font-bold text-[#0B1F3A]">Paste Raw SBOM / Lockfile Content</label>
            <textarea
              rows={6}
              value={sbomText}
              onChange={(e) => onLoadSbom(e.target.value, "pasted-sbom.json")}
              className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-[11px] focus:border-[#1D4ED8] focus:bg-white focus:outline-none"
            />
          </Card>
        </div>
      )}

      {/* TAB 3: ANNEX I REPO SCANNER */}
      {subTab === "scanner" && (
        <div className="space-y-6">
          <SectionHeader
            title="Annex I Static Code & Firmware Config Scanner"
            subtitle="21 deterministic rules mapped to EU CRA Annex I Part I & II. Export directly to SARIF v2.1.0 for GitHub Code Scanning."
            right={
              <div className="flex flex-wrap gap-2">
                <input ref={repoInputRef} type="file" multiple className="hidden" onChange={(e) => void handleRepoUpload(e)} />
                <button type="button" onClick={() => repoInputRef.current?.click()} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-[#0B1F3A] hover:bg-slate-50 cursor-pointer">
                  <Upload className="h-3.5 w-3.5" />
                  Upload Files
                </button>
                <DownloadButton filename={`${activeProduct.uniqueId.toLowerCase()}.sarif`} content={sarifJson} label="Export SARIF 2.1.0" />
              </div>
            }
          />

          <div className="grid gap-4 sm:grid-cols-5">
            <MetricTile label="Score" value={`${scanReport.score}/100`} sub={`Grade ${scanReport.grade}`} tone={gradeTone(scanReport.grade) as "emerald" | "amber" | "red" | "blue"} />
            <MetricTile label="Critical" value={String(scanReport.counts.critical)} sub="Immediate fix" tone={scanReport.counts.critical > 0 ? "red" : "emerald"} />
            <MetricTile label="High" value={String(scanReport.counts.high)} sub="Release blocker" tone={scanReport.counts.high > 0 ? "amber" : "emerald"} />
            <MetricTile label="Medium / Low" value={`${scanReport.counts.medium} / ${scanReport.counts.low}`} sub={`${scanReport.filesScanned} file(s)`} tone="navy" />
            <MetricTile label="Artifacts Found" value={`${[scanReport.hasSecurityTxt, scanReport.hasSecurityMd, scanReport.hasSbomFile, scanReport.hasCsafMetadata].filter(Boolean).length}/4`} sub="security.txt / MD / SBOM / CSAF" tone="blue" />
          </div>

          <Card className="overflow-hidden">
            <div className="border-b border-slate-200 bg-slate-50 px-4 py-3 text-xs font-bold text-[#0B1F3A] flex items-center gap-2">
              <ScanSearch className="h-4 w-4 text-[#1D4ED8]" />
              {scanReport.findings.length} Finding(s) across {scanReport.filesScanned} file(s) ({scanReport.linesScanned} lines)
            </div>
            <div className="divide-y divide-slate-100">
              {scanReport.findings.length === 0 ? (
                <div className="p-6 text-center text-xs text-emerald-700">Zero findings detected across scanned files.</div>
              ) : (
                scanReport.findings.map((f) => (
                  <div key={f.id} className="px-4 py-3 space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <Badge tone={f.severity === "critical" ? "red" : f.severity === "high" ? "amber" : f.severity === "medium" ? "blue" : "slate"}>
                          {f.severity.toUpperCase()}
                        </Badge>
                        <span className="font-mono font-semibold text-[#1D4ED8]">{f.ruleId}</span>
                        <span className="font-semibold text-[#0B1F3A]">{f.title}</span>
                      </div>
                      <span className="font-mono text-[11px] text-slate-500">{f.citation}{f.cwe ? ` · ${f.cwe}` : ""}</span>
                    </div>
                    <div className="font-mono text-[11px] text-slate-600">
                      {f.filePath}:{f.line} — <code className="rounded bg-slate-100 px-1.5 py-0.5 text-red-800">{f.snippet}</code>
                    </div>
                    <div className="text-[11px] text-slate-600"><strong>Remediation:</strong> {f.remediation}</div>
                  </div>
                ))
              )}
            </div>
          </Card>

          <Card className="p-4 space-y-3">
            <div className="text-xs font-bold text-[#0B1F3A]">Add or Replace File Snippet to Scan</div>
            <div className="flex flex-col gap-2 sm:flex-row">
              <input value={pastePath} onChange={(e) => setPastePath(e.target.value)} placeholder="relative/path.ts" className="rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs sm:w-64" />
              <button type="button" onClick={handleAddSnippet} className="rounded-lg bg-[#1D4ED8] px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-700 cursor-pointer">
                Scan Snippet
              </button>
            </div>
            <textarea rows={3} value={pasteContent} onChange={(e) => setPasteContent(e.target.value)} className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-[11px]" />
          </Card>
        </div>
      )}

      {/* TAB 4: ANNEX I MATRIX */}
      {subTab === "matrix" && (
        <Card className="overflow-hidden">
          <div className="border-b border-slate-200 bg-slate-50 px-4 py-3 text-xs font-bold text-[#0B1F3A]">
            Annex I Essential Cybersecurity Requirements — Part I (13 properties) &amp; Part II (8 obligations)
          </div>
          <div className="divide-y divide-slate-100">
            {annexVII.annexIMatrix.map((row) => (
              <div key={row.requirement.id} className="flex flex-col gap-2 px-4 py-3.5 lg:flex-row lg:items-center lg:justify-between">
                <div className="max-w-3xl space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <Badge tone={row.requirement.part === "Part I" ? "blue" : "navy"}>{row.requirement.citation}</Badge>
                    <span className="font-bold text-[#0B1F3A]">{row.requirement.title}</span>
                    {row.autoDetected && <Badge tone="slate">AUTO</Badge>}
                  </div>
                  <p className="text-xs text-slate-600">{row.requirement.summary}</p>
                  <p className="text-[11px] text-slate-500"><strong>Expected evidence:</strong> {row.requirement.evidenceExpected}</p>
                </div>
                <select
                  aria-label={`Status for ${row.requirement.title}`}
                  value={activeProduct.evidenceStatuses[row.requirement.id] ?? row.status}
                  onChange={(e) => setEvidenceStatus(row.requirement.id, e.target.value as EvidenceStatus)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-[#0B1F3A] shrink-0"
                >
                  <option value="unreviewed">Unreviewed</option>
                  <option value="pass">Pass</option>
                  <option value="partial">Partial</option>
                  <option value="fail">Fail</option>
                  <option value="not_applicable">N/A</option>
                </select>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* TAB 5: ANNEX VII DOSSIER & ANNEX V DOC */}
      {subTab === "dossier" && (
        <div className="space-y-6">
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
            {annexVII.sections.map((s) => (
              <Card key={s.id} className="p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] font-semibold text-[#1D4ED8]">{s.citation}</span>
                  <Badge tone={s.score === 100 ? "emerald" : s.score > 0 ? "amber" : "red"}>{s.score}%</Badge>
                </div>
                <h4 className="mt-1.5 text-sm font-bold text-[#0B1F3A]">{s.number}. {s.title}</h4>
                <ul className="mt-2.5 space-y-1 text-[11px] text-slate-600">
                  {s.items.map((item) => (
                    <li key={item.label} className="flex items-start gap-1.5">
                      <span className={item.ok ? "text-emerald-600 font-bold" : "text-red-600 font-bold"}>{item.ok ? "✓" : "×"}</span>
                      <span><strong>{item.label}:</strong> {item.detail}</span>
                    </li>
                  ))}
                </ul>
              </Card>
            ))}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-2">
              {(
                [
                  ["annex7", "Annex VII File (.md)"],
                  ["doc-print", "Annex V DoC (Print / PDF)"],
                  ["doc", "Annex V HTML Source"],
                  ["securitytxt", "security.txt"],
                  ["securitymd", "SECURITY.md (CVD)"],
                  ["csafmeta", "CSAF Provider JSON"],
                ] as const
              ).map(([k, lbl]) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setDossierPreview(k)}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-semibold cursor-pointer ${
                    dossierPreview === k ? "border-[#0B1F3A] bg-[#0B1F3A] text-white" : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
                  }`}
                >
                  <FileText className="h-3.5 w-3.5" />
                  {lbl}
                </button>
              ))}
            </div>
            <DownloadButton
              filename={`${activeProduct.uniqueId.toLowerCase()}-crafence-bundle.json`}
              content={completeBundleJson}
              label="Export Complete Bundle (.json)"
              className="!border-[#1D4ED8] !bg-[#1D4ED8] hover:!bg-blue-700"
            />
          </div>

          {dossierPreview === "annex7" && (
            <CodePreview
              title={`${activeProduct.uniqueId}-annex-vii-dossier.md`}
              content={annexVIIMd}
              filename={`${activeProduct.uniqueId}-annex-vii-dossier.md`}
              mime="text/markdown;charset=utf-8"
              maxHeightClass="max-h-[520px]"
            />
          )}
          {dossierPreview === "doc-print" && (
            <Card className="overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-4 py-2.5">
                <span className="text-xs font-bold text-[#0B1F3A]">Printable EU Declaration of Conformity Preview (Annex V)</span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => docIframeRef.current?.contentWindow?.print()}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-[#1D4ED8] px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-700 cursor-pointer"
                  >
                    <Printer className="h-3.5 w-3.5" />
                    Print / Save PDF
                  </button>
                  <DownloadButton
                    filename={`${activeProduct.uniqueId}-eu-declaration-of-conformity.html`}
                    content={annexVHtml}
                    mime="text/html;charset=utf-8"
                    label="Download HTML"
                  />
                </div>
              </div>
              <iframe
                ref={docIframeRef}
                title="EU Declaration of Conformity Preview"
                sandbox="allow-same-origin allow-modals"
                srcDoc={annexVHtml}
                className="h-[640px] w-full bg-white"
              />
            </Card>
          )}
          {dossierPreview === "doc" && (
            <CodePreview
              title={`${activeProduct.uniqueId}-eu-declaration-of-conformity.html`}
              content={annexVHtml}
              filename={`${activeProduct.uniqueId}-eu-declaration-of-conformity.html`}
              mime="text/html;charset=utf-8"
              maxHeightClass="max-h-[520px]"
            />
          )}
          {dossierPreview === "securitytxt" && (
            <CodePreview
              title=".well-known/security.txt (RFC 9116)"
              content={securityTxt}
              filename="security.txt"
              mime="text/plain;charset=utf-8"
            />
          )}
          {dossierPreview === "securitymd" && (
            <CodePreview
              title="SECURITY.md (Coordinated Vulnerability Disclosure Policy)"
              content={securityMd}
              filename="SECURITY.md"
              mime="text/markdown;charset=utf-8"
              maxHeightClass="max-h-[520px]"
            />
          )}
          {dossierPreview === "csafmeta" && (
            <CodePreview
              title=".well-known/csaf/provider-metadata.json"
              content={csafMetadata}
              filename="provider-metadata.json"
            />
          )}
        </div>
      )}
    </div>
  );
}
