import { useEffect, useMemo, useState } from "react";
import { Lock } from "lucide-react";
import { CRA_DATES, daysBetweenUtc, parseSbom, type LicenseVerificationResult, type ProductProfile, type ScannableFile, type SrpIncident } from "./engine";
import { createDemoIncident, DEMO_PRODUCTS, DEMO_REPO_FILES, DEMO_SBOM_CDX_16 } from "./data/demoProducts";
import { LandingView } from "./components/LandingView";
import { WorkbenchView, type WorkbenchSubTab } from "./components/WorkbenchView";
import { SrpWarRoomView } from "./components/SrpWarRoomView";
import { ResearchView } from "./components/ResearchView";
import { PricingView } from "./components/PricingView";
import { Badge, BrandMark } from "./components/ui";

type NavTab = "overview" | "workbench" | "srp" | "research" | "pricing";

const STORAGE_KEY_PRODUCTS = "crafence_products_v1";
const STORAGE_KEY_INCIDENTS = "crafence_incidents_v2";
const STORAGE_KEY_INCIDENT_LEGACY = "crafence_incident_v1";

function loadStoredProducts(): ProductProfile[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_PRODUCTS);
    if (!raw) return DEMO_PRODUCTS;
    const parsed = JSON.parse(raw) as ProductProfile[];
    return Array.isArray(parsed) && parsed.length > 0 ? parsed : DEMO_PRODUCTS;
  } catch {
    return DEMO_PRODUCTS;
  }
}

function loadStoredIncidents(): SrpIncident[] {
  try {
    const rawV2 = localStorage.getItem(STORAGE_KEY_INCIDENTS);
    if (rawV2) {
      const parsed = JSON.parse(rawV2) as SrpIncident[];
      if (Array.isArray(parsed) && parsed.length > 0) return parsed;
    }
    const rawLegacy = localStorage.getItem(STORAGE_KEY_INCIDENT_LEGACY);
    if (rawLegacy) return [JSON.parse(rawLegacy) as SrpIncident];
    return [createDemoIncident()];
  } catch {
    return [createDemoIncident()];
  }
}

export function App() {
  const [nav, setNav] = useState<NavTab>("overview");
  const [workbenchSubTab, setWorkbenchSubTab] = useState<WorkbenchSubTab>("classifier");
  const [products, setProducts] = useState<ProductProfile[]>(loadStoredProducts);
  const [activeProductId, setActiveProductId] = useState<string>(() => loadStoredProducts()[0].id);
  const [sbomText, setSbomText] = useState<string>(DEMO_SBOM_CDX_16);
  const [sbomFileName, setSbomFileName] = useState<string>("nordicedge-gw420.cdx-1.6.json");
  const [repoFiles, setRepoFiles] = useState<ScannableFile[]>(DEMO_REPO_FILES);
  const [incidents, setIncidents] = useState<SrpIncident[]>(loadStoredIncidents);
  const [activeIncidentId, setActiveIncidentId] = useState<string>(() => loadStoredIncidents()[0].id);
  const [licenseStatus, setLicenseStatus] = useState<LicenseVerificationResult | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY_PRODUCTS, JSON.stringify(products));
    } catch {
      // ignore storage quota errors
    }
  }, [products]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY_INCIDENTS, JSON.stringify(incidents));
    } catch {
      // ignore storage quota errors
    }
  }, [incidents]);

  const activeProduct = products.find((p) => p.id === activeProductId) ?? products[0];
  const incident = incidents.find((i) => i.id === activeIncidentId) ?? incidents[0];

  const handleUpdateIncident = (next: SrpIncident) => {
    setIncidents((prev) => prev.map((item) => (item.id === activeIncidentId ? next : item)));
    if (next.id !== activeIncidentId) {
      setActiveIncidentId(next.id);
    }
  };

  const handleNewIncident = () => {
    const suffix = String(Date.now()).slice(-4);
    const base = createDemoIncident();
    const fresh: SrpIncident = {
      ...base,
      id: `SA-2026-${suffix}`,
      awarenessTimestampUtc: new Date().toISOString(),
      organizationName: activeProduct.manufacturerName,
      assignedRepresentativeName: activeProduct.signatoryName,
      assignedRepresentativeEmail: activeProduct.contactEmail,
      productName: activeProduct.name,
      productVersion: activeProduct.version,
      affectedPurl: `pkg:generic/${activeProduct.uniqueId.toLowerCase()}@${activeProduct.version}`,
      affectedCpe: "",
      cveId: "",
      summaryTitle: `Security Event — ${activeProduct.name}`,
      trackingStatus: "draft",
      vexStatus: "under_investigation",
    };
    setIncidents((prev) => [fresh, ...prev]);
    setActiveIncidentId(fresh.id);
  };

  const handleDeleteIncident = (id: string) => {
    setIncidents((prev) => {
      if (prev.length <= 1) return prev;
      const next = prev.filter((item) => item.id !== id);
      if (activeIncidentId === id) setActiveIncidentId(next[0].id);
      return next;
    });
  };
  const loadedSbom = useMemo(() => {
    try {
      return parseSbom(sbomText, sbomFileName);
    } catch {
      return null;
    }
  }, [sbomText, sbomFileName]);

  const daysLeft = useMemo(
    () => daysBetweenUtc(new Date().toISOString(), CRA_DATES.fullCompliance),
    []
  );

  const switchNav = (target: NavTab, subTab?: string) => {
    setNav(target);
    if (target === "workbench" && subTab) {
      setWorkbenchSubTab(subTab as WorkbenchSubTab);
    }
    window.scrollTo({ top: 0, behavior: "instant" });
  };

  const handleNavigate = (tab: Exclude<NavTab, "overview">, subTab?: string) => {
    switchNav(tab, subTab);
  };

  const handleUpdateProduct = (next: ProductProfile) => {
    setProducts((prev) => prev.map((p) => (p.id === next.id ? next : p)));
  };

  const handleAddProduct = () => {
    const id = `prod-${Date.now()}`;
    const fresh: ProductProfile = {
      id,
      name: `New Digital Product ${products.length + 1}`,
      type: "software_server_edge",
      version: "1.0.0",
      uniqueId: `PROD-${products.length + 1}-2026`,
      intendedPurpose: "Describe the intended purpose and deployment environment for Annex VII(1).",
      manufacturerName: activeProduct.manufacturerName,
      manufacturerAddress: activeProduct.manufacturerAddress,
      euAuthorizedRepName: "",
      euAuthorizedRepAddress: "",
      contactEmail: activeProduct.contactEmail,
      securityTxtUrl: "",
      csafBaseUrl: activeProduct.csafBaseUrl,
      role: "manufacturer_eu",
      placedOnEuMarket: true,
      isOpenSource: false,
      monetizedOrCommercial: true,
      isLegacyProduct: false,
      expectedLifetimeYears: 5,
      supportPeriodYears: 5,
      supportPeriodEndMonth: "2031-12",
      supportJustification: "",
      selectedCategoryId: null,
      appliesHarmonizedStandardsFull: false,
      appliedStandards: [],
      notifiedBodyName: "",
      notifiedBodyNumber: "",
      certificateId: "",
      memberStates: ["DE", "FR"],
      signatoryName: "",
      signatoryFunction: "",
      placeOfIssue: "",
      architectureSummary: "",
      updateMechanismSummary: "",
      cvdPolicySummary: "",
      productionValidationSummary: "",
      evidenceStatuses: {},
      evidenceNotes: {},
    };
    setProducts((prev) => [...prev, fresh]);
    setActiveProductId(id);
    setWorkbenchSubTab("classifier");
  };

  const navItems: { id: NavTab; label: string }[] = [
    { id: "overview", label: "Overview" },
    { id: "workbench", label: "Workbench" },
    { id: "srp", label: "SRP War-Room" },
    { id: "research", label: "Standards & Research" },
    { id: "pricing", label: "Pricing" },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-[#F6F8FB] text-[#0B1F3A]">
      {/* Sticky Top Header */}
      <header className="sticky top-0 z-40 border-b border-slate-200/90 bg-white/95 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
          <button
            type="button"
            onClick={() => switchNav("overview")}
            className="flex items-center gap-2.5 text-left cursor-pointer shrink-0"
          >
            <BrandMark className="h-8 w-8" />
            <div className="leading-none">
              <div className="text-base font-extrabold tracking-tight text-[#0B1F3A]">CRAFence</div>
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">EU CRA 2024/2847</div>
            </div>
          </button>

          <nav className="hidden md:flex items-center gap-1" aria-label="Primary navigation">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => switchNav(item.id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold cursor-pointer whitespace-nowrap ${
                  nav === item.id
                    ? "bg-[#0B1F3A] text-white"
                    : "text-slate-600 hover:bg-slate-100 hover:text-[#0B1F3A]"
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>

          <div className="flex items-center gap-2 shrink-0">
            <Badge tone="emerald" className="hidden sm:inline-flex">
              <Lock className="h-3 w-3" />
              LOCAL-FIRST
            </Badge>
            <Badge tone="blue" className="hidden lg:inline-flex">
              CRA IN {daysLeft}D
            </Badge>
          </div>
        </div>

        {/* Mobile Nav */}
        <div className="flex md:hidden items-center gap-1 overflow-x-auto border-t border-slate-100 px-3 py-2">
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => switchNav(item.id)}
              className={`rounded-md px-2.5 py-1 text-xs font-semibold whitespace-nowrap cursor-pointer ${
                nav === item.id ? "bg-[#0B1F3A] text-white" : "text-slate-600"
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-7xl flex-1 px-4 pt-8 sm:px-6 lg:px-8">
        {nav === "overview" && <LandingView onNavigate={handleNavigate} />}
        {nav === "workbench" && (
          <WorkbenchView
            products={products}
            activeProductId={activeProductId}
            onSelectProduct={setActiveProductId}
            onUpdateProduct={handleUpdateProduct}
            onAddProduct={handleAddProduct}
            sbomText={sbomText}
            sbomFileName={sbomFileName}
            onLoadSbom={(text, fileName) => {
              setSbomText(text);
              setSbomFileName(fileName);
            }}
            repoFiles={repoFiles}
            onLoadRepoFiles={setRepoFiles}
            subTab={workbenchSubTab}
            onSubTabChange={setWorkbenchSubTab}
            activeIncident={incident}
          />
        )}
        {nav === "srp" && (
          <SrpWarRoomView
            incidents={incidents}
            activeIncidentId={incident.id}
            onSelectIncident={setActiveIncidentId}
            onNewIncident={handleNewIncident}
            onDeleteIncident={handleDeleteIncident}
            incident={incident}
            onChange={handleUpdateIncident}
            activeProduct={activeProduct}
            loadedSbom={loadedSbom}
          />
        )}
        {nav === "research" && <ResearchView />}
        {nav === "pricing" && (
          <PricingView
            onOpenWorkbench={() => handleNavigate("workbench")}
            licenseStatus={licenseStatus}
            onLicenseActivated={(res) => setLicenseStatus(res)}
          />
        )}
      </main>

      {/* Footer */}
      <footer className="mt-8 border-t border-slate-200 bg-white">
        <div className="mx-auto flex max-w-7xl flex-col gap-3 px-4 py-6 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between sm:px-6 lg:px-8">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-bold text-[#0B1F3A]">CRAFence v1.0.0</span>
            <span>·</span>
            <span>Regulation (EU) 2024/2847 · BSI TR-03183-2 v2.1.0 · OASIS CSAF 2.0 · OpenVEX v0.2.0</span>
          </div>
          <div className="text-[11px] text-slate-400">
            Engineering preparation tool only — not legal advice or a Notified Body certificate. Zero data uploaded.
          </div>
        </div>
      </footer>
    </div>
  );
}
