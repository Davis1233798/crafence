import { useState, type FormEvent } from "react";
import { Check, KeyRound, Lock, ShieldCheck } from "lucide-react";
import { verifyLicenseToken, type LicenseVerificationResult } from "../engine";
import { PRICING_TIERS } from "../data/researchData";
import { Badge, Card, SectionHeader } from "./ui";

interface PricingViewProps {
  onOpenWorkbench: () => void;
  licenseStatus: LicenseVerificationResult | null;
  onLicenseActivated: (res: LicenseVerificationResult, token: string) => void;
}

const API_BASE = "https://crafence-api.davis1233798.workers.dev";

function apiUrl(path: string): string {
  if (typeof window !== "undefined" && window.location.hostname.endsWith(".pages.dev")) {
    return path;
  }
  return `${API_BASE}${path}`;
}

export function PricingView({ onOpenWorkbench, licenseStatus, onLicenseActivated }: PricingViewProps) {
  const [billing, setBilling] = useState<"annual" | "monthly">("annual");
  const [tokenInput, setTokenInput] = useState("");
  const [pubKeyInput, setPubKeyInput] = useState("");
  const [verifyMsg, setVerifyMsg] = useState<string | null>(null);
  const [checkoutNotice, setCheckoutNotice] = useState<string | null>(null);
  const [leadEmail, setLeadEmail] = useState("");
  const [leadOrg, setLeadOrg] = useState("");
  const [leadPlan, setLeadPlan] = useState("pro");
  const [leadProducts, setLeadProducts] = useState("1-5");
  const [leadMsg, setLeadMsg] = useState("");
  const [leadState, setLeadState] = useState<"idle" | "sending" | "sent" | "error">("idle");
  const [leadReply, setLeadReply] = useState("");
  const [trialEmail, setTrialEmail] = useState("");
  const [trialOrg, setTrialOrg] = useState("");
  const [trialLoading, setTrialLoading] = useState(false);

  const handleRequestTrial = async (e: FormEvent) => {
    e.preventDefault();
    setTrialLoading(true);
    setVerifyMsg(null);
    try {
      const res = await fetch(apiUrl("/api/license/trial"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: trialEmail, org: trialOrg }),
      });
      const data = (await res.json()) as { ok?: boolean; token?: string; expiresAt?: string; reused?: boolean; error?: string };
      if (!res.ok || !data.ok || !data.token) {
        setVerifyMsg(data.error ?? "Unable to issue evaluation key.");
        return;
      }
      setTokenInput(data.token);
      const verified = await verifyLicenseToken(data.token);
      onLicenseActivated(verified, data.token);
      setVerifyMsg(
        verified.valid && verified.payload
          ? `${data.reused ? "Retrieved existing" : "Issued"} Ed25519-signed 14-day Pro Evaluation key for ${verified.payload.org} (verified offline locally, expires ${verified.payload.expiresAt.slice(0, 10)}).`
          : verified.reason ?? "Issued token failed local verification."
      );
    } catch {
      setVerifyMsg("Network error reaching /api/license/trial.");
    } finally {
      setTrialLoading(false);
    }
  };

  const handleCheckout = async (planId: string) => {
    if (planId === "community") {
      onOpenWorkbench();
      return;
    }
    if (planId === "enterprise") {
      setLeadPlan("enterprise");
      document.getElementById("po-request-form")?.scrollIntoView({ behavior: "smooth" });
      return;
    }
    setCheckoutNotice("Checking Stripe Checkout configuration on /api/checkout…");
    try {
      const res = await fetch(apiUrl("/api/checkout"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ plan: planId, email: leadEmail || undefined, org: leadOrg || undefined }),
      });
      const data = (await res.json()) as { url?: string; error?: string; action?: string };
      if (res.ok && data.url) {
        window.location.href = data.url;
        return;
      }
      setCheckoutNotice(
        data.error
          ? `${data.error} Submit the Enterprise PO / Early-Access form below so we can invoice or notify you when live card checkout is activated.`
          : "Live Stripe Checkout is not yet connected on this static deployment. Use the PO / Early-Access request form below."
      );
      setLeadPlan(planId);
      document.getElementById("po-request-form")?.scrollIntoView({ behavior: "smooth" });
    } catch {
      setCheckoutNotice(
        "This deployment is running in pure static mode (no Stripe secret keys bound). Use the Enterprise PO / Early-Access request form below."
      );
      setLeadPlan(planId);
    }
  };

  const handleVerifyLicense = async (e: FormEvent) => {
    e.preventDefault();
    setVerifyMsg(null);
    const result = await verifyLicenseToken(tokenInput, pubKeyInput.trim() || undefined);
    onLicenseActivated(result, tokenInput.trim());
    setVerifyMsg(
      result.valid && result.payload
        ? `Valid ${result.payload.plan.toUpperCase()} license verified for ${result.payload.org} (expires ${result.payload.expiresAt}).`
        : result.reason ?? "Verification failed."
    );
  };

  const handleLeadSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setLeadState("sending");
    setLeadReply("");
    try {
      const res = await fetch(apiUrl("/api/leads"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: leadEmail,
          org: leadOrg,
          plan: leadPlan,
          products: leadProducts,
          message: leadMsg,
        }),
      });
      const data = (await res.json()) as { ok?: boolean; id?: string; error?: string; note?: string; persisted?: boolean };
      if (!res.ok || !data.ok) {
        setLeadState("error");
        setLeadReply(data.error ?? "Unable to submit request on this static host.");
        return;
      }
      setLeadState("sent");
      setLeadReply(
        data.persisted
          ? `Request recorded (Ref: ${data.id}).`
          : `Request accepted (Ref: ${data.id}). ${data.note ?? ""}`
      );
      setLeadMsg("");
    } catch {
      setLeadState("error");
      setLeadReply("Static host does not expose /api/leads — email security/sales or deploy the Cloudflare Pages bundle with LEADS_KV.");
    }
  };

  return (
    <div className="space-y-12 pb-12">
      <SectionHeader
        eyebrow="Transparent Pricing"
        title="Own your CRA compliance tooling for a fraction of one audit"
        subtitle="Community CLI and local auditing are free forever. Upgrade for multi-product Annex VII dossiers, CI Ed25519 offline keys, and air-gapped self-hosting."
        right={
          <div className="inline-flex rounded-lg border border-slate-200 bg-white p-1 text-xs font-semibold">
            <button
              type="button"
              onClick={() => setBilling("annual")}
              className={`rounded-md px-3 py-1.5 cursor-pointer ${billing === "annual" ? "bg-[#0B1F3A] text-white" : "text-slate-600"}`}
            >
              Annual (Save 17%)
            </button>
            <button
              type="button"
              onClick={() => setBilling("monthly")}
              className={`rounded-md px-3 py-1.5 cursor-pointer ${billing === "monthly" ? "bg-[#0B1F3A] text-white" : "text-slate-600"}`}
            >
              Monthly
            </button>
          </div>
        }
      />

      {checkoutNotice && (
        <div className="rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-xs leading-relaxed text-amber-900">
          <strong>Billing Status:</strong> {checkoutNotice}
        </div>
      )}

      {/* Tier Cards */}
      <div className="grid gap-5 md:grid-cols-2 lg:grid-cols-4">
        {PRICING_TIERS.map((tier) => {
          const price = billing === "annual" ? tier.priceAnnual : tier.priceMonthly;
          const period =
            tier.id === "community"
              ? ""
              : tier.id === "enterprise"
                ? billing === "annual"
                  ? " one-time"
                  : ""
                : billing === "annual"
                  ? "/yr"
                  : "/mo";
          return (
            <Card
              key={tier.id}
              className={`flex flex-col p-6 ${tier.highlighted ? "border-2 border-[#1D4ED8] ring-4 ring-blue-50" : ""}`}
            >
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-lg font-bold text-[#0B1F3A]">{tier.name}</h3>
                {tier.highlighted && <Badge tone="blue">MOST POPULAR</Badge>}
              </div>
              <div className="mt-4 flex items-baseline gap-1">
                <span className="font-mono text-3xl font-extrabold text-[#0B1F3A]">{price}</span>
                {period && <span className="text-xs font-medium text-slate-500">{period}</span>}
              </div>
              <p className="mt-1.5 text-xs text-slate-500">{tier.billingNote}</p>
              <ul className="mt-5 flex-1 space-y-2.5 text-xs text-slate-700">
                {tier.features.map((feat) => (
                  <li key={feat} className="flex items-start gap-2">
                    <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
                    <span>{feat}</span>
                  </li>
                ))}
              </ul>
              <button
                type="button"
                onClick={() => void handleCheckout(tier.id)}
                className={`mt-6 w-full rounded-lg px-4 py-2.5 text-xs font-semibold transition cursor-pointer ${
                  tier.highlighted
                    ? "bg-[#1D4ED8] text-white hover:bg-blue-700"
                    : "border border-[#0B1F3A] bg-white text-[#0B1F3A] hover:bg-slate-50"
                }`}
              >
                {tier.ctaLabel}
              </button>
            </Card>
          );
        })}
      </div>

      {/* Offline License Verifier + PO Request Form */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card className="p-6">
          <div className="flex items-center gap-2 text-sm font-bold text-[#0B1F3A]">
            <KeyRound className="h-4 w-4 text-[#1D4ED8]" />
            Offline Ed25519 License Key Activation
          </div>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-600">
            CRAFence verifies commercial license tokens cryptographically in your browser using Web Crypto Ed25519 — zero phone-home telemetry, built for air-gapped defense and industrial networks.
          </p>
          {licenseStatus?.valid && licenseStatus.payload && (
            <div className="mt-3 flex items-center gap-2 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800">
              <ShieldCheck className="h-4 w-4 shrink-0" />
              Active: <strong>{licenseStatus.payload.plan.toUpperCase()}</strong> ({licenseStatus.payload.org})
            </div>
          )}
          <form onSubmit={(e) => void handleRequestTrial(e)} className="mt-4 rounded-lg border border-blue-200 bg-blue-50/50 p-3 space-y-2.5">
            <div className="text-[11px] font-bold uppercase tracking-wider text-[#1D4ED8]">Try Real Offline Ed25519 Signing (14-Day Eval)</div>
            <div className="grid gap-2 sm:grid-cols-2">
              <input
                required
                type="email"
                value={trialEmail}
                onChange={(e) => setTrialEmail(e.target.value)}
                placeholder="you@company.eu"
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs focus:border-[#1D4ED8] focus:outline-none"
              />
              <input
                type="text"
                value={trialOrg}
                onChange={(e) => setTrialOrg(e.target.value)}
                placeholder="Organization (optional)"
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs focus:border-[#1D4ED8] focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={trialLoading}
              className="rounded-md bg-[#1D4ED8] px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-60 cursor-pointer"
            >
              {trialLoading ? "Signing…" : "Issue Signed 14-Day Eval Key"}
            </button>
          </form>
          <form onSubmit={(e) => void handleVerifyLicense(e)} className="mt-4 space-y-3">
            <div>
              <label className="mb-1 block text-xs font-semibold text-slate-700">
                License Token (<code className="rounded bg-slate-100 px-1 font-mono text-[11px]">CRAFENCE1.*</code>)
              </label>
              <textarea
                rows={3}
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                placeholder="CRAFENCE1.<base64url-payload>.<base64url-ed25519-signature>"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs focus:border-[#1D4ED8] focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-semibold text-slate-700">Ed25519 Public Key (optional base64url raw, for self-hosted issuers)</label>
              <input
                type="text"
                value={pubKeyInput}
                onChange={(e) => setPubKeyInput(e.target.value)}
                placeholder="Leave blank to use deployment default key"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs focus:border-[#1D4ED8] focus:outline-none"
              />
            </div>
            <button
              type="submit"
              className="rounded-lg bg-[#0B1F3A] px-4 py-2 text-xs font-semibold text-white hover:bg-[#16345E] cursor-pointer"
            >
              Verify Token Locally
            </button>
            {verifyMsg && (
              <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-[11px] text-slate-700">
                {verifyMsg}
              </div>
            )}
          </form>
        </Card>

        <Card className="p-6" >
          <div id="po-request-form" className="flex items-center gap-2 text-sm font-bold text-[#0B1F3A]">
            <Lock className="h-4 w-4 text-emerald-700" />
            Request Commercial Invoice / PO or Early Checkout Notice
          </div>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-600">
            Purchasing via German/EU invoice, SEPA wire, or procurement PO? Send your product count below. Self-serve Stripe Checkout activates once the operator sets <code className="rounded bg-slate-100 px-1">STRIPE_SECRET_KEY</code> in Cloudflare.
          </p>
          <form onSubmit={(e) => void handleLeadSubmit(e)} className="mt-4 space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-semibold text-slate-700">Work Email *</label>
                <input
                  required
                  type="email"
                  value={leadEmail}
                  onChange={(e) => setLeadEmail(e.target.value)}
                  placeholder="ciso@company.eu"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs focus:border-[#1D4ED8] focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-semibold text-slate-700">Organization</label>
                <input
                  type="text"
                  value={leadOrg}
                  onChange={(e) => setLeadOrg(e.target.value)}
                  placeholder="NordicEdge GmbH"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs focus:border-[#1D4ED8] focus:outline-none"
                />
              </div>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-semibold text-slate-700">Target Tier</label>
                <select
                  value={leadPlan}
                  onChange={(e) => setLeadPlan(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs focus:border-[#1D4ED8] focus:outline-none"
                >
                  <option value="pro">Pro — $490/yr (up to 5 products)</option>
                  <option value="team">Team — $1,990/yr (unlimited + CI)</option>
                  <option value="enterprise">Air-Gapped Perpetual — $4,900 one-time</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-semibold text-slate-700">Product Count</label>
                <select
                  value={leadProducts}
                  onChange={(e) => setLeadProducts(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs focus:border-[#1D4ED8] focus:outline-none"
                >
                  <option value="1-5">1–5 products</option>
                  <option value="6-20">6–20 products</option>
                  <option value="20+">20+ products / OEM portfolio</option>
                </select>
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs font-semibold text-slate-700">Requirements (optional)</label>
              <textarea
                rows={2}
                value={leadMsg}
                onChange={(e) => setLeadMsg(e.target.value)}
                placeholder="e.g., Annex III Class I hardware line, air-gapped CI deployment, VAT invoice"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs focus:border-[#1D4ED8] focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={leadState === "sending"}
              className="rounded-lg bg-[#1D4ED8] px-4 py-2 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-60 cursor-pointer"
            >
              {leadState === "sending" ? "Submitting…" : "Submit Request"}
            </button>
            {leadReply && (
              <div
                className={`rounded-lg border px-3 py-2 text-xs ${
                  leadState === "sent"
                    ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                    : "border-amber-200 bg-amber-50 text-amber-900"
                }`}
              >
                {leadReply}
              </div>
            )}
          </form>
        </Card>
      </div>
    </div>
  );
}
