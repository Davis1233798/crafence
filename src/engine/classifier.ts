import { CLASSIFICATION_CATEGORIES, CRA_DATES } from "./craCatalog";
import type { ClassificationResult, ConformityModule, CraRiskTier, ProductProfile } from "./types";

export function daysBetweenUtc(fromIso: string, toIso: string): number {
  const from = Date.parse(fromIso);
  const to = Date.parse(toIso);
  return Math.max(0, Math.ceil((to - from) / (1000 * 60 * 60 * 24)));
}

export function classifyProduct(profile: ProductProfile, nowIso = new Date().toISOString()): ClassificationResult {
  const nowMs = Date.parse(nowIso);
  const art14Ms = Date.parse(CRA_DATES.article14Live);
  const article14Active = nowMs >= art14Ms;
  const daysUntilFullCompliance = daysBetweenUtc(nowIso, CRA_DATES.fullCompliance);

  const rationale: string[] = [];
  const category = CLASSIFICATION_CATEGORIES.find((c) => c.id === profile.selectedCategoryId) ?? null;

  const isNonCommercialOss =
    profile.role === "oss_steward" || (profile.isOpenSource && !profile.monetizedOrCommercial);

  if (isNonCommercialOss) {
    rationale.push(
      "Product is classified as free and open-source software supplied outside a commercial activity (Recital 18 / Art. 24)."
    );
    rationale.push(
      "Open-source software stewards still carry lighter documentation, CVD policy, and Article 14 incident reporting obligations (effective Dec 11, 2027 for stewards)."
    );
    return {
      tier: "exempt_oss",
      label: "Non-Commercial Open-Source / OSS Steward",
      annexReference: "Art. 24 / Recital 18",
      conformityModule: "Exempt — Non-commercial Open-Source (Verify Art. 24 Steward Duties)",
      requiresNotifiedBody: false,
      requiresEuAuthorizedRep: false,
      requiresArticle14Reporting: profile.role === "oss_steward",
      requiresAnnexVDoC: false,
      requiresAnnexVIITechFile: false,
      requiresSupportDisclosure: false,
      supportPeriodWarning: null,
      rationale,
      keyDeadlines: {
        article14Date: "2027-12-11",
        article14Active: false,
        fullComplianceDate: "2027-12-11",
        daysUntilFullCompliance,
      },
    };
  }

  let tier: CraRiskTier = "default";
  let label = "Default Product with Digital Elements";
  let annexReference = "Art. 32(1) — Default Category";
  let conformityModule: ConformityModule = "Module A — Internal Control (Self-Assessment)";
  let requiresNotifiedBody = false;

  if (!category) {
    rationale.push(
      "Product does not match any Annex III (Important) or Annex IV (Critical) category — treated as Default under Art. 32(1)."
    );
    rationale.push(
      "Eligible for Module A internal control (self-assessment), Annex VII technical documentation, and Annex V EU Declaration of Conformity."
    );
  } else if (category.tier === "important_class_1") {
    tier = "important_class_1";
    label = `Important Class I — #${category.number} ${category.title}`;
    annexReference = `Annex III, Class I (${category.number})`;
    if (profile.appliesHarmonizedStandardsFull) {
      conformityModule = "Module A (Harmonized Standards Required) or Module B+C / Module H";
      requiresNotifiedBody = false;
      rationale.push(
        `Matches Annex III Class I (#${category.number}: ${category.title}). Full application of EU harmonized standards, common specifications, or a European cybersecurity scheme enables Module A self-assessment (Art. 32(2)).`
      );
    } else {
      conformityModule = "Module B+C / Module H (Mandatory Notified Body)";
      requiresNotifiedBody = true;
      rationale.push(
        `Matches Annex III Class I (#${category.number}: ${category.title}). Because harmonized standards are NOT applied in full, Art. 32(2) mandates third-party conformity assessment via a Notified Body (Module B+C or Module H).`
      );
    }
  } else if (category.tier === "important_class_2") {
    tier = "important_class_2";
    label = `Important Class II — #${category.number} ${category.title}`;
    annexReference = `Annex III, Class II (${category.number})`;
    conformityModule = "Module B+C / Module H (Mandatory Notified Body)";
    requiresNotifiedBody = true;
    rationale.push(
      `Matches Annex III Class II (#${category.number}: ${category.title}). Art. 32(3) requires mandatory third-party conformity assessment (Module B+C, Module H, or European cybersecurity certification).`
    );
  } else if (category.tier === "critical") {
    tier = "critical";
    label = `Critical Product — #${category.number} ${category.title}`;
    annexReference = `Annex IV, Critical (${category.number})`;
    conformityModule = "EU Cybersecurity Certification Scheme (EUCC) / Notified Body";
    requiresNotifiedBody = true;
    rationale.push(
      `Matches Annex IV Critical (#${category.number}: ${category.title}). Highest CRA risk tier — subject to European cybersecurity certification schemes under Regulation (EU) 2019/881 (or mandatory Notified Body assessment where no scheme applies).`
    );
  }

  const requiresEuAuthorizedRep = profile.role === "manufacturer_non_eu" && profile.placedOnEuMarket;
  if (requiresEuAuthorizedRep) {
    rationale.push(
      "Non-EU manufacturer placing products on the EU market: designate an EU-established Authorised Representative (Art. 15) and list their name/address on Annex V DoC and user info."
    );
  }

  if (profile.isLegacyProduct) {
    rationale.push(
      "Legacy product already placed on the EU market before Dec 11, 2027: Article 14 vulnerability/incident reporting ALREADY applies since Sept 11, 2026 (Art. 69(3))."
    );
  }

  if (profile.role === "importer" || profile.role === "distributor") {
    rationale.push(
      `Role is ${profile.role.toUpperCase()}: verify manufacturer CE marking, Annex V DoC, EU contact, and Annex VII availability before making the product available (Art. 19 / Art. 20).`
    );
  }

  let supportPeriodWarning: string | null = null;
  if (profile.supportPeriodYears < 5 && profile.expectedLifetimeYears >= 5) {
    supportPeriodWarning = `Art. 13(8) requires a support period of at least 5 years unless expected product lifetime is shorter (entered lifetime: ${profile.expectedLifetimeYears}y, support: ${profile.supportPeriodYears}y).`;
  } else if (profile.supportPeriodYears < profile.expectedLifetimeYears) {
    supportPeriodWarning = `Support period (${profile.supportPeriodYears}y) is shorter than expected product lifetime (${profile.expectedLifetimeYears}y). Document technical justification in Annex VII.`;
  } else if (!profile.supportPeriodEndMonth) {
    supportPeriodWarning = "Annex II / Art. 13(19) requires displaying at least month and year (YYYY-MM) of the support period end date at purchase.";
  }

  return {
    tier,
    label,
    annexReference,
    conformityModule,
    requiresNotifiedBody,
    requiresEuAuthorizedRep,
    requiresArticle14Reporting: profile.placedOnEuMarket,
    requiresAnnexVDoC: profile.placedOnEuMarket,
    requiresAnnexVIITechFile: profile.placedOnEuMarket,
    requiresSupportDisclosure: profile.placedOnEuMarket,
    supportPeriodWarning,
    rationale,
    keyDeadlines: {
      article14Date: "2026-09-11",
      article14Active,
      fullComplianceDate: "2027-12-11",
      daysUntilFullCompliance,
    },
  };
}
