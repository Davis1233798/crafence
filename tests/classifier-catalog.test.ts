import { describe, expect, it } from "vitest";
import { ANNEX_I_REQUIREMENTS, CLASSIFICATION_CATEGORIES, classifyProduct } from "../src/engine";
import { DEMO_PRODUCTS } from "../src/data/demoProducts";

describe("CRA Catalog & Classifier", () => {
  it("contains exact statutory Annex III and IV category counts", () => {
    expect(CLASSIFICATION_CATEGORIES.filter((c) => c.tier === "important_class_1")).toHaveLength(19);
    expect(CLASSIFICATION_CATEGORIES.filter((c) => c.tier === "important_class_2")).toHaveLength(4);
    expect(CLASSIFICATION_CATEGORIES.filter((c) => c.tier === "critical")).toHaveLength(3);
    expect(ANNEX_I_REQUIREMENTS.filter((r) => r.part === "Part I")).toHaveLength(13);
    expect(ANNEX_I_REQUIREMENTS.filter((r) => r.part === "Part II")).toHaveLength(8);
  });

  it("classifies default EU product as Module A with Art. 14 active on 2026-12-19", () => {
    const res = classifyProduct(DEMO_PRODUCTS[0], "2026-12-19T12:00:00Z");
    expect(res.tier).toBe("default");
    expect(res.requiresNotifiedBody).toBe(false);
    expect(res.keyDeadlines.article14Active).toBe(true);
    expect(res.keyDeadlines.daysUntilFullCompliance).toBeGreaterThan(350);
  });

  it("allows Module A for Annex III Class I when harmonized standards are applied in full", () => {
    const res = classifyProduct(DEMO_PRODUCTS[1], "2026-12-19T12:00:00Z");
    expect(res.tier).toBe("important_class_1");
    expect(res.requiresNotifiedBody).toBe(false);
    expect(res.requiresEuAuthorizedRep).toBe(true);
  });

  it("requires Notified Body for Annex III Class I without harmonized standards and warns on <5y support", () => {
    const res = classifyProduct(DEMO_PRODUCTS[2], "2026-12-19T12:00:00Z");
    expect(res.tier).toBe("important_class_1");
    expect(res.requiresNotifiedBody).toBe(true);
    expect(res.supportPeriodWarning).toContain("at least 5 years");
  });

  it("always mandates Notified Body / EUCC for Class II and Annex IV Critical", () => {
    const class2 = classifyProduct({ ...DEMO_PRODUCTS[0], selectedCategoryId: "c2-2" });
    expect(class2.tier).toBe("important_class_2");
    expect(class2.requiresNotifiedBody).toBe(true);

    const critical = classifyProduct({ ...DEMO_PRODUCTS[0], selectedCategoryId: "cr-1" });
    expect(critical.tier).toBe("critical");
    expect(critical.requiresNotifiedBody).toBe(true);
  });

  it("recognizes non-commercial OSS exemption / steward duties", () => {
    const oss = classifyProduct({
      ...DEMO_PRODUCTS[0],
      role: "oss_steward",
      isOpenSource: true,
      monetizedOrCommercial: false,
    });
    expect(oss.tier).toBe("exempt_oss");
    expect(oss.requiresAnnexVDoC).toBe(false);
    expect(oss.requiresArticle14Reporting).toBe(true);
  });
});
