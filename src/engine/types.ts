export type CraRiskTier = "default" | "important_class_1" | "important_class_2" | "critical" | "exempt_oss";

export type ConformityModule =
  | "Module A — Internal Control (Self-Assessment)"
  | "Module A (Harmonized Standards Required) or Module B+C / Module H"
  | "Module B+C / Module H (Mandatory Notified Body)"
  | "EU Cybersecurity Certification Scheme (EUCC) / Notified Body"
  | "Exempt — Non-commercial Open-Source (Verify Art. 24 Steward Duties)";

export type EconomicRole =
  | "manufacturer_eu"
  | "manufacturer_non_eu"
  | "importer"
  | "distributor"
  | "oss_steward"
  | "oss_commercial";

export type EvidenceStatus = "pass" | "partial" | "fail" | "not_applicable" | "unreviewed";

export interface ProductProfile {
  id: string;
  name: string;
  type: "hardware_iot" | "software_desktop" | "software_server_edge" | "firmware_embedded" | "mobile_app" | "library_sdk";
  version: string;
  uniqueId: string;
  intendedPurpose: string;
  manufacturerName: string;
  manufacturerAddress: string;
  euAuthorizedRepName: string;
  euAuthorizedRepAddress: string;
  contactEmail: string;
  securityTxtUrl: string;
  csafBaseUrl: string;
  role: EconomicRole;
  placedOnEuMarket: boolean;
  isOpenSource: boolean;
  monetizedOrCommercial: boolean;
  isLegacyProduct: boolean;
  expectedLifetimeYears: number;
  supportPeriodYears: number;
  supportPeriodEndMonth: string; // YYYY-MM
  supportJustification: string;
  selectedCategoryId: string | null;
  appliesHarmonizedStandardsFull: boolean;
  appliedStandards: string[];
  notifiedBodyName: string;
  notifiedBodyNumber: string;
  certificateId: string;
  memberStates: string[];
  signatoryName: string;
  signatoryFunction: string;
  placeOfIssue: string;
  architectureSummary: string;
  updateMechanismSummary: string;
  cvdPolicySummary: string;
  productionValidationSummary: string;
  evidenceStatuses: Record<string, EvidenceStatus>;
  evidenceNotes: Record<string, string>;
}

export interface ClassificationCategory {
  id: string;
  annex: "Annex III Class I" | "Annex III Class II" | "Annex IV Critical";
  tier: CraRiskTier;
  number: number;
  title: string;
  examples: string;
  requiresNotifiedBodyAlways: boolean;
}

export interface ClassificationResult {
  tier: CraRiskTier;
  label: string;
  annexReference: string;
  conformityModule: ConformityModule;
  requiresNotifiedBody: boolean;
  requiresEuAuthorizedRep: boolean;
  requiresArticle14Reporting: boolean;
  requiresAnnexVDoC: boolean;
  requiresAnnexVIITechFile: boolean;
  requiresSupportDisclosure: boolean;
  supportPeriodWarning: string | null;
  rationale: string[];
  keyDeadlines: {
    article14Date: string;
    article14Active: boolean;
    fullComplianceDate: string;
    daysUntilFullCompliance: number;
  };
}

export interface AnnexRequirement {
  id: string;
  part: "Part I" | "Part II";
  citation: string;
  title: string;
  summary: string;
  evidenceExpected: string;
  autoRuleIds: string[];
}

export type SbomFormat = "cyclonedx-json" | "spdx-json" | "package-lock" | "cargo-lock" | "go-sum" | "requirements-txt" | "pom-xml" | "unknown";

export interface SbomComponent {
  id: string;
  name: string;
  version: string;
  supplier: string;
  purl: string;
  cpe: string;
  license: string;
  hashes: Record<string, string>; // algorithm -> digest
  dependencies: string[];
  isTopLevel: boolean;
  type: "library" | "application" | "firmware" | "operating-system" | "device" | "container" | "framework";
}

export interface SbomDocument {
  format: SbomFormat;
  specVersion: string;
  serialNumber: string;
  timestamp: string;
  author: string;
  toolName: string;
  rootName: string;
  rootVersion: string;
  components: SbomComponent[];
  hasDependencyGraph: boolean;
  hasEmbeddedVulnerabilities: boolean;
  sourceFileName: string;
  parseWarnings: string[];
}

export type CheckSeverity = "critical" | "high" | "medium" | "low";

export interface BsiRuleResult {
  id: string;
  reference: string;
  title: string;
  severity: CheckSeverity;
  status: "pass" | "warn" | "fail";
  passedCount: number;
  totalCount: number;
  details: string;
  remediation: string;
}

export interface BsiAuditReport {
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  craMinimumMet: boolean;
  bsiTr03183Compliant: boolean;
  componentCount: number;
  topLevelCount: number;
  transitiveCount: number;
  withPurlCount: number;
  withSha512Count: number;
  withLicenseCount: number;
  withSupplierCount: number;
  formatLabel: string;
  specVersion: string;
  rules: BsiRuleResult[];
}

export interface ScannableFile {
  path: string;
  content: string;
}

export interface ScanFinding {
  id: string;
  ruleId: string;
  title: string;
  severity: CheckSeverity;
  citation: string;
  filePath: string;
  line: number;
  snippet: string;
  message: string;
  remediation: string;
  cwe?: string;
}

export interface ScanRuleMeta {
  id: string;
  title: string;
  severity: CheckSeverity;
  citation: string;
  cwe?: string;
  description: string;
  remediation: string;
}

export interface ScanReport {
  filesScanned: number;
  linesScanned: number;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  counts: Record<CheckSeverity, number>;
  findings: ScanFinding[];
  passedControls: string[];
  hasSecurityTxt: boolean;
  hasSecurityMd: boolean;
  hasSbomFile: boolean;
  hasCsafMetadata: boolean;
}

export type CvssAV = "N" | "A" | "L" | "P";
export type CvssAC = "L" | "H";
export type CvssPR = "N" | "L" | "H";
export type CvssUI = "N" | "R";
export type CvssS = "U" | "C";
export type CvssCIA = "N" | "L" | "H";

export interface CvssVector {
  AV: CvssAV;
  AC: CvssAC;
  PR: CvssPR;
  UI: CvssUI;
  S: CvssS;
  C: CvssCIA;
  I: CvssCIA;
  A: CvssCIA;
}

export interface CvssResult {
  score: number;
  severity: "NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  vectorString: string;
}

export type SrpEventType = "actively_exploited_vulnerability" | "severe_incident";
export type VexStatus = "affected" | "not_affected" | "fixed" | "under_investigation";
export type OpenVexJustification =
  | "component_not_present"
  | "vulnerable_code_not_present"
  | "vulnerable_code_cannot_be_controlled_by_adversary"
  | "vulnerable_code_not_in_execute_path"
  | "inline_mitigations_already_exist";

export interface SrpIncident {
  id: string;
  eventType: SrpEventType;
  awarenessTimestampUtc: string;
  patchAvailableTimestampUtc: string;
  notification72hSubmittedUtc: string;
  organizationName: string;
  assignedRepresentativeName: string;
  assignedRepresentativeEmail: string;
  euLoginMfaReady: boolean;
  mainEstablishmentCountry: string;
  affectedMemberStates: string[];
  productName: string;
  productVersion: string;
  affectedPurl: string;
  affectedCpe: string;
  cveId: string;
  cvss: CvssVector;
  cweId: string;
  summaryTitle: string;
  exploitNature: string;
  suspectedMaliciousAct: boolean;
  crossBorderImpact: boolean;
  impactDescription: string;
  indicatorsOfCompromise: string;
  mitigationOrPatch: string;
  rootCauseAnalysis: string;
  patchArtifactSha512: string;
  requestArt16CvdDelay: boolean;
  art16DelayJustification: string;
  vexStatus: VexStatus;
  vexJustification: OpenVexJustification;
  vexImpactStatement: string;
  tlpLevel: "WHITE" | "GREEN" | "AMBER" | "RED";
  trackingStatus: "draft" | "interim" | "final";
  advisoryVersion: string;
}

export interface SrpDeadlineWindow {
  stage: "early_warning_24h" | "notification_72h" | "final_report";
  label: string;
  statutoryRef: string;
  dueUtc: string;
  remainingMs: number;
  isOverdue: boolean;
  requiredFieldsComplete: boolean;
  missingFields: string[];
}

export interface SrpEvaluation {
  windows: SrpDeadlineWindow[];
  cvss: CvssResult;
  readinessPct: number;
  blockers: string[];
  warnings: string[];
}

export interface AnnexVIIReport {
  overallScore: number;
  grade: "A" | "B" | "C" | "D" | "F";
  readyForSelfAssessment: boolean;
  sections: {
    id: string;
    number: string;
    title: string;
    citation: string;
    score: number;
    status: "complete" | "partial" | "missing";
    items: { label: string; ok: boolean; detail: string }[];
  }[];
  annexIMatrix: {
    requirement: AnnexRequirement;
    status: EvidenceStatus;
    autoDetected: boolean;
    findingCount: number;
    note: string;
  }[];
}

export interface LicensePayload {
  plan: "pro" | "team" | "enterprise";
  org: string;
  email: string;
  maxProducts: number;
  issuedAt: string;
  expiresAt: string; // ISO or "perpetual"
  licenseId: string;
  features: string[];
}

export interface LicenseVerificationResult {
  valid: boolean;
  expired: boolean;
  payload: LicensePayload | null;
  reason?: string;
}
