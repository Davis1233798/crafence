import type { CvssResult, CvssVector } from "./types";

function roundUp1(val: number): number {
  const intInput = Math.round(val * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000;
  }
  return (Math.floor(intInput / 10000) + 1) / 10;
}

/**
 * Computes exact FIRST CVSS v3.1 Base Score and vector string.
 */
export function computeCvss31(v: CvssVector): CvssResult {
  const avWeights = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acWeights = { L: 0.77, H: 0.44 };
  const prWeightsUnchanged = { N: 0.85, L: 0.62, H: 0.27 };
  const prWeightsChanged = { N: 0.85, L: 0.68, H: 0.5 };
  const uiWeights = { N: 0.85, R: 0.62 };
  const ciaWeights = { N: 0.0, L: 0.22, H: 0.56 };

  const av = avWeights[v.AV];
  const ac = acWeights[v.AC];
  const pr = v.S === "U" ? prWeightsUnchanged[v.PR] : prWeightsChanged[v.PR];
  const ui = uiWeights[v.UI];
  const c = ciaWeights[v.C];
  const i = ciaWeights[v.I];
  const a = ciaWeights[v.A];

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact =
    v.S === "U"
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * av * ac * pr * ui;

  let baseScore = 0;
  if (impact > 0) {
    if (v.S === "U") {
      baseScore = roundUp1(Math.min(impact + exploitability, 10));
    } else {
      baseScore = roundUp1(Math.min(1.08 * (impact + exploitability), 10));
    }
  }

  let severity: CvssResult["severity"] = "NONE";
  if (baseScore >= 9.0) severity = "CRITICAL";
  else if (baseScore >= 7.0) severity = "HIGH";
  else if (baseScore >= 4.0) severity = "MEDIUM";
  else if (baseScore > 0) severity = "LOW";

  const vectorString = `CVSS:3.1/AV:${v.AV}/AC:${v.AC}/PR:${v.PR}/UI:${v.UI}/S:${v.S}/C:${v.C}/I:${v.I}/A:${v.A}`;
  return { score: baseScore, severity, vectorString };
}
