#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
function roundUp1(val) {
  const intInput = Math.round(val * 1e5);
  if (intInput % 1e4 === 0) {
    return intInput / 1e5;
  }
  return (Math.floor(intInput / 1e4) + 1) / 10;
}
function computeCvss31(v) {
  const avWeights = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acWeights = { L: 0.77, H: 0.44 };
  const prWeightsUnchanged = { N: 0.85, L: 0.62, H: 0.27 };
  const prWeightsChanged = { N: 0.85, L: 0.68, H: 0.5 };
  const uiWeights = { N: 0.85, R: 0.62 };
  const ciaWeights = { N: 0, L: 0.22, H: 0.56 };
  const av = avWeights[v.AV];
  const ac = acWeights[v.AC];
  const pr = v.S === "U" ? prWeightsUnchanged[v.PR] : prWeightsChanged[v.PR];
  const ui = uiWeights[v.UI];
  const c = ciaWeights[v.C];
  const i = ciaWeights[v.I];
  const a = ciaWeights[v.A];
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = v.S === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * av * ac * pr * ui;
  let baseScore = 0;
  if (impact > 0) {
    if (v.S === "U") {
      baseScore = roundUp1(Math.min(impact + exploitability, 10));
    } else {
      baseScore = roundUp1(Math.min(1.08 * (impact + exploitability), 10));
    }
  }
  let severity = "NONE";
  if (baseScore >= 9) severity = "CRITICAL";
  else if (baseScore >= 7) severity = "HIGH";
  else if (baseScore >= 4) severity = "MEDIUM";
  else if (baseScore > 0) severity = "LOW";
  const vectorString = `CVSS:3.1/AV:${v.AV}/AC:${v.AC}/PR:${v.PR}/UI:${v.UI}/S:${v.S}/C:${v.C}/I:${v.I}/A:${v.A}`;
  return { score: baseScore, severity, vectorString };
}
function asRecord(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : null;
}
function asString(v, fallback = "") {
  return typeof v === "string" ? v.trim() : fallback;
}
function asArray(v) {
  return Array.isArray(v) ? v : [];
}
function normalizeComponentType(raw) {
  const lower = raw.toLowerCase();
  if (lower === "application" || lower === "firmware" || lower === "operating-system" || lower === "device" || lower === "container" || lower === "framework") {
    return lower;
  }
  return "library";
}
function parseCycloneDx(data, fileName) {
  const warnings = [];
  const meta = asRecord(data.metadata);
  const rootComp = asRecord(meta?.component);
  const toolsRaw = meta?.tools;
  let toolName = "";
  if (Array.isArray(toolsRaw) && toolsRaw.length > 0) {
    const first = asRecord(toolsRaw[0]);
    toolName = [asString(first?.vendor), asString(first?.name)].filter(Boolean).join(" ");
  } else {
    const toolsObj = asRecord(toolsRaw);
    const comps = asArray(toolsObj?.components);
    if (comps.length > 0) {
      const first = asRecord(comps[0]);
      toolName = [asString(first?.author), asString(first?.name)].filter(Boolean).join(" ");
    }
  }
  let author = "";
  const authors = asArray(meta?.authors);
  if (authors.length > 0) {
    const first = asRecord(authors[0]);
    author = asString(first?.name) || asString(first?.email);
  }
  if (!author) {
    const supplier = asRecord(meta?.supplier);
    author = asString(supplier?.name);
  }
  if (!author && rootComp) {
    const supplier = asRecord(rootComp.supplier);
    author = asString(supplier?.name) || asString(rootComp.author);
  }
  const rootRef = asString(rootComp?.["bom-ref"]) || asString(rootComp?.purl) || asString(rootComp?.name);
  const depEdges = /* @__PURE__ */ new Map();
  const rawDeps = asArray(data.dependencies);
  for (const d of rawDeps) {
    const rec = asRecord(d);
    const ref = asString(rec?.ref);
    if (!ref) continue;
    const dependsOn = asArray(rec?.dependsOn).map((x) => asString(x)).filter(Boolean);
    depEdges.set(ref, dependsOn);
  }
  const rootDirectSet = new Set(rootRef ? depEdges.get(rootRef) ?? [] : []);
  const rawComps = asArray(data.components);
  const components = rawComps.map((raw, idx) => {
    const c = asRecord(raw) ?? {};
    const bomRef = asString(c["bom-ref"]) || asString(c.purl) || `${asString(c.name, "component")}-${idx}`;
    const hashes = {};
    for (const h of asArray(c.hashes)) {
      const hObj = asRecord(h);
      const alg = asString(hObj?.alg).toUpperCase();
      const content = asString(hObj?.content);
      if (alg && content) hashes[alg] = content;
    }
    let license = "";
    const licenses = asArray(c.licenses);
    if (licenses.length > 0) {
      const first = asRecord(licenses[0]);
      const licObj = asRecord(first?.license);
      license = asString(first?.expression) || asString(licObj?.id) || asString(licObj?.name);
    }
    const supplierObj = asRecord(c.supplier);
    const supplier = asString(supplierObj?.name) || asString(c.publisher) || asString(c.author);
    const deps = depEdges.get(bomRef) ?? [];
    const scope = asString(c.scope).toLowerCase();
    const isTopLevel = rootDirectSet.size > 0 ? rootDirectSet.has(bomRef) : scope === "required" || idx < Math.min(rawComps.length, 5);
    return {
      id: bomRef,
      name: asString(c.name, `unknown-${idx}`),
      version: asString(c.version),
      supplier,
      purl: asString(c.purl),
      cpe: asString(c.cpe),
      license,
      hashes,
      dependencies: deps,
      isTopLevel,
      type: normalizeComponentType(asString(c.type, "library"))
    };
  });
  if (rawComps.length === 0) {
    warnings.push("No entries found in CycloneDX `components` array.");
  }
  return {
    format: "cyclonedx-json",
    specVersion: asString(data.specVersion, "unknown"),
    serialNumber: asString(data.serialNumber),
    timestamp: asString(meta?.timestamp),
    author,
    toolName,
    rootName: asString(rootComp?.name, fileName.replace(/\.json$/i, "")),
    rootVersion: asString(rootComp?.version, "1.0.0"),
    components,
    hasDependencyGraph: rawDeps.length > 0,
    hasEmbeddedVulnerabilities: asArray(data.vulnerabilities).length > 0,
    sourceFileName: fileName,
    parseWarnings: warnings
  };
}
function parseSpdx(data, fileName) {
  const warnings = [];
  const graph = asArray(data["@graph"]);
  const isV3 = graph.length > 0 || asString(data["@context"]).includes("spdx.org/rdf/3");
  if (isV3) {
    const pkgs = graph.filter((node) => {
      const rec = asRecord(node);
      const t = asString(rec?.type);
      return t === "software_Package" || t === "Package" || t.endsWith("Package");
    });
    const rels2 = graph.filter((node) => {
      const rec = asRecord(node);
      return asString(rec?.type).toLowerCase().includes("relationship");
    });
    const depMap2 = /* @__PURE__ */ new Map();
    for (const r of rels2) {
      const rec = asRecord(r);
      const from = asString(rec?.from);
      const to = asArray(rec?.to).map((x) => asString(x)).filter(Boolean);
      if (from && to.length > 0) {
        depMap2.set(from, [...depMap2.get(from) ?? [], ...to]);
      }
    }
    const creationInfo = asRecord(
      graph.find((n) => asString(asRecord(n)?.type) === "CreationInfo")
    );
    const context = asString(data["@context"]);
    const versionMatch = context.match(/3\.\d+(?:\.\d+)?/);
    const components2 = pkgs.map((raw, idx) => {
      const p = asRecord(raw) ?? {};
      const spdxId = asString(p.spdxId) || `pkg-${idx}`;
      const hashes = {};
      for (const v of asArray(p.verifiedUsing)) {
        const vr = asRecord(v);
        const alg = asString(vr?.algorithm).toUpperCase().replace("SHA512", "SHA-512").replace("SHA256", "SHA-256");
        const val = asString(vr?.hashValue);
        if (alg && val) hashes[alg] = val;
      }
      const extIds = asArray(p.externalIdentifier);
      let purl = asString(p.packageUrl);
      let cpe = "";
      for (const e of extIds) {
        const er = asRecord(e);
        const t = asString(er?.externalIdentifierType).toLowerCase();
        if (t.includes("purl") && !purl) purl = asString(er?.identifier);
        if (t.includes("cpe")) cpe = asString(er?.identifier);
      }
      return {
        id: spdxId,
        name: asString(p.name, `pkg-${idx}`),
        version: asString(p.packageVersion),
        supplier: asString(p.suppliedBy) || asString(p.originatedBy),
        purl,
        cpe,
        license: asString(p.declaredLicense) || asString(p.concludedLicense),
        hashes,
        dependencies: depMap2.get(spdxId) ?? [],
        isTopLevel: idx < 5,
        type: "library"
      };
    });
    return {
      format: "spdx-json",
      specVersion: versionMatch ? versionMatch[0] : "3.0.1",
      serialNumber: asString(data.spdxId),
      timestamp: asString(creationInfo?.created),
      author: asArray(creationInfo?.createdBy).map((x) => asString(x)).filter(Boolean).join(", "),
      toolName: asArray(creationInfo?.createdUsing).map((x) => asString(x)).filter(Boolean).join(", "),
      rootName: fileName.replace(/\.json$/i, ""),
      rootVersion: "1.0.0",
      components: components2,
      hasDependencyGraph: rels2.length > 0,
      hasEmbeddedVulnerabilities: false,
      sourceFileName: fileName,
      parseWarnings: warnings
    };
  }
  const creation = asRecord(data.creationInfo);
  const creators = asArray(creation?.creators).map((x) => asString(x));
  const author = creators.find((c) => c.startsWith("Organization:") || c.startsWith("Person:")) ?? "";
  const toolName = creators.find((c) => c.startsWith("Tool:")) ?? "";
  const depMap = /* @__PURE__ */ new Map();
  const rels = asArray(data.relationships);
  for (const r of rels) {
    const rec = asRecord(r);
    if (asString(rec?.relationshipType) === "DEPENDS_ON") {
      const from = asString(rec?.spdxElementId);
      const to = asString(rec?.relatedSpdxElement);
      if (from && to) depMap.set(from, [...depMap.get(from) ?? [], to]);
    }
  }
  const rawPkgs = asArray(data.packages);
  const components = rawPkgs.map((raw, idx) => {
    const p = asRecord(raw) ?? {};
    const id = asString(p.SPDXID) || `SPDXRef-${idx}`;
    const hashes = {};
    for (const cs of asArray(p.checksums)) {
      const csr = asRecord(cs);
      const alg = asString(csr?.algorithm).toUpperCase().replace("SHA512", "SHA-512").replace("SHA256", "SHA-256");
      const val = asString(csr?.checksumValue);
      if (alg && val) hashes[alg] = val;
    }
    let purl = "";
    let cpe = "";
    for (const ref of asArray(p.externalRefs)) {
      const rr = asRecord(ref);
      const rt = asString(rr?.referenceType).toLowerCase();
      if (rt === "purl") purl = asString(rr?.referenceLocator);
      if (rt.includes("cpe")) cpe = asString(rr?.referenceLocator);
    }
    return {
      id,
      name: asString(p.name, `package-${idx}`),
      version: asString(p.versionInfo),
      supplier: asString(p.supplier).replace(/^(Organization|Person):\s*/i, ""),
      purl,
      cpe,
      license: asString(p.licenseConcluded) !== "NOASSERTION" ? asString(p.licenseConcluded) : asString(p.licenseDeclared),
      hashes,
      dependencies: depMap.get(id) ?? [],
      isTopLevel: idx < 5,
      type: "library"
    };
  });
  if (rawPkgs.length === 0) {
    warnings.push("No entries found in SPDX `packages` array.");
  }
  return {
    format: "spdx-json",
    specVersion: asString(data.spdxVersion).replace(/^SPDX-/i, "") || "2.3",
    serialNumber: asString(data.documentNamespace),
    timestamp: asString(creation?.created),
    author: author.replace(/^(Organization|Person):\s*/i, ""),
    toolName: toolName.replace(/^Tool:\s*/i, ""),
    rootName: asString(data.name, fileName.replace(/\.json$/i, "")),
    rootVersion: "1.0.0",
    components,
    hasDependencyGraph: rels.length > 0,
    hasEmbeddedVulnerabilities: false,
    sourceFileName: fileName,
    parseWarnings: warnings
  };
}
function parsePackageLock(data, fileName) {
  const packages = asRecord(data.packages);
  const rootName = asString(data.name, "npm-application");
  const rootVersion = asString(data.version, "1.0.0");
  const components = [];
  const rootDeps = /* @__PURE__ */ new Set();
  if (packages) {
    const rootPkg = asRecord(packages[""]);
    for (const depName of Object.keys(asRecord(rootPkg?.dependencies) ?? {})) {
      rootDeps.add(depName);
    }
    for (const [pkgPath, rawVal] of Object.entries(packages)) {
      if (!pkgPath) continue;
      const p = asRecord(rawVal);
      if (!p) continue;
      const nameParts = pkgPath.split("node_modules/");
      const name = nameParts[nameParts.length - 1] || pkgPath;
      const version = asString(p.version);
      const purl = version ? `pkg:npm/${name.startsWith("@") ? name.replace("/", "%2F") : name}@${version}` : "";
      const integrity = asString(p.integrity);
      const hashes = {};
      if (integrity.startsWith("sha512-")) {
        hashes["SHA-512"] = integrity.slice("sha512-".length);
      } else if (integrity.startsWith("sha256-")) {
        hashes["SHA-256"] = integrity.slice("sha256-".length);
      }
      const depKeys = Object.keys(asRecord(p.dependencies) ?? {});
      const isTopLevel = pkgPath === `node_modules/${name}` && (rootDeps.size === 0 || rootDeps.has(name));
      components.push({
        id: purl || `${name}@${version}`,
        name,
        version,
        supplier: "",
        purl,
        cpe: "",
        license: asString(p.license),
        hashes,
        dependencies: depKeys.map((d) => `pkg:npm/${d}`),
        isTopLevel,
        type: "library"
      });
    }
  } else if (asRecord(data.dependencies)) {
    const deps = asRecord(data.dependencies) ?? {};
    for (const [name, rawVal] of Object.entries(deps)) {
      const p = asRecord(rawVal) ?? {};
      const version = asString(p.version);
      const purl = version ? `pkg:npm/${name.startsWith("@") ? name.replace("/", "%2F") : name}@${version}` : "";
      const integrity = asString(p.integrity);
      const hashes = {};
      if (integrity.startsWith("sha512-")) hashes["SHA-512"] = integrity.slice(7);
      components.push({
        id: purl || name,
        name,
        version,
        supplier: "",
        purl,
        cpe: "",
        license: "",
        hashes,
        dependencies: Object.keys(asRecord(p.requires) ?? {}).map((d) => `pkg:npm/${d}`),
        isTopLevel: true,
        type: "library"
      });
    }
  }
  return {
    format: "package-lock",
    specVersion: `lockfile-v${String(data.lockfileVersion ?? "1")}`,
    serialNumber: "",
    timestamp: "",
    author: "",
    toolName: "crafence-lockfile-importer",
    rootName,
    rootVersion,
    components,
    hasDependencyGraph: components.some((c) => c.dependencies.length > 0),
    hasEmbeddedVulnerabilities: false,
    sourceFileName: fileName,
    parseWarnings: [
      "Converted from npm package-lock.json — supplier metadata and standard SBOM document headers must be populated before Annex VII submission."
    ]
  };
}
function parseCargoLock(content, fileName) {
  const blocks = content.split(/\[\[package\]\]/g).slice(1);
  const components = [];
  for (const block of blocks) {
    const name = block.match(/^\s*name\s*=\s*"([^"]+)"/m)?.[1] ?? "";
    const version = block.match(/^\s*version\s*=\s*"([^"]+)"/m)?.[1] ?? "";
    const checksum = block.match(/^\s*checksum\s*=\s*"([^"]+)"/m)?.[1] ?? "";
    if (!name) continue;
    const depsBlock = block.match(/dependencies\s*=\s*\[([\s\S]*?)\]/m)?.[1] ?? "";
    const deps = Array.from(depsBlock.matchAll(/"([^"]+)"/g)).map((m) => m[1]);
    const purl = version ? `pkg:cargo/${name}@${version}` : "";
    components.push({
      id: purl || name,
      name,
      version,
      supplier: "",
      purl,
      cpe: "",
      license: "",
      hashes: checksum ? { "SHA-256": checksum } : {},
      dependencies: deps,
      isTopLevel: deps.length > 0 || components.length < 5,
      type: "library"
    });
  }
  return {
    format: "cargo-lock",
    specVersion: "Cargo.lock",
    serialNumber: "",
    timestamp: "",
    author: "",
    toolName: "crafence-lockfile-importer",
    rootName: components[0]?.name ?? fileName,
    rootVersion: components[0]?.version ?? "0.1.0",
    components,
    hasDependencyGraph: components.some((c) => c.dependencies.length > 0),
    hasEmbeddedVulnerabilities: false,
    sourceFileName: fileName,
    parseWarnings: ["Cargo.lock provides SHA-256 checksums, not SHA-512, and omits licenses/suppliers."]
  };
}
function parseGoSum(content, fileName) {
  const seen = /* @__PURE__ */ new Set();
  const components = [];
  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 3) continue;
    const [mod, verRaw, hashRaw] = parts;
    const version = verRaw.replace(/\/go\.mod$/, "");
    const key = `${mod}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const purl = `pkg:golang/${mod}@${version}`;
    const hashes = {};
    if (hashRaw.startsWith("h1:")) hashes["SHA-256"] = hashRaw.slice(3);
    components.push({
      id: purl,
      name: mod,
      version,
      supplier: "",
      purl,
      cpe: "",
      license: "",
      hashes,
      dependencies: [],
      isTopLevel: components.length < 8,
      type: "library"
    });
  }
  return {
    format: "go-sum",
    specVersion: "go.sum",
    serialNumber: "",
    timestamp: "",
    author: "",
    toolName: "crafence-lockfile-importer",
    rootName: fileName,
    rootVersion: "1.0.0",
    components,
    hasDependencyGraph: false,
    hasEmbeddedVulnerabilities: false,
    sourceFileName: fileName,
    parseWarnings: ["go.sum lacks dependency graph edges, licenses, suppliers, and SHA-512 digests."]
  };
}
function parseRequirementsTxt(content, fileName) {
  const components = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim();
    if (!line || line.startsWith("-")) continue;
    const match = line.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:==|>=|<=|~=|!=)?([A-Za-z0-9._+-]+)?/);
    if (!match) continue;
    const name = match[1];
    const version = match[2] ?? "";
    const purl = version ? `pkg:pypi/${name.toLowerCase()}@${version}` : `pkg:pypi/${name.toLowerCase()}`;
    const hashes = {};
    const hashMatch = rawLine.match(/--hash=sha(256|512):([a-f0-9]+)/i);
    if (hashMatch) {
      hashes[`SHA-${hashMatch[1]}`] = hashMatch[2];
    }
    components.push({
      id: purl,
      name,
      version,
      supplier: "",
      purl,
      cpe: "",
      license: "",
      hashes,
      dependencies: [],
      isTopLevel: true,
      type: "library"
    });
  }
  return {
    format: "requirements-txt",
    specVersion: "pip-requirements",
    serialNumber: "",
    timestamp: "",
    author: "",
    toolName: "crafence-lockfile-importer",
    rootName: fileName,
    rootVersion: "1.0.0",
    components,
    hasDependencyGraph: false,
    hasEmbeddedVulnerabilities: false,
    sourceFileName: fileName,
    parseWarnings: ["requirements.txt lists flat dependencies without transitive edges, licenses, suppliers, or SHA-512 hashes."]
  };
}
function parsePomXml(content, fileName) {
  const deps = Array.from(content.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g));
  const components = deps.map((m, idx) => {
    const block = m[1];
    const groupId = block.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim() ?? "";
    const artifactId = block.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim() ?? `artifact-${idx}`;
    const version = block.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() ?? "";
    const name = groupId ? `${groupId}:${artifactId}` : artifactId;
    const purl = groupId && version ? `pkg:maven/${groupId}/${artifactId}@${version}` : "";
    return {
      id: purl || name,
      name,
      version,
      supplier: groupId,
      purl,
      cpe: "",
      license: "",
      hashes: {},
      dependencies: [],
      isTopLevel: true,
      type: "library"
    };
  });
  return {
    format: "pom-xml",
    specVersion: "maven-pom",
    serialNumber: "",
    timestamp: "",
    author: "",
    toolName: "crafence-lockfile-importer",
    rootName: content.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim() ?? fileName,
    rootVersion: content.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() ?? "1.0.0",
    components,
    hasDependencyGraph: false,
    hasEmbeddedVulnerabilities: false,
    sourceFileName: fileName,
    parseWarnings: ["pom.xml omits transitive dependencies, hashes, and explicit license declarations."]
  };
}
function detectSbomFormat(content, fileName = "") {
  const lower = fileName.toLowerCase();
  const trimmed = content.trim();
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed.bomFormat === "CycloneDX") return "cyclonedx-json";
      if (typeof parsed.spdxVersion === "string" || asString(parsed["@context"]).includes("spdx.org")) return "spdx-json";
      if (parsed.lockfileVersion !== void 0 || lower.endsWith("package-lock.json")) return "package-lock";
    } catch {
      return "unknown";
    }
  }
  if (lower.endsWith("cargo.lock") || trimmed.includes("[[package]]")) return "cargo-lock";
  if (lower.endsWith("go.sum") || /\sh1:[A-Za-z0-9+/]+=/.test(trimmed)) return "go-sum";
  if (lower.endsWith("pom.xml") || trimmed.includes("<project") && trimmed.includes("<dependencies>")) return "pom-xml";
  if (lower.includes("requirements") || /^[A-Za-z0-9._-]+\s*==\s*[A-Za-z0-9._+-]+/m.test(trimmed)) return "requirements-txt";
  return "unknown";
}
function parseSbom(content, fileName = "sbom.json") {
  const format = detectSbomFormat(content, fileName);
  if (format === "cyclonedx-json") {
    return parseCycloneDx(JSON.parse(content), fileName);
  }
  if (format === "spdx-json") {
    return parseSpdx(JSON.parse(content), fileName);
  }
  if (format === "package-lock") {
    return parsePackageLock(JSON.parse(content), fileName);
  }
  if (format === "cargo-lock") return parseCargoLock(content, fileName);
  if (format === "go-sum") return parseGoSum(content, fileName);
  if (format === "pom-xml") return parsePomXml(content, fileName);
  if (format === "requirements-txt") return parseRequirementsTxt(content, fileName);
  return {
    format: "unknown",
    specVersion: "unknown",
    serialNumber: "",
    timestamp: "",
    author: "",
    toolName: "",
    rootName: fileName,
    rootVersion: "",
    components: [],
    hasDependencyGraph: false,
    hasEmbeddedVulnerabilities: false,
    sourceFileName: fileName,
    parseWarnings: ["Unrecognized SBOM or lockfile format. Supported: CycloneDX JSON, SPDX 2.3/3.0.1 JSON, package-lock.json, Cargo.lock, go.sum, requirements.txt, pom.xml."]
  };
}
function compareSemverLoose(version, minMajor, minMinor, minPatch = 0) {
  const m = version.match(/(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!m) return false;
  const maj = Number(m[1]);
  const min = Number(m[2]);
  const pat = Number(m[3] ?? 0);
  if (maj !== minMajor) return maj > minMajor;
  if (min !== minMinor) return min > minMinor;
  return pat >= minPatch;
}
function formatLabelOf(doc) {
  switch (doc.format) {
    case "cyclonedx-json":
      return `CycloneDX JSON (${doc.specVersion})`;
    case "spdx-json":
      return `SPDX JSON (${doc.specVersion})`;
    case "package-lock":
      return `npm package-lock.json (${doc.specVersion})`;
    case "cargo-lock":
      return "Cargo.lock (Rust)";
    case "go-sum":
      return "go.sum (Go)";
    case "requirements-txt":
      return "requirements.txt (Python)";
    case "pom-xml":
      return "pom.xml (Maven)";
    default:
      return "Unknown format";
  }
}
function auditSbomAgainstBsi(doc) {
  const total = doc.components.length;
  const topLevelCount = doc.components.filter((c) => c.isTopLevel).length;
  const transitiveCount = total - topLevelCount;
  const withPurlOrCpe = doc.components.filter((c) => Boolean(c.purl || c.cpe)).length;
  const withPurlCount = doc.components.filter((c) => Boolean(c.purl)).length;
  const withSha512Count = doc.components.filter(
    (c) => Object.keys(c.hashes).some((k) => k.toUpperCase().replace(/-/g, "") === "SHA512")
  ).length;
  const withAnyHashCount = doc.components.filter((c) => Object.keys(c.hashes).length > 0).length;
  const withLicenseCount = doc.components.filter((c) => Boolean(c.license)).length;
  const withSupplierCount = doc.components.filter((c) => Boolean(c.supplier)).length;
  const withVersionCount = doc.components.filter((c) => Boolean(c.version)).length;
  const isCycloneValid = doc.format === "cyclonedx-json" && compareSemverLoose(doc.specVersion, 1, 6, 0);
  const isSpdxValid = doc.format === "spdx-json" && compareSemverLoose(doc.specVersion, 3, 0, 1);
  const specCompliant = isCycloneValid || isSpdxValid;
  const rules = [
    {
      id: "BSI-FMT-01",
      reference: "BSI TR-03183-2 §5.1",
      title: "Standard format & minimum schema version (CycloneDX ≥ 1.6 / SPDX ≥ 3.0.1)",
      severity: "critical",
      status: specCompliant ? "pass" : doc.format === "cyclonedx-json" || doc.format === "spdx-json" ? "warn" : "fail",
      passedCount: specCompliant ? 1 : 0,
      totalCount: 1,
      details: specCompliant ? `Compliant machine-readable format detected: ${formatLabelOf(doc)}.` : `Detected ${formatLabelOf(doc)}. BSI TR-03183-2 v2.1.0 requires CycloneDX ≥ 1.6 or SPDX ≥ 3.0.1 in JSON/XML.`,
      remediation: "Export or upgrade this SBOM to CycloneDX 1.6 JSON (or SPDX 3.0.1 JSON) using CRAFence's converter."
    },
    {
      id: "BSI-META-01",
      reference: "BSI TR-03183-2 §5.2.1",
      title: "Document metadata (author, ISO-8601 timestamp, serial number)",
      severity: "medium",
      status: doc.author && doc.timestamp ? "pass" : doc.author || doc.timestamp ? "warn" : "fail",
      passedCount: [doc.author, doc.timestamp, doc.serialNumber].filter(Boolean).length,
      totalCount: 3,
      details: `author: ${doc.author || "missing"}, timestamp: ${doc.timestamp || "missing"}, serial: ${doc.serialNumber ? "present" : "missing"}.`,
      remediation: "Populate metadata.authors / metadata.supplier, metadata.timestamp (UTC ISO-8601), and a UUID URN serialNumber."
    },
    {
      id: "BSI-COMP-01",
      reference: "CRA Annex I, Part II(1) & BSI §5.2.2",
      title: "Component names and versions populated",
      severity: "high",
      status: total > 0 && withVersionCount === total ? "pass" : total > 0 && withVersionCount > 0 ? "warn" : "fail",
      passedCount: withVersionCount,
      totalCount: Math.max(total, 1),
      details: `${withVersionCount}/${total} components include explicit version identifiers.`,
      remediation: "Pin exact resolved versions for every top-level and transitive component."
    },
    {
      id: "BSI-ID-01",
      reference: "BSI TR-03183-2 §5.2.2",
      title: "Unique identifiers (purl or CPE)",
      severity: "high",
      status: total > 0 && withPurlOrCpe === total ? "pass" : withPurlOrCpe > 0 ? "warn" : "fail",
      passedCount: withPurlOrCpe,
      totalCount: Math.max(total, 1),
      details: `${withPurlOrCpe}/${total} components carry a purl or CPE identifier (${withPurlCount} with purl).`,
      remediation: "Assign canonical Package URLs (pkg:npm/..., pkg:cargo/..., pkg:oci/...) for deterministic EUVD/CVE matching."
    },
    {
      id: "BSI-HASH-01",
      reference: "BSI TR-03183-2 §5.2.2 (v2.1.0)",
      title: "SHA-512 cryptographic integrity hashes",
      severity: "high",
      status: total > 0 && withSha512Count === total ? "pass" : withSha512Count > 0 || withAnyHashCount > 0 ? "warn" : "fail",
      passedCount: withSha512Count,
      totalCount: Math.max(total, 1),
      details: `${withSha512Count}/${total} components include SHA-512 digests (${withAnyHashCount}/${total} have any hash).`,
      remediation: "Compute and embed SHA-512 digests for all deployable artifacts during CI builds."
    },
    {
      id: "BSI-SUP-01",
      reference: "BSI TR-03183-2 §5.2.2",
      title: "Component creator / supplier disclosed",
      severity: "medium",
      status: total > 0 && withSupplierCount === total ? "pass" : withSupplierCount > 0 ? "warn" : "fail",
      passedCount: withSupplierCount,
      totalCount: Math.max(total, 1),
      details: `${withSupplierCount}/${total} components identify their creator or supplier.`,
      remediation: "Populate component.supplier.name (or publisher) for every dependency to satisfy supply-chain traceability."
    },
    {
      id: "BSI-LIC-01",
      reference: "BSI TR-03183-2 §5.2.2",
      title: "License disclosure per component",
      severity: "medium",
      status: total > 0 && withLicenseCount === total ? "pass" : withLicenseCount > 0 ? "warn" : "fail",
      passedCount: withLicenseCount,
      totalCount: Math.max(total, 1),
      details: `${withLicenseCount}/${total} components declare an SPDX license ID/expression.`,
      remediation: "Record accurate SPDX license expressions for all shipped software components."
    },
    {
      id: "BSI-DEP-01",
      reference: "BSI TR-03183-2 §4 / §5.2.2",
      title: "Recursive dependency relationship graph",
      severity: "high",
      status: doc.hasDependencyGraph && transitiveCount > 0 ? "pass" : doc.hasDependencyGraph ? "warn" : "fail",
      passedCount: doc.hasDependencyGraph ? 1 : 0,
      totalCount: 1,
      details: doc.hasDependencyGraph ? `Dependency graph present (${topLevelCount} top-level, ${transitiveCount} transitive components).` : "No dependency graph edges (`dependencies` / `relationships`) found.",
      remediation: "Include full transitive dependency edges from root product down to external boundaries."
    },
    {
      id: "BSI-VULN-01",
      reference: "BSI TR-03183-2 §4 (Decoupling)",
      title: "Vulnerability data decoupled from static SBOM",
      severity: "low",
      status: doc.hasEmbeddedVulnerabilities ? "warn" : "pass",
      passedCount: doc.hasEmbeddedVulnerabilities ? 0 : 1,
      totalCount: 1,
      details: doc.hasEmbeddedVulnerabilities ? "SBOM contains an embedded `vulnerabilities` array. BSI TR-03183-2 recommends keeping live CVE triage in separate VEX/CSAF documents." : "Clean static inventory — no stale embedded CVE statuses inside the core SBOM.",
      remediation: "Emit vulnerability statuses separately using OpenVEX v0.2.0 or CSAF 2.0 VEX."
    }
  ];
  const weights = {
    "BSI-FMT-01": 18,
    "BSI-META-01": 10,
    "BSI-COMP-01": 12,
    "BSI-ID-01": 14,
    "BSI-HASH-01": 14,
    "BSI-SUP-01": 8,
    "BSI-LIC-01": 8,
    "BSI-DEP-01": 12,
    "BSI-VULN-01": 4
  };
  let earned = 0;
  for (const r of rules) {
    const w = weights[r.id] ?? 0;
    if (r.status === "pass") earned += w;
    else if (r.status === "warn") earned += w * 0.5;
  }
  const score = total === 0 ? 0 : Math.round(earned);
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  const craMinimumMet = total > 0 && (doc.format === "cyclonedx-json" || doc.format === "spdx-json") && withVersionCount === total;
  const bsiTr03183Compliant = specCompliant && Boolean(doc.author && doc.timestamp) && withPurlOrCpe === total && withSha512Count === total && withLicenseCount === total && withSupplierCount === total && doc.hasDependencyGraph && !doc.hasEmbeddedVulnerabilities;
  return {
    score,
    grade,
    craMinimumMet,
    bsiTr03183Compliant,
    componentCount: total,
    topLevelCount,
    transitiveCount,
    withPurlCount,
    withSha512Count,
    withLicenseCount,
    withSupplierCount,
    formatLabel: formatLabelOf(doc),
    specVersion: doc.specVersion,
    rules
  };
}
function generateCycloneDx16(doc, product) {
  const rootName = product?.name || doc.rootName || "product";
  const rootVersion = product?.version || doc.rootVersion || "1.0.0";
  const rootRef = `pkg:generic/${rootName.toLowerCase().replace(/[^a-z0-9._-]+/g, "-")}@${rootVersion}`;
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const serial = doc.serialNumber?.startsWith("urn:uuid:") ? doc.serialNumber : `urn:uuid:${globalThis.crypto?.randomUUID ? globalThis.crypto.randomUUID() : "00000000-0000-4000-8000-000000000000"}`;
  const components = doc.components.map((c) => {
    const hashes = Object.entries(c.hashes).map(([alg, content]) => ({
      alg: alg.toUpperCase().replace(/^SHA(\d+)$/, "SHA-$1"),
      content
    }));
    const entry = {
      type: c.type,
      "bom-ref": c.id,
      name: c.name,
      version: c.version || "0.0.0-UNPINNED"
    };
    if (c.supplier) entry.supplier = { name: c.supplier };
    if (c.purl) entry.purl = c.purl;
    if (c.cpe) entry.cpe = c.cpe;
    if (c.license) entry.licenses = [{ expression: c.license }];
    if (hashes.length > 0) entry.hashes = hashes;
    return entry;
  });
  const dependencies = [
    {
      ref: rootRef,
      dependsOn: doc.components.filter((c) => c.isTopLevel).map((c) => c.id)
    },
    ...doc.components.map((c) => ({
      ref: c.id,
      dependsOn: c.dependencies
    }))
  ];
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: serial,
    version: 1,
    metadata: {
      timestamp: nowIso,
      tools: {
        components: [
          {
            type: "application",
            author: "CRAFence",
            name: "crafence-sbom-converter",
            version: "1.0.0"
          }
        ]
      },
      authors: [
        {
          name: product?.manufacturerName || doc.author || "REQUIRED: Manufacturer Name",
          email: product?.contactEmail || void 0
        }
      ],
      component: {
        type: product?.type === "hardware_iot" ? "device" : product?.type === "firmware_embedded" ? "firmware" : "application",
        "bom-ref": rootRef,
        name: rootName,
        version: rootVersion,
        supplier: product?.manufacturerName ? { name: product.manufacturerName } : void 0
      }
    },
    components,
    dependencies
  };
}
const SCAN_RULE_CATALOG = [
  {
    id: "CRA-CRED-01",
    title: "Default or weak hardcoded password",
    severity: "critical",
    citation: "Annex I, Part I(2)(b)",
    cwe: "CWE-798",
    description: "Detects hardcoded default credentials such as admin/admin, password=..., or root passwords.",
    remediation: "Remove default passwords; require unique per-device credentials or first-boot provisioning."
  },
  {
    id: "CRA-CRED-02",
    title: "Hardcoded API key or private key material",
    severity: "critical",
    citation: "Annex I, Part I(2)(b) & (e)",
    cwe: "CWE-321",
    description: "Detects embedded PEM private keys, AWS/Stripe/GitHub tokens, or signing secrets.",
    remediation: "Load secrets at runtime from a hardware keystore, TPM, or secrets manager and rotate exposed keys."
  },
  {
    id: "CRA-TLS-01",
    title: "TLS certificate verification disabled",
    severity: "critical",
    citation: "Annex I, Part I(2)(e)",
    cwe: "CWE-295",
    description: "Detects rejectUnauthorized: false, InsecureSkipVerify: true, verify=False, or curl -k.",
    remediation: "Enable strict X.509 certificate and hostname verification with pinned/trusted CA stores."
  },
  {
    id: "CRA-TLS-02",
    title: "Plaintext HTTP or legacy Telnet/FTP endpoint",
    severity: "high",
    citation: "Annex I, Part I(2)(e)",
    cwe: "CWE-319",
    description: "Detects plaintext remote endpoints or unencrypted management protocols (telnet, ftp, port 23).",
    remediation: "Enforce TLS 1.2+/1.3 (HTTPS/SSH/SFTP/MQTTS) for all external and control-plane links."
  },
  {
    id: "CRA-CRYPTO-01",
    title: "Weak/deprecated hash or cipher (MD5/SHA-1/RC4/DES)",
    severity: "high",
    citation: "Annex I, Part I(2)(e) & (f)",
    cwe: "CWE-327",
    description: "Flags deprecated cryptographic primitives unsuitable for integrity or confidentiality.",
    remediation: "Migrate to SHA-256/SHA-512, AES-256-GCM, ChaCha20-Poly1305, and Ed25519/ECDSA P-256+."
  },
  {
    id: "CRA-CRYPTO-02",
    title: "Deprecated TLS 1.0/1.1 protocol allowed",
    severity: "high",
    citation: "Annex I, Part I(2)(e)",
    cwe: "CWE-326",
    description: "Detects explicit configuration enabling TLSv1.0, TLSv1.1, or SSLv3.",
    remediation: "Restrict minimum protocol version to TLS 1.2 (prefer TLS 1.3)."
  },
  {
    id: "CRA-UPD-01",
    title: "Unsigned or unverified firmware/software update",
    severity: "critical",
    citation: "Annex I, Part I(2)(c) & Part II(7)",
    cwe: "CWE-494",
    description: "Detects OTA/auto-update routines disabling signature checks or piping curl directly to sh.",
    remediation: "Verify detached cryptographic signatures (Ed25519/RSA-PSS/Sigstore) and SHA-512 before applying updates."
  },
  {
    id: "CRA-UPD-02",
    title: "Insecure container/dependency floating tag (:latest)",
    severity: "medium",
    citation: "Annex I, Part I(2)(f) & Part II(1)",
    cwe: "CWE-1104",
    description: "Detects Dockerfile FROM ...:latest without digest pinning, impeding SBOM reproducibility.",
    remediation: "Pin base images to immutable SHA-256 digests and track them in the product SBOM."
  },
  {
    id: "CRA-AUTH-01",
    title: "Unauthenticated bind to 0.0.0.0 or PermitRootLogin yes",
    severity: "high",
    citation: "Annex I, Part I(2)(d) & (b)",
    cwe: "CWE-306",
    description: "Detects insecure SSH root login or password-less admin/API bindings exposed globally.",
    remediation: "Disable root SSH login, enforce MFA/key auth, and bind internal services to loopback/private VLANs."
  },
  {
    id: "CRA-AUTH-02",
    title: "Permissive wildcard CORS with credentials",
    severity: "medium",
    citation: "Annex I, Part I(2)(d)",
    cwe: "CWE-942",
    description: "Detects Access-Control-Allow-Origin: * or overly permissive origin callbacks.",
    remediation: "Restrict allowed origins to an explicit allowlist."
  },
  {
    id: "CRA-INJ-01",
    title: "Dynamic code execution or shell interpolation",
    severity: "high",
    citation: "Annex I, Part I(2)(f)",
    cwe: "CWE-78",
    description: "Detects eval(), new Function(), shell: true, or os.system() risks.",
    remediation: "Use parameterized subprocess arrays (execFile without shell) and eliminate dynamic eval."
  },
  {
    id: "CRA-INJ-02",
    title: "Unsafe deserialization primitive",
    severity: "high",
    citation: "Annex I, Part I(2)(f)",
    cwe: "CWE-502",
    description: "Detects yaml.load (unsafe), pickle.loads, or BinaryFormatter usage.",
    remediation: "Use safe parsers (yaml.safe_load, JSON schemas, typed protobufs)."
  },
  {
    id: "CRA-DBG-01",
    title: "Debug / dev endpoint enabled in config",
    severity: "medium",
    citation: "Annex I, Part I(2)(b) & (j)",
    cwe: "CWE-489",
    description: "Detects DEBUG=true, debug: true, or exposed telnet/gdb/pprof diagnostic flags.",
    remediation: "Disable debug mode and strip diagnostic interfaces from production release builds."
  },
  {
    id: "CRA-NET-01",
    title: "Broad network exposure / container privileged mode",
    severity: "high",
    citation: "Annex I, Part I(2)(j)",
    cwe: "CWE-250",
    description: "Detects privileged: true, network_mode: host, or CAP_ALL in deployment manifests.",
    remediation: "Drop unnecessary Linux capabilities, avoid privileged containers, and isolate namespaces."
  },
  {
    id: "CRA-PRIV-02",
    title: "Container or service running as root user",
    severity: "medium",
    citation: "Annex I, Part I(2)(k)",
    cwe: "CWE-250",
    description: "Detects explicit USER root or User=root configurations.",
    remediation: "Run services under dedicated non-root, least-privilege UIDs."
  },
  {
    id: "CRA-CFG-01",
    title: "Insecure world-writable file permissions (chmod 777)",
    severity: "medium",
    citation: "Annex I, Part I(2)(b)",
    cwe: "CWE-732",
    description: "Detects chmod 777 / 0777 granting arbitrary write/execute permissions.",
    remediation: "Restrict file permissions to least privilege (e.g., 0640 for configs, 0750 for binaries)."
  },
  {
    id: "CRA-LOG-01",
    title: "Access/security logging explicitly disabled",
    severity: "medium",
    citation: "Annex I, Part I(2)(l)",
    cwe: "CWE-778",
    description: "Detects access_log off or audit logging explicitly disabled in server/gateway configs.",
    remediation: "Enable structured security event logging with opt-out controls and tamper-evident retention."
  },
  {
    id: "CRA-CVD-01",
    title: "Missing RFC 9116 /.well-known/security.txt",
    severity: "high",
    citation: "Annex I, Part II(5)",
    description: "No security.txt file detected in scanned repository for public vulnerability intake.",
    remediation: "Publish /.well-known/security.txt with Contact, Expires, Policy, and CSAF fields (export via CRAFence)."
  },
  {
    id: "CRA-CVD-02",
    title: "Missing SECURITY.md / Coordinated Vulnerability Disclosure policy",
    severity: "medium",
    citation: "Annex I, Part II(5)",
    description: "No SECURITY.md or CVD policy file detected in repository root.",
    remediation: "Add SECURITY.md describing coordinated disclosure channels, triage SLAs, and safe harbor terms."
  },
  {
    id: "CRA-SBOM-01",
    title: "Missing machine-readable SBOM artifact",
    severity: "high",
    citation: "Annex I, Part II(1)",
    description: "No CycloneDX or SPDX SBOM file detected in repository.",
    remediation: "Generate and version a CycloneDX 1.6+ or SPDX 3.0.1+ SBOM in CI."
  },
  {
    id: "CRA-CSAF-01",
    title: "Missing CSAF 2.0 provider metadata",
    severity: "low",
    citation: "Annex I, Part II(4)",
    description: "No /.well-known/csaf/provider-metadata.json found for machine-readable advisories.",
    remediation: "Host CSAF 2.0 provider metadata alongside published security advisories."
  }
];
const REGEX_RULES = [
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-CRED-01"),
    pattern: /(?:password|passwd|default_pass|admin_pass|ADMIN_PASSWORD|DB_PASSWORD)\s*[:=]\s*["']?(?:admin|password|123456|root|changeme|default|toor|pass1234)["']?/i,
    excludeCommentLines: true
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-CRED-02"),
    pattern: /(?:-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{30,})/
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-TLS-01"),
    pattern: /(?:rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|curl\s+[^#\n]*\s-(?:k|-insecure)\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0)/i,
    excludeCommentLines: true
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-TLS-02"),
    pattern: /(?:http:\/\/(?!127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|example\.com|openvex\.dev|schemas\.|www\.w3\.org|cyclonedx\.org)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|telnet\s+\d|telnetd\b|enable_telnet\s*[:=]\s*true|ftp:\/\/)/i,
    excludeCommentLines: true
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-CRYPTO-01"),
    pattern: /(?:createHash\(\s*["'](?:md5|sha1)["']\s*\)|hashlib\.(?:md5|sha1)\(|DES-CBC|RC4\b|cipher\s*[:=]\s*["']?(?:des|rc4|ecb))/i,
    excludeCommentLines: true
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-CRYPTO-02"),
    pattern: /\b(?:TLSv1(?:\.0|\.1)?|SSLv[23]|tls1_0|tls1_1|MinVersion:\s*tls\.VersionTLS1[01])\b/,
    excludeCommentLines: true
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-UPD-01"),
    pattern: /(?:verify_signature\s*[:=]\s*false|skip_sig_check\s*[:=]\s*true|ALLOW_UNSIGNED_OTA\s*[:=]\s*(?:true|1)|curl\s+[^|\n]+\|\s*(?:sh|bash)\b|ota_verify\s*[:=]\s*0)/i,
    excludeCommentLines: true
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-UPD-02"),
    fileFilter: /dockerfile/i,
    pattern: /^\s*FROM\s+\S+:latest\b/i
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-AUTH-01"),
    pattern: /(?:PermitRootLogin\s+yes|PasswordAuthentication\s+yes|auth_required\s*[:=]\s*false|disable_auth\s*[:=]\s*true|anonymous_access\s*[:=]\s*true)/i,
    excludeCommentLines: true
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-AUTH-02"),
    pattern: /Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*["']/i,
    excludeCommentLines: true
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-INJ-01"),
    pattern: /(?:\beval\s*\(|new\s+Function\s*\(|subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True|\bos\.system\s*\()/i,
    excludeCommentLines: true
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-INJ-02"),
    pattern: /(?:pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)|BinaryFormatter)/,
    excludeCommentLines: true
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-DBG-01"),
    pattern: /(?:^|\s|["'])(?:DEBUG|APP_DEBUG|FLASK_DEBUG|ENABLE_DEBUG_PORT)\s*["']?\s*[:=]\s*["']?(?:true|1|yes)\b/i,
    excludeCommentLines: true
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-NET-01"),
    pattern: /(?:privileged\s*:\s*true|network_mode\s*:\s*["']?host["']?|cap_add\s*:[\s\S]{0,40}\bALL\b)/i,
    excludeCommentLines: true
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-PRIV-02"),
    fileFilter: /(?:dockerfile|\.service$|\.ya?ml$)/i,
    pattern: /^\s*(?:USER\s+root|User\s*=\s*root|runAsUser\s*:\s*0)\b/
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-CFG-01"),
    pattern: /\bchmod\s+(?:-[A-Za-z]+\s+)?0?777\b/,
    excludeCommentLines: true
  },
  {
    ...SCAN_RULE_CATALOG.find((r) => r.id === "CRA-LOG-01"),
    pattern: /(?:access_log\s+off|audit_log\s*[:=]\s*false|disable_logging\s*[:=]\s*true)/i,
    excludeCommentLines: true
  }
];
const SEVERITY_DEDUCTION = {
  critical: 18,
  high: 10,
  medium: 5,
  low: 2
};
function isCommentLine(line) {
  const t = line.trim();
  return t.startsWith("//") || t.startsWith("#") || t.startsWith("/*") || t.startsWith("*") || t.startsWith("--");
}
function redactSecret(snippet) {
  return snippet.replace(/sk_live_[A-Za-z0-9]{12,}/g, "sk_live_***REDACTED***").replace(/AKIA[0-9A-Z]{16}/g, "AKIA***REDACTED***").replace(/ghp_[A-Za-z0-9]{20,}/g, "ghp_***REDACTED***");
}
function scanFiles(files, options) {
  const findings = [];
  let linesScanned = 0;
  let hasSecurityTxt = false;
  let hasSecurityMd = false;
  let hasSbomFile = Boolean(options?.externalSbomProvided);
  let hasCsafMetadata = false;
  const triggeredRules = /* @__PURE__ */ new Set();
  for (const file of files) {
    const normPath = file.path.replace(/\\/g, "/");
    const lowerPath = normPath.toLowerCase();
    if (lowerPath.endsWith("security.txt")) hasSecurityTxt = true;
    if (lowerPath.endsWith("security.md") || lowerPath.includes("cvd-policy")) hasSecurityMd = true;
    if (lowerPath.includes("provider-metadata.json") && lowerPath.includes("csaf")) hasCsafMetadata = true;
    if (lowerPath.includes("sbom") || lowerPath.includes("cyclonedx") || lowerPath.includes("spdx") || file.content.includes('"bomFormat": "CycloneDX"') || file.content.includes('"spdxVersion"')) {
      hasSbomFile = true;
    }
    const lines = file.content.split(/\r?\n/);
    linesScanned += lines.length;
    for (const rule of REGEX_RULES) {
      if (rule.fileFilter && !rule.fileFilter.test(lowerPath)) continue;
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (rule.excludeCommentLines && isCommentLine(line)) continue;
        if (rule.pattern.test(line)) {
          triggeredRules.add(rule.id);
          findings.push({
            id: `${rule.id}-${normPath}:${i + 1}`,
            ruleId: rule.id,
            title: rule.title,
            severity: rule.severity,
            citation: rule.citation,
            filePath: normPath,
            line: i + 1,
            snippet: redactSecret(line.trim().slice(0, 140)),
            message: rule.description,
            remediation: rule.remediation,
            cwe: rule.cwe
          });
        }
      }
    }
  }
  if (!options?.skipMissingDocs && files.length > 0) {
    const addMissing = (id, filePath) => {
      const meta = SCAN_RULE_CATALOG.find((r) => r.id === id);
      if (!meta) return;
      triggeredRules.add(id);
      findings.push({
        id: `${id}-missing`,
        ruleId: id,
        title: meta.title,
        severity: meta.severity,
        citation: meta.citation,
        filePath,
        line: 1,
        snippet: "(missing repository artifact)",
        message: meta.description,
        remediation: meta.remediation
      });
    };
    if (!hasSecurityTxt) addMissing("CRA-CVD-01", ".well-known/security.txt");
    if (!hasSecurityMd) addMissing("CRA-CVD-02", "SECURITY.md");
    if (!hasSbomFile) addMissing("CRA-SBOM-01", "sbom.cdx.json");
    if (!hasCsafMetadata) addMissing("CRA-CSAF-01", ".well-known/csaf/provider-metadata.json");
  }
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  let deduction = 0;
  for (const f of findings) {
    counts[f.severity]++;
    deduction += SEVERITY_DEDUCTION[f.severity];
  }
  const score = Math.max(0, Math.min(100, 100 - deduction));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  const passedControls = SCAN_RULE_CATALOG.filter((r) => !triggeredRules.has(r.id)).map((r) => r.id);
  const sevOrder = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity] || a.filePath.localeCompare(b.filePath) || a.line - b.line);
  return {
    filesScanned: files.length,
    linesScanned,
    score,
    grade,
    counts,
    findings,
    passedControls,
    hasSecurityTxt,
    hasSecurityMd,
    hasSbomFile,
    hasCsafMetadata
  };
}
function generateSarif(report, toolVersion = "1.0.0") {
  const sarifLevel = (sev) => sev === "critical" || sev === "high" ? "error" : sev === "medium" ? "warning" : "note";
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "CRAFence",
            informationUri: "https://crafence.pages.dev",
            version: toolVersion,
            rules: SCAN_RULE_CATALOG.map((r) => ({
              id: r.id,
              name: r.id.replace(/[^A-Za-z0-9]/g, ""),
              shortDescription: { text: r.title },
              fullDescription: { text: `${r.description} (${r.citation})` },
              help: { text: r.remediation },
              defaultConfiguration: { level: sarifLevel(r.severity) },
              properties: {
                tags: ["cra", "eu-2024-2847", r.citation, ...r.cwe ? [r.cwe] : []]
              }
            }))
          }
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: { text: `${f.title} [${f.citation}]: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.filePath },
                region: {
                  startLine: Math.max(1, f.line),
                  snippet: { text: f.snippet }
                }
              }
            }
          ]
        }))
      }
    ]
  };
}
const HOUR_MS = 3600 * 1e3;
const DAY_MS = 24 * HOUR_MS;
function addDaysUtc(iso, days) {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return "";
  return new Date(ms + days * DAY_MS).toISOString();
}
function addHoursUtc(iso, hours) {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return "";
  return new Date(ms + hours * HOUR_MS).toISOString();
}
function addOneMonthUtc(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const copy = new Date(d.getTime());
  copy.setUTCMonth(copy.getUTCMonth() + 1);
  return copy.toISOString();
}
function evaluateSrpIncident(incident, nowIso = (/* @__PURE__ */ new Date()).toISOString()) {
  const nowMs = Date.parse(nowIso);
  const cvss = computeCvss31(incident.cvss);
  const blockers = [];
  const warnings = [];
  if (!incident.awarenessTimestampUtc || Number.isNaN(Date.parse(incident.awarenessTimestampUtc))) {
    blockers.push("Valid UTC awareness timestamp is required to start the statutory Art. 14 clock.");
  }
  if (!incident.euLoginMfaReady) {
    warnings.push("Assigned Representative EU Login + MFA account is marked NOT READY for portal.cra-srp.enisa.europa.eu.");
  }
  if (incident.requestArt16CvdDelay && !incident.art16DelayJustification.trim()) {
    blockers.push("Article 16 justified dissemination delay requested without written justification.");
  }
  const stage1Missing = [];
  if (!incident.organizationName.trim()) stage1Missing.push("Manufacturer legal name");
  if (!incident.assignedRepresentativeName.trim()) stage1Missing.push("Assigned Representative name");
  if (!incident.assignedRepresentativeEmail.trim()) stage1Missing.push("Assigned Representative email");
  if (!incident.mainEstablishmentCountry.trim()) stage1Missing.push("Main EU establishment country");
  if (!incident.productName.trim()) stage1Missing.push("Product name");
  if (!incident.productVersion.trim()) stage1Missing.push("Affected product version");
  if (incident.affectedMemberStates.length === 0) stage1Missing.push("Affected EU Member States");
  if (!incident.awarenessTimestampUtc) stage1Missing.push("UTC awareness timestamp");
  const stage2Missing = [...stage1Missing];
  if (!incident.summaryTitle.trim()) stage2Missing.push("Notification title");
  if (!incident.exploitNature.trim()) stage2Missing.push("Nature of vulnerability/exploit");
  if (!incident.impactDescription.trim()) stage2Missing.push("Initial CIA impact assessment");
  if (!incident.mitigationOrPatch.trim()) stage2Missing.push("Mitigation / interim workaround status");
  const stage3Missing = [];
  if (!incident.rootCauseAnalysis.trim()) stage3Missing.push("Root-cause analysis");
  if (!incident.mitigationOrPatch.trim()) stage3Missing.push("Corrective measure description");
  if (incident.eventType === "actively_exploited_vulnerability" && !incident.patchAvailableTimestampUtc) {
    stage3Missing.push("Patch availability UTC timestamp");
  }
  if (!incident.patchArtifactSha512.trim()) {
    warnings.push("Adding the SHA-512 hash of the final patch artifact strengthens Art. 14 final report verifiability.");
  }
  const due24h = addHoursUtc(incident.awarenessTimestampUtc, 24);
  const due72h = addHoursUtc(incident.awarenessTimestampUtc, 72);
  const isVuln = incident.eventType === "actively_exploited_vulnerability";
  const finalBase = isVuln ? incident.patchAvailableTimestampUtc || due72h : incident.notification72hSubmittedUtc || due72h;
  const dueFinal = isVuln ? addDaysUtc(finalBase, 14) : addOneMonthUtc(finalBase);
  const windows = [
    {
      stage: "early_warning_24h",
      label: "Stage 1 — Early Warning (24h)",
      statutoryRef: isVuln ? "Art. 14(2)(a)" : "Art. 14(4)(a)",
      dueUtc: due24h,
      remainingMs: due24h ? Date.parse(due24h) - nowMs : 0,
      isOverdue: due24h ? nowMs > Date.parse(due24h) : false,
      requiredFieldsComplete: stage1Missing.length === 0,
      missingFields: stage1Missing
    },
    {
      stage: "notification_72h",
      label: "Stage 2 — Detailed Notification (72h)",
      statutoryRef: isVuln ? "Art. 14(2)(b)" : "Art. 14(4)(b)",
      dueUtc: due72h,
      remainingMs: due72h ? Date.parse(due72h) - nowMs : 0,
      isOverdue: due72h ? nowMs > Date.parse(due72h) : false,
      requiredFieldsComplete: stage2Missing.length === 0,
      missingFields: stage2Missing
    },
    {
      stage: "final_report",
      label: isVuln ? "Stage 3 — Final Report (14d post-patch)" : "Stage 3 — Final Report (1m post-72h)",
      statutoryRef: isVuln ? "Art. 14(2)(c)" : "Art. 14(4)(c)",
      dueUtc: dueFinal,
      remainingMs: dueFinal ? Date.parse(dueFinal) - nowMs : 0,
      isOverdue: dueFinal ? nowMs > Date.parse(dueFinal) : false,
      requiredFieldsComplete: stage3Missing.length === 0,
      missingFields: stage3Missing
    }
  ];
  const totalChecks = 15;
  const uniqueMissing = /* @__PURE__ */ new Set([...stage1Missing, ...stage2Missing, ...stage3Missing]);
  const readinessPct = Math.max(0, Math.min(100, Math.round((totalChecks - uniqueMissing.size) / totalChecks * 100)));
  return { windows, cvss, readinessPct, blockers, warnings };
}
function renderSrpFieldSheetMarkdown(incident, evaluation) {
  const lines = [
    `# ENISA Single Reporting Platform (SRP) — Article 14 Field Sheet`,
    ``,
    `> Generated locally by CRAFence. Submit manually via \`https://portal.cra-srp.enisa.europa.eu\` (EU Login + MFA required).`,
    `> **Important:** Verify legal wording with your Assigned Representative / counsel prior to submission.`,
    ``,
    `## Event & Statutory Clocks`,
    `- **Tracking ID:** ${incident.id}`,
    `- **Event Type:** ${incident.eventType === "actively_exploited_vulnerability" ? "Actively Exploited Vulnerability (Art. 14(2))" : "Severe Incident (Art. 14(4))"}`,
    `- **Awareness Timestamp (UTC):** ${incident.awarenessTimestampUtc}`,
    `- **TLP Classification:** TLP:${incident.tlpLevel}`,
    `- **CVSS v3.1 Base:** ${evaluation.cvss.score.toFixed(1)} (${evaluation.cvss.severity}) — \`${evaluation.cvss.vectorString}\``,
    `- **24h Early Warning Due:** ${evaluation.windows[0].dueUtc} (${evaluation.windows[0].requiredFieldsComplete ? "READY" : "MISSING FIELDS"})`,
    `- **72h Notification Due:** ${evaluation.windows[1].dueUtc} (${evaluation.windows[1].requiredFieldsComplete ? "READY" : "MISSING FIELDS"})`,
    `- **Final Report Due:** ${evaluation.windows[2].dueUtc} (${evaluation.windows[2].requiredFieldsComplete ? "READY" : "MISSING FIELDS"})`,
    ``,
    `## Stage 1 — 24h Early Warning`,
    `- **Organization:** ${incident.organizationName || "MISSING"}`,
    `- **Assigned Representative:** ${incident.assignedRepresentativeName || "MISSING"} <${incident.assignedRepresentativeEmail || "MISSING"}>`,
    `- **EU Login + MFA Ready:** ${incident.euLoginMfaReady ? "Yes" : "NO — set up immediately"}`,
    `- **Main EU Establishment:** ${incident.mainEstablishmentCountry || "MISSING"}`,
    `- **Product & Version:** ${incident.productName} ${incident.productVersion}`,
    `- **Package URL / CPE:** ${incident.affectedPurl || "N/A"} | ${incident.affectedCpe || "N/A"}`,
    `- **Affected EU Member States:** ${incident.affectedMemberStates.join(", ") || "MISSING"}`,
    `- **Suspected Unlawful/Malicious Act:** ${incident.suspectedMaliciousAct ? "Yes" : "No / Unknown"}`,
    `- **Cross-Border Impact:** ${incident.crossBorderImpact ? "Yes" : "No / Under evaluation"}`,
    ``,
    `## Stage 2 — 72h Detailed Notification`,
    `- **Title:** ${incident.summaryTitle}`,
    `- **CVE / CWE:** ${incident.cveId || "Pending assignment"} / ${incident.cweId || "N/A"}`,
    `- **Exploit Nature:** ${incident.exploitNature || "MISSING"}`,
    `- **Impact Assessment:** ${incident.impactDescription || "MISSING"}`,
    `- **Indicators of Compromise (IoCs):**`,
    incident.indicatorsOfCompromise || "None observed / under triage",
    `- **Mitigation / Interim Workaround:** ${incident.mitigationOrPatch || "MISSING"}`,
    `- **Art. 16 Dissemination Delay Requested:** ${incident.requestArt16CvdDelay ? `YES — ${incident.art16DelayJustification}` : "No"}`,
    ``,
    `## Stage 3 — Final Report`,
    `- **Root-Cause Analysis:** ${incident.rootCauseAnalysis || "Pending"}`,
    `- **Patch Available (UTC):** ${incident.patchAvailableTimestampUtc || "Pending"}`,
    `- **Patch Artifact SHA-512:** ${incident.patchArtifactSha512 || "Pending"}`
  ];
  return lines.join("\n");
}
const CSAF_STATUS_MAP = {
  affected: "known_affected",
  not_affected: "known_not_affected",
  fixed: "fixed",
  under_investigation: "under_investigation"
};
const CSAF_JUSTIFICATION_MAP = {
  component_not_present: "component_not_present",
  vulnerable_code_not_present: "vulnerable_code_not_present",
  vulnerable_code_cannot_be_controlled_by_adversary: "vulnerable_code_cannot_be_controlled_by_adversary",
  vulnerable_code_not_in_execute_path: "vulnerable_code_not_in_execute_path",
  inline_mitigations_already_exist: "inline_mitigations_already_exist"
};
function buildCsaf20(incident, profile) {
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const cvss = computeCvss31(incident.cvss);
  const productId = "CSAFPID-0001";
  const namespace = profile?.csafBaseUrl?.replace(/\/+$/, "") || `https://${(incident.organizationName || "example").toLowerCase().replace(/[^a-z0-9]+/g, "-")}.example`;
  const category = incident.vexStatus === "not_affected" ? "csaf_vex" : "csaf_security_advisory";
  const csafStatusKey = CSAF_STATUS_MAP[incident.vexStatus];
  const productIdentificationHelper = {};
  if (incident.affectedPurl) productIdentificationHelper.purl = incident.affectedPurl;
  if (incident.affectedCpe) productIdentificationHelper.cpe = incident.affectedCpe;
  const vulnerability = {
    ids: [
      {
        system_name: `${incident.organizationName || "Vendor"} Advisory`,
        text: incident.id
      }
    ],
    notes: [
      {
        category: "description",
        title: "Summary",
        text: incident.exploitNature || incident.summaryTitle || "Vulnerability under triage per CRA Art. 14."
      },
      ...incident.impactDescription ? [{ category: "summary", title: "Impact Assessment", text: incident.impactDescription }] : []
    ],
    product_status: {
      [csafStatusKey]: [productId]
    },
    scores: [
      {
        products: [productId],
        cvss_v3: {
          version: "3.1",
          vectorString: cvss.vectorString,
          baseScore: cvss.score,
          baseSeverity: cvss.severity
        }
      }
    ]
  };
  if (/^CVE-\d{4}-\d{4,}$/.test(incident.cveId.trim())) {
    vulnerability.cve = incident.cveId.trim();
  }
  if (/^CWE-\d+$/.test(incident.cweId.trim())) {
    vulnerability.cwe = { id: incident.cweId.trim(), name: incident.summaryTitle || "Weakness" };
  }
  if (incident.vexStatus === "not_affected") {
    vulnerability.flags = [
      {
        label: CSAF_JUSTIFICATION_MAP[incident.vexJustification],
        product_ids: [productId]
      }
    ];
    vulnerability.threats = [
      {
        category: "impact",
        details: incident.vexImpactStatement || "Vulnerable code path is not exploitable in this product configuration.",
        product_ids: [productId]
      }
    ];
  } else {
    vulnerability.remediations = [
      {
        category: incident.vexStatus === "fixed" ? "vendor_fix" : "mitigation",
        details: incident.mitigationOrPatch || "Remediation pending — monitor vendor security channel.",
        product_ids: [productId],
        ...incident.patchAvailableTimestampUtc ? { date: incident.patchAvailableTimestampUtc } : {}
      }
    ];
  }
  return {
    document: {
      category,
      csaf_version: "2.0",
      title: incident.summaryTitle || `${incident.productName} Security Advisory`,
      lang: "en",
      publisher: {
        category: "vendor",
        name: incident.organizationName || profile?.manufacturerName || "Manufacturer",
        namespace,
        contact_details: incident.assignedRepresentativeEmail || profile?.contactEmail || "security@example.com"
      },
      tracking: {
        id: incident.id,
        status: incident.trackingStatus,
        version: incident.advisoryVersion || "1",
        initial_release_date: incident.awarenessTimestampUtc || nowIso,
        current_release_date: nowIso,
        generator: {
          engine: {
            name: "CRAFence",
            version: "1.0.0"
          },
          date: nowIso
        },
        revision_history: [
          {
            date: nowIso,
            number: incident.advisoryVersion || "1",
            summary: `Generated under EU CRA Art. 14 / Annex I Part II (${incident.trackingStatus}).`
          }
        ]
      },
      distribution: {
        tlp: {
          label: incident.tlpLevel,
          url: "https://www.first.org/tlp/"
        }
      }
    },
    product_tree: {
      branches: [
        {
          category: "vendor",
          name: incident.organizationName || profile?.manufacturerName || "Manufacturer",
          branches: [
            {
              category: "product_name",
              name: incident.productName || "Product",
              branches: [
                {
                  category: "product_version",
                  name: incident.productVersion || "1.0.0",
                  product: {
                    name: `${incident.productName || "Product"} ${incident.productVersion || "1.0.0"}`,
                    product_id: productId,
                    ...Object.keys(productIdentificationHelper).length > 0 ? { product_identification_helper: productIdentificationHelper } : {}
                  }
                }
              ]
            }
          ]
        }
      ]
    },
    vulnerabilities: [vulnerability]
  };
}
function buildOpenVex020(incident, profile) {
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const orgSlug = (incident.organizationName || profile?.manufacturerName || "vendor").toLowerCase().replace(/[^a-z0-9]+/g, "-");
  const baseUrl = `https://${orgSlug}.example`;
  const productId = incident.affectedPurl || incident.affectedCpe || `pkg:generic/${incident.productName.toLowerCase().replace(/[^a-z0-9._-]+/g, "-")}@${incident.productVersion || "1.0.0"}`;
  const statement = {
    vulnerability: {
      name: incident.cveId.trim() || incident.id,
      description: incident.summaryTitle || incident.exploitNature || "Security vulnerability statement"
    },
    timestamp: nowIso,
    products: [{ "@id": productId }],
    status: incident.vexStatus
  };
  if (incident.vexStatus === "not_affected") {
    statement.justification = incident.vexJustification;
    statement.impact_statement = incident.vexImpactStatement || "Product configuration eliminates exploitability of this vulnerability.";
  } else if (incident.vexStatus === "affected") {
    statement.action_statement = incident.mitigationOrPatch || "Apply vendor-issued mitigation or upgrade once available.";
    statement.action_statement_timestamp = nowIso;
  } else if (incident.vexStatus === "fixed") {
    statement.status_notes = incident.mitigationOrPatch || `Resolved in release ${incident.productVersion}.`;
  } else {
    statement.status_notes = "Active triage underway per EU Cyber Resilience Act Article 14.";
  }
  return {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": `${baseUrl}/vex/${encodeURIComponent(incident.id)}`,
    author: incident.organizationName || profile?.manufacturerName || "Manufacturer Security Team",
    role: "manufacturer",
    timestamp: nowIso,
    version: Number.parseInt(incident.advisoryVersion || "1", 10) || 1,
    statements: [statement]
  };
}
function buildSecurityTxt(profile) {
  const expires = /* @__PURE__ */ new Date();
  expires.setUTCFullYear(expires.getUTCFullYear() + 1);
  const base = profile.csafBaseUrl?.replace(/\/+$/, "") || "https://example.com";
  const lines = [
    `# RFC 9116 security.txt — EU Cyber Resilience Act Annex I, Part II(5)`,
    `Contact: mailto:${profile.contactEmail || "security@example.com"}`,
    `Expires: ${expires.toISOString()}`,
    `Preferred-Languages: en, de, fr`,
    `Canonical: ${base}/.well-known/security.txt`,
    `Policy: ${base}/security-policy`,
    `CSAF: ${base}/.well-known/csaf/provider-metadata.json`
  ];
  return lines.join("\n") + "\n";
}
const DEFAULT_LICENSE_PUBLIC_KEY_B64U = "";
function base64UrlToBytes(input) {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - input.length % 4) % 4);
  if (typeof atob === "function") {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(padded, "base64"));
}
function toArrayBuffer(bytes) {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}
async function verifyLicenseToken(token, publicKeyInput, nowIso = (/* @__PURE__ */ new Date()).toISOString()) {
  const trimmed = token.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 3 || parts[0] !== "CRAFENCE1") {
    return { valid: false, expired: false, payload: null, reason: "Invalid token format. Expected CRAFENCE1.<payload>.<signature>." };
  }
  let payload;
  try {
    const raw = new TextDecoder().decode(base64UrlToBytes(parts[1]));
    payload = JSON.parse(raw);
    if (!payload.plan || !payload.org || !payload.licenseId) {
      return { valid: false, expired: false, payload: null, reason: "Token payload missing required license claims." };
    }
  } catch {
    return { valid: false, expired: false, payload: null, reason: "Malformed base64url JSON payload." };
  }
  const keySource = publicKeyInput || DEFAULT_LICENSE_PUBLIC_KEY_B64U;
  if (!keySource) {
    return {
      valid: false,
      expired: false,
      payload: null,
      reason: "No Ed25519 verification public key configured on this deployment. Configure LICENSE_PUBLIC_KEY_JWK or supply a public key."
    };
  }
  try {
    let cryptoKey;
    if (typeof keySource === "string") {
      cryptoKey = await crypto.subtle.importKey(
        "raw",
        toArrayBuffer(base64UrlToBytes(keySource)),
        { name: "Ed25519" },
        false,
        ["verify"]
      );
    } else if (typeof keySource === "object" && "kty" in keySource) {
      cryptoKey = await crypto.subtle.importKey("jwk", keySource, { name: "Ed25519" }, false, ["verify"]);
    } else {
      cryptoKey = keySource;
    }
    const encoder = new TextEncoder();
    const signingInput = encoder.encode(`CRAFENCE1.${parts[1]}`);
    const sigBytes = base64UrlToBytes(parts[2]);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, cryptoKey, toArrayBuffer(sigBytes), toArrayBuffer(signingInput));
    if (!ok) {
      return { valid: false, expired: false, payload: null, reason: "Ed25519 signature verification failed." };
    }
  } catch (err) {
    return {
      valid: false,
      expired: false,
      payload: null,
      reason: `Crypto verification error: ${err instanceof Error ? err.message : String(err)}`
    };
  }
  const isPerpetual = payload.expiresAt === "perpetual";
  const expired = !isPerpetual && Date.parse(nowIso) > Date.parse(payload.expiresAt);
  return {
    valid: !expired,
    expired,
    payload,
    reason: expired ? `License expired on ${payload.expiresAt}.` : void 0
  };
}
const SKIP_DIRS = /* @__PURE__ */ new Set([
  "node_modules",
  ".git",
  "dist",
  "dist-worker",
  "build",
  "target",
  ".next",
  "coverage",
  "__pycache__",
  ".venv",
  "venv"
]);
const MAX_FILE_BYTES = 512 * 1024;
const MAX_FILES = 1500;
const SCANNABLE_EXTS = /* @__PURE__ */ new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".go",
  ".rs",
  ".java",
  ".kt",
  ".c",
  ".h",
  ".cpp",
  ".hpp",
  ".cs",
  ".sh",
  ".bash",
  ".env",
  ".yml",
  ".yaml",
  ".toml",
  ".ini",
  ".cfg",
  ".conf",
  ".json",
  ".xml",
  ".txt",
  ".md",
  ".service",
  ".properties",
  ".gradle"
]);
function walkFiles(rootDir) {
  const results = [];
  const stack = [rootDir];
  while (stack.length > 0 && results.length < MAX_FILES) {
    const current = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (results.length >= MAX_FILES) break;
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) stack.push(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const ext = path.extname(entry.name).toLowerCase();
      const lower = entry.name.toLowerCase();
      const special = lower === "dockerfile" || lower.startsWith("dockerfile.") || lower === "cargo.lock" || lower === "go.sum" || lower === "security.txt" || lower === "sshd_config" || lower === "nginx.conf" || lower.endsWith(".env");
      if (!SCANNABLE_EXTS.has(ext) && !special) continue;
      try {
        const stat = fs.statSync(full);
        if (stat.size > MAX_FILE_BYTES) continue;
        const content = fs.readFileSync(full, "utf8");
        results.push({ path: path.relative(rootDir, full).replace(/\\/g, "/"), content });
      } catch {
        continue;
      }
    }
  }
  return results;
}
function getFlag(args, name) {
  const idx = args.indexOf(name);
  if (idx === -1 || idx + 1 >= args.length) return void 0;
  return args[idx + 1];
}
function severityRank(sev) {
  return sev === "critical" ? 3 : sev === "high" ? 2 : sev === "medium" ? 1 : 0;
}
function writeOut(outPath, content) {
  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(outPath, content, "utf8");
    console.log(`Wrote output to ${outPath}`);
  } else {
    console.log(content);
  }
}
function appendGithubOutput(key, value) {
  const ghOut = process.env.GITHUB_OUTPUT;
  if (ghOut) {
    fs.appendFileSync(ghOut, `${key}=${value}
`, "utf8");
  }
}
function printHelp() {
  console.log(`CRAFence CLI v1.0.0 — Local-First EU Cyber Resilience Act (2024/2847) Auditor

Usage:
  crafence audit [dir] [--sbom <file>] [--format summary|json|sarif] [--output <file>] [--fail-on critical|high|medium|none]
  crafence sbom <file> [--format summary|json|cdx16] [--output <file>]
  crafence srp <incident.json> [--format md|csaf|openvex|json] [--output <file>]
  crafence init-security-txt --email <email> --url <base-url> [--output <file>]
  crafence license verify <token> --pubkey <base64url-ed25519-raw>
  crafence help
`);
}
async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];
  if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h") {
    printHelp();
    process.exit(0);
  }
  if (cmd === "audit") {
    const target = args[1] && !args[1].startsWith("--") ? args[1] : ".";
    const format = getFlag(args, "--format") ?? "summary";
    const output = getFlag(args, "--output");
    const sbomPath = getFlag(args, "--sbom");
    const failOn = (getFlag(args, "--fail-on") ?? "high").toLowerCase();
    const files = walkFiles(path.resolve(target));
    const bsiReport = sbomPath ? auditSbomAgainstBsi(parseSbom(fs.readFileSync(path.resolve(sbomPath), "utf8"), path.basename(sbomPath))) : null;
    const report = scanFiles(files, { externalSbomProvided: Boolean(bsiReport?.craMinimumMet) });
    appendGithubOutput("score", String(report.score));
    appendGithubOutput("findings", String(report.findings.length));
    if (format === "sarif") {
      writeOut(output, JSON.stringify(generateSarif(report), null, 2));
    } else if (format === "json") {
      writeOut(output, JSON.stringify({ scan: report, sbom: bsiReport }, null, 2));
    } else {
      const lines = [
        `CRAFence EU CRA Audit — ${path.resolve(target)}`,
        `Files scanned: ${report.filesScanned} (${report.linesScanned} lines)`,
        `Annex I readiness score: ${report.score}/100 (Grade ${report.grade})`,
        `Findings: ${report.counts.critical} critical, ${report.counts.high} high, ${report.counts.medium} medium, ${report.counts.low} low`,
        ...bsiReport ? [`BSI TR-03183-2 SBOM score: ${bsiReport.score}/100 (${bsiReport.grade}) — ${bsiReport.componentCount} components`] : [],
        "",
        ...report.findings.slice(0, 25).map(
          (f) => `  [${f.severity.toUpperCase()}] ${f.ruleId} (${f.citation}) ${f.filePath}:${f.line} — ${f.title}`
        ),
        ...report.findings.length > 25 ? [`  ... and ${report.findings.length - 25} more finding(s)`] : []
      ];
      writeOut(output, lines.join("\n"));
    }
    if (failOn !== "none") {
      const threshold = severityRank(failOn);
      const shouldFail = report.findings.some((f) => severityRank(f.severity) >= threshold);
      if (shouldFail) process.exit(1);
    }
    return;
  }
  if (cmd === "sbom") {
    const file = args[1];
    if (!file) throw new Error("Missing SBOM file path.");
    const format = getFlag(args, "--format") ?? "summary";
    const output = getFlag(args, "--output");
    const doc = parseSbom(fs.readFileSync(path.resolve(file), "utf8"), path.basename(file));
    const report = auditSbomAgainstBsi(doc);
    if (format === "cdx16") {
      writeOut(output, JSON.stringify(generateCycloneDx16(doc), null, 2));
    } else if (format === "json") {
      writeOut(output, JSON.stringify({ document: { ...doc, components: doc.components.length }, audit: report }, null, 2));
    } else {
      const lines = [
        `CRAFence BSI TR-03183-2 v2.1.0 SBOM Audit — ${doc.sourceFileName}`,
        `Format: ${report.formatLabel}`,
        `Score: ${report.score}/100 (Grade ${report.grade}) | CRA min: ${report.craMinimumMet ? "YES" : "NO"} | BSI compliant: ${report.bsiTr03183Compliant ? "YES" : "NO"}`,
        `Components: ${report.componentCount} (${report.topLevelCount} top-level, ${report.transitiveCount} transitive, ${report.withSha512Count} SHA-512)`,
        "",
        ...report.rules.map((r) => `  [${r.status.toUpperCase()}] ${r.id} — ${r.title}: ${r.details}`)
      ];
      writeOut(output, lines.join("\n"));
    }
    return;
  }
  if (cmd === "srp") {
    const file = args[1];
    if (!file) throw new Error("Missing incident JSON file path.");
    const format = getFlag(args, "--format") ?? "md";
    const output = getFlag(args, "--output");
    const incident = JSON.parse(fs.readFileSync(path.resolve(file), "utf8"));
    const evaluation = evaluateSrpIncident(incident);
    if (format === "csaf") {
      writeOut(output, JSON.stringify(buildCsaf20(incident), null, 2));
    } else if (format === "openvex") {
      writeOut(output, JSON.stringify(buildOpenVex020(incident), null, 2));
    } else if (format === "json") {
      writeOut(output, JSON.stringify({ incident, evaluation }, null, 2));
    } else {
      writeOut(output, renderSrpFieldSheetMarkdown(incident, evaluation));
    }
    return;
  }
  if (cmd === "init-security-txt") {
    const email = getFlag(args, "--email") ?? "security@example.com";
    const url = getFlag(args, "--url") ?? "https://example.com";
    const output = getFlag(args, "--output");
    const txt = buildSecurityTxt({ contactEmail: email, csafBaseUrl: url });
    writeOut(output, txt);
    return;
  }
  if (cmd === "license" && args[1] === "verify") {
    const token = args[2];
    const pubkey = getFlag(args, "--pubkey");
    if (!token) throw new Error("Missing license token.");
    const result = await verifyLicenseToken(token, pubkey);
    console.log(JSON.stringify(result, null, 2));
    if (!result.valid) process.exit(1);
    return;
  }
  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(2);
}
main().catch((err) => {
  console.error(`crafence error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
