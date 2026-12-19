import type { SbomComponent, SbomDocument, SbomFormat } from "./types";

function asRecord(v: unknown): Record<string, unknown> | null {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

function asString(v: unknown, fallback = ""): string {
  return typeof v === "string" ? v.trim() : fallback;
}

function asArray(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function normalizeComponentType(raw: string): SbomComponent["type"] {
  const lower = raw.toLowerCase();
  if (lower === "application" || lower === "firmware" || lower === "operating-system" || lower === "device" || lower === "container" || lower === "framework") {
    return lower;
  }
  return "library";
}

function parseCycloneDx(data: Record<string, unknown>, fileName: string): SbomDocument {
  const warnings: string[] = [];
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
  const depEdges = new Map<string, string[]>();
  const rawDeps = asArray(data.dependencies);
  for (const d of rawDeps) {
    const rec = asRecord(d);
    const ref = asString(rec?.ref);
    if (!ref) continue;
    const dependsOn = asArray(rec?.dependsOn).map((x) => asString(x)).filter(Boolean);
    depEdges.set(ref, dependsOn);
  }

  const rootDirectSet = new Set<string>(rootRef ? depEdges.get(rootRef) ?? [] : []);
  const rawComps = asArray(data.components);
  const components: SbomComponent[] = rawComps.map((raw, idx) => {
    const c = asRecord(raw) ?? {};
    const bomRef = asString(c["bom-ref"]) || asString(c.purl) || `${asString(c.name, "component")}-${idx}`;
    const hashes: Record<string, string> = {};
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
      type: normalizeComponentType(asString(c.type, "library")),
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
    parseWarnings: warnings,
  };
}

function parseSpdx(data: Record<string, unknown>, fileName: string): SbomDocument {
  const warnings: string[] = [];
  // SPDX 3.0.1 JSON-LD (@graph) vs SPDX 2.3 (packages)
  const graph = asArray(data["@graph"]);
  const isV3 = graph.length > 0 || asString(data["@context"]).includes("spdx.org/rdf/3");

  if (isV3) {
    const pkgs = graph.filter((node) => {
      const rec = asRecord(node);
      const t = asString(rec?.type);
      return t === "software_Package" || t === "Package" || t.endsWith("Package");
    });
    const rels = graph.filter((node) => {
      const rec = asRecord(node);
      return asString(rec?.type).toLowerCase().includes("relationship");
    });
    const depMap = new Map<string, string[]>();
    for (const r of rels) {
      const rec = asRecord(r);
      const from = asString(rec?.from);
      const to = asArray(rec?.to).map((x) => asString(x)).filter(Boolean);
      if (from && to.length > 0) {
        depMap.set(from, [...(depMap.get(from) ?? []), ...to]);
      }
    }
    const creationInfo = asRecord(
      graph.find((n) => asString(asRecord(n)?.type) === "CreationInfo")
    );
    const context = asString(data["@context"]);
    const versionMatch = context.match(/3\.\d+(?:\.\d+)?/);
    const components: SbomComponent[] = pkgs.map((raw, idx) => {
      const p = asRecord(raw) ?? {};
      const spdxId = asString(p.spdxId) || `pkg-${idx}`;
      const hashes: Record<string, string> = {};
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
        dependencies: depMap.get(spdxId) ?? [],
        isTopLevel: idx < 5,
        type: "library",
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
      components,
      hasDependencyGraph: rels.length > 0,
      hasEmbeddedVulnerabilities: false,
      sourceFileName: fileName,
      parseWarnings: warnings,
    };
  }

  // SPDX 2.3 JSON
  const creation = asRecord(data.creationInfo);
  const creators = asArray(creation?.creators).map((x) => asString(x));
  const author = creators.find((c) => c.startsWith("Organization:") || c.startsWith("Person:")) ?? "";
  const toolName = creators.find((c) => c.startsWith("Tool:")) ?? "";
  const depMap = new Map<string, string[]>();
  const rels = asArray(data.relationships);
  for (const r of rels) {
    const rec = asRecord(r);
    if (asString(rec?.relationshipType) === "DEPENDS_ON") {
      const from = asString(rec?.spdxElementId);
      const to = asString(rec?.relatedSpdxElement);
      if (from && to) depMap.set(from, [...(depMap.get(from) ?? []), to]);
    }
  }
  const rawPkgs = asArray(data.packages);
  const components: SbomComponent[] = rawPkgs.map((raw, idx) => {
    const p = asRecord(raw) ?? {};
    const id = asString(p.SPDXID) || `SPDXRef-${idx}`;
    const hashes: Record<string, string> = {};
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
      type: "library",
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
    parseWarnings: warnings,
  };
}

function parsePackageLock(data: Record<string, unknown>, fileName: string): SbomDocument {
  const packages = asRecord(data.packages);
  const rootName = asString(data.name, "npm-application");
  const rootVersion = asString(data.version, "1.0.0");
  const components: SbomComponent[] = [];
  const rootDeps = new Set<string>();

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
      const hashes: Record<string, string> = {};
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
        type: "library",
      });
    }
  } else if (asRecord(data.dependencies)) {
    const deps = asRecord(data.dependencies) ?? {};
    for (const [name, rawVal] of Object.entries(deps)) {
      const p = asRecord(rawVal) ?? {};
      const version = asString(p.version);
      const purl = version ? `pkg:npm/${name.startsWith("@") ? name.replace("/", "%2F") : name}@${version}` : "";
      const integrity = asString(p.integrity);
      const hashes: Record<string, string> = {};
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
        type: "library",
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
      "Converted from npm package-lock.json — supplier metadata and standard SBOM document headers must be populated before Annex VII submission.",
    ],
  };
}

function parseCargoLock(content: string, fileName: string): SbomDocument {
  const blocks = content.split(/\[\[package\]\]/g).slice(1);
  const components: SbomComponent[] = [];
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
      type: "library",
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
    parseWarnings: ["Cargo.lock provides SHA-256 checksums, not SHA-512, and omits licenses/suppliers."],
  };
}

function parseGoSum(content: string, fileName: string): SbomDocument {
  const seen = new Set<string>();
  const components: SbomComponent[] = [];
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
    const hashes: Record<string, string> = {};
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
      type: "library",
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
    parseWarnings: ["go.sum lacks dependency graph edges, licenses, suppliers, and SHA-512 digests."],
  };
}

function parseRequirementsTxt(content: string, fileName: string): SbomDocument {
  const components: SbomComponent[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim();
    if (!line || line.startsWith("-")) continue;
    const match = line.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:==|>=|<=|~=|!=)?([A-Za-z0-9._+-]+)?/);
    if (!match) continue;
    const name = match[1];
    const version = match[2] ?? "";
    const purl = version ? `pkg:pypi/${name.toLowerCase()}@${version}` : `pkg:pypi/${name.toLowerCase()}`;
    const hashes: Record<string, string> = {};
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
      type: "library",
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
    parseWarnings: ["requirements.txt lists flat dependencies without transitive edges, licenses, suppliers, or SHA-512 hashes."],
  };
}

function parsePomXml(content: string, fileName: string): SbomDocument {
  const deps = Array.from(content.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g));
  const components: SbomComponent[] = deps.map((m, idx) => {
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
      type: "library",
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
    parseWarnings: ["pom.xml omits transitive dependencies, hashes, and explicit license declarations."],
  };
}

export function detectSbomFormat(content: string, fileName = ""): SbomFormat {
  const lower = fileName.toLowerCase();
  const trimmed = content.trim();
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      if (parsed.bomFormat === "CycloneDX") return "cyclonedx-json";
      if (typeof parsed.spdxVersion === "string" || asString(parsed["@context"]).includes("spdx.org")) return "spdx-json";
      if (parsed.lockfileVersion !== undefined || lower.endsWith("package-lock.json")) return "package-lock";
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

export function parseSbom(content: string, fileName = "sbom.json"): SbomDocument {
  const format = detectSbomFormat(content, fileName);
  if (format === "cyclonedx-json") {
    return parseCycloneDx(JSON.parse(content) as Record<string, unknown>, fileName);
  }
  if (format === "spdx-json") {
    return parseSpdx(JSON.parse(content) as Record<string, unknown>, fileName);
  }
  if (format === "package-lock") {
    return parsePackageLock(JSON.parse(content) as Record<string, unknown>, fileName);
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
    parseWarnings: ["Unrecognized SBOM or lockfile format. Supported: CycloneDX JSON, SPDX 2.3/3.0.1 JSON, package-lock.json, Cargo.lock, go.sum, requirements.txt, pom.xml."],
  };
}
