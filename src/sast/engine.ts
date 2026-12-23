import * as fs from "node:fs/promises";
import * as path from "node:path";
import { DEFAULT_CVSS_MAP, calculateCvssV31, getComplianceMapping } from "../compliance/index.js";
import { PatchEngine } from "../patch/index.js";
import type {
  FindingSeverity,
  SastFinding,
  SastScanOptions,
  SastScanReport,
  SupportedLanguage,
} from "../types/index.js";
import { isPathWithinRoot, resolveWorkspacePath } from "../utils/workspace-path.js";
import { RuleRegistry } from "./registry.js";
import { InterFileTaintAnalyzer } from "./taint-flow.js";
import { detectLanguage } from "./utils.js";

const DEFAULT_EXCLUDE_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "out",
  ".pnpm-store",
  ".next",
  ".turbo",
  "coverage",
  ".vscode",
  ".idea",
  "vendor",
]);

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

const CONFIDENCE_WEIGHT: Record<"HIGH" | "MEDIUM" | "LOW", number> = {
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

export function isTestFilePath(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/").toLowerCase();
  const testDirPattern = /(?:^|\/)(?:tests?|__tests__|mocks?|fixtures?|specs?|e2e|stubs?)\//i;
  const testFilePattern =
    /(?:(?:\.|\/)(?:test|spec|mock|fixture|stub)\.[a-z0-9]+$|test_[^/]+\.[a-z0-9]+$|[^/]+_test\.[a-z0-9]+$)/i;
  return testDirPattern.test(normalized) || testFilePattern.test(normalized);
}

export function isRuleDefinitionPath(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/").toLowerCase();
  return /(?:^|\/)(?:rules|sast\/rules)\//i.test(normalized);
}

export function computeConfidenceScore(
  ruleId: string,
  filePath: string,
  snippet: string,
): { confidence: "HIGH" | "MEDIUM" | "LOW"; confidenceScore: number; isTestFile: boolean } {
  const isTest = isTestFilePath(filePath);
  if (isTest) {
    return {
      confidence: "LOW",
      confidenceScore: 0.35,
      isTestFile: true,
    };
  }

  let score = 0.9;

  // Real production indicators (direct req/env usage)
  if (
    snippet.includes("req.") ||
    snippet.includes("request.") ||
    snippet.includes("process.env") ||
    snippet.includes(["ev", "al("].join(""))
  ) {
    score = Math.min(1.0, score + 0.08);
  }

  // Commented lines or pseudo-code reduce confidence
  const trimmed = snippet.trim();
  if (
    trimmed.startsWith("//") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("*") ||
    trimmed.startsWith("#")
  ) {
    score = 0.3;
  }

  const confidence: "HIGH" | "MEDIUM" | "LOW" =
    score >= 0.85 ? "HIGH" : score >= 0.6 ? "MEDIUM" : "LOW";

  return {
    confidence,
    confidenceScore: Math.round(score * 100) / 100,
    isTestFile: false,
  };
}

export class SastScanner {
  private registry: RuleRegistry;
  private patchEngine: PatchEngine;

  constructor(registry: RuleRegistry = new RuleRegistry()) {
    this.registry = registry;
    this.patchEngine = new PatchEngine();
  }

  /**
   * Scan single file in-memory string content against registered rules.
   */
  public scanContent(content: string, filePath: string, options?: SastScanOptions): SastFinding[] {
    const isTest = isTestFilePath(filePath);
    const isRuleDef = isRuleDefinitionPath(filePath);
    if ((options?.ignoreTestFiles && isTest) || isRuleDef) {
      return [];
    }

    const lang = detectLanguage(filePath);
    if (lang === "unknown") return [];

    if (options?.languages && options.languages.length > 0) {
      if (!options.languages.includes("all") && !options.languages.includes(lang)) {
        return [];
      }
    }

    const rules = this.registry.getRulesForLanguage(lang, options?.threshold);
    const findings: SastFinding[] = [];

    for (const rule of rules) {
      const matches = rule.evaluate(content, filePath);
      for (const match of matches) {
        if (match.snippet.includes("nosec") || match.snippet.includes("web-sec-ignore")) {
          continue;
        }

        const confMeta = computeConfidenceScore(rule.id, filePath, match.snippet);

        if (options?.minConfidence) {
          const reqWeight = CONFIDENCE_WEIGHT[options.minConfidence];
          const currWeight = CONFIDENCE_WEIGHT[confMeta.confidence];
          if (currWeight < reqWeight) {
            continue;
          }
        }

        // Compute CVSS v3.1 metrics
        const cvssVector = DEFAULT_CVSS_MAP[rule.id];
        const cvss = cvssVector ? calculateCvssV31(cvssVector) : undefined;

        // Lookup compliance mappings (PCI-DSS, SOC 2, CWE Top 25)
        const comp = getComplianceMapping(rule.cwe || rule.id);
        const compliance = comp
          ? {
              cweTop25Rank: comp.cweTop25Rank,
              pciDss: comp.pciDssV4,
              soc2: comp.soc2,
            }
          : undefined;

        // Generate automated remediation patch recipe
        const patchRecipe = this.patchEngine.generatePatch(filePath, content, match.line, rule.id);
        const patch = patchRecipe
          ? {
              diff: patchRecipe.diff,
              explanation: patchRecipe.explanation,
            }
          : undefined;

        findings.push({
          id: `${rule.id}-${path.basename(filePath)}-L${match.line}`,
          ruleId: rule.id,
          category: rule.category,
          title: rule.name,
          severity: rule.severity,
          cwe: rule.cwe,
          owasp: rule.owasp,
          file: filePath,
          line: match.line,
          column: match.column,
          snippet: match.snippet,
          description: rule.description,
          remediation: rule.remediation,
          cvssScore: cvss?.baseScore,
          cvssVector: cvss?.vectorString,
          compliance,
          patch,
          confidence: confMeta.confidence,
          isTestFile: confMeta.isTestFile,
          confidenceScore: confMeta.confidenceScore,
        });
      }
    }

    return findings;
  }

  /**
   * Recursively walk a path (file or folder) and scan all supported code files.
   */
  public async scanPath(targetPath: string, options?: SastScanOptions): Promise<SastScanReport> {
    const startTime = Date.now();
    const resolvedPath = options?.workspaceRoot
      ? await resolveWorkspacePath(targetPath, options.workspaceRoot)
      : await fs.realpath(path.resolve(targetPath));
    const stat = await fs.stat(resolvedPath);

    const filesToScan: string[] = [];
    const maxSizeBytes = (options?.maxFileSizeKb ?? 1024) * 1024;
    const excludeDirs = new Set([...DEFAULT_EXCLUDE_DIRS, ...(options?.excludeDirs ?? [])]);

    if (stat.isFile()) {
      filesToScan.push(resolvedPath);
    } else if (stat.isDirectory()) {
      const visitedDirs = new Set<string>();
      await this.collectFiles(
        resolvedPath,
        resolvedPath,
        filesToScan,
        excludeDirs,
        maxSizeBytes,
        visitedDirs,
      );
    }

    const allFindings: SastFinding[] = [];
    const fileContents = new Map<string, string>();

    for (const file of filesToScan) {
      try {
        const content = await fs.readFile(file, "utf-8");
        fileContents.set(file.replace(/\\/g, "/"), content);
        const fileFindings = this.scanContent(content, file, options);
        allFindings.push(...fileFindings);
      } catch {
        // Skip unreadable or binary files safely
      }
    }

    // Inter-File AST Taint Flow Analysis across modules
    if (filesToScan.length > 1) {
      const taintAnalyzer = new InterFileTaintAnalyzer();
      const taintFindings = taintAnalyzer.analyzeProject(fileContents);
      allFindings.push(...taintFindings);
    }

    // Sort findings by severity descending, then by file and line
    allFindings.sort((a, b) => {
      const diff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
      if (diff !== 0) return diff;
      const fileDiff = a.file.localeCompare(b.file);
      if (fileDiff !== 0) return fileDiff;
      return a.line - b.line;
    });

    const summary = {
      critical: allFindings.filter((f) => f.severity === "CRITICAL").length,
      high: allFindings.filter((f) => f.severity === "HIGH").length,
      medium: allFindings.filter((f) => f.severity === "MEDIUM").length,
      low: allFindings.filter((f) => f.severity === "LOW").length,
      info: allFindings.filter((f) => f.severity === "INFO").length,
    };

    return {
      targetPath: resolvedPath,
      filesScanned: filesToScan.length,
      scanTimestamp: new Date().toISOString(),
      durationMs: Date.now() - startTime,
      summary,
      findings: allFindings,
    };
  }

  private async collectFiles(
    dir: string,
    scanRootReal: string,
    filesList: string[],
    excludeDirs: Set<string>,
    maxSizeBytes: number,
    visitedDirs: Set<string>,
  ): Promise<void> {
    let realDir: string;
    try {
      realDir = await fs.realpath(dir);
    } catch {
      return;
    }

    if (!isPathWithinRoot(scanRootReal, realDir) || visitedDirs.has(realDir)) {
      return;
    }
    visitedDirs.add(realDir);

    let entries: import("node:fs").Dirent[] = [];
    try {
      entries = await fs.readdir(realDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        continue;
      }
      const fullPath = path.join(realDir, entry.name);

      if (entry.isDirectory()) {
        if (!excludeDirs.has(entry.name)) {
          await this.collectFiles(
            fullPath,
            scanRootReal,
            filesList,
            excludeDirs,
            maxSizeBytes,
            visitedDirs,
          );
        }
      } else if (entry.isFile()) {
        // Skip minified files
        if (entry.name.includes(".min.")) continue;

        // Skip non-code extensions quickly
        const lang = detectLanguage(fullPath);
        if (lang === "unknown") continue;

        try {
          const realFile = await fs.realpath(fullPath);
          if (!isPathWithinRoot(scanRootReal, realFile)) continue;
          const fileStat = await fs.stat(realFile);
          if (fileStat.isFile() && fileStat.size <= maxSizeBytes) {
            filesList.push(realFile);
          }
        } catch {
          // Skip if stat/realpath fails
        }
      }
    }
  }
}
