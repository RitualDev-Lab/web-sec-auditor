import * as path from "node:path";
import type { FindingSeverity, ScaScanOptions, ScaScanReport } from "../types/index.js";
import { getWorkspaceRoot, resolveWorkspacePath } from "../utils/workspace-path.js";
import { queryOsvBatch } from "./osv.js";
import { detectAndParseManifest } from "./parser.js";

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

export class ScaScanner {
  private customFetch?: typeof fetch;

  constructor(options?: { customFetch?: typeof fetch }) {
    this.customFetch = options?.customFetch;
  }

  /**
   * Scan project manifest (package.json, requirements.txt, poetry.lock, go.sum)
   * for known vulnerabilities against the OSV advisory database.
   */
  public async scanManifest(
    manifestPath: string,
    options?: ScaScanOptions,
  ): Promise<ScaScanReport> {
    const startTime = Date.now();
    const resolvedPath = options?.workspaceRoot
      ? await resolveWorkspacePath(manifestPath, options.workspaceRoot)
      : path.resolve(manifestPath);

    const parsed = await detectAndParseManifest(resolvedPath, {
      includeDev: options?.includeDev,
      workspaceRoot: options?.workspaceRoot ? getWorkspaceRoot(options.workspaceRoot) : undefined,
    });

    const ecosystem = options?.ecosystem || parsed.ecosystem;
    const deps = parsed.dependencies.map((d) => ({
      ...d,
      ecosystem: d.ecosystem || ecosystem,
    }));

    const rawFindings = await queryOsvBatch(deps, {
      timeoutMs: options?.timeoutMs,
      customFetch: this.customFetch,
      ecosystem,
    });

    let findings = rawFindings;
    if (options?.threshold) {
      const threshWeight = SEVERITY_ORDER[options.threshold];
      findings = findings.filter((f) => SEVERITY_ORDER[f.severity] >= threshWeight);
    }

    findings.sort((a, b) => {
      const diff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
      if (diff !== 0) return diff;
      return a.packageName.localeCompare(b.packageName);
    });

    const vulnerableSet = new Set(findings.map((f) => f.packageName));

    const summary = {
      critical: findings.filter((f) => f.severity === "CRITICAL").length,
      high: findings.filter((f) => f.severity === "HIGH").length,
      medium: findings.filter((f) => f.severity === "MEDIUM").length,
      low: findings.filter((f) => f.severity === "LOW").length,
      info: findings.filter((f) => f.severity === "INFO").length,
    };

    return {
      manifestPath: parsed.manifestPath,
      ecosystem,
      totalDependencies: deps.length,
      vulnerableDependencies: vulnerableSet.size,
      scanTimestamp: new Date().toISOString(),
      durationMs: Date.now() - startTime,
      summary,
      findings,
    };
  }
}
