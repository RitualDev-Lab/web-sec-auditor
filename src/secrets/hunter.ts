import { execFile } from "node:child_process";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { promisify } from "node:util";
import { isTestFilePath } from "../sast/engine.js";
import type {
  FindingSeverity,
  SecretFinding,
  SecretScanOptions,
  SecretScanReport,
} from "../types/index.js";
import {
  WorkspacePathError,
  getWorkspaceRoot,
  isPathWithinRoot,
  resolveWorkspacePath,
} from "../utils/workspace-path.js";
import { calculateShannonEntropy } from "./entropy.js";
import { SECRET_PATTERNS } from "./patterns.js";
import { verifyAiSecret } from "./verifier.js";

const execFileAsync = promisify(execFile);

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
  "vendor",
]);

const BINARY_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".svg",
  ".ico",
  ".pdf",
  ".zip",
  ".tar",
  ".gz",
  ".woff",
  ".woff2",
  ".ttf",
  ".eot",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".lock",
]);

const EXAMPLE_CONTEXT_PATTERN =
  /(?:example|placeholder|dummy|fake|sample|demo|redacted|canary|benchmark|synthetic|your[_ -]?(?:api[_ -]?key|token|secret)|xxx+|AKIA[0-9A-Z]*EXAMPLE)/i;

function isLikelyExampleContext(line: string, secret: string, filePath: string): boolean {
  const localPath = filePath.replace(/\\/g, "/").toLowerCase();
  if (/(?:^|\/)(?:docs?|guides?|examples?|samples?|assets?|benchmarks?)(?:\/|$)/.test(localPath)) return true;
  if (/(?:^|\/)guide\.md$/i.test(localPath)) return true;
  const secretIndex = Math.max(0, line.indexOf(secret));
  const context = line.slice(Math.max(0, secretIndex - 140), secretIndex + secret.length + 80);
  const containsMask = /\*{4,}/.test(secret) || /\*{4,}/.test(context);
  const containsSyntheticMarker =
    /1234|abcd|token|canary|synthetic|redact|demo|example|placeholder|raw\s*:/i.test(context);
  // A usable credential cannot contain a four-plus asterisk mask. This
  // precision rule catches already-redacted examples without relying on
  // nearby prose, while leaving unmasked typed secrets fully reportable.
  const secretIsMasked = /\*{4,}/.test(secret);
  return (
    secretIsMasked ||
    EXAMPLE_CONTEXT_PATTERN.test(secret) ||
    EXAMPLE_CONTEXT_PATTERN.test(context) ||
    (containsMask && containsSyntheticMarker)
  );
}

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

function getAiProvider(
  patternId: string,
): "openai" | "anthropic" | "huggingface" | "gemini" | undefined {
  if (patternId === "SEC-TOK-OPENAI" || patternId === "SEC-TOK-OPENAI-PROJ") return "openai";
  if (patternId === "SEC-TOK-ANTHROPIC") return "anthropic";
  if (patternId === "SEC-TOK-HUGGINGFACE") return "huggingface";
  if (patternId === "SEC-TOK-GEMINI") return "gemini";
  return undefined;
}

export class SecretHunter {
  /**
   * Verifies discovered AI credentials via safe, non-destructive metadata verification pings.
   */
  public static async verifyFindings(
    findings: SecretFinding[],
    options?: { customFetch?: typeof fetch; timeoutMs?: number },
  ): Promise<SecretFinding[]> {
    for (const f of findings) {
      const provider = getAiProvider(f.patternId);
      if (provider && f.rawSecret) {
        f.verification = await verifyAiSecret(provider, f.rawSecret, options);
      }
      f.rawSecret = undefined;
    }
    return findings;
  }
  /**
   * Scan single text content in-memory for exposed credentials and high-entropy secrets.
   */
  public scanContent(
    content: string,
    filePath: string,
    options?: SecretScanOptions,
  ): SecretFinding[] {
    const isTest = isTestFilePath(filePath);
    if (options?.ignoreTestFiles && isTest) {
      return [];
    }

    const findings: SecretFinding[] = [];
    const lines = content.split("\n");

    for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
      const lineText = lines[lineIdx];
      const trimmed = lineText.trim();
      if (!trimmed || trimmed.length > 1000) continue; // Skip empty or huge minified lines

      for (const pattern of SECRET_PATTERNS) {
        const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
        let match: RegExpExecArray | null = regex.exec(lineText);

        while (match !== null) {
          const fullMatch = match[0];
          const targetSecret = match[1] || fullMatch;
          const entropy = calculateShannonEntropy(targetSecret);

          const advanceRegex = () => {
            if (!regex.global) return null;
            if (regex.lastIndex === match!.index) regex.lastIndex++;
            return regex.exec(lineText);
          };

          const minEnt = options?.minEntropy ?? pattern.minEntropy;
          const passesEntropy = minEnt === undefined || entropy >= minEnt;
          const isExample = isLikelyExampleContext(lineText, fullMatch, filePath) || isLikelyExampleContext(lineText, targetSecret, filePath);

          if (options?.ignoreTestFiles && (isTest || isExample)) {
            match = advanceRegex();
            continue;
          }

          if (passesEntropy) {
            const masked = pattern.mask(fullMatch);
            const safeSnippet = trimmed.replace(fullMatch, masked);

            findings.push({
              id: `${pattern.id}-${path.basename(filePath)}-L${lineIdx + 1}`,
              patternId: pattern.id,
              title: pattern.name,
              severity: pattern.severity,
              file: filePath,
              line: lineIdx + 1,
              column: match.index + 1,
              maskedSecret: masked,
              entropy,
              snippet: safeSnippet,
              remediation: isTest
                ? "This match is in a test/fixture file and is reported for audit visibility only. Confirm it is synthetic; if it could be a real credential, revoke and rotate it immediately. Use --ignore-test-files to suppress test fixtures entirely."
                : isExample
                  ? "This match appears to be an example, placeholder, demo, or documentation fixture. Confirm it is intentionally synthetic and cannot authenticate anywhere; if there is any doubt, revoke and rotate it immediately."
                  : "Revoke and rotate this exposed credential immediately. Store secrets in environment variables or an enterprise secrets manager (e.g. AWS Secrets Manager, GCP Secret Manager, Vault).",
              rawSecret: targetSecret,
              isTestFile: isTest || isExample,
              confidence: isTest || isExample ? "LOW" : "HIGH",
            });
          }

          match = advanceRegex();
        }
      }
    }

    return findings;
  }

  /**
   * Recursively scan a file or folder for hardcoded secrets.
   */
  public async scanPath(
    targetPath: string,
    options?: SecretScanOptions,
  ): Promise<SecretScanReport> {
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

    const allFindings: SecretFinding[] = [];

    for (const file of filesToScan) {
      try {
        const content = await fs.readFile(file, "utf-8");
        const fileFindings = this.scanContent(content, file, options);
        allFindings.push(...fileFindings);
      } catch {
        // Skip binary or unreadable files safely
      }
    }

    if (options?.verifySecrets) {
      await SecretHunter.verifyFindings(allFindings);
    } else {
      for (const f of allFindings) {
        f.rawSecret = undefined;
      }
    }

    allFindings.sort((a, b) => {
      const diff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
      if (diff !== 0) return diff;
      return a.file.localeCompare(b.file);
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

  /**
   * Scan git commit history diffs for previously committed or deleted secrets.
   */
  public async scanGitHistory(
    repoPath: string,
    options?: SecretScanOptions,
  ): Promise<SecretScanReport> {
    const startTime = Date.now();
    const resolvedPath = options?.workspaceRoot
      ? await resolveWorkspacePath(repoPath, options.workspaceRoot)
      : await fs.realpath(path.resolve(repoPath));
    const rawMax = options?.maxCommits ?? 30;
    const maxCommits = Number.isFinite(rawMax) ? Math.max(1, Math.min(1000, Math.floor(rawMax))) : 30;

    let gitOutput = "";
    try {
      if (options?.workspaceRoot) {
        const canonicalRoot = await fs.realpath(getWorkspaceRoot(options.workspaceRoot));
        const { stdout: topLevelStdout } = await execFileAsync(
          "git",
          ["rev-parse", "--show-toplevel"],
          { cwd: resolvedPath },
        );
        const realTopLevel = await fs.realpath(topLevelStdout.trim());
        if (!isPathWithinRoot(canonicalRoot, realTopLevel)) {
          throw new WorkspacePathError(
            `Path traversal restriction: git repository root '${realTopLevel}' is outside the allowed workspace root.`,
          );
        }
      }

      const { stdout } = await execFileAsync("git", ["log", "-p", `--max-count=${maxCommits}`], {
        cwd: resolvedPath,
        maxBuffer: 10 * 1024 * 1024,
      });
      gitOutput = stdout;
    } catch (err) {
      if (err instanceof WorkspacePathError) {
        throw err;
      }
      // Not a git repo or git not found
      return {
        targetPath: resolvedPath,
        filesScanned: 0,
        commitsScanned: 0,
        scanTimestamp: new Date().toISOString(),
        durationMs: Date.now() - startTime,
        summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        findings: [],
      };
    }

    const lines = gitOutput.split("\n");
    let currentCommit = "";
    let currentAuthor = "";
    let currentFile = "unknown";
    let commitsCount = 0;
    const allFindings: SecretFinding[] = [];

    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];

      if (line.startsWith("commit ")) {
        currentCommit = line.split(" ")[1] || "";
        commitsCount++;
        continue;
      }

      if (line.startsWith("Author: ")) {
        currentAuthor = line.replace("Author: ", "").trim();
        continue;
      }

      if (line.startsWith("diff --git a/")) {
        const parts = line.split(" ");
        if (parts[2]) {
          currentFile = parts[2].replace(/^a\//, "");
        }
        continue;
      }

      // Check added or modified lines in diff (+...)
      if (line.startsWith("+") && !line.startsWith("+++")) {
        const codeLine = line.slice(1); // Strip leading '+'
        const findings = this.scanContent(codeLine, currentFile, options);

        for (const f of findings) {
          allFindings.push({
            ...f,
            id: `${f.id}-git-${currentCommit.slice(0, 7)}`,
            line: idx + 1,
            commitHash: currentCommit,
            commitAuthor: currentAuthor,
          });
        }
      }
    }

    const summary = {
      critical: allFindings.filter((f) => f.severity === "CRITICAL").length,
      high: allFindings.filter((f) => f.severity === "HIGH").length,
      medium: allFindings.filter((f) => f.severity === "MEDIUM").length,
      low: allFindings.filter((f) => f.severity === "LOW").length,
      info: allFindings.filter((f) => f.severity === "INFO").length,
    };

    return {
      targetPath: resolvedPath,
      filesScanned: 0,
      commitsScanned: commitsCount,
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
        const ext = path.extname(entry.name).toLowerCase();
        if (BINARY_EXTENSIONS.has(ext)) continue;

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
