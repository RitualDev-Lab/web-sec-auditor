import { exec } from "node:child_process";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import type {
  SastFinding,
  ScaFinding,
  SecretFinding,
} from "../types/index.js";
import { PatchEngine } from "./engine.js";

export interface BatchFixOptions {
  targetDir: string;
  sastFindings?: SastFinding[];
  secretFindings?: SecretFinding[];
  scaFindings?: ScaFinding[];
  dryRun?: boolean;
  verifyTests?: boolean;
  includeTestFiles?: boolean;
  testCommand?: string;
}

export interface AppliedFixRecord {
  kind: "sast" | "secret" | "sca" | "gitignore";
  file: string;
  line?: number;
  ruleId: string;
  summary: string;
}

export interface BatchFixReport {
  dryRun: boolean;
  appliedCount: number;
  skippedCount: number;
  filesModified: string[];
  appliedFixes: AppliedFixRecord[];
  skippedReasons: Array<{ file: string; line?: number; ruleId: string; reason: string }>;
  verification?: {
    ran: boolean;
    passed: boolean;
    testCommand: string;
    reverted: boolean;
    stderr?: string;
  };
}

function deriveEnvVarName(line: string, patternId: string, lineNumber: number): string {
  const assignMatch = line.match(
    /(?:const|let|var|export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]/,
  );
  if (assignMatch && assignMatch[1].length >= 2) {
    return assignMatch[1]
      .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
      .toUpperCase();
  }
  const suffix = patternId.replace(/^SEC-TOK-/, "").replace(/[^A-Z0-9]+/gi, "_").toUpperCase();
  return `${suffix || "SECRET"}_KEY_${lineNumber}`;
}

function redactSecretLine(line: string, finding: SecretFinding): { nextLine: string; summary: string } | null {
  const ext = path.extname(finding.file).toLowerCase();
  const base = path.basename(finding.file).toLowerCase();
  const isEnvFile = base === ".env" || base.startsWith(".env.");
  const placeholder = `[WEB_SEC_REDACTED:${finding.patternId}]`;

  const raw = finding.rawSecret;
  if (raw && line.includes(raw)) {
    if (isEnvFile || ext === ".json" || ext === ".yml" || ext === ".yaml" || ext === ".toml") {
      return {
        nextLine: line.replace(raw, placeholder),
        summary: `Replaced exposed secret with ${placeholder}`,
      };
    }
    const envName = deriveEnvVarName(line, finding.patternId, finding.line);
    if (ext === ".py") {
      const quotedRe = new RegExp(`(["'])${escapeRegExp(raw)}\\1`);
      if (quotedRe.test(line)) {
        return {
          nextLine: line.replace(quotedRe, `os.environ.get("${envName}", "")`),
          summary: `Extracted hardcoded secret to os.environ.get("${envName}", "")`,
        };
      }
    }
    if (ext === ".ts" || ext === ".js" || ext === ".tsx" || ext === ".jsx" || ext === ".mjs" || ext === ".cjs") {
      const quotedRe = new RegExp(`(["'\`])${escapeRegExp(raw)}\\1`);
      if (quotedRe.test(line)) {
        return {
          nextLine: line.replace(quotedRe, `process.env.${envName} ?? ""`),
          summary: `Extracted hardcoded secret to process.env.${envName}`,
        };
      }
    }
    return {
      nextLine: line.replace(raw, placeholder),
      summary: `Redacted secret token (${finding.patternId})`,
    };
  }

  return null;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function compareSemverTuple(a: string, b: string): number {
  const pa = a.replace(/^[^0-9]*/, "").split(".").map((n) => Number.parseInt(n, 10) || 0);
  const pb = b.replace(/^[^0-9]*/, "").split(".").map((n) => Number.parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    const diff = (pa[i] || 0) - (pb[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

async function ensureGitignoreEnvEntry(
  rootDir: string,
  dryRun: boolean,
  appliedFixes: AppliedFixRecord[],
  modifiedSet: Set<string>,
  backups: Map<string, string | null>,
): Promise<void> {
  const gitignorePath = path.join(rootDir, ".gitignore");
  let existing: string | null = null;
  try {
    existing = await fs.readFile(gitignorePath, "utf8");
  } catch {
    existing = null;
  }

  if (existing && /(?:^|\r?\n)\.env(?:\r?\n|$)/.test(existing)) {
    return;
  }

  if (!backups.has(gitignorePath)) {
    backups.set(gitignorePath, existing);
  }
  const block = "\n# Added by WebSecAuditor\n.env\n.env.*\n";
  const nextContent = existing ? `${existing.trimEnd()}${block}` : `.env\n.env.*\n`;
  if (!dryRun) {
    await fs.writeFile(gitignorePath, nextContent, "utf8");
  }
  modifiedSet.add(gitignorePath);
  appliedFixes.push({
    kind: "gitignore",
    file: gitignorePath,
    ruleId: "SEC-ENV-GITIGNORE",
    summary: "Added .env and .env.* to .gitignore",
  });
}

export async function runBatchAutoFix(options: BatchFixOptions): Promise<BatchFixReport> {
  const rootDir = path.resolve(options.targetDir);
  const dryRun = Boolean(options.dryRun);
  const patchEngine = new PatchEngine();
  const appliedFixes: AppliedFixRecord[] = [];
  const skippedReasons: Array<{ file: string; line?: number; ruleId: string; reason: string }> = [];
  const modifiedSet = new Set<string>();
  const backups = new Map<string, string | null>();

  const readFileCached = async (absPath: string): Promise<string | null> => {
    if (backups.has(absPath)) {
      return fs.readFile(absPath, "utf8").catch(() => null);
    }
    try {
      const content = await fs.readFile(absPath, "utf8");
      backups.set(absPath, content);
      return content;
    } catch {
      return null;
    }
  };

  // 1. Apply SAST code recipes grouped by file (descending line order so line offsets remain intact)
  const sastByFile = new Map<string, SastFinding[]>();
  for (const f of options.sastFindings || []) {
    if (f.isTestFile && !options.includeTestFiles) continue;
    const abs = path.resolve(rootDir, f.file);
    if (!sastByFile.has(abs)) sastByFile.set(abs, []);
    sastByFile.get(abs)!.push(f);
  }

  for (const [absPath, findings] of sastByFile.entries()) {
    let content = await readFileCached(absPath);
    if (content === null) continue;
    const sorted = [...findings].sort((a, b) => b.line - a.line);
    const seenLines = new Set<number>();
    let fileChanged = false;

    for (const f of sorted) {
      if (seenLines.has(f.line)) continue;
      const recipe = patchEngine.generatePatch(absPath, content, f.line, f.ruleId);
      if (!recipe) {
        skippedReasons.push({
          file: f.file,
          line: f.line,
          ruleId: f.ruleId,
          reason: "No deterministic auto-patch recipe for this pattern",
        });
        continue;
      }
      seenLines.add(f.line);
      content = recipe.patchedContent;
      fileChanged = true;
      appliedFixes.push({
        kind: "sast",
        file: absPath,
        line: f.line,
        ruleId: f.ruleId,
        summary: recipe.explanation,
      });
    }

    if (fileChanged) {
      if (!dryRun) {
        await fs.writeFile(absPath, content, "utf8");
      }
      modifiedSet.add(absPath);
    }
  }

  // 2. Redact / extract hardcoded secrets from files (ignoring git-history findings)
  const secretsByFile = new Map<string, SecretFinding[]>();
  for (const sf of options.secretFindings || []) {
    if (sf.commitHash) continue;
    if (sf.isTestFile && !options.includeTestFiles) continue;
    const abs = path.resolve(rootDir, sf.file);
    if (!secretsByFile.has(abs)) secretsByFile.set(abs, []);
    secretsByFile.get(abs)!.push(sf);
  }

  let touchedAnyEnvOrSecret = false;
  for (const [absPath, findings] of secretsByFile.entries()) {
    const content = await readFileCached(absPath);
    if (content === null) continue;
    const lines = content.split("\n");
    let fileChanged = false;

    for (const sf of findings) {
      const idx = sf.line - 1;
      if (idx < 0 || idx >= lines.length) continue;
      const redacted = redactSecretLine(lines[idx], sf);
      if (!redacted) {
        skippedReasons.push({
          file: sf.file,
          line: sf.line,
          ruleId: sf.patternId,
          reason: "Raw secret match unavailable on target line",
        });
        continue;
      }
      lines[idx] = redacted.nextLine;
      fileChanged = true;
      touchedAnyEnvOrSecret = true;
      appliedFixes.push({
        kind: "secret",
        file: absPath,
        line: sf.line,
        ruleId: sf.patternId,
        summary: redacted.summary,
      });
    }

    if (fileChanged) {
      if (!dryRun) {
        await fs.writeFile(absPath, lines.join("\n"), "utf8");
      }
      modifiedSet.add(absPath);
    }
  }

  if (touchedAnyEnvOrSecret) {
    await ensureGitignoreEnvEntry(rootDir, dryRun, appliedFixes, modifiedSet, backups);
  }

  // 3. Patch vulnerable npm dependencies & overrides in package.json for SCA findings
  const scaFindings = (options.scaFindings || []).filter((f) => Boolean(f.patchedVersion));
  const pkgJsonPath = path.join(rootDir, "package.json");
  if (scaFindings.length > 0) {
    const rawPkg = await readFileCached(pkgJsonPath);
    if (rawPkg !== null) {
      try {
        const pkg = JSON.parse(rawPkg) as Record<string, unknown>;
        const bestFixed = new Map<string, ScaFinding>();
        for (const f of scaFindings) {
          const prev = bestFixed.get(f.packageName);
          if (
            !prev ||
            (f.patchedVersion &&
              prev.patchedVersion &&
              compareSemverTuple(f.patchedVersion, prev.patchedVersion) > 0)
          ) {
            bestFixed.set(f.packageName, f);
          }
        }

        let pkgChanged = false;
        const deps =
          pkg.dependencies && typeof pkg.dependencies === "object"
            ? ({ ...(pkg.dependencies as Record<string, string>) })
            : undefined;
        const devDeps =
          pkg.devDependencies && typeof pkg.devDependencies === "object"
            ? ({ ...(pkg.devDependencies as Record<string, string>) })
            : undefined;
        const overrides =
          pkg.overrides && typeof pkg.overrides === "object"
            ? ({ ...(pkg.overrides as Record<string, unknown>) })
            : {};

        for (const [pkgName, finding] of bestFixed.entries()) {
          const targetRange = `>=${finding.patchedVersion}`;
          if (deps && pkgName in deps) {
            deps[pkgName] = `^${finding.patchedVersion}`;
            pkgChanged = true;
          } else if (devDeps && pkgName in devDeps) {
            devDeps[pkgName] = `^${finding.patchedVersion}`;
            pkgChanged = true;
          }
          overrides[pkgName] = targetRange;
          pkgChanged = true;
          appliedFixes.push({
            kind: "sca",
            file: pkgJsonPath,
            ruleId: finding.id,
            summary: `Pinned ${pkgName} ${targetRange} in package.json (resolves ${finding.id})`,
          });
        }

        if (pkgChanged) {
          if (deps) pkg.dependencies = deps;
          if (devDeps) pkg.devDependencies = devDeps;
          pkg.overrides = overrides;
          if (!dryRun) {
            await fs.writeFile(pkgJsonPath, `${JSON.stringify(pkg, null, 2)}\n`, "utf8");
          }
          modifiedSet.add(pkgJsonPath);
        }
      } catch {
        skippedReasons.push({
          file: "package.json",
          ruleId: "SCA-PARSE-ERR",
          reason: "Could not parse package.json for dependency patching",
        });
      }
    }
  }

  let verification: BatchFixReport["verification"];
  if (options.verifyTests && !dryRun && modifiedSet.size > 0) {
    const testCommand = options.testCommand || "npm test";
    const testRun = await new Promise<{ passed: boolean; stderr: string }>((resolveTest) => {
      exec(testCommand, { cwd: rootDir, timeout: 60_000 }, (err, _stdout, stderr) => {
        if (err) {
          resolveTest({ passed: false, stderr: String(stderr || err.message) });
        } else {
          resolveTest({ passed: true, stderr: "" });
        }
      });
    });

    if (!testRun.passed) {
      // Roll back every modified file cleanly
      for (const [filePath, orig] of backups.entries()) {
        if (orig === null) {
          await fs.rm(filePath, { force: true });
        } else {
          await fs.writeFile(filePath, orig, "utf8");
        }
      }
      verification = {
        ran: true,
        passed: false,
        testCommand,
        reverted: true,
        stderr: testRun.stderr,
      };
    } else {
      verification = {
        ran: true,
        passed: true,
        testCommand,
        reverted: false,
      };
    }
  }

  return {
    dryRun,
    appliedCount: appliedFixes.length,
    skippedCount: skippedReasons.length,
    filesModified: Array.from(modifiedSet),
    appliedFixes,
    skippedReasons,
    verification,
  };
}
