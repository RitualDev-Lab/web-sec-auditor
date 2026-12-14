import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { runOfflineDemo } from "../src/demo.js";
import { getPackageVersion } from "../src/version.js";

test("runOfflineDemo audits synthetic web fixture offline with grade, score, and markdown", async () => {
  const report = await runOfflineDemo();
  assert.equal(report.version, getPackageVersion());
  assert.equal(report.mode, "demo");
  assert.ok(report.score < 100, `Expected score < 100 for vulnerable fixture, got ${report.score}`);
  assert.ok(["A", "B", "C", "D", "F"].includes(report.grade));
  assert.ok(report.findings.length >= 2, "Expected SAST and secret findings on demo fixture");
  assert.ok(report.markdown.includes("WebSecAuditor Security Audit Summary"));
  assert.ok(report.markdown.includes("npx -y @ritualdev-lab/web-sec-auditor audit ."));
});

test("CLI demo subcommand supports text, --markdown, and --json without network", () => {
  const rootDir = path.resolve(import.meta.dirname, "..");
  const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, "package.json"), "utf8")) as {
    version: string;
  };
  const distCli = path.join(rootDir, "dist", "cli.js");
  const cliEntry = fs.existsSync(distCli)
    ? [distCli]
    : ["--import", "tsx", path.join(rootDir, "src", "cli.ts")];

  const textOut = execFileSync(process.execPath, [...cliEntry, "demo"], {
    cwd: rootDir,
    encoding: "utf8",
  });
  assert.ok(textOut.includes(`v${pkg.version}`));
  assert.ok(textOut.includes("Security Grade:"));
  assert.ok(textOut.includes("npx -y @ritualdev-lab/web-sec-auditor audit ."));

  const mdOut = execFileSync(process.execPath, [...cliEntry, "demo", "--markdown"], {
    cwd: rootDir,
    encoding: "utf8",
  });
  assert.ok(mdOut.includes("WebSecAuditor Security Audit Summary"));

  const jsonOut = execFileSync(process.execPath, [...cliEntry, "demo", "--json"], {
    cwd: rootDir,
    encoding: "utf8",
  });
  const parsed = JSON.parse(jsonOut) as { version: string; mode: string; findings: unknown[] };
  assert.equal(parsed.version, pkg.version);
  assert.equal(parsed.mode, "demo");
  assert.ok(parsed.findings.length >= 2);
});
