import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { SastScanner } from "./sast/index.js";
import { SecretHunter } from "./secrets/index.js";
import type { FindingSeverity, SecurityGrade } from "./types/index.js";
import { getPackageVersion } from "./version.js";

export interface DemoFindingSummary {
  source: "SAST" | "SECRET";
  id: string;
  severity: FindingSeverity;
  title: string;
  location: string;
  remediation: string;
}

export interface WebSecDemoReport {
  version: string;
  mode: "demo";
  score: number;
  grade: SecurityGrade;
  durationMs: number;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  findings: DemoFindingSummary[];
  markdown: string;
}

function computeGrade(score: number): SecurityGrade {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

export function formatDemoMarkdown(report: Omit<WebSecDemoReport, "markdown">): string {
  const lines = [
    "## 🛡️ WebSecAuditor Security Audit Summary (Offline Demo)",
    "",
    "| Metric | Value |",
    "| :--- | :--- |",
    `| Engine Version | \`v${report.version}\` |`,
    `| Security Grade | **${report.grade}** (**${report.score}/100**) |`,
    `| Total Findings | ${report.findings.length} (Critical: ${report.summary.critical}, High: ${report.summary.high}, Medium: ${report.summary.medium}) |`,
    `| Scan Duration | ${report.durationMs} ms |`,
    "",
    "### Sample Findings",
    "",
    "| Engine | Severity | Finding | Location |",
    "| :--- | :--- | :--- | :--- |",
    ...report.findings.map(
      (f) => `| ${f.source} | **${f.severity}** | ${f.title} (\`${f.id}\`) | \`${f.location}\` |`,
    ),
    "",
    "### Next Steps",
    "- Audit your repository: `npx -y @ritualdev-lab/web-sec-auditor audit .`",
    "- Audit a live app/API: `npx -y @ritualdev-lab/web-sec-auditor scan-url https://your-app.com`",
    "",
  ];
  return lines.join("\n");
}

/**
 * Runs a zero-config offline security audit on an isolated temporary sample web app fixture.
 */
export async function runOfflineDemo(): Promise<WebSecDemoReport> {
  const start = performance.now();
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "web-sec-auditor-demo-"));

  try {
    // Construct synthetic sample vulnerabilities & credentials dynamically so self-scans stay clean
    const sampleAwsKey = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
    const sampleSqlLine = [
      '  const sql = "SELECT * ',
      'FROM users ',
      'WHERE id = " + ',
      "req.query.id;",
    ].join("");
    const sampleXssLine = [
      '  res.send("<h1>Welcome " + ',
      "req.query.name + ",
      '"</h1>");',
    ].join("");
    const sampleAppCode = [
      'import express from "express";',
      "const app = express();",
      `const AWS_ACCESS_KEY_ID = "${sampleAwsKey}";`,
      "",
      'app.get("/users", async (req, res) => {',
      sampleSqlLine,
      sampleXssLine,
      "});",
      "",
    ].join("\n");

    await fs.writeFile(path.join(tmpDir, "app.ts"), sampleAppCode, "utf8");

    const sast = new SastScanner();
    const sastReport = await sast.scanPath(tmpDir);

    const hunter = new SecretHunter();
    const secretReport = await hunter.scanPath(tmpDir);

    const findings: DemoFindingSummary[] = [
      ...sastReport.findings.map((f) => ({
        source: "SAST" as const,
        id: f.ruleId,
        severity: f.severity,
        title: f.title,
        location: `${path.basename(f.file)}:${f.line}`,
        remediation: f.remediation,
      })),
      ...secretReport.findings.map((f) => ({
        source: "SECRET" as const,
        id: f.patternId,
        severity: f.severity,
        title: f.title,
        location: `${path.basename(f.file)}:${f.line}`,
        remediation: f.remediation,
      })),
    ];

    const summary = {
      critical: sastReport.summary.critical + secretReport.summary.critical,
      high: sastReport.summary.high + secretReport.summary.high,
      medium: sastReport.summary.medium + secretReport.summary.medium,
      low: sastReport.summary.low + secretReport.summary.low,
      info: sastReport.summary.info + secretReport.summary.info,
    };

    const penalty =
      summary.critical * 25 + summary.high * 15 + summary.medium * 8 + summary.low * 3;
    const score = Math.max(0, 100 - penalty);
    const grade = computeGrade(score);
    const durationMs = Math.max(1, Math.round(performance.now() - start));

    const partial: Omit<WebSecDemoReport, "markdown"> = {
      version: getPackageVersion(),
      mode: "demo",
      score,
      grade,
      durationMs,
      summary,
      findings,
    };

    return {
      ...partial,
      markdown: formatDemoMarkdown(partial),
    };
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}
