import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as fsSync from "node:fs";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { describe, test } from "node:test";
import {
  fixSecurityHeaders,
  generateRemediation,
  runBatchAutoFix,
} from "../src/patch/index.js";

describe("Phase 2: Batch Auto-Fix, Expanded Recipes & Security Header Remediation", () => {
  test("expanded remediation recipes cover weak hash, random, jwt none, debug, and TLS disable", () => {
    const md5Fix = generateRemediation(
      'const digest = crypto.createHash("md5").update(pw).digest("hex");',
      "SEC-CRYP-WEAK-HASH",
    );
    assert.ok(md5Fix?.replacementText.includes('"sha256"'));

    const randFix = generateRemediation("const token = Math.random().toString(36);", "SEC-CRYP-INSECURE-RANDOM");
    assert.ok(randFix?.replacementText.includes("globalThis.crypto.randomUUID()"));

    const jwtFix = generateRemediation(
      'jwt.verify(tok, key, { algorithms: ["none"] });',
      "SEC-CRYP-JWT-NONE",
    );
    assert.ok(jwtFix?.replacementText.includes('"HS256"'));
    assert.ok(!jwtFix?.replacementText.includes('"none"'));

    const debugFix = generateRemediation("const cfg = { debug: true };", "SEC-CONF-DEBUG");
    assert.ok(debugFix?.replacementText.includes('process.env.NODE_ENV !== "production"'));

    const tlsFix = generateRemediation(
      "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
      "SEC-CONF-DISABLE-TLS",
    );
    assert.ok(tlsFix?.replacementText.includes("'1'"));
  });

  test("runBatchAutoFix patches SAST bugs, extracts secrets, updates .gitignore, and pins SCA overrides", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "wsa-batch-fix-"));
    try {
      const appFile = path.join(tmpDir, "app.ts");
      const fakeAws = ["AKIA", "ABCDEFGH12345678"].join("");
      await fs.writeFile(
        appFile,
        [
          'const hash = createHash("md5").update("x").digest("hex");',
          `const awsKey = "${fakeAws}";`,
          'const q = "SELECT * FROM users WHERE id = \'" + req.query.id;',
        ].join("\n"),
        "utf8",
      );
      await fs.writeFile(
        path.join(tmpDir, "package.json"),
        JSON.stringify({ name: "fixture-app", version: "1.0.0", dependencies: { lodash: "4.17.20" } }, null, 2),
        "utf8",
      );

      const report = await runBatchAutoFix({
        targetDir: tmpDir,
        sastFindings: [
          {
            id: "1",
            ruleId: "SEC-CRYP-WEAK-HASH",
            category: "AUTH",
            title: "Weak hash",
            severity: "HIGH",
            cwe: "CWE-328",
            owasp: "A02",
            file: "app.ts",
            line: 1,
            column: 1,
            snippet: 'const hash = createHash("md5").update("x").digest("hex");',
            description: "md5",
            remediation: "use sha256",
          },
          {
            id: "2",
            ruleId: "SEC-INJ-SQLI",
            category: "INJECTION",
            title: "SQLi",
            severity: "CRITICAL",
            cwe: "CWE-89",
            owasp: "A03",
            file: "app.ts",
            line: 3,
            column: 1,
            snippet: 'const q = "SELECT * FROM users WHERE id = \'" + req.query.id;',
            description: "sqli",
            remediation: "param",
          },
        ],
        secretFindings: [
          {
            id: "s1",
            patternId: "SEC-TOK-AWS-KEY",
            title: "AWS Key",
            severity: "CRITICAL",
            file: "app.ts",
            line: 2,
            column: 1,
            maskedSecret: "AKIA****5678",
            entropy: 4.1,
            snippet: `const awsKey = "${fakeAws}";`,
            remediation: "use env",
            rawSecret: fakeAws,
          },
        ],
        scaFindings: [
          {
            id: "CVE-2021-23337",
            packageName: "lodash",
            currentVersion: "4.17.20",
            patchedVersion: "4.17.21",
            severity: "HIGH",
            title: "Command injection in lodash",
            description: "Upgrade lodash",
            remediation: "npm install lodash@4.17.21",
          },
        ],
      });

      assert.equal(report.appliedCount, 5);
      const patchedApp = await fs.readFile(appFile, "utf8");
      assert.ok(patchedApp.includes('"sha256"'));
      assert.ok(!patchedApp.includes(fakeAws));
      assert.ok(patchedApp.includes("process.env.AWS_KEY"));
      assert.ok(patchedApp.includes("$1"));

      const gitignore = await fs.readFile(path.join(tmpDir, ".gitignore"), "utf8");
      assert.ok(gitignore.includes(".env"));

      const pkg = JSON.parse(await fs.readFile(path.join(tmpDir, "package.json"), "utf8")) as {
        dependencies: Record<string, string>;
        overrides: Record<string, string>;
      };
      assert.equal(pkg.dependencies.lodash, "^4.17.21");
      assert.equal(pkg.overrides.lodash, ">=4.17.21");
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  test("runBatchAutoFix rolls back all edits when --verify-tests fails", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "wsa-rollback-"));
    try {
      const appFile = path.join(tmpDir, "app.ts");
      const original = 'const digest = createHash("md5").update("x").digest("hex");\n';
      await fs.writeFile(appFile, original, "utf8");

      const report = await runBatchAutoFix({
        targetDir: tmpDir,
        sastFindings: [
          {
            id: "1",
            ruleId: "SEC-CRYP-WEAK-HASH",
            category: "AUTH",
            title: "Weak hash",
            severity: "HIGH",
            cwe: "CWE-328",
            owasp: "A02",
            file: "app.ts",
            line: 1,
            column: 1,
            snippet: original.trim(),
            description: "md5",
            remediation: "use sha256",
          },
        ],
        verifyTests: true,
        testCommand: "node -e \"process.exit(1)\"",
      });

      assert.equal(report.verification?.passed, false);
      assert.equal(report.verification?.reverted, true);
      const after = await fs.readFile(appFile, "utf8");
      assert.equal(after, original);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  test("fixSecurityHeaders merges vercel.json headers and writes Cloudflare _headers idempotently", async () => {
    const vercelDir = await fs.mkdtemp(path.join(os.tmpdir(), "wsa-vercel-"));
    const cfDir = await fs.mkdtemp(path.join(os.tmpdir(), "wsa-cf-"));
    try {
      await fs.writeFile(path.join(vercelDir, "vercel.json"), JSON.stringify({ cleanUrls: true }), "utf8");
      const vRes = await fixSecurityHeaders({ targetDir: vercelDir });
      assert.equal(vRes.format, "vercel.json");
      assert.equal(vRes.headersAdded.length, 6);
      const vResSecond = await fixSecurityHeaders({ targetDir: vercelDir });
      assert.equal(vResSecond.headersAdded.length, 0);

      await fs.mkdir(path.join(cfDir, "public"), { recursive: true });
      const cfRes = await fixSecurityHeaders({
        targetDir: cfDir,
        missingHeaderKeys: ["Content-Security-Policy", "Strict-Transport-Security"],
      });
      assert.equal(cfRes.format, "cloudflare-headers");
      assert.deepEqual(cfRes.headersAdded, [
        "Content-Security-Policy",
        "Strict-Transport-Security",
      ]);
      const headersText = await fs.readFile(path.join(cfDir, "public", "_headers"), "utf8");
      assert.ok(headersText.includes("Content-Security-Policy:"));
      assert.ok(headersText.includes("Strict-Transport-Security:"));
    } finally {
      await fs.rm(vercelDir, { recursive: true, force: true });
      await fs.rm(cfDir, { recursive: true, force: true });
    }
  });

  test("CLI audit --fix and fix-headers execute end-to-end", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "wsa-cli-e2e-"));
    try {
      const distCli = path.resolve(process.cwd(), "dist", "cli.js");
      const srcCli = path.resolve(process.cwd(), "src", "cli.ts");
      const cliArgsPrefix = fsSync.existsSync(distCli) ? [distCli] : ["--import", "tsx", srcCli];
      const srcFile = path.join(tmpDir, "vuln.ts");
      await fs.writeFile(srcFile, 'const h = createHash("md5").update("a").digest("hex");\n', "utf8");

      const fixRun = spawnSync(process.execPath, [...cliArgsPrefix, "audit", tmpDir, "--fix"], {
        encoding: "utf8",
      });
      assert.equal(fixRun.status, 0, fixRun.stderr);
      assert.ok(fixRun.stdout.includes("Batch Auto-Fix"));
      const afterSrc = await fs.readFile(srcFile, "utf8");
      assert.ok(afterSrc.includes('"sha256"'));

      const hdrRun = spawnSync(process.execPath, [...cliArgsPrefix, "fix-headers", tmpDir, "--json"], {
        encoding: "utf8",
      });
      assert.equal(hdrRun.status, 0, hdrRun.stderr);
      const hdrJson = JSON.parse(hdrRun.stdout) as { headersAdded: string[] };
      assert.equal(hdrJson.headersAdded.length, 6);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
