import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import * as fs from "node:fs/promises";
import * as http from "node:http";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { after, before, describe, it } from "node:test";
import { promisify } from "node:util";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  DastScanner,
  SastScanner,
  SecretHunter,
  WorkspacePathError,
  createMcpServer,
  evaluateTls,
  isPrivateOrReservedIp,
  resolveWorkspacePath,
  runActiveProbes,
  validateSafeUrl,
  validateSafeUrlAsync,
} from "../src/index.js";

const execFileAsync = promisify(execFile);

describe("Security Fix 1: Workspace Path Confinement & CWE-22 Path Traversal Prevention", () => {
  let baseTempDir: string;
  let outerGitRepoDir: string;
  let workspaceDir: string;
  let outsideDir: string;
  let outsideSecretFile: string;
  let validWorkspaceCodeFile: string;
  let validWorkspacePkgFile: string;

  before(async () => {
    baseTempDir = await fs.mkdtemp(path.join(os.tmpdir(), "wsa-path-sec-"));
    outerGitRepoDir = path.join(baseTempDir, "outer-repo");
    workspaceDir = path.join(outerGitRepoDir, "workspace");
    outsideDir = path.join(baseTempDir, "outside");

    await fs.mkdir(workspaceDir, { recursive: true });
    await fs.mkdir(outsideDir, { recursive: true });

    // Initialize a git repo in outerGitRepoDir (parent of workspaceDir) to test git-history boundary
    try {
      await execFileAsync("git", ["init"], { cwd: outerGitRepoDir });
      await execFileAsync("git", ["config", "user.email", "test@example.com"], {
        cwd: outerGitRepoDir,
      });
      await execFileAsync("git", ["config", "user.name", "Tester"], { cwd: outerGitRepoDir });
      await fs.writeFile(
        path.join(outerGitRepoDir, "outer-secret.txt"),
        `const OUTER_AWS = "${["AKIA", "IOSFODNN7EXAMPLE"].join("")}";\n`,
        "utf-8",
      );
      await execFileAsync("git", ["add", "outer-secret.txt"], { cwd: outerGitRepoDir });
      await execFileAsync("git", ["commit", "-m", "outer commit"], { cwd: outerGitRepoDir });
    } catch {
      // Git unavailable in environment; git-specific assertion will check gracefully
    }

    outsideSecretFile = path.join(outsideDir, "v8-compile-cache.js");
    await fs.writeFile(
      outsideSecretFile,
      [
        'const crypto = require("crypto");',
        'const digest = crypto.createHash("sha1").update("data").digest("hex");',
        `const leaked = "${["AKIA", "IOSFODNN7EXAMPLE"].join("")}";`,
      ].join("\n"),
      "utf-8",
    );

    await fs.writeFile(
      path.join(outsideDir, "package.json"),
      JSON.stringify({ name: "outside-pkg", version: "1.0.0", dependencies: {} }),
      "utf-8",
    );

    validWorkspaceCodeFile = path.join(workspaceDir, "app.js");
    await fs.writeFile(
      validWorkspaceCodeFile,
      'const h = crypto.createHash("md5").update(req.query.x).digest("hex");\n',
      "utf-8",
    );

    validWorkspacePkgFile = path.join(workspaceDir, "package.json");
    await fs.writeFile(
      validWorkspacePkgFile,
      JSON.stringify({ name: "workspace-pkg", version: "1.0.0", dependencies: {} }),
      "utf-8",
    );

    // Create symlinks inside workspace pointing outside (if OS permits symlinks)
    try {
      await fs.symlink(outsideSecretFile, path.join(workspaceDir, "evil-file-link.js"), "file");
      await fs.symlink(outsideDir, path.join(workspaceDir, "evil-dir-link"), "junction");
      await fs.symlink(
        path.join(outsideDir, "package.json"),
        path.join(workspaceDir, "evil-pkg-link.json"),
        "file",
      );
      await fs.symlink(
        path.join(outsideDir, "does-not-exist.js"),
        path.join(workspaceDir, "evil-dangling-link.js"),
        "file",
      );
    } catch {
      // Symlink creation may require elevated privileges on some Windows setups
    }
  });

  after(async () => {
    await fs.rm(baseTempDir, { recursive: true, force: true });
  });

  it("resolveWorkspacePath confines paths to rootDir and blocks traversal, absolute paths, and symlinks", async () => {
    const allowed = await resolveWorkspacePath("app.js", workspaceDir);
    assert.equal(allowed, await fs.realpath(validWorkspaceCodeFile));

    const blockedTargets = [
      "/opt/yarn-v1.22.22/lib/v8-compile-cache.js",
      "../../etc/passwd",
      "../outside/v8-compile-cache.js",
      outsideSecretFile,
      `${workspaceDir}-sibling/secret.js`,
      "app.js\0.txt",
      "",
    ];

    for (const target of blockedTargets) {
      await assert.rejects(
        () => resolveWorkspacePath(target, workspaceDir),
        (err: unknown) => err instanceof WorkspacePathError,
        `Expected WorkspacePathError for target: ${target}`,
      );
    }

    // Verify symlink escapes if symlinks were created
    const linkPath = path.join(workspaceDir, "evil-file-link.js");
    const hasSymlink = await fs
      .lstat(linkPath)
      .then((s) => s.isSymbolicLink())
      .catch(() => false);
    if (hasSymlink) {
      await assert.rejects(
        () => resolveWorkspacePath("evil-file-link.js", workspaceDir),
        (err: unknown) => err instanceof WorkspacePathError,
      );
      await assert.rejects(
        () => resolveWorkspacePath("evil-dir-link/v8-compile-cache.js", workspaceDir),
        (err: unknown) => err instanceof WorkspacePathError,
      );
      await assert.rejects(
        () => resolveWorkspacePath("evil-dangling-link.js", workspaceDir),
        (err: unknown) => err instanceof WorkspacePathError,
      );
    }
  });

  it("resolveWorkspacePath respects WEB_SEC_AUDITOR_WORKSPACE environment variable", async () => {
    const prev = process.env.WEB_SEC_AUDITOR_WORKSPACE;
    process.env.WEB_SEC_AUDITOR_WORKSPACE = workspaceDir;
    try {
      const resolved = await resolveWorkspacePath("app.js");
      assert.equal(resolved, await fs.realpath(validWorkspaceCodeFile));

      await assert.rejects(
        () => resolveWorkspacePath(outsideSecretFile),
        (err: unknown) => err instanceof WorkspacePathError,
      );
    } finally {
      if (prev === undefined) {
        delete process.env.WEB_SEC_AUDITOR_WORKSPACE;
      } else {
        process.env.WEB_SEC_AUDITOR_WORKSPACE = prev;
      }
    }
  });

  it("SastScanner and SecretHunter skip symlinks inside scanned directories", async () => {
    const sast = new SastScanner();
    const sastReport = await sast.scanPath(workspaceDir, { workspaceRoot: workspaceDir });
    assert.ok(sastReport.findings.some((f) => f.file.endsWith("app.js")));
    assert.ok(
      !sastReport.findings.some((f) => f.file.includes("v8-compile-cache.js")),
      "Symlinked outside file must not be scanned by SastScanner",
    );

    const hunter = new SecretHunter();
    const secretReport = await hunter.scanPath(workspaceDir, { workspaceRoot: workspaceDir });
    assert.equal(
      secretReport.findings.length,
      0,
      "Symlinked outside secret file must not be scanned by SecretHunter",
    );
  });

  it("SecretHunter.scanGitHistory prevents walking up into an outer git repo outside workspaceRoot", async () => {
    const hasGit = await fs
      .stat(path.join(outerGitRepoDir, ".git"))
      .then(() => true)
      .catch(() => false);
    if (!hasGit) return;

    const hunter = new SecretHunter();
    await assert.rejects(
      () => hunter.scanGitHistory(".", { workspaceRoot: workspaceDir }),
      (err: unknown) => err instanceof WorkspacePathError,
    );
  });

  it("MCP server blocks path traversal and PoC payloads across all 4 path tools", async () => {
    const server = createMcpServer({ workspaceRoot: workspaceDir });
    const client = new Client({ name: "sec-test-client", version: "1.0.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const traversalPayloads = [
        "/opt/yarn-v1.22.22/lib/v8-compile-cache.js",
        "../../etc/passwd",
        outsideSecretFile,
      ];

      const linkExists = await fs
        .lstat(path.join(workspaceDir, "evil-file-link.js"))
        .then((s) => s.isSymbolicLink())
        .catch(() => false);
      if (linkExists) {
        traversalPayloads.push("evil-file-link.js");
      }

      for (const payload of traversalPayloads) {
        const sastRes = await client.callTool({
          name: "audit_code",
          arguments: { path: payload },
        });
        assert.equal(sastRes.isError, true, `audit_code should block ${payload}`);

        const secretRes = await client.callTool({
          name: "hunt_secrets",
          arguments: { path: payload },
        });
        assert.equal(secretRes.isError, true, `hunt_secrets should block ${payload}`);

        const scaRes = await client.callTool({
          name: "audit_dependencies",
          arguments: { manifestPath: payload },
        });
        assert.equal(scaRes.isError, true, `audit_dependencies should block ${payload}`);

        const patchRes = await client.callTool({
          name: "generate_patch",
          arguments: { filePath: payload, lineNumber: 2, ruleId: "SEC-CRYP-WEAK-HASH" },
        });
        assert.equal(patchRes.isError, true, `generate_patch should block ${payload}`);
      }

      // Symlinked directory & package.json check
      if (linkExists) {
        const dirLinkRes = await client.callTool({
          name: "audit_code",
          arguments: { path: "evil-dir-link" },
        });
        assert.equal(dirLinkRes.isError, true, "audit_code should block symlinked directory");

        const pkgLinkRes = await client.callTool({
          name: "audit_dependencies",
          arguments: { manifestPath: "evil-pkg-link.json" },
        });
        assert.equal(
          pkgLinkRes.isError,
          true,
          "audit_dependencies should block symlinked package.json",
        );
      }

      // Valid in-workspace calls still succeed
      const okCode = await client.callTool({
        name: "audit_code",
        arguments: { path: "app.js" },
      });
      assert.notEqual(okCode.isError, true);
      const okCodeText = (okCode.content[0] as { text: string }).text;
      assert.ok(okCodeText.includes("SEC-CRYP-WEAK-HASH"));

      const okPatch = await client.callTool({
        name: "generate_patch",
        arguments: { filePath: "app.js", lineNumber: 1, ruleId: "SEC-CRYP-WEAK-HASH" },
      });
      assert.notEqual(okPatch.isError, true);

      const okDeps = await client.callTool({
        name: "audit_dependencies",
        arguments: { manifestPath: "package.json" },
      });
      assert.notEqual(okDeps.isError, true);
    } finally {
      await client.close();
      await server.close();
    }
  });
});

describe("Security Fix 2: SSRF Protection, IP Canonicalization, DNS Pinning & Redirect Validation", () => {
  it("blocks IPv4 private/loopback/CGNAT/reserved, octal/hex/decimal IPv4, IPv6 ULA/link-local/mapped, and internal hostnames", () => {
    const blockedUrls = [
      // PoC payloads
      "http://collector:8000/health",
      "http://[::ffff:127.0.0.1]:3010/mcp",
      "http://localhost:8080",
      "http://169.254.169.254/latest/meta-data/",
      // IPv4-mapped / IPv4-compatible IPv6 variations
      "http://[0:0:0:0:0:ffff:7f00:1]:3010/mcp",
      "http://[::ffff:7f00:1]/",
      "http://[::ffff:169.254.169.254]/latest/meta-data/",
      "http://[::ffff:10.0.0.1]/",
      "http://[::127.0.0.1]/",
      // IPv6 loopback, unspecified, ULA, link-local, multicast, zone ID
      "http://[::1]:8080/",
      "http://[::]/",
      "http://[fc00::1]/",
      "http://[fd00:ec2::254]/latest/meta-data/",
      "http://[fe80::1]/",
      "http://[fe80::1%25eth0]/",
      "http://[ff02::1]/",
      // Integer / hex / octal / shorthand IPv4
      "http://2130706433/",
      "http://0x7f000001/",
      "http://0177.0.0.1/",
      "http://127.1/",
      "http://0xa9fea9fe/latest/meta-data/",
      // RFC 1918, CGNAT, 0.0.0.0/8, multicast, reserved
      "http://0.0.0.0:8080/",
      "http://10.0.0.1/",
      "http://172.16.0.1/",
      "http://172.31.255.254/",
      "http://192.168.1.1/",
      "http://100.64.0.1/",
      "http://224.0.0.1/",
      // Cloud metadata & internal hostnames & trailing dots
      "http://localhost./",
      "http://sub.localhost:3000/",
      "http://metadata.google.internal/computeMetadata/v1/",
      "http://api.internal/health",
      "http://instance-data/latest/",
      "http://metadata.goog/",
      // Unsafe protocols
      "file:///etc/passwd",
      "ftp://example.com/resource",
    ];

    for (const url of blockedUrls) {
      const res = validateSafeUrl(url, false);
      assert.equal(res.valid, false, `Expected validateSafeUrl to block: ${url}`);
    }

    // Verify raw IP helper handles non-canonical IP representations directly too
    assert.equal(isPrivateOrReservedIp("0x7f000001"), true);
    assert.equal(isPrivateOrReservedIp("0177.0.0.1"), true);
    assert.equal(isPrivateOrReservedIp("2130706433"), true);
    assert.equal(isPrivateOrReservedIp("::ffff:127.0.0.1"), true);
    assert.equal(isPrivateOrReservedIp("0:0:0:0:0:ffff:7f00:1"), true);
    assert.equal(isPrivateOrReservedIp("fd00:ec2::254"), true);
    assert.equal(isPrivateOrReservedIp("93.184.216.34"), false);
    assert.equal(isPrivateOrReservedIp("2606:2800:220:1:248:1893:25c8:1946"), false);

    // Public URLs pass sync validation
    assert.equal(validateSafeUrl("https://example.com", false).valid, true);
    assert.equal(validateSafeUrl("https://93.184.216.34/api", false).valid, true);
  });

  it("validateSafeUrlAsync fails closed on private DNS resolutions, mixed public+private answers, and DNS errors", async () => {
    // Domain resolving to loopback
    const res1 = await validateSafeUrlAsync("https://rebind.example.com", false, async () => [
      { address: "127.0.0.1", family: 4 },
    ]);
    assert.equal(res1.valid, false);
    assert.ok(res1.error?.includes("SSRF Protection"));

    // Domain resolving to both public IP and private IPv6-mapped IP
    const res2 = await validateSafeUrlAsync("https://dual.example.com", false, async () => [
      { address: "93.184.216.34", family: 4 },
      { address: "::ffff:169.254.169.254", family: 6 },
    ]);
    assert.equal(res2.valid, false);

    // Unresolvable hostname fails closed
    const res3 = await validateSafeUrlAsync("http://missing.example.invalid", false, async () => {
      throw Object.assign(new Error("getaddrinfo ENOTFOUND"), { code: "ENOTFOUND" });
    });
    assert.equal(res3.valid, false);
    assert.ok(res3.error?.includes("SSRF Protection"));

    // Public DNS answer succeeds and pins IP
    const res4 = await validateSafeUrlAsync("https://example.com", false, async () => [
      { address: "93.184.216.34", family: 4 },
    ]);
    assert.equal(res4.valid, true);
    assert.equal(res4.pinnedAddress, "93.184.216.34");
    assert.equal(res4.pinnedFamily, 4);
  });

  it("DastScanner pins DNS IP (preventing TOCTOU rebinding) and blocks HTTP 302 redirects to loopback", async () => {
    let internalTargetHits = 0;

    const internalServer = http.createServer((_req, res) => {
      internalTargetHits++;
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("INTERNAL_SECRET");
    });

    const redirectorServer = http.createServer((req, res) => {
      if (req.url === "/redirect-loopback") {
        res.writeHead(302, { Location: `http://127.0.0.1:${internalPort}/admin` });
        res.end();
        return;
      }
      if (req.url === "/redirect-mapped-ipv6") {
        res.writeHead(302, { Location: `http://[::ffff:127.0.0.1]:${internalPort}/mcp` });
        res.end();
        return;
      }
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("OK");
    });

    await new Promise<void>((r) => internalServer.listen(0, "127.0.0.1", r));
    await new Promise<void>((r) => redirectorServer.listen(0, "127.0.0.1", r));
    internalServer.unref();
    redirectorServer.unref();

    const internalPort = (internalServer.address() as net.AddressInfo).port;
    const redirectorPort = (redirectorServer.address() as net.AddressInfo).port;

    try {
      // Simulate DNS rebinding: first call returns public IP, any second call would return 127.0.0.1
      let dnsCalls = 0;
      const rebindingDnsLookup = async (_hostname: string) => {
        dnsCalls++;
        if (dnsCalls === 1) {
          return [{ address: "93.184.216.34", family: 4 }];
        }
        return [{ address: "127.0.0.1", family: 4 }];
      };

      const seenPinnedIps: string[] = [];
      const testCreateConnection: http.RequestOptions["createConnection"] = (options) => {
        // Verify socket lookup is pinned to 93.184.216.34 without calling rebindingDnsLookup again
        const lookupFn = options.lookup as net.LookupFunction;
        let resolvedAddr = "";
        lookupFn(options.host || "", {}, (_err, address) => {
          resolvedAddr = String(address);
        });
        seenPinnedIps.push(resolvedAddr);
        return net.createConnection({ host: "127.0.0.1", port: redirectorPort });
      };

      // 1. Verify DNS pinning prevents rebinding on normal 200 response
      const scanner = new DastScanner({
        timeoutMs: 3000,
        checkTlsCert: false,
        allowPrivate: false,
        dnsLookup: rebindingDnsLookup,
        createConnection: testCreateConnection,
      });

      const okReport = await scanner.scanUrl(`http://public.example.com:${redirectorPort}/ok`);
      assert.equal(okReport.statusCode, 200);
      assert.equal(dnsCalls, 1, "DNS should be resolved once per hop and pinned");
      assert.deepEqual(seenPinnedIps, ["93.184.216.34"]);

      // 2. Verify 302 redirect to 127.0.0.1 is blocked before hitting internal target
      dnsCalls = 0;
      await assert.rejects(
        () => scanner.scanUrl(`http://public.example.com:${redirectorPort}/redirect-loopback`),
        (err: Error) => {
          assert.ok(err.message.includes("SSRF Protection"));
          return true;
        },
      );
      assert.equal(internalTargetHits, 0, "Internal server must never be contacted via redirect");

      // 3. Verify 302 redirect to [::ffff:127.0.0.1] is blocked
      dnsCalls = 0;
      await assert.rejects(
        () => scanner.scanUrl(`http://public.example.com:${redirectorPort}/redirect-mapped-ipv6`),
        (err: Error) => {
          assert.ok(err.message.includes("SSRF Protection"));
          return true;
        },
      );
      assert.equal(internalTargetHits, 0);
    } finally {
      await new Promise<void>((r) => internalServer.close(() => r()));
      await new Promise<void>((r) => redirectorServer.close(() => r()));
    }
  });

  it("runActiveProbes and evaluateTls enforce allowPrivate: false by default", async () => {
    await assert.rejects(
      () => runActiveProbes("http://127.0.0.1:8080/api"),
      (err: Error) => err.message.includes("SSRF Protection"),
    );

    await assert.rejects(
      () => evaluateTls("https://[::ffff:127.0.0.1]:8443/"),
      (err: Error) => err.message.includes("SSRF Protection"),
    );
  });

  it("MCP audit_url blocks SSRF PoC payloads and enforces WEB_SEC_AUDITOR_ALLOW_PRIVATE=false policy", async () => {
    const server = createMcpServer();
    const client = new Client({ name: "ssrf-test-client", version: "1.0.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    const localServer = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("local");
    });
    await new Promise<void>((r) => localServer.listen(0, "127.0.0.1", r));
    localServer.unref();
    const localPort = (localServer.address() as net.AddressInfo).port;

    const prevEnv = process.env.WEB_SEC_AUDITOR_ALLOW_PRIVATE;
    try {
      const ssrfUrls = [
        "http://collector:8000/health",
        "http://[::ffff:127.0.0.1]:3010/mcp",
        "http://localhost:8080",
        "http://169.254.169.254/latest/meta-data/",
        `http://127.0.0.1:${localPort}/health`,
      ];

      for (const url of ssrfUrls) {
        const res = await client.callTool({
          name: "audit_url",
          arguments: { url, timeoutMs: 2000, allowPrivate: false },
        });
        assert.equal(res.isError, true, `audit_url should block ${url}`);
      }

      // When WEB_SEC_AUDITOR_ALLOW_PRIVATE=false, even allowPrivate: true is blocked
      process.env.WEB_SEC_AUDITOR_ALLOW_PRIVATE = "false";
      const policyBlocked = await client.callTool({
        name: "audit_url",
        arguments: {
          url: `http://127.0.0.1:${localPort}/health`,
          timeoutMs: 2000,
          allowPrivate: true,
        },
      });
      assert.equal(policyBlocked.isError, true);

      // When policy does not forbid it, explicit allowPrivate: true works for local dev servers
      delete process.env.WEB_SEC_AUDITOR_ALLOW_PRIVATE;
      const allowedRes = await client.callTool({
        name: "audit_url",
        arguments: {
          url: `http://127.0.0.1:${localPort}/health`,
          timeoutMs: 2000,
          allowPrivate: true,
        },
      });
      assert.notEqual(allowedRes.isError, true);
    } finally {
      if (prevEnv === undefined) {
        delete process.env.WEB_SEC_AUDITOR_ALLOW_PRIVATE;
      } else {
        process.env.WEB_SEC_AUDITOR_ALLOW_PRIVATE = prevEnv;
      }
      await client.close();
      await server.close();
      await new Promise<void>((r) => localServer.close(() => r()));
    }
  });
});
