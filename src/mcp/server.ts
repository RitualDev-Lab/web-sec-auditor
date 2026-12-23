import * as fs from "node:fs/promises";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { DastScanner } from "../dast/index.js";
import { PatchEngine } from "../patch/index.js";
import { SastScanner } from "../sast/index.js";
import { ScaScanner } from "../sca/index.js";
import { SecretHunter } from "../secrets/index.js";
import type { FindingSeverity } from "../types/index.js";
import { getWorkspaceRoot, resolveWorkspacePath } from "../utils/workspace-path.js";
import { getPackageVersion } from "../version.js";

export interface McpServerConfig {
  workspaceRoot?: string;
  allowPrivatePolicy?: boolean;
}

function resolveEffectiveAllowPrivate(
  requestedAllowPrivate?: boolean,
  policyOverride?: boolean,
): boolean {
  if (policyOverride === false) {
    return false;
  }
  const envPolicy = process.env.WEB_SEC_AUDITOR_ALLOW_PRIVATE?.trim().toLowerCase();
  if (envPolicy === "false" || envPolicy === "0" || envPolicy === "no") {
    return false;
  }
  return Boolean(requestedAllowPrivate);
}

export function createMcpServer(config?: McpServerConfig): McpServer {
  const server = new McpServer({
    name: "web-sec-auditor",
    version: getPackageVersion(),
  });

  // 1. Tool: audit_url (DAST)
  server.tool(
    "audit_url",
    "Audit a live web application or API endpoint for missing security headers (CSP, HSTS, XFO), insecure cookies, dangerous CORS policies, and transport gaps. Protected against SSRF.",
    {
      url: z.string().describe("Target URL to audit, e.g. https://example.com"),
      timeoutMs: z.number().optional().describe("Request timeout in milliseconds (default: 10000)"),
      allowPrivate: z
        .boolean()
        .optional()
        .default(false)
        .describe(
          "Explicitly permit auditing localhost or private RFC 1918 addresses (default: false to prevent SSRF)",
        ),
    },
    async ({ url, timeoutMs, allowPrivate }) => {
      try {
        const effectiveAllowPrivate = resolveEffectiveAllowPrivate(
          allowPrivate,
          config?.allowPrivatePolicy,
        );
        const scanner = new DastScanner({ timeoutMs, allowPrivate: effectiveAllowPrivate });
        const report = await scanner.scanUrl(url);
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(report, null, 2),
            },
          ],
        };
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `Audit failed: ${(err as Error).message}`,
            },
          ],
        };
      }
    },
  );

  // 2. Tool: audit_code (SAST)
  server.tool(
    "audit_code",
    "Perform Static Application Security Testing (SAST) on source code or directories to detect SQLi, Command Injection, Path Traversal, DOM-XSS, SSRF, and broken cryptography.",
    {
      path: z.string().describe("Path to local file or directory to scan"),
      threshold: z
        .enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
        .optional()
        .describe("Minimum severity threshold"),
    },
    async ({ path: targetPath, threshold }) => {
      try {
        const workspaceRoot = getWorkspaceRoot(config?.workspaceRoot);
        const safePath = await resolveWorkspacePath(targetPath, workspaceRoot);
        const scanner = new SastScanner();
        const report = await scanner.scanPath(safePath, {
          threshold: threshold as FindingSeverity | undefined,
          workspaceRoot,
        });
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(report, null, 2),
            },
          ],
        };
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `Code audit failed: ${(err as Error).message}`,
            },
          ],
        };
      }
    },
  );

  // 3. Tool: hunt_secrets (Secret Hunter)
  server.tool(
    "hunt_secrets",
    "Hunt for hardcoded cloud credentials (AWS, GCP), LLM API keys (OpenAI, Anthropic), payment tokens (Stripe), private keys, and high-entropy secrets in files or git history.",
    {
      path: z.string().describe("Path to local directory or git repository to scan"),
      gitHistory: z.boolean().optional().describe("Whether to scan git commit diff history"),
      minEntropy: z
        .number()
        .optional()
        .describe("Minimum Shannon entropy threshold (default: 3.5)"),
    },
    async ({ path: targetPath, gitHistory, minEntropy }) => {
      try {
        const workspaceRoot = getWorkspaceRoot(config?.workspaceRoot);
        const safePath = await resolveWorkspacePath(targetPath, workspaceRoot);
        const hunter = new SecretHunter();
        const report = gitHistory
          ? await hunter.scanGitHistory(safePath, { minEntropy, workspaceRoot })
          : await hunter.scanPath(safePath, { minEntropy, workspaceRoot });
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(report, null, 2),
            },
          ],
        };
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `Secret hunt failed: ${(err as Error).message}`,
            },
          ],
        };
      }
    },
  );

  // 4. Tool: audit_dependencies (SCA)
  server.tool(
    "audit_dependencies",
    "Audit third-party package dependencies in package.json against the OSV open-source vulnerability database for known CVEs and security advisories.",
    {
      manifestPath: z.string().describe("Path to package.json or directory containing it"),
      includeDev: z.boolean().optional().describe("Include devDependencies in the scan"),
    },
    async ({ manifestPath, includeDev }) => {
      try {
        const workspaceRoot = getWorkspaceRoot(config?.workspaceRoot);
        const safePath = await resolveWorkspacePath(manifestPath, workspaceRoot);
        const sca = new ScaScanner();
        const report = await sca.scanManifest(safePath, { includeDev, workspaceRoot });
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(report, null, 2),
            },
          ],
        };
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `Dependency audit failed: ${(err as Error).message}`,
            },
          ],
        };
      }
    },
  );

  // 5. Tool: generate_patch (Auto-Patch Preview)
  server.tool(
    "generate_patch",
    "Generate automated defensive remediation code and a unified git diff patch for a detected vulnerability (read-only preview; does not modify disk).",
    {
      filePath: z.string().describe("Path to the vulnerable file within project workspace"),
      lineNumber: z.number().describe("Line number where the vulnerability was flagged"),
      ruleId: z.string().describe("Vulnerability rule ID (e.g. SEC-INJ-SQLI, SEC-INJ-CMD)"),
    },
    async ({ filePath, lineNumber, ruleId }) => {
      let safePath: string;
      try {
        const workspaceRoot = getWorkspaceRoot(config?.workspaceRoot);
        safePath = await resolveWorkspacePath(filePath, workspaceRoot);
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: (err as Error).message,
            },
          ],
        };
      }

      let content: string;
      try {
        const stat = await fs.stat(safePath);
        if (!stat.isFile()) {
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: `Target '${filePath}' is not a regular file.`,
              },
            ],
          };
        }
        content = await fs.readFile(safePath, "utf-8");
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `Failed to read target file '${filePath}': ${(err as Error).message}`,
            },
          ],
        };
      }

      const patchEngine = new PatchEngine();
      const recipe = patchEngine.generatePatch(safePath, content, lineNumber, ruleId);

      if (!recipe) {
        return {
          content: [
            {
              type: "text",
              text: `No automated patch recipe available for ${ruleId} at ${filePath}:${lineNumber}.`,
            },
          ],
        };
      }

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ...recipe,
                safetyNotice:
                  "Read-only preview: This tool only computes the defensive patch recipe and unified diff. It does NOT modify or overwrite files on disk. To apply this patch, confirm with user or run 'web-sec-auditor patch <file>'.",
              },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  return server;
}

/**
 * Runs the MCP server over stdio for AI clients (Cursor, Claude Desktop, Antigravity, Windsurf).
 */
export async function startMcpServer(): Promise<void> {
  const server = createMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
