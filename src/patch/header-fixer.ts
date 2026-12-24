import * as fs from "node:fs/promises";
import * as path from "node:path";

export interface SecurityHeaderSpec {
  key: string;
  value: string;
}

export const RECOMMENDED_SECURITY_HEADERS: SecurityHeaderSpec[] = [
  {
    key: "Content-Security-Policy",
    value:
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
  },
  {
    key: "Strict-Transport-Security",
    value: "max-age=63072000; includeSubDomains; preload",
  },
  {
    key: "X-Frame-Options",
    value: "DENY",
  },
  {
    key: "X-Content-Type-Options",
    value: "nosniff",
  },
  {
    key: "Referrer-Policy",
    value: "strict-origin-when-cross-origin",
  },
  {
    key: "Permissions-Policy",
    value: "camera=(), microphone=(), geolocation=(), payment=()",
  },
];

export interface FixHeadersOptions {
  targetDir?: string;
  dryRun?: boolean;
  missingHeaderKeys?: string[];
}

export interface FixHeadersResult {
  targetFile: string;
  format: "vercel.json" | "cloudflare-headers" | "next-headers-snippet";
  dryRun: boolean;
  headersAdded: string[];
  preview: string;
}

const HEADERS_START = "# >>> WebSecAuditor Security Headers >>>";
const HEADERS_END = "# <<< WebSecAuditor Security Headers <<<";

async function fileExists(filePath: string): Promise<boolean> {
  try {
    await fs.stat(filePath);
    return true;
  } catch {
    return false;
  }
}

export async function fixSecurityHeaders(options: FixHeadersOptions = {}): Promise<FixHeadersResult> {
  const rootDir = path.resolve(options.targetDir || process.cwd());
  const dryRun = Boolean(options.dryRun);

  const filterKeys = options.missingHeaderKeys?.length
    ? new Set(options.missingHeaderKeys.map((k) => k.toLowerCase()))
    : null;
  const specs = filterKeys
    ? RECOMMENDED_SECURITY_HEADERS.filter((h) => filterKeys.has(h.key.toLowerCase()))
    : RECOMMENDED_SECURITY_HEADERS;

  // 1. If vercel.json exists, merge missing headers into headers[source="/(.*)"]
  const vercelPath = path.join(rootDir, "vercel.json");
  if (await fileExists(vercelPath)) {
    const raw = await fs.readFile(vercelPath, "utf8");
    const parsed = (JSON.parse(raw) as Record<string, unknown>) || {};
    const rules = Array.isArray(parsed.headers)
      ? ([...(parsed.headers as Array<{ source?: string; headers?: SecurityHeaderSpec[] }>)])
      : [];

    let catchAll = rules.find((r) => r.source === "/(.*)" || r.source === "/*");
    if (!catchAll) {
      catchAll = { source: "/(.*)", headers: [] };
      rules.push(catchAll);
    }
    catchAll.headers = Array.isArray(catchAll.headers) ? [...catchAll.headers] : [];

    const existingKeys = new Set(catchAll.headers.map((h) => h.key.toLowerCase()));
    const added: string[] = [];
    for (const spec of specs) {
      if (!existingKeys.has(spec.key.toLowerCase())) {
        catchAll.headers.push({ key: spec.key, value: spec.value });
        added.push(spec.key);
      }
    }

    parsed.headers = rules;
    const preview = `${JSON.stringify(parsed, null, 2)}\n`;
    if (!dryRun && added.length > 0) {
      await fs.writeFile(vercelPath, preview, "utf8");
    }
    return {
      targetFile: vercelPath,
      format: "vercel.json",
      dryRun,
      headersAdded: added,
      preview,
    };
  }

  // 2. Otherwise target public/_headers or _headers (Cloudflare Pages / Netlify standard)
  const publicDirExists = await fileExists(path.join(rootDir, "public"));
  const rootHeadersExists = await fileExists(path.join(rootDir, "_headers"));
  const headersPath =
    publicDirExists && !rootHeadersExists
      ? path.join(rootDir, "public", "_headers")
      : path.join(rootDir, "_headers");

  const existing = (await fileExists(headersPath)) ? await fs.readFile(headersPath, "utf8") : "";
  const existingLower = existing.toLowerCase();
  const missingSpecs = specs.filter((s) => !existingLower.includes(`${s.key.toLowerCase()}:`));

  const blockLines = [
    HEADERS_START,
    "/*",
    ...missingSpecs.map((s) => `  ${s.key}: ${s.value}`),
    HEADERS_END,
  ].join("\n");

  const preview =
    missingSpecs.length === 0
      ? existing
      : existing.trimEnd()
        ? `${existing.trimEnd()}\n\n${blockLines}\n`
        : `${blockLines}\n`;

  if (!dryRun && missingSpecs.length > 0) {
    await fs.mkdir(path.dirname(headersPath), { recursive: true });
    await fs.writeFile(headersPath, preview, "utf8");
  }

  return {
    targetFile: headersPath,
    format: "cloudflare-headers",
    dryRun,
    headersAdded: missingSpecs.map((s) => s.key),
    preview,
  };
}
