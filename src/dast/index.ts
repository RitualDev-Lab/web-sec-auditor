import type {
  DastScanOptions,
  DastScanReport,
  SecurityFinding,
  TlsAuditResult,
} from "../types/index.js";
import { evaluateCookies } from "./cookies.js";
import { evaluateCors } from "./cors.js";
import { evaluateSecurityHeaders } from "./headers.js";
import { runActiveProbes } from "./probes.js";
import { calculateSecurityScore } from "./scoring.js";
import { evaluateTls } from "./tls.js";

export * from "./headers.js";
export * from "./cookies.js";
export * from "./cors.js";
export * from "./tls.js";
export * from "./scoring.js";
export * from "./probes.js";
export * from "./fuzzer.js";
export * from "./url-validator.js";
import { safeHttpRequest } from "./url-validator.js";

export class DastScanner {
  private defaultOptions: DastScanOptions;

  constructor(options: DastScanOptions = {}) {
    this.defaultOptions = {
      timeoutMs: 10000,
      userAgent: "WebSecAuditor/0.1.0 (+https://github.com/RitualDev-Lab/web-sec-auditor)",
      followRedirects: true,
      checkTlsCert: true,
      ...options,
    };
  }

  /**
   * Scan a live URL for HTTP security headers, cookie flags, CORS configuration, and TLS posture.
   */
  public async scanUrl(
    targetUrl: string,
    customOptions?: DastScanOptions,
  ): Promise<DastScanReport> {
    const opts = { ...this.defaultOptions, ...customOptions };

    const allFindings: SecurityFinding[] = [];
    const startTime = Date.now();

    // 1. Fetch live response via SSRF-safe DNS-pinned HTTP/HTTPS client with per-hop redirect validation
    const httpRes = await safeHttpRequest(targetUrl, {
      method: "GET",
      headers: {
        "User-Agent": opts.userAgent || "WebSecAuditor",
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        ...opts.customHeaders,
      },
      timeoutMs: opts.timeoutMs,
      allowPrivate: opts.allowPrivate ?? false,
      followRedirects: opts.followRedirects ?? true,
      maxRedirects: opts.maxRedirects ?? 10,
      dnsLookup: opts.dnsLookup,
      createConnection: opts.createConnection,
    });

    const finalUrl = httpRes.finalUrl;
    const isHttps = new URL(finalUrl).protocol === "https:";
    const responseTimeMs = Date.now() - startTime;
    const headersRecord = httpRes.headers;
    const setCookieHeaders = httpRes.setCookies;

    // 3. Evaluate Security Headers
    const { headerItems, findings: headerFindings } = evaluateSecurityHeaders(
      headersRecord,
      isHttps,
    );
    allFindings.push(...headerFindings);

    // 4. Evaluate Cookie Flags
    const { cookieItems, findings: cookieFindings } = evaluateCookies(setCookieHeaders, isHttps);
    allFindings.push(...cookieFindings);

    // 5. Evaluate CORS Policies
    const { corsResult, findings: corsFindings } = evaluateCors(headersRecord);
    allFindings.push(...corsFindings);

    // 6. Evaluate TLS & Certificate (if HTTPS)
    let tlsResult: TlsAuditResult = {
      isHttps,
      certificateValid: isHttps,
      redirectsToHttps: isHttps,
      redirectHops: httpRes.redirectHops,
      issues: [],
    };

    if (isHttps && opts.checkTlsCert) {
      try {
        const tlsEval = await evaluateTls(finalUrl, {
          timeoutMs: opts.timeoutMs,
          allowPrivate: opts.allowPrivate ?? false,
          dnsLookup: opts.dnsLookup,
        });
        tlsResult = {
          ...tlsEval.tlsResult,
          redirectHops: httpRes.redirectHops,
        };
        allFindings.push(...tlsEval.findings);
      } catch {
        // Fallback gracefully if raw TLS socket check fails
      }
    } else if (!isHttps) {
      const tlsEval = await evaluateTls(finalUrl, {
        allowPrivate: opts.allowPrivate ?? false,
        dnsLookup: opts.dnsLookup,
      });
      allFindings.push(...tlsEval.findings);
      tlsResult = {
        ...tlsEval.tlsResult,
        redirectHops: httpRes.redirectHops,
      };
    }

    // 7. Active Dynamic Probing (if enabled)
    if (opts.enableActiveProbes) {
      try {
        const probeFindings = await runActiveProbes(finalUrl, opts);
        allFindings.push(...probeFindings);
      } catch {
        // Non-destructive probe failure tolerated
      }
    }

    // 8. Calculate Overall Security Score & Letter Grade
    const { score, grade, summary } = calculateSecurityScore(allFindings);

    return {
      targetUrl,
      finalUrl,
      scanTimestamp: new Date().toISOString(),
      statusCode: httpRes.statusCode,
      responseTimeMs,
      score,
      grade,
      summary,
      headers: headerItems,
      cookies: cookieItems,
      cors: corsResult,
      tls: tlsResult,
      findings: allFindings,
    };
  }
}
