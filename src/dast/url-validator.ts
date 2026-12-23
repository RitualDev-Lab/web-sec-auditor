import { lookup as dnsLookupPromise } from "node:dns/promises";
import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";

/**
 * SSRF (Server-Side Request Forgery) Defense Validator & Pinned HTTP Transport
 *
 * Validates URLs before dispatching outbound HTTP/HTTPS requests and pins the validated
 * DNS-resolved IP address at the socket layer to prevent DNS rebinding (TOCTOU) and
 * unsafe HTTP redirect traversal.
 */

export interface UrlValidationResult {
  valid: boolean;
  error?: string;
  isPrivate?: boolean;
}

export interface DnsLookupEntry {
  address: string;
  family: number;
}

export type DnsLookupFn = (
  hostname: string,
  options: { all: true },
) => Promise<DnsLookupEntry[]>;

export interface AsyncUrlValidationResult extends UrlValidationResult {
  parsedUrl?: URL;
  pinnedAddress?: string;
  pinnedFamily?: 4 | 6;
  resolvedAddresses?: DnsLookupEntry[];
}

export interface SafeHttpRequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  allowPrivate?: boolean;
  followRedirects?: boolean;
  maxRedirects?: number;
  dnsLookup?: DnsLookupFn;
  createConnection?: http.RequestOptions["createConnection"];
}

export interface SafeHttpResponse {
  finalUrl: string;
  statusCode: number;
  headers: Record<string, string>;
  setCookies: string[];
  body: string;
  redirectHops: string[];
}

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);
const MAX_RESPONSE_BODY_BYTES = 5 * 1024 * 1024; // 5 MB cap for DAST inspection

export function stripIpv6Brackets(hostname: string): string {
  return hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
}

function parseIpv4Part(part: string): number | null {
  if (/^0[xX][0-9a-fA-F]+$/.test(part)) {
    const val = Number.parseInt(part.slice(2), 16);
    return Number.isSafeInteger(val) && val >= 0 ? val : null;
  }
  if (/^0[0-7]+$/.test(part)) {
    const val = Number.parseInt(part, 8);
    return Number.isSafeInteger(val) && val >= 0 ? val : null;
  }
  if (/^(?:0|[1-9]\d*)$/.test(part)) {
    const val = Number.parseInt(part, 10);
    return Number.isSafeInteger(val) && val >= 0 ? val : null;
  }
  return null;
}

/**
 * Parses standard dotted-quad as well as decimal, hex, octal, and shorthand IPv4 notations
 * into an unsigned 32-bit integer, or null if not an IPv4 literal.
 */
export function parseIpv4ToInt(host: string): number | null {
  if (!host) return null;
  const parts = host.split(".");
  if (parts.length < 1 || parts.length > 4) return null;

  const nums: number[] = [];
  for (const part of parts) {
    const parsed = parseIpv4Part(part);
    if (parsed === null) return null;
    nums.push(parsed);
  }

  if (nums.length === 1) {
    if (nums[0] > 0xffffffff) return null;
    return nums[0] >>> 0;
  }
  if (nums.length === 2) {
    if (nums[0] > 255 || nums[1] > 0xffffff) return null;
    return ((nums[0] << 24) | nums[1]) >>> 0;
  }
  if (nums.length === 3) {
    if (nums[0] > 255 || nums[1] > 255 || nums[2] > 0xffff) return null;
    return ((nums[0] << 24) | (nums[1] << 16) | nums[2]) >>> 0;
  }
  if (nums.some((n) => n > 255)) return null;
  return ((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]) >>> 0;
}

export function intToIpv4(ipInt: number): string {
  return [
    (ipInt >>> 24) & 0xff,
    (ipInt >>> 16) & 0xff,
    (ipInt >>> 8) & 0xff,
    ipInt & 0xff,
  ].join(".");
}

function isPrivateOrReservedIpv4Int(ipInt: number): boolean {
  const o1 = (ipInt >>> 24) & 0xff;
  const o2 = (ipInt >>> 16) & 0xff;
  const o3 = (ipInt >>> 8) & 0xff;

  if (o1 === 0) return true; // 0.0.0.0/8 (unspecified / current network)
  if (o1 === 10) return true; // 10.0.0.0/8 (RFC 1918)
  if (o1 === 100 && o2 >= 64 && o2 <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (o1 === 127) return true; // 127.0.0.0/8 (Loopback)
  if (o1 === 169 && o2 === 254) return true; // 169.254.0.0/16 (Link-local / Cloud metadata)
  if (o1 === 172 && o2 >= 16 && o2 <= 31) return true; // 172.16.0.0/12 (RFC 1918)
  if (o1 === 192 && o2 === 0 && o3 === 0) return true; // 192.0.0.0/24 (IETF protocol)
  if (o1 === 192 && o2 === 0 && o3 === 2) return true; // 192.0.2.0/24 (TEST-NET-1)
  if (o1 === 192 && o2 === 88 && o3 === 99) return true; // 192.88.99.0/24 (6to4 relay anycast)
  if (o1 === 192 && o2 === 168) return true; // 192.168.0.0/16 (RFC 1918)
  if (o1 === 198 && (o2 === 18 || o2 === 19)) return true; // 198.18.0.0/15 (Benchmarking)
  if (o1 === 198 && o2 === 51 && o3 === 100) return true; // 198.51.100.0/24 (TEST-NET-2)
  if (o1 === 203 && o2 === 0 && o3 === 113) return true; // 203.0.113.0/24 (TEST-NET-3)
  if (o1 >= 224) return true; // 224.0.0.0/4 (Multicast) & 240.0.0.0/4 (Reserved / Broadcast)

  return false;
}

/**
 * Parses an IPv6 literal (with optional brackets, :: compression, and embedded IPv4)
 * into 8 16-bit hextets, or null if not a valid IPv6 literal.
 */
export function parseIpv6ToHextets(rawIp: string): number[] | null {
  const withoutBrackets = stripIpv6Brackets(rawIp);
  const zoneIdx = withoutBrackets.indexOf("%");
  const clean = zoneIdx === -1 ? withoutBrackets : withoutBrackets.slice(0, zoneIdx);

  if (!clean.includes(":")) return null;

  const doubleColonParts = clean.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string, allowTrailingIpv4: boolean): number[] | null => {
    if (side === "") return [];
    const tokens = side.split(":");
    const out: number[] = [];

    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (!token) return null;

      if (token.includes(".")) {
        if (!allowTrailingIpv4 || i !== tokens.length - 1) return null;
        const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(token);
        if (!ipv4Match) return null;
        const octets = ipv4Match.slice(1).map((o) => Number.parseInt(o, 10));
        if (octets.some((o) => o > 255)) return null;
        out.push(((octets[0] << 8) | octets[1]) & 0xffff);
        out.push(((octets[2] << 8) | octets[3]) & 0xffff);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(token)) return null;
        out.push(Number.parseInt(token, 16));
      }
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const hextets = parseSide(clean, true);
    return hextets && hextets.length === 8 ? hextets : null;
  }

  const left = parseSide(doubleColonParts[0], false);
  const right = parseSide(doubleColonParts[1], true);
  if (!left || !right) return null;

  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isPrivateOrReservedIpv6Hextets(h: number[]): boolean {
  // Unspecified (::)
  if (h.every((x) => x === 0)) return true;

  // Loopback (::1)
  if (h.slice(0, 7).every((x) => x === 0) && h[7] === 1) return true;

  // IPv4-mapped IPv6 (::ffff:0:0/96)
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
    return isPrivateOrReservedIpv4Int(((h[6] << 16) | h[7]) >>> 0);
  }

  // IPv4-compatible IPv6 (::/96)
  if (h.slice(0, 6).every((x) => x === 0) && (h[6] !== 0 || h[7] > 1)) {
    return isPrivateOrReservedIpv4Int(((h[6] << 16) | h[7]) >>> 0);
  }

  // IPv4-translated IPv6 (::ffff:0:0:0/96)
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0xffff && h[5] === 0) {
    return isPrivateOrReservedIpv4Int(((h[6] << 16) | h[7]) >>> 0);
  }

  // NAT64 well-known prefix (64:ff9b::/96) and local-use (64:ff9b:1::/48)
  if (h[0] === 0x0064 && h[1] === 0xff9b) {
    if (h[2] === 0x0001) return true;
    if (h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
      return isPrivateOrReservedIpv4Int(((h[6] << 16) | h[7]) >>> 0);
    }
  }

  // Unique Local Addresses (fc00::/7 - covers fc00:: and fd00:: incl. AWS IPv6 metadata fd00:ec2::254)
  if ((h[0] & 0xfe00) === 0xfc00) return true;

  // Link-local unicast (fe80::/10)
  if ((h[0] & 0xffc0) === 0xfe80) return true;

  // Deprecated site-local (fec0::/10)
  if ((h[0] & 0xffc0) === 0xfec0) return true;

  // Multicast (ff00::/8)
  if ((h[0] & 0xff00) === 0xff00) return true;

  // Discard-only (100::/64)
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;

  // Benchmarking (2001:2::/48)
  if (h[0] === 0x2001 && h[1] === 0x0002 && h[2] === 0) return true;

  // Documentation (2001:db8::/32)
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true;

  // 6to4 (2002::/16) embedding private IPv4
  if (h[0] === 0x2002) {
    return isPrivateOrReservedIpv4Int(((h[1] << 16) | h[2]) >>> 0);
  }

  // Teredo (2001:0000::/32) obfuscated client IPv4
  if (h[0] === 0x2001 && h[1] === 0x0000) {
    const clientIpv4 = (((h[6] ^ 0xffff) << 16) | (h[7] ^ 0xffff)) >>> 0;
    if (isPrivateOrReservedIpv4Int(clientIpv4)) return true;
  }

  return false;
}

/**
 * Returns true if the supplied IP string (IPv4, IPv6, IPv4-mapped IPv6, hex/octal/decimal IPv4)
 * belongs to a loopback, unspecified, RFC 1918 private, ULA, link-local, CGNAT, multicast,
 * or reserved range.
 */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  const clean = stripIpv6Brackets(rawIp.trim());
  if (clean.includes("%")) {
    return true; // Interface-scoped / link-local IPv6 zone ID
  }

  const ipv4Int = parseIpv4ToInt(clean);
  if (ipv4Int !== null) {
    return isPrivateOrReservedIpv4Int(ipv4Int);
  }

  const ipv6Hextets = parseIpv6ToHextets(clean);
  if (ipv6Hextets !== null) {
    return isPrivateOrReservedIpv6Hextets(ipv6Hextets);
  }

  return false;
}

function isBlockedInternalHostname(cleanHostname: string): boolean {
  if (!cleanHostname) return true;

  if (
    cleanHostname === "localhost" ||
    cleanHostname.endsWith(".localhost") ||
    cleanHostname === "local" ||
    cleanHostname.endsWith(".local") ||
    cleanHostname === "internal" ||
    cleanHostname.endsWith(".internal") ||
    cleanHostname === "metadata.goog" ||
    cleanHostname.endsWith(".metadata.goog") ||
    cleanHostname === "instance-data" ||
    cleanHostname.startsWith("instance-data.") ||
    cleanHostname === "localdomain" ||
    cleanHostname.endsWith(".localdomain") ||
    cleanHostname === "ip6-localhost" ||
    cleanHostname === "ip6-loopback"
  ) {
    return true;
  }

  // Single-label non-IP hostnames (e.g. Docker/k8s internal service names like "collector", "redis")
  if (!cleanHostname.includes(".") && !cleanHostname.includes(":")) {
    return true;
  }

  return false;
}

function buildSsrfError(targetLabel: string): string {
  return `SSRF Protection: Auditing private, localhost, internal, or link-local endpoints ("${targetLabel}") is blocked by default to prevent Server-Side Request Forgery. Pass allowPrivate: true or --allow-private if testing local development servers.`;
}

/**
 * Synchronous URL & literal IP/hostname validation (does not perform DNS resolution).
 * Use validateSafeUrlAsync() before dispatching live network requests.
 */
export function validateSafeUrl(urlString: string, allowPrivate = false): UrlValidationResult {
  let parsed: URL;
  try {
    parsed = new URL(urlString);
  } catch {
    return { valid: false, error: `Invalid URL format: "${urlString}"` };
  }

  // 1. Only allow HTTP and HTTPS protocols
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      valid: false,
      error: `Blocked protocol "${parsed.protocol}". Only "http:" and "https:" URLs are permitted.`,
    };
  }

  const rawHostname = parsed.hostname.toLowerCase();
  const cleanHost = stripIpv6Brackets(rawHostname).replace(/\.+$/, "");

  if (!cleanHost) {
    return { valid: false, error: `Invalid URL hostname in "${urlString}"` };
  }

  // 2. Check IP literals (IPv4, octal/hex/decimal IPv4, IPv6, IPv4-mapped IPv6, zone IDs)
  const ipv4Int = parseIpv4ToInt(cleanHost);
  if (ipv4Int !== null) {
    const isPrivate = isPrivateOrReservedIpv4Int(ipv4Int);
    if (isPrivate && !allowPrivate) {
      return { valid: false, isPrivate: true, error: buildSsrfError(rawHostname) };
    }
    return { valid: true, isPrivate };
  }

  const hasZoneId = cleanHost.includes("%");
  const ipv6Hextets = parseIpv6ToHextets(cleanHost);
  if (ipv6Hextets !== null || hasZoneId) {
    const isPrivate = hasZoneId || (ipv6Hextets ? isPrivateOrReservedIpv6Hextets(ipv6Hextets) : true);
    if (isPrivate && !allowPrivate) {
      return { valid: false, isPrivate: true, error: buildSsrfError(rawHostname) };
    }
    return { valid: true, isPrivate };
  }

  // 3. Check reserved/internal/metadata/single-label hostnames
  const isInternalHost = isBlockedInternalHostname(cleanHost);
  if (isInternalHost && !allowPrivate) {
    return { valid: false, isPrivate: true, error: buildSsrfError(rawHostname) };
  }

  return { valid: true, isPrivate: isInternalHost };
}

/**
 * Performs synchronous URL validation plus asynchronous DNS resolution (A + AAAA)
 * to fail closed when any resolved IP is private/reserved or DNS resolution fails.
 * Returns a pinned IP address so callers can avoid DNS rebinding (TOCTOU).
 */
export async function validateSafeUrlAsync(
  urlString: string,
  allowPrivate = false,
  dnsLookup: DnsLookupFn = (hostname, opts) => dnsLookupPromise(hostname, opts),
): Promise<AsyncUrlValidationResult> {
  const syncResult = validateSafeUrl(urlString, allowPrivate);
  if (!syncResult.valid) {
    return syncResult;
  }

  const parsedUrl = new URL(urlString);
  const rawHostname = parsedUrl.hostname;
  const cleanHost = stripIpv6Brackets(rawHostname).replace(/\.+$/, "");

  // IPv4 literal
  const ipv4Int = parseIpv4ToInt(cleanHost);
  if (ipv4Int !== null) {
    const canonicalIp = intToIpv4(ipv4Int);
    return {
      valid: true,
      isPrivate: syncResult.isPrivate,
      parsedUrl,
      pinnedAddress: canonicalIp,
      pinnedFamily: 4,
      resolvedAddresses: [{ address: canonicalIp, family: 4 }],
    };
  }

  // IPv6 literal
  const ipv6Hextets = parseIpv6ToHextets(cleanHost);
  if (ipv6Hextets !== null || cleanHost.includes("%")) {
    const literalAddr = stripIpv6Brackets(rawHostname);
    return {
      valid: true,
      isPrivate: syncResult.isPrivate,
      parsedUrl,
      pinnedAddress: literalAddr,
      pinnedFamily: 6,
      resolvedAddresses: [{ address: literalAddr, family: 6 }],
    };
  }

  // Domain hostname: resolve all A/AAAA addresses
  let entries: DnsLookupEntry[];
  try {
    entries = await dnsLookup(cleanHost, { all: true });
  } catch (err) {
    if (!allowPrivate) {
      return {
        valid: false,
        error: `SSRF Protection: DNS resolution failed for "${cleanHost}" (${(err as Error).message}). Unresolvable hosts are blocked by default.`,
      };
    }
    return {
      valid: false,
      error: `DNS resolution failed for "${cleanHost}": ${(err as Error).message}`,
    };
  }

  if (!entries || entries.length === 0) {
    return {
      valid: false,
      error: `SSRF Protection: DNS resolution returned no addresses for "${cleanHost}".`,
    };
  }

  let anyPrivate = false;
  for (const entry of entries) {
    const entryPrivate = isPrivateOrReservedIp(entry.address);
    if (entryPrivate) {
      anyPrivate = true;
      if (!allowPrivate) {
        return {
          valid: false,
          isPrivate: true,
          error: buildSsrfError(`${cleanHost} -> ${entry.address}`),
        };
      }
    }
  }

  // Prefer IPv4 if available, otherwise first entry
  const chosen = entries.find((e) => e.family === 4) ?? entries[0];
  return {
    valid: true,
    isPrivate: anyPrivate || syncResult.isPrivate,
    parsedUrl,
    pinnedAddress: chosen.address,
    pinnedFamily: chosen.family === 6 ? 6 : 4,
    resolvedAddresses: entries,
  };
}

function dispatchPinnedHop(
  parsedUrl: URL,
  pinnedAddress: string,
  pinnedFamily: 4 | 6,
  method: string,
  headers: Record<string, string>,
  body: string | undefined,
  remainingMs: number,
  createConnection?: http.RequestOptions["createConnection"],
): Promise<{
  statusCode: number;
  rawHeaders: http.IncomingHttpHeaders;
  bodyText: string;
}> {
  return new Promise((resolve, reject) => {
    const isHttps = parsedUrl.protocol === "https:";
    const cleanHostname = stripIpv6Brackets(parsedUrl.hostname);
    const servername = net.isIP(cleanHostname) === 0 ? cleanHostname : undefined;

    const pinnedLookup: net.LookupFunction = (
      _hostname,
      lookupOpts,
      callback,
    ) => {
      const wantsAll =
        typeof lookupOpts === "object" &&
        lookupOpts !== null &&
        (lookupOpts as { all?: boolean }).all === true;
      if (wantsAll) {
        (callback as (err: NodeJS.ErrnoException | null, addresses: DnsLookupEntry[]) => void)(
          null,
          [{ address: pinnedAddress, family: pinnedFamily }],
        );
      } else {
        callback(null, pinnedAddress, pinnedFamily);
      }
    };

    let settled = false;
    const finishErr = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    };

    let agent: http.Agent | false = false;
    if (createConnection) {
      const customAgent = isHttps
        ? new https.Agent({ keepAlive: false })
        : new http.Agent({ keepAlive: false });
      customAgent.createConnection = createConnection;
      agent = customAgent;
    }

    const reqOptions: https.RequestOptions = {
      method,
      headers,
      agent,
      lookup: pinnedLookup,
      ...(isHttps && servername ? { servername } : {}),
    };

    const requester = isHttps ? https.request : http.request;
    const req = requester(parsedUrl, reqOptions, (res) => {
      const statusCode = res.statusCode ?? 0;

      // For redirects, drain without buffering and resolve immediately
      if (REDIRECT_STATUS_CODES.has(statusCode) && res.headers.location) {
        res.resume();
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve({ statusCode, rawHeaders: res.headers, bodyText: "" });
        }
        return;
      }

      const chunks: Buffer[] = [];
      let totalBytes = 0;

      res.on("data", (chunk: Buffer) => {
        if (totalBytes < MAX_RESPONSE_BODY_BYTES) {
          const remaining = MAX_RESPONSE_BODY_BYTES - totalBytes;
          chunks.push(chunk.length <= remaining ? chunk : chunk.subarray(0, remaining));
        }
        totalBytes += chunk.length;
      });

      res.on("end", () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve({
            statusCode,
            rawHeaders: res.headers,
            bodyText: Buffer.concat(chunks).toString("utf-8"),
          });
        }
      });

      res.on("error", (err) => finishErr(err));
    });

    const timer = setTimeout(() => {
      req.destroy(new Error(`Request timed out after ${remainingMs}ms`));
    }, Math.max(1, remainingMs));

    req.on("error", (err) => finishErr(err));

    if (body !== undefined && method !== "GET" && method !== "HEAD") {
      req.write(body);
    }
    req.end();
  });
}

/**
 * Dispatches an SSRF-safe HTTP/HTTPS request with DNS pinning and per-hop redirect validation.
 */
export async function safeHttpRequest(
  targetUrl: string,
  options: SafeHttpRequestOptions = {},
): Promise<SafeHttpResponse> {
  const allowPrivate = options.allowPrivate ?? false;
  const followRedirects = options.followRedirects ?? true;
  const maxRedirects = options.maxRedirects ?? 10;
  const timeoutMs = options.timeoutMs ?? 10000;
  const deadline = Date.now() + timeoutMs;

  let currentUrl = targetUrl;
  let currentMethod = (options.method || "GET").toUpperCase();
  let currentBody = options.body;
  let currentHeaders: Record<string, string> = { ...(options.headers || {}) };
  const redirectHops: string[] = [];

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error(`Request timed out after ${timeoutMs}ms`);
    }

    const validation = await validateSafeUrlAsync(currentUrl, allowPrivate, options.dnsLookup);
    if (!validation.valid || !validation.parsedUrl || !validation.pinnedAddress) {
      throw new Error(validation.error || buildSsrfError(currentUrl));
    }

    const result = await dispatchPinnedHop(
      validation.parsedUrl,
      validation.pinnedAddress,
      validation.pinnedFamily ?? 4,
      currentMethod,
      currentHeaders,
      currentBody,
      remainingMs,
      options.createConnection,
    );

    const location = result.rawHeaders.location;
    if (followRedirects && REDIRECT_STATUS_CODES.has(result.statusCode) && location) {
      if (hop >= maxRedirects) {
        throw new Error(`Exceeded maximum redirect hops (${maxRedirects}).`);
      }

      const nextUrlObj = new URL(location, validation.parsedUrl);
      redirectHops.push(currentUrl);

      // Strip sensitive auth/cookie headers on cross-origin redirect
      if (nextUrlObj.origin !== validation.parsedUrl.origin) {
        const sanitized: Record<string, string> = {};
        for (const [k, v] of Object.entries(currentHeaders)) {
          const lower = k.toLowerCase();
          if (lower !== "authorization" && lower !== "cookie" && lower !== "proxy-authorization") {
            sanitized[k] = v;
          }
        }
        currentHeaders = sanitized;
      }

      if (
        (result.statusCode === 301 || result.statusCode === 302 || result.statusCode === 303) &&
        currentMethod !== "GET" &&
        currentMethod !== "HEAD"
      ) {
        currentMethod = "GET";
        currentBody = undefined;
      }

      currentUrl = nextUrlObj.toString();
      continue;
    }

    const headersRecord: Record<string, string> = {};
    for (const [key, val] of Object.entries(result.rawHeaders)) {
      if (val === undefined) continue;
      headersRecord[key.toLowerCase()] = Array.isArray(val) ? val.join(", ") : val;
    }

    const rawSetCookie = result.rawHeaders["set-cookie"];
    const setCookies = Array.isArray(rawSetCookie)
      ? rawSetCookie
      : rawSetCookie
        ? [rawSetCookie]
        : [];

    return {
      finalUrl: currentUrl,
      statusCode: result.statusCode,
      headers: headersRecord,
      setCookies,
      body: result.bodyText,
      redirectHops,
    };
  }

  throw new Error(`Exceeded maximum redirect hops (${maxRedirects}).`);
}
