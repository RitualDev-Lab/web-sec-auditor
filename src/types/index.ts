import type * as http from "node:http";

export type FindingSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type SecurityGrade = "A+" | "A" | "B" | "C" | "D" | "F";

export type FindingCategory =
  | "HEADERS"
  | "COOKIES"
  | "CORS"
  | "TLS"
  | "DISCLOSURE"
  | "INJECTION"
  | "AUTH"
  | "SECRETS"
  | "SCA";

export interface SecurityFinding {
  id: string; // e.g. "SEC-HDR-001"
  category: FindingCategory;
  title: string;
  severity: FindingSeverity;
  scoreImpact: number; // e.g. -20
  cwe?: string; // e.g. "CWE-693"
  owasp?: string; // e.g. "A05:2021-Security Misconfiguration"
  description: string;
  evidence?: string;
  remediation: string;
  references?: string[];
}

export type HeaderStatus = "OPTIMAL" | "SUBOPTIMAL" | "MISSING" | "DANGEROUS";

export interface HeaderAuditItem {
  name: string;
  present: boolean;
  value?: string;
  status: HeaderStatus;
  issues: string[];
  recommendation?: string;
}

export interface CookieAuditItem {
  name: string;
  value: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite?: "Strict" | "Lax" | "None" | string;
  raw: string;
  issues: string[];
}

export interface CorsAuditResult {
  allowedOrigin?: string;
  allowsCredentials?: boolean;
  allowedMethods?: string[];
  allowedHeaders?: string[];
  isWildcardWithCredentials: boolean;
  issues: string[];
  status: "SAFE" | "WARN" | "CRITICAL";
}

export interface TlsAuditResult {
  isHttps: boolean;
  certificateValid?: boolean;
  issuer?: string;
  validTo?: string;
  daysRemaining?: number;
  redirectsToHttps: boolean;
  redirectHops: string[];
  issues: string[];
}

export interface DastScanReport {
  targetUrl: string;
  finalUrl: string;
  scanTimestamp: string;
  statusCode: number;
  responseTimeMs: number;
  grade: SecurityGrade;
  score: number; // 0 to 100
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  headers: HeaderAuditItem[];
  cookies: CookieAuditItem[];
  cors: CorsAuditResult;
  tls: TlsAuditResult;
  findings: SecurityFinding[];
}

export interface DastScanOptions {
  timeoutMs?: number; // default: 10000ms
  userAgent?: string;
  followRedirects?: boolean;
  maxRedirects?: number;
  checkTlsCert?: boolean;
  allowPrivate?: boolean; // default: false (SSRF protection blocks localhost & private RFC 1918 IPs)
  customHeaders?: Record<string, string>;
  enableActiveProbes?: boolean;
  activeProbeOptions?: {
    testCorsReflection?: boolean;
    testCsrfMutations?: boolean;
    testGraphqlIntrospection?: boolean;
  };
  dnsLookup?: (
    hostname: string,
    options: { all: true },
  ) => Promise<Array<{ address: string; family: number }>>;
  createConnection?: http.RequestOptions["createConnection"];
}

export type SupportedLanguage = "typescript" | "javascript" | "python" | "go" | "all";

export interface RuleMatch {
  line: number;
  column: number;
  snippet: string;
  evidence?: string;
}

export interface SastRule {
  id: string;
  name: string;
  category: FindingCategory;
  severity: FindingSeverity;
  cwe: string;
  owasp: string;
  description: string;
  remediation: string;
  languages: SupportedLanguage[];
  evaluate(content: string, filePath: string): RuleMatch[];
}

export interface SastFinding {
  id: string;
  ruleId: string;
  category: FindingCategory;
  title: string;
  severity: FindingSeverity;
  cwe: string;
  owasp: string;
  file: string;
  line: number;
  column: number;
  snippet: string;
  description: string;
  remediation: string;
  cvssScore?: number;
  cvssVector?: string;
  compliance?: {
    cweTop25Rank?: number;
    pciDss?: string[];
    soc2?: string[];
  };
  patch?: {
    diff: string;
    explanation: string;
  };
  confidence?: "HIGH" | "MEDIUM" | "LOW";
  isTestFile?: boolean;
  confidenceScore?: number;
}

export interface SastScanReport {
  targetPath: string;
  filesScanned: number;
  scanTimestamp: string;
  durationMs: number;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  findings: SastFinding[];
}

export interface SastScanOptions {
  threshold?: FindingSeverity;
  languages?: SupportedLanguage[];
  excludeDirs?: string[];
  maxFileSizeKb?: number;
  ignoreTestFiles?: boolean;
  minConfidence?: "HIGH" | "MEDIUM" | "LOW";
  workspaceRoot?: string;
}

// ─── Phase 3: Secret Detection Types ─────────────────────────

export interface SecretPattern {
  id: string;
  name: string;
  category: "SECRETS";
  severity: FindingSeverity;
  description: string;
  regex: RegExp;
  minEntropy?: number;
  mask(match: string): string;
}

export interface SecretFinding {
  id: string;
  patternId: string;
  title: string;
  severity: FindingSeverity;
  file: string;
  line: number;
  column: number;
  maskedSecret: string;
  entropy: number;
  snippet: string;
  remediation: string;
  commitHash?: string;
  commitAuthor?: string;
  rawSecret?: string;
  verification?: SecretVerificationResult;
  isTestFile?: boolean;
  confidence?: "HIGH" | "MEDIUM" | "LOW";
}

export type SecretVerificationStatus = "ACTIVE" | "REVOKED" | "UNKNOWN";

export interface SecretVerificationResult {
  status: SecretVerificationStatus;
  provider: "openai" | "anthropic" | "huggingface" | "gemini" | "generic";
  details: string;
  verifiedAt: string;
}

export interface SecretScanReport {
  targetPath: string;
  filesScanned: number;
  commitsScanned?: number;
  scanTimestamp: string;
  durationMs: number;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  findings: SecretFinding[];
}

export interface SecretScanOptions {
  minEntropy?: number;
  scanGitHistory?: boolean;
  maxCommits?: number;
  excludeDirs?: string[];
  maxFileSizeKb?: number;
  verifySecrets?: boolean;
  ignoreTestFiles?: boolean;
  workspaceRoot?: string;
}

// ─── Phase 3: Software Composition Analysis (SCA) Types ──────

export interface PackageDependency {
  name: string;
  version: string;
  isDev: boolean;
  ecosystem?: string; // "npm" | "PyPI" | "Go"
}

export interface PatchVerificationOptions {
  repoDir?: string;
  testCommand?: string;
  timeoutMs?: number;
  env?: Record<string, string>;
}

export interface PatchVerificationResult {
  passed: boolean;
  testCommand: string;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  revertedCleanly: boolean;
  error?: string;
}

export interface ScaFinding {
  id: string;
  packageName: string;
  currentVersion: string;
  vulnerableRange?: string;
  patchedVersion?: string;
  severity: FindingSeverity;
  cvssScore?: number;
  title: string;
  description: string;
  advisoryUrl?: string;
  remediation: string;
}

export interface ScaScanReport {
  manifestPath: string;
  ecosystem: string;
  totalDependencies: number;
  vulnerableDependencies: number;
  scanTimestamp: string;
  durationMs: number;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  findings: ScaFinding[];
}

export interface ScaScanOptions {
  includeDev?: boolean;
  threshold?: FindingSeverity;
  timeoutMs?: number;
  ecosystem?: string;
  workspaceRoot?: string;
}

// ─── Inter-File AST Taint Flow Types ─────────────────────────

export interface TaintFlowTraceStep {
  file: string;
  line: number;
  symbol: string;
  expression: string;
  type: "SOURCE" | "PROPAGATION" | "SINK";
}

export interface TaintFlowFinding extends SastFinding {
  sourceFile: string;
  sourceLine: number;
  sourceExpression: string;
  sinkFile: string;
  sinkLine: number;
  sinkExpression: string;
  taintTrace: TaintFlowTraceStep[];
}

// ─── Contract-Driven API Fuzzing Types ─────────────────────────

export interface ApiFuzzFinding {
  id: string;
  endpoint: string;
  method: string;
  mutationType: "SQL_INJECTION" | "PROTOTYPE_POLLUTION" | "BOUNDARY_BUFFER" | "UNHANDLED_EXCEPTION";
  payload: string | number | Record<string, unknown>;
  statusCode: number;
  evidence: string;
  severity: FindingSeverity;
  description: string;
  remediation: string;
  cwe?: string;
}

export interface ApiFuzzReport {
  targetBaseUrl: string;
  totalEndpoints: number;
  probesExecuted: number;
  scanTimestamp: string;
  durationMs: number;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  findings: ApiFuzzFinding[];
}

export interface ApiFuzzOptions {
  timeoutMs?: number;
  maxProbesPerEndpoint?: number;
  headers?: Record<string, string>;
  testSqlInjection?: boolean;
  testPrototypePollution?: boolean;
  testBoundaryBuffer?: boolean;
}

// ─── GitHub Action Runner Types ─────────────────────────

export interface GitHubActionOptions {
  githubToken?: string;
  targetDir?: string;
  failOn?: FindingSeverity;
  sarifFile?: string;
  commentPr?: boolean;
  inlineReview?: boolean;
  uploadSarif?: boolean;
  verifySecrets?: boolean;
}
