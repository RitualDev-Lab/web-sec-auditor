export { PatchEngine, generateUnifiedDiff, type AutoPatchRecipe } from "./engine.js";
export { generateRemediation, type PatchReplacement } from "./templates.js";
export {
  runBatchAutoFix,
  type AppliedFixRecord,
  type BatchFixOptions,
  type BatchFixReport,
} from "./batch-fix.js";
export {
  fixSecurityHeaders,
  RECOMMENDED_SECURITY_HEADERS,
  type FixHeadersOptions,
  type FixHeadersResult,
  type SecurityHeaderSpec,
} from "./header-fixer.js";
export {
  SignedRemediationEngine,
  type SignedRemediationOptions,
  type SignedRemediationPatch,
  type SignedPrPayload,
} from "./remediation-engine.js";
