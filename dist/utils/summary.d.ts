/**
 * Summary recomputation utilities
 */
import { PackageCounts, ScanResult, ScanSummary } from '../api/types';
/**
 * Whether the API says it could not look this package up. A status this version does not
 * know counts as not checked; no status at all comes from an API that predates them.
 */
export declare function isUnchecked(result: ScanResult): boolean;
/**
 * Recompute summary counts from results, accounting for ignored vulnerabilities.
 * A package is "vulnerable" only if it has at least one active (non-ignored) vulnerability,
 * and "safe" only if it was also checked. A package can be both vulnerable and unchecked, when
 * findings came back for a version range. The API's own unchecked count wins when it is higher.
 */
export declare function recomputeSummary(results: ScanResult[], reported?: ScanSummary): PackageCounts;
//# sourceMappingURL=summary.d.ts.map