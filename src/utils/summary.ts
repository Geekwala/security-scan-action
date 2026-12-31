/**
 * Summary recomputation utilities
 */

import { PackageCounts, ScanResult, ScanSummary } from '../api/types';

/**
 * Whether the API says it could not look this package up. A status this version does not
 * know counts as not checked; no status at all comes from an API that predates them.
 */
export function isUnchecked(result: ScanResult): boolean {
  const status: string | undefined = result.check_status;
  return status != null && status !== 'checked' && status !== 'stale';
}

/**
 * Recompute summary counts from results, accounting for ignored vulnerabilities.
 * A package is "vulnerable" only if it has at least one active (non-ignored) vulnerability,
 * and "safe" only if it was also checked. A package can be both vulnerable and unchecked, when
 * findings came back for a version range. The API's own unchecked count wins when it is higher.
 */
export function recomputeSummary(results: ScanResult[], reported?: ScanSummary): PackageCounts {
  const totalPackages = results.length;
  let vulnerablePackages = 0;
  let onlyUnchecked = 0;
  let vulnerableAndUnchecked = 0;

  for (const result of results) {
    const unchecked = isUnchecked(result);
    if (result.affected && result.vulnerabilities?.some(v => !v._ignored)) {
      vulnerablePackages++;
      if (unchecked) vulnerableAndUnchecked++;
    } else if (unchecked) {
      onlyUnchecked++;
    }
  }

  // The API counts a package with findings as vulnerable, never as unchecked
  onlyUnchecked = Math.max(
    onlyUnchecked,
    Math.min(reported?.unchecked_packages ?? 0, totalPackages - vulnerablePackages)
  );

  return {
    total_packages: totalPackages,
    vulnerable_packages: vulnerablePackages,
    safe_packages: totalPackages - vulnerablePackages - onlyUnchecked,
    unchecked_packages: onlyUnchecked + vulnerableAndUnchecked,
  };
}
