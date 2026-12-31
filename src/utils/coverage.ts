/**
 * What a scan could not check, so that it is never read as a clean result
 */

import {
  ActionInputs,
  ScannedDependency,
  ScanResult,
  ScanSummary,
  Vulnerability,
} from '../api/types';
import { getVulnerabilitySeverity, meetsThreshold } from './severity';
import { isUnchecked, recomputeSummary } from './summary';
import { logSafe, pluralizePackages, pluralizeVulnerabilities } from './format';

/** Longest list of names printed for one kind of gap */
const MAX_LISTED = 50;

export interface IncompleteFinding {
  id: string;
  package: string;
  version: string;
  missing: Array<'severity' | 'KEV' | 'EPSS' | 'fix version'>;
}

export interface ScanGaps {
  uncheckedCount: number;
  uncheckedPackages: ScanResult[];
  /** Active findings lacking data that an enabled gate needs */
  incompleteFindings: IncompleteFinding[];
}

/**
 * Whether a version names one release. The API's own answer is stricter than that for some
 * real releases (1.0 in composer.lock, 1.2.3+build in npm), which must not fail a build.
 */
function isExactVersion(ecosystem: string, version: string): boolean {
  if (version.length > 100) return false;
  // npm reads 1 or 1.2 as a range; elsewhere two parts can be a released version
  const moreParts = ecosystem === 'npm' ? 2 : 1;
  const release = new RegExp(
    `^[vV]?\\d+(\\.\\d+){${moreParts},}([-+._]?[0-9A-Za-z][0-9A-Za-z._+-]*)?$`
  );
  return release.test(version) && !/(^|\.)[xX](?=[.+-]|$)/.test(version);
}

/**
 * The API looks up a range it could not resolve as written. The database then answers nothing,
 * or advisories that match no particular release and can lack the ones that matter, so the
 * package was not checked, whatever findings came back.
 */
export function markUnresolvedRanges(
  results: ScanResult[],
  dependencies: ScannedDependency[] = []
): ScanResult[] {
  const key = (ecosystem: string, name: string, version: string): string =>
    JSON.stringify([ecosystem, name, version]);
  const ranges = new Set(
    dependencies
      .filter(
        d =>
          d.is_concrete === false &&
          !isExactVersion(d.ecosystem, d.version) &&
          !isPlatformRequirement(d)
      )
      .map(d => key(d.ecosystem, d.name, d.version))
  );

  return results.map(r =>
    ranges.has(key(r.ecosystem, r.package, r.version)) && !isUnchecked(r)
      ? {
          ...r,
          check_status: 'unchecked' as const,
          error:
            'Version could not be resolved to one release, so findings may be wrong or missing',
        }
      : r
  );
}

/** Composer packages are vendor/name; names such as composer-runtime-api are Composer itself */
function isPlatformRequirement(dependency: ScannedDependency): boolean {
  return dependency.ecosystem === 'Packagist' && !dependency.name.includes('/');
}

const HIDDEN_VERSION = '(URL or path, not shown)';

/**
 * A version in a dependency file can be a git or tarball URL with a token in it, or a private
 * path. Replace it, and credentials in the error text, before anything prints or saves them.
 */
export function redactResults(results: ScanResult[]): ScanResult[] {
  return results.map(r => {
    const hide = /[/\\]|@[^@]*:/.test(r.version);
    if (!hide && !r.error) return r;

    const error = hide ? r.error?.split(r.version).join(HIDDEN_VERSION) : r.error;
    return {
      ...r,
      version: hide ? HIDDEN_VERSION : r.version,
      ...(error && { error: error.replace(/:\/\/[^/\s]*@/g, '://***@') }),
    };
  });
}

/** Whether any input can fail the step on findings */
export function hasGate(inputs: ActionInputs): boolean {
  return (
    inputs.severityThreshold !== 'none' || inputs.failOnKev || inputs.epssThreshold !== undefined
  );
}

/** EPSS scores exist only for CVEs */
function hasCveId(vuln: Vulnerability): boolean {
  return [vuln.id, ...(vuln.aliases ?? [])].some(id => /^\s*CVE-/i.test(id));
}

function missingData(vuln: Vulnerability, inputs: ActionInputs): IncompleteFinding['missing'] {
  // The API sets the KEV field on every advisory it enriched, so its absence means none of
  // the enrichment ran: the batch lookup alone returns little more than the advisory id.
  // Null means enriched, with a KEV status the API could not determine.
  const enriched = vuln.is_known_exploited !== undefined;
  const unknownFix = inputs.onlyFixed && vuln.fix_version == null;
  // With only-fixed, an enriched finding with no fix counts toward no gate at all
  if (unknownFix && enriched) return [];

  const missing: IncompleteFinding['missing'] = [];
  const severity = getVulnerabilitySeverity(vuln);
  const severityGate = inputs.severityThreshold !== 'none';

  if (!enriched && severityGate && severity === 'UNKNOWN') {
    missing.push('severity');
  }
  if (inputs.failOnKev && vuln.is_known_exploited == null) {
    missing.push('KEV');
  }
  if (
    inputs.epssThreshold !== undefined &&
    vuln.epss_score == null &&
    (!enriched || hasCveId(vuln))
  ) {
    missing.push('EPSS');
  }
  // Not knowing the fix matters only if some gate could count the finding
  const couldFail =
    missing.length > 0 || (severityGate && meetsThreshold(severity, inputs.severityThreshold));
  if (unknownFix && couldFail) {
    missing.push('fix version');
  }

  return missing;
}

/**
 * Find unchecked packages and, when inputs are given, findings an enabled gate cannot judge
 */
export function findScanGaps(
  results: ScanResult[],
  reported?: ScanSummary,
  inputs?: ActionInputs
): ScanGaps {
  const incompleteFindings: IncompleteFinding[] = [];

  if (inputs) {
    for (const result of results) {
      for (const vuln of result.vulnerabilities ?? []) {
        if (vuln._ignored) continue;
        const missing = missingData(vuln, inputs);
        if (missing.length > 0) {
          incompleteFindings.push({
            id: vuln.id,
            package: result.package,
            version: result.version,
            missing,
          });
        }
      }
    }
  }

  return {
    uncheckedCount: recomputeSummary(results, reported).unchecked_packages,
    uncheckedPackages: results.filter(isUnchecked),
    incompleteFindings,
  };
}

export function isPartial(gaps: ScanGaps): boolean {
  return gaps.uncheckedCount > 0 || gaps.incompleteFindings.length > 0;
}

function capped(lines: string[]): string[] {
  if (lines.length <= MAX_LISTED) return lines;
  return [
    ...lines.slice(0, MAX_LISTED),
    `and ${lines.length - MAX_LISTED} more (output-format json lists all)`,
  ];
}

/** One single-line entry per unchecked package and per incomplete finding */
export function gapLines(gaps: ScanGaps): { packages: string[]; findings: string[] } {
  return {
    packages: capped(
      gaps.uncheckedPackages.map(r =>
        logSafe(`${r.package}@${r.version} (${r.ecosystem})${r.error ? `: ${r.error}` : ''}`)
      )
    ),
    findings: capped(
      gaps.incompleteFindings.map(f =>
        logSafe(`${f.id} in ${f.package}@${f.version}: no ${f.missing.join(', ')}`)
      )
    ),
  };
}

/** How many messages the API sent about input it skipped or could not read */
export function countWarnings(warnings: unknown): number {
  if (!Array.isArray(warnings)) return 0;
  // The API shortens a long list and says in its last line how many it left out
  const left = /^\.\.\.and (\d+) more warnings? not shown\.$/.exec(String(warnings.at(-1)));
  return left ? warnings.length - 1 + Number(left[1]) : warnings.length;
}

/**
 * The messages quote lines of the dependency file, which can hold registry passwords,
 * so only their number is shown
 */
export function describeWarnings(count: number): string {
  return `The API returned ${count} warning${count === 1 ? '' : 's'} about this file, for example about lines it could not read. Anything it skipped is not in these results.`;
}

/** Text for the warning annotation */
export function describeGaps(gaps: ScanGaps): string {
  const parts: string[] = [];
  const { packages, findings } = gapLines(gaps);

  if (gaps.uncheckedCount > 0) {
    parts.push(
      `${gaps.uncheckedCount} ${pluralizePackages(gaps.uncheckedCount)} could not be checked (not counted as safe): ${packages.join('; ')}`
    );
  }
  if (findings.length > 0) {
    parts.push(
      `${gaps.incompleteFindings.length} ${pluralizeVulnerabilities(gaps.incompleteFindings.length)} missing data: ${findings.join('; ')}`
    );
  }

  return ['Partial scan.', ...parts].join('\n');
}
