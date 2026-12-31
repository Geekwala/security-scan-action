/**
 * What a scan could not check, so that it is never read as a clean result
 */
import { ActionInputs, ScannedDependency, ScanResult, ScanSummary } from '../api/types';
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
    /** What the API does not read in the scanned file */
    unreadParts: string[];
}
/**
 * The API looks up a range it could not resolve as written. The database then answers nothing,
 * or advisories that match no particular release and can lack the ones that matter, so the
 * package was not checked, whatever findings came back.
 */
export declare function markUnresolvedRanges(results: ScanResult[], dependencies?: ScannedDependency[]): ScanResult[];
/**
 * A version in a dependency file can be a git or tarball URL with a token in it, or a private
 * path. Replace it, and credentials in the error text, before anything prints or saves them.
 */
export declare function redactResults(results: ScanResult[]): ScanResult[];
/** Whether any input can fail the step on findings */
export declare function hasGate(inputs: ActionInputs): boolean;
/**
 * Find unchecked packages and, when inputs are given, findings an enabled gate cannot judge
 */
export declare function findScanGaps(results: ScanResult[], reported?: ScanSummary, inputs?: ActionInputs): ScanGaps;
export declare function isPartial(gaps: ScanGaps): boolean;
/** One single-line entry per unchecked package and per incomplete finding */
export declare function gapLines(gaps: ScanGaps): {
    packages: string[];
    findings: string[];
};
/** How many messages the API sent about input it skipped or could not read */
export declare function countWarnings(warnings: unknown): number;
/**
 * The messages quote lines of the dependency file, which can hold registry passwords,
 * so only their number is shown
 */
export declare function describeWarnings(count: number): string;
export declare function describeUnread(parts: string[]): string;
/** Text for the warning annotation */
export declare function describeGaps(gaps: ScanGaps): string;
//# sourceMappingURL=coverage.d.ts.map