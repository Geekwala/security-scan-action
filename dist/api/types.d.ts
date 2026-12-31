/**
 * TypeScript interfaces for GeekWala API
 */
export type SeverityThreshold = 'none' | 'low' | 'medium' | 'high' | 'critical';
export interface VulnerabilitySeverity {
    type: string;
    score: string;
}
export interface Vulnerability {
    id: string;
    summary?: string;
    details?: string;
    aliases?: string[];
    modified?: string;
    published?: string;
    references?: Array<{
        type: string;
        url: string;
    }>;
    severity?: string | VulnerabilitySeverity[];
    epss_score?: number | null;
    epss_percentile?: number | null;
    /** Null when the API could not determine it; absent when the finding was not enriched */
    is_known_exploited?: boolean | null;
    kev_date_added?: string | null;
    cvss_score?: number | null;
    fix_version?: string | null;
    cwe_ids?: string[];
    _ignored?: boolean;
    _ignoreReason?: string;
}
/** checked and stale mean the package was looked up; unchecked and error mean it was not */
export type CheckStatus = 'checked' | 'stale' | 'unchecked' | 'error';
export interface ScanResult {
    ecosystem: string;
    package: string;
    version: string;
    affected: boolean;
    vulnerabilities: Vulnerability[];
    severity: string;
    /** Absent on API versions that predate check statuses */
    check_status?: CheckStatus;
    /** Why the package could not be checked */
    error?: string;
}
export interface ScanSummary {
    total_packages: number;
    vulnerable_packages: number;
    safe_packages: number;
    unchecked_packages?: number;
    /** Set by this action, never by the API: what the API does not read in the scanned file */
    unread_parts?: string[];
}
export type PackageCounts = Required<Omit<ScanSummary, 'unread_parts'>>;
/** A package as the API read it from the file */
export interface ScannedDependency {
    ecosystem: string;
    name: string;
    version: string;
    /** False when the version is a range rather than one release */
    is_concrete?: boolean;
}
export interface ApiResponse {
    success: boolean;
    data?: {
        dependencies?: ScannedDependency[];
        results: ScanResult[];
        summary: ScanSummary;
        /** Input the API skipped or could not read; those packages are not in results */
        warnings?: string[];
    };
    error?: string;
    type?: string;
}
export interface ActionInputs {
    apiToken: string;
    filePath?: string;
    failOnCritical: boolean;
    failOnHigh: boolean;
    severityThreshold: SeverityThreshold;
    failOnKev: boolean;
    failOnUnchecked: boolean;
    epssThreshold?: number;
    onlyFixed: boolean;
    sarifFile?: string;
    ignoreFile?: string;
    outputFormat: string[];
    jsonFile?: string;
    apiBaseUrl: string;
    retryAttempts: number;
    timeoutSeconds: number;
}
export interface SeverityCounts {
    critical: number;
    high: number;
    medium: number;
    low: number;
    unknown: number;
}
//# sourceMappingURL=types.d.ts.map