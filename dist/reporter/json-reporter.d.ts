/**
 * JSON report generator
 */
import { ActionInputs, ApiResponse, PackageCounts } from '../api/types';
import { ScanGaps } from '../utils/coverage';
export interface JsonReport {
    version: string;
    generatedAt: string;
    scanDurationMs?: number;
    tool: string;
    fileScanned: string;
    summary: PackageCounts;
    partialScan: boolean;
    uncheckedPackages: Array<{
        package: string;
        version: string;
        ecosystem: string;
        status: string;
        reason?: string;
    }>;
    incompleteFindings: ScanGaps['incompleteFindings'];
    unreadParts: string[];
    warningCount: number;
    vulnerabilities: Array<{
        id: string;
        package: string;
        version: string;
        ecosystem: string;
        severity: string;
        summary?: string;
        cvss_score?: number | null;
        epss_score?: number | null;
        is_known_exploited?: boolean | null;
        fix_version?: string | null;
        ignored: boolean;
        ignoreReason?: string;
    }>;
    ignoredCount: number;
}
/**
 * Generate structured JSON report from scan results
 */
export declare function generateJsonReport(response: ApiResponse, fileName: string, scanDurationMs?: number, inputs?: ActionInputs): JsonReport;
//# sourceMappingURL=json-reporter.d.ts.map