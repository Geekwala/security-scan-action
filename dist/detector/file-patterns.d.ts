/**
 * Supported dependency file patterns and detection rules
 */
export interface FilePattern {
    name: string;
    priority: number;
    isLockfile: boolean;
    ecosystem: string;
}
/**
 * Supported dependency files in priority order (lockfiles first)
 */
export declare const SUPPORTED_FILES: FilePattern[];
/**
 * SBOM files. Scanned only when file-path names one: an SBOM is a build product, so one that
 * auto-detection came across could describe an older build.
 */
export declare const SBOM_FILES: string[];
/**
 * Check if a file is supported. The API ignores case in .csproj and SBOM names, and in no other.
 */
export declare function isFileSupported(fileName: string): boolean;
/**
 * Get file priority (lower = higher priority)
 */
export declare function getFilePriority(fileName: string): number;
/**
 * Get the file names that auto-detection looks for, in priority order
 */
export declare function getSupportedFileNames(): string[];
//# sourceMappingURL=file-patterns.d.ts.map