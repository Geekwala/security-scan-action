/**
 * Formatting utilities
 */
/**
 * Pluralize "vulnerability" / "vulnerabilities"
 */
export declare function pluralizeVulnerabilities(count: number): string;
/**
 * Pluralize "package" / "packages"
 */
export declare function pluralizePackages(count: number): string;
/**
 * Make API or manifest text safe to print: the runner reads a line that starts with ::
 * (after spaces), or holds ##[ anywhere, as a command
 */
export declare function logSafe(text: string): string;
//# sourceMappingURL=format.d.ts.map