/**
 * Formatting utilities
 */

/**
 * Pluralize "vulnerability" / "vulnerabilities"
 */
export function pluralizeVulnerabilities(count: number): string {
  return `vulnerabilit${count === 1 ? 'y' : 'ies'}`;
}

/**
 * Pluralize "package" / "packages"
 */
export function pluralizePackages(count: number): string {
  return `package${count === 1 ? '' : 's'}`;
}

/**
 * Make API or manifest text safe to print: the runner reads a line that starts with ::
 * (after spaces), or holds ##[ anywhere, as a command
 */
export function logSafe(text: string): string {
  return text
    .replace(/[\r\n]+/g, ' ')
    .replace(/##\[/g, '## [')
    .replace(/^([\s\u0085]*)::/, '$1: :');
}
