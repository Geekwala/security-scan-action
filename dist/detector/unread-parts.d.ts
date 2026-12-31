/**
 * Parts of a dependency file that the API does not read. It says nothing about them, so without
 * this check a scan of the rest would pass as a complete one.
 *
 * This runs on files that the API accepted. A file that this code cannot follow from start to end
 * is therefore one that the two read differently, and it is reported, never taken as complete.
 */
export declare function findUnreadParts(filePath: string, content: string): string[];
//# sourceMappingURL=unread-parts.d.ts.map