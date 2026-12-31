/**
 * Dependency file detection logic
 */

import * as fs from 'fs/promises';
import * as path from 'path';
import {
  SBOM_FILES,
  isFileSupported,
  getFilePriority,
  getSupportedFileNames,
} from './file-patterns';

export class FileNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FileNotFoundError';
  }
}

export class FileSizeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FileSizeError';
  }
}

/**
 * Detect dependency file in the repository
 * Searches in priority order (lockfiles before manifests)
 */
export async function detectDependencyFile(workspaceDir = '.'): Promise<string> {
  const supportedFiles = getSupportedFileNames().filter(name => !name.includes('*'));

  const foundFiles: Array<{ path: string; priority: number }> = [];

  for (const fileName of supportedFiles) {
    const filePath = path.join(workspaceDir, fileName);

    try {
      await fs.access(filePath, fs.constants.R_OK);
      foundFiles.push({
        path: filePath,
        priority: getFilePriority(fileName),
      });
    } catch {
      // File doesn't exist or not readable, continue
      continue;
    }
  }

  // Check for .csproj files
  try {
    const files = await fs.readdir(workspaceDir);
    for (const file of files) {
      if (file.endsWith('.csproj')) {
        const filePath = path.join(workspaceDir, file);
        foundFiles.push({
          path: filePath,
          priority: getFilePriority(file),
        });
      }
    }
  } catch {
    // Directory read error, ignore
  }

  if (foundFiles.length === 0) {
    throw new FileNotFoundError(
      `No supported dependency files found in ${workspaceDir}. ` +
        `Supported files: ${getSupportedFileNames().join(', ')}. ` +
        `To scan an SBOM (${SBOM_FILES.join(', ')}), set file-path.`
    );
  }

  // Sort by priority and return the highest priority file
  foundFiles.sort((a, b) => a.priority - b.priority);
  assertPrintablePath(foundFiles[0].path);
  return foundFiles[0].path;
}

/**
 * Refuse a path the runner could read as a command once it is printed to the log.
 * A pull request can add a file with any name, so the message does not repeat it.
 */
function assertPrintablePath(filePath: string): void {
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f-\u009f\u2028\u2029]|##\[/.test(filePath)) {
    throw new FileNotFoundError(
      'The dependency file name has characters that are not allowed (control characters or "##[")'
    );
  }
}

/**
 * Validate that a file exists and is supported
 */
export async function validateFile(filePath: string): Promise<void> {
  assertPrintablePath(filePath);
  const fileName = path.basename(filePath);

  if (!isFileSupported(fileName)) {
    throw new FileNotFoundError(
      `Unsupported file: ${fileName}. Supported files: ${[...getSupportedFileNames(), ...SBOM_FILES].join(', ')}`
    );
  }

  try {
    await fs.access(filePath, fs.constants.R_OK);
  } catch {
    throw new FileNotFoundError(`File not found or not readable: ${filePath}`);
  }
}

/**
 * Read file content with size guard to prevent OOM on large files
 */
export async function readFile(filePath: string, maxSizeBytes = 512 * 1024): Promise<string> {
  try {
    const stats = await fs.stat(filePath);
    if (stats.size > maxSizeBytes) {
      throw new FileSizeError(
        `File ${filePath} is ${(stats.size / 1024).toFixed(0)}KB, exceeds maximum allowed size of ${(maxSizeBytes / 1024).toFixed(0)}KB`
      );
    }
    return await fs.readFile(filePath, 'utf-8');
  } catch (error) {
    if (error instanceof FileNotFoundError || error instanceof FileSizeError) throw error;
    throw new FileNotFoundError(`Failed to read file ${filePath}: ${(error as Error).message}`);
  }
}
