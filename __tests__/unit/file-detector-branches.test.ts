/**
 * Tests for file-detector branch coverage
 */

import * as fs from 'fs/promises';
import * as path from 'path';
import { detectDependencyFile, validateFile, readFile } from '../../src/detector/file-detector';

describe('File Detector Branches', () => {
  const TEST_DIR = '/tmp/test-file-detector-branches';

  beforeEach(async () => {
    await fs.mkdir(TEST_DIR, { recursive: true });
  });

  afterEach(async () => {
    await fs.rm(TEST_DIR, { recursive: true, force: true });
  });

  describe('detectDependencyFile with .csproj', () => {
    it('should detect .csproj files in workspace', async () => {
      const csprojPath = path.join(TEST_DIR, 'MyApp.csproj');
      await fs.writeFile(csprojPath, '<Project></Project>');

      const detected = await detectDependencyFile(TEST_DIR);
      expect(path.basename(detected)).toBe('MyApp.csproj');
    });

    it('should prefer lockfile over .csproj when both exist', async () => {
      await fs.writeFile(path.join(TEST_DIR, 'MyApp.csproj'), '<Project></Project>');
      await fs.writeFile(path.join(TEST_DIR, 'package-lock.json'), '{}');

      const detected = await detectDependencyFile(TEST_DIR);
      expect(path.basename(detected)).toBe('package-lock.json');
    });
  });

  // The name is printed to the log, where the runner reads such lines as commands
  describe('a file name that could act as a workflow command', () => {
    it.each(['a\n::stop-commands::zz.csproj', 'a##[add-mask]x.csproj'])(
      'is refused without being repeated: %j',
      async name => {
        const file = path.join(TEST_DIR, name);
        await fs.writeFile(file, '<Project></Project>');

        for (const attempt of [() => detectDependencyFile(TEST_DIR), () => validateFile(file)]) {
          const error: Error = await (attempt() as Promise<unknown>).then(
            () => new Error('accepted'),
            e => e
          );
          expect(error.message).toMatch(/file name .* not allowed/i);
          expect(error.message).not.toMatch(/stop-commands|add-mask/);
        }
      }
    );
  });

  describe('validateFile', () => {
    it('should throw for file that does not exist', async () => {
      const missingPath = path.join(TEST_DIR, 'package.json');
      await expect(validateFile(missingPath)).rejects.toThrow(/File not found or not readable/);
    });
  });

  describe('readFile', () => {
    it('should throw FileNotFoundError for non-existent file', async () => {
      const missingPath = path.join(TEST_DIR, 'missing.json');
      await expect(readFile(missingPath)).rejects.toThrow(/Failed to read file/);
    });
  });
});
