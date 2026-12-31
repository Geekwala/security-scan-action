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

  describe('detectDependencyFile with pom.xml', () => {
    it('finds a pom.xml', async () => {
      await fs.writeFile(path.join(TEST_DIR, 'pom.xml'), '<project/>');

      const detected = await detectDependencyFile(TEST_DIR);
      expect(path.basename(detected)).toBe('pom.xml');
    });

    // Repositories that already have a detected file must keep scanning that file
    it.each(['package.json', 'requirements.txt', 'packages.lock.json', 'MyApp.csproj'])(
      'still picks %s when there is also a pom.xml',
      async name => {
        await fs.writeFile(path.join(TEST_DIR, 'pom.xml'), '<project/>');
        await fs.writeFile(path.join(TEST_DIR, name), '');

        const detected = await detectDependencyFile(TEST_DIR);
        expect(path.basename(detected)).toBe(name);
      }
    );
  });

  it('auto-detects .csproj in lower case only, so that a repository keeps the file it scans', async () => {
    await fs.writeFile(path.join(TEST_DIR, 'Legacy.CSPROJ'), '');
    await fs.writeFile(path.join(TEST_DIR, 'Web.csproj'), '');

    expect(path.basename(await detectDependencyFile(TEST_DIR))).toBe('Web.csproj');

    await fs.rm(path.join(TEST_DIR, 'Web.csproj'));
    await expect(detectDependencyFile(TEST_DIR)).rejects.toThrow('No supported dependency files');
  });

  // An SBOM is a build product: one that is lying around can describe an older build
  describe('SBOM files', () => {
    const SBOMS = ['bom.json', 'app.cdx.json', 'app.spdx.json'];

    it.each(SBOMS)('%s is accepted as file-path', async name => {
      const file = path.join(TEST_DIR, name);
      await fs.writeFile(file, '{}');

      await expect(validateFile(file)).resolves.toBeUndefined();
    });

    it('are never picked by auto-detection, and the error says how to scan one', async () => {
      for (const name of SBOMS) await fs.writeFile(path.join(TEST_DIR, name), '{}');

      await expect(detectDependencyFile(TEST_DIR)).rejects.toThrow(
        /No supported dependency files found.*pom\.xml.*To scan an SBOM \(bom\.json, \*\.cdx\.json, \*\.spdx\.json\), set file-path/
      );
    });

    it('are named in the error for an unsupported file', async () => {
      await expect(validateFile(path.join(TEST_DIR, 'effective-pom.xml'))).rejects.toThrow(
        /Unsupported file: effective-pom\.xml.*pom\.xml.*\*\.csproj, bom\.json, \*\.cdx\.json, \*\.spdx\.json/
      );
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
