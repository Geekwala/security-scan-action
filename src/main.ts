/**
 * GeekWala Security Scan GitHub Action
 * Main entry point
 */

import * as core from '@actions/core';
import * as fs from 'fs/promises';
import * as path from 'path';
import { validateInputs } from './validators/input-validator';
import { detectDependencyFile, validateFile, readFile } from './detector/file-detector';
import { findUnreadParts } from './detector/unread-parts';
import { GeekWalaClient } from './api/client';
import { handleError } from './utils/error-handler';
import { setActionOutputs, checkFailureThresholds } from './reporter/output-manager';
import { generateSummary } from './reporter/summary-reporter';
import { loadIgnoreFile, applyIgnores } from './ignore/index';
import { generateSarif } from './sarif/index';
import { generateJsonReport } from './reporter/json-reporter';
import { generateTableOutput } from './reporter/table-reporter';
import { pluralizeVulnerabilities } from './utils/format';
import {
  findScanGaps,
  isPartial,
  describeGaps,
  countWarnings,
  describeWarnings,
  markUnresolvedRanges,
  redactResults,
} from './utils/coverage';

/**
 * Main action execution
 */
async function run(): Promise<void> {
  try {
    core.info('🛡️ GeekWala Security Scan starting...');

    // Step 1: Validate inputs
    core.info('Validating inputs...');
    const inputs = validateInputs();

    // Step 2: Detect or validate file
    let filePath: string;
    if (inputs.filePath) {
      await validateFile(inputs.filePath);
      core.info(`Using specified file: ${inputs.filePath}`);
      filePath = inputs.filePath;
    } else {
      core.info('Auto-detecting dependency file...');
      filePath = await detectDependencyFile(process.env.GITHUB_WORKSPACE || '.');
      core.info(`Detected file: ${filePath}`);
    }

    const workspace = process.env.GITHUB_WORKSPACE || '.';
    // The API looks for the file name after the last forward slash, also for a file from Windows
    const fileName = path.relative(workspace, filePath).split(path.sep).join('/');

    // Step 3: Read file content
    core.info(`Reading file: ${fileName}`);
    const content = await readFile(filePath);
    const contentSizeKb = (Buffer.byteLength(content, 'utf-8') / 1024).toFixed(2);
    core.info(`File size: ${contentSizeKb}KB`);

    // Step 4: Initialize API client
    const client = new GeekWalaClient(
      inputs.apiToken,
      inputs.apiBaseUrl,
      inputs.timeoutSeconds,
      inputs.retryAttempts
    );

    // Step 5: Run scan
    core.info('Calling GeekWala API...');
    const scanStartTime = Date.now();
    const response = await client.runScan(fileName, content);
    const scanDurationMs = Date.now() - scanStartTime;

    if (!response.success || !response.data) {
      throw new Error(response.error || 'Scan failed with unknown error');
    }

    core.info(`✅ Scan completed successfully in ${(scanDurationMs / 1000).toFixed(1)}s`);
    core.info(`Total packages: ${response.data.summary.total_packages}`);
    core.info(`Vulnerable packages: ${response.data.summary.vulnerable_packages}`);

    // Step 6: Apply ignore rules
    if (inputs.ignoreFile) {
      const ignoreConfig = await loadIgnoreFile(inputs.ignoreFile);
      if (ignoreConfig) {
        const { results, ignoredCount } = applyIgnores(response.data.results, ignoreConfig);
        response.data.results = results;
        core.setOutput('ignored-count', ignoredCount.toString());
        if (ignoredCount > 0) {
          core.info(`Suppressed ${ignoredCount} ignored ${pluralizeVulnerabilities(ignoredCount)}`);
        }
      } else {
        core.setOutput('ignored-count', '0');
      }
    } else {
      core.setOutput('ignored-count', '0');
    }

    // Ranges are matched on the version as written, so URL versions are hidden only afterwards
    response.data.results = redactResults(
      markUnresolvedRanges(response.data.results, response.data.dependencies)
    );

    response.data.summary.unread_parts = findUnreadParts(fileName, content);

    // Step 7: Set action outputs
    setActionOutputs(response, inputs);

    const warningCount = countWarnings(response.data.warnings);
    if (warningCount > 0) {
      core.warning(describeWarnings(warningCount));
    }

    // Annotate the run when part of the scan is missing, whether or not it fails the step
    const gaps = findScanGaps(response.data.results, response.data.summary, inputs);
    if (isPartial(gaps)) {
      core.warning(describeGaps(gaps));
    }

    // Step 8: Generate SARIF if requested
    if (inputs.sarifFile) {
      core.info(`Generating SARIF report: ${inputs.sarifFile}`);
      const sarif = generateSarif(response, fileName);
      await fs.mkdir(path.dirname(inputs.sarifFile), { recursive: true });
      await fs.writeFile(inputs.sarifFile, JSON.stringify(sarif, null, 2));
      core.setOutput('sarif-file', inputs.sarifFile);
    }

    // Step 9: Generate outputs based on format
    if (inputs.outputFormat.includes('summary')) {
      await generateSummary(response, fileName, inputs);
    }

    if (inputs.outputFormat.includes('table')) {
      generateTableOutput(response, inputs);
    }

    if (inputs.outputFormat.includes('json')) {
      const jsonReport = generateJsonReport(response, fileName, scanDurationMs, inputs);
      if (inputs.jsonFile) {
        await fs.mkdir(path.dirname(inputs.jsonFile), { recursive: true });
        await fs.writeFile(inputs.jsonFile, JSON.stringify(jsonReport, null, 2));
        core.info(`JSON report saved to: ${inputs.jsonFile}`);
      } else {
        // Same JSON values, without the ##[ the runner would read as a command
        core.info(JSON.stringify(jsonReport, null, 2).replace(/##\[/g, '##\\u005b'));
      }
    }

    // Step 10: Check failure thresholds
    const { shouldFail, reason, status } = checkFailureThresholds(response, inputs);

    // Set scan status output
    core.setOutput('scan-status', status);

    if (shouldFail) {
      core.setFailed(reason || 'Vulnerability threshold exceeded');
    } else {
      process.exitCode = 0;
      core.info(
        isPartial(gaps)
          ? `Scan passed with gaps (see the warning above). Status: ${status}`
          : `✅ Scan passed! Status: ${status}`
      );
    }
  } catch (error) {
    handleError(error);
  }
}

// Failed until a scan passes. Node exits 0 when it runs out of work, which can happen in the middle
// of a scan: a proxy that hangs up while the connection is set up leaves a promise that never settles.
process.exitCode = 1;
const reportUnfinished = (): void =>
  handleError(
    new Error('The scan stopped before it finished. If this runner uses a proxy, check the proxy.')
  );
process.once('beforeExit', reportUnfinished);

// Run the action
run().finally(() => {
  process.off('beforeExit', reportUnfinished);
  // A connection that is still open must not keep the step running. Output is written out first.
  setTimeout(() => process.stdout.write('', () => process.exit()), 2000).unref();
});
