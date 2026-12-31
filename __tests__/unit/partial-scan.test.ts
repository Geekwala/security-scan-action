/**
 * A scan the API could only partly complete must never read as a clean one.
 *
 * Row shapes follow the GeekWala API: unchecked rows carry check_status, and an advisory
 * whose enrichment did not run has only its id (no severity, KEV, EPSS or fix version).
 */

import * as core from '@actions/core';
import { setActionOutputs, checkFailureThresholds } from '../../src/reporter/output-manager';
import { generateSummary } from '../../src/reporter/summary-reporter';
import { generateTableOutput } from '../../src/reporter/table-reporter';
import { generateJsonReport } from '../../src/reporter/json-reporter';
import { recomputeSummary } from '../../src/utils/summary';
import {
  countWarnings,
  describeGaps,
  findScanGaps,
  markUnresolvedRanges,
  redactResults,
} from '../../src/utils/coverage';
import { logSafe } from '../../src/utils/format';
import { validateInputs } from '../../src/validators/input-validator';
import { ActionInputs, ApiResponse, ScanResult, Vulnerability } from '../../src/api/types';

jest.mock('@actions/core', () => ({
  info: jest.fn(),
  getInput: jest.fn(),
  setSecret: jest.fn(),
  warning: jest.fn(),
  setOutput: jest.fn(),
  summary: {
    addHeading: jest.fn().mockReturnThis(),
    addRaw: jest.fn().mockReturnThis(),
    addBreak: jest.fn().mockReturnThis(),
    addTable: jest.fn().mockReturnThis(),
    write: jest.fn().mockResolvedValue(undefined),
  },
}));

function inputs(overrides: Record<string, unknown> = {}): ActionInputs {
  return {
    apiToken: 't',
    failOnCritical: true,
    failOnHigh: false,
    severityThreshold: 'critical',
    failOnKev: false,
    failOnUnchecked: true,
    onlyFixed: false,
    outputFormat: ['summary'],
    apiBaseUrl: 'https://geekwala.com',
    retryAttempts: 3,
    timeoutSeconds: 300,
    ...overrides,
  } as ActionInputs;
}

function row(name: string, extra: Record<string, unknown> = {}): ScanResult {
  return {
    ecosystem: 'npm',
    package: name,
    version: '1.0.0',
    affected: false,
    vulnerabilities: [],
    severity: null,
    check_status: 'checked',
    ...extra,
  } as unknown as ScanResult;
}

function vulnRow(name: string, vuln: Record<string, unknown>): ScanResult {
  return row(name, {
    affected: true,
    severity: 'UNKNOWN',
    vulnerabilities: [vuln as unknown as Vulnerability],
  });
}

/** An advisory the API enriched: KEV flag present, everything else known */
const enriched = (extra: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: 'GHSA-aaaa',
  aliases: ['CVE-2024-0001'],
  severity: 'LOW',
  is_known_exploited: false,
  epss_score: 0.01,
  fix_version: '1.0.1',
  ...extra,
});

/** What the batch path returns when enrichment did not run */
const bare = { id: 'GHSA-bbbb', aliases: [], severity: null };

function response(results: ScanResult[], summary: Record<string, unknown> = {}): ApiResponse {
  return {
    success: true,
    data: {
      results,
      summary: {
        total_packages: results.length,
        vulnerable_packages: 0,
        safe_packages: 0,
        ...summary,
      },
    },
  };
}

const partial = () =>
  response(
    [
      row('ok'),
      row('lost', { check_status: 'unchecked', error: 'Vulnerability database unavailable' }),
      row('broke', { check_status: 'error', error: 'Request timed out' }),
    ],
    { unchecked_packages: 2 }
  );

const outputs = (): Record<string, string> =>
  Object.fromEntries((core.setOutput as jest.Mock).mock.calls);

const logged = (fn: unknown): string => (fn as jest.Mock).mock.calls.map(c => c[0]).join('\n');

beforeEach(() => jest.clearAllMocks());

describe('package counts', () => {
  it('does not count an unchecked or errored package as safe', () => {
    expect(recomputeSummary(partial().data!.results)).toEqual({
      total_packages: 3,
      vulnerable_packages: 0,
      safe_packages: 1,
      unchecked_packages: 2,
    });
  });

  it('counts stale data as checked and an unknown status as unchecked', () => {
    const summary = recomputeSummary([
      row('old', { check_status: 'stale' }),
      row('new', { check_status: 'deferred' }),
    ]);
    expect(summary).toMatchObject({ safe_packages: 1, unchecked_packages: 1 });
  });

  it("keeps the API's unchecked count when the rows carry no status", () => {
    setActionOutputs(
      response([row('a', { check_status: undefined }), row('b', { check_status: undefined })], {
        unchecked_packages: 1,
      })
    );
    expect(outputs()).toMatchObject({ 'safe-packages': '1', 'unchecked-packages': '1' });
  });

  it('sets the unchecked-packages and partial-scan outputs', () => {
    setActionOutputs(partial(), inputs());
    expect(outputs()).toMatchObject({
      'total-packages': '3',
      'safe-packages': '1',
      'unchecked-packages': '2',
      'partial-scan': 'true',
    });
  });

  it('reports a complete scan as not partial', () => {
    setActionOutputs(response([row('ok'), vulnRow('v', enriched())]), inputs());
    expect(outputs()).toMatchObject({ 'unchecked-packages': '0', 'partial-scan': 'false' });
  });
});

describe('failing the step', () => {
  it('fails a gated scan with unchecked packages', () => {
    const result = checkFailureThresholds(partial(), inputs());
    expect(result).toMatchObject({ shouldFail: true, status: 'FAIL' });
    expect(result.reason).toContain('2 packages could not be checked');
  });

  it('passes it when fail-on-unchecked is false', () => {
    const result = checkFailureThresholds(partial(), inputs({ failOnUnchecked: false }));
    expect(result).toMatchObject({ shouldFail: false, status: 'PASS' });
  });

  it('never fails a warn-only run', () => {
    const result = checkFailureThresholds(partial(), inputs({ severityThreshold: 'none' }));
    expect(result.shouldFail).toBe(false);
  });

  it.each([
    ['fail-on-kev and no KEV flag', { severityThreshold: 'none', failOnKev: true }, bare],
    [
      'fail-on-kev and a KEV status the API could not determine',
      { failOnKev: true },
      enriched({ is_known_exploited: null }),
    ],
    ['epss-threshold and no enrichment', { severityThreshold: 'none', epssThreshold: 0.5 }, bare],
    [
      'epss-threshold and a CVE with no score',
      { severityThreshold: 'none', epssThreshold: 0.5 },
      enriched({ epss_score: null }),
    ],
    ['a severity gate and no severity', {}, bare],
    ['only-fixed and no fix data', { onlyFixed: true }, bare],
    [
      'only-fixed and a severity at the gate with no fix data',
      { onlyFixed: true },
      { ...bare, severity: 'CRITICAL' },
    ],
  ])('fails on %s', (_name, overrides, vuln) => {
    const result = checkFailureThresholds(response([vulnRow('v', vuln)]), inputs(overrides));
    expect(result.shouldFail).toBe(true);
    expect(result.reason).toContain('missing data');
  });

  it.each([
    [
      'a non-CVE advisory, which never has an EPSS score',
      { epssThreshold: 0.5 },
      enriched({ id: 'MAL-2024-1', aliases: [], epss_score: null }),
    ],
    ['a fully enriched finding', { failOnKev: true, epssThreshold: 0.5 }, enriched()],
    ['an ignored finding', { failOnKev: true }, { ...bare, _ignored: true }],
    [
      'an unrated finding with unknown KEV status and no KEV gate',
      {},
      enriched({ severity: null, is_known_exploited: null }),
    ],
    [
      'only-fixed, no fix, and unknown KEV status',
      { onlyFixed: true },
      enriched({ severity: 'CRITICAL', fix_version: null, is_known_exploited: null }),
    ],
    [
      'a finding only-fixed excludes from every gate',
      { onlyFixed: true, epssThreshold: 0.5 },
      enriched({ fix_version: null, epss_score: null }),
    ],
    [
      'only-fixed and a known severity below the gate',
      { onlyFixed: true },
      { ...bare, severity: 'LOW' },
    ],
  ])('passes %s', (_name, overrides, vuln) => {
    const result = checkFailureThresholds(response([vulnRow('v', vuln)]), inputs(overrides));
    expect(result.shouldFail).toBe(false);
  });
});

describe('reports', () => {
  it('names the unchecked packages in the job summary and claims no clean bill', async () => {
    await generateSummary(partial(), 'package-lock.json', inputs());
    const text = logged(core.summary.addRaw);
    expect(text).toContain('lost@1.0.0');
    expect(text).toContain('broke@1.0.0');
    expect(text).toContain('2** packages could not be checked');
    expect(text).not.toContain('✅');
  });

  it('lists findings with missing data in the job summary', async () => {
    await generateSummary(
      response([vulnRow('v', bare)]),
      'package-lock.json',
      inputs({ failOnKev: true })
    );
    expect(logged(core.summary.addRaw)).toMatch(/GHSA-bbbb.*KEV/);
  });

  it('lists unchecked packages under the console table', () => {
    generateTableOutput(partial(), inputs());
    const text = logged(core.info);
    expect(text).toContain('Not checked (2)');
    expect(text).toContain('lost@1.0.0');
    expect(text).toContain('No active vulnerabilities found in the checked packages.');
  });

  it.each([
    [null, '?'],
    [undefined, '?'],
    [false, '-'],
    [true, 'YES'],
  ])('shows KEV status %s as %s in the table', (kev, shown) => {
    generateTableOutput(response([vulnRow('v', enriched({ is_known_exploited: kev }))]), inputs());
    const line = logged(core.info)
      .split('\n')
      .find(l => l.includes('GHSA-aaaa'));
    expect(line?.split(/\s+/).slice(-3)).toEqual(['1.0%', shown, '1.0.1']);
  });

  it('keeps manifest and API text from becoming a workflow command in the log', () => {
    generateTableOutput(
      response([
        row('::stop-commands::zz', {
          version: '##[add-mask]x',
          check_status: 'error',
          error: 'bad\n::add-mask::x',
        }),
      ]),
      inputs()
    );
    const text = logged(core.info);
    // The runner trims leading space before looking for ::, and finds ##[ anywhere
    expect(text.split('\n').some(line => line.trimStart().startsWith('::'))).toBe(false);
    expect(text).not.toContain('##[');
  });

  it('keeps an affected table row from becoming a workflow command', () => {
    generateTableOutput(
      response([
        {
          ...vulnRow('::stop-commands::zz', enriched({ fix_version: '##[add-mask]y' })),
          version: 'zz\n::stop-commands::zz',
        },
      ]),
      inputs()
    );
    const text = logged(core.info);
    expect(text).toContain('GHSA-aaaa');
    expect(text.split('\n').some(line => line.trimStart().startsWith('::'))).toBe(false);
    expect(text).not.toContain('##[');
  });

  it('reports how many warnings the API sent without repeating their text', async () => {
    const skipped = partial();
    Object.assign(skipped.data!, {
      warnings: ['Skipping option line: --extra-index-url https://user:s3cret@pypi.example'],
    });

    await generateSummary(skipped, 'requirements.txt', inputs());
    const report = generateJsonReport(skipped, 'requirements.txt', 5, inputs());

    expect(report.warningCount).toBe(1);
    expect(logged(core.summary.addRaw)).toContain('1 warning');
    expect(logged(core.summary.addRaw)).not.toContain('s3cret');
    expect(JSON.stringify(report)).not.toContain('s3cret');
  });

  it('escapes package and advisory text in the job summary', async () => {
    await generateSummary(
      response([
        {
          ...vulnRow('<a href=x>pkg</a>', enriched({ summary: '<img src=x>' })),
          version: '<b>1</b>',
        },
      ]),
      'package.json',
      inputs()
    );
    const text = logged(core.summary.addHeading) + logged(core.summary.addRaw);
    expect(text).toContain('&lt;a href=x&gt;pkg');
    expect(text).not.toMatch(/<a href|<img|<b>/);
  });

  it('escapes the file name in the job summary', async () => {
    await generateSummary(response([row('ok')]), 'a<!--.csproj', inputs());
    expect(logged(core.summary.addRaw)).toContain('a&lt;!--.csproj');
    expect(logged(core.summary.addRaw)).not.toContain('<!--');
  });

  it('counts the API total over rows that already have findings', () => {
    const rows = [vulnRow('v', enriched()), row('a', { check_status: undefined })];
    expect(recomputeSummary(rows, response(rows, { unchecked_packages: 1 }).data!.summary)).toEqual(
      {
        total_packages: 2,
        vulnerable_packages: 1,
        safe_packages: 0,
        unchecked_packages: 1,
      }
    );
  });

  it('records the gaps in the JSON report', () => {
    const report = generateJsonReport(partial(), 'package-lock.json', 5, inputs());
    expect(report.partialScan).toBe(true);
    expect(report.summary).toMatchObject({ safe_packages: 1, unchecked_packages: 2 });
    expect(report.uncheckedPackages.map(p => [p.package, p.status])).toEqual([
      ['lost', 'unchecked'],
      ['broke', 'error'],
    ]);
  });
});

describe('a file with parts the API does not read', () => {
  const unread = (results = [row('ok')]) =>
    response(results, { unread_parts: ['2 dependencies in <profiles>'] });
  const TEXT = 'The API does not read some parts of this file: 2 dependencies in <profiles>';

  it('is a partial scan', () => {
    setActionOutputs(unread(), inputs());
    expect(outputs()).toMatchObject({
      'partial-scan': 'true',
      'safe-packages': '1',
      'unchecked-packages': '0',
    });
  });

  it('fails a gate, unless fail-on-unchecked is false or there is no gate', () => {
    expect(checkFailureThresholds(unread(), inputs())).toMatchObject({
      shouldFail: true,
      reason: `${TEXT} (fail-on-unchecked)`,
    });
    for (const off of [{ failOnUnchecked: false }, { severityThreshold: 'none' }]) {
      expect(checkFailureThresholds(unread(), inputs(off)).shouldFail).toBe(false);
    }
  });

  it('is in every report, and none calls the scan clean', async () => {
    await generateSummary(unread(), 'pom.xml', inputs());
    const summary = logged(core.summary.addRaw);
    expect(summary).toContain(TEXT.replace('<', '&lt;').replace('>', '&gt;'));
    expect(summary).not.toContain('✅');

    generateTableOutput(unread(), inputs());
    expect(logged(core.info)).toContain(TEXT);
    expect(logged(core.info)).toContain('found in the checked packages');

    const report = generateJsonReport(unread(), 'pom.xml', 5, inputs());
    expect(report).toMatchObject({
      partialScan: true,
      unreadParts: ['2 dependencies in <profiles>'],
    });
    expect(report.summary).not.toHaveProperty('unread_parts');

    expect(describeGaps(findScanGaps([], unread().data!.summary))).toBe(`Partial scan.\n${TEXT}`);
  });
});

describe('warning text', () => {
  it('names unchecked packages and missing data, and caps a long list', () => {
    const many = Array.from({ length: 60 }, (_, i) => row(`p${i}`, { check_status: 'unchecked' }));
    const text = describeGaps(
      findScanGaps([...many, vulnRow('v', bare)], undefined, inputs({ failOnKev: true }))
    );
    expect(text).toContain('60 packages could not be checked (not counted as safe)');
    expect(text).toContain('p49@1.0.0');
    expect(text).not.toContain('p50@1.0.0');
    expect(text).toContain('and 10 more (output-format json lists all)');
    expect(text).toContain('GHSA-bbbb in v@1.0.0: no severity, KEV');
  });
});

describe('fail-on-unchecked input', () => {
  const read = (value: string): boolean => {
    (core.getInput as jest.Mock).mockImplementation((name: string) =>
      name === 'api-token' ? 'token' : name === 'fail-on-unchecked' ? value : ''
    );
    return validateInputs().failOnUnchecked;
  };

  it('is on unless set to false', () => {
    expect(read('')).toBe(true);
    expect(read('false')).toBe(false);
  });
});

describe('a range the API could not resolve', () => {
  const scan = (ecosystem: string, version: string, concrete: boolean): ScanResult[] => {
    const results = [row('acme/pkg', { ecosystem, version })];
    return markUnresolvedRanges(results, [
      { ecosystem, name: 'acme/pkg', version, is_concrete: concrete },
    ]);
  };

  it.each([
    ['npm', '1.x'],
    ['npm', '1.0.0 - 1.6.0'],
    ['npm', '^4.17.0'],
    ['npm', '4.17'],
    ['npm', 'latest'],
    ['PyPI', '>=2.0'],
    ['PyPI', '1.2.x'],
    ['Packagist', 'dev-main'],
    ['Packagist', '2.x-dev'],
    ['Maven', '[1.0,2.0)'],
    ['Maven', '[1.5]'],
    ['Maven', 'LATEST'],
    ['Maven', 'RELEASE'],
    ['Maven', '1.+'],
    ['Maven', '1.${minor}'],
  ])('counts %s %s as unchecked, not safe', (ecosystem, version) => {
    expect(recomputeSummary(scan(ecosystem, version, false))).toMatchObject({
      safe_packages: 0,
      unchecked_packages: 1,
    });
  });

  it.each([
    ['npm', '1.2.3+build.5'],
    ['npm', '1.0.0-alpha-1'],
    ['Packagist', '1.0'],
    ['Packagist', '1.2.3.4'],
    ['Go', '1.9.1'],
    ['PyPI', '1.0.0-beta'],
    // Real releases in Maven Central that the API does not call exact
    ['Maven', 'r09'],
    ['Maven', 'v3-rev20240123-2.0.0'],
    ['Maven', '9+181-r4173-1'],
  ])('keeps the exact version %s %s as checked', (ecosystem, version) => {
    expect(recomputeSummary(scan(ecosystem, version, false))).toMatchObject({ safe_packages: 1 });
  });

  // The API looks these names up as written and calls the version exact, so nothing is ever found
  it.each(['${g}:log4j-core', 'org.apache.spark:spark-core_${scala}', '$(Name)', 'org.a: b'])(
    'counts the unresolved name %s as unchecked, whatever the API says',
    name => {
      const results = markUnresolvedRanges(
        [row(name, { ecosystem: 'Maven' })],
        [{ ecosystem: 'Maven', name, version: '1.0.0', is_concrete: true }]
      );
      expect(recomputeSummary(results)).toMatchObject({ safe_packages: 0, unchecked_packages: 1 });
    }
  );

  it('trusts the API when it calls the version exact, or says nothing', () => {
    expect(recomputeSummary(scan('PyPI', '5', true))).toMatchObject({ safe_packages: 1 });
    expect(recomputeSummary(markUnresolvedRanges([row('a', { version: '1.x' })]))).toMatchObject({
      safe_packages: 1,
    });
  });

  // The database answers a range with advisories for no particular release: smallvec ^1.6.0
  // lacks the critical one that 1.6.0 has. Findings do not show that the package was checked.
  describe('that still has findings', () => {
    const scanned = (vuln = enriched()): ApiResponse =>
      response(
        markUnresolvedRanges(
          [{ ...vulnRow('pkg', vuln), version: '^1.0.0' }, row('ok')],
          [{ ecosystem: 'npm', name: 'pkg', version: '^1.0.0', is_concrete: false }]
        )
      );

    it('is both vulnerable and unchecked, and taken from the safe count once', () => {
      expect(recomputeSummary(scanned().data!.results)).toEqual({
        total_packages: 2,
        vulnerable_packages: 1,
        safe_packages: 1,
        unchecked_packages: 1,
      });
    });

    it('fails the gate as unchecked and keeps the finding in the report', () => {
      const result = checkFailureThresholds(scanned(), inputs());
      expect(result).toMatchObject({ shouldFail: true, status: 'FAIL' });
      expect(result.reason).toContain('1 package could not be checked');

      const report = generateJsonReport(scanned(), 'Cargo.toml', 5, inputs());
      expect(report.partialScan).toBe(true);
      expect(report.vulnerabilities.map(v => v.id)).toEqual(['GHSA-aaaa']);
    });

    it('gives the same result when the findings are ignored', () => {
      const ignored = checkFailureThresholds(scanned(enriched({ _ignored: true })), inputs());
      expect(ignored.reason).toBe(checkFailureThresholds(scanned(), inputs()).reason);
    });
  });

  it('does not count a Composer platform requirement as a package it missed', () => {
    const name = 'composer-runtime-api';
    const results = markUnresolvedRanges(
      [row(name, { ecosystem: 'Packagist', version: '^2.2' })],
      [{ ecosystem: 'Packagist', name, version: '^2.2', is_concrete: false }]
    );
    expect(recomputeSummary(results).unchecked_packages).toBe(0);
  });
});

describe('text from the dependency file', () => {
  it.each([
    'git+https://x-access-token:FAKETOKEN@github.com/acme/lib.git',
    'user:FAKETOKEN@host:acme/lib',
    'file:../FAKETOKEN',
  ])('is not repeated when the version is %s', version => {
    const [safe] = redactResults([
      row('lib', { version, check_status: 'unchecked', error: `Cannot check ${version}` }),
    ]);
    expect(JSON.stringify(safe)).not.toContain('FAKETOKEN');
    expect(safe.package).toBe('lib');
  });

  it('keeps ordinary versions and removes credentials from an error', () => {
    const rows = redactResults([
      row('a', { version: '1.0@dev' }),
      row('b', { error: 'GET https://u:FAKETOKEN@host/x failed' }),
    ]);
    expect(rows[0].version).toBe('1.0@dev');
    expect(rows[1].error).toBe('GET https://***@host/x failed');
  });

  it('cannot start a command line after a next-line character', () => {
    expect(logSafe('\u0085::stop-commands::x').trimStart()).not.toMatch(/^\u0085*::/);
  });
});

describe('counting warnings', () => {
  it("adds back the ones the API's list leaves out", () => {
    const capped = [
      ...Array.from({ length: 24 }, () => 'w'),
      '...and 176 more warnings not shown.',
    ];
    expect(countWarnings(capped)).toBe(200);
    expect(countWarnings(['w'])).toBe(1);
  });
});

it('counts a range whose only findings are ignored as unchecked', () => {
  const results = markUnresolvedRanges(
    [{ ...vulnRow('pkg', enriched({ _ignored: true })), version: '^1.0.0' }],
    [{ ecosystem: 'npm', name: 'pkg', version: '^1.0.0', is_concrete: false }]
  );
  expect(recomputeSummary(results)).toMatchObject({ safe_packages: 0, unchecked_packages: 1 });
});
