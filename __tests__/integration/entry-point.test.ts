/**
 * Runs the built action (dist/index.js) as the runner does: in its own process, judged by exit code.
 * Run `npm run build` first when src has changed.
 */

import { spawn } from 'child_process';
import * as fs from 'fs';
import * as http from 'http';
import { AddressInfo, Socket } from 'net';
import * as os from 'os';
import * as path from 'path';

const ENTRY = path.resolve(__dirname, '../../dist/index.js');
const RESPONSE = {
  success: true,
  data: {
    summary: { total_packages: 1, vulnerable_packages: 0, safe_packages: 1 },
    results: [
      {
        package: 'lodash',
        version: '4.17.21',
        ecosystem: 'npm',
        check_status: 'checked',
        vulnerabilities: [],
      },
    ],
  },
};

jest.setTimeout(30000);

describe('built action', () => {
  let workspace: string;
  let server: http.Server;
  const sockets = new Set<Socket>();

  beforeEach(() => {
    workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'geekwala-entry-'));
    fs.writeFileSync(path.join(workspace, 'package-lock.json'), '{}');
    server = http.createServer((_req, res) => {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(RESPONSE));
    });
    server.on('connection', socket => {
      sockets.add(socket);
      socket.on('close', () => sockets.delete(socket));
    });
  });

  afterEach(async () => {
    sockets.forEach(socket => socket.destroy());
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(workspace, { recursive: true, force: true });
  });

  async function run(
    env: (port: number) => Record<string, string>
  ): Promise<{ code: number | null; output: string; ms: number }> {
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    const started = Date.now();
    const child = spawn(process.execPath, [ENTRY], {
      env: {
        PATH: process.env.PATH,
        GITHUB_WORKSPACE: workspace,
        'INPUT_API-TOKEN': 'test-token-1234567890',
        'INPUT_SEVERITY-THRESHOLD': 'critical',
        'INPUT_FAIL-ON-UNCHECKED': 'true',
        'INPUT_OUTPUT-FORMAT': 'table',
        'INPUT_RETRY-ATTEMPTS': '1',
        'INPUT_TIMEOUT-SECONDS': '10', // the lowest value allowed
        ...env(port),
      },
    });
    let output = '';
    child.stdout.on('data', chunk => (output += chunk));
    child.stderr.on('data', chunk => (output += chunk));
    const kill = setTimeout(() => child.kill('SIGKILL'), 20000);
    const code = await new Promise<number | null>(resolve => child.on('close', resolve));
    clearTimeout(kill);
    return { code, output, ms: Date.now() - started };
  }

  const direct = (port: number) => ({ 'INPUT_API-BASE-URL': `http://127.0.0.1:${port}` });
  const viaProxy = (port: number) => ({
    'INPUT_API-BASE-URL': 'https://api.example.test',
    HTTPS_PROXY: `http://127.0.0.1:${port}`,
  });

  it('exits 0 after a complete, clean scan', async () => {
    const { code, output } = await run(direct);
    expect(output).toContain('Scan passed');
    expect(code).toBe(0);
  });

  describe('sends the file to the API and judges the answer', () => {
    const POM = '<project><dependencies/></project>';
    const requests: Array<{ file_name: string; content: string }> = [];

    /** Replaces the default answer, and records what the action sent */
    function answer(status: number, body: unknown): void {
      requests.length = 0;
      server.removeAllListeners('request');
      server.on('request', (req: http.IncomingMessage, res: http.ServerResponse) => {
        let sent = '';
        req.on('data', chunk => (sent += chunk));
        req.on('end', () => {
          requests.push(JSON.parse(sent));
          res.statusCode = status;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify(body));
        });
      });
    }

    function scanOf(
      version: string,
      isConcrete: boolean,
      vulnerabilities: unknown[] = []
    ): unknown {
      const name = 'org.apache.logging.log4j:log4j-core';
      const affected = vulnerabilities.length > 0;
      return {
        success: true,
        data: {
          dependencies: [{ ecosystem: 'Maven', name, version, is_concrete: isConcrete }],
          summary: {
            total_packages: 1,
            vulnerable_packages: affected ? 1 : 0,
            safe_packages: affected ? 0 : 1,
          },
          results: [
            {
              package: name,
              version,
              ecosystem: 'Maven',
              affected,
              check_status: 'checked',
              vulnerabilities,
            },
          ],
        },
      };
    }

    beforeEach(() => fs.rmSync(path.join(workspace, 'package-lock.json')));

    it('fails on a KEV finding in an auto-detected pom.xml', async () => {
      fs.writeFileSync(path.join(workspace, 'pom.xml'), POM);
      answer(
        200,
        scanOf('2.14.1', true, [
          { id: 'CVE-2021-44228', severity: 'CRITICAL', is_known_exploited: true },
        ])
      );

      const { code, output } = await run(port => ({
        ...direct(port),
        'INPUT_SEVERITY-THRESHOLD': 'none',
        'INPUT_FAIL-ON-KEV': 'true',
      }));

      expect(requests).toEqual([{ file_name: 'pom.xml', content: POM }]);
      expect(output).toContain('CISA Known Exploited');
      expect(code).toBe(1);
    });

    // The API does not call r09 exact, although it is a release of Guava
    it.each([
      ['2.17.1', true],
      ['r09', false],
    ])('passes a clean pom.xml with the release %s', async (version, isConcrete) => {
      fs.writeFileSync(path.join(workspace, 'pom.xml'), POM);
      answer(200, scanOf(version, isConcrete));

      const { code, output } = await run(direct);
      expect(output).toContain('Scan passed! Status: PASS');
      expect(code).toBe(0);
    });

    it.each(['[2.0,3.0)', 'LATEST'])('fails a pom.xml with the open version %s', async version => {
      fs.writeFileSync(path.join(workspace, 'pom.xml'), POM);
      answer(200, scanOf(version, false));

      const { code, output } = await run(direct);
      expect(output).toContain('1 package could not be checked');
      expect(code).toBe(1);
    });

    it.each([
      [
        'pom.xml',
        '<project><modules><module>core</module></modules></project>',
        '1 module with its own pom.xml',
      ],
      [
        'bom.json',
        '{"components":[{"name":"a","purl":"pkg:npm/a@1","components":[{"name":"b","purl":"pkg:npm/b@1"}]}]}',
        '1 component nested inside another component',
      ],
      [
        'app.cdx.json',
        '\uFEFF{"components":[{"name":"a","purl":"pkg:npm/a@1","components":[{"name":"b","purl":"pkg:npm/b@1"}]}]}',
        '1 component nested inside another component',
      ],
    ])(
      'fails a clean scan of a %s that the API reads only in part',
      async (name, content, part) => {
        fs.writeFileSync(path.join(workspace, name), content);
        answer(200, scanOf('2.17.1', true));

        const { code, output } = await run(port => ({ ...direct(port), 'INPUT_FILE-PATH': name }));
        expect(output).toContain(`parts of this file: ${part} (fail-on-unchecked)`);
        expect(output).not.toContain('✅ Scan passed');
        expect(code).toBe(1);
      }
    );

    it('decides itself what was not read, whatever the answer says', async () => {
      fs.writeFileSync(path.join(workspace, 'pom.xml'), POM);
      const body = scanOf('2.17.1', true) as { data: { summary: Record<string, unknown> } };
      body.data.summary.unread_parts = ['::error::made up'];
      answer(200, body);

      const { code, output } = await run(direct);
      expect(output).not.toContain('made up');
      expect(code).toBe(0);
    });

    // The API answers 422 for a parent POM without dependencies and for a missing <version>
    it('fails with the reason when the API cannot use the pom.xml', async () => {
      fs.writeFileSync(path.join(workspace, 'pom.xml'), POM);
      answer(422, { success: false, error: 'No packages were found in pom.xml' });

      const { code, output } = await run(direct);
      expect(output).toContain('No packages were found in pom.xml');
      expect(code).toBe(1);
    });

    it('scans an SBOM that file-path names', async () => {
      fs.mkdirSync(path.join(workspace, 'target'));
      fs.writeFileSync(
        path.join(workspace, 'target', 'bom.json'),
        '{"bomFormat":"CycloneDX","components":[]}'
      );
      answer(200, scanOf('2.17.1', true));

      const { code } = await run(port => ({
        ...direct(port),
        'INPUT_FILE-PATH': 'target/bom.json',
      }));

      expect(requests.map(r => r.file_name)).toEqual(['target/bom.json']);
      expect(code).toBe(0);
    });
  });

  it.each([
    ['without an answer', ''],
    ['in the middle of its answer', 'HTTP/1.1 200 Connection established\r\n'],
  ])('fails when the proxy closes the connection %s', async (_name, answer) => {
    server.on('connect', (_req, socket) => socket.end(answer));
    const { code, output } = await run(viaProxy);
    expect(output).toContain('::error::');
    expect(output).toContain('stopped before it finished');
    expect(code).toBe(1);
  });

  it('fails at timeout-seconds when the proxy never answers', async () => {
    server.on('connect', () => undefined);
    const { code, output, ms } = await run(viaProxy);
    expect(output).toContain('Request timed out');
    expect(code).toBe(1);
    expect(ms).toBeLessThan(18000);
  });
});
