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
