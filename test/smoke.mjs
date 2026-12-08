// Start-up test: starts the server over stdio, runs the MCP handshake and checks that both tools are listed
// and that the version the server reports is the version of package.json. No network and no token needed.
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const child = spawn(process.execPath, [new URL('../src/index.js', import.meta.url).pathname], { stdio: ['pipe', 'pipe', 'pipe'] });
let out = '';
let err = '';
child.stdout.on('data', (d) => { out += d; });
child.stderr.on('data', (d) => { err += d; });
const send = (message) => child.stdin.write(JSON.stringify(message) + '\n');

send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'smoke-test', version: '0' } } });
setTimeout(() => {
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
}, 800);

setTimeout(() => {
  child.kill();
  const messages = out.split('\n').filter(Boolean).map((line) => { try { return JSON.parse(line); } catch { return null; } }).filter(Boolean);
  const info = messages.find((m) => m.id === 1)?.result?.serverInfo;
  const tools = (messages.find((m) => m.id === 2)?.result?.tools || []).map((t) => t.name).sort();
  const problems = [];
  if (!info) problems.push('no answer to initialize');
  else if (info.version !== pkg.version) problems.push(`server reports version ${info.version}, package.json says ${pkg.version}`);
  if (tools.join(',') !== 'o360_scan_path,o360_scan_status') problems.push(`tools listed: ${tools.join(', ') || 'none'}`);
  if (problems.length) {
    console.error('start-up test failed: ' + problems.join('; '));
    if (err.trim()) console.error(err.trim().slice(0, 500));
    process.exit(1);
  }
  console.log(`start-up test passed: ${info.name} ${info.version}, tools ${tools.join(', ')}`);
}, 3500);
