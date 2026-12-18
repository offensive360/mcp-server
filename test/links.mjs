// Link test: a scan of a folder must not upload symbolic links or anything they point to.
// Builds a temporary folder with two normal files, a link to a file outside the folder, a link to a
// directory outside the folder and a link to a file inside the folder. Starts the server over stdio with
// O360_URL set to a local listener, runs o360_scan_path and inspects the archive the server would upload.
// No network beyond 127.0.0.1 and no real token needed.
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateRawSync } from 'node:zlib';

const OUTSIDE_FILE_TEXT = 'OUTSIDE-FILE-TEXT-5f1c2a';
const OUTSIDE_DIR_TEXT = 'OUTSIDE-DIR-TEXT-9d3e7b';

const base = mkdtempSync(path.join(tmpdir(), 'o360-links-'));
const project = path.join(base, 'project');
const outside = path.join(base, 'outside');
mkdirSync(path.join(project, 'src'), { recursive: true });
mkdirSync(path.join(outside, 'private-dir'), { recursive: true });
writeFileSync(path.join(project, 'app.js'), "console.log('inside the project');\n");
writeFileSync(path.join(project, 'src', 'util.js'), 'export const one = 1;\n');
writeFileSync(path.join(outside, 'private.txt'), OUTSIDE_FILE_TEXT + '\n');
writeFileSync(path.join(outside, 'private-dir', 'key.txt'), OUTSIDE_DIR_TEXT + '\n');
symlinkSync(path.join(outside, 'private.txt'), path.join(project, 'link-to-file.txt'));
symlinkSync(path.join(outside, 'private-dir'), path.join(project, 'link-to-dir'), 'dir');
symlinkSync('app.js', path.join(project, 'link-inside.js'));

// Entries of a zip archive: name, content and whether the entry is stored as a symbolic link.
function readZip(buf) {
  const eocd = buf.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (eocd < 0) throw new Error('not a zip archive');
  const count = buf.readUInt16LE(eocd + 10);
  let pos = buf.readUInt32LE(eocd + 16);
  const entries = [];
  for (let i = 0; i < count; i += 1) {
    if (buf.readUInt32LE(pos) !== 0x02014b50) throw new Error('bad central directory');
    const method = buf.readUInt16LE(pos + 10);
    const compressedSize = buf.readUInt32LE(pos + 20);
    const nameLength = buf.readUInt16LE(pos + 28);
    const extraLength = buf.readUInt16LE(pos + 30);
    const commentLength = buf.readUInt16LE(pos + 32);
    const unixMode = buf.readUInt32LE(pos + 38) >>> 16;
    const localHeader = buf.readUInt32LE(pos + 42);
    const name = buf.subarray(pos + 46, pos + 46 + nameLength).toString('utf8');
    const dataStart = localHeader + 30 + buf.readUInt16LE(localHeader + 26) + buf.readUInt16LE(localHeader + 28);
    const raw = buf.subarray(dataStart, dataStart + compressedSize);
    const content = method === 8 ? inflateRawSync(raw) : Buffer.from(raw);
    entries.push({ name, content: content.toString('utf8'), isLink: (unixMode & 0o170000) === 0o120000 });
    pos += 46 + nameLength + extraLength + commentLength;
  }
  return entries;
}

// The file part of a multipart/form-data body.
function filePart(body, contentType) {
  const boundary = Buffer.from('--' + /boundary=([^;]+)/.exec(contentType)[1].replace(/^"|"$/g, ''));
  let from = body.indexOf(boundary);
  while (from >= 0) {
    const next = body.indexOf(boundary, from + boundary.length);
    if (next < 0) break;
    const part = body.subarray(from + boundary.length, next);
    const headerEnd = part.indexOf('\r\n\r\n');
    if (headerEnd >= 0 && part.subarray(0, headerEnd).toString('latin1').includes('name="FileSource"')) {
      return part.subarray(headerEnd + 4, part.length - 2);
    }
    from = next;
  }
  return null;
}

let uploaded = null;
const listener = createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    uploaded = filePart(Buffer.concat(chunks), req.headers['content-type'] || '');
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ status: 2, projectId: 'link-test', vulnerabilities: [] }));
  });
});
await new Promise((resolve) => listener.listen(0, '127.0.0.1', resolve));

const child = spawn(process.execPath, [fileURLToPath(new URL('../src/index.js', import.meta.url))], {
  stdio: ['pipe', 'pipe', 'pipe'],
  env: { ...process.env, O360_URL: `http://127.0.0.1:${listener.address().port}`, O360_TOKEN: 'link-test' },
});
let out = '';
let err = '';
child.stdout.on('data', (d) => { out += d; });
child.stderr.on('data', (d) => { err += d; });
const send = (message) => child.stdin.write(JSON.stringify(message) + '\n');
const answer = (id, timeoutMs) => new Promise((resolve, reject) => {
  const started = Date.now();
  const timer = setInterval(() => {
    const found = out.split('\n').filter(Boolean).map((line) => { try { return JSON.parse(line); } catch { return null; } }).find((m) => m && m.id === id);
    if (found) { clearInterval(timer); resolve(found); }
    else if (Date.now() - started > timeoutMs) { clearInterval(timer); reject(new Error(`no answer to request ${id}`)); }
  }, 50);
});

const problems = [];
try {
  send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'link-test', version: '0' } } });
  await answer(1, 5000);
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  send({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'o360_scan_path', arguments: { path: project } } });
  const result = (await answer(2, 20000)).result;
  if (!result || result.isError) problems.push('the scan tool reported an error: ' + JSON.stringify(result?.content || result).slice(0, 300));

  if (!uploaded) {
    problems.push('no archive was uploaded');
  } else {
    const entries = readZip(uploaded);
    const names = entries.map((e) => e.name);
    for (const expected of ['app.js', 'src/util.js']) {
      if (!names.includes(expected)) problems.push(`normal file ${expected} is missing from the archive`);
    }
    for (const e of entries) {
      if (e.isLink) problems.push(`entry ${e.name} is stored as a symbolic link`);
      if (/^link-/.test(e.name)) problems.push(`the archive has an entry for a link: ${e.name}`);
      if (e.content.includes(OUTSIDE_FILE_TEXT) || e.content.includes(OUTSIDE_DIR_TEXT)) problems.push(`entry ${e.name} holds text of a file outside the folder`);
      if (e.content.includes('private')) problems.push(`entry ${e.name} names a path outside the folder`);
    }
    if (uploaded.includes(OUTSIDE_FILE_TEXT) || uploaded.includes(OUTSIDE_DIR_TEXT)) problems.push('the archive holds text of a file outside the folder');
    if (!problems.length) console.log(`link test passed: archive entries ${names.join(', ')}`);
  }
} catch (e) {
  problems.push(e.message);
} finally {
  child.kill();
  listener.close();
  rmSync(base, { recursive: true, force: true });
}

if (problems.length) {
  console.error('link test failed: ' + problems.join('; '));
  if (err.trim()) console.error(err.trim().slice(0, 500));
  process.exit(1);
}
