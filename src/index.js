#!/usr/bin/env node
/**
 * Offensive360 MCP server (stdio).
 *
 * Tools:
 *   o360_scan_path   — zip a local directory, run a SAST scan, return findings
 *   o360_scan_status — queue position for a running scan
 *
 * Config (env):
 *   O360_URL    Offensive360 instance base URL (default https://sast.offensive360.com)
 *   O360_TOKEN  External scan token (required) — free for public repos:
 *               https://offensive360.com/free-for-open-source/
 */
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import archiver from 'archiver';
import readdirGlob from 'readdir-glob';
import { existsSync, statSync, realpathSync } from 'node:fs';
import path from 'node:path';

const BASE_URL = (process.env.O360_URL || 'https://sast.offensive360.com').replace(/\/+$/, '');
const TOKEN = process.env.O360_TOKEN || '';

const SEV = { 0: 'safe', 1: 'low', 2: 'medium', 3: 'high', 4: 'critical' };
const STATUS = { 0: 'Queued', 1: 'Running', 2: 'Succeeded', 3: 'Failed', 4: 'PartialFailed', 5: 'Skipped' };
const DEFAULT_EXCLUDES = [
  '.git', 'node_modules', 'dist', 'build', 'target', 'vendor',
  '.venv', 'venv', '__pycache__', '.next', '.nuxt', 'coverage', '.idea', '.vscode',
];

function sevName(v) {
  if (typeof v === 'number') return SEV[v] || 'medium';
  const s = String(v || '').toLowerCase();
  return ['safe', 'low', 'medium', 'high', 'critical'].includes(s) ? s : 'medium';
}

// True when the real path of file lies inside root (root is a real path itself).
function isInside(root, file) {
  try {
    const rel = path.relative(root, realpathSync(file));
    return rel !== '' && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
  } catch {
    return false;
  }
}

async function zipDirectory(dir, extraExcludes = []) {
  const ignore = [...DEFAULT_EXCLUDES, ...extraExcludes].flatMap((d) => [`${d}/**`, `**/${d}/**`]);
  const archive = archiver('zip', { zlib: { level: 6 } });
  const chunks = [];
  archive.on('data', (c) => chunks.push(c));
  // Symbolic links are not followed and not packed. Only regular files and directories whose real
  // path lies inside the scanned directory go into the archive. The walk starts at the directory as
  // it was given; root is the reference for that check.
  const root = realpathSync(dir);
  const done = new Promise((resolve, reject) => {
    archive.on('end', resolve);
    archive.on('error', reject);
    const walk = readdirGlob(dir, { pattern: '**/*', ignore, dot: true, stat: true });
    walk.on('match', (m) => {
      if ((m.stat.isFile() || m.stat.isDirectory()) && isInside(root, m.absolute)) {
        archive.file(m.absolute, { name: m.relative, stats: m.stat });
      }
    });
    walk.on('error', reject);
    walk.on('end', () => archive.finalize());
  });
  await done;
  return Buffer.concat(chunks);
}

function requireToken() {
  if (!TOKEN) {
    throw new Error(
      'O360_TOKEN is not set. Create an External scan token in Offensive360 (Settings → Tokens), ' +
      'or request a free open-source token at https://offensive360.com/free-for-open-source/'
    );
  }
}

function formatFindings(data, maxDetails = 50) {
  const vulns = data.vulnerabilities || [];
  const counts = { critical: 0, high: 0, medium: 0, low: 0, safe: 0 };
  for (const v of vulns) counts[sevName(v.riskLevel)] += 1;
  const total = counts.critical + counts.high + counts.medium + counts.low;

  const lines = [];
  lines.push(`Scan status: ${STATUS[data.status] ?? data.status} | project id: ${data.projectId || 'n/a'}`);
  lines.push(`Findings: ${total} total — critical ${counts.critical}, high ${counts.high}, medium ${counts.medium}, low ${counts.low}`);

  const order = { critical: 0, high: 1, medium: 2, low: 3, safe: 4 };
  const sorted = [...vulns].sort((a, b) => order[sevName(a.riskLevel)] - order[sevName(b.riskLevel)]);
  for (const v of sorted.slice(0, maxDetails)) {
    lines.push('');
    lines.push(`[${sevName(v.riskLevel).toUpperCase()}] ${v.type || 'Finding'} — ${v.filePath || v.fileName || '?'}:${v.lineNumber || '?'}`);
    if (v.title) lines.push(`  ${v.title}`);
    if (v.codeSnippet) lines.push(`  code: ${String(v.codeSnippet).trim().slice(0, 160)}`);
    if (v.recommendation) lines.push(`  fix: ${String(v.recommendation).trim().slice(0, 280)}`);
    if (v.references) lines.push(`  ref: ${String(v.references).split(/\s+/)[0]}`);
  }
  if (sorted.length > maxDetails) {
    lines.push('');
    lines.push(`(${sorted.length - maxDetails} more findings — see the Offensive360 dashboard for the full list)`);
  }

  const deps = data.dependencyVulnerabilities || [];
  if (deps.length) {
    lines.push('');
    lines.push(`Dependency findings: ${deps.length} vulnerable dependency file(s)`);
    for (const d of deps.slice(0, 10)) {
      const names = (d.vulnerabilities || []).map((i) => i.name).filter(Boolean).slice(0, 5).join(', ');
      lines.push(`  ${d.fileName || d.filePath}: ${names}`);
    }
  }
  return lines.join('\n');
}

const server = new McpServer({ name: 'offensive360', version: '1.0.4' });

server.tool(
  'o360_scan_path',
  'Run an Offensive360 SAST scan on a local directory (taint and data-flow analysis for the supported languages). ' +
  'Uploads the directory as a zip, waits for the scan, and returns the findings with file/line, ' +
  'severity, and remediation guidance. Typical duration: 1–5 minutes.',
  {
    path: z.string().describe('Absolute path of the directory to scan'),
    project_name: z.string().optional().describe('Project name in the Offensive360 dashboard (default: directory name)'),
    exclude: z.array(z.string()).optional().describe('Extra directory names to exclude from the upload'),
    timeout_seconds: z.number().int().min(30).max(5400).optional().describe('Max seconds to wait (default 900)'),
  },
  async ({ path: dir, project_name, exclude, timeout_seconds }) => {
    requireToken();
    if (!existsSync(dir) || !statSync(dir).isDirectory()) {
      throw new Error(`Not a directory: ${dir}`);
    }
    const zipBuf = await zipDirectory(dir, exclude || []);
    if (zipBuf.length < 50) throw new Error('Nothing to scan — the directory is empty after exclusions.');
    if (zipBuf.length > 500 * 1024 * 1024) throw new Error('Archive exceeds 500 MB — scan a subdirectory instead.');

    const name = project_name || path.basename(path.resolve(dir));
    const form = new FormData();
    form.append('FileSource', new Blob([zipBuf], { type: 'application/zip' }), 'source.zip');
    form.append('Name', name);
    form.append('ExternalScanSourceType', '8');
    form.append('PipelineUrl', 'mcp://offensive360');

    let res;
    try {
      res = await fetch(`${BASE_URL}/app/api/ExternalScan`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN}` },
        body: form,
        signal: AbortSignal.timeout((timeout_seconds || 900) * 1000),
      });
    } catch (e) {
      if (e.name === 'TimeoutError') {
        throw new Error(
          `Timed out after ${timeout_seconds || 900}s waiting for the scan. It usually keeps running server-side — ` +
          `check o360_scan_status with project_name "${name}", or view results in the dashboard at ${BASE_URL}.`
        );
      }
      throw e;
    }

    if (res.status === 401 || res.status === 403) {
      throw new Error(`Authentication failed (HTTP ${res.status}) — the O360_TOKEN is invalid, expired, or revoked.`);
    }
    if (res.status === 409) {
      throw new Error(`A scan for project "${name}" is already in progress — wait for it to finish (o360_scan_status) and retry.`);
    }
    if (res.status === 502 || res.status === 504 || res.status === 524) {
      throw new Error(
        `Gateway timeout (HTTP ${res.status}): the proxy in front of the instance closed the connection but the scan ` +
        `usually keeps running server-side. Findings will appear in the dashboard at ${BASE_URL}. For large codebases scan a subdirectory.`
      );
    }
    if (!res.ok) {
      const body = (await res.text().catch(() => '')).slice(0, 300);
      throw new Error(`Scan failed with HTTP ${res.status}. ${body}`);
    }

    const data = await res.json();
    return { content: [{ type: 'text', text: formatFindings(data) }] };
  }
);

server.tool(
  'o360_scan_status',
  'Check the queue position of an Offensive360 scan started with o360_scan_path. ' +
  'Returns 0 when the scan is actively processing, a positive number for its queue position, ' +
  'and -1 when no scan is queued or running under that name (finished or unknown).',
  {
    project_name: z.string().describe('The project name used when the scan was started'),
  },
  async ({ project_name }) => {
    requireToken();
    const res = await fetch(
      `${BASE_URL}/app/api/ExternalScan/scanQueuePosition?projectName=${encodeURIComponent(project_name)}`,
      { headers: { Authorization: `Bearer ${TOKEN}` }, signal: AbortSignal.timeout(30000) }
    );
    if (!res.ok) throw new Error(`Status check failed with HTTP ${res.status}`);
    const pos = Number(await res.text());
    let text;
    if (pos === 0) text = `Project "${project_name}" is being scanned right now.`;
    else if (pos > 0) text = `Project "${project_name}" is queued at position ${pos}.`;
    else text = `No queued or running scan for "${project_name}" — it either finished (results in the dashboard at ${BASE_URL}) or was never started.`;
    return { content: [{ type: 'text', text }] };
  }
);

const transport = new StdioServerTransport();
await server.connect(transport);
