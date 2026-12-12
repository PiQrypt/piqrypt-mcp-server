/**
 * `--report <agent_id> [--no-open]` and `--report --all [--no-open]`
 *
 * Writes self-contained HTML pages (one inline script and one inline stylesheet, both fixed and
 * pinned by hash in the page's Content-Security-Policy, no external request) that show an agent's
 * chain, the result of its verification and the hash of its latest event, then opens one page.
 * It only uses the bridge commands `verify`, `search` and `agents`; the pages are built by
 * report-html.ts from the rows shaped by report-data.ts.
 */

import { spawn } from 'child_process';
import { chmodSync, mkdirSync, unlinkSync, writeFileSync } from 'fs';
import { homedir } from 'os';
import { basename, join } from 'path';
import { callBridge } from './python-env.js';
import {
  ALL_MAX_EVENTS, PAGE_DATA_CAP_BYTES, cutCodePoints, SINGLE_MAX_EVENTS, TOTAL_DATA_CAP_BYTES,
  listAgents, readChain, readVerdict, type ChainRead, type Verdict,
} from './report-data.js';
import { buildAgentPage, buildIndexPage, esc, visible, type IndexAgent } from './report-html.js';

export { esc };

const AGENT_ID_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const MAX_AGENT_PAGES = 50;
const MIN_PAGE_BUDGET = 64 * 1024;
const ALGORITHM = 'AISS-2.1 Ed25519 + ML-DSA-65';

interface ReportOptions {
  bridge: string;
  version: string;
}

function stamp(date: Date): string {
  return date.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
}

/** Open a file with the operating system handler. Argument array, no shell. */
function openFile(path: string): Promise<boolean> {
  return new Promise((resolve) => {
    let command: string;
    if (process.platform === 'win32') command = 'explorer.exe';
    else if (process.platform === 'darwin') command = 'open';
    else command = 'xdg-open';
    try {
      const child = spawn(command, [path], { detached: true, stdio: 'ignore', windowsHide: true });
      child.once('error', () => resolve(false));
      child.once('spawn', () => { child.unref(); resolve(true); });
    } catch {
      resolve(false);
    }
  });
}

/** Creates (reserves) a new file with an unused name: report-<safe label>-<stamp>[-n].html. */
function reserve(dir: string, label: string, generatedAt: Date, taken: Set<string>): string {
  const safe = label.replace(/[^A-Za-z0-9_-]/g, '_');
  for (let attempt = 0; attempt < 100; attempt++) {
    const suffix = attempt === 0 ? '' : '-' + attempt;
    const candidate = join(dir, 'report-' + safe + '-' + stamp(generatedAt) + suffix + '.html');
    if (taken.has(candidate)) continue;
    try {
      writeFileSync(candidate, '', { encoding: 'utf8', mode: 0o600, flag: 'wx' });
      taken.add(candidate);
      return candidate;
    } catch (error: any) {
      if (error?.code !== 'EEXIST') throw error;
    }
  }
  throw new Error('could not create a new file');
}

function reportDir(): string {
  const dir = join(homedir(), '.aiss', 'reports');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try { chmodSync(dir, 0o700); } catch { /* the platform may not honour modes */ }
  return dir;
}

function write(path: string, html: string): void {
  writeFileSync(path, html, { encoding: 'utf8', mode: 0o600, flag: 'w' });
}

async function finish(path: string, noOpen: boolean): Promise<number> {
  console.log(path);
  if (!noOpen) {
    const opened = await openFile(path);
    if (!opened) console.error('Could not open a browser; open this file: ' + path);
  }
  return 0;
}

async function runSingle(agentId: string, noOpen: boolean, opts: ReportOptions): Promise<number> {
  const generatedAt = new Date();
  let verdictAnswer: any;
  let read: ChainRead;
  try {
    verdictAnswer = await callBridge(opts.bridge, 'verify', { agent_id: agentId });
    read = await readChain((c, p) => callBridge(opts.bridge, c, p), agentId, {
      maxEvents: SINGLE_MAX_EVENTS,
      byteCap: PAGE_DATA_CAP_BYTES,
      nowSeconds: Math.ceil(generatedAt.getTime() / 1000),
    });
  } catch (error: any) {
    console.error('Cannot build the report for "' + agentId + '": ' + error.message);
    return 1;
  }
  const verdict: Verdict = readVerdict(verdictAnswer);
  const html = buildAgentPage({
    label: agentId,
    cryptoId: String(verdictAnswer?.cryptographic_agent_id ?? ''),
    algorithm: ALGORITHM,
    verdict,
    read,
    mode: 'single',
    generatedAt,
    version: opts.version,
    pages: {},
    own: null,
  });
  let path = '';
  try {
    const dir = reportDir();
    path = reserve(dir, agentId, generatedAt, new Set());
    write(path, html);
  } catch (error: any) {
    console.error('Cannot write the report: ' + error.message);
    return 1;
  }
  return finish(path, noOpen);
}

async function runAll(noOpen: boolean, opts: ReportOptions): Promise<number> {
  const generatedAt = new Date();
  const call = (c: string, p: unknown) => callBridge(opts.bridge, c, p);
  let listing;
  try {
    listing = await listAgents(call);
  } catch (error: any) {
    console.error('Cannot list the agents: ' + error.message);
    return 1;
  }
  if (listing.agents.length === 0) {
    console.error('No agents found in this store.');
    return 1;
  }
  const valid = listing.agents.filter((a) => AGENT_ID_RE.test(a.label));
  const skipped = listing.agents.filter((a) => !AGENT_ID_RE.test(a.label)).map((a) => visible(cutCodePoints(a.label, 64).text));
  valid.sort((a, b) => (b.last ?? -1) - (a.last ?? -1) || (a.label < b.label ? -1 : a.label > b.label ? 1 : 0));
  // One entry per label: the one with the latest activity (the first when equal).
  const seen = new Set<string>();
  const unique = valid.filter((x) => (seen.has(x.label) ? false : (seen.add(x.label), true)));
  const duplicates = valid.length - unique.length;
  const chosen = unique.slice(0, MAX_AGENT_PAGES);
  const notes: string[] = [];
  if (duplicates > 0) {
    notes.push(duplicates + ' agent folders with an already listed name were skipped.');
  }
  if (unique.length > chosen.length) {
    notes.push('Only the ' + MAX_AGENT_PAGES + ' agents with the most recent activity have a page; ' +
      (unique.length - chosen.length) + ' more were left out.');
  }

  // 1. Read every agent first. Only agents that were read get a page.
  interface Done { a: (typeof chosen)[number]; verdictAnswer: any; read: ChainRead; verdict: Verdict }
  const done: Done[] = [];
  const unread = new Map<string, { events: number; last: number | null }>();
  const overLimit: string[] = [];
  let used = 0;
  let n = 0;
  for (const a of chosen) {
    n += 1;
    const room = Math.min(PAGE_DATA_CAP_BYTES, TOTAL_DATA_CAP_BYTES - used);
    if (room < MIN_PAGE_BUDGET) {
      overLimit.push(a.label);
      unread.set(a.label, { events: a.events, last: a.last });
      continue;
    }
    console.error('[' + n + '/' + chosen.length + '] ' + a.label);
    try {
      const verdictAnswer: any = await call('verify', { agent_id: a.label });
      const read = await readChain(call, a.label, {
        maxEvents: ALL_MAX_EVENTS, byteCap: room, nowSeconds: Math.ceil(Date.now() / 1000),
      });
      used += read.bytes;
      done.push({ a, verdictAnswer, read, verdict: readVerdict(verdictAnswer) });
    } catch (error: any) {
      notes.push('The events of ' + a.label + ' could not be read: ' + visible(error?.message ?? 'error'));
      unread.set(a.label, { events: a.events, last: a.last });
    }
  }
  if (overLimit.length) {
    notes.push('The total data limit of ' + (TOTAL_DATA_CAP_BYTES / 1048576) + ' MiB was reached: ' +
      overLimit.length + ' agents have no page (' + overLimit.slice(0, 10).join(', ') +
      (overLimit.length > 10 ? ', ...' : '') + ').');
  }

  // 2. Reserve names for the pages that will exist, and only for them; write everything last.
  const created: string[] = [];
  const taken = new Set<string>();
  try {
    const dir = reportDir();
    const indexPath = reserve(dir, 'index', generatedAt, taken);
    created.push(indexPath);
    const files = new Map<string, string>();
    for (const d of done) {
      const p = reserve(dir, d.a.label, generatedAt, taken);
      created.push(p);
      files.set(d.a.label, p);
    }
    const pages = Object.fromEntries(Array.from(files, ([label, p]) => [label, basename(p)]));
    const indexAgents: IndexAgent[] = [];
    for (const a of chosen) {
      const d = done.find((x) => x.a === a);
      if (!d) {
        const u = unread.get(a.label) as { events: number; last: number | null };
        indexAgents.push({ label: a.label, file: null, events: u.events, last: u.last, state: 'none', checked: 0,
          rows: [] });
        continue;
      }
      const file = basename(files.get(a.label) as string);
      write(files.get(a.label) as string, buildAgentPage({
        label: a.label,
        cryptoId: String(d.verdictAnswer?.cryptographic_agent_id ?? a.cryptoId),
        algorithm: ALGORITHM,
        verdict: d.verdict,
        read: d.read,
        mode: 'all',
        generatedAt,
        version: opts.version,
        pages,
        own: file,
      }));
      indexAgents.push({ label: a.label, file, events: d.read.total ?? a.events, last: a.last,
        state: d.verdict.state, checked: d.verdict.checked, rows: d.read.rows });
    }
    write(indexPath, buildIndexPage({
      generatedAt, version: opts.version, agents: indexAgents, skipped,
      withoutIdentity: listing.withoutIdentity, notes, pages,
    }));
    return finish(indexPath, noOpen);
  } catch (error: any) {
    for (const p of created) { try { unlinkSync(p); } catch { /* already gone */ } }
    console.error('Cannot write the report: ' + error.message);
    return 1;
  }
}

/** Returns the process exit code. */
export async function runReport(argv: string[], opts: ReportOptions): Promise<number> {
  const noOpen = argv.includes('--no-open');
  const all = argv.includes('--all');
  const positional = argv.filter((a) => a !== '--no-open' && a !== '--all');
  if (all) {
    if (positional.length > 0) {
      console.error('Usage: piqrypt-mcp-server --report --all [--no-open] (do not combine --all with an agent_id)');
      return 1;
    }
    return runAll(noOpen, opts);
  }
  const agentId = positional[0];
  if (agentId === undefined || agentId.startsWith('--')) {
    console.error('Usage: piqrypt-mcp-server --report <agent_id> [--no-open]');
    return 1;
  }
  if (!AGENT_ID_RE.test(agentId)) {
    console.error('Invalid agent_id: use 1 to 64 characters among letters, digits, "_", "." and "-".');
    return 1;
  }
  return runSingle(agentId, noOpen, opts);
}
