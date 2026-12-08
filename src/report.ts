/**
 * `--report <agent_id> [--no-open]`
 *
 * Writes one self-contained HTML page (no script, no external request) that shows an agent's
 * chain, the result of its verification and the hash of its latest event, then opens it.
 * It only uses the existing bridge commands `verify` and `search`.
 */

import { spawn } from 'child_process';
import { chmodSync, mkdirSync, writeFileSync } from 'fs';
import { homedir } from 'os';
import { join } from 'path';
import { callBridge } from './python-env.js';

const AGENT_ID_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const MAX_EVENTS = 1000;
const PAYLOAD_DISPLAY_LIMIT = 4000;

interface ReportOptions {
  bridge: string;
  version: string;
}

interface ReportEvent {
  position: number;
  timestamp: number;
  event_type: string | null;
  event_hash: string;
  payload: unknown;
}

/** The one escape function: every dynamic string goes through it before insertion. */
export function esc(value: unknown): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function utc(seconds: number): string {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds)) return 'unknown time';
  const d = new Date(seconds * 1000);
  if (Number.isNaN(d.getTime())) return 'unknown time';
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

function stamp(date: Date): string {
  return date.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
}

function payloadText(payload: unknown): { text: string; note: string } {
  let text: string;
  try {
    text = JSON.stringify(payload, null, 2) ?? 'null';
  } catch {
    text = '(payload could not be displayed)';
  }
  if (text.length <= PAYLOAD_DISPLAY_LIMIT) return { text, note: '' };
  let cut = PAYLOAD_DISPLAY_LIMIT;
  const last = text.charCodeAt(cut - 1);
  if (last >= 0xd800 && last <= 0xdbff) cut -= 1; // do not split a surrogate pair
  return {
    text: text.slice(0, cut),
    note: `truncated, ${text.length - cut} more characters, see the export`,
  };
}

const CSS = `
:root{--bg:#f4f7f6;--card:#fff;--ink:#14201b;--muted:#566860;--line:#d5dfdb;--accent:#00e09a;
--accent-ink:#00694a;--ok-bg:#e3fbf1;--ok-line:#00c785;--bad:#c92f2f;--bad-bg:#fdecec;--bad-line:#e25555;
--code:#eef3f1;--shadow:0 1px 2px rgba(0,0,0,.06),0 6px 18px rgba(0,0,0,.05)}
@media (prefers-color-scheme:dark){:root{--bg:#0c1411;--card:#131e19;--ink:#e5efea;--muted:#93a69d;
--line:#25352e;--accent-ink:#00e09a;--ok-bg:#0e2a20;--ok-line:#00a870;--bad:#ff7b7b;--bad-bg:#2d1414;
--bad-line:#b84040;--code:#0d1713;--shadow:none}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,
"Helvetica Neue",Arial,sans-serif}
main{max-width:820px;margin:0 auto;padding:28px 16px 48px}
h1{font-size:1.6rem;line-height:1.25;margin:0 0 6px;overflow-wrap:anywhere}
h2{font-size:1.05rem;margin:0 0 8px}
.sub{margin:0 0 18px;color:var(--muted);font-size:.95rem}
.facts{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;margin:0 0 22px;font-size:.92rem}
.facts dt{color:var(--muted)}
.facts dd{margin:0;overflow-wrap:anywhere}
code,pre,.hash{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
code{background:var(--code);border-radius:6px;padding:1px 6px;font-size:.84rem;overflow-wrap:anywhere;
word-break:break-all;user-select:all}
.badge{border:1px solid var(--ok-line);background:var(--ok-bg);border-radius:14px;padding:16px 18px;margin:0 0 26px}
.badge.bad{border-color:var(--bad-line);background:var(--bad-bg)}
.badge .big{font-size:1.2rem;font-weight:700;color:var(--accent-ink);margin:0}
.badge.bad .big{color:var(--bad)}
.badge .small{margin:4px 0 0;color:var(--muted);font-size:.88rem}
.note{margin:0 0 14px;color:var(--muted);font-size:.9rem}
ol.rail{list-style:none;margin:0 0 28px;padding:0 0 0 22px;border-left:3px solid var(--line)}
ol.rail li{position:relative;margin:0 0 14px;padding:14px 16px;background:var(--card);border:1px solid var(--line);
border-radius:12px;box-shadow:var(--shadow)}
ol.rail li::before{content:"";position:absolute;left:-31px;top:20px;width:13px;height:13px;border-radius:50%;
background:var(--accent);border:3px solid var(--bg)}
ol.rail li.bad{border-color:var(--bad-line);background:var(--bad-bg)}
ol.rail li.bad::before{background:var(--bad)}
.head{display:flex;flex-wrap:wrap;gap:4px 12px;align-items:baseline;margin:0 0 6px}
.pos{font-weight:700}
.type{color:var(--accent-ink);font-weight:600;overflow-wrap:anywhere}
.when{color:var(--muted);font-size:.85rem}
.hashline{margin:0 0 8px;font-size:.85rem;color:var(--muted)}
pre{margin:0;padding:10px 12px;background:var(--code);border-radius:8px;font-size:.82rem;line-height:1.45;
white-space:pre-wrap;overflow-wrap:anywhere}
.trunc{margin:6px 0 0;color:var(--muted);font-size:.82rem;font-style:italic}
.box{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:0 0 18px}
.box.tip{border-color:var(--ok-line)}
.box ul{margin:6px 0 0;padding-left:20px}
.box li{margin:3px 0}
footer{margin-top:26px;color:var(--muted);font-size:.82rem}
@media print{body{background:#fff;color:#000}ol.rail li,.box,.badge{box-shadow:none;break-inside:avoid}
code{user-select:auto}main{padding:0}}
`;

function card(ev: ReportEvent, bad: boolean): string {
  const p = payloadText(ev.payload);
  const type = ev.event_type ? esc(ev.event_type) : 'event';
  return `<li${bad ? ' class="bad"' : ''}>
<div class="head"><span class="pos">#${esc(ev.position)}</span><span class="type">${type}</span>` +
    `<span class="when">${esc(utc(ev.timestamp))} (Unix ${esc(ev.timestamp)})</span></div>
<p class="hashline">hash <strong class="hash">${esc(String(ev.event_hash).slice(0, 12))}</strong> ` +
    `<code>${esc(ev.event_hash)}</code></p>
<pre>${esc(p.text)}</pre>${p.note ? `\n<p class="trunc">${esc(p.note)}</p>` : ''}
</li>`;
}

export function buildHtml(args: {
  agentId: string;
  cryptoId: string;
  algorithm: string;
  events: ReportEvent[]; // oldest first
  total: number;
  valid: boolean;
  checked: number;
  failurePosition: number | null;
  failureReason: string;
  version: string;
  generatedAt: Date;
}): string {
  const a = args;
  const tip = a.events.length ? a.events[a.events.length - 1].event_hash : '';
  const failShown = !a.valid && a.failurePosition !== null;
  const posText = a.failurePosition === null ? 'unknown' : String(a.failurePosition);

  const badge = a.valid
    ? `<section class="badge" role="status"><p class="big">Chain valid: ${esc(a.checked)} events checked</p>
<p class="small">Verified when this page was generated, with the agent's public keys</p></section>`
    : `<section class="badge bad" role="alert"><p class="big">Chain INVALID: first failure at position ` +
      `${esc(posText)}: ${esc(a.failureReason)}</p>
<p class="small">Verified when this page was generated, with the agent's public keys</p></section>`;

  const partial = a.total > a.events.length
    ? `<p class="note">Showing the latest ${esc(a.events.length)} of ${esc(a.total)} events.</p>` : '';
  const cards = a.events.map((ev) => card(ev, failShown && ev.position === a.failurePosition)).join('\n');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Event log of ${esc(a.agentId)}</title>
<style>${CSS}</style>
</head>
<body>
<main>
<h1>Event log of ${esc(a.agentId)}</h1>
<p class="sub">A signed, hash-chained record kept on this machine.</p>
<dl class="facts">
<dt>Agent</dt><dd>${esc(a.agentId)}</dd>
<dt>Cryptographic id</dt><dd><code>${esc(a.cryptoId)}</code></dd>
<dt>Algorithm</dt><dd>${esc(a.algorithm)}</dd>
<dt>Events</dt><dd>${esc(a.total)}</dd>
</dl>
${badge}
<h2>The chain, oldest first</h2>
${partial}
<ol class="rail">
${cards}
</ol>
<section class="box tip">
<h2>Latest event hash</h2>
<p><code>${esc(tip)}</code></p>
<p>Publish this hash somewhere you do not control to fix a date and to expose any later cut of the chain.</p>
</section>
<section class="box">
<h2>What this page does and does not prove</h2>
<p>A valid chain shows that no event was changed, and that none was inserted or removed from the middle.</p>
<p>It does <strong>not</strong> prove:</p>
<ul>
<li>the time: it is this machine's clock, and this edition has no third-party timestamp;</li>
<li>who holds the keys;</li>
<li>that the latest events are all present: deleting the most recent events cannot be detected from the chain alone;</li>
<li>that the recorded actions really happened.</li>
</ul>
</section>
<footer>Generated by @piqrypt/mcp-server ${esc(a.version)} at ${esc(utc(Math.floor(a.generatedAt.getTime() / 1000)))}. ` +
    `This page is a view; export the chain with piqrypt_export_audit to hand it to someone else.</footer>
</main>
</body>
</html>
`;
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

/** Returns the process exit code. */
export async function runReport(argv: string[], opts: ReportOptions): Promise<number> {
  const noOpen = argv.includes('--no-open');
  const positional = argv.filter((a) => a !== '--no-open');
  const agentId = positional[0];
  if (agentId === undefined || agentId.startsWith('--')) {
    console.error('Usage: piqrypt-mcp-server --report <agent_id> [--no-open]');
    return 1;
  }
  if (!AGENT_ID_RE.test(agentId)) {
    console.error('Invalid agent_id: use 1 to 64 characters among letters, digits, "_", "." and "-".');
    return 1;
  }

  let verdict: any;
  let found: any;
  try {
    verdict = await callBridge(opts.bridge, 'verify', { agent_id: agentId });
    found = await callBridge(opts.bridge, 'search', { agent_id: agentId, limit: MAX_EVENTS, full: false });
  } catch (error: any) {
    console.error(`Cannot build the report for "${agentId}": ${error.message}`);
    return 1;
  }

  const listed: ReportEvent[] = Array.isArray(found?.events) ? found.events : [];
  const events = listed.slice().reverse(); // the bridge answers newest first
  const total = Number.isInteger(found?.total_matches) ? found.total_matches : events.length;

  const valid = verdict?.valid === true;
  let failurePosition: number | null = null;
  let failureReason = 'verification failed';
  if (!valid) {
    const ff = verdict?.first_failure;
    if (ff && Number.isInteger(ff.index)) failurePosition = ff.index + 1; // the bridge counts from 0
    if (ff && ff.reason) failureReason = String(ff.reason);
    else if (verdict?.reason) failureReason = String(verdict.reason);
  }

  const generatedAt = new Date();
  const html = buildHtml({
    agentId,
    cryptoId: String(verdict?.cryptographic_agent_id ?? ''),
    algorithm: 'AISS-2.1 Ed25519 + ML-DSA-65',
    events,
    total,
    valid,
    checked: Number.isInteger(verdict?.events_checked) ? verdict.events_checked : events.length,
    failurePosition,
    failureReason,
    version: opts.version,
    generatedAt,
  });

  const dir = join(homedir(), '.aiss', 'reports');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try { chmodSync(dir, 0o700); } catch { /* the platform may not honour modes */ }
  const safe = agentId.replace(/[^A-Za-z0-9_-]/g, '_');
  let path = '';
  for (let attempt = 0; attempt < 100; attempt++) {
    const suffix = attempt === 0 ? '' : `-${attempt}`;
    const candidate = join(dir, `report-${safe}-${stamp(generatedAt)}${suffix}.html`);
    try {
      writeFileSync(candidate, html, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
      path = candidate;
      break;
    } catch (error: any) {
      if (error?.code !== 'EEXIST') {
        console.error(`Cannot write the report: ${error.message}`);
        return 1;
      }
    }
  }
  if (!path) {
    console.error('Cannot write the report: could not create a new file.');
    return 1;
  }

  console.log(path);
  if (!noOpen) {
    const opened = await openFile(path);
    if (!opened) console.error(`Could not open a browser; open this file: ${path}`);
  }
  return 0;
}
