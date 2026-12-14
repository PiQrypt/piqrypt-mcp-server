/**
 * Builds a report page: the Content-Security-Policy, the data block, the static stylesheet and
 * script, and a fallback for browsers that do not run scripts.
 *
 * The policy allows exactly one inline script and one inline stylesheet, by SHA-256 hash, and images
 * only as data: URIs (the one embedded logo); nothing else is allowed. The data goes in a
 * non-executable JSON block in which <, >, & and the line separators U+2028 and U+2029 are written as
 * \uXXXX escapes, so no value can close the block.
 */

import { createHash } from 'node:crypto';
import { PAGE_CSS, PAGE_SCRIPT } from './report-page.js';
import { LOGO_DATA_URI } from './report-logo.js';
import { cutCodePoints, type ChainRead, type Row, type Verdict } from './report-data.js';

export const DATA_ID = 'piqrypt-data';

/** The one escape function for text placed in HTML outside the data block. */
export function esc(value: unknown): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Control, format, line and paragraph separators and lone surrogates, as visible escapes. */
export function visible(value: unknown): string {
  return String(value).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/gu,
    (ch) => `\\u{${(ch.codePointAt(0) ?? 0).toString(16).toUpperCase()}}`);
}

/** Like visible(), but line feeds stay: for text that is shown on several lines. */
function visibleKeepingNewlines(value: string): string {
  return value.split('\n').map(visible).join('\n');
}

/**
 * The payload as plain lines, "key: value", for the views built at generation. It gives, character
 * for character, what readable() in PAGE_SCRIPT (report-page.ts) gives for the same row.x: the two
 * functions are written in the same order so that they can be compared side by side. A payload that
 * was cut is no longer JSON: it is then returned as it is. Keys and values are only ever read.
 */
export function readableText(x: string): string {
  const raw = visibleKeepingNewlines(String(x));
  let value: unknown;
  try {
    value = JSON.parse(x);
  } catch {
    return raw;
  }
  const isBox = (v: unknown): v is object => v !== null && typeof v === 'object';
  const emptyText = (v: object) => (Array.isArray(v) ? '[]' : '{}');
  const scalar = (v: unknown): string => {
    if (typeof v === 'string') return v === '' ? '(empty)' : visibleKeepingNewlines(v.split('\r\n').join('\n'));
    return String(v);
  };
  const indent = (text: string) => text.split('\n').map((line) => '  ' + line).join('\n');
  const entry = (label: string, v: unknown, depth: number): string => {
    if (isBox(v)) {
      if (!Object.keys(v).length) return label + ' ' + emptyText(v);
      if (depth >= 6) return label + ' ' + visibleKeepingNewlines(Array.from(JSON.stringify(v)).slice(0, 200).join(''));
      return label + '\n' + indent(block(v, depth + 1));
    }
    return label + ' ' + scalar(v).split('\n').join('\n  ');
  };
  const block = (v: object, depth: number): string => {
    const lines: string[] = [];
    if (Array.isArray(v)) {
      v.forEach((item) => { lines.push(entry('-', item, depth)); });
    } else {
      Object.keys(v).forEach((key) => {
        lines.push(entry(visibleKeepingNewlines(key) + ':', (v as Record<string, unknown>)[key], depth));
      });
    }
    return lines.join('\n');
  };
  try {
    if (!isBox(value)) return scalar(value);
    return Object.keys(value).length ? block(value, 1) : emptyText(value);
  } catch {
    return raw;
  }
}

/** The first 3 lines of the readable text, at most 200 code points; " ..." says something was left out. */
function extractOf(x: string): string {
  const lines = readableText(x).split('\n');
  const cut = cutCodePoints(lines.slice(0, 3).join('\n'), 200);
  return lines.length > 3 || cut.removed > 0 ? `${cut.text} ...` : cut.text;
}

/*
 * The plain views use the markup and classes of a live card. An HTML parser drops one line feed
 * right after <pre>, so one is written there: a text that starts with a line feed keeps it.
 */
function plainHead(position: string, type: string | null, t: unknown): string {
  return `<div class="head"><span class="pos">${position}</span> <span class="type">${esc(visible(type ?? 'event'))}</span> ` +
    `<span class="when">${esc(utc(t))}</span></div>`;
}

function plainText(text: string): string {
  return `<pre class="txt">\n${esc(visibleKeepingNewlines(text))}</pre>`;
}

function plainCard(r: Row): string {
  const parts = [
    plainHead(`#${esc(r.p)}`, r.y, r.t),
    plainText(readableText(r.x)),
    `<p class="hashline">hash <code>${esc(visible(r.h.slice(0, 12)))}</code></p>`,
  ];
  if (r.c !== undefined || r.s !== undefined) {
    const declared = 'declared by the client process: ' + (r.c === undefined ? 'unknown client' : r.c) +
      (r.cv === undefined ? '' : ` ${r.cv}`) + (r.s === undefined ? '' : `, session ${r.s}`);
    parts.push(`<p class="hashline">${esc(visible(declared))}</p>`);
  }
  if (r.xt > 0) parts.push(`<p class="trunc">truncated, ${esc(r.xt)} more characters, see the export</p>`);
  return `<li>${parts.join('\n')}</li>`;
}

function sha256Base64(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('base64');
}

export function cspFor(): string {
  return `default-src 'none'; script-src 'sha256-${sha256Base64(PAGE_SCRIPT)}'; ` +
    `style-src 'sha256-${sha256Base64(PAGE_CSS)}'; img-src data:; base-uri 'none'; form-action 'none'`;
}

/**
 * JSON that cannot close or confuse the script element it sits in. <, >, & and every format or
 * separator character (bidi controls, U+2028, U+2029, ...) are written as \uXXXX escapes, so the
 * file holds no invisible character; JSON.parse gives the same values back.
 */
export function embedJson(value: unknown): string {
  return JSON.stringify(value).replace(/[<>&\p{Cf}\p{Zl}\p{Zp}]/gu, (ch) => {
    const code = ch.codePointAt(0) ?? 0;
    const unit = (n: number) => '\\u' + n.toString(16).padStart(4, '0');
    if (code > 0xffff) {
      const v = code - 0x10000;
      return unit(0xd800 + (v >> 10)) + unit(0xdc00 + (v & 0x3ff));
    }
    return unit(code);
  });
}

function utc(seconds: unknown): string {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds)) return 'unknown time';
  const d = new Date(seconds * 1000);
  if (Number.isNaN(d.getTime())) return 'unknown time';
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function pageHtml(title: string, data: unknown, fallback: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta http-equiv="Content-Security-Policy" content="${cspFor()}">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<title>${esc(visible(title))}</title>
<style>${PAGE_CSS}</style>
</head>
<body>
<header class="brand"><img src="${LOGO_DATA_URI}" width="44" height="44" alt=""><span>PiQrypt MCP Server</span></header>
<main>
<div id="app">${fallback}</div>
</main>
<script type="application/json" id="${DATA_ID}">${embedJson(data)}</script>
<script>${PAGE_SCRIPT}</script>
</body>
</html>
`;
}

export function headline(v: Verdict): string {
  if (v.state === 'valid') return `Chain valid: ${v.checked} events checked`;
  if (v.state === 'empty') return 'No events yet';
  const position = v.position === null ? 'unknown' : String(v.position);
  return `Chain INVALID: first failure at position ${position}: ${v.reason}`;
}

export interface AgentPageInput {
  label: string;
  cryptoId: string;
  algorithm: string;
  verdict: Verdict;
  read: ChainRead;
  mode: 'single' | 'all';
  generatedAt: Date;
  version: string;
  pages: Record<string, string>; // agent label -> page file name of this run (empty for a single report)
  own: string | null;
  extraNotes?: string[];
}

export function agentNotes(a: AgentPageInput): string[] {
  const notes: string[] = [];
  const total = a.read.total;
  const shown = a.read.rows.length;
  // Events that remain unread because the read stopped at its limit (not events left out for size).
  const stoppedAtLimit = total !== null && total > a.read.consumed && !a.read.changed && !a.read.anomaly;
  if (total !== null && total > shown && (stoppedAtLimit || a.read.capped)) {
    let text = `Showing the latest ${shown} of ${total} events.`;
    if (a.read.capped) text += ' The page is limited in size.';
    if (stoppedAtLimit && a.mode === 'all') {
      text += ' In --all mode each page holds the latest 1000 events; ' +
        'run piqrypt-mcp-server --report <agent_id> to show up to 5000.';
    } else if (stoppedAtLimit) {
      text += ' A single report reads up to 5000 events.';
    }
    notes.push(text);
  }
  if (a.read.changed || (total !== null && a.verdict.state !== 'empty' && a.verdict.checked !== total)) {
    notes.push('The chain changed while the report was being read: verified ' +
      `${a.verdict.checked} events at generation; the chain holds ${total ?? 'an unknown number of'} events.`);
  }
  if (a.read.gaps.length || a.read.gapsMore) {
    notes.push(`${a.read.gaps.length}${a.read.gapsMore ? ' or more' : ''} events could not be loaded because ` +
      'they are larger than the answer limit: read them with the export tool.');
  }
  if (a.read.anomaly) notes.push('Reading stopped early: the search did not make progress.');
  for (const n of a.extraNotes ?? []) notes.push(n);
  return notes;
}

const HEAD_NOT_VALID = 'No chain head statement: the chain is not valid.';
const HEAD_CHANGED = 'No chain head statement: the chain changed while the page was being read.';
const HEAD_NOT_LOADED = 'No chain head statement: the latest event is not loaded on this page.';
export const HEAD_ADVICE = "Keep this statement somewhere this machine's files cannot reach: another disk, a " +
  'synced folder, a note. If the most recent events are ever deleted, the copy will show it. ' +
  'A copy is not an independent timestamp.';

/**
 * The chain head statement, built once at generation: six lines, LF, no trailing newline. It exists
 * only when the chain is valid, did not change during the read, and its latest event (position equal
 * to the total) is loaded. An empty chain has neither a statement nor a sentence.
 */
export function chainHead(a: AgentPageInput): { head: string | null; note: string | null } {
  const rows = a.read.rows;
  if (rows.length === 0 || a.verdict.state === 'empty') return { head: null, note: null };
  if (a.verdict.state !== 'valid') return { head: null, note: HEAD_NOT_VALID };
  const total = a.read.total;
  if (a.read.changed || total === null || a.verdict.checked !== total) return { head: null, note: HEAD_CHANGED };
  const last = rows[rows.length - 1];
  if (last.p !== total || !/^[0-9a-f]{128}$/.test(last.h)) return { head: null, note: HEAD_NOT_LOADED };
  return {
    head: [
      'PiQrypt chain head',
      `agent: ${visible(a.label)}`,
      `cryptographic id: ${visible(a.cryptoId)}`,
      `position: ${total}`,
      `event hash: ${last.h}`,
      `generated: ${utc(Math.floor(a.generatedAt.getTime() / 1000))}`,
    ].join('\n'),
    note: null,
  };
}

export function buildAgentPage(a: AgentPageInput): string {
  const notes = agentNotes(a);
  const rows: Row[] = a.read.rows;
  const { head, note: headNote } = chainHead(a);
  const data = {
    v: 1,
    kind: 'agent',
    mode: a.mode,
    generated: Math.floor(a.generatedAt.getTime() / 1000),
    version: a.version,
    label: a.label,
    cryptoId: a.cryptoId,
    algorithm: a.algorithm,
    total: a.read.total ?? rows.length,
    verdict: { state: a.verdict.state, checked: a.verdict.checked, position: a.verdict.position,
      reason: a.verdict.reason, headline: headline(a.verdict) },
    notes,
    head,
    headNote,
    gaps: a.read.gaps,
    rows,
    pages: a.pages,
    own: a.own,
  };
  const latest = rows.slice(-100).reverse().map(plainCard).join('\n');
  const fallback = `
<h1>Event log of ${esc(visible(a.label))}</h1>
<p>This is the plain summary of the page. With scripts enabled it also offers filters and the detail of each event.</p>
<dl>
<dt>Agent</dt><dd>${esc(visible(a.label))}</dd>
<dt>Cryptographic id</dt><dd><code>${esc(visible(a.cryptoId))}</code></dd>
<dt>Algorithm</dt><dd>${esc(a.algorithm)}</dd>
<dt>Events</dt><dd>${esc(data.total)}</dd>
</dl>
<p><strong>${esc(visible(headline(a.verdict)))}</strong></p>
<p>Verified when this page was generated, with the agent's public keys. This page does not check the signatures again.</p>
${notes.map((n) => `<p>${esc(visible(n))}</p>`).join('\n')}
${rows.length ? `<h2>Latest events (newest first, at most 100)</h2>
<ol class="rail">
${latest}
</ol>
<h2>Chain head</h2>
${head !== null ? `<pre>${esc(visibleKeepingNewlines(head))}</pre>` : headNote !== null ? `<p>${esc(headNote)}</p>` : ''}
<p>${esc(HEAD_ADVICE)}</p>` : '<p>No events were found in this store for this agent.</p>'}
`;
  return pageHtml(`Event log of ${a.label}`, data, fallback);
}

export interface IndexAgent {
  label: string;
  file: string | null;
  events: number;
  last: number | null;
  state: Verdict['state'] | 'none';
  checked: number;
  rows: Row[];
}

export function buildIndexPage(args: {
  generatedAt: Date;
  version: string;
  agents: IndexAgent[];
  skipped: string[]; // invalid labels, cut
  withoutIdentity: number;
  notes: string[];
  pages: Record<string, string>;
}): string {
  const timeline: Array<Record<string, unknown>> = [];
  const texts = new Map<Record<string, unknown>, string>(); // item -> its row.x, for the extract
  for (const agent of args.agents) {
    for (const row of agent.rows) {
      const item: Record<string, unknown> = { a: agent.label, p: row.p, t: row.t, y: row.y, r: row.r };
      if (row.c !== undefined) item.c = row.c;
      if (row.s !== undefined) item.s = row.s;
      timeline.push(item);
      texts.set(item, row.x);
    }
  }
  timeline.sort((x, y) => ((y.t as number | null) ?? 0) - ((x.t as number | null) ?? 0)
    || (y.p as number) - (x.p as number));
  const listed = timeline.slice(0, 500);
  for (const item of listed) item.x = extractOf(texts.get(item) as string);
  const data = {
    v: 1,
    kind: 'index',
    generated: Math.floor(args.generatedAt.getTime() / 1000),
    version: args.version,
    agents: args.agents.map((a) => ({
      label: a.label, file: a.file, events: a.events, last: a.last, state: a.state, checked: a.checked,
    })),
    skipped: args.skipped.map((s) => cutCodePoints(s, 600).text),
    withoutIdentity: args.withoutIdentity,
    timeline: listed,
    notes: args.notes,
    pages: args.pages,
  };
  const list = args.agents.map((a) => {
    const name = esc(visible(a.label));
    const verdict = a.state === 'valid' ? 'valid' : a.state === 'empty' ? 'no events yet' : a.state === 'none' ? 'not read' : 'INVALID';
    const shown = a.file ? `<a href="${esc(a.file)}">${name}</a>` : name;
    return `<li>${shown}: ${esc(a.events)} events, ${esc(verdict)}</li>`;
  }).join('\n');
  const latest = listed.slice(0, 20).map((item) => {
    const head = plainHead(esc(visible(`${item.a} #${item.p}`)), item.y as string | null, item.t);
    return `<li>${head}\n${plainText(item.x as string)}</li>`;
  }).join('\n');
  const fallback = `
<h1>Event logs of this store</h1>
<p>This is the plain summary of the page. With scripts enabled it also offers filters and links to each event.</p>
${args.notes.map((n) => `<p>${esc(visible(n))}</p>`).join('\n')}
<ul>
${list}
</ul>
${listed.length ? `<h2>Latest events (newest first, at most 20)</h2>
<ol class="rail">
${latest}
</ol>` : ''}
`;
  return pageHtml('Event logs of this store', data, fallback);
}
