/**
 * Data layer of the report: reads a chain through the existing bridge commands, shapes every
 * event defensively into the small rows the page embeds, and applies the volume limits.
 *
 * Everything that comes back from a chain is untrusted text: a chain can hold events written by
 * other tools. Shaping accepts only values of the expected type and cuts long strings.
 */

export const PAYLOAD_DISPLAY_LIMIT = 4000; // code points of payload text kept per event
export const META_TEXT_LIMIT = 200; // code points of any client name, version, session, label
export const MAX_REFS_SHOWN = 8;
export const SINGLE_MAX_EVENTS = 5000;
export const ALL_MAX_EVENTS = 1000;
export const PAGE_DATA_CAP_BYTES = 8 * 1024 * 1024;
export const TOTAL_DATA_CAP_BYTES = 64 * 1024 * 1024;
const SEARCH_PAGE = 1000;
const MAX_GAPS_LISTED = 200;
const HASH_RE = /^[0-9a-f]{128}$/;

export interface RefRow { l: string; a: string; h: string; p: number }
export interface Row {
  p: number; // position, 1-based
  t: number | null; // Unix seconds
  y: string | null; // event type
  h: string; // event hash
  c?: string; // client name as declared (signed, not authenticated)
  cv?: string; // client version
  s?: string; // session id
  x: string; // payload text without _mcp, cut
  xt: number; // code points cut from x
  r: RefRow[]; // at most 8 references
  rm: number; // references beyond the 8 shown
}

export type BridgeCall = (command: string, params: unknown) => Promise<any>;

/** Cut on code points, never inside a surrogate pair. */
export function cutCodePoints(text: string, limit: number): { text: string; removed: number } {
  if (text.length <= limit) return { text, removed: 0 };
  let index = 0;
  let count = 0;
  while (index < text.length && count < limit) {
    const code = text.codePointAt(index) ?? 0;
    index += code > 0xffff ? 2 : 1;
    count += 1;
  }
  if (index >= text.length) return { text, removed: 0 };
  let removed = 0;
  for (let i = index; i < text.length; i += (text.codePointAt(i) ?? 0) > 0xffff ? 2 : 1) removed += 1;
  return { text: text.slice(0, index), removed };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function shortText(value: unknown): string | undefined {
  return typeof value === 'string' ? cutCodePoints(value, META_TEXT_LIMIT).text : undefined;
}

/** Reads the signed _mcp key if, and only if, it has the shape the server writes. */
function readMeta(mcp: Record<string, unknown>): Pick<Row, 'c' | 'cv' | 's' | 'r' | 'rm'> {
  const out: Pick<Row, 'c' | 'cv' | 's' | 'r' | 'rm'> = { r: [], rm: 0 };
  if (isPlainObject(mcp.client)) {
    const name = shortText(mcp.client.name);
    const version = shortText(mcp.client.version);
    if (name !== undefined) out.c = name;
    if (version !== undefined) out.cv = version;
  }
  const session = shortText(mcp.session_id);
  if (session !== undefined) out.s = session;
  if (Array.isArray(mcp.refs)) {
    const valid: RefRow[] = [];
    for (const ref of mcp.refs) {
      if (!isPlainObject(ref)) continue;
      const label = shortText(ref.label);
      const id = shortText(ref.agent_id);
      if (label === undefined || id === undefined) continue;
      if (typeof ref.event_hash !== 'string' || !HASH_RE.test(ref.event_hash)) continue;
      if (typeof ref.position !== 'number' || !Number.isInteger(ref.position) || ref.position < 1
        || ref.position > 999999999) continue;
      valid.push({ l: label, a: id, h: ref.event_hash, p: ref.position });
    }
    out.r = valid.slice(0, MAX_REFS_SHOWN);
    out.rm = Math.max(0, valid.length - MAX_REFS_SHOWN);
  }
  return out;
}

/** One search item to one page row; null when the item has no usable position. */
export function shapeRow(item: unknown): Row | null {
  if (!isPlainObject(item)) return null;
  const position = item.position;
  if (typeof position !== 'number' || !Number.isInteger(position) || position < 1 || position > 999999999) {
    return null;
  }
  let payload: unknown = item.payload;
  let meta: Pick<Row, 'c' | 'cv' | 's' | 'r' | 'rm'> = { r: [], rm: 0 };
  if (isPlainObject(payload) && isPlainObject(payload._mcp)) {
    meta = readMeta(payload._mcp);
    const { _mcp: _ignored, ...rest } = payload;
    payload = rest; // shown separately, in the metadata lines
  }
  let text: string;
  try {
    text = JSON.stringify(payload, null, 2) ?? 'null';
  } catch {
    text = '(payload could not be displayed)';
  }
  const cut = cutCodePoints(text, PAYLOAD_DISPLAY_LIMIT);
  const row: Row = {
    p: position,
    t: typeof item.timestamp === 'number' && Number.isFinite(item.timestamp) ? item.timestamp : null,
    y: shortText(item.event_type) ?? null,
    h: typeof item.event_hash === 'string' ? cutCodePoints(item.event_hash, 200).text : '',
    x: cut.text,
    xt: cut.removed,
    r: meta.r,
    rm: meta.rm,
  };
  if (meta.c !== undefined) row.c = meta.c;
  if (meta.cv !== undefined) row.cv = meta.cv;
  if (meta.s !== undefined) row.s = meta.s;
  return row;
}

export interface ChainRead {
  rows: Row[]; // oldest first, after the byte cap
  total: number | null; // total_matches of the first page
  consumed: number; // matches read, including any left out by the bridge
  changed: boolean; // total_matches differed between pages
  gaps: number[]; // positions inside the loaded range that the bridge left out
  gapsMore: boolean;
  capped: boolean; // rows dropped to respect the byte cap
  anomaly: boolean; // a paging answer that did not make progress
  bytes: number; // serialized size of the kept rows
}

/**
 * Reads the latest `maxEvents` events of an agent with the search paging of the bridge
 * (offset and next_offset), then applies the byte cap by dropping the oldest rows.
 * Positions missing from the range that was read are reported as gaps; the text of the bridge's
 * note is not parsed.
 */
export async function readChain(
  call: BridgeCall,
  label: string,
  opts: { maxEvents: number; byteCap: number; nowSeconds: number },
): Promise<ChainRead> {
  const items = new Map<number, Row>();
  const totals = new Set<number>();
  let first: number | null = null;
  let offset: number | null = 0;
  let consumed = 0;
  let anomaly = false;
  while (offset !== null && consumed < opts.maxEvents) {
    const limit = Math.min(SEARCH_PAGE, opts.maxEvents - consumed);
    const answer: any = await call('search', {
      agent_id: label, limit, offset, full: false, to_timestamp: opts.nowSeconds,
    });
    const total = Number.isInteger(answer?.total_matches) ? answer.total_matches : null;
    if (total !== null) {
      totals.add(total);
      if (first === null) first = total;
    }
    for (const item of Array.isArray(answer?.events) ? answer.events : []) {
      const row = shapeRow(item);
      if (row) items.set(row.p, row);
    }
    const next: unknown = answer?.next_offset;
    if (next === null || next === undefined) {
      consumed = first ?? consumed + (Array.isArray(answer?.events) ? answer.events.length : 0);
      offset = null;
    } else if (typeof next !== 'number' || !Number.isInteger(next) || next <= offset) {
      anomaly = true;
      consumed = offset + (Array.isArray(answer?.events) ? answer.events.length : 0);
      offset = null;
    } else {
      offset = next;
      consumed = next;
    }
  }
  const changed = totals.size > 1;

  let rows = Array.from(items.values()).sort((a, b) => a.p - b.p);
  const gaps: number[] = [];
  let gapsMore = false;
  if (first !== null && !changed) {
    const hi = first;
    const lo = Math.max(1, hi - consumed + 1);
    for (let p = hi; p >= lo; p--) {
      if (!items.has(p)) {
        if (gaps.length < MAX_GAPS_LISTED) gaps.push(p); else gapsMore = true;
      }
    }
    gaps.reverse();
  }

  // The byte cap keeps the newest rows.
  let bytes = 0;
  let keepFrom = rows.length;
  for (let i = rows.length - 1; i >= 0; i--) {
    const size = Buffer.byteLength(JSON.stringify(rows[i]), 'utf8') + 1;
    if (bytes + size > opts.byteCap) break;
    bytes += size;
    keepFrom = i;
  }
  const capped = keepFrom > 0;
  if (capped) rows = rows.slice(keepFrom);
  const lowest = rows.length ? rows[0].p : Number.POSITIVE_INFINITY;
  return {
    rows,
    total: first,
    consumed,
    changed,
    gaps: gaps.filter((p) => p >= lowest),
    gapsMore,
    capped,
    anomaly,
    bytes,
  };
}

export interface Verdict {
  state: 'valid' | 'invalid' | 'empty';
  checked: number;
  position: number | null;
  reason: string;
}

/** The bridge counts failure positions from 0; the page counts from 1. */
export function readVerdict(answer: any): Verdict {
  const checked = Number.isInteger(answer?.events_checked) ? answer.events_checked : 0;
  if (answer?.valid === true) return { state: 'valid', checked, position: null, reason: '' };
  const failure = answer?.first_failure;
  if (checked === 0 && !failure) return { state: 'empty', checked: 0, position: null, reason: 'no events' };
  let position: number | null = null;
  let reason = 'verification failed';
  if (failure && Number.isInteger(failure.index)) position = failure.index + 1;
  if (failure && failure.reason) reason = String(failure.reason);
  else if (answer?.reason) reason = String(answer.reason);
  return { state: 'invalid', checked, position, reason };
}

export interface AgentEntry {
  label: string;
  cryptoId: string;
  events: number;
  last: number | null;
}

export async function listAgents(call: BridgeCall): Promise<{ agents: AgentEntry[]; withoutIdentity: number }> {
  const answer: any = await call('agents', {});
  const agents: AgentEntry[] = [];
  for (const a of Array.isArray(answer?.agents) ? answer.agents : []) {
    if (!isPlainObject(a) || typeof a.agent_id !== 'string') continue;
    agents.push({
      label: a.agent_id,
      cryptoId: typeof a.cryptographic_agent_id === 'string' ? a.cryptographic_agent_id : '',
      events: Number.isInteger(a.events) ? (a.events as number) : 0,
      last: typeof a.last_timestamp === 'number' && Number.isFinite(a.last_timestamp) ? a.last_timestamp : null,
    });
  }
  return {
    agents,
    withoutIdentity: Number.isInteger(answer?.without_identity) ? answer.without_identity : 0,
  };
}
