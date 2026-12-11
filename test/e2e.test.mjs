// End-to-end tests: real JSON-RPC over stdio against the built server (dist/index.js).
//
// Environment:
//   E2E_PYTHON      Python with aiss-standard >= 2.1.0 and a post-quantum backend
//                   (the engine under test). Required, except for the bootstrap test.
//   E2E_WHEELHOUSE  Folder with the wheels needed to build the dedicated venv offline
//                   (pip download output + the engine wheel). Optional: enables step 10.
//
// Every server runs with a new temporary HOME / USERPROFILE. The real ~/.piqrypt and ~/.aiss
// are listed before and after the run and must not change.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SERVER = join(ROOT, 'dist', 'index.js');
const PY = process.env.E2E_PYTHON;
const WHEELHOUSE = process.env.E2E_WHEELHOUSE;
const PASSPHRASE = 'correct horse battery';
const LONG = { timeout: 600000 };

// ── real home snapshot (must be unchanged at the end) ──────────────────────
function snapshot(dir) {
  const out = [];
  const walk = (d) => {
    let entries;
    try { entries = readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const p = join(d, e.name);
      if (e.isDirectory()) { out.push(`${p}/`); walk(p); }
      else { const s = statSync(p); out.push(`${p} ${s.size} ${s.mtimeMs}`); }
    }
  };
  walk(dir);
  return out.sort().join('\n');
}
const REAL_HOME = homedir();
const REAL_BEFORE = {
  piqrypt: snapshot(join(REAL_HOME, '.piqrypt')),
  aiss: snapshot(join(REAL_HOME, '.aiss')),
  mcp: snapshot(join(REAL_HOME, '.piqrypt-mcp')),
};

function newHome() {
  const dir = mkdtempSync(join(tmpdir(), 'piqrypt-e2e-'));
  mkdirSync(join(dir, 'mcp'), { recursive: true });
  return dir;
}

function envFor(home, extra = {}) {
  const env = { ...process.env };
  for (const k of ['PIQRYPT_KEY_PASSPHRASE', 'PIQRYPT_PYTHON', 'PIQRYPT_MCP_HOME',
    'PIP_FIND_LINKS', 'PIP_NO_INDEX', 'PIP_INDEX_URL']) delete env[k];
  Object.assign(env, { HOME: home, USERPROFILE: home, PIQRYPT_MCP_HOME: join(home, 'mcp') });
  if (PY) env.PIQRYPT_PYTHON = PY;
  return Object.assign(env, extra);
}

// ── minimal MCP client (newline-delimited JSON-RPC) ────────────────────────
class Client {
  constructor(env) {
    this.nextId = 1;
    this.pending = new Map();
    this.buffer = '';
    this.stderr = '';
    this.proc = spawn(process.execPath, [SERVER], { env, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    this.exited = new Promise((r) => this.proc.on('exit', r));
    this.proc.stdout.setEncoding('utf8');
    this.proc.stderr.setEncoding('utf8');
    this.proc.stderr.on('data', (d) => { this.stderr += d; });
    this.proc.stdout.on('data', (d) => {
      this.buffer += d;
      let i;
      while ((i = this.buffer.indexOf('\n')) >= 0) {
        const line = this.buffer.slice(0, i).trim();
        this.buffer = this.buffer.slice(i + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        const p = this.pending.get(msg.id);
        if (p) { this.pending.delete(msg.id); msg.error ? p.reject(new Error(JSON.stringify(msg.error))) : p.resolve(msg.result); }
      }
    });
  }
  request(method, params = {}, timeoutMs = 600000) {
    const id = this.nextId++;
    return new Promise((resolveP, rejectP) => {
      const timer = setTimeout(() => rejectP(new Error(`timeout on ${method}`)), timeoutMs);
      this.pending.set(id, {
        resolve: (v) => { clearTimeout(timer); resolveP(v); },
        reject: (e) => { clearTimeout(timer); rejectP(e); },
      });
      this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }
  async init() {
    const result = await this.request('initialize', {
      protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'e2e', version: '1' },
    });
    this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
    return result;
  }
  async tool(name, args) {
    const result = await this.request('tools/call', { name, arguments: args });
    const text = result.content[0].text;
    return { isError: !!result.isError, text, json: result.isError ? undefined : JSON.parse(text) };
  }
  async close() {
    this.proc.kill();
    await this.exited;
  }
}

async function withClient(env, fn) {
  const c = new Client(env);
  try { await c.init(); return await fn(c); } finally { await c.close(); }
}

const stamp = (c, agent_id, payload, extra = {}) =>
  c.tool('piqrypt_stamp_event', { agent_id, payload, ...extra });
const exportAgent = async (c, agent_id) => {
  const r = await c.tool('piqrypt_export_audit', { agent_id });
  assert.equal(r.isError, false, r.text);
  // Large archives are written to a file and not returned inline: read them from the path.
  if (!r.json.archive && r.json.path) r.json.archive = JSON.parse(readFileSync(r.json.path, 'utf8'));
  return r.json;
};

function agentStoreFiles(home, agent) {
  const dir = join(home, '.aiss', 'agents', agent, 'events', 'plain');
  return readdirSync(dir).filter((f) => f.endsWith('.json')).sort().map((f) => join(dir, f));
}
/** Flatten the stored events; returns {get(i), set(i, fn), remove(i)} working on disk. */
function storeEditor(home, agent) {
  const files = agentStoreFiles(home, agent);
  const data = files.map((f) => JSON.parse(readFileSync(f, 'utf8')));
  const locate = (i) => { for (let k = 0; k < data.length; k++) { if (i < data[k].length) return [k, i]; i -= data[k].length; } throw new Error('index'); };
  const save = (k) => writeFileSync(files[k], JSON.stringify(data[k], null, 2), 'utf8');
  return {
    modify(i, fn) { const [k, j] = locate(i); fn(data[k][j]); save(k); },
    remove(i) { const [k, j] = locate(i); data[k].splice(j, 1); save(k); },
  };
}

const NASTY = [
  { text: "it's a single quote" },
  { text: 'a "double quote" here' },
  { text: 'back\\slash and C:\\Users\\x\\file' },
  { text: 'line1\nline2\r\nline3\ttab' },
  { text: 'accents éàüçñ ß 日本語 and emoji 😀🔐 end' },
];

const needsPython = PY ? {} : { skip: 'E2E_PYTHON is not set' };

// ── 1 ───────────────────────────────────────────────────────────────────────
test('1. initialize and tools/list return the four tools', needsPython, async () => {
  const home = newHome();
  await withClient(envFor(home), async (c) => {
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
    const init = await c.request('initialize', {
      protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'e2e', version: '1' },
    });
    assert.equal(init.serverInfo.version, pkg.version);
    const list = await c.request('tools/list');
    assert.deepEqual(list.tools.map((t) => t.name).sort(), [
      'piqrypt_export_audit', 'piqrypt_search_events', 'piqrypt_stamp_event', 'piqrypt_verify_chain']);
    const text = JSON.stringify(list.tools).toLowerCase();
    for (const banned of ['eidas', 'gdpr', 'hipaa', 'finra', 'eu ai act', 'admissib']) {
      assert.ok(!text.includes(banned), `tool text still mentions ${banned}`);
    }
  });
});

// ── 2, 3 ────────────────────────────────────────────────────────────────────
test('2-3. five chained events, restart, two more, chain stays valid', needsPython, LONG, async () => {
  const home = newHome();
  const env = envFor(home);
  const agent = 'agent.one';
  const responses = [];
  await withClient(env, async (c) => {
    const big = { text: 'x'.repeat(100 * 1024) };
    const payloads = [...NASTY.slice(0, 4), { ...NASTY[4], big: big.text }];
    for (const payload of payloads) {
      const r = await stamp(c, agent, payload);
      assert.equal(r.isError, false, r.text);
      responses.push(r.json);
    }
    for (let i = 0; i < 5; i++) {
      assert.equal(responses[i].position, i + 1);
      assert.equal(responses[i].algorithm, 'AISS-2.1 Ed25519 + ML-DSA-65');
      assert.equal(responses[i].key_protection, 'none');
      assert.equal(responses[i].agent_id, agent);
      if (i > 0) assert.equal(responses[i].previous_hash, responses[i - 1].event_hash);
    }
    const archive = await exportAgent(c, agent);
    assert.equal(archive.chain_verification.valid, true);
    assert.equal(archive.chain_verification.events_checked, 5);
    // payloads came back byte for byte
    assert.deepEqual(archive.archive.events.map((e) => e.payload.text), NASTY.map((p) => p.text));
    const v = await c.tool('piqrypt_verify_chain', { events: archive.archive.events, agent_id: agent });
    assert.equal(v.json.valid, true);
    assert.equal(v.json.events_checked, 5);
    const v2 = await c.tool('piqrypt_verify_chain', { events: archive.archive.events });
    assert.equal(v2.json.valid, true);
  });
  // new server process (the first one was killed)
  await withClient(env, async (c) => {
    const more = [];
    for (let i = 0; i < 2; i++) {
      const r = await stamp(c, agent, { n: i });
      assert.equal(r.isError, false, r.text);
      assert.equal(r.json.position, 6 + i);
      more.push(r.json);
    }
    assert.equal(more[0].previous_hash, responses[4].event_hash);
    assert.equal(more[1].previous_hash, more[0].event_hash);
    const archive = await exportAgent(c, agent);
    assert.equal(archive.chain_verification.valid, true);
    assert.equal(archive.chain_verification.events_checked, 7);
    // a wrong previous_hash is refused, never accepted silently
    const bad = await stamp(c, agent, { n: 99 }, { previous_hash: responses[0].event_hash });
    assert.equal(bad.isError, true);
    assert.match(bad.text, /previous_hash/);
    assert.equal((await exportAgent(c, agent)).events_count, 7);
    // the real tip is accepted
    const good = await stamp(c, agent, { n: 100 }, { previous_hash: more[1].event_hash });
    assert.equal(good.isError, false, good.text);
    assert.equal(good.json.position, 8);
    assert.equal((await exportAgent(c, agent)).chain_verification.valid, true);
  });
});

// ── 4 ───────────────────────────────────────────────────────────────────────
test('4. two server processes stamping the same agent at the same time', needsPython, LONG, async () => {
  const home = newHome();
  const env = envFor(home);
  const agent = 'shared';
  const a = new Client(env);
  const b = new Client(env);
  try {
    await Promise.all([a.init(), b.init()]);
    const run = async (c, tag) => {
      const out = [];
      for (let i = 0; i < 20; i++) {
        const r = await stamp(c, agent, { tag, i });
        assert.equal(r.isError, false, r.text);
        out.push(r.json);
      }
      return out;
    };
    const [ra, rb] = await Promise.all([run(a, 'a'), run(b, 'b')]);
    const all = [...ra, ...rb];
    const positions = all.map((r) => r.position).sort((x, y) => x - y);
    assert.deepEqual(positions, Array.from({ length: 40 }, (_, i) => i + 1), 'duplicate or missing position');
    assert.equal(new Set(all.map((r) => r.event_hash)).size, 40);
    const archive = await exportAgent(a, agent);
    assert.equal(archive.events_count, 40);
    assert.equal(archive.chain_verification.valid, true);
    assert.equal(archive.chain_verification.events_checked, 40);
  } finally {
    await Promise.all([a.close(), b.close()]);
  }
});

// ── 5 ───────────────────────────────────────────────────────────────────────
test('5. tampering is detected and named', needsPython, LONG, async () => {
  const home = newHome();
  const env = envFor(home);
  const seed = async (c, agent, n = 5) => { for (let i = 0; i < n; i++) assert.equal((await stamp(c, agent, { i })).isError, false); };
  await withClient(env, async (c) => {
    await seed(c, 'tamper');
    await seed(c, 'gap');
    await seed(c, 'downgrade');

    storeEditor(home, 'tamper').modify(2, (ev) => { ev.payload.i = ev.payload.i + 1000; });
    const t = await exportAgent(c, 'tamper');
    assert.equal(t.chain_verification.valid, false);
    assert.equal(t.chain_verification.first_failure.index, 2);
    const tv = await c.tool('piqrypt_verify_chain', { events: t.archive.events, agent_id: 'tamper' });
    assert.equal(tv.json.valid, false);
    assert.equal(tv.json.first_failure.index, 2);

    storeEditor(home, 'gap').remove(2);
    const g = await exportAgent(c, 'gap');
    assert.equal(g.chain_verification.valid, false);
    assert.equal(g.events_count, 4);
    assert.ok(Number.isInteger(g.chain_verification.first_failure.index));

    // hybrid signature part replaced by an Ed25519-only signature
    storeEditor(home, 'downgrade').modify(3, (ev) => { delete ev.signatures.post_quantum; });
    const d = await exportAgent(c, 'downgrade');
    assert.equal(d.chain_verification.valid, false);
    assert.equal(d.chain_verification.first_failure.index, 3);
  });
});

// ── 6 ───────────────────────────────────────────────────────────────────────
test('6. search by event type, time range, contains and limit', needsPython, LONG, async () => {
  const home = newHome();
  await withClient(envFor(home), async (c) => {
    const agent = 'searcher';
    const plan = [
      { event_type: 'trade', note: 'alpha' }, { event_type: 'review', note: 'beta' },
      { event_type: 'trade', note: 'gamma' },
    ];
    const first = [];
    for (const p of plan) first.push((await stamp(c, agent, p)).json);
    await new Promise((r) => setTimeout(r, 2200));
    const plan2 = [
      { event_type: 'trade', note: 'delta' }, { event_type: 'alert', note: 'epsilon' },
      { type: 'trade', note: 'zeta' },
    ];
    const second = [];
    for (const p of plan2) second.push((await stamp(c, agent, p)).json);
    const notes = (r) => r.json.events.map((e) => e.payload.note);

    const byType = await c.tool('piqrypt_search_events', { agent_id: agent, event_type: 'trade' });
    assert.deepEqual(notes(byType), ['zeta', 'delta', 'gamma', 'alpha']); // newest first
    const mid = first[2].event.timestamp + 1;
    const late = await c.tool('piqrypt_search_events', { agent_id: agent, from_timestamp: mid });
    assert.deepEqual(notes(late), ['zeta', 'epsilon', 'delta']);
    const early = await c.tool('piqrypt_search_events', { agent_id: agent, to_timestamp: mid - 1 });
    assert.deepEqual(notes(early), ['gamma', 'beta', 'alpha']);
    const text = await c.tool('piqrypt_search_events', { agent_id: agent, contains: 'EPSIL' });
    assert.deepEqual(notes(text), ['epsilon']);
    const limited = await c.tool('piqrypt_search_events', { agent_id: agent, limit: 2 });
    assert.deepEqual(notes(limited), ['zeta', 'epsilon']);
    const all = await c.tool('piqrypt_search_events', {});
    assert.equal(all.json.count, 6);
    const none = await c.tool('piqrypt_search_events', { agent_id: agent, event_type: 'nothing' });
    assert.equal(none.json.count, 0);
  });
});

// ── 7 ───────────────────────────────────────────────────────────────────────
test('7. export is never certified and its content verifies', needsPython, LONG, async () => {
  const home = newHome();
  await withClient(envFor(home), async (c) => {
    for (let i = 0; i < 3; i++) assert.equal((await stamp(c, 'exp', { i })).isError, false);
    const plain = await c.tool('piqrypt_export_audit', { agent_id: 'exp' });
    assert.equal(plain.json.certified, false);
    assert.equal(plain.json.archive.certified, false);
    assert.equal(plain.json.note, undefined);
    assert.ok(plain.json.path && existsSync(plain.json.path), 'the export file exists');
    assert.ok(plain.json.archive, 'a small archive is returned inline');
    assert.deepEqual(JSON.parse(readFileSync(plain.json.path, 'utf8')).events, plain.json.archive.events);
    for (const args of [{ certified: true }, { output_format: 'pqz' }, { certified: true, output_format: 'pqz' }]) {
      const r = await c.tool('piqrypt_export_audit', { agent_id: 'exp', ...args });
      assert.equal(r.isError, false, r.text);
      assert.equal(r.json.certified, false);
      assert.equal(r.json.archive.certified, false);
      assert.match(r.json.note, /full PiQrypt edition/);
      assert.equal(r.json.output_format, 'json');
      assert.equal(r.json.chain_verification.valid, true);
    }
    assert.equal(plain.json.archive.public_keys.ml_dsa_65.length > 100, true);
    const v = await c.tool('piqrypt_verify_chain', { events: plain.json.archive.events, agent_id: 'exp' });
    assert.equal(v.json.valid, true);
    assert.equal(v.json.events_checked, 3);
    // an empty list and a single event are not presented as proof of a chain
    const empty = await c.tool('piqrypt_verify_chain', { events: [], agent_id: 'exp' });
    assert.equal(empty.json.valid, false);
    assert.equal(empty.json.events_checked, 0);
    const one = await c.tool('piqrypt_verify_chain', { events: [plain.json.archive.events[0]], agent_id: 'exp' });
    assert.equal(one.json.events_checked, 1);
    assert.ok(one.json.note);
  });
});

// ── 8 ───────────────────────────────────────────────────────────────────────
test('8. bad agent_id values are refused', needsPython, async () => {
  const home = newHome();
  await withClient(envFor(home), async (c) => {
    for (const bad of ['..\\x', 'a/b', 'a'.repeat(65), '', '..', '.', 'bad name', 'x\n', 'CON', 'ends.']) {
      const r = await stamp(c, bad, { a: 1 });
      assert.equal(r.isError, true, `agent_id ${JSON.stringify(bad)} was accepted`);
      assert.match(r.text, /agent_id/);
    }
    assert.equal(existsSync(join(home, '.aiss', 'agents')), false, 'a folder was created for a refused id');
    const noPayload = await c.tool('piqrypt_stamp_event', { agent_id: 'ok', payload: 'text' });
    assert.equal(noPayload.isError, true);
    const huge = await stamp(c, 'ok', { text: 'y'.repeat(257 * 1024) });
    assert.equal(huge.isError, true);
    assert.match(huge.text, /256 KiB/);
    const fine = await stamp(c, 'ok', { text: 'z'.repeat(200 * 1024) });
    assert.equal(fine.isError, false, fine.text);
    // names that differ only by characters the standard folds together stay separate
    const dotted = await stamp(c, 'a.b', { n: 1 });
    const under = await stamp(c, 'a_b', { n: 1 });
    assert.equal(dotted.isError, false, dotted.text);
    assert.equal(under.isError, false, under.text);
    assert.notEqual(dotted.json.cryptographic_agent_id, under.json.cryptographic_agent_id);
    assert.equal(dotted.json.position, 1);
    assert.equal(under.json.position, 1);
  });
});

// ── 9 ───────────────────────────────────────────────────────────────────────
test('9. passphrase: keys encrypted on disk, wrong passphrase refused', needsPython, LONG, async () => {
  const home = newHome();
  const agent = 'secure';
  const withPass = envFor(home, { PIQRYPT_KEY_PASSPHRASE: PASSPHRASE });
  await withClient(withPass, async (c) => {
    for (let i = 0; i < 2; i++) {
      const r = await stamp(c, agent, { i });
      assert.equal(r.isError, false, r.text);
      assert.equal(r.json.key_protection, 'encrypted');
    }
  });
  const dir = join(home, '.aiss', 'agents', agent);
  assert.ok(existsSync(join(dir, 'private.key.enc')));
  assert.ok(existsSync(join(dir, 'private_pq.key.enc')));
  assert.equal(existsSync(join(dir, 'private_hybrid.key.json')), false);

  // decrypt with the right passphrase (test-side) and make sure the clear key is not on disk
  const code = [
    'import os, sys',
    'from aiss.key_store import load_encrypted_key',
    'from aiss.identity import load_agent_pq_key',
    'pw = os.environ["E2E_PW"]',
    'ed = load_encrypted_key(os.path.join(sys.argv[1], "private.key.enc"), pw)',
    'pq = load_agent_pq_key(sys.argv[2], pw)',
    'sys.stdout.write(bytes(ed).hex() + " " + bytes(pq).hex())',
  ].join('\n');
  const dump = spawnSync(PY, ['-I', '-X', 'utf8', '-c', code, dir, agent],
    { env: { ...envFor(home), E2E_PW: PASSPHRASE }, encoding: 'utf8' });
  assert.equal(dump.status, 0, dump.stderr);
  const [edHex, pqHex] = dump.stdout.trim().split(' ');
  for (const file of ['private.key.enc', 'private_pq.key.enc']) {
    const raw = readFileSync(join(dir, file));
    const asText = raw.toString('latin1');
    for (const hex of [edHex, pqHex]) {
      const key = Buffer.from(hex, 'hex');
      assert.ok(!raw.includes(key.subarray(0, 32)), `${file} contains key bytes`);
      assert.ok(!asText.includes(key.toString('base64').slice(0, 24)), `${file} contains base64 key`);
      assert.ok(!asText.includes(hex.slice(0, 32)), `${file} contains hex key`);
    }
  }

  // wrong passphrase after a restart
  await withClient(envFor(home, { PIQRYPT_KEY_PASSPHRASE: 'definitely the wrong one' }), async (c) => {
    const r = await stamp(c, agent, { i: 3 });
    assert.equal(r.isError, true);
    assert.match(r.text, /wrong passphrase/i);
  });
  // no passphrase at all
  await withClient(envFor(home), async (c) => {
    const r = await stamp(c, agent, { i: 3 });
    assert.equal(r.isError, true);
    assert.match(r.text, /PIQRYPT_KEY_PASSPHRASE/);
  });
  // right passphrase: still works, chain continues and verifies
  await withClient(withPass, async (c) => {
    const r = await stamp(c, agent, { i: 4 });
    assert.equal(r.isError, false, r.text);
    assert.equal(r.json.position, 3);
    const archive = await exportAgent(c, agent);
    assert.equal(archive.chain_verification.valid, true);
    assert.equal(archive.chain_verification.events_checked, 3);
  });
});

// ── 10 ──────────────────────────────────────────────────────────────────────
test('10. bootstrap creates the dedicated venv and the first stamp works',
  { skip: WHEELHOUSE ? false : 'E2E_WHEELHOUSE is not set', timeout: 900000 }, async () => {
    const home = newHome();
    const env = envFor(home, { PIP_NO_INDEX: '1', PIP_FIND_LINKS: WHEELHOUSE });
    delete env.PIQRYPT_PYTHON;
    await withClient(env, async (c) => {
      const r = await stamp(c, 'boot', { hello: 'world' });
      assert.equal(r.isError, false, r.text + '\n' + c.stderr);
      assert.equal(r.json.position, 1);
      assert.match(c.stderr, /first run/);
    });
    const venvPy = process.platform === 'win32'
      ? join(home, 'mcp', 'venv', 'Scripts', 'python.exe') : join(home, 'mcp', 'venv', 'bin', 'python');
    assert.ok(existsSync(venvPy));
    const setup = spawnSync(process.execPath, [SERVER, '--setup'], { env, encoding: 'utf8', timeout: 300000 });
    assert.equal(setup.status, 0, setup.stderr);
    assert.match(setup.stdout, /engine ready/);
    // second run reuses the venv and the chain continues
    await withClient(env, async (c) => {
      const r = await stamp(c, 'boot', { hello: 'again' });
      assert.equal(r.json.position, 2);
    });
  });

// ── C2, C3, C5: compact search, file exports, verify without events ─────────
test('11. compact search, file export, verify of a stored chain', needsPython, LONG, async () => {
  const home = newHome();
  await withClient(envFor(home), async (c) => {
    const agent = 'bulk';
    for (let i = 0; i < 60; i++) {
      const r = await stamp(c, agent, { event_type: 'bulk', i, note: 'sixty small events' });
      assert.equal(r.isError, false, r.text);
    }
    // default search: compact, no signatures, small
    const search = await c.tool('piqrypt_search_events', { agent_id: agent });
    assert.equal(search.json.count, 60);
    assert.equal(search.json.truncated, false);
    assert.ok(search.text.length < 100 * 1024, `search answer is ${search.text.length} bytes`);
    assert.ok(!search.text.includes('"signatures"'), 'signatures leaked into a compact search');
    for (const item of search.json.events) {
      assert.deepEqual(Object.keys(item).sort(),
        ['agent_id', 'event_hash', 'event_type', 'payload', 'position', 'timestamp']);
      assert.equal(item.event_type, 'bulk');
    }
    assert.equal(search.json.events[0].position, 60); // newest first
    // full: true returns the signed events
    const full = await c.tool('piqrypt_search_events', { agent_id: agent, limit: 3, full: true });
    assert.equal(full.json.count, 3);
    for (const item of full.json.events) {
      assert.ok(item.event.signatures.classical && item.event.signatures.post_quantum);
      assert.equal(item.event.agent_id, full.json.events[0].event.agent_id);
    }

    // export of 60 events: a file, no inline archive
    const exp = await c.tool('piqrypt_export_audit', { agent_id: agent });
    assert.equal(exp.isError, false, exp.text);
    assert.equal(exp.json.archive, undefined);
    assert.equal(exp.json.events_count, 60);
    assert.equal(exp.json.certified, false);
    assert.equal(exp.json.chain_verification.valid, true);
    assert.ok(exp.json.path.startsWith(join(home, '.aiss', 'exports')), exp.json.path);
    assert.match(exp.json.path, /bulk-\d{8}T\d{6}Z(-\d+)?\.json$/);
    assert.ok(existsSync(exp.json.path));
    if (process.platform !== 'win32') assert.equal(statSync(exp.json.path).mode & 0o777, 0o600);
    const archive = JSON.parse(readFileSync(exp.json.path, 'utf8'));
    assert.equal(archive.certified, false);
    assert.equal(archive.events.length, 60);
    const sent = await c.tool('piqrypt_verify_chain', { events: archive.events, agent_id: agent });
    assert.equal(sent.json.valid, true);
    assert.equal(sent.json.events_checked, 60);

    // verify with only agent_id
    const stored = await c.tool('piqrypt_verify_chain', { agent_id: agent });
    assert.equal(stored.isError, false, stored.text);
    assert.equal(stored.json.valid, true);
    assert.equal(stored.json.events_checked, 60);
    // neither events nor agent_id
    const neither = await c.tool('piqrypt_verify_chain', {});
    assert.equal(neither.isError, true);
    assert.match(neither.text, /agent_id/);

    // one stored event edited on disk
    storeEditor(home, agent).modify(30, (ev) => { ev.payload.i = 4242; });
    const bad = await c.tool('piqrypt_verify_chain', { agent_id: agent });
    assert.equal(bad.json.valid, false);
    assert.equal(bad.json.events_checked, 60);
    assert.equal(bad.json.first_failure.index, 30);
  });
});

test('12. a search answer larger than 512 KiB is truncated', needsPython, LONG, async () => {
  const home = newHome();
  await withClient(envFor(home), async (c) => {
    const agent = 'heavy';
    for (let i = 0; i < 7; i++) {
      const r = await stamp(c, agent, { event_type: 'heavy', i, text: 'q'.repeat(100 * 1024) });
      assert.equal(r.isError, false, r.text);
    }
    const r = await c.tool('piqrypt_search_events', { agent_id: agent });
    assert.equal(r.isError, false, r.text);
    assert.equal(r.json.truncated, true);
    assert.equal(r.json.total_matches, 7);
    assert.ok(r.json.count > 0 && r.json.count < 7, `count ${r.json.count}`);
    assert.ok(r.text.length < 530 * 1024, `answer is ${r.text.length} bytes`);
    assert.equal(r.json.events[0].position, 7); // newest first, oldest ones are left out
  });
});

// ── C4: key protection is visible to the caller ─────────────────────────────
test('13. key_warning texts and forwarded stderr', needsPython, LONG, async () => {
  const home = newHome();
  const NO_PASSPHRASE = "This agent's private keys are stored unencrypted. Set PIQRYPT_KEY_PASSPHRASE before creating agents to encrypt them.";
  const CREATED_CLEAR = 'This agent was created without a passphrase: its keys stay unencrypted and PIQRYPT_KEY_PASSPHRASE does not apply to it. Use a new agent_id to get encrypted keys.';
  const marker = 'PAYLOAD-MARKER-8f3a1c';

  // no passphrase at all
  const first = new Client(envFor(home));
  try {
    await first.init();
    const r = await stamp(first, 'clear.agent', { secret_note: marker });
    assert.equal(r.json.key_protection, 'none');
    assert.equal(r.json.key_warning, NO_PASSPHRASE);
    await new Promise((resolve) => setTimeout(resolve, 200));
    assert.ok(first.stderr.includes('WARNING'), 'the bridge warning reaches the server stderr');
    assert.ok(!first.stderr.includes(marker), 'a payload value was logged');
  } finally { await first.close(); }

  // passphrase set later: the old agent keeps its clear keys and is told so
  const later = new Client(envFor(home, { PIQRYPT_KEY_PASSPHRASE: PASSPHRASE }));
  try {
    await later.init();
    const old = await stamp(later, 'clear.agent', { n: 2 });
    assert.equal(old.json.key_protection, 'none');
    assert.equal(old.json.key_warning, CREATED_CLEAR);
    // a new agent gets encrypted keys and no warning
    const fresh = await stamp(later, 'sealed', { n: 1 });
    assert.equal(fresh.json.key_protection, 'encrypted');
    assert.equal(fresh.json.key_warning, undefined);
    assert.ok(!later.stderr.includes(PASSPHRASE), 'the passphrase was logged');
    assert.ok(!later.stderr.includes(marker));
  } finally { await later.close(); }
});

// ── 1.7.0 A1: no unsigned "trusted_timestamp: pending" placeholder ───────────
const BRIDGE = join(ROOT, 'src', 'python', 'bridge.py');

test('14. no trusted_timestamp placeholder; a chain that mixes old and new events still verifies',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = envFor(home);
    const agent = 'ts-mix';
    const storedEvents = () => agentStoreFiles(home, agent)
      .flatMap((f) => JSON.parse(readFileSync(f, 'utf8')));

    await withClient(env, async (c) => {
      // (a) a new event carries no placeholder, in the answer and in the stored file
      const first = await stamp(c, agent, { event_type: 'new', n: 1 });
      assert.equal(first.isError, false, first.text);
      assert.equal('trusted_timestamp' in first.json.event, false);
      assert.equal(storedEvents().some((ev) => 'trusted_timestamp' in ev), false);
      // (b) its signatures verify
      const v1 = await c.tool('piqrypt_verify_chain', { agent_id: agent });
      assert.equal(v1.json.valid, true);
      assert.equal(v1.json.events_checked, 1);
    });

    // (c) an older-style event: produced by the engine itself, placeholder included
    const helper = join(home, 'legacy_event.py');
    writeFileSync(helper, [
      'import importlib.util, sys',
      'spec = importlib.util.spec_from_file_location("bridge", sys.argv[1])',
      'b = importlib.util.module_from_spec(spec); spec.loader.exec_module(b)',
      'agent = sys.argv[2]',
      'e = b._engine()',
      'storage = b._storage_name(agent)',
      'agent_dir = b._agent_dir(storage)',
      'identity = b._read_identity(agent_dir)',
      'priv, priv_pq, _ = b._load_private_keys(agent_dir, storage)',
      'chain = b._load_chain(storage, identity["agent_id"])',
      'tip = b._event_hash(chain[-1])',
      'ev = e["stamp_event"](priv, priv_pq, identity["agent_id"], {"event_type": "legacy", "n": 2},',
      '                      previous_hash=tip, tsa_stamp_after=False)',
      'assert ev.get("trusted_timestamp") == {"status": "pending"}, ev.get("trusted_timestamp")',
      'e["store_event"](ev, agent_name=storage)',
      '# (d) the event hash is the same with and without the key',
      'without = {k: v for k, v in ev.items() if k != "trusted_timestamp"}',
      'assert b._event_hash(ev) == b._event_hash(without)',
      'sys.stderr.write("legacy event stored\\n")',
    ].join('\n'), 'utf8');
    const made = spawnSync(PY, ['-I', '-X', 'utf8', helper, BRIDGE, agent], { env, encoding: 'utf8' });
    assert.equal(made.status, 0, made.stderr);
    assert.equal(storedEvents().filter((ev) => 'trusted_timestamp' in ev).length, 1);

    await withClient(env, async (c) => {
      for (const n of [3, 4]) {
        const r = await stamp(c, agent, { event_type: 'new', n });
        assert.equal(r.isError, false, r.text);
        assert.equal(r.json.position, n);
        assert.equal('trusted_timestamp' in r.json.event, false);
      }
      const stored = storedEvents();
      assert.equal(stored.length, 4);
      assert.equal(stored.filter((ev) => 'trusted_timestamp' in ev).length, 1);
      const v = await c.tool('piqrypt_verify_chain', { agent_id: agent });
      assert.equal(v.json.valid, true);
      assert.equal(v.json.events_checked, 4);
      const exp = await exportAgent(c, agent);
      assert.equal(exp.chain_verification.valid, true);
      assert.equal(exp.events_count, 4);
      const sent = await c.tool('piqrypt_verify_chain', { events: exp.archive.events, agent_id: agent });
      assert.equal(sent.json.valid, true);
      const s = await c.tool('piqrypt_search_events', { agent_id: agent, limit: 10 });
      assert.equal(s.json.count, 4);
      assert.deepEqual(s.json.events.map((x) => x.position), [4, 3, 2, 1]);
      // (d) adding the key to an event on disk changes neither its hash nor the verdict
      const before = (await c.tool('piqrypt_search_events', { agent_id: agent })).json.events.map((x) => x.event_hash);
      storeEditor(home, agent).modify(0, (ev) => { ev.trusted_timestamp = { status: 'pending' }; });
      const after2 = (await c.tool('piqrypt_search_events', { agent_id: agent })).json.events.map((x) => x.event_hash);
      assert.deepEqual(after2, before);
      assert.equal((await c.tool('piqrypt_verify_chain', { agent_id: agent })).json.valid, true);
    });
  });

// ── 1.7.0 A2: log lines ─────────────────────────────────────────────────────
test('15. stderr of a stamp: no engine nonce line, one line with the event hash prefix', needsPython, LONG, async () => {
  const home = newHome();
  const c = new Client(envFor(home));
  try {
    await c.init();
    const marker = 'LOG-MARKER-5d21b7';
    const r = await stamp(c, 'logline', { event_type: 'decision', note: marker });
    assert.equal(r.isError, false, r.text);
    await new Promise((resolve) => setTimeout(resolve, 300));
    assert.ok(!c.stderr.includes('Event signed (hash'), c.stderr);
    assert.ok(!c.stderr.includes('[AISS]'), 'an engine INFO or HINT line reached stderr:\n' + c.stderr);
    const m = c.stderr.match(/^\[piqrypt-mcp\] stamped agent=logline position=1 hash=([0-9a-f]{12})$/m);
    assert.ok(m, 'the stamped line is missing:\n' + c.stderr);
    assert.equal(m[1], r.json.event_hash.slice(0, 12));
    assert.equal(c.stderr.split('stamped agent=').length - 1, 1, 'exactly one stamped line');
    assert.ok(c.stderr.includes('WARNING'), 'the key warning must still reach stderr');
    assert.ok(!c.stderr.includes(marker), 'a payload value was logged');
    const r2 = await stamp(c, 'logline', { event_type: 'decision', n: 2 });
    await new Promise((resolve) => setTimeout(resolve, 300));
    assert.match(c.stderr, new RegExp(`stamped agent=logline position=2 hash=${r2.json.event_hash.slice(0, 12)}`));
    // stdout stays clean: only the JSON-RPC answers (the client would have failed to parse otherwise)
  } finally { await c.close(); }
});

// ── 1.7.0 B: --report ───────────────────────────────────────────────────────
const runReportCli = (home, ...args) =>
  spawnSync(process.execPath, [SERVER, '--report', ...args], { env: envFor(home), encoding: 'utf8', timeout: 120000 });
const reportFiles = (home) => {
  const dir = join(home, '.aiss', 'reports');
  return existsSync(dir) ? readdirSync(dir).map((f) => join(dir, f)) : [];
};

test('16. --report: escaped, self-contained page with the verdict and the tip hash', needsPython, LONG, async () => {
  const home = newHome();
  const agent = 'report.agent';
  const payloads = [
    { event_type: 'decision', text: '<script>alert(1)</script>' },
    { event_type: 'result', text: '"quotes" & ampersand \'single\' <b>bold</b>', unicode: 'éàü 日本語 😀🔐' },
    { event_type: 'milestone', long: 'L'.repeat(6000) },
  ];
  let tip = '';
  await withClient(envFor(home), async (c) => {
    for (const p of payloads) {
      const r = await stamp(c, agent, p);
      assert.equal(r.isError, false, r.text);
      tip = r.json.event_hash;
    }
  });
  const run = runReportCli(home, agent, '--no-open');
  assert.equal(run.status, 0, run.stderr);
  const files = reportFiles(home);
  assert.equal(files.length, 1);
  assert.ok(files[0].startsWith(join(home, '.aiss', 'reports')));
  assert.match(files[0], /report-report_agent-\d{8}T\d{6}Z\.html$/);
  const html = readFileSync(files[0], 'utf8');
  assert.ok(!html.startsWith('﻿'), 'no BOM');
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), 'the payload is escaped');
  assert.ok(html.includes('&quot;quotes&quot; &amp; ampersand &#39;single&#39;'), 'quotes and ampersand are escaped');
  assert.ok(html.includes('日本語 😀🔐'), 'unicode is kept');
  assert.ok(html.includes(tip), 'the full tip hash is shown');
  assert.ok(html.includes('Chain valid: 3 events checked'));
  assert.ok(html.includes('truncated, '), 'a 6000 character payload is cut with a visible note');
  assert.ok(!html.includes('L'.repeat(4100)), 'the long payload is not shown whole');
  assert.ok(html.includes("Content-Security-Policy"));
  for (const banned of ['<script', 'onerror', 'onload', 'http://', 'https://', '<link', '<img', 'src=']) {
    assert.ok(!html.includes(banned), `the page contains ${banned}`);
  }
  assert.ok(html.indexOf('milestone') > html.indexOf('decision'), 'oldest event first');
  if (process.platform !== 'win32') assert.equal(statSync(files[0]).mode & 0o777, 0o600);
});

test('17. --report: a tampered chain is shown as INVALID with the position', needsPython, LONG, async () => {
  const home = newHome();
  const agent = 'report-bad';
  await withClient(envFor(home), async (c) => {
    for (let i = 0; i < 4; i++) assert.equal((await stamp(c, agent, { event_type: 'step', i })).isError, false);
  });
  storeEditor(home, agent).modify(1, (ev) => { ev.payload.i = 999; });
  const run = runReportCli(home, agent, '--no-open');
  assert.equal(run.status, 0, run.stderr);
  const html = readFileSync(reportFiles(home)[0], 'utf8');
  assert.ok(html.includes('Chain INVALID: first failure at position 2'), 'the failing position is named');
  assert.ok(!html.includes('Chain valid'));
});

test('18. --report --no-open prints only the path; the stdio server is not started', needsPython, LONG, async () => {
  const home = newHome();
  await withClient(envFor(home), async (c) => {
    assert.equal((await stamp(c, 'path-only', { n: 1 })).isError, false);
  });
  const run = runReportCli(home, 'path-only', '--no-open');
  assert.equal(run.status, 0, run.stderr);
  const lines = run.stdout.split(/\r?\n/).filter(Boolean);
  assert.equal(lines.length, 1, run.stdout);
  assert.ok(existsSync(lines[0]) && lines[0].endsWith('.html'));
  assert.ok(!run.stderr.includes('running on stdio') && !run.stdout.includes('running on stdio'));
  // the flag can come first
  const alt = spawnSync(process.execPath, [SERVER, '--report', 'path-only', '--no-open'],
    { env: envFor(home), encoding: 'utf8' });
  assert.equal(alt.status, 0);
});

test('19. --report: unknown agent or bad agent_id exits 1 and writes nothing', needsPython, LONG, async () => {
  const home = newHome();
  for (const bad of ['no-such-agent', '..\\x', 'a/b', 'a'.repeat(65), '']) {
    const run = runReportCli(home, bad, '--no-open');
    assert.equal(run.status, 1, `agent_id ${JSON.stringify(bad)}: ${run.stdout}${run.stderr}`);
    assert.equal(run.stdout.trim(), '');
    assert.ok(run.stderr.trim().length > 0, 'a message on stderr');
  }
  const missing = spawnSync(process.execPath, [SERVER, '--report'], { env: envFor(home), encoding: 'utf8' });
  assert.equal(missing.status, 1);
  assert.deepEqual(reportFiles(home), []);
});

test('20. report.ts never uses a shell', () => {
  const source = readFileSync(join(ROOT, 'src', 'report.ts'), 'utf8');
  assert.ok(!/shell\s*:\s*true/.test(source), 'shell: true');
  assert.ok(!/\bexec\s*\(/.test(source) && !/\bexecSync\s*\(/.test(source), 'exec( or execSync(');
  assert.ok(/spawn\(command, \[path\]/.test(source), 'the opener is started with an argument array');
});

// ── 21 ──────────────────────────────────────────────────────────────────────
// Raw JSON-RPC on stdio, no SDK client, protocol version 2024-11-05 (what older clients speak).
// The expected values are the answers of 1.7.0 (previous SDK line): the SDK upgrade must not
// change what a client sees.
test('21. raw JSON-RPC 2024-11-05: initialize, tools/list, stamp, verify, search, errors', needsPython, LONG, async () => {
  const home = newHome();
  const proc = spawn(process.execPath, [SERVER], { env: envFor(home), stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
  const exited = new Promise((r) => proc.on('exit', r));
  const lines = [];
  const waiting = new Map();
  let buffer = '';
  let stderr = '';
  proc.stdout.setEncoding('utf8');
  proc.stderr.setEncoding('utf8');
  proc.stderr.on('data', (d) => { stderr += d; });
  proc.stdout.on('data', (d) => {
    buffer += d;
    let i;
    while ((i = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, i);
      buffer = buffer.slice(i + 1);
      if (!line.trim()) continue;
      lines.push(line);
      const msg = JSON.parse(line);
      const w = waiting.get(msg.id);
      if (w) { waiting.delete(msg.id); w(msg); }
    }
  });
  let nextId = 100;
  const rpc = (method, params) => new Promise((resolveP, rejectP) => {
    const id = nextId++;
    const timer = setTimeout(() => rejectP(new Error(`timeout on ${method}`)), 600000);
    waiting.set(id, (m) => { clearTimeout(timer); resolveP(m); });
    const msg = { jsonrpc: '2.0', id, method };
    if (params !== undefined) msg.params = params;
    proc.stdin.write(JSON.stringify(msg) + '\n');
  });
  const call = (name, args) => rpc('tools/call', { name, arguments: args });
  const body = (m) => JSON.parse(m.result.content[0].text);
  const keys = (o) => Object.keys(o).sort();
  try {
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
    const init = await rpc('initialize', {
      protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test-client-a', version: '0.0.1' },
    });
    assert.equal(init.jsonrpc, '2.0');
    assert.deepEqual(init.result, {
      protocolVersion: '2024-11-05',
      capabilities: { tools: {} },
      serverInfo: { name: 'piqrypt-mcp-server', version: pkg.version },
    });
    proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');

    const list = await rpc('tools/list', {});
    assert.deepEqual(keys(list.result), ['tools']);
    assert.deepEqual(list.result.tools.map((t) => t.name), [
      'piqrypt_stamp_event', 'piqrypt_verify_chain', 'piqrypt_export_audit', 'piqrypt_search_events']);
    const byName = Object.fromEntries(list.result.tools.map((t) => [t.name, t]));
    for (const t of list.result.tools) {
      assert.deepEqual(keys(t), ['description', 'inputSchema', 'name']);
      assert.equal(typeof t.description, 'string');
      assert.equal(t.inputSchema.type, 'object');
    }
    assert.deepEqual(keys(byName.piqrypt_stamp_event.inputSchema.properties), ['agent_id', 'payload', 'previous_hash']);
    assert.deepEqual(byName.piqrypt_stamp_event.inputSchema.required, ['agent_id', 'payload']);
    assert.deepEqual(keys(byName.piqrypt_verify_chain.inputSchema.properties), ['agent_id', 'events']);
    assert.deepEqual(byName.piqrypt_verify_chain.inputSchema.required, []);
    assert.deepEqual(keys(byName.piqrypt_export_audit.inputSchema.properties), ['agent_id', 'certified', 'output_format']);
    assert.deepEqual(byName.piqrypt_export_audit.inputSchema.required, ['agent_id']);
    assert.deepEqual(keys(byName.piqrypt_search_events.inputSchema.properties),
      ['agent_id', 'contains', 'event_type', 'from_timestamp', 'full', 'limit', 'to_timestamp']);
    assert.equal(byName.piqrypt_search_events.inputSchema.required, undefined);

    const agent = 'raw-protocol';
    const s1 = await call('piqrypt_stamp_event', { agent_id: agent, payload: { event_type: 'decision', note: 'one' } });
    const s2 = await call('piqrypt_stamp_event', { agent_id: agent, payload: { event_type: 'decision', note: 'two' } });
    assert.deepEqual(keys(s1.result), ['content']);
    assert.equal(s1.result.content.length, 1);
    assert.equal(s1.result.content[0].type, 'text');
    assert.equal(s1.result.isError, undefined);
    const st1 = body(s1);
    const st2 = body(s2);
    assert.deepEqual(keys(st1), ['agent_id', 'algorithm', 'cryptographic_agent_id', 'event', 'event_hash',
      'key_protection', 'key_warning', 'position', 'previous_hash']);
    assert.deepEqual(keys(st1.event), ['agent_id', 'nonce', 'payload', 'previous_hash', 'signatures', 'timestamp', 'version']);
    assert.equal(st1.position, 1);
    assert.equal(st2.position, 2);
    assert.equal(st2.previous_hash, st1.event_hash);

    const v = body(await call('piqrypt_verify_chain', { agent_id: agent }));
    assert.deepEqual(keys(v), ['agent_id', 'cryptographic_agent_id', 'events_checked', 'source', 'valid']);
    assert.equal(v.valid, true);
    assert.equal(v.events_checked, 2);
    assert.equal(v.source, 'stored chain');

    const s = body(await call('piqrypt_search_events', { agent_id: agent, event_type: 'decision' }));
    assert.deepEqual(keys(s), ['count', 'events', 'full', 'order', 'total_matches', 'truncated']);
    assert.equal(s.count, 2);
    assert.deepEqual(keys(s.events[0]), ['agent_id', 'event_hash', 'event_type', 'payload', 'position', 'timestamp']);

    const unknown = await call('no_such_tool', { a: 1 });
    assert.deepEqual(unknown.result, { content: [{ type: 'text', text: 'Error: Unknown tool: no_such_tool' }], isError: true });
    const noArgs = await rpc('tools/call', { name: 'piqrypt_verify_chain' });
    assert.deepEqual(noArgs.error, { code: -32603, message: 'Missing arguments' });
    const badAgent = await call('piqrypt_stamp_event', { agent_id: 'bad id!', payload: {} });
    assert.equal(badAgent.result.isError, true);
    assert.match(badAgent.result.content[0].text, /^Error: invalid agent_id/);
    const noMethod = await rpc('no/such/method', {});
    assert.deepEqual(noMethod.error, { code: -32601, message: 'Method not found' });
    const ping = await rpc('ping');
    assert.deepEqual(ping.result, {});

    // stdout carries nothing but JSON-RPC messages
    for (const line of lines) assert.equal(JSON.parse(line).jsonrpc, '2.0');
    assert.ok(stderr.startsWith('PiQrypt MCP Server running on stdio'), stderr);
  } finally {
    proc.kill();
    await exited;
  }
});

// ── 22 ──────────────────────────────────────────────────────────────────────
// Floor for zod: older releases can exhaust memory while validating oversized collections
// (GHSA-mrhx-c7xc-m3w5). The SDK accepts zod 3.25 or 4, so only the direct dependency
// in package.json guarantees the floor for users.
test('22. the resolved zod version is 4.6.6 or newer', () => {
  const resolved = JSON.parse(readFileSync(join(ROOT, 'node_modules', 'zod', 'package.json'), 'utf8')).version;
  const [major, minor, patch] = resolved.split('.').map((n) => parseInt(n, 10));
  assert.ok(
    major > 4 || (major === 4 && (minor > 6 || (minor === 6 && patch >= 6))),
    `zod ${resolved} is below 4.6.6`);
  const declared = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).dependencies.zod;
  assert.equal(declared, '^4.6.6', 'package.json must declare zod ^4.6.6');
});

// ── real home untouched ─────────────────────────────────────────────────────
after(() => {
  assert.equal(snapshot(join(REAL_HOME, '.piqrypt')), REAL_BEFORE.piqrypt, 'the real .piqrypt changed');
  assert.equal(snapshot(join(REAL_HOME, '.aiss')), REAL_BEFORE.aiss, 'the real .aiss changed');
  assert.equal(snapshot(join(REAL_HOME, '.piqrypt-mcp')), REAL_BEFORE.mcp, 'the real .piqrypt-mcp changed');
});
