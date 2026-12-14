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
import { createHash } from 'node:crypto';
import {
  copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';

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

// ── OS keystore under test ─────────────────────────────────────────────────
// The keyring package reads its backend from keyringrc.cfg (LOCALAPPDATA\Python Keyring on
// Windows, XDG_CONFIG_HOME/python_keyring elsewhere). Every test home gets such a file, so the
// real keystore of the machine is never reached: "none" = a backend that is unusable by design,
// "fake" = a file-backed fake (test/fixtures/fake_keyring).
const FIXTURES = join(ROOT, 'test', 'fixtures');
const FAKE_KEYRING_DIR = join(FIXTURES, 'fake_keyring');
const CRASH_RUN = join(FIXTURES, 'crash_run.py');
const KEYSTORE_SERVICE = 'piqrypt-mcp-server';

function keyringConfig(home, backend) {
  const text = backend === 'fake'
    ? `[backend]\ndefault-keyring=piqrypt_fake_keyring.FakeKeyring\nkeyring-path=${FAKE_KEYRING_DIR}\n`
    : backend === 'missing'
      ? '[backend]\ndefault-keyring=no_such_keystore_module.Keyring\n'
      : '[backend]\ndefault-keyring=keyring.backends.null.Keyring\n';
  for (const dir of ['Python Keyring', 'python_keyring']) {
    mkdirSync(join(home, 'cfg', dir), { recursive: true });
    writeFileSync(join(home, 'cfg', dir, 'keyringrc.cfg'), text, 'utf8');
  }
}

/**
 * Environment of a server run. By default new agents may be created with clear keys
 * (PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS=1) and no keystore exists: this is the behaviour most
 * tests need. Tests of the keystore use fakeEnv(). A value of undefined in `extra` removes
 * the variable.
 */
function envFor(home, extra = {}) {
  const env = { ...process.env };
  for (const k of ['PIQRYPT_KEY_PASSPHRASE', 'PIQRYPT_PYTHON', 'PIQRYPT_MCP_HOME',
    'PIP_FIND_LINKS', 'PIP_NO_INDEX', 'PIP_INDEX_URL', 'PYTHON_KEYRING_BACKEND',
    'FAKE_KEYSTORE_MODE', 'PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS']) delete env[k];
  if (!existsSync(join(home, 'cfg'))) keyringConfig(home, 'none');
  Object.assign(env, {
    HOME: home, USERPROFILE: home, PIQRYPT_MCP_HOME: join(home, 'mcp'),
    LOCALAPPDATA: join(home, 'cfg'), XDG_CONFIG_HOME: join(home, 'cfg'),
    FAKE_KEYSTORE_FILE: join(home, 'fake-keystore.json'),
    PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS: '1',
  });
  if (PY) env.PIQRYPT_PYTHON = PY;
  Object.assign(env, extra);
  for (const k of Object.keys(env)) if (env[k] === undefined) delete env[k];
  return env;
}

/** Environment with the fake keystore selected and the clear-keys opt-out removed. */
function fakeEnv(home, extra = {}) {
  keyringConfig(home, 'fake');
  return envFor(home, { PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS: undefined, ...extra });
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
  async init(clientInfo = { name: 'e2e', version: '1' }) {
    const result = await this.request('initialize', {
      protocolVersion: '2024-11-05', capabilities: {}, clientInfo,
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

async function withClient(env, fn, clientInfo) {
  const c = new Client(env);
  try { await c.init(clientInfo); return await fn(c); } finally { await c.close(); }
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

// ── keystore tests: helpers ─────────────────────────────────────────────────
const NO_PASSPHRASE = "This agent's private keys are stored unencrypted. Run piqrypt-mcp-server --protect <agent_id> (or npx -y @piqrypt/mcp-server --protect <agent_id> if you start the server with npx) to encrypt them.";
const CREATED_CLEAR = 'This agent was created with PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS set: its keys are stored unencrypted. Run piqrypt-mcp-server --protect <agent_id> (or npx -y @piqrypt/mcp-server --protect <agent_id> if you start the server with npx) to encrypt them.';

function storageOf(agent) {
  if (/^[A-Za-z0-9_-]{1,64}$/.test(agent)) return agent;
  return 'x-' + createHash('sha256').update(agent, 'utf8').digest('hex').slice(0, 48);
}
const agentDirOf = (home, agent) => join(home, '.aiss', 'agents', storageOf(agent));
const markerPath = (home, agent) => join(agentDirOf(home, agent), 'bridge_agent.json');
const readMarker = (home, agent) => JSON.parse(readFileSync(markerPath(home, agent), 'utf8'));
const writeMarker = (home, agent, obj) => writeFileSync(markerPath(home, agent), JSON.stringify(obj), 'utf8');

function readStore(home) {
  try { return JSON.parse(readFileSync(join(home, 'fake-keystore.json'), 'utf8')); } catch { return {}; }
}
const storeEntries = (home) => Object.entries(readStore(home)[KEYSTORE_SERVICE] ?? {});
function setStoreEntry(home, user, secret) {
  const data = readStore(home);
  (data[KEYSTORE_SERVICE] ??= {})[user] = secret;
  writeFileSync(join(home, 'fake-keystore.json'), JSON.stringify(data), 'utf8');
}
function removeStoreEntry(home, user) {
  const data = readStore(home);
  delete (data[KEYSTORE_SERVICE] ??= {})[user];
  writeFileSync(join(home, 'fake-keystore.json'), JSON.stringify(data), 'utf8');
}

function walkFiles(dir) {
  const out = [];
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) walk(p); else out.push(p);
    }
  };
  if (existsSync(dir)) walk(dir);
  return out.sort();
}
/** Names, sizes and content digests of everything under a folder: equal snapshots = no change. */
function snapshotDir(dir) {
  return walkFiles(dir).map((p) =>
    `${p.slice(dir.length)} ${statSync(p).size} ${createHash('sha256').update(readFileSync(p)).digest('hex')}`).join('\n');
}
const KEYFILES = ['private.key.enc', 'private_pq.key.enc', 'private_hybrid.key.json'];
const keyFilesIn = (dir) => KEYFILES.filter((f) => existsSync(join(dir, f)));

function lastJson(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.startsWith('{'));
  return lines.length ? JSON.parse(lines[lines.length - 1]) : undefined;
}
/** One bridge command with a fault injected at a named point (test/fixtures/crash_run.py). */
function runFault(env, points, command, params) {
  const r = spawnSync(PY, ['-I', '-X', 'utf8', CRASH_RUN, join(ROOT, 'src', 'python', 'bridge.py'), points],
    { input: JSON.stringify({ command, params }), env, encoding: 'utf8', timeout: 300000, windowsHide: true });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr, json: lastJson(r.stdout || '') };
}
const protectCli = (env, agent) =>
  spawnSync(process.execPath, [SERVER, '--protect', agent], { env, encoding: 'utf8', timeout: 300000 });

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
    // the first-run venv also holds the keyring package (OS keystore access)
    assert.match(setup.stdout, /OS keystore support: keyring 25\./);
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
  const marker = 'PAYLOAD-MARKER-8f3a1c';

  // created with the explicit opt-out (the test environment sets it): its own warning text
  const first = new Client(envFor(home));
  try {
    await first.init();
    const r = await stamp(first, 'clear.agent', { secret_note: marker });
    assert.equal(r.json.key_protection, 'none');
    assert.equal(r.json.key_source, 'none');
    assert.equal(r.json.key_warning, CREATED_CLEAR);
    await new Promise((resolve) => setTimeout(resolve, 200));
    assert.ok(first.stderr.includes('WARNING'), 'the bridge warning reaches the server stderr');
    assert.ok(!first.stderr.includes(marker), 'a payload value was logged');
  } finally { await first.close(); }

  // an agent of 1.7.0 (marker without key_source) gets the other text
  writeMarker(home, 'clear.agent', { agent_id: 'clear.agent', format: 1 });

  // passphrase set later: the old agent keeps its clear keys and is told so
  const later = new Client(envFor(home, { PIQRYPT_KEY_PASSPHRASE: PASSPHRASE }));
  try {
    await later.init();
    const old = await stamp(later, 'clear.agent', { n: 2 });
    assert.equal(old.json.key_protection, 'none');
    assert.equal(old.json.key_source, 'none');
    assert.equal(old.json.key_warning, NO_PASSPHRASE);
    // a new agent gets encrypted keys and no warning
    const fresh = await stamp(later, 'sealed', { n: 1 });
    assert.equal(fresh.json.key_protection, 'encrypted');
    assert.equal(fresh.json.key_source, 'env');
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
  // 1.8.0: the payload text lives in the JSON data block, where < > & are written as \\uXXXX
  // (it was HTML-escaped text before the page had a script); the script shows it as text.
  const data16 = dataBlock(html);
  assert.ok(html.includes('\\u003cscript\\u003ealert(1)\\u003c/script\\u003e'), 'the payload is escaped in the data block');
  assert.ok(data16.rows[0].x.includes('<script>alert(1)</script>'), 'the data holds the exact payload text');
  assert.ok(data16.rows[1].x.includes('"quotes" & ampersand \'single\' <b>bold</b>'), 'quotes and ampersand survive');
  assert.ok(html.includes('日本語 😀🔐'), 'unicode is kept');
  assert.ok(html.includes(tip), 'the full tip hash is shown');
  assert.ok(html.includes('Chain valid: 3 events checked'));
  // the note text "truncated, N more characters, see the export" is now written by the page script
  // (test 66 runs it); the data carries the number of characters that were cut.
  assert.ok(data16.rows[2].xt > 1900 && data16.rows[2].xt < 2100, 'a 6000 character payload is cut and counted');
  assert.ok(!html.includes('L'.repeat(4100)), 'the long payload is not shown whole');
  assert.ok(html.includes("Content-Security-Policy"));
  // 1.8.0: '<script' is no longer banned (the page has exactly one script, checked in test 65 and
  // pinned by hash); the other bans stay.
  for (const banned of ['onerror', 'onload', 'http://', 'https://', '<link', '<img', 'src=']) {
    assert.ok(!html.includes(banned), `the page contains ${banned}`);
  }
  // the data rows are stored oldest first (the script shows the newest first)
  assert.ok(html.indexOf('milestone') > html.indexOf('decision'), 'oldest event first in the data');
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
      'key_protection', 'key_source', 'key_warning', 'position', 'previous_hash']);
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

// ═══ 1.8.0 lot 1: key protection by default ═══════════════════════════════════
// A fake keystore (test/fixtures/fake_keyring) stands for the OS keystore: the keyring package
// is pointed at it by its own configuration file, so no test touches a real keystore. Faults
// are injected by test/fixtures/crash_run.py, which patches the bridge from outside.

// ── 23 ──────────────────────────────────────────────────────────────────────
test('23. a new agent gets encrypted keys, their secret kept in the OS keystore; a new process reopens it',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = fakeEnv(home);
    const agent = 'ks-agent';
    let secret;
    const first = new Client(env);
    try {
      await first.init();
      const r = await stamp(first, agent, { n: 1 });
      assert.equal(r.isError, false, r.text);
      assert.equal(r.json.key_protection, 'encrypted');
      assert.equal(r.json.key_source, 'os-keystore');
      assert.equal(r.json.key_warning, undefined);
      assert.equal(r.json.position, 1);
      const entries = storeEntries(home);
      assert.equal(entries.length, 1);
      const marker = readMarker(home, agent);
      assert.deepEqual(Object.keys(marker).sort(), ['agent_id', 'format', 'key_source', 'keystore_user']);
      assert.equal(marker.agent_id, agent); // all that 1.7.0 reads from the marker
      assert.equal(marker.format, 1);
      assert.equal(marker.key_source, 'os-keystore');
      assert.equal(entries[0][0], marker.keystore_user);
      assert.match(marker.keystore_user, new RegExp(`^${agent}:[0-9a-f]{32}$`));
      secret = entries[0][1];
      assert.ok(secret.length >= 32);
      const dir = agentDirOf(home, agent);
      assert.deepEqual(keyFilesIn(dir), ['private.key.enc', 'private_pq.key.enc']);
      assert.ok(!first.stderr.includes(secret), 'the secret was logged');
    } finally { await first.close(); }

    await withClient(env, async (c) => {
      const r = await stamp(c, agent, { n: 2 });
      assert.equal(r.isError, false, r.text);
      assert.equal(r.json.position, 2);
      assert.equal(r.json.key_source, 'os-keystore');
      const v = await c.tool('piqrypt_verify_chain', { agent_id: agent });
      assert.equal(v.json.valid, true);
      assert.equal(v.json.events_checked, 2);
      assert.ok(!c.stderr.includes(secret), 'the secret was logged');
    });
    for (const file of walkFiles(join(home, '.aiss'))) {
      assert.ok(!readFileSync(file).includes(Buffer.from(secret)), `the secret is in ${file}`);
    }

    // the same agent name in a second data home of the same OS account: its own entry
    const home2 = newHome();
    const env2 = fakeEnv(home2, { FAKE_KEYSTORE_FILE: join(home, 'fake-keystore.json') });
    await withClient(env2, async (c) => {
      const r = await stamp(c, agent, { n: 1 });
      assert.equal(r.isError, false, r.text);
      assert.equal(r.json.key_source, 'os-keystore');
    });
    const both = storeEntries(home);
    assert.equal(both.length, 2);
    assert.equal(both.find(([user]) => user === readMarker(home, agent).keystore_user)[1], secret);
    assert.notEqual(readMarker(home2, agent).keystore_user, readMarker(home, agent).keystore_user);
  });

// ── 24 ──────────────────────────────────────────────────────────────────────
test('24. keystore-protected agent: missing secret, wrong secret, no fallback to the environment',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = fakeEnv(home);
    const agent = 'ks-lost';
    await withClient(env, async (c) => { assert.equal((await stamp(c, agent, { n: 1 })).isError, false); });
    const [[user, secret]] = storeEntries(home);

    removeStoreEntry(home, user);
    for (const extra of [{}, { PIQRYPT_KEY_PASSPHRASE: 'an environment passphrase' }]) {
      await withClient(fakeEnv(home, extra), async (c) => {
        const r = await stamp(c, agent, { n: 2 });
        assert.equal(r.isError, true);
        assert.match(r.text, /protected by the keystore of the machine where they were created/);
        assert.match(r.text, /its secret is not in the keystore/);
        assert.match(r.text, /--restore-secret ks-lost/);
        assert.match(r.text, /--backup-secret ks-lost/);
        assert.ok(!r.text.includes(secret));
      });
    }

    setStoreEntry(home, user, 'another secret that does not open the keys');
    await withClient(env, async (c) => {
      const r = await stamp(c, agent, { n: 2 });
      assert.equal(r.isError, true);
      assert.match(r.text, /the secret in the keystore does not open the keys/);
      assert.match(r.text, /--restore-secret/);
    });

    // keystore unusable: unavailable, not a crash and not a hang
    setStoreEntry(home, user, secret);
    await withClient(fakeEnv(home, { FAKE_KEYSTORE_MODE: 'fail-get' }), async (c) => {
      const r = await stamp(c, agent, { n: 2 });
      assert.equal(r.isError, true);
      assert.match(r.text, /the keystore cannot be used/);
    });
    keyringConfig(home, 'none');
    await withClient(envFor(home), async (c) => {
      const r = await stamp(c, agent, { n: 2 });
      assert.equal(r.isError, true);
      assert.match(r.text, /no usable keystore backend/);
    });

    // the secret back: everything works, and nothing was written meanwhile
    await withClient(fakeEnv(home), async (c) => {
      const r = await stamp(c, agent, { n: 2 });
      assert.equal(r.isError, false, r.text);
      assert.equal(r.json.position, 2);
    });
  });

// ── 25 ──────────────────────────────────────────────────────────────────────
test('25. order of the secret sources, refusal when none is available, explicit opt-out',
  needsPython, LONG, async () => {
    // a. the environment passphrase wins over an available keystore
    const homeA = newHome();
    await withClient(fakeEnv(homeA, { PIQRYPT_KEY_PASSPHRASE: PASSPHRASE }), async (c) => {
      const r = await stamp(c, 'env-first', { n: 1 });
      assert.equal(r.isError, false, r.text);
      assert.equal(r.json.key_protection, 'encrypted');
      assert.equal(r.json.key_source, 'env');
      assert.equal(r.json.key_warning, undefined);
    });
    assert.equal(storeEntries(homeA).length, 0);
    assert.equal(readMarker(homeA, 'env-first').key_source, 'env');

    // c. nothing available: refused, naming the three ways out; nothing is created
    for (const backend of ['none', 'missing']) {
      const home = newHome();
      keyringConfig(home, backend);
      await withClient(envFor(home, { PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS: undefined }), async (c) => {
        const r = await stamp(c, 'refused', { n: 1 });
        assert.equal(r.isError, true);
        assert.match(r.text, /PIQRYPT_KEY_PASSPHRASE/);
        assert.match(r.text, /OS keystore/);
        assert.match(r.text, /PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS=1/);
      });
      const dir = agentDirOf(home, 'refused');
      assert.deepEqual(keyFilesIn(dir), []);
      assert.equal(existsSync(join(dir, 'identity.json')), false);
      assert.equal(existsSync(join(dir, 'bridge_agent.json')), false);
    }

    // the opt-out: keys in clear, with the warning of that case
    const homeC = newHome();
    keyringConfig(homeC, 'none');
    await withClient(envFor(homeC), async (c) => {
      const r = await stamp(c, 'opt-out', { n: 1 });
      assert.equal(r.isError, false, r.text);
      assert.equal(r.json.key_protection, 'none');
      assert.equal(r.json.key_source, 'none');
      assert.equal(r.json.key_warning, CREATED_CLEAR);
      assert.equal(readMarker(homeC, 'opt-out').key_source, 'none');
    });
    assert.deepEqual(keyFilesIn(agentDirOf(homeC, 'opt-out')), ['private_hybrid.key.json']);

    // an available keystore still comes before the opt-out
    const homeD = newHome();
    await withClient(fakeEnv(homeD, { PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS: '1' }), async (c) => {
      const r = await stamp(c, 'both', { n: 1 });
      assert.equal(r.json.key_source, 'os-keystore');
    });
  });

// ── 26 ──────────────────────────────────────────────────────────────────────
test('26. a keystore that fails while creating an agent leaves nothing behind',
  needsPython, LONG, async () => {
    for (const mode of ['drop-set', 'mismatch', 'fail-set', 'fail-get']) {
      const home = newHome();
      const agent = 'half-' + mode.replace('-', '');
      await withClient(fakeEnv(home, { FAKE_KEYSTORE_MODE: mode }), async (c) => {
        const r = await stamp(c, agent, { n: 1 });
        assert.equal(r.isError, true, mode);
        assert.match(r.text, /PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS=1/);
      });
      const dir = agentDirOf(home, agent);
      assert.deepEqual(storeEntries(home), [], mode);
      assert.deepEqual(keyFilesIn(dir), [], mode);
      assert.equal(existsSync(join(dir, 'identity.json')), false, mode);
      assert.equal(existsSync(join(dir, 'bridge_agent.json')), false, mode);
      // the keystore works again: the same agent is created normally
      await withClient(fakeEnv(home), async (c) => {
        const r = await stamp(c, agent, { n: 1 });
        assert.equal(r.isError, false, r.text);
        assert.equal(r.json.key_source, 'os-keystore');
      });
      assert.equal(storeEntries(home).length, 1, mode);
    }

    // with the opt-out, a failing keystore gives clear keys (the user asked for it)
    const homeU = newHome();
    await withClient(fakeEnv(homeU, { FAKE_KEYSTORE_MODE: 'mismatch', PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS: '1' }), async (c) => {
      const r = await stamp(c, 'fallback', { n: 1 });
      assert.equal(r.isError, false, r.text);
      assert.equal(r.json.key_source, 'none');
    });
    assert.deepEqual(storeEntries(homeU), []);

    // a keystore that stores a wrong value and cannot delete: the marker keeps the pointer,
    // and the next attempt removes the entry
    const home = newHome();
    await withClient(fakeEnv(home, { FAKE_KEYSTORE_MODE: 'mismatch-nodelete' }), async (c) => {
      const r = await stamp(c, 'stuck', { n: 1 });
      assert.equal(r.isError, true);
    });
    const stuck = storeEntries(home);
    assert.equal(stuck.length, 1);
    assert.equal(readMarker(home, 'stuck').keystore_user, stuck[0][0]);
    await withClient(fakeEnv(home), async (c) => {
      const r = await stamp(c, 'stuck', { n: 1 });
      assert.equal(r.isError, false, r.text);
      assert.equal(r.json.position, 1);
    });
    const after = storeEntries(home);
    assert.equal(after.length, 1);
    assert.notEqual(after[0][0], stuck[0][0], 'the orphan entry was not removed');
  });

// ── 27 ──────────────────────────────────────────────────────────────────────
test('27. a keystore that never answers is bounded by a timeout, never a hang',
  needsPython, LONG, async () => {
    const home = newHome();
    const hang = fakeEnv(home, { FAKE_KEYSTORE_MODE: 'hang' });
    const t0 = Date.now();
    const r = runFault(hang, 'timeout=1', 'stamp', { agent_id: 'slow', payload: { n: 1 } });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.json.error, /PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS=1/);
    assert.match(r.json.error, /did not answer/);
    assert.ok(Date.now() - t0 < 60000, 'the call took too long');
    const dir = agentDirOf(home, 'slow');
    assert.deepEqual(keyFilesIn(dir), []);
    assert.equal(existsSync(join(dir, 'bridge_agent.json')), false);

    // opening an agent whose keystore hangs: an error, and the agent folder is untouched
    await withClient(fakeEnv(home), async (c) => { assert.equal((await stamp(c, 'slow', { n: 1 })).isError, false); });
    const before = snapshotDir(agentDirOf(home, 'slow'));
    const t1 = Date.now();
    const o = runFault(hang, 'timeout=1', 'stamp', { agent_id: 'slow', payload: { n: 2 } });
    assert.equal(o.status, 0, o.stderr);
    assert.match(o.json.error, /protected by the keystore of the machine where they were created/);
    assert.match(o.json.error, /did not answer/);
    assert.ok(Date.now() - t1 < 60000);
    assert.equal(snapshotDir(agentDirOf(home, 'slow')), before);
  });

// ── 28 ──────────────────────────────────────────────────────────────────────
test('28. creation interrupted at every step: no secret lost, no secret orphaned, the next stamp recovers',
  needsPython, LONG, async () => {
    const cases = [
      // point, expected exit status, state after the fault
      ['ks_set_before', 137, { identity: false, entries: 0 }],
      ['ks_set_after', 137, { identity: false, entries: 1 }],
      ['engine_crash_between_keys', 137, { identity: false, entries: 1 }],
      ['engine_crash_after', 137, { identity: true, entries: 1 }],
      ['engine_before', 0, { identity: false, entries: 0, cleaned: true }],
      ['engine_after', 0, { identity: true, entries: 1 }],
    ];
    for (const [point, status, state] of cases) {
      const home = newHome();
      const env = fakeEnv(home);
      const agent = 'cut';
      const r = runFault(env, point, 'stamp', { agent_id: agent, payload: { n: 1 } });
      assert.equal(r.status, status, `${point}: ${r.stderr}`);
      const dir = agentDirOf(home, agent);
      assert.equal(existsSync(join(dir, 'identity.json')), state.identity, point);
      assert.equal(storeEntries(home).length, state.entries, point);
      if (state.cleaned) {
        assert.equal(existsSync(join(dir, 'bridge_agent.json')), false, point);
      } else {
        const marker = readMarker(home, agent);
        assert.equal(marker.key_source, 'os-keystore', point); // the pointer is there before the secret
        if (state.entries) assert.equal(storeEntries(home)[0][0], marker.keystore_user, point);
      }
      if (point === 'engine_after') assert.match(r.json.error, /identity was written/);
      const oldUser = state.entries ? storeEntries(home)[0][0] : undefined;

      await withClient(env, async (c) => {
        const s = await stamp(c, agent, { n: 2 });
        assert.equal(s.isError, false, `${point}: ${s.text}`);
        assert.equal(s.json.position, 1, point);
        assert.equal(s.json.key_source, 'os-keystore', point);
        const s2 = await stamp(c, agent, { n: 3 });
        assert.equal(s2.json.position, 2, point);
        const v = await c.tool('piqrypt_verify_chain', { agent_id: agent });
        assert.equal(v.json.valid, true, point);
      });
      const entries = storeEntries(home);
      assert.equal(entries.length, 1, `${point}: orphan or missing entry`);
      assert.equal(entries[0][0], readMarker(home, agent).keystore_user, point);
      if (state.identity) {
        assert.equal(entries[0][0], oldUser, `${point}: a complete agent keeps its entry`);
      } else if (oldUser) {
        assert.notEqual(entries[0][0], oldUser, `${point}: the abandoned entry was not removed`);
      }
    }
  });

// ── 29 ──────────────────────────────────────────────────────────────────────
test('29. cleanup never touches an agent that has signed, or one whose identity cannot be read',
  needsPython, LONG, async () => {
    // an interrupted creation, then events appear in the folder: nothing is removed
    const home = newHome();
    const env = fakeEnv(home);
    const agent = 'guarded';
    const cut = runFault(env, 'ks_set_after', 'stamp', { agent_id: agent, payload: { n: 1 } });
    assert.equal(cut.status, 137);
    const dir = agentDirOf(home, agent);
    mkdirSync(join(dir, 'events', 'plain'), { recursive: true });
    writeFileSync(join(dir, 'events', 'plain', '2026-01.json'), '[]', 'utf8');
    const before = snapshotDir(dir);
    const entriesBefore = JSON.stringify(storeEntries(home));
    await withClient(env, async (c) => {
      const r = await stamp(c, agent, { n: 2 });
      assert.equal(r.isError, true);
      assert.match(r.text, /interrupted/);
      assert.match(r.text, /events are already stored/);
      assert.match(r.text, /nothing was changed/);
    });
    assert.equal(snapshotDir(dir), before);
    assert.equal(JSON.stringify(storeEntries(home)), entriesBefore);

    // the same with the encrypted-events folder
    rmSync(join(dir, 'events', 'plain', '2026-01.json'));
    mkdirSync(join(dir, 'events', 'encrypted'), { recursive: true });
    writeFileSync(join(dir, 'events', 'encrypted', 'x.enc'), 'x', 'utf8');
    const before2 = snapshotDir(dir);
    await withClient(env, async (c) => { assert.equal((await stamp(c, agent, { n: 3 })).isError, true); });
    assert.equal(snapshotDir(dir), before2);

    // identity.json present but not readable: an explicit error, nothing changed
    const home2 = newHome();
    const env2 = fakeEnv(home2);
    const cut2 = runFault(env2, 'engine_crash_after', 'stamp', { agent_id: agent, payload: { n: 1 } });
    assert.equal(cut2.status, 137);
    const dir2 = agentDirOf(home2, agent);
    writeFileSync(join(dir2, 'identity.json'), '{ not json', 'utf8');
    const before3 = snapshotDir(dir2);
    const entries3 = JSON.stringify(storeEntries(home2));
    await withClient(env2, async (c) => {
      const r = await stamp(c, agent, { n: 2 });
      assert.equal(r.isError, true);
      assert.match(r.text, /identity file of this agent is unreadable/);
    });
    assert.equal(snapshotDir(dir2), before3);
    assert.equal(JSON.stringify(storeEntries(home2)), entries3);
  });

// ── 30 ──────────────────────────────────────────────────────────────────────
test('30. --protect: encrypts a clear-key agent in place, idempotent, finishes a leftover',
  needsPython, LONG, async () => {
    const home = newHome();
    const agent = 'to-protect';
    await withClient(envFor(home), async (c) => {
      for (let n = 1; n <= 2; n++) assert.equal((await stamp(c, agent, { n })).json.key_source, 'none');
    });
    const dir = agentDirOf(home, agent);
    const clearCopy = join(home, 'clear-copy.json');
    copyFileSync(join(dir, 'private_hybrid.key.json'), clearCopy);
    const events = snapshotDir(join(dir, 'events'));

    const env = fakeEnv(home);
    const done = protectCli(env, agent);
    assert.equal(done.status, 0, done.stderr);
    assert.match(done.stdout, /the keys are now encrypted \(secret kept in the keystore of this machine\)/);
    assert.match(done.stdout, /does not securely erase/);
    assert.deepEqual(keyFilesIn(dir), ['private.key.enc', 'private_pq.key.enc']);
    assert.deepEqual(readdirSync(dir).filter((f) => f.endsWith('.new') || f.endsWith('.tmp')), []);
    const marker = readMarker(home, agent);
    assert.equal(marker.key_source, 'os-keystore');
    assert.equal(storeEntries(home).length, 1);
    assert.equal(storeEntries(home)[0][0], marker.keystore_user);
    assert.equal(snapshotDir(join(dir, 'events')), events, 'the chain was modified');
    const secret = storeEntries(home)[0][1];
    assert.ok(!done.stdout.includes(secret) && !done.stderr.includes(secret));

    await withClient(env, async (c) => {
      const r = await stamp(c, agent, { n: 3 });
      assert.equal(r.isError, false, r.text);
      assert.equal(r.json.key_protection, 'encrypted');
      assert.equal(r.json.key_source, 'os-keystore');
      assert.equal(r.json.key_warning, undefined);
      assert.equal(r.json.position, 3);
      const v = await c.tool('piqrypt_verify_chain', { agent_id: agent });
      assert.equal(v.json.valid, true); // the same keys: one valid chain across the change
      assert.equal(v.json.events_checked, 3);
    });

    // idempotent: nothing changes
    const settled = snapshotDir(dir);
    const again = protectCli(env, agent);
    assert.equal(again.status, 0, again.stderr);
    assert.match(again.stdout, /already encrypted/);
    assert.equal(snapshotDir(dir), settled);
    assert.equal(storeEntries(home).length, 1);

    // a leftover clear file (a copy of the very keys) is removed after the encrypted ones are checked
    copyFileSync(clearCopy, join(dir, 'private_hybrid.key.json'));
    const cleaned = protectCli(env, agent);
    assert.equal(cleaned.status, 0, cleaned.stderr);
    assert.match(cleaned.stdout, /leftover clear key file was deleted/);
    assert.deepEqual(keyFilesIn(dir), ['private.key.enc', 'private_pq.key.enc']);
    // a clear file of other keys is never trusted: refused, and kept
    writeFileSync(join(dir, 'private_hybrid.key.json'),
      JSON.stringify({ format: 'piqrypt-mcp-clear-hybrid-1', ed25519: 'AAAA', ml_dsa_65: 'AAAA' }), 'utf8');
    const mismatch = protectCli(env, agent);
    assert.equal(mismatch.status, 1);
    assert.match(mismatch.stderr, /do not match/);
    assert.ok(existsSync(join(dir, 'private_hybrid.key.json')));

    // not an MCP tool
    await withClient(env, async (c) => {
      const list = await c.request('tools/list');
      assert.ok(!JSON.stringify(list.tools).toLowerCase().includes('protect'));
    });
  });

// ── 31 ──────────────────────────────────────────────────────────────────────
test('31. --protect refuses or fails cleanly: the clear file and the marker stay untouched',
  needsPython, LONG, async () => {
    const make = async (agent) => {
      const home = newHome();
      await withClient(envFor(home), async (c) => { assert.equal((await stamp(c, agent, { n: 1 })).isError, false); });
      return home;
    };
    const untouched = (home, agent, snap) => {
      const dir = agentDirOf(home, agent);
      assert.equal(snapshotDir(dir), snap);
      assert.deepEqual(keyFilesIn(dir), ['private_hybrid.key.json']);
    };

    // no secret available at all
    let home = await make('cp1');
    let snap = snapshotDir(agentDirOf(home, 'cp1'));
    let r = protectCli(envFor(home), 'cp1');
    assert.equal(r.status, 1);
    assert.match(r.stderr, /no secret is available/);
    assert.match(r.stderr, /PIQRYPT_KEY_PASSPHRASE/);
    untouched(home, 'cp1', snap);

    // an environment secret that is too short, or blank
    for (const bad of ['short', '   ', '1234567']) {
      r = protectCli(envFor(home, { PIQRYPT_KEY_PASSPHRASE: bad }), 'cp1');
      assert.equal(r.status, 1, JSON.stringify(bad));
      assert.match(r.stderr, /blank|at least 8 characters/);
      untouched(home, 'cp1', snap);
    }
    // eight characters after normalisation are enough, and the environment source is used
    r = protectCli(envFor(home, { PIQRYPT_KEY_PASSPHRASE: '12345678' }), 'cp1');
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /PIQRYPT_KEY_PASSPHRASE/);
    assert.equal(readMarker(home, 'cp1').key_source, 'env');
    assert.deepEqual(keyFilesIn(agentDirOf(home, 'cp1')), ['private.key.enc', 'private_pq.key.enc']);
    await withClient(envFor(home, { PIQRYPT_KEY_PASSPHRASE: '12345678' }), async (c) => {
      const s = await stamp(c, 'cp1', { n: 2 });
      assert.equal(s.json.key_source, 'env');
      assert.equal(s.json.position, 2);
    });
    await withClient(envFor(home), async (c) => {
      const s = await stamp(c, 'cp1', { n: 3 });
      assert.equal(s.isError, true);
      assert.match(s.text, /PIQRYPT_KEY_PASSPHRASE/);
    });

    // a keystore that fails halfway: entry removed, marker restored, clear file untouched
    for (const mode of ['mismatch', 'fail-set', 'drop-set']) {
      home = await make('cp2');
      snap = snapshotDir(agentDirOf(home, 'cp2'));
      r = protectCli(fakeEnv(home, { FAKE_KEYSTORE_MODE: mode }), 'cp2');
      assert.equal(r.status, 1, mode);
      assert.match(r.stderr, /the agent was not changed/);
      assert.deepEqual(storeEntries(home), [], mode);
      untouched(home, 'cp2', snap);
    }

    // nothing to protect
    home = newHome();
    r = protectCli(fakeEnv(home), 'ghost');
    assert.equal(r.status, 1);
    assert.match(r.stderr, /does not exist/);
    r = protectCli(fakeEnv(home), 'bad id!');
    assert.equal(r.status, 1);
    r = spawnSync(process.execPath, [SERVER, '--protect'], { env: fakeEnv(home), encoding: 'utf8' });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /Usage/);
  });

// ── 32 ──────────────────────────────────────────────────────────────────────
test('32. --protect interrupted at each step: the agent keeps working, a second run completes',
  needsPython, LONG, async () => {
    const points = [
      // point, key_source seen by a stamp right after the interruption
      ['ks_set_after', 'none'], // pointer written, secret stored, nothing encrypted yet
      ['replace_1', 'none'], // encrypted files written under temporary names only
      ['replace_2', 'none'], // one encrypted file in place
      ['marker_key_source', 'none'], // both in place, marker not updated: they must be ignored
      ['clear_unlink', 'os-keystore'], // marker updated, clear file not yet deleted
    ];
    for (const [point, expected] of points) {
      const home = newHome();
      const agent = 'cut-protect';
      await withClient(envFor(home), async (c) => {
        for (let n = 1; n <= 2; n++) assert.equal((await stamp(c, agent, { n })).isError, false);
      });
      const dir = agentDirOf(home, agent);
      const clearText = readFileSync(join(dir, 'private_hybrid.key.json'), 'utf8');

      const env = fakeEnv(home);
      const cut = runFault(env, point, 'protect', { agent_id: agent });
      assert.equal(cut.status, 137, `${point}: ${cut.stderr}`);
      assert.ok(existsSync(join(dir, 'private_hybrid.key.json')), `${point}: the clear file must still be there`);

      // the agent is usable right away, with the keys it had (the clear ones until the marker says otherwise)
      await withClient(env, async (c) => {
        const r = await stamp(c, agent, { n: 3 });
        assert.equal(r.isError, false, `${point}: ${r.text}`);
        assert.equal(r.json.key_source, expected, point);
        assert.equal(r.json.position, 3, point);
      });
      if (expected === 'none') assert.equal(readFileSync(join(dir, 'private_hybrid.key.json'), 'utf8'), clearText, point);

      // a second --protect finishes the job and leaves exactly one entry
      const done = protectCli(env, agent);
      assert.equal(done.status, 0, `${point}: ${done.stderr}`);
      assert.deepEqual(keyFilesIn(dir), ['private.key.enc', 'private_pq.key.enc'], point);
      assert.deepEqual(readdirSync(dir).filter((f) => f.endsWith('.new') || f.endsWith('.tmp')), [], point);
      assert.equal(readMarker(home, agent).key_source, 'os-keystore', point);
      const entries = storeEntries(home);
      assert.equal(entries.length, 1, `${point}: orphan entry`);
      assert.equal(entries[0][0], readMarker(home, agent).keystore_user, point);
      await withClient(env, async (c) => {
        const r = await stamp(c, agent, { n: 4 });
        assert.equal(r.json.key_protection, 'encrypted', point);
        assert.equal(r.json.position, 4, point);
        const v = await c.tool('piqrypt_verify_chain', { agent_id: agent });
        assert.equal(v.json.valid, true, point);
        assert.equal(v.json.events_checked, 4, point);
      });
    }
  });

// ── 33 ──────────────────────────────────────────────────────────────────────
test('33. agents of 1.7.0 are never changed implicitly',
  needsPython, LONG, async () => {
    const home = newHome();
    // a clear-key agent of 1.7.0: marker without key_source
    await withClient(envFor(home), async (c) => { await stamp(c, 'old-clear', { n: 1 }); });
    writeMarker(home, 'old-clear', { agent_id: 'old-clear', format: 1 });
    // an agent of 1.7.0 encrypted with the environment passphrase
    await withClient(envFor(home, { PIQRYPT_KEY_PASSPHRASE: PASSPHRASE }), async (c) => { await stamp(c, 'old-env', { n: 1 }); });
    writeMarker(home, 'old-env', { agent_id: 'old-env', format: 1 });
    const clearBefore = readFileSync(join(agentDirOf(home, 'old-clear'), 'private_hybrid.key.json'), 'utf8');

    // with a keystore available and an environment passphrase set, neither agent is changed
    const env = fakeEnv(home, { PIQRYPT_KEY_PASSPHRASE: PASSPHRASE });
    await withClient(env, async (c) => {
      const clear = await stamp(c, 'old-clear', { n: 2 });
      assert.equal(clear.isError, false, clear.text);
      assert.equal(clear.json.key_protection, 'none');
      assert.equal(clear.json.key_source, 'none');
      assert.equal(clear.json.key_warning, NO_PASSPHRASE);
      assert.equal(clear.json.position, 2);
      const sealed = await stamp(c, 'old-env', { n: 2 });
      assert.equal(sealed.isError, false, sealed.text);
      assert.equal(sealed.json.key_protection, 'encrypted');
      assert.equal(sealed.json.key_source, 'env');
      assert.equal(sealed.json.key_warning, undefined);
      assert.equal(sealed.json.position, 2);
      for (const a of ['old-clear', 'old-env']) {
        const v = await c.tool('piqrypt_verify_chain', { agent_id: a });
        assert.equal(v.json.valid, true);
        assert.equal(v.json.events_checked, 2);
      }
    });
    assert.equal(storeEntries(home).length, 0);
    assert.equal(readFileSync(join(agentDirOf(home, 'old-clear'), 'private_hybrid.key.json'), 'utf8'), clearBefore);
    assert.deepEqual(readMarker(home, 'old-clear'), { agent_id: 'old-clear', format: 1 });
    assert.deepEqual(readMarker(home, 'old-env'), { agent_id: 'old-env', format: 1 });

    // the environment-encrypted agent still needs its passphrase, keystore or not
    await withClient(fakeEnv(home), async (c) => {
      const r = await stamp(c, 'old-env', { n: 3 });
      assert.equal(r.isError, true);
      assert.match(r.text, /PIQRYPT_KEY_PASSPHRASE/);
    });

    // --protect of an agent of 1.7.0 with a keystore works
    const done = protectCli(fakeEnv(home), 'old-clear');
    assert.equal(done.status, 0, done.stderr);
    await withClient(fakeEnv(home), async (c) => {
      const r = await stamp(c, 'old-clear', { n: 3 });
      assert.equal(r.json.key_source, 'os-keystore');
      assert.equal(r.json.position, 3);
    });
    // and an agent that already has encrypted keys is reported, not modified
    const settled = snapshotDir(agentDirOf(home, 'old-env'));
    const same = protectCli(envFor(home, { PIQRYPT_KEY_PASSPHRASE: PASSPHRASE }), 'old-env');
    assert.equal(same.status, 0, same.stderr);
    assert.match(same.stdout, /already encrypted/);
    assert.equal(snapshotDir(agentDirOf(home, 'old-env')), settled);
  });

// ═══ 1.8.0 lot 1, stop 2: --backup-secret and --restore-secret ═════════════════
// The terminal layer (src/secret.ts) is thin and needs a real terminal, which a test cannot
// give on Windows without a native pseudo-terminal module: it is checked by hand (see the
// report). What is tested here is the refusal without a terminal, the absence of any MCP
// route, and the whole logic through the bridge commands backup_secret and restore_secret.

async function makeKsAgent(home, agent) {
  await withClient(fakeEnv(home), async (c) => {
    const r = await stamp(c, agent, { n: 1 });
    assert.equal(r.isError, false, r.text);
  });
  const [[user, secret]] = storeEntries(home);
  return { user, secret };
}
const bridgeRun = (env, command, params, points = '') => runFault(env, points, command, params);
const noSecretIn = (secret, ...texts) => {
  for (const t of texts) assert.ok(!String(t ?? '').includes(secret), 'the secret appeared in an output');
};
function noSecretOnDisk(home, secret) {
  for (const file of walkFiles(join(home, '.aiss'))) {
    assert.ok(!readFileSync(file).includes(Buffer.from(secret)), `the secret is in ${file}`);
  }
}

// ── 34 ──────────────────────────────────────────────────────────────────────
test('34. the secret commands are not reachable from any MCP tool',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = fakeEnv(home);
    const { user, secret } = await makeKsAgent(home, 'mcp-guard');
    await withClient(env, async (c) => {
      const list = await c.request('tools/list');
      assert.deepEqual(list.tools.map((t) => t.name).sort(),
        ['piqrypt_export_audit', 'piqrypt_search_events', 'piqrypt_stamp_event', 'piqrypt_verify_chain']);
      const text = JSON.stringify(list.tools).toLowerCase();
      for (const word of ['secret', 'backup', 'restore', 'protect', 'keystore']) {
        assert.ok(!text.includes(word) || word === 'keystore', `a tool mentions "${word}"`);
      }
      // arguments that look like commands are not commands
      const sneaky = await c.tool('piqrypt_stamp_event', {
        agent_id: 'mcp-guard', payload: { n: 2 }, command: 'backup_secret', confirm: 'mcp-guard',
        secret: 'another secret value', action: 'restore_secret',
      });
      noSecretIn(secret, sneaky.text, c.stderr);
      assert.ok(!('secret' in (sneaky.json ?? {})));
      for (const tool of ['piqrypt_verify_chain', 'piqrypt_export_audit', 'piqrypt_search_events']) {
        const r = await c.tool(tool, { agent_id: 'mcp-guard', command: 'backup_secret', secret: 'x', confirm: 'mcp-guard' });
        noSecretIn(secret, r.text);
      }
    });
    assert.deepEqual(storeEntries(home), [[user, secret]], 'the keystore was changed through a tool');
    // the only callers of the bridge in the tool handlers are the four fixed commands
    const source = readFileSync(join(ROOT, 'src', 'index.ts'), 'utf8');
    const called = [...source.matchAll(/callBridge\(PYTHON_BRIDGE, '([a-z_]+)'/g)].map((m) => m[1]).sort();
    assert.deepEqual(called, ['export', 'search', 'stamp', 'verify']);
  });

// ── 35 ──────────────────────────────────────────────────────────────────────
test('35. both commands refuse without an interactive terminal, before reading or printing anything',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = fakeEnv(home);
    const { user, secret } = await makeKsAgent(home, 'no-tty');
    const before = snapshotDir(agentDirOf(home, 'no-tty'));
    for (const flag of ['--backup-secret', '--restore-secret']) {
      // the answer is on the standard input, as a script or a pipe would give it
      const r = spawnSync(process.execPath, [SERVER, flag, 'no-tty'],
        { env, input: `no-tty\n${secret}\n`, encoding: 'utf8', timeout: 120000 });
      assert.equal(r.status, 1, flag);
      assert.equal(r.stdout, '', `${flag} printed something`);
      assert.match(r.stderr, /needs an interactive terminal/);
      noSecretIn(secret, r.stdout, r.stderr);
    }
    // usage errors
    for (const flag of ['--backup-secret', '--restore-secret']) {
      assert.equal(spawnSync(process.execPath, [SERVER, flag], { env, encoding: 'utf8' }).status, 1);
      const bad = spawnSync(process.execPath, [SERVER, flag, 'bad id!'], { env, encoding: 'utf8' });
      assert.equal(bad.status, 1);
      assert.match(bad.stderr, /Invalid agent_id/);
    }
    assert.equal(snapshotDir(agentDirOf(home, 'no-tty')), before);
    assert.deepEqual(storeEntries(home), [[user, secret]]);
  });

// ── 36 ──────────────────────────────────────────────────────────────────────
test('36. backup_secret: only for keystore agents, only after the typed agent_id',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = fakeEnv(home);
    const { user, secret } = await makeKsAgent(home, 'bk');

    let r = bridgeRun(env, 'backup_secret', { agent_id: 'bk' });
    assert.match(r.json.error, /does not match: nothing was printed/);
    noSecretIn(secret, r.stdout, r.stderr);
    r = bridgeRun(env, 'backup_secret', { agent_id: 'bk', confirm: 'other' });
    assert.match(r.json.error, /does not match/);
    noSecretIn(secret, r.stdout, r.stderr);

    r = bridgeRun(env, 'backup_secret', { agent_id: 'bk', confirm: 'bk' });
    assert.equal(r.json.status, 'ok');
    assert.equal(r.json.secret, secret);
    assert.equal(r.stderr.includes(secret), false, 'the secret reached stderr');
    noSecretOnDisk(home, secret);

    // the secret that is stored must open the keys: a wrong one is not offered
    setStoreEntry(home, user, 'a stored value that is not the secret');
    r = bridgeRun(env, 'backup_secret', { agent_id: 'bk', confirm: 'bk' });
    assert.ok(r.json.error);
    assert.equal(r.json.secret, undefined);
    assert.ok(!r.stdout.includes('a stored value'));
    removeStoreEntry(home, user);
    r = bridgeRun(env, 'backup_secret', { agent_id: 'bk', confirm: 'bk' });
    assert.match(r.json.error, /not in the keystore/);

    // an unusable keystore
    setStoreEntry(home, user, secret);
    r = bridgeRun(fakeEnv(home, { FAKE_KEYSTORE_MODE: 'fail-get' }), 'backup_secret', { agent_id: 'bk', confirm: 'bk' });
    assert.ok(r.json.error);
    noSecretIn(secret, r.stdout, r.stderr);

    // an agent whose secret is the environment variable, and one with clear keys
    const homeE = newHome();
    await withClient(fakeEnv(homeE, { PIQRYPT_KEY_PASSPHRASE: PASSPHRASE }), async (c) => { await stamp(c, 'ev', { n: 1 }); });
    r = bridgeRun(fakeEnv(homeE), 'backup_secret', { agent_id: 'ev', confirm: 'ev' });
    assert.equal(r.json.status, 'env');
    assert.equal(r.json.secret, undefined);
    noSecretIn(PASSPHRASE, r.stdout, r.stderr);
    const homeC = newHome();
    await withClient(envFor(homeC), async (c) => { await stamp(c, 'cl', { n: 1 }); });
    r = bridgeRun(envFor(homeC), 'backup_secret', { agent_id: 'cl', confirm: 'cl' });
    assert.equal(r.json.status, 'none');
    assert.equal(r.json.secret, undefined);
    r = bridgeRun(envFor(homeC), 'backup_secret', { agent_id: 'ghost', confirm: 'ghost' });
    assert.match(r.json.error, /does not exist/);
  });

// ── 37 ──────────────────────────────────────────────────────────────────────
test('37. restore_secret: right secret, wrong secret, lost entry, copied folder, nothing leaked',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = fakeEnv(home);
    const { user: oldUser, secret } = await makeKsAgent(home, 'rs');
    const dir = agentDirOf(home, 'rs');
    const outputs = [];
    const run = (e, params) => { const r = bridgeRun(e, 'restore_secret', { agent_id: 'rs', ...params }); outputs.push(r.stdout, r.stderr); return r; };

    // a secret already in place: nothing to do, nothing changed
    let before = snapshotDir(dir);
    let r = run(env, { secret });
    assert.equal(r.json.status, 'already-restored');
    assert.equal(snapshotDir(dir), before);
    assert.deepEqual(storeEntries(home), [[oldUser, secret]]);

    // the entry is gone: a wrong secret is refused and nothing changes at all
    removeStoreEntry(home, oldUser);
    before = snapshotDir(dir);
    r = run(env, { secret: 'a wrong secret that is long enough' });
    assert.match(r.json.error, /does not open the keys of this agent: nothing was changed/);
    assert.equal(snapshotDir(dir), before);
    assert.deepEqual(storeEntries(home), []);
    r = run(env, { secret: '' });
    assert.match(r.json.error, /no secret was given/);
    r = run(env, {});
    assert.match(r.json.error, /no secret was given/);

    // the right secret: new entry name, marker updated, agent works in a new process
    r = run(env, { secret });
    assert.equal(r.json.status, 'restored');
    assert.equal(r.json.key_source, 'os-keystore');
    const marker = readMarker(home, 'rs');
    assert.equal(marker.key_source, 'os-keystore');
    assert.notEqual(marker.keystore_user, oldUser);
    assert.match(marker.keystore_user, /^rs:[0-9a-f]{32}$/);
    assert.deepEqual(storeEntries(home), [[marker.keystore_user, secret]]);
    assert.deepEqual(Object.keys(marker).sort(), ['agent_id', 'format', 'key_source', 'keystore_user']);
    await withClient(env, async (c) => {
      const s = await stamp(c, 'rs', { n: 2 });
      assert.equal(s.isError, false, s.text);
      assert.equal(s.json.position, 2);
      assert.equal((await c.tool('piqrypt_verify_chain', { agent_id: 'rs' })).json.valid, true);
    });

    // an old entry holding another value is replaced, and removed
    const second = readMarker(home, 'rs').keystore_user;
    setStoreEntry(home, second, 'someone else wrote this value here');
    r = run(env, { secret });
    assert.equal(r.json.status, 'restored');
    assert.equal(r.json.old_entry_removed, true);
    assert.equal(storeEntries(home).length, 1);
    assert.notEqual(storeEntries(home)[0][0], second);

    // an agent folder copied from another machine: no entry, no marker pointer that exists here
    const home2 = newHome();
    const env2 = fakeEnv(home2);
    mkdirSync(join(home2, '.aiss', 'agents'), { recursive: true });
    cpSync(dir, agentDirOf(home2, 'rs'), { recursive: true });
    await withClient(env2, async (c) => {
      const s = await stamp(c, 'rs', { n: 3 });
      assert.equal(s.isError, true);
      assert.match(s.text, /--restore-secret rs/);
    });
    r = bridgeRun(env2, 'restore_secret', { agent_id: 'rs', secret });
    outputs.push(r.stdout, r.stderr);
    assert.equal(r.json.status, 'restored');
    await withClient(env2, async (c) => {
      const s = await stamp(c, 'rs', { n: 3 });
      assert.equal(s.isError, false, s.text);
      assert.equal(s.json.position, 3);
      assert.equal((await c.tool('piqrypt_verify_chain', { agent_id: 'rs' })).json.valid, true);
    });
    assert.equal(storeEntries(home2).length, 1);

    // not applicable: environment agent, clear agent, missing agent
    const homeE = newHome();
    await withClient(fakeEnv(homeE, { PIQRYPT_KEY_PASSPHRASE: PASSPHRASE }), async (c) => { await stamp(c, 'ev', { n: 1 }); });
    r = bridgeRun(fakeEnv(homeE), 'restore_secret', { agent_id: 'ev', secret: PASSPHRASE });
    assert.match(r.json.error, /PIQRYPT_KEY_PASSPHRASE/);
    assert.deepEqual(storeEntries(homeE), []);
    const homeC = newHome();
    await withClient(envFor(homeC), async (c) => { await stamp(c, 'cl', { n: 1 }); });
    r = bridgeRun(fakeEnv(homeC), 'restore_secret', { agent_id: 'cl', secret: 'a secret that is long enough' });
    assert.match(r.json.error, /not encrypted/);
    r = bridgeRun(fakeEnv(homeC), 'restore_secret', { agent_id: 'ghost', secret: 'a secret that is long enough' });
    assert.match(r.json.error, /does not exist/);

    for (const text of outputs) noSecretIn(secret, text);
    noSecretOnDisk(home, secret);
    noSecretOnDisk(home2, secret);
  });

// ── 38 ──────────────────────────────────────────────────────────────────────
test('38. restore_secret: a failing keystore leaves the agent exactly as it was',
  needsPython, LONG, async () => {
    for (const mode of ['fail-set', 'drop-set', 'mismatch', 'fail-get', 'hang']) {
      const home = newHome();
      const { user, secret } = await makeKsAgent(home, 'rf');
      removeStoreEntry(home, user);
      const dir = agentDirOf(home, 'rf');
      const before = snapshotDir(dir);
      const r = runFault(fakeEnv(home, { FAKE_KEYSTORE_MODE: mode }), 'timeout=1', 'restore_secret',
        { agent_id: 'rf', secret });
      assert.ok(r.json.error, mode);
      assert.match(r.json.error, /the agent was not changed|keystore/, mode);
      noSecretIn(secret, r.stdout, r.stderr);
      assert.equal(snapshotDir(dir), before, `${mode}: the agent folder changed`);
      assert.deepEqual(storeEntries(home), [], `${mode}: an entry was left`);
    }
    // no keystore at all
    const home = newHome();
    const { user, secret } = await makeKsAgent(home, 'rf');
    removeStoreEntry(home, user);
    keyringConfig(home, 'none');
    const before = snapshotDir(agentDirOf(home, 'rf'));
    const r = bridgeRun(envFor(home, { PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS: undefined }), 'restore_secret', { agent_id: 'rf', secret });
    assert.match(r.json.error, /keystore cannot be used/);
    assert.equal(snapshotDir(agentDirOf(home, 'rf')), before);
  });

// ── 39 ──────────────────────────────────────────────────────────────────────
test('39. restore_secret interrupted at each step: no secret lost, a second run completes',
  needsPython, LONG, async () => {
    const cases = [
      // point, exit status, does the agent open right after, entries left in the keystore
      ['ks_set_before', 137, false, 0],
      ['ks_set_after', 137, true, 1],
      ['ks_set_raise_after', 0, false, 0],
      ['ks_delete_before', 137, true, 2],
      ['ks_delete_after', 137, true, 1],
    ];
    for (const [point, status, opens, entries] of cases) {
      const home = newHome();
      const env = fakeEnv(home);
      const { user, secret } = await makeKsAgent(home, 'ri');
      // the old entry holds a value that does not open the keys
      setStoreEntry(home, user, 'a stale value that does not open the keys');
      const dir = agentDirOf(home, 'ri');
      const before = snapshotDir(dir);
      const r = runFault(env, point, 'restore_secret', { agent_id: 'ri', secret });
      assert.equal(r.status, status, `${point}: ${r.stderr}`);
      noSecretIn(secret, r.stdout, r.stderr);
      assert.equal(storeEntries(home).length, entries, `${point}: keystore entries`);
      if (point === 'ks_set_raise_after') {
        assert.equal(snapshotDir(dir), before, 'a failure must leave the agent as it was');
      } else if (point === 'ks_set_before') {
        assert.notEqual(readMarker(home, 'ri').keystore_user, user, 'the pointer is written first');
      }
      await withClient(env, async (c) => {
        const s = await stamp(c, 'ri', { n: 2 });
        assert.equal(s.isError, !opens, `${point}: ${s.text}`);
      });
      // a second restore completes the job whatever the state
      const again = bridgeRun(env, 'restore_secret', { agent_id: 'ri', secret });
      assert.ok(['restored', 'already-restored'].includes(again.json.status), `${point}: ${again.stdout}`);
      await withClient(env, async (c) => {
        const s = await stamp(c, 'ri', { n: 3 });
        assert.equal(s.isError, false, `${point}: ${s.text}`);
        assert.equal((await c.tool('piqrypt_verify_chain', { agent_id: 'ri' })).json.valid, true);
      });
      const marker = readMarker(home, 'ri');
      const present = storeEntries(home).find(([name]) => name === marker.keystore_user);
      assert.ok(present && present[1] === secret, `${point}: the marker points at a working entry`);
      noSecretOnDisk(home, secret);
    }
  });


// ── 40-42: the terminal layer with stub streams (no terminal, no Python needed) ─────────
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';

const loadSecretModule = () => import(pathToFileURL(join(ROOT, 'dist', 'secret.js')).href);

function stubTerminal() {
  const input = new EventEmitter();
  input.rawCalls = [];
  input.setRawMode = (on) => { input.rawCalls.push(on); };
  input.resume = () => {};
  input.pause = () => {};
  input.isTTY = true;
  const output = { text: '', isTTY: true, write(s) { this.text += s; return true; } };
  return { input, output };
}

test('40. askLine answers with the typed line, and with "" when the input closes unanswered', async () => {
  const { askLine } = await loadSecretModule();
  const sink = new PassThrough();
  const fed = new PassThrough();
  const pending = askLine('Q: ', fed, sink);
  fed.write('abc\n');
  assert.equal(await pending, 'abc');

  const closed = new PassThrough();
  const none = askLine('Q: ', closed, new PassThrough());
  closed.end();
  assert.equal(await none, '');

  // a line arriving in several chunks, and surrounding spaces are kept for the caller to trim
  const chunks = new PassThrough();
  const split = askLine('Q: ', chunks, new PassThrough());
  chunks.write('ab');
  chunks.write('c \n');
  assert.equal(await split, 'abc ');
});

test('41. askHidden never echoes, handles backspace and multi-byte text, and always restores raw mode', async () => {
  const { askHidden } = await loadSecretModule();
  const run = async (feed) => {
    const { input, output } = stubTerminal();
    const pending = askHidden('Secret: ', input, output);
    assert.deepEqual(input.rawCalls, [true]);
    feed(input);
    const result = await pending;
    assert.deepEqual(input.rawCalls, [true, false], 'raw mode must be switched off');
    assert.equal(input.listenerCount('data'), 0, 'the data listener must be removed');
    assert.equal(output.text, 'Secret: \n', 'typed characters reached the output');
    return result;
  };
  assert.equal(await run((i) => i.emit('data', Buffer.from('s3cret-value\r'))), 's3cret-value');
  assert.equal(await run((i) => i.emit('data', Buffer.from('abd\u007fc\n'))), 'abc');
  assert.equal(await run((i) => { i.emit('data', Buffer.from('ab')); i.emit('data', Buffer.from('c\r')); }), 'abc');
  assert.equal(await run((i) => i.emit('data', Buffer.from('\u007f\u007fx\r'))), 'x'); // backspace on empty
  assert.equal(await run((i) => i.emit('data', Buffer.from('ab\u0003'))), undefined); // Ctrl-C
  assert.equal(await run((i) => i.emit('data', Buffer.from('ab\u0004'))), undefined); // Ctrl-D
  // multi-byte characters, also split across two chunks
  const euro = Buffer.from('a\u20acb\ud83d\ude00', 'utf8');
  assert.equal(await run((i) => i.emit('data', Buffer.concat([euro, Buffer.from('\r')]))), 'a\u20acb\ud83d\ude00');
  assert.equal(await run((i) => {
    const bytes = Buffer.concat([Buffer.from('a'), Buffer.from('\u20ac'), Buffer.from('\r')]);
    i.emit('data', bytes.subarray(0, 2));
    i.emit('data', bytes.subarray(2));
  }), 'a\u20ac');
  assert.equal(await run((i) => i.emit('data', Buffer.from('a\u20ac\u007f\r'))), 'a'); // one backspace, one character
});

test('42. runBackupSecret prints the secret exactly once, and nothing for a wrong id or no terminal', async () => {
  const { runBackupSecret, runRestoreSecret } = await loadSecretModule();
  const SECRET = 'fake-secret-value-for-the-test-0123456789ab';
  const make = (typed, answer, tty = true) => {
    const input = new PassThrough();
    input.isTTY = tty;
    input.setRawMode = () => {};
    const output = new PassThrough();
    output.isTTY = tty;
    let text = '';
    output.on('data', (d) => { text += d; });
    const calls = [];
    const bridgeCall = async (_bridge, command, params) => { calls.push({ command, params }); return answer; };
    const done = runBackupSecret(['agent.one'], { bridge: 'unused', io: { input, output, bridgeCall } });
    setImmediate(() => input.write(typed + '\n'));
    return { done, calls, text: () => text };
  };
  const count = (s) => s.split(SECRET).length - 1;

  const right = make('agent.one', { status: 'ok', secret: SECRET });
  assert.equal(await right.done, 0);
  assert.equal(count(right.text()), 1, 'the secret must be printed exactly once');
  assert.deepEqual(right.calls, [{ command: 'backup_secret', params: { agent_id: 'agent.one', confirm: 'agent.one' } }]);

  const wrong = make('agent.two', { status: 'ok', secret: SECRET });
  assert.equal(await wrong.done, 1);
  assert.equal(count(wrong.text()), 0);
  assert.deepEqual(wrong.calls, [], 'the engine must not be called for a wrong id');

  const empty = make('', { status: 'ok', secret: SECRET });
  assert.equal(await empty.done, 1);
  assert.equal(count(empty.text()), 0);

  const env = make('agent.one', { status: 'env' });
  assert.equal(await env.done, 0);
  assert.equal(count(env.text()), 0);

  // not a terminal: refused before anything is read, printed or sent
  const piped = make('agent.one', { status: 'ok', secret: SECRET }, false);
  assert.equal(await piped.done, 1);
  assert.equal(piped.text(), '');
  assert.deepEqual(piped.calls, []);

  // restore: the secret goes to the engine only, never to the output
  const { input, output } = stubTerminal();
  const calls = [];
  const done = runRestoreSecret(['agent.one'], {
    bridge: 'unused',
    io: { input, output, bridgeCall: async (_b, command, params) => { calls.push({ command, params }); return { status: 'restored' }; } },
  });
  input.emit('data', Buffer.from(SECRET + '\r'));
  assert.equal(await done, 0);
  assert.equal(count(output.text), 0, 'the restored secret was echoed');
  assert.deepEqual(calls, [{ command: 'restore_secret', params: { agent_id: 'agent.one', secret: SECRET } }]);
  assert.deepEqual(input.rawCalls, [true, false]);
});

// ═══ 1.8.0 lot 2: identity per client and signed metadata ═══════════════════════
// Client names in these tests are fake. The server adds the reserved key _mcp to every new
// event; an agent_id left out means "default-<client slug>".

const mcpOf = (result) => result.json.event.payload._mcp;
const stampNoAgent = (c, payload, extra = {}) => c.tool('piqrypt_stamp_event', { payload, ...extra });

// ── 43 ──────────────────────────────────────────────────────────────────────
test('43. client slug rules and the default agent label', needsPython, LONG, async () => {
  const cases = [
    ['test-client-a', 'test-client-a'],
    ['Test-Client-A', 'test-client-a'],
    ['My  Client!!', 'my-client'],
    ['  spaced out  ', 'spaced-out'],
    ['..dots..', 'dots'],
    ['a.b_c-d', 'a.b_c-d'],
    ['--x--y--', 'x-y'],
    ['\u00dcn\u00ef', 'n'],
    ['a'.repeat(100), 'a'.repeat(32)],
    ['a'.repeat(31) + '-b', 'a'.repeat(31)], // cut at 32, then the trailing "-" goes
    ['a'.repeat(31) + '.b', 'a'.repeat(31)], // a label cannot end with a dot
    ['!!!', 'unknown-client'],
    ['', 'unknown-client'],
    ['...', 'unknown-client'],
    [undefined, 'unknown-client'],
  ];
  const home = newHome();
  const env = envFor(home);
  for (const [name, slug] of cases) {
    const r = runFault(env, '', 'stamp', { client_name: name, payload: { n: 1 }, session_id: 'run:abc' });
    assert.ok(!r.json.error, `${JSON.stringify(name)}: ${r.json.error}`);
    assert.equal(r.json.agent_id, `default-${slug}`, JSON.stringify(name));
    assert.match(r.json.agent_id, /^[A-Za-z0-9_.-]{1,64}$/);
    assert.ok(!r.json.agent_id.endsWith('.'));
    assert.equal(r.json.event.payload._mcp.client.name, name === undefined || /^[\s]*$/.test(name) ? 'unknown-client' : name.trim());
  }
  // the same client name means the same agent: the chain continues
  const again = runFault(env, '', 'stamp', { client_name: 'Test-Client-A', payload: { n: 2 }, session_id: 'run:abc' });
  assert.equal(again.json.agent_id, 'default-test-client-a');
  assert.equal(again.json.position, 2);
});

// ── 44 ──────────────────────────────────────────────────────────────────────
test('44. no agent_id: a default agent per client, protected like any new agent; one session per process',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = fakeEnv(home);
    const a = new Client(env);
    try {
      await a.init({ name: 'test-client-a', version: '1.2.3' });
      const first = await stampNoAgent(a, { n: 1 });
      assert.equal(first.isError, false, first.text);
      assert.equal(first.json.agent_id, 'default-test-client-a');
      assert.equal(first.json.position, 1);
      assert.equal(first.json.key_protection, 'encrypted');
      assert.equal(first.json.key_source, 'os-keystore'); // the keystore of lot 1, no special case
      assert.equal(first.json.key_warning, undefined);
      assert.deepEqual(Object.keys(mcpOf(first)), ['client', 'session_id']);
      assert.deepEqual(mcpOf(first).client, { name: 'test-client-a', version: '1.2.3' });
      assert.match(mcpOf(first).session_id, /^run:[0-9a-f]{16}$/);
      assert.deepEqual(Object.keys(first.json.event.payload), ['n', '_mcp']); // added last
      const second = await stampNoAgent(a, { n: 2 });
      assert.equal(second.json.position, 2);
      assert.equal(mcpOf(second).session_id, mcpOf(first).session_id, 'one process, one run id');
      // an explicit agent_id in the same process: same session
      const explicit = await stamp(a, 'named-agent', { n: 3 });
      assert.equal(mcpOf(explicit).session_id, mcpOf(first).session_id);
      var sessionA = mcpOf(first).session_id;
    } finally { await a.close(); }

    // a new process is a new session, same default agent for the same client name
    const a2 = new Client(env);
    try {
      await a2.init({ name: 'test-client-a', version: '1.2.4' });
      const third = await stampNoAgent(a2, { n: 3 });
      assert.equal(third.json.agent_id, 'default-test-client-a');
      assert.equal(third.json.position, 3);
      assert.notEqual(mcpOf(third).session_id, sessionA);
      assert.equal(mcpOf(third).client.version, '1.2.4');
      const v = await a2.tool('piqrypt_verify_chain', { agent_id: 'default-test-client-a' });
      assert.equal(v.json.valid, true);
      assert.equal(v.json.events_checked, 3);
    } finally { await a2.close(); }

    // another client name: another agent
    await withClient(env, async (c) => {
      const r = await stampNoAgent(c, { n: 1 });
      assert.equal(r.json.agent_id, 'default-test-client-b');
      assert.equal(r.json.position, 1);
    }, { name: 'Test Client B', version: '0.1' });
    assert.equal(storeEntries(home).length, 3); // default-a, named-agent, default-b: one entry each
  });

// ── 45 ──────────────────────────────────────────────────────────────────────
test('45. an explicit agent_id is the same identity and chain for every client, and an agent from before this lot is unchanged',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = envFor(home);
    // two events as 1.7.0 recorded them: no _mcp
    for (const n of [1, 2]) {
      const r = runFault(env, 'legacy_events', 'stamp', { agent_id: 'old-agent', payload: { n, note: 'before' } });
      assert.ok(!r.json.error, r.json.error);
      assert.equal(r.json.event.payload._mcp, undefined);
    }
    let legacyExport;
    await withClient(env, async (c) => { legacyExport = await exportAgent(c, 'old-agent'); }, { name: 'test-client-a', version: '1' });
    const legacyEvents = legacyExport.archive.events;
    assert.equal(legacyEvents.length, 2);

    await withClient(env, async (c) => {
      const r = await stamp(c, 'old-agent', { n: 3, note: 'after' });
      assert.equal(r.isError, false, r.text);
      assert.deepEqual(Object.keys(r.json).sort(), ['agent_id', 'algorithm', 'cryptographic_agent_id', 'event', 'event_hash',
        'key_protection', 'key_source', 'key_warning', 'position', 'previous_hash']);
      assert.equal(r.json.agent_id, 'old-agent');
      assert.equal(r.json.position, 3);
      // the payload is the caller's, plus _mcp and nothing else
      assert.deepEqual(r.json.event.payload,
        { n: 3, note: 'after', _mcp: { client: { name: 'test-client-a', version: '1' }, session_id: mcpOf(r).session_id } });
      assert.equal(r.json.previous_hash, r.json.event.previous_hash);
    }, { name: 'test-client-a', version: '1' });

    // a second client writing to the same agent_id continues the same chain
    await withClient(env, async (c) => {
      const r = await stamp(c, 'old-agent', { n: 4 });
      assert.equal(r.json.position, 4);
      assert.deepEqual(mcpOf(r).client, { name: 'test-client-b', version: '9' });
      // the old events are still without _mcp, and the mixed chain verifies, whole and by event list
      const v = await c.tool('piqrypt_verify_chain', { agent_id: 'old-agent' });
      assert.equal(v.json.valid, true);
      assert.equal(v.json.events_checked, 4);
      const archive = (await exportAgent(c, 'old-agent')).archive;
      assert.equal(archive.events.length, 4);
      assert.deepEqual(archive.events.map((e) => e.payload._mcp !== undefined), [false, false, true, true]);
      assert.deepEqual(archive.events.slice(0, 2), legacyEvents, 'old events were rewritten');
      assert.equal(archive.chain_verification?.valid ?? true, true);
      const viaList = await c.tool('piqrypt_verify_chain', { events: archive.events, agent_id: 'old-agent' });
      assert.equal(viaList.json.valid, true);
      // search shows _mcp in the payload of the new events only
      const found = await c.tool('piqrypt_search_events', { agent_id: 'old-agent', limit: 10 });
      const withMeta = found.json.results.filter((e) => e.payload._mcp !== undefined);
      assert.equal(withMeta.length, 2);
      const byText = await c.tool('piqrypt_search_events', { agent_id: 'old-agent', contains: 'test-client-b' });
      assert.equal(byText.json.results.length, 1);
    }, { name: 'test-client-b', version: '9' });

    // tampering with the signed metadata is detected
    storeEditor(home, 'old-agent').modify(3, (ev) => { ev.payload._mcp.client.name = 'someone-else'; });
    await withClient(env, async (c) => {
      const v = await c.tool('piqrypt_verify_chain', { agent_id: 'old-agent' });
      assert.equal(v.json.valid, false);
    });
  });

// ── 46 ──────────────────────────────────────────────────────────────────────
test('46. a payload with _mcp is refused; the size limit counts the metadata',
  needsPython, LONG, async () => {
    const home = newHome();
    await withClient(envFor(home), async (c) => {
      for (const bad of [{ _mcp: { client: { name: 'forged' } } }, { n: 1, _mcp: null }, { _mcp: {} }]) {
        const r = await stamp(c, 'guard', bad);
        assert.equal(r.isError, true);
        assert.match(r.text, /_mcp is reserved/);
        assert.match(r.text, /Remove it from the payload/);
      }
      // nothing was created, no event written
      assert.equal(existsSync(agentDirOf(home, 'guard')), false);
      // other keys that start with "_" or "mcp" are the caller's
      const ok = await stamp(c, 'guard', { _mcp2: 1, mcp: 2, _MCP: 3 });
      assert.equal(ok.isError, false, ok.text);
      assert.deepEqual(Object.keys(ok.json.event.payload), ['_mcp2', 'mcp', '_MCP', '_mcp']);

      // a payload that fits on its own but not with the metadata
      const room = 256 * 1024 - 8; // bytes of {"p": "..."} around the string
      const justFits = await stamp(c, 'guard', { p: 'x'.repeat(room - 200) });
      assert.equal(justFits.isError, false, justFits.text);
      const tooBig = await stamp(c, 'guard', { p: 'x'.repeat(room - 10) });
      assert.equal(tooBig.isError, true);
      assert.match(tooBig.text, /larger than 256 KiB/);
      const exact = await stamp(c, 'guard', { p: 'x'.repeat(room) });
      assert.equal(exact.isError, true); // exactly the limit before the key was added
    });
  });

// ── 47 ──────────────────────────────────────────────────────────────────────
test('47. session id: order of sources, sanitizing, one id per process', async () => {
  const { resolveSessionId, slugify, sessionId } = await import(pathToFileURL(join(ROOT, 'dist', 'session.js')).href);
  assert.equal(slugify('Abc DEF', 64), 'abc-def');
  assert.equal(slugify('..a//b..', 64), 'a-b');
  assert.equal(slugify('x'.repeat(100), 64).length, 64);
  assert.equal(slugify('!!!', 64), '');

  assert.equal(resolveSessionId({ PIQRYPT_SESSION_ID: 'Sess One' }), 'env:sess-one');
  // PIQRYPT_SESSION_ID wins over the named variable
  assert.equal(resolveSessionId({ PIQRYPT_SESSION_ID: 'first', PIQRYPT_SESSION_ENV: 'MY_VAR', MY_VAR: 'second' }), 'env:first');
  assert.equal(resolveSessionId({ PIQRYPT_SESSION_ENV: 'MY_VAR', MY_VAR: 'Session/42' }), 'ext:session-42');
  assert.equal(resolveSessionId({ PIQRYPT_SESSION_ENV: 'MY_VAR', MY_VAR: 'v'.repeat(200) }), `ext:${'v'.repeat(64)}`);
  // the named variable is not set, empty, or unusable after sanitizing: next source
  for (const env of [
    { PIQRYPT_SESSION_ENV: 'MY_VAR' }, { PIQRYPT_SESSION_ENV: 'MY_VAR', MY_VAR: '' },
    { PIQRYPT_SESSION_ENV: 'MY_VAR', MY_VAR: '!!!' }, { PIQRYPT_SESSION_ID: '###' },
    { PIQRYPT_SESSION_ENV: 'not a name', 'not a name': 'x' }, {},
  ]) {
    assert.match(resolveSessionId(env), /^run:[0-9a-f]{16}$/, JSON.stringify(env));
  }
  assert.notEqual(resolveSessionId({}), resolveSessionId({}));
  assert.equal(sessionId(), sessionId());
});

// ── 48 ──────────────────────────────────────────────────────────────────────
test('48. session id reaches the signed metadata, and the client text is cleaned',
  needsPython, LONG, async () => {
    const home = newHome();
    await withClient(envFor(home, { PIQRYPT_SESSION_ID: 'Test Session 1' }), async (c) => {
      const r = await stampNoAgent(c, { n: 1 });
      assert.equal(mcpOf(r).session_id, 'env:test-session-1');
    }, { name: 'test-client-a', version: '1' });
    await withClient(envFor(home, { PIQRYPT_SESSION_ENV: 'TEST_SESSION_VAR', TEST_SESSION_VAR: 'ext-9' }), async (c) => {
      const r = await stampNoAgent(c, { n: 2 });
      assert.equal(mcpOf(r).session_id, 'ext:ext-9');
      assert.equal(r.json.position, 2, 'the same default agent');
    }, { name: 'test-client-a', version: '1' });

    // announced text is untrusted: control characters out, length cut
    const messy = `a\u0007b\u202ec\u0000${'n'.repeat(200)}`;
    await withClient(envFor(home), async (c) => {
      const r = await stampNoAgent(c, { n: 3 });
      assert.equal(r.isError, false, r.text);
      const meta = mcpOf(r);
      assert.equal(meta.client.name, `abc${'n'.repeat(125)}`);
      assert.equal(meta.client.name.length, 128);
      assert.equal(meta.client.version, 'v'.repeat(64));
      assert.equal(r.json.agent_id, `default-${('abc' + 'n'.repeat(125)).slice(0, 32)}`);
    }, { name: messy, version: `\u0001${'v'.repeat(100)}` });

    // a version made of control characters only becomes null
    const r = runFault(envFor(home), '', 'stamp', { client_name: 'test-client-a', client_version: '\u0001\u0002', payload: { n: 4 }, session_id: 'run:x' });
    assert.equal(r.json.event.payload._mcp.client.version, null);
    // a session id the bridge does not accept
    const bad = runFault(envFor(home), '', 'stamp', { client_name: 'test-client-a', payload: { n: 5 }, session_id: 'Bad Value' });
    assert.match(bad.json.error, /invalid session_id/);
  });

// ── 49 ──────────────────────────────────────────────────────────────────────
test('49. client information absent: unknown-client and a null version; tools/list shape',
  needsPython, LONG, async () => {
    const home = newHome();
    const r = runFault(envFor(home), '', 'stamp', { payload: { n: 1 } }); // no client_name, client_version, session_id
    assert.ok(!r.json.error, r.json.error);
    assert.equal(r.json.agent_id, 'default-unknown-client');
    assert.deepEqual(r.json.event.payload._mcp, { client: { name: 'unknown-client', version: null }, session_id: 'run:none' });

    await withClient(envFor(home), async (c) => {
      const list = await c.request('tools/list');
      const stampTool = list.tools.find((t) => t.name === 'piqrypt_stamp_event');
      assert.deepEqual(stampTool.inputSchema.required, ['payload']);
      assert.ok('agent_id' in stampTool.inputSchema.properties);
      assert.match(stampTool.description, /Omit agent_id unless the user names an agent/);
      assert.match(stampTool.description, /_mcp/);
      assert.match(stampTool.description, /not authenticated/);
      assert.match(stampTool.inputSchema.properties.payload.description, /_mcp key is reserved/);
      assert.deepEqual(list.tools.map((t) => t.name).sort(),
        ['piqrypt_export_audit', 'piqrypt_search_events', 'piqrypt_stamp_event', 'piqrypt_verify_chain']);
      for (const t of list.tools.filter((x) => x.name !== 'piqrypt_stamp_event')) {
        assert.ok(!('default' in (t.inputSchema.properties.agent_id ?? {})));
      }
      // an explicit null agent_id is an error as before, not a default agent
      const nul = await c.tool('piqrypt_stamp_event', { agent_id: null, payload: { n: 1 } });
      assert.equal(nul.isError, true);
      assert.match(nul.text, /invalid agent_id/);
      const empty = await stamp(c, '', { n: 1 });
      assert.equal(empty.isError, true);
    });
  });

// ═══ 1.8.0 lot 3: search filters, paging, compact stamp answer ══════════════════
// Client names and session values are fake. Paging tests set the stored timestamps by hand so
// that events of different agents share the same second.

const search = (c, args) => c.tool('piqrypt_search_events', args);
const where = (r) => r.json.events.map((e) => `${e.agent_id}#${e.position}`);
function setTimestamps(home, agent, base) {
  const files = agentStoreFiles(home, agent);
  let position = 0;
  for (const f of files) {
    const data = JSON.parse(readFileSync(f, 'utf8'));
    for (const ev of data) { position += 1; ev.timestamp = base + position; }
    writeFileSync(f, JSON.stringify(data, null, 2), 'utf8');
  }
}
function rawSearch(env, paramsText) {
  const r = spawnSync(PY, ['-I', '-X', 'utf8', join(ROOT, 'src', 'python', 'bridge.py')],
    { input: `{"command":"search","params":${paramsText}}`, env, encoding: 'utf8', timeout: 120000, windowsHide: true });
  return lastJson(r.stdout || '');
}

// ── 50 ──────────────────────────────────────────────────────────────────────
test('50. search filters: session, client, combined with the others; old events never match',
  needsPython, LONG, async () => {
    const home = newHome();
    await withClient(envFor(home, { PIQRYPT_SESSION_ID: 'S-A' }), async (c) => {
      await stampNoAgent(c, { event_type: 'decision', note: 'alpha' });
      await stampNoAgent(c, { event_type: 'result', note: 'beta' });
    }, { name: 'test-client-a', version: '1' });
    await withClient(envFor(home, { PIQRYPT_SESSION_ID: 'S-B' }), async (c) => {
      await stampNoAgent(c, { event_type: 'decision', note: 'gamma' });
    }, { name: 'test-client-b', version: '1' });
    for (let n = 1; n <= 4; n++) { // events as before lot 2, no _mcp
      assert.ok(!runFault(envFor(home), 'legacy_events', 'stamp',
        { agent_id: 'old-agent', payload: { event_type: 'decision', note: 'delta' + n } }).json.error);
    }
    // events written by other tools: _mcp, client or payload of another type
    const editor = storeEditor(home, 'old-agent');
    editor.modify(1, (ev) => { ev.payload._mcp = 'text'; });
    editor.modify(2, (ev) => { ev.payload._mcp = { client: 5, session_id: 3 }; });
    editor.modify(3, (ev) => { ev.payload._mcp = { client: { name: 7 }, session_id: ['env:s-a'] }; });

    await withClient(envFor(home), async (c) => {
      const count = async (args) => { const r = await search(c, args); assert.equal(r.isError, false, r.text); return r.json.total_matches; };
      assert.equal(await count({}), 8);
      assert.equal(await count({ session: 'env:s-a' }), 2);
      assert.equal(await count({ session: 'env:s-b' }), 1);
      assert.equal(await count({ session: 'ENV:S-A' }), 0); // case-sensitive
      assert.equal(await count({ session: 'S-A' }), 0); // the stored value, not the raw one
      assert.equal(await count({ session: 'env:s-' }), 0); // exact, not a prefix
      assert.equal(await count({ client: 'test-client-a' }), 2);
      assert.equal(await count({ client: 'Test-Client-A' }), 0);
      assert.equal(await count({ client: 'default-test-client-a' }), 0); // the name, not the label
      assert.equal(await count({ client: 'unknown-client' }), 0);
      // combined with the existing filters
      assert.equal(await count({ session: 'env:s-a', event_type: 'decision' }), 1);
      assert.equal(await count({ session: 'env:s-a', contains: 'BETA' }), 1);
      assert.equal(await count({ client: 'test-client-a', session: 'env:s-b' }), 0);
      assert.equal(await count({ client: 'test-client-b', session: 'env:s-b', event_type: 'decision', contains: 'gamma' }), 1);
      assert.equal(await count({ event_type: 'decision' }), 6);
      assert.equal(await count({ event_type: 'decision', client: 'test-client-a' }), 1);
      assert.equal(await count({ agent_id: 'old-agent', session: 'env:s-a' }), 0);
      assert.equal(await count({ agent_id: 'default-test-client-a', client: 'test-client-a' }), 2);
      assert.equal(await count({ agent_id: 'default-test-client-b', client: 'test-client-a' }), 0);
      // two default agents, agent_id omitted: each result names its own agent
      const a = await search(c, { client: 'test-client-a' });
      assert.deepEqual([...new Set(a.json.events.map((e) => e.agent_id))], ['default-test-client-a']);
      const b = await search(c, { client: 'test-client-b' });
      assert.deepEqual(where(b), ['default-test-client-b#1']);
      // the old events are found by the other filters, never by session or client
      assert.equal(await count({ agent_id: 'old-agent' }), 4);
      assert.equal(await count({ agent_id: 'old-agent', contains: 'delta1' }), 1);
    });
  });

// ── 51 ──────────────────────────────────────────────────────────────────────
test('51. search parameters: bad types are errors naming the parameter; empty and null are "not given"',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = envFor(home);
    await withClient(env, async (c) => {
      for (let n = 1; n <= 3; n++) await stamp(c, 'tp', { event_type: 'decision', n });
    }, { name: 'test-client-a', version: '1' });
    await withClient(env, async (c) => {
      const base = await search(c, {});
      assert.equal(base.json.total_matches, 3);
      for (const [args, text] of [
        [{ session: 5 }, /session must be a string/],
        [{ session: false }, /session must be a string/],
        [{ session: ['env:x'] }, /session must be a string/],
        [{ client: {} }, /client must be a string/],
        [{ client: 0 }, /client must be a string/],
        [{ offset: -1 }, /offset must be an integer >= 0/],
        [{ offset: '3' }, /offset must be an integer >= 0/],
        [{ offset: true }, /offset must be an integer >= 0/],
        [{ offset: false }, /offset must be an integer >= 0/],
        [{ offset: 1.5 }, /offset must be an integer >= 0/],
        [{ offset: {} }, /offset must be an integer >= 0/],
      ]) {
        const r = await search(c, args);
        assert.equal(r.isError, true, JSON.stringify(args));
        assert.match(r.text, text, JSON.stringify(args));
      }
      for (const args of [{ session: '' }, { session: null }, { client: '' }, { client: null },
        { offset: null }, { offset: 0 }, { session: '', client: null, offset: null }]) {
        const r = await search(c, args);
        assert.equal(r.isError, false, JSON.stringify(args));
        assert.equal(r.json.total_matches, 3, JSON.stringify(args));
        assert.equal(r.json.count, 3);
        assert.equal(r.json.offset, 0);
      }
    });
    // 10.0 is an integer-valued number: accepted (JSON.stringify cannot write it, so send the text)
    const ok = rawSearch(env, '{"offset":1.0}');
    assert.ok(!ok.error, ok.error);
    assert.equal(ok.offset, 1);
    assert.equal(ok.count, 2);
    const far = rawSearch(env, '{"offset":10.0}');
    assert.ok(!far.error, far.error);
    assert.equal(far.offset, 10);
    assert.deepEqual(far.events, []);
    assert.equal(far.next_offset, null);
    assert.match(rawSearch(env, '{"offset":1.25}').error, /offset must be an integer >= 0/);
  });

// ── 52 ──────────────────────────────────────────────────────────────────────
test('52. paging: pages concatenate to the unpaged list, across agents sharing the same second',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = envFor(home);
    await withClient(env, async (c) => {
      for (let n = 1; n <= 5; n++) { await stamp(c, 'pg-a', { n }); await stamp(c, 'pg-b', { n }); }
    });
    setTimestamps(home, 'pg-a', 1700000000);
    setTimestamps(home, 'pg-b', 1700000000); // same second AND same position as pg-a
    await withClient(env, async (c) => {
      const all = await search(c, { limit: 1000 });
      assert.equal(all.json.total_matches, 10);
      assert.equal(all.json.next_offset, null);
      assert.equal(all.json.offset, 0);
      const expected = where(all);
      assert.equal(new Set(expected).size, 10);
      assert.deepEqual(where(await search(c, { limit: 1000 })), expected, 'the order is not stable');

      for (const size of [3, 1, 4, 10, 7]) {
        const got = [];
        let offset = 0; let pages = 0;
        while (offset !== null) {
          const page = await search(c, { limit: size, offset });
          assert.equal(page.isError, false, page.text);
          assert.equal(page.json.offset, offset);
          assert.equal(page.json.total_matches, 10);
          got.push(...where(page));
          const next = offset + page.json.count;
          assert.equal(page.json.next_offset, next < 10 ? next : null, `size ${size} offset ${offset}`);
          assert.equal(page.json.truncated, false);
          offset = page.json.next_offset;
          assert.ok(++pages <= 10, 'paging does not end');
        }
        assert.deepEqual(got, expected, `pages of ${size}`);
      }
      // beyond the end, and exactly at the end
      for (const offset of [10, 11, 500]) {
        const r = await search(c, { offset, limit: 3 });
        assert.deepEqual(r.json.events, []);
        assert.equal(r.json.count, 0);
        assert.equal(r.json.next_offset, null);
        assert.equal(r.json.total_matches, 10);
        assert.equal(r.json.truncated, false);
      }
      // paging with a filter: total_matches counts after the filters, before offset and limit
      const filtered = await search(c, { agent_id: 'pg-a', limit: 2, offset: 1 });
      assert.equal(filtered.json.total_matches, 5);
      assert.deepEqual(where(filtered), ['pg-a#4', 'pg-a#3']);
      assert.equal(filtered.json.next_offset, 3);
    });
  });

// ── 53 ──────────────────────────────────────────────────────────────────────
test('53. paging under the byte limit: next_offset follows the events actually returned',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = envFor(home);
    await withClient(env, async (c) => {
      for (let n = 1; n <= 5; n++) {
        const r = await stamp(c, 'bulk', { n, filler: String.fromCharCode(96 + n).repeat(120 * 1024) });
        assert.equal(r.isError, false, r.text);
      }
    });
    await withClient(env, async (c) => {
      const first = await search(c, { agent_id: 'bulk', full: true, limit: 10 });
      assert.equal(first.json.truncated, true);
      assert.ok(first.json.count >= 1 && first.json.count < 5, `count ${first.json.count}`);
      assert.equal(first.json.next_offset, first.json.count, 'offset + count, never offset + limit');
      assert.ok(first.json.next_offset < 10);
      assert.equal(first.json.note, undefined);
      assert.ok(first.text.length <= 512 * 1024 + 4096);
      const got = [];
      let offset = 0; let pages = 0;
      while (offset !== null) {
        const page = await search(c, { agent_id: 'bulk', full: true, limit: 10, offset });
        assert.equal(page.isError, false, page.text);
        assert.ok(page.json.count >= 1);
        assert.equal(page.json.next_offset,
          offset + page.json.count < 5 ? offset + page.json.count : null);
        got.push(...where(page));
        offset = page.json.next_offset;
        assert.ok(++pages <= 5);
      }
      assert.deepEqual(got, ['bulk#5', 'bulk#4', 'bulk#3', 'bulk#2', 'bulk#1']);
      // without full the five fit in one answer
      const light = await search(c, { agent_id: 'bulk', limit: 10 });
      assert.equal(light.json.count, 5);
      assert.equal(light.json.truncated, false);
      assert.equal(light.json.next_offset, null);
    });
  });

// ── 54 ──────────────────────────────────────────────────────────────────────
test('54. one result larger than the answer limit is skipped with a note, and paging ends',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = envFor(home);
    const room = 256 * 1024 - 8;
    await withClient(env, async (c) => {
      assert.equal((await stamp(c, 'huge', { n: 1 })).isError, false);
      const giant = await stamp(c, 'huge', { p: 'x'.repeat(room - 200) });
      assert.equal(giant.isError, false, giant.text);
      assert.equal((await stamp(c, 'huge', { n: 3 })).isError, false);
    });
    await withClient(env, async (c) => {
      const pages = [];
      let offset = 0;
      while (offset !== null) {
        const page = await search(c, { agent_id: 'huge', full: true, limit: 10, offset });
        assert.equal(page.isError, false, page.text);
        pages.push(page.json);
        assert.ok(page.json.next_offset === null || page.json.next_offset > offset, 'no progress: a loop');
        offset = page.json.next_offset;
        assert.ok(pages.length <= 4, 'paging does not end');
      }
      assert.deepEqual(pages.map((p) => p.offset), [0, 1, 2]);
      assert.deepEqual(pages.map((p) => where({ json: p })), [['huge#3'], [], ['huge#1']]);
      assert.equal(pages[0].truncated, true);
      assert.equal(pages[0].note, undefined);
      assert.equal(pages[0].next_offset, 1);
      assert.equal(pages[1].count, 0);
      assert.equal(pages[1].truncated, true);
      assert.equal(pages[1].next_offset, 2);
      assert.match(pages[1].note, /larger than the answer limit/);
      assert.match(pages[1].note, /agent_id huge, position 2/);
      assert.match(pages[1].note, /retry without full/);
      assert.equal(pages[2].next_offset, null);
      assert.equal(pages[2].note, undefined);
      // the oversized result as the very last match: still a note, and nothing more to page
      const last = await search(c, { agent_id: 'huge', full: true, limit: 1, offset: 1 });
      assert.equal(last.json.count, 0);
      assert.equal(last.json.next_offset, 2);
      // without full the same event is returned
      const light = await search(c, { agent_id: 'huge', limit: 10 });
      assert.equal(light.json.count, 3);
      assert.equal(light.json.note, undefined);
    });
  });

// ── 55 ──────────────────────────────────────────────────────────────────────
test('55. compact stamp answer: only true drops the event; the stored event is the same',
  needsPython, LONG, async () => {
    const home = newHome();
    await withClient(envFor(home), async (c) => {
      const full = await stamp(c, 'cp', { n: 1 });
      const compact = await stamp(c, 'cp', { n: 2 }, { compact: true });
      assert.equal(compact.isError, false, compact.text);
      assert.deepEqual(Object.keys(full.json).filter((k) => k !== 'event'), Object.keys(compact.json),
        'the compact answer has every key of the default answer except event');
      assert.equal('event' in compact.json, false);
      assert.ok(full.json.event);
      for (const k of ['agent_id', 'cryptographic_agent_id', 'algorithm', 'key_protection', 'key_source', 'key_warning']) {
        assert.equal(compact.json[k], full.json[k], k);
      }
      assert.equal(compact.json.position, 2);
      assert.equal(compact.json.previous_hash, full.json.event_hash, 'compact chains on the previous event');
      assert.ok(compact.text.length < full.text.length / 2);

      for (const [i, value] of [false, 'true', 1, 'yes', null].entries()) {
        const r = await stamp(c, 'cp', { n: 10 + i }, { compact: value });
        assert.equal(r.isError, false, r.text);
        assert.ok(r.json.event, `compact ${JSON.stringify(value)} must give the full answer`);
      }
      assert.ok((await stamp(c, 'cp', { n: 20 })).json.event, 'absent: the full answer');

      // the compact event is stored, signed and chained exactly like the others
      const found = await search(c, { agent_id: 'cp', full: true, limit: 100 });
      const stored = found.json.events.find((e) => e.event_hash === compact.json.event_hash);
      assert.ok(stored && stored.position === 2);
      assert.deepEqual(Object.keys(stored.event).sort(), Object.keys(full.json.event).sort());
      assert.equal(stored.event.previous_hash, full.json.event_hash);
      assert.deepEqual(stored.event.payload.n, 2);
      assert.ok(stored.event.payload._mcp);
      const v = await c.tool('piqrypt_verify_chain', { agent_id: 'cp' });
      assert.equal(v.json.valid, true);
      assert.equal(v.json.events_checked, 8);
      // a compact event is found again from the answer alone
      const again = await search(c, { agent_id: compact.json.agent_id, contains: '"n": 2' });
      assert.ok(again.json.events.some((e) => e.event_hash === compact.json.event_hash));
    });
  });

// ── 56 ──────────────────────────────────────────────────────────────────────
test('56. tools/list: new properties, unchanged required lists; search defaults add only offset and next_offset',
  needsPython, LONG, async () => {
    const home = newHome();
    await withClient(envFor(home), async (c) => {
      const list = await c.request('tools/list');
      const tool = (n) => list.tools.find((t) => t.name === n);
      const s = tool('piqrypt_search_events').inputSchema;
      assert.equal(s.properties.session.type, 'string');
      assert.equal(s.properties.client.type, 'string');
      assert.equal(s.properties.offset.type, 'integer');
      assert.equal(s.properties.offset.minimum, 0);
      assert.equal(s.properties.offset.default, 0);
      assert.equal(s.required, undefined, 'search has no required list');
      assert.deepEqual(tool('piqrypt_stamp_event').inputSchema.required, ['payload']);
      assert.equal(tool('piqrypt_stamp_event').inputSchema.properties.compact.type, 'boolean');
      assert.match(tool('piqrypt_stamp_event').description, /compact true/);
      assert.match(tool('piqrypt_stamp_event').inputSchema.properties.compact.description, /piqrypt_search_events/);
      assert.deepEqual(tool('piqrypt_verify_chain').inputSchema.required, []);
      assert.deepEqual(tool('piqrypt_export_audit').inputSchema.required, ['agent_id']);
      assert.match(tool('piqrypt_search_events').description, /next_offset/);

      for (let n = 1; n <= 3; n++) await stamp(c, 'df', { n });
      const r = await search(c, {});
      assert.deepEqual(Object.keys(r.json).sort(),
        ['count', 'events', 'full', 'next_offset', 'offset', 'order', 'total_matches', 'truncated']);
      assert.equal(r.json.offset, 0);
      assert.equal(r.json.next_offset, null);
      assert.equal(r.json.truncated, false);
      assert.deepEqual(Object.keys(r.json.events[0]).sort(),
        ['agent_id', 'event_hash', 'event_type', 'payload', 'position', 'timestamp']);
      const some = await search(c, { limit: 2 });
      assert.equal(some.json.count, 2);
      assert.equal(some.json.next_offset, 2);
      assert.equal(some.json.total_matches, 3);
    });
  });

// ── 57 ──────────────────────────────────────────────────────────────────────
test('57. an event too large for the answer even without full: note naming piqrypt_export_audit',
  needsPython, LONG, async () => {
    const home = newHome();
    await withClient(envFor(home), async (c) => {
      // about 200 KB of text, under the payload limit; escaped to ASCII in the answer it exceeds 512 KiB
      const r = await stamp(c, 'accents', { text: '\u00e9'.repeat(100000) });
      assert.equal(r.isError, false, r.text);
      const page = await search(c, { agent_id: 'accents' });
      assert.equal(page.isError, false, page.text);
      assert.equal(page.json.count, 0);
      assert.deepEqual(page.json.events, []);
      assert.equal(page.json.truncated, true);
      assert.equal(page.json.total_matches, 1);
      assert.equal(page.json.next_offset, null);
      assert.match(page.json.note, /even without full/);
      assert.match(page.json.note, /agent_id accents, position 1/);
      assert.match(page.json.note, /piqrypt_export_audit/);
      assert.ok(!/retry without full/.test(page.json.note));
      const exported = await c.tool('piqrypt_export_audit', { agent_id: 'accents' });
      assert.equal(exported.isError, false, exported.text);
      assert.ok(exported.json.path);
      assert.equal(exported.json.events_count, 1);
      assert.equal(JSON.parse(readFileSync(exported.json.path, 'utf8')).events.length, 1);
    });
  });

// ═══ 1.8.0 lot 4: cross references between identities ══════════════════════════

const ref = (r) => ({ agent_id: r.json.agent_id, event_hash: r.json.event_hash });
const fresh = async (c, agent, n = 1) => {
  const r = await stamp(c, agent, { n }, { compact: true });
  assert.equal(r.isError, false, r.text);
  return r;
};

// ── 58 ──────────────────────────────────────────────────────────────────────
test('58. a reference is recorded, signed, in the given order; 8 accepted, 9 refused',
  needsPython, LONG, async () => {
    const home = newHome();
    await withClient(envFor(home), async (c) => {
      const a1 = await fresh(c, 'ra', 1);
      const a2 = await fresh(c, 'ra', 2);
      const b1 = await fresh(c, 'rb', 1);
      assert.match(a1.json.event_hash, /^[0-9a-f]{128}$/);

      const plain = await stamp(c, 'citer', { n: 0 });
      const one = await stamp(c, 'citer', { n: 1 }, { refs: [ref(a1)] });
      assert.equal(one.isError, false, one.text);
      assert.deepEqual(Object.keys(one.json), Object.keys(plain.json), 'the answer has no new key');
      const meta = mcpOf(one);
      assert.deepEqual(Object.keys(meta), ['client', 'session_id', 'refs']);
      assert.deepEqual(meta.refs, [{
        agent_id: a1.json.cryptographic_agent_id, label: 'ra', event_hash: a1.json.event_hash, position: 1,
      }]);
      assert.deepEqual(Object.keys(meta.refs[0]), ['agent_id', 'label', 'event_hash', 'position']);

      // several references, in the order given, two events of the same agent allowed
      const many = await stamp(c, 'citer', { n: 2 }, { refs: [ref(b1), ref(a2), ref(a1)] });
      assert.equal(many.isError, false, many.text);
      assert.deepEqual(mcpOf(many).refs.map((r) => [r.label, r.position]), [['rb', 1], ['ra', 2], ['ra', 1]]);
      assert.equal(mcpOf(many).refs[1].agent_id, a2.json.cryptographic_agent_id);
      assert.notEqual(mcpOf(many).refs[0].agent_id, mcpOf(many).refs[1].agent_id);

      // exactly 8 accepted, 9 refused
      const pool = [];
      for (let n = 3; n <= 11; n++) pool.push(ref(await fresh(c, 'rc', n)));
      const eight = await stamp(c, 'citer', { n: 3 }, { refs: pool.slice(0, 8) });
      assert.equal(eight.isError, false, eight.text);
      assert.equal(mcpOf(eight).refs.length, 8);
      const nine = await stamp(c, 'citer', { n: 4 }, { refs: pool });
      assert.equal(nine.isError, true);
      assert.match(nine.text, /refs has 9 items: at most 8/);

      // the event is signed with the references inside, and the chain verifies
      const v = await c.tool('piqrypt_verify_chain', { agent_id: 'citer' });
      assert.equal(v.json.valid, true);
      assert.equal(v.json.events_checked, 4);
      for (const agent of ['ra', 'rb', 'rc']) assert.equal((await c.tool('piqrypt_verify_chain', { agent_id: agent })).json.valid, true);
    });
  });

// ── 59 ──────────────────────────────────────────────────────────────────────
test('59. refused references name the failing item and say why',
  needsPython, LONG, async () => {
    const home = newHome();
    await withClient(envFor(home), async (c) => {
      const a1 = await fresh(c, 'ra', 1);
      const b1 = await fresh(c, 'rb', 1);
      const good = ref(a1);
      const self = await stampNoAgent(c, { n: 1 });
      assert.equal(self.json.agent_id, 'default-e2e');
      const h = a1.json.event_hash;
      const cases = [
        ['unknown agent', 'sink', [good, { agent_id: 'nobody', event_hash: h }], /refs\[1\]: unknown agent nobody in this store/],
        ['unknown hash', 'sink', [{ agent_id: 'ra', event_hash: '0'.repeat(128) }], /refs\[0\]: no event with this hash in the chain of agent ra/],
        ['hash of another agent', 'sink', [{ agent_id: 'rb', event_hash: h }], /refs\[0\]: no event with this hash/],
        ['uppercase', 'sink', [good, { agent_id: 'ra', event_hash: h.toUpperCase() }], /refs\[1\]: event_hash must be a full event hash/],
        ['short', 'sink', [{ agent_id: 'ra', event_hash: h.slice(0, 64) }], /refs\[0\]: event_hash must be a full event hash/],
        ['prefix', 'sink', [{ agent_id: 'ra', event_hash: h.slice(0, 12) }], /refs\[0\]: event_hash must be a full event hash/],
        ['number', 'sink', [{ agent_id: 'ra', event_hash: 123 }], /refs\[0\]: event_hash must be a full event hash/],
        ['null hash', 'sink', [{ agent_id: 'ra', event_hash: null }], /refs\[0\]: event_hash must be a full event hash/],
        ['bad label', 'sink', [{ agent_id: 'bad id!', event_hash: h }], /refs\[0\]: invalid agent_id/],
        ['label not text', 'sink', [{ agent_id: 5, event_hash: h }], /refs\[0\]: invalid agent_id/],
        ['own agent', 'ra', [{ agent_id: 'rb', event_hash: b1.json.event_hash }, { agent_id: 'ra', event_hash: h }], /refs\[1\]: it refers to the agent being stamped \(ra\)/],
        ['duplicate', 'sink', [good, ref(b1), good], /refs\[2\]: duplicate of refs\[0\]/],
        ['extra key', 'sink', [good, { ...ref(b1), note: 'x' }], /refs\[1\]: unexpected key 'note'/],
        ['missing hash', 'sink', [{ agent_id: 'ra' }], /refs\[0\]: missing key 'event_hash'/],
        ['missing agent', 'sink', [good, good, { event_hash: h }], /refs\[2\]: missing key 'agent_id'/],
        ['item not an object', 'sink', ['text'], /refs\[0\]: must be an object/],
        ['item null', 'sink', [good, null], /refs\[1\]: must be an object/],
        ['not an array: text', 'sink', 'ra', /refs must be an array/],
        ['not an array: object', 'sink', good, /refs must be an array/],
        ['not an array: number', 'sink', 5, /refs must be an array/],
        ['not an array: false', 'sink', false, /refs must be an array/],
      ];
      for (const [name, agent, refs, expected] of cases) {
        const r = await stamp(c, agent, { n: 9 }, { refs });
        assert.equal(r.isError, true, name);
        assert.match(r.text, expected, name);
        assert.ok(!/[0-9a-f]{128}/.test(r.text), `${name}: a hash value was echoed`);
      }
      // the default agent referencing itself, with agent_id omitted
      const selfRef = await stampNoAgent(c, { n: 2 }, { refs: [good, ref(self)] });
      assert.equal(selfRef.isError, true);
      assert.match(selfRef.text, /refs\[1\]: it refers to the agent being stamped \(default-e2e\)/);
      // the reserved key is still refused, with valid references
      const reserved = await stamp(c, 'sink', { _mcp: {} }, { refs: [good] });
      assert.equal(reserved.isError, true);
      assert.match(reserved.text, /_mcp is reserved/);
      // two different events of the same agent are not a duplicate
      const a2 = await fresh(c, 'ra', 2);
      const ok = await stamp(c, 'sink', { n: 1 }, { refs: [good, ref(a2)] });
      assert.equal(ok.isError, false, ok.text);
    });
  });

// ── 60 ──────────────────────────────────────────────────────────────────────
test('60. a refused call leaves no trace: no agent, no keystore entry, no event',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = fakeEnv(home);
    await withClient(env, async (c) => {
      const a1 = await fresh(c, 'ra', 1);
      const entriesBefore = JSON.stringify(storeEntries(home));
      assert.equal(storeEntries(home).length, 1);
      const bad = [{ agent_id: 'ra', event_hash: '1'.repeat(128) }];
      const good = ref(a1);

      // a NEW agent_id with a bad reference, and a new default agent
      const created = await stamp(c, 'brand-new', { n: 1 }, { refs: [good, ...bad] });
      assert.equal(created.isError, true);
      assert.equal(existsSync(agentDirOf(home, 'brand-new')), false);
      const viaDefault = await stampNoAgent(c, { n: 1 }, { refs: bad });
      assert.equal(viaDefault.isError, true);
      assert.equal(existsSync(agentDirOf(home, 'default-e2e')), false);
      const selfDefault = await stampNoAgent(c, { n: 1 }, { refs: [{ agent_id: 'default-e2e', event_hash: a1.json.event_hash }] });
      assert.equal(selfDefault.isError, true);
      assert.equal(existsSync(agentDirOf(home, 'default-e2e')), false);
      assert.equal(JSON.stringify(storeEntries(home)), entriesBefore, 'a keystore entry was created or changed');
      assert.equal(existsSync(join(home, '.aiss', 'agents', '.locks', 'brand-new')), false);

      // an existing agent gets no event
      await fresh(c, 'ra', 2);
      const snap = snapshotDir(agentDirOf(home, 'ra'));
      const refused = await stamp(c, 'ra', { n: 3 }, { refs: bad });
      assert.equal(refused.isError, true);
      assert.equal(snapshotDir(agentDirOf(home, 'ra')), snap);
      assert.equal((await search(c, { agent_id: 'ra' })).json.total_matches, 2);
      // referenced agents are not modified by being referenced
      const ok = await stamp(c, 'cite-ra', { n: 1 }, { refs: [good] });
      assert.equal(ok.isError, false, ok.text);
      assert.equal(snapshotDir(agentDirOf(home, 'ra')), snap, 'a referenced agent was modified');
      assert.equal(storeEntries(home).length, 2); // ra and cite-ra, each with its own entry
    });
  });

// ── 61 ──────────────────────────────────────────────────────────────────────
test('61. refs absent, null and [] give the same event content',
  needsPython, LONG, async () => {
    const home = newHome();
    await withClient(envFor(home), async (c) => {
      const a1 = await fresh(c, 'ra', 1);
      void a1;
      const variants = [{}, { refs: null }, { refs: [] }];
      const events = [];
      for (const extra of variants) {
        const r = await stamp(c, 'same', { n: 1, text: 'x' }, extra);
        assert.equal(r.isError, false, r.text);
        events.push(r.json.event);
        assert.deepEqual(Object.keys(mcpOf(r)), ['client', 'session_id']);
        assert.equal(JSON.stringify(r.json.event.payload), JSON.stringify(events[0].payload));
        assert.deepEqual(Object.keys(r.json), Object.keys((await stamp(c, 'same2', { n: 1 })).json));
      }
      // same keys in the signed event as well
      assert.deepEqual(Object.keys(events[1]), Object.keys(events[0]));
      assert.deepEqual(Object.keys(events[2]), Object.keys(events[0]));
    });
  });

// ── 62 ──────────────────────────────────────────────────────────────────────
test('62. references are signed; a pre-lot-2 event can be referenced; search finds the referencing event',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = envFor(home);
    for (const n of [1, 2]) {
      assert.ok(!runFault(env, 'legacy_events', 'stamp', { agent_id: 'oldie', payload: { n } }).json.error);
    }
    await withClient(env, async (c) => {
      const found = await search(c, { agent_id: 'oldie', limit: 10 });
      assert.equal(found.json.events.length, 2);
      assert.equal(found.json.events[0].payload._mcp, undefined);
      const target = found.json.events[0]; // position 2, no _mcp
      assert.equal(target.position, 2);
      const r = await stamp(c, 'newer', { n: 1 }, { refs: [{ agent_id: 'oldie', event_hash: target.event_hash }] });
      assert.equal(r.isError, false, r.text);
      assert.equal(mcpOf(r).refs[0].position, 2);
      await stamp(c, 'newer', { n: 2 });
      assert.equal((await c.tool('piqrypt_verify_chain', { agent_id: 'newer' })).json.valid, true);
      assert.equal((await c.tool('piqrypt_verify_chain', { agent_id: 'oldie' })).json.valid, true);
      // the references are inside the signed payload: search by hash finds the event that cites it
      const citing = await search(c, { contains: target.event_hash });
      assert.deepEqual(where(citing), ['newer#1']);
      // verification checks one chain only: it does not follow references
      const lone = await c.tool('piqrypt_verify_chain', { agent_id: 'newer' });
      assert.equal(lone.json.valid, true);
    });
    // changing a recorded reference breaks the signature of the citing event
    storeEditor(home, 'newer').modify(0, (ev) => { ev.payload._mcp.refs[0].position = 9; });
    await withClient(env, async (c) => {
      const v = await c.tool('piqrypt_verify_chain', { agent_id: 'newer' });
      assert.equal(v.json.valid, false);
      assert.equal((await c.tool('piqrypt_verify_chain', { agent_id: 'oldie' })).json.valid, true);
    });
  });

// ── 63 ──────────────────────────────────────────────────────────────────────
test('63. two processes referencing each other at the same time: no lock timeout, both chains verify',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = envFor(home);
    const one = new Client(env);
    const two = new Client(env);
    try {
      await one.init({ name: 'test-client-a', version: '1' });
      await two.init({ name: 'test-client-b', version: '1' });
      let tipA = ref(await fresh(one, 'cross-a', 0));
      let tipB = ref(await fresh(two, 'cross-b', 0));
      for (let round = 1; round <= 5; round++) {
        const [ra, rb] = await Promise.all([
          stamp(one, 'cross-a', { round }, { refs: [tipB], compact: true }),
          stamp(two, 'cross-b', { round }, { refs: [tipA], compact: true }),
        ]);
        assert.equal(ra.isError, false, `round ${round}: ${ra.text}`);
        assert.equal(rb.isError, false, `round ${round}: ${rb.text}`);
        assert.equal(ra.json.position, round + 1);
        assert.equal(rb.json.position, round + 1);
        tipA = ref(ra); tipB = ref(rb);
      }
      for (const agent of ['cross-a', 'cross-b']) {
        const v = await one.tool('piqrypt_verify_chain', { agent_id: agent });
        assert.equal(v.json.valid, true, agent);
        assert.equal(v.json.events_checked, 6);
      }
      assert.ok(!/lock|timed out|timeout/i.test(one.stderr + two.stderr), 'a lock problem was logged');
    } finally { await one.close(); await two.close(); }
  });

// ── 64 ──────────────────────────────────────────────────────────────────────
test('64. tools/list: refs in the stamp schema, required unchanged', async () => {
  await withClient(envFor(newHome()), async (c) => {
    const list = await c.request('tools/list');
    const tool = list.tools.find((t) => t.name === 'piqrypt_stamp_event');
    assert.deepEqual(tool.inputSchema.required, ['payload']);
    const refs = tool.inputSchema.properties.refs;
    assert.equal(refs.type, 'array');
    assert.equal(refs.maxItems, 8);
    assert.equal(refs.items.type, 'object');
    assert.deepEqual(refs.items.required, ['agent_id', 'event_hash']);
    assert.equal(refs.items.additionalProperties, false);
    assert.deepEqual(Object.keys(refs.items.properties).sort(), ['agent_id', 'event_hash']);
    assert.match(refs.description, /does not authenticate the client/);
    assert.match(tool.description, /refs/);
    assert.deepEqual(list.tools.map((t) => t.name).sort(),
      ['piqrypt_export_audit', 'piqrypt_search_events', 'piqrypt_stamp_event', 'piqrypt_verify_chain']);
  });
});

// ── 65 to 80: the enriched report (1.8.0) ───────────────────────────────────
// The page script is tested without a browser: it runs in node:vm, with string code generation
// switched off, against a small fake document that records every write and every attribute and
// fails on any forbidden API. Pages for most tests are built from synthetic rows through the
// compiled modules (no Python needed); the end-to-end tests use real chains.

function dataBlock(html) {
  const m = html.match(/<script type="application\/json" id="piqrypt-data">([\s\S]*?)<\/script>/);
  assert.ok(m, 'the data block is present');
  return JSON.parse(m[1]);
}
function scriptOf(html) {
  const all = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.equal(all.length, 1, 'exactly one executable script');
  return all[0][1];
}
function appFallback(html) {
  const m = html.match(/<div id="app">([\s\S]*?)<\/div>\n<\/main>/);
  assert.ok(m, 'the fallback is inside the app container');
  return m[1];
}
const sha256b64 = (text) => createHash('sha256').update(text, 'utf8').digest('base64');

const ALLOWED_ATTRS = new Set(['class', 'id', 'role', 'tabindex', 'aria-label', 'href', 'for', 'type', 'value', 'hidden',
  'readonly', 'rows']);
const ALLOWED_EVENTS = new Set(['click', 'input', 'change']);
const ALLOWED_TAGS = new Set(['div', 'section', 'h1', 'h2', 'p', 'span', 'strong', 'dl', 'dt', 'dd', 'ul', 'ol',
  'li', 'pre', 'code', 'a', 'table', 'thead', 'tbody', 'tr', 'th', 'td', 'input', 'select', 'option', 'button', 'label',
  'textarea']);

/** Runs the page script against a recording fake document. Returns what it wrote. */
function runPage(html, { hash, json, navigator } = {}) {
  const jsonText = json ?? html.match(/<script type="application\/json" id="piqrypt-data">([\s\S]*?)<\/script>/)[1];
  const log = { forbidden: [], attrs: [], tags: [], texts: [], clears: 0, focus: [] };
  class FakeNode {
    constructor(tag) {
      this.tag = tag; this.children = []; this.attrs = new Map(); this.listeners = new Map();
      this.value = ''; this.disabled = false;
    }
    appendChild(child) { this.children.push(child); return child; }
    setAttribute(name, value) {
      if (!ALLOWED_ATTRS.has(name)) log.forbidden.push(`attribute ${name}`);
      log.attrs.push([name, String(value), this.tag]);
      this.attrs.set(name, String(value));
    }
    removeAttribute(name) { this.attrs.delete(name); }
    addEventListener(type, fn) {
      if (!ALLOWED_EVENTS.has(type)) log.forbidden.push(`event ${type}`);
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    focus() { log.focus.push(this); }
    select() { this.selected = true; }
    set innerHTML(v) { log.forbidden.push('innerHTML'); }
    set outerHTML(v) { log.forbidden.push('outerHTML'); }
    set textContent(v) { log.clears += 1; this.children = v === '' ? [] : [{ text: String(v) }]; }
    insertAdjacentHTML() { log.forbidden.push('insertAdjacentHTML'); }
  }
  const root = new FakeNode('div');
  const document = {
    createElement(tag) { log.tags.push(tag); return new FakeNode(tag); },
    createTextNode(text) { const n = { text: String(text) }; log.texts.push(n.text); return n; },
    getElementById(id) {
      if (id === 'app') return root;
      if (id === 'piqrypt-data') return { textContent: jsonText };
      return null;
    },
    write() { log.forbidden.push('document.write'); },
    writeln() { log.forbidden.push('document.writeln'); },
  };
  const sandbox = { document };
  if (hash !== undefined) sandbox.location = { hash };
  if (navigator !== undefined) sandbox.navigator = navigator;
  const context = vm.createContext(sandbox, { codeGeneration: { strings: false, wasm: false } });
  vm.runInContext(scriptOf(html), context, { timeout: 30000 });
  const walk = (node, fn, visibleOnly) => {
    fn(node);
    if (visibleOnly && node.attrs.has('hidden')) return;
    for (const c of node.children) if (c.text === undefined) walk(c, fn, visibleOnly);
  };
  const collect = (visibleOnly) => {
    const out = [];
    const rec = (node) => {
      if (visibleOnly && node.attrs.has('hidden')) return;
      for (const c of node.children) { if (c.text !== undefined) out.push(c.text); else rec(c); }
    };
    rec(root);
    return out;
  };
  const nodes = (pred) => { const out = []; walk(root, (n) => { if (pred(n)) out.push(n); }, false); return out; };
  const run = {
    root, log, context, nodes,
    assertClean() {
      assert.deepEqual(log.forbidden, [], 'the script used a forbidden API, attribute or event');
      for (const tag of log.tags) assert.ok(ALLOWED_TAGS.has(tag), `tag ${tag}`);
    },
    get focused() { return log.focus[log.focus.length - 1]; },
    get texts() { return collect(true); },
    get text() { return collect(true).join('\n'); },
    get allText() { return collect(false).join('\n'); },
    get hrefs() { return nodes((n) => n.attrs.has('href')).map((n) => n.attrs.get('href')); },
    get ids() { return nodes((n) => n.attrs.has('id')).map((n) => n.attrs.get('id')); },
    get eventIds() { return run.ids.filter((id) => /^e[0-9]+$/.test(id)); },
    find(id) { const f = nodes((n) => n.attrs.get('id') === id); assert.equal(f.length, 1, `control ${id}`); return f[0]; },
    button(label) {
      const f = nodes((n) => n.tag === 'button' && n.children.some((c) => c.text !== undefined && c.text.startsWith(label)));
      assert.ok(f.length >= 1, `button ${label}`);
      return f[0];
    },
    fire(node, type) {
      assert.ok(!node.disabled || type !== 'click', 'a disabled button was clicked');
      for (const fn of node.listeners.get(type) ?? []) fn({ target: node });
    },
    set(id, value, type = 'change') { const n = run.find(id); n.value = value; run.fire(n, type); },
    click(label) { run.fire(run.button(label), 'click'); },
  };
  run.assertClean();
  return run;
}

const HASH = (n) => n.toString(16).padStart(128, '0');
const item = (position, over = {}) => ({
  agent_id: 'x', position, timestamp: 1700000000 + position, event_type: 'step', event_hash: HASH(position),
  payload: { n: position }, ...over,
});
const distUrl = (name) => pathToFileURL(join(ROOT, 'dist', name)).href;
async function reportModules() {
  return {
    html: await import(distUrl('report-html.js')),
    data: await import(distUrl('report-data.js')),
    page: await import(distUrl('report-page.js')),
  };
}
async function synthPage(items, opts = {}) {
  const { html, data } = await reportModules();
  const rows = items.map((i) => data.shapeRow(i)).filter(Boolean);
  const read = {
    rows, total: opts.total ?? (rows.length ? rows[rows.length - 1].p : 0), consumed: rows.length,
    changed: opts.changed ?? false, gaps: opts.gaps ?? [], gapsMore: false, capped: opts.capped ?? false,
    anomaly: false, bytes: 0,
  };
  const verdict = opts.verdict ?? { state: 'valid', checked: rows.length, position: null, reason: '' };
  return html.buildAgentPage({
    label: opts.label ?? 'synth', cryptoId: 'c'.repeat(64), algorithm: 'AISS-2.1', verdict, read,
    mode: opts.mode ?? 'single', generatedAt: new Date(1700001000000), version: '9.9.9',
    pages: opts.pages ?? {}, own: opts.own ?? null,
  });
}
const LS = String.fromCharCode(0x2028);
const PS = String.fromCharCode(0x2029);
const RLO = String.fromCharCode(0x202e);
const EVIL = `</script><img src=x onerror=alert(1)>"'&${LS}${PS}${RLO}end`;

test('65. report page: exact CSP, hashes recomputed from the file, one script, no forbidden construct', async () => {
  const html = await synthPage([item(1), item(2)]);
  const second = await synthPage([item(1), item(2), item(3)], { label: 'other' });
  assert.ok(!html.startsWith('\ufeff'), 'no BOM');
  const style = html.match(/<style>([\s\S]*?)<\/style>/)[1];
  const script = scriptOf(html);
  const csp = `default-src 'none'; script-src 'sha256-${sha256b64(script)}'; style-src 'sha256-${sha256b64(style)}'; ` +
    `img-src data:; base-uri 'none'; form-action 'none'`;
  assert.ok(html.includes(`<head>\n<meta http-equiv="Content-Security-Policy" content="${csp}">`),
    'the policy is the first element of head and has the exact value');
  assert.equal([...html.matchAll(/<script/g)].length, 2, 'one data block and one script');
  assert.equal([...html.matchAll(/<\/script>/g)].length, 2);
  assert.equal([...html.matchAll(/<script type="application\/json"/g)].length, 1);
  assert.equal(scriptOf(second), script, 'the script is the same bytes on every run');
  const { page } = await reportModules();
  assert.equal(script, page.PAGE_SCRIPT);
  for (const bad of [/\son[a-z]+\s*=/i, /javascript:/i, /https?:/i, /\sstyle\s*=/i, /<link/i,
    /<iframe/i, /<object/i, /<embed/i, /<form/i, /<base/i, /<meta http-equiv="refresh"/i]) {
    assert.ok(!bad.test(html), `the page matches ${bad}`);
  }
  for (const bad of [/\beval\b/, /\bFunction\b/, /innerHTML/, /outerHTML/, /insertAdjacentHTML/, /document\.write/,
    /XMLHttpRequest/, /\bfetch\b/, /WebSocket/, /sendBeacon/, /setTimeout/, /setInterval/, /\bimport\s*\(/,
    /RegExp/, /localStorage/, /sessionStorage/, /document\.cookie/, /location\.(href|assign|replace|search|reload|pathname|origin)/,
    /\blocation\s*=(?!=)/, /history/, /\bwindow\b/, /\bstyle\b/, /\.src\b/, /innerText/, /\.on[a-z]+\s*=/]) {
    assert.ok(!bad.test(script), `the script matches ${bad}`);
  }
  assert.equal([...script.matchAll(/'href'/g)].length, 1, 'href is set in exactly one place');
  assert.equal([...script.matchAll(/setAttribute\(/g)].length, 3, 'attribute writes: the helper, the link function and the fixed hidden flag');
  assert.equal([...script.matchAll(/setAttribute\('hidden', ''\)/g)].length, 1);
  assert.ok(!/setAttribute\('style'/.test(script));
  assert.equal([...script.matchAll(/location\.hash/g)].length, 2, 'the only part of the address that is read is the fragment');
  assert.ok(!/<noscript/.test(html), 'the fallback lives in the page container');
  // the clipboard: one feature check and one call, and no other property of navigator
  assert.equal([...script.matchAll(/navigator/g)].length, 4);
  assert.equal(script.replace("typeof navigator === 'object' && navigator ? navigator.clipboard : null", '')
    .replace('navigator.clipboard.writeText(text)', '').includes('navigator'), false);
  assert.ok(!/navigator\.(?!clipboard\b)/.test(script));
  assert.ok(script.includes("ok = value === '14';") && script.includes("attr(area, 'rows', '14');"), 'rows: one fixed value');
});

test('66. report page: hostile values render as inert text', async () => {
  const items = [item(1, {
    event_type: EVIL,
    payload: { k: EVIL, long: 'x'.repeat(100000), [EVIL]: 1,
      _mcp: { client: { name: EVIL, version: EVIL }, session_id: EVIL,
        refs: [{ agent_id: EVIL, label: EVIL, event_hash: HASH(7), position: 3 }] } },
  })];
  const html = await synthPage(items, { label: `lbl-${EVIL}` });
  assert.ok(!html.includes(LS) && !html.includes(PS) && !html.includes(RLO), 'no raw separator or bidi control');
  assert.equal([...html.matchAll(/<\/script>/g)].length, 2, 'the payload cannot close the script');
  assert.ok(!html.includes('onerror=alert(1)>'), 'no raw tag text outside escapes');
  const run = runPage(html);
  assert.deepEqual(run.hrefs, []);
  assert.ok(run.log.tags.every((t) => !['img', 'script', 'iframe', 'a', 'form'].includes(t)), 'only plain tags were created');
  assert.ok(run.text.includes('</script><img src=x onerror=alert(1)>'), 'the text is shown as text');
  assert.ok(run.text.includes('\\u{202E}') && run.text.includes('\\u{2028}') && run.text.includes('\\u{2029}'),
    'control and format characters are made visible');
  for (const t of run.log.texts) assert.ok(!/[\u2028\u2029\u202e]/.test(t), 'no raw separator reaches a text node');
  assert.ok(run.text.includes('truncated, '), 'the long payload is cut with a note');
  assert.ok(!run.log.texts.some((t) => t.length > 4300), 'no text node is longer than the display limit plus markup');
  for (const [name] of run.log.attrs) assert.ok(ALLOWED_ATTRS.has(name));
  // the fallback escapes the label too
  const fallback = appFallback(html);
  assert.ok(!fallback.includes('<img') && fallback.includes('&lt;/script&gt;'));
});

test('67. report page: names such as __proto__ are only text, counts use Map, nothing is polluted', async () => {
  const names = ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf'];
  const items = names.map((name, i) => item(i + 1, {
    event_type: name,
    payload: { _mcp: { client: { name, version: name }, session_id: name,
      refs: [{ agent_id: 'id', label: name, event_hash: HASH(1), position: 1 }] } },
  }));
  const pages = Object.fromEntries([['__proto__', 'report-proto.html'], ['constructor', 'report-ctor.html']]);
  const html = await synthPage(items, { label: '__proto__', mode: 'all', pages, own: 'report-own.html' });
  const run = runPage(html);
  for (const name of names) assert.ok(run.text.includes(`${name}: 1`), `${name} is counted as text`);
  assert.equal(vm.runInContext('Object.prototype.polluted === undefined && ({}).polluted === undefined', run.context), true);
  assert.deepEqual(Object.keys(vm.runInContext('({})', run.context)), []);
  assert.deepEqual([...run.hrefs].sort(), ['report-ctor.html#e1', 'report-proto.html#e1'],
    'only labels that have a page of this run become links');
  const { page } = await reportModules();
  assert.ok(!/new RegExp|RegExp\(/.test(page.PAGE_SCRIPT), 'no regular expression is built from data');
});

test('68. report page: links only from the closed file-name map, with the strict fragment', async () => {
  const pages = {
    a: 'report-ok.html', b: 'javascript:alert(1)', c: 'http://evil.example/x.html', d: '../report-x.html',
    e: 'report-x.html#e1', f: 'report-x.html\n', g: 'REPORT-x.html', h: 'report-.html', i: 'report-a b.html',
  };
  const labels = Object.keys(pages);
  const bad = [1.5, '5', -1, 0, 1e12, null];
  const refs = labels.map((label) => ({ agent_id: 'id', label, event_hash: HASH(1), position: 1 }));
  for (const position of bad) refs.push({ agent_id: 'id', label: 'a', event_hash: HASH(1), position });
  refs.push({ agent_id: 'id', label: 'a', event_hash: 'not-a-hash', position: 2 });
  const html = await synthPage([item(1, { payload: { _mcp: { refs } } })], { mode: 'all', pages, own: 'report-own.html' });
  const run = runPage(html);
  assert.deepEqual(run.hrefs, ['report-ok.html#e1'], 'one link: the only valid file name and a numeric position');
  assert.ok(run.hrefs.every((h) => /^report-[A-Za-z0-9_-]+\.html(#e[0-9]{1,9})?$/.test(h)));
  assert.ok(run.ids.every((id) => /^(e[0-9]{1,9}|f-[a-z]+)$/.test(id)));
  // a single report has no map: no link at all
  const single = runPage(await synthPage([item(1, { payload: { _mcp: { refs } } })]));
  assert.deepEqual(single.hrefs, []);
});

test('69. report page: empty chain, one event, many events, gaps, changed chain, invalid chain', async () => {
  // empty chain: a statement, not a failure
  const empty = await synthPage([], { verdict: { state: 'empty', checked: 0, position: null, reason: 'no events' } });
  const e = runPage(empty);
  assert.ok(e.text.includes('No events yet') && !/INVALID/.test(e.text));
  assert.ok(appFallback(empty).includes('No events yet'));
  assert.ok(!e.text.includes('Chain head') && !e.text.includes('Latest event hash'), 'no head box without events');
  assert.ok(!e.text.includes('has an identity'));
  // one event
  const one = runPage(await synthPage([item(1)]));
  one.click('Details of #1');
  assert.ok(one.text.includes('hash of the previous event: none, this is the first event'));
  assert.ok(!one.text.includes('previous_hash'));
  // more than 1000 events: 50 cards, newest first
  const many = runPage(await synthPage(Array.from({ length: 1200 }, (_, i) => item(i + 1))));
  assert.equal(many.eventIds.length, 50);
  assert.equal(many.eventIds[0], 'e1200');
  assert.equal(many.eventIds[49], 'e1151');
  // gaps and the loaded range
  const gapped = runPage(await synthPage([item(3), item(4), item(6)], { total: 6, gaps: [5] }));
  assert.ok(gapped.text.includes('event at position 5 not loaded (larger than the answer limit): ' +
    'read it with the export tool'));
  for (const [p, previous] of [[4, `(position 3): ${HASH(3)}`], [3, '(position 2): outside the loaded range'],
    [6, '(position 5): outside the loaded range']]) {
    gapped.click(`Details of #${p}`);
    assert.ok(gapped.text.includes(`hash of the previous event ${previous}`), previous);
    gapped.click('Back to the list');
  }
  // the chain changed while reading
  const changed = runPage(await synthPage([item(1), item(2)], { total: 7, changed: true,
    verdict: { state: 'valid', checked: 5, position: null, reason: '' } }));
  assert.ok(changed.text.includes('The chain changed while the report was being read: verified 5 events at ' +
    'generation; the chain holds 7 events.'));
  // (the "Showing the latest" sentence appears only when the read stopped at its limit: test 81)
  // an invalid chain
  const bad = runPage(await synthPage([item(1), item(2)],
    { verdict: { state: 'invalid', checked: 2, position: 2, reason: EVIL } }));
  assert.ok(bad.text.includes('Chain INVALID: first failure at position 2: </script>'));
  assert.ok(bad.log.attrs.some((a) => a[0] === 'role' && a[1] === 'alert'));
  // the page states what the client fields are and that nothing is re-verified
  const ok = runPage(await synthPage([item(1, { payload: { _mcp: { client: { name: 'c1', version: '2' }, session_id: 's1' } } })]));
  assert.ok(ok.text.includes('declared by the client process') && ok.text.includes('not authenticated'));
  assert.ok(ok.text.includes('does not check the signatures again'));
});

test('70. report page: the no-script fallback holds the verdict, the facts and the tip hash', async () => {
  const html = await synthPage([item(1), item(2)], { label: 'a<b>&"x' });
  const fallback = appFallback(html);
  assert.ok(fallback.includes('a&lt;b&gt;&amp;&quot;x'));
  assert.ok(!fallback.includes('<b>'));
  assert.ok(fallback.includes('Chain valid: 2 events checked'));
  assert.ok(fallback.includes(HASH(2)), 'the tip hash');
  assert.ok(fallback.includes('c'.repeat(64)), 'the cryptographic id');
  assert.ok(fallback.includes('Verified when this page was generated'));
});

test('71. report index: links only to pages of the run, skipped names, timeline limit and order', async () => {
  const { html, data } = await reportModules();
  const mk = (label, file, start, state = 'valid') => ({
    label, file, events: 300, last: 1700000000 + start + 299, state, checked: 300,
    rows: Array.from({ length: 300 }, (_, i) => data.shapeRow(item(i + 1, {
      timestamp: 1700000000 + start + i,
      payload: { _mcp: { client: { name: 'c', version: '1' }, session_id: 's',
        refs: [{ agent_id: 'id', label: 'one', event_hash: HASH(1), position: i + 1 }] } },
    }))),
  });
  const agents = [mk('one', 'report-one-1.html', 0), mk('two', 'report-two-1.html', 5),
    mk('three', 'report-three-1.html', 9), mk('four', null, 0, 'none')];
  const page = html.buildIndexPage({
    generatedAt: new Date(1700001000000), version: '9.9.9', agents,
    skipped: [html.visible(`bad ${RLO}x`)], withoutIdentity: 2, notes: ['a note'],
    pages: { one: 'report-one-1.html', two: 'report-two-1.html', three: 'report-three-1.html' },
  });
  assert.ok(!page.includes(LS) && !page.includes(RLO));
  const d = dataBlock(page);
  assert.equal(d.timeline.length, 500);
  for (let i = 1; i < d.timeline.length; i++) assert.ok(d.timeline[i - 1].t >= d.timeline[i].t, 'newest first');
  const run = runPage(page);
  assert.ok(run.text.includes('skipped: invalid name'));
  assert.ok(run.text.includes('\\u{202E}'));
  assert.ok(run.text.includes('2 agent folders have no readable identity'));
  assert.ok(run.text.includes('not read'));
  const allowed = new Set(['report-one-1.html', 'report-two-1.html', 'report-three-1.html']);
  for (const h of run.hrefs) assert.ok(allowed.has(h.split('#')[0]), h);
  assert.ok(run.hrefs.some((h) => h.startsWith('report-one-1.html#e')), 'references link to pages of the run');
  const fallback = appFallback(page);
  assert.ok(fallback.includes('href="report-one-1.html"'));
});

test('72. report reader: paging, cap on events, gaps from positions, changed chain, byte cap', async () => {
  const { data } = await reportModules();
  const make = (total, { omit = [], noteText = 'nothing here', changeAfter = null } = {}) => {
    const calls = [];
    const call = async (command, params) => {
      calls.push({ command, params });
      assert.equal(command, 'search');
      assert.equal(params.full, false);
      assert.equal(typeof params.to_timestamp, 'number');
      let t = total;
      if (changeAfter !== null && calls.length > changeAfter) t = total + 1;
      const events = [];
      let consumed = 0;
      for (let p = t - params.offset; p >= 1 && consumed < params.limit; p--) {
        consumed++;
        if (!omit.includes(p)) events.push(item(p));
      }
      const next = params.offset + consumed < t ? params.offset + consumed : null;
      return { events, count: events.length, total_matches: t, truncated: omit.length > 0, next_offset: next,
        ...(omit.length ? { note: noteText } : {}) };
    };
    return { call, calls };
  };
  const opts = { maxEvents: 5000, byteCap: 8 * 1024 * 1024, nowSeconds: 1700000000 };
  // 2500 events: three pages, oldest first, nothing missing
  const a = make(2500);
  const full = await data.readChain(a.call, 'x', opts);
  assert.equal(a.calls.length, 3);
  assert.deepEqual(a.calls.map((c) => c.params.offset), [0, 1000, 2000]);
  assert.equal(full.rows.length, 2500);
  assert.equal(full.rows[0].p, 1);
  assert.equal(full.rows[2499].p, 2500);
  assert.deepEqual(full.gaps, []);
  assert.equal(full.total, 2500);
  assert.equal(full.changed, false);
  // a limit on the number of events: the latest ones
  const b = make(2500);
  const limited = await data.readChain(b.call, 'x', { ...opts, maxEvents: 1000 });
  assert.equal(b.calls.length, 1);
  assert.equal(limited.rows.length, 1000);
  assert.equal(limited.rows[0].p, 1501);
  assert.equal(limited.total, 2500);
  // positions the bridge left out are found from the positions, not from the note
  const c = make(1500, { omit: [1200, 400], noteText: 'unrelated words, position 7' });
  const holes = await data.readChain(c.call, 'x', opts);
  assert.deepEqual(holes.gaps, [400, 1200]);
  assert.equal(holes.rows.length, 1498);
  // the chain grows between two pages
  const d = make(2500, { changeAfter: 1 });
  const grown = await data.readChain(d.call, 'x', opts);
  assert.equal(grown.changed, true);
  assert.deepEqual(grown.gaps, []);
  // the byte cap keeps the newest rows
  const e = make(100);
  const fat = async (command, params) => {
    const answer = await e.call(command, params);
    for (const ev of answer.events) ev.payload = { blob: 'z'.repeat(3000) };
    return answer;
  };
  const capped = await data.readChain(fat, 'x', { ...opts, byteCap: 100 * 1024 });
  assert.equal(capped.capped, true);
  assert.ok(capped.bytes <= 100 * 1024 && capped.rows.length > 10 && capped.rows.length < 100);
  assert.equal(capped.rows[capped.rows.length - 1].p, 100);
  // a paging answer that does not move forward stops the read
  const stuck = async () => ({ events: [item(3)], total_matches: 3, truncated: true, next_offset: 0 });
  const anomaly = await data.readChain(stuck, 'x', opts);
  assert.equal(anomaly.anomaly, true);
});

test('73. report rows: defensive shaping, cut on code points, at most 8 references', async () => {
  const { data } = await reportModules();
  const emoji = String.fromCodePoint(0x1f600);
  const cut = data.cutCodePoints('a'.repeat(3999) + emoji + emoji, 4000);
  assert.equal(cut.removed, 1);
  assert.equal(cut.text.length, 3999 + 2, 'the pair is kept whole');
  assert.ok(!/[\ud800-\udbff]$/.test(cut.text));
  assert.equal(data.cutCodePoints('abc', 4000).removed, 0);
  const refs = Array.from({ length: 12 }, (_, i) => ({ agent_id: 'id', label: 'l', event_hash: HASH(i + 1), position: i + 1 }));
  const row = data.shapeRow(item(1, { payload: { keep: 1, _mcp: { client: { name: 'c', version: '1' }, session_id: 's', refs } } }));
  assert.equal(row.r.length, 8);
  assert.equal(row.rm, 4);
  assert.equal(row.c, 'c');
  assert.ok(!row.x.includes('_mcp') && row.x.includes('"keep"'));
  // wrong shapes are ignored, not trusted
  const odd = data.shapeRow(item(2, { payload: { _mcp: { client: 'x', session_id: 7, refs: 'no' } } }));
  assert.equal(odd.c, undefined);
  assert.equal(odd.s, undefined);
  assert.deepEqual(odd.r, []);
  const odd2 = data.shapeRow(item(3, { payload: { _mcp: { client: { name: 5, version: [] },
    refs: [null, 1, 'x', { label: 3 }, { label: 'a', agent_id: 'b', event_hash: 'zz', position: 1 }] } } }));
  assert.equal(odd2.c, undefined);
  assert.deepEqual(odd2.r, []);
  for (const payload of [null, 'text', 5, [1, 2], true]) assert.ok(data.shapeRow(item(4, { payload })));
  assert.equal(data.shapeRow(item(0)), null);
  assert.equal(data.shapeRow(item(1.5)), null);
  assert.equal(data.shapeRow(null), null);
  // the verdict: the bridge counts from 0, the page from 1; an empty chain is not a failure
  assert.deepEqual(data.readVerdict({ valid: false, events_checked: 0, reason: 'no events: an empty list proves nothing' }),
    { state: 'empty', checked: 0, position: null, reason: 'no events' });
  const bad = data.readVerdict({ valid: false, events_checked: 4, first_failure: { index: 1, reason: 'bad' } });
  assert.equal(bad.state, 'invalid');
  assert.equal(bad.position, 2);
});

test('74. --report: real chain with hostile client fields and a reference, page runs clean', needsPython, LONG, async () => {
  const home = newHome();
  const env = envFor(home);
  let target = '';
  await withClient(env, async (c) => {
    target = (await stamp(c, 'target-agent', { n: 1 })).json.event_hash;
  }, { name: 'test-client-a', version: '1' });
  await withClient(env, async (c) => {
    const r = await stamp(c, 'hostile-agent', { event_type: EVIL, text: EVIL, long: 'y'.repeat(9000) },
      { refs: [{ agent_id: 'target-agent', event_hash: target }] });
    assert.equal(r.isError, false, r.text);
    assert.equal((await stamp(c, 'hostile-agent', { n: 2 })).isError, false);
  }, { name: `</script><b>${RLO}x`, version: '1<2' });
  const run = runReportCli(home, 'hostile-agent', '--no-open');
  assert.equal(run.status, 0, run.stderr);
  const html = readFileSync(reportFiles(home)[0], 'utf8');
  assert.ok(!html.includes(RLO) && !html.includes(LS));
  assert.equal([...html.matchAll(/<\/script>/g)].length, 2);
  const page = runPage(html);
  assert.ok(page.text.includes('Chain valid: 2 events checked'));
  assert.ok(page.text.includes('declared by the client process: </script><b>\\u{202E}x 1<2'));
  assert.ok(page.text.includes('target-agent #1'), 'the reference is shown');
  assert.deepEqual(page.hrefs, [], 'a single report links to no other page');
  assert.ok(page.text.includes('truncated, '));
  const d = dataBlock(html);
  assert.equal(d.rows.length, 2);
  assert.ok(!JSON.stringify(d).includes('signature'), 'no signature is embedded');
});

test('75. --report: an agent whose chain has no events says "No events yet"', needsPython, LONG, async () => {
  const home = newHome();
  await withClient(envFor(home), async (c) => {
    assert.equal((await stamp(c, 'hollow', { n: 1 })).isError, false);
  });
  storeEditor(home, 'hollow').remove(0);
  const run = runReportCli(home, 'hollow', '--no-open');
  assert.equal(run.status, 0, run.stderr);
  const html = readFileSync(reportFiles(home)[0], 'utf8');
  assert.equal(dataBlock(html).verdict.state, 'empty');
  const page = runPage(html);
  assert.ok(page.text.includes('No events yet') && !/INVALID/.test(page.text));
});

test('76. --report --all: index, one page per agent, real names, links, one stdout line', needsPython, LONG, async () => {
  const home = newHome();
  const env = envFor(home);
  let target = '';
  await withClient(env, async (c) => {
    for (const name of ['a.b', 'a_b', 'index']) assert.equal((await stamp(c, name, { n: 1 })).isError, false);
    target = (await stamp(c, 'a.b', { n: 2 })).json.event_hash;
  }, { name: 'test-client-a', version: '1' });
  await new Promise((r) => setTimeout(r, 1100));
  await withClient(env, async (c) => {
    const r = await stamp(c, 'zeta', { n: 1 }, { refs: [{ agent_id: 'a.b', event_hash: target }] });
    assert.equal(r.isError, false, r.text);
  }, { name: 'test-client-b', version: '1' });
  const run = spawnSync(process.execPath, [SERVER, '--report', '--all', '--no-open'],
    { env, encoding: 'utf8', timeout: 300000 });
  assert.equal(run.status, 0, run.stderr);
  const lines = run.stdout.split(/\r?\n/).filter(Boolean);
  assert.equal(lines.length, 1, run.stdout);
  assert.match(lines[0], /report-index-\d{8}T\d{6}Z\.html$/);
  for (const line of run.stderr.split(/\r?\n/).filter(Boolean)) {
    assert.match(line, /^\[\d+\/\d+\] [A-Za-z0-9_.-]+$/, 'progress lines carry only safe labels');
  }
  const files = reportFiles(home).map((f) => f.slice(f.lastIndexOf(process.platform === 'win32' ? '\\' : '/') + 1));
  assert.equal(files.length, 5, files.join(', '));
  for (const f of files) assert.match(f, /^report-[A-Za-z0-9_-]+\.html$/);
  assert.equal(new Set(files).size, 5);
  const indexHtml = readFileSync(lines[0], 'utf8');
  const index = runPage(indexHtml);
  assert.equal(new Set(index.hrefs.map((h) => h.split('#')[0])).size, 4, 'four agent pages are linked');
  for (const h of index.hrefs) assert.ok(files.includes(h.split('#')[0]), h);
  // zeta is the most recent
  const first = dataBlock(indexHtml).agents[0];
  assert.equal(first.label, 'zeta');
  // a.b and a_b collapse to the same safe name: two different files, each page links to its own name
  const ab = dataBlock(indexHtml).agents.filter((a) => a.label === 'a.b' || a.label === 'a_b');
  assert.equal(ab.length, 2);
  assert.notEqual(ab[0].file, ab[1].file);
  // the reference of zeta links to the real page of a.b
  const zetaPage = readFileSync(join(home, '.aiss', 'reports', dataBlock(indexHtml).agents.find((a) => a.label === 'zeta').file), 'utf8');
  const z = runPage(zetaPage);
  const aFile = dataBlock(indexHtml).agents.find((a) => a.label === 'a.b').file;
  assert.deepEqual(z.hrefs, [`${aFile}#e2`]);
  assert.ok(runPage(readFileSync(join(home, '.aiss', 'reports', aFile), 'utf8')).text.includes('Chain valid: 2 events checked'));
  // the page of an agent called "index" does not take the index name
  const idx = dataBlock(indexHtml).agents.find((a) => a.label === 'index').file;
  assert.notEqual(idx, lines[0].slice(lines[0].lastIndexOf(process.platform === 'win32' ? '\\' : '/') + 1));
  assert.ok(zetaPage.includes('In --all mode each page holds the latest 1000 events') === false, 'no cap note when nothing is cut');
});

test('77. --report --all: interface rules and errors', needsPython, LONG, async () => {
  const home = newHome();
  const cli = (...args) => spawnSync(process.execPath, [SERVER, ...args], { env: envFor(home), encoding: 'utf8', timeout: 120000 });
  // an empty store
  const none = cli('--report', '--all', '--no-open');
  assert.equal(none.status, 1);
  assert.equal(none.stdout.trim(), '');
  assert.match(none.stderr, /No agents found in this store\./);
  assert.deepEqual(reportFiles(home), []);
  await withClient(envFor(home), async (c) => {
    assert.equal((await stamp(c, 'solo', { n: 1 })).isError, false);
  });
  // --all with an agent id is an error; nothing is written
  for (const args of [['--report', '--all', 'solo', '--no-open'], ['--report', 'solo', '--all', '--no-open']]) {
    const run = cli(...args);
    assert.equal(run.status, 1);
    assert.equal(run.stdout.trim(), '');
  }
  // --report alone keeps today's usage error
  const alone = cli('--report');
  assert.equal(alone.status, 1);
  assert.match(alone.stderr, /Usage: piqrypt-mcp-server --report <agent_id> \[--no-open\]/);
  assert.deepEqual(reportFiles(home), []);
  // --no-open in any position
  const before = cli('--report', '--no-open', '--all');
  assert.equal(before.status, 0, before.stderr);
  assert.equal(before.stdout.split(/\r?\n/).filter(Boolean).length, 1);
  const source = readFileSync(join(ROOT, 'src', 'report.ts'), 'utf8');
  assert.equal([...source.matchAll(/openFile\(/g)].length, 2, 'the opener is defined once and called once');
});

test('78. bridge "agents": labels, cryptographic ids, counts, last time; no key or keystore access', needsPython, LONG, async () => {
  const home = newHome();
  const env = fakeEnv(home);
  await withClient(env, async (c) => {
    assert.equal((await stamp(c, 'first', { n: 1 })).isError, false);
    assert.equal((await stamp(c, 'first', { n: 2 })).isError, false);
    assert.equal((await stamp(c, 'second', { n: 1 })).isError, false);
  });
  const before = JSON.stringify(readStore(home));
  const r = runFault(env, '', 'agents', {});
  assert.ok(r.json && !r.json.error, r.stdout + r.stderr);
  const byLabel = Object.fromEntries(r.json.agents.map((a) => [a.agent_id, a]));
  assert.deepEqual(Object.keys(byLabel).sort(), ['first', 'second']);
  assert.equal(byLabel.first.events, 2);
  assert.equal(byLabel.second.events, 1);
  assert.match(byLabel.first.cryptographic_agent_id, /^[A-Za-z0-9_-]{10,}$/);
  assert.equal(typeof byLabel.first.last_timestamp, 'number');
  assert.equal(r.json.without_identity, 0);
  assert.equal(JSON.stringify(readStore(home)), before, 'the keystore was not touched');
  assert.ok(!/secret|passphrase|private/i.test(JSON.stringify(r.json)));
});

test('79. --report --all: a marker label outside the safe set gets no page and is listed as skipped', needsPython, LONG, async () => {
  const home = newHome();
  const env = envFor(home);
  await withClient(env, async (c) => {
    assert.equal((await stamp(c, 'fine', { n: 1 })).isError, false);
    assert.equal((await stamp(c, 'weird', { n: 1 })).isError, false);
  });
  writeMarker(home, 'weird', { ...readMarker(home, 'weird'), agent_id: `bad name ${RLO}<b>` });
  const run = spawnSync(process.execPath, [SERVER, '--report', '--all', '--no-open'],
    { env, encoding: 'utf8', timeout: 300000 });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(reportFiles(home).length, 2, 'the index and one agent page');
  const html = readFileSync(run.stdout.trim(), 'utf8');
  const d = dataBlock(html);
  assert.equal(d.skipped.length, 1);
  assert.ok(d.skipped[0].includes('\\u{202E}') && !d.skipped[0].includes(RLO));
  const page = runPage(html);
  assert.ok(page.text.includes('skipped: invalid name'));
  assert.deepEqual(d.agents.map((a) => a.label), ['fine']);
});

// ── 80 to 87: report fixes and the interface (1.8.0, step 3) ─────────────────

const metaOf = (client, session, extra = {}) => ({ _mcp: { client: { name: client, version: '1' }, session_id: session, ...extra } });
const dayOf = (seconds) => new Date(seconds * 1000).toISOString().slice(0, 10);
/** 120 events, one per day, with alternating types, three clients and two sessions. */
const manyItems = (n = 120) => Array.from({ length: n }, (_, i) => {
  const p = i + 1;
  return item(p, {
    timestamp: 1700000000 + p * 86400,
    event_type: p % 2 ? 'odd' : 'even',
    payload: { note: p % 10 === 0 ? 'Needle here' : 'plain', ...metaOf(p % 3 === 0 ? 'cl-a' : 'cl-b', p <= 60 ? 's-one' : 's-two') },
  });
});

test('80. --report --all: an agent that cannot be read leaves no empty file and no link', needsPython, LONG, async () => {
  const home = newHome();
  const env = envFor(home);
  await withClient(env, async (c) => {
    assert.equal((await stamp(c, 'real-one', { n: 1 })).isError, false);
    assert.equal((await stamp(c, 'ghost-src', { n: 1 })).isError, false);
  });
  // the marker names an agent that has no folder of its own: it cannot be verified
  writeMarker(home, 'ghost-src', { ...readMarker(home, 'ghost-src'), agent_id: 'ghost' });
  const run = spawnSync(process.execPath, [SERVER, '--report', '--all', '--no-open'],
    { env, encoding: 'utf8', timeout: 300000 });
  assert.equal(run.status, 0, run.stderr);
  const files = reportFiles(home);
  assert.equal(files.length, 2, 'the index and the page of the readable agent');
  for (const f of files) {
    assert.ok(statSync(f).size > 0, `${f} is empty`);
    assert.ok(!f.includes('ghost'), 'no file is reserved for the unreadable agent');
  }
  const indexHtml = readFileSync(run.stdout.trim(), 'utf8');
  const d = dataBlock(indexHtml);
  const ghost = d.agents.find((a) => a.label === 'ghost');
  assert.equal(ghost.file, null);
  assert.equal(ghost.state, 'none');
  assert.ok(!('ghost' in d.pages), 'the link map holds only pages that were written');
  const realFile = d.agents.find((a) => a.label === 'real-one').file;
  assert.deepEqual(Object.keys(dataBlock(readFileSync(join(home, '.aiss', 'reports', realFile), 'utf8')).pages), ['real-one']);
  const page = runPage(indexHtml);
  assert.ok(page.text.includes('not read') && page.text.includes('The events of ghost could not be read'));
});

test('81. report notes and empty states: wording, cap sentence only when the read stopped, "-" in the index', async () => {
  const { html } = await reportModules();
  const make = (read, mode) => html.buildAgentPage({
    label: 'n', cryptoId: 'c'.repeat(64), algorithm: 'AISS-2.1',
    verdict: { state: 'valid', checked: read.total, position: null, reason: '' },
    read: { rows: [], consumed: 0, changed: false, gaps: [], gapsMore: false, capped: false, anomaly: false, bytes: 0, ...read },
    mode, generatedAt: new Date(1700001000000), version: '9.9.9', pages: {}, own: null,
  });
  const rowsOf = (n) => Array.from({ length: n }, (_, i) => ({ p: i + 1, t: 1, y: 't', h: HASH(i + 1), x: '{}', xt: 0, r: [], rm: 0 }));
  // 3 events, one too large: only the "could not be loaded" note, no cap sentence
  const left = dataBlock(make({ rows: [rowsOf(3)[0], rowsOf(3)[2]], total: 3, consumed: 3, gaps: [2] }, 'all')).notes.join('\n');
  assert.ok(left.includes('could not be loaded') && !left.includes('Showing the latest') && !left.includes('--all mode'), left);
  // the read stopped at its limit: the cap sentence appears
  const stopped = dataBlock(make({ rows: rowsOf(3), total: 1500, consumed: 1000 }, 'all')).notes.join('\n');
  assert.ok(stopped.includes('Showing the latest 3 of 1500 events.') && stopped.includes('--all mode each page holds the latest 1000'));
  const single = dataBlock(make({ rows: rowsOf(3), total: 9000, consumed: 5000 }, 'single')).notes.join('\n');
  assert.ok(single.includes('up to 5000') && !single.includes('--all mode'));
  // empty agent page
  const empty = make({ total: 0 }, 'single');
  assert.ok(!empty.includes('has an identity'));
  const e = runPage(empty.replace('"state":"valid"', '"state":"empty"'));
  assert.ok(e.text.includes('No events were found in this store for this agent.'));
  assert.ok(!e.text.includes('Chain head') && !e.text.includes('Latest event hash'));
  assert.ok(appFallback(empty).includes('No events were found in this store for this agent.'));
  // the index shows "-" for an agent without events
  const idx = html.buildIndexPage({ generatedAt: new Date(1700001000000), version: '9.9.9', notes: [], pages: { z: 'report-z-1.html' },
    skipped: [], withoutIdentity: 0, agents: [{ label: 'z', file: 'report-z-1.html', events: 0, last: null, state: 'empty', checked: 0, rows: [] }] });
  const ix = runPage(idx);
  assert.ok(ix.texts.includes('-') && !ix.text.includes('unknown time'));
});

test('82. report page: filters, order and paging through real controls; hostile input stays text', async () => {
  const html = await synthPage(manyItems());
  const run = runPage(html);
  const items = manyItems();
  assert.equal(run.eventIds.length, 50);
  assert.equal(run.eventIds[0], 'e120');
  assert.ok(run.button('Previous page').disabled && !run.button('Next page').disabled);
  assert.ok(run.text.includes('120 of 120 loaded events match the filters.'));
  run.click('Next page');
  assert.equal(run.eventIds[0], 'e70');
  run.click('Previous page');
  assert.equal(run.eventIds[0], 'e120');
  // text filter: case-insensitive, String.includes
  run.set('f-text', 'NEEDLE', 'input');
  assert.ok(run.text.includes('12 of 120 loaded events match the filters.'));
  assert.deepEqual(run.eventIds.slice(0, 3), ['e120', 'e110', 'e100']);
  // type, client and session combine
  run.set('f-text', '', 'input');
  run.set('f-type', '1');
  const odd = items.filter((i) => i.event_type === 'odd').length;
  assert.ok(run.text.includes(`${odd} of 120 loaded events match the filters.`));
  run.set('f-client', '0'); // cl-a
  const both = items.filter((i) => i.event_type === 'odd' && i.payload._mcp.client.name === 'cl-a').length;
  assert.ok(run.text.includes(`${both} of 120 loaded events match the filters.`));
  run.set('f-session', '0'); // s-one
  const three = items.filter((i) => i.event_type === 'odd' && i.payload._mcp.client.name === 'cl-a' && i.position <= 60).length;
  assert.ok(run.text.includes(`${three} of 120 loaded events match the filters.`));
  for (const id of ['f-type', 'f-client', 'f-session']) run.set(id, '');
  // dates are UTC days, inclusive
  run.set('f-from', '2024-01-01');
  run.set('f-to', '2024-01-10');
  const inRange = items.filter((i) => dayOf(i.timestamp) >= '2024-01-01' && dayOf(i.timestamp) <= '2024-01-10').length;
  assert.ok(inRange > 0 && run.text.includes(`${inRange} of 120 loaded events match the filters.`));
  run.set('f-from', '');
  run.set('f-to', '');
  // oldest first
  run.set('f-order', 'old');
  assert.equal(run.eventIds[0], 'e1');
  run.set('f-order', 'new');
  // hostile input in the controls: treated as literal text or ignored, never as a pattern or markup
  for (const bad of ['(', '.*', '\\', '[', '</script><img src=x>', '*', '$^', EVIL]) {
    run.set('f-text', bad, 'input');
    assert.ok(run.text.includes('0 of 120 loaded events match the filters.'), JSON.stringify(bad));
  }
  run.set('f-text', '', 'input');
  for (const bad of ['99999', 'abc', '-1', '1e3', '<b>']) {
    run.set('f-type', bad);
    assert.ok(run.text.includes('120 of 120 loaded events match the filters.'), bad);
  }
  for (const bad of ['2024-13-45', '2024-1-1', 'x', '<b>', '2024-01-01T00:00']) {
    run.set('f-from', bad);
    assert.ok(run.text.includes('120 of 120 loaded events match the filters.'), bad);
  }
  run.assertClean();
  assert.ok(run.log.texts.every((t) => !/[\u2028\u2029\u202e]/.test(t)));
  // no storage and no address are touched
  assert.ok(!/localStorage|sessionStorage|location\.(search|href)/.test(scriptOf(html)));
});

test('83. report page: hostile type, client and session names in the controls are inert option text', async () => {
  const items = [1, 2, 3].map((p) => item(p, { event_type: EVIL + p, payload: metaOf(EVIL + p, EVIL + p) }));
  const run = runPage(await synthPage(items));
  const options = run.nodes((n) => n.tag === 'option');
  assert.equal(options.length, 3 * 3 + 3 + 2, 'three lists of three values, three "all" entries and the order');
  for (const o of options) assert.ok(o.attrs.get('value') === '' || /^([0-9]{1,6}|new|old)$/.test(o.attrs.get('value')));
  assert.ok(run.log.texts.every((t) => !/[\u2028\u2029\u202e]/.test(t)));
  run.set('f-type', '1');
  assert.ok(run.text.includes('1 of 3 loaded events match the filters.'));
});

test('84. report page: event detail, fragment handling, previous and next, references, truncation', async () => {
  const items = manyItems();
  items[4] = item(5, { timestamp: 1700000000 + 5 * 86400, event_type: 'odd',
    payload: { long: 'q'.repeat(5000), ...metaOf('cx', 'sx', { refs: [{ agent_id: 'id', label: 'other', event_hash: HASH(9), position: 4 }] }) } });
  const opts = { mode: 'all', pages: { other: 'report-other-1.html' }, own: 'report-own.html' };
  const html = await synthPage(items, opts);
  const run = runPage(html, { hash: '#e5' });
  assert.ok(run.text.includes('Event #5'));
  assert.ok(run.text.includes(`hash of the previous event (position 4): ${HASH(4)}`));
  assert.ok(run.text.includes('Client version') && run.text.includes('cx') && run.text.includes('sx'));
  assert.ok(run.text.includes('other #4 ('));
  assert.ok(run.hrefs.includes('report-other-1.html#e4'));
  assert.ok(run.text.includes('truncated, '));
  assert.ok(run.text.includes('not authenticated'));
  assert.ok(!run.text.includes('Text in payload'), 'the filters are hidden while one event is shown');
  assert.equal(run.eventIds.filter((i) => i === 'e5').length, 1);
  run.click('Next event (#6)');
  assert.ok(run.text.includes('Event #6'));
  run.click('Previous event (#5)');
  assert.ok(run.text.includes('Event #5'));
  run.click('Back to the list');
  assert.ok(run.text.includes('Text in payload'));
  assert.ok(run.eventIds.includes('e5'), 'the list opens on the page that holds the event');
  assert.ok(!run.eventIds.includes('e120'), 'not the first page');
  // not loaded, and not in a gap
  const part = runPage(await synthPage(items.slice(49), { total: 120 }), { hash: '#e3' });
  assert.ok(part.text.includes('Event #3 is not loaded in this page.'));
  const first = runPage(await synthPage(items.slice(49), { total: 120 }), { hash: '#e50' });
  assert.ok(first.text.includes('Previous event (#49): not loaded'));
  // an event that the bridge left out
  const gapped = runPage(await synthPage([item(1), item(2), item(4)], { total: 4, gaps: [3] }), { hash: '#e3' });
  assert.ok(gapped.text.includes('Event #3 is not loaded (larger than the answer limit): read it with the export tool.'));
  // only the strict fragment counts
  for (const hash of ['#e5x', '#E5', '#e1234567890', '#e5;x', '#', '#e', '#e-5', '#e5 ', '#/e5', '#e05<b>']) {
    const r = runPage(html, { hash });
    assert.ok(!r.text.includes('Event #5') && !r.text.includes('is not loaded in this page'), JSON.stringify(hash));
  }
  run.assertClean();
});

test('85. report index: client and agent filters, paging, links only for pages of the run', async () => {
  const { html, data } = await reportModules();
  const mk = (label, file, n, clientName) => ({
    label, file, events: n, last: 1700000000 + n, state: 'valid', checked: n,
    rows: Array.from({ length: n }, (_, i) => data.shapeRow(item(i + 1, {
      timestamp: 1700000000 + i, payload: metaOf(i % 2 ? clientName : 'cl-shared', 's'),
    }))),
  });
  const agents = [mk('one', 'report-one-1.html', 80, 'cl-one'), mk('two', 'report-two-1.html', 80, 'cl-two'),
    mk('four', null, 40, 'cl-four')];
  const page = html.buildIndexPage({ generatedAt: new Date(1700001000000), version: '9.9.9', agents, skipped: [],
    withoutIdentity: 0, notes: [], pages: { one: 'report-one-1.html', two: 'report-two-1.html' } });
  const run = runPage(page);
  assert.ok(run.text.includes('200 of 200 listed events match the filters.'));
  assert.ok(run.text.includes('Page 1 of 4'));
  run.click('Next page');
  assert.ok(run.text.includes('Page 2 of 4'));
  const allowed = /^report-(one|two)-1\.html(#e[0-9]{1,9})?$/;
  assert.ok(run.hrefs.length > 0 && run.hrefs.every((h) => allowed.test(h)), run.hrefs.join(' '));
  // the agent without a page is plain text
  run.set('f-agent', '0'); // four (sorted: four, one, two)
  assert.ok(run.text.includes('40 of 200 listed events match the filters.'));
  assert.ok(run.text.includes('four #'));
  assert.ok(!run.hrefs.some((h) => h.includes('four')));
  run.set('f-agent', '');
  run.set('f-client', '0'); // cl-four
  assert.ok(run.text.includes('20 of 200 listed events match the filters.'));
  run.set('f-agent', '2'); // two + cl-four: nothing
  assert.ok(run.text.includes('0 of 200 listed events match the filters.'));
  run.assertClean();
});

test('86. report fallback: inside the container, 100 latest events as a table, escaped; the script replaces it', async () => {
  const items = Array.from({ length: 150 }, (_, i) => item(i + 1, { event_type: i === 149 ? '</td><img src=x>' : 'step',
    payload: metaOf(i === 149 ? '<b>c</b>' : 'cl', 's') }));
  const html = await synthPage(items, { label: 'a<b>' });
  const fb = appFallback(html);
  assert.ok(!/<noscript/.test(html));
  assert.equal([...fb.matchAll(/<li>/g)].length, 100);
  assert.ok(fb.indexOf('>#150<') < fb.indexOf('>#149<'), 'newest first');
  assert.ok(!fb.includes('>#50<') && fb.includes('>#51<'));
  assert.ok(fb.includes(HASH(150).slice(0, 12)) && fb.includes(HASH(150)), 'short hashes in the list, the full tip hash below');
  assert.ok(fb.includes('Chain valid: 150 events checked'));
  assert.ok(fb.includes('&lt;/td&gt;&lt;img src=x&gt;') && fb.includes('&lt;b&gt;c&lt;/b&gt;'), 'type and client are escaped');
  assert.ok(!fb.includes('<img') && !/<script/i.test(fb) && !fb.includes('<b>'));
  // the script clears the fallback only after it built the page; unreadable data leaves it alone
  const run = runPage(html);
  assert.equal(run.log.clears >= 1, true);
  const broken = runPage(html, { json: '{not json' });
  assert.equal(broken.log.clears, 0);
  assert.deepEqual(broken.root.children, []);
  const script = scriptOf(html);
  assert.ok(script.indexOf("root.textContent = ''") > script.indexOf('var parts ='), 'the container is cleared after the page is built');
});

test('87. README: report section states the commands, the limits and the security model, neutrally', () => {
  const readme = readFileSync(join(ROOT, 'README.md'), 'utf8');
  const section = readme.slice(readme.indexOf('<!-- REPORT-START -->'), readme.indexOf('<!-- REPORT-END -->'));
  for (const needle of ['--report <agent_id>', '--report --all', '--no-open', '~/.aiss/reports/', '5000', '1000', '64 MiB', '8 MiB',
    'not authenticated', 'Content-Security-Policy', 'does not check the signatures again', '#e<position>']) {
    assert.ok(section.includes(needle), needle);
  }
  assert.ok(!/certif|complian|conform/i.test(section), 'no conformity claim');
});

// ── 88 to 93: chain head statement, keyboard focus, duplicate labels (1.8.0, lot 5b) ──────────────────

const HEAD_SENTENCES = {
  invalid: 'No chain head statement: the chain is not valid.',
  changed: 'No chain head statement: the chain changed while the page was being read.',
  notLoaded: 'No chain head statement: the latest event is not loaded on this page.',
};
const HEAD_ADVICE_TEXT = "Keep this statement somewhere this machine's files cannot reach: another disk, a synced folder, a note. " +
  'If the most recent events are ever deleted, the copy will show it. A copy is not an independent timestamp.';
const flush = async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r)); };
const headOf = (html) => dataBlock(html).head;
const fallbackPre = (html) => {
  const m = appFallback(html).match(/<h2>Chain head<\/h2>\n<pre>([\s\S]*?)<\/pre>/);
  return m ? m[1].replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&') : null;
};
const textareaOf = (run) => {
  const areas = run.nodes((n) => n.tag === 'textarea');
  return areas.length ? areas[0].children.map((c) => c.text).join('') : null;
};

test('88. chain head: the statement is exact, the same in the data, the page and the fallback', async () => {
  const html = await synthPage([item(1), item(2), item(3)], { label: 'head-agent' });
  const expected = ['PiQrypt chain head', 'agent: head-agent', `cryptographic id: ${'c'.repeat(64)}`, 'position: 3',
    `event hash: ${HASH(3)}`, 'generated: 2023-11-14 22:30:00 UTC'].join('\n');
  const d = dataBlock(html);
  assert.equal(d.head, expected);
  assert.equal(d.headNote, null);
  assert.ok(!d.head.endsWith('\n') && !d.head.includes('\r') && d.head.split('\n').length === 6);
  const run = runPage(html);
  assert.equal(textareaOf(run), expected, 'the page shows the same bytes');
  assert.equal(fallbackPre(html), expected, 'the fallback shows the same bytes');
  const area = run.nodes((n) => n.tag === 'textarea')[0];
  assert.equal(area.attrs.get('readonly'), '');
  assert.equal(area.attrs.get('rows'), '14');
  assert.ok(run.text.includes('Chain head') && run.text.includes(HEAD_ADVICE_TEXT));
  assert.ok(appFallback(html).includes(HEAD_ADVICE_TEXT.replace("'", '&#39;')));
  for (const old of ['Latest event hash', 'Publish this hash']) {
    assert.ok(!run.allText.includes(old) && !appFallback(html).includes(old), old);
  }
  run.assertClean();
});

test('89. chain head: none, with its sentence, when it would be untrue; never an older hash as the latest', async () => {
  const check = async (html, sentence) => {
    const d = dataBlock(html);
    assert.equal(d.head, null);
    assert.equal(d.headNote, sentence);
    const run = runPage(html);
    assert.ok(run.text.includes(sentence) && run.text.includes('Chain head'));
    assert.equal(run.nodes((n) => n.tag === 'textarea').length, 0);
    assert.ok(!run.allText.includes('event hash:') && !run.allText.includes('Copy the statement'));
    const fb = appFallback(html);
    assert.ok(fb.includes(`<p>${sentence}</p>`) && !fb.includes('<pre>') && !fb.includes('event hash:'));
    assert.equal(fallbackPre(html), null);
  };
  // the chain is not valid
  await check(await synthPage([item(1), item(2)], { verdict: { state: 'invalid', checked: 2, position: 2, reason: 'bad' } }),
    HEAD_SENTENCES.invalid);
  // the latest event is too large to load: the hash of position 2 must not be shown as the latest
  const large = await synthPage([item(1), item(2)], { total: 3, gaps: [3], verdict: { state: 'valid', checked: 3, position: null, reason: '' } });
  await check(large, HEAD_SENTENCES.notLoaded);
  // the chain changed during the read
  await check(await synthPage([item(1), item(2), item(3)], { changed: true }), HEAD_SENTENCES.changed);
  await check(await synthPage([item(1), item(2), item(3)], { verdict: { state: 'valid', checked: 4, position: null, reason: '' } }),
    HEAD_SENTENCES.changed);
  // the read stopped before the latest event
  await check(await synthPage([item(1), item(2)], { total: 5, verdict: { state: 'valid', checked: 5, position: null, reason: '' } }),
    HEAD_SENTENCES.notLoaded);
  // a latest hash that is not 128 hex characters is not stated either
  await check(await synthPage([item(1), item(2, { event_hash: 'abc' })]), HEAD_SENTENCES.notLoaded);
  // an empty chain has no head box at all
  const empty = await synthPage([], { verdict: { state: 'empty', checked: 0, position: null, reason: 'no events' } });
  assert.equal(dataBlock(empty).head, null);
  assert.equal(dataBlock(empty).headNote, null);
  const e = runPage(empty);
  assert.ok(!e.text.includes('Chain head'));
  assert.ok(!appFallback(empty).includes('Chain head'));
});

test('90. chain head: the copy button uses the clipboard once with the exact statement; every failure selects the text', async () => {
  const html = await synthPage([item(1), item(2)]);
  const head = headOf(html);
  // success: only the clipboard property of navigator is read
  const reads = [];
  const calls = [];
  const navigator = new Proxy({ clipboard: { writeText: (t) => { calls.push(t); return Promise.resolve(); } } },
    { get(target, key) { reads.push(String(key)); return target[key]; } });
  const ok = runPage(html, { navigator });
  ok.click('Copy the statement');
  await flush();
  assert.deepEqual(calls, [head]);
  assert.ok(ok.text.includes('Copied.') && !ok.text.includes('Press Ctrl+C'));
  assert.ok(reads.length > 0 && reads.every((k) => k === 'clipboard'), reads.join(','));
  assert.ok(ok.nodes((n) => n.tag === 'span' && n.attrs.get('role') === 'status').length >= 1);
  // failures: no clipboard, a clipboard without writeText, a throw, a rejection, a non-promise result
  const failing = [undefined, {}, { clipboard: {} }, { clipboard: { writeText() { throw new Error('refused'); } } },
    { clipboard: { writeText: () => Promise.reject(new Error('refused')) } }];
  for (const nav of failing) {
    const run = runPage(html, nav === undefined ? {} : { navigator: nav });
    run.click('Copy the statement');
    await flush();
    const area = run.nodes((n) => n.tag === 'textarea')[0];
    assert.equal(area.selected, true, 'the text is selected');
    assert.ok(run.text.includes('Press Ctrl+C (Cmd+C on a Mac) to copy.') && !run.text.includes('Copied.'));
  }
  const sync = runPage(html, { navigator: { clipboard: { writeText: () => undefined } } });
  sync.click('Copy the statement');
  await flush();
  assert.ok(sync.text.includes('Copied.'));
  // no head, no button
  const none = runPage(await synthPage([item(1)], { changed: true }));
  assert.equal(none.nodes((n) => n.tag === 'button' && n.children.some((c) => c.text === 'Copy the statement')).length, 0);
});

test('91. keyboard focus: detail heading, back to the opener or the heading; no move on filters, paging or #e start', async () => {
  const html = await synthPage(manyItems());
  const run = runPage(html);
  const headingOf = (n, text) => n && n.tag === 'h2' && n.children.some((c) => c.text === text);
  assert.equal(run.log.focus.length, 0, 'nothing is focused when the page opens');
  // filters and the text box do not move focus
  run.set('f-text', 'plain', 'input');
  run.set('f-order', 'old');
  run.set('f-order', 'new');
  run.set('f-text', '', 'input');
  assert.equal(run.log.focus.length, 0);
  // opening an event: the detail heading, which can take focus from a script but is not a tab stop
  run.click('Details of #120');
  assert.ok(headingOf(run.focused, 'Event #120') && run.focused.attrs.get('tabindex') === '-1');
  // back: the button that opened it
  run.click('Back to the list');
  assert.equal(run.focused.tag, 'button');
  assert.ok(run.focused.children.some((c) => c.text === 'Details of #120'));
  assert.equal(run.focused, run.button('Details of #120'), 'the button of the list that is displayed now');
  // paging keeps the focus on the paging button that was used
  run.click('Next page');
  assert.equal(run.focused, run.button('Next page'));
  run.click('Previous page');
  assert.equal(run.focused, run.button('Next page'), 'the first page: Previous is disabled, the focus goes to Next');
  // the opener is not on the displayed page: the "Events" heading
  run.set('f-type', '1'); // odd events only
  run.click('Details of #119');
  run.click('Next event (#120)'); // an even event: not in the filtered list
  assert.ok(headingOf(run.focused, 'Event #120'));
  run.click('Back to the list');
  assert.ok(headingOf(run.focused, 'Events') && run.focused.attrs.get('tabindex') === '-1');
  // a #e<N> address does not move focus; leaving the detail does
  const start = runPage(html, { hash: '#e5' });
  assert.equal(start.log.focus.length, 0);
  start.click('Next event (#6)');
  assert.ok(headingOf(start.focused, 'Event #6'));
  // the index keeps the focus on its paging button too
  const { html: h, data } = await reportModules();
  const rows = Array.from({ length: 120 }, (_, i) => data.shapeRow(item(i + 1)));
  const idx = runPage(h.buildIndexPage({ generatedAt: new Date(1700001000000), version: '9.9.9', notes: [], skipped: [],
    withoutIdentity: 0, pages: {}, agents: [{ label: 'a', file: null, events: 120, last: 1, state: 'valid', checked: 120, rows }] }));
  idx.click('Next page');
  assert.equal(idx.focused, idx.button('Next page'));
});

test('92. --report --all: two folders with the same label give one page, one note, no empty file, no dangling link',
  needsPython, LONG, async () => {
    const home = newHome();
    const env = envFor(home);
    await withClient(env, async (c) => {
      assert.equal((await stamp(c, 'dup-a', { n: 1 })).isError, false);
      assert.equal((await stamp(c, 'dup-b', { n: 1 })).isError, false);
      assert.equal((await stamp(c, 'other', { n: 1 })).isError, false);
    });
    writeMarker(home, 'dup-b', { ...readMarker(home, 'dup-b'), agent_id: 'dup-a' });
    const run = spawnSync(process.execPath, [SERVER, '--report', '--all', '--no-open'],
      { env, encoding: 'utf8', timeout: 300000 });
    assert.equal(run.status, 0, run.stderr);
    const files = reportFiles(home);
    assert.equal(files.length, 3, 'the index and two pages');
    for (const f of files) assert.ok(statSync(f).size > 0, `${f} is empty`);
    const indexHtml = readFileSync(run.stdout.trim(), 'utf8');
    const d = dataBlock(indexHtml);
    assert.equal(d.agents.filter((a) => a.label === 'dup-a').length, 1);
    assert.deepEqual(d.agents.map((a) => a.label).sort(), ['dup-a', 'other']);
    assert.ok(d.notes.includes('1 agent folders with an already listed name were skipped.'), d.notes.join('|'));
    const page = runPage(indexHtml);
    assert.ok(page.text.includes('1 agent folders with an already listed name were skipped.'));
    const names = files.map((f) => f.slice(Math.max(f.lastIndexOf('/'), f.lastIndexOf('\\')) + 1));
    for (const h of page.hrefs) assert.ok(names.includes(h.split('#')[0]), `dangling link ${h}`);
    for (const file of Object.values(d.pages)) assert.ok(names.includes(file));
  });

// ── 93 ──────────────────────────────────────────────────────────────────────
// The files that describe the package to registries must match the server that is built.
test('93. metadata: smithery.json, server.json and package.json match the built server', async () => {
  const json = (name) => JSON.parse(readFileSync(join(ROOT, name), 'utf8'));
  const pkg = json('package.json');
  const registry = json('server.json');
  const smithery = json('smithery.json');
  const listed = await withClient(envFor(newHome()), async (c) => (await c.request('tools/list')).tools);
  assert.deepEqual(smithery.tools.map((t) => t.name), listed.map((t) => t.name), 'tool names, in order');
  const types = (schema) => Object.entries(schema.properties ?? {}).map(([name, p]) => [name, p.type]);
  const texts = (schema) => Object.entries(schema.properties ?? {}).map(([name, p]) => [name, p.description]);
  for (const [i, tool] of listed.entries()) {
    const file = smithery.tools[i];
    assert.equal(file.description, tool.description, `${tool.name}: description`);
    assert.deepEqual(file.inputSchema.required, tool.inputSchema.required, `${tool.name}: required`);
    assert.deepEqual(types(file.inputSchema), types(tool.inputSchema), `${tool.name}: property names and types`);
    assert.deepEqual(texts(file.inputSchema), texts(tool.inputSchema), `${tool.name}: property descriptions`);
    assert.deepEqual(file.inputSchema, tool.inputSchema, `${tool.name}: the whole input schema`);
  }
  assert.equal(pkg.name, registry.packages[0].identifier);
  assert.equal(pkg.version, registry.version);
  assert.equal(pkg.version, registry.packages[0].version);
  assert.ok(registry.description.length <= 100, `server.json description: ${registry.description.length}`);
  assert.ok(registry.title.length <= 100, `server.json title: ${registry.title.length}`);
  assert.equal(new Set(pkg.keywords).size, pkg.keywords.length, 'duplicate keyword');
  assert.equal(pkg.description, 'Tamper-evident audit trail for AI assistants over MCP: each event is signed ' +
    '(Ed25519 + ML-DSA-65) and chained by hash. Local keys, no account, free, MIT.');
});

// ── 94 to 100: light page, logo, chain head on top, readable text (1.8.0, lot 5c) ─────────────────────
const textOf = (node) => (node.text !== undefined ? node.text : node.children.map(textOf).join('\n'));
const readableShown = (run) => run.nodes((n) => n.tag === 'pre' && n.attrs.get('class') === 'txt').map((n) => n.children[0].text);
const readableFor = async (payload) => readableShown(runPage(await synthPage([item(1, { payload })])))[0];

test('94. report page: every generated page has one script, one stylesheet, the exact policy and only the logo', async () => {
  const { html } = await reportModules();
  const { LOGO_DATA_URI, LOGO_JPEG_BASE64 } = await import(distUrl('report-logo.js'));
  const bytes = Buffer.from(LOGO_JPEG_BASE64, 'base64');
  assert.equal(bytes.length, 2505);
  assert.equal(createHash('sha256').update(bytes).digest('hex'), '23f127d5160880e26ee7745f58e0abfbacdbcb3dd7fbed510d85fb487572e658');
  assert.equal(LOGO_DATA_URI, `data:image/jpeg;base64,${LOGO_JPEG_BASE64}`);
  const pages = [
    await synthPage([item(1), item(2)]),
    await synthPage([item(1)], { mode: 'all', pages: {}, own: 'report-own.html' }),
    await synthPage([], { verdict: { state: 'empty', checked: 0, position: null, reason: 'no events' } }),
    await synthPage([item(1), item(2)], { verdict: { state: 'invalid', checked: 2, position: 2, reason: EVIL } }),
    html.buildIndexPage({ generatedAt: new Date(1700001000000), version: '9.9.9', notes: [], pages: {}, skipped: [],
      withoutIdentity: 0, agents: [] }),
  ];
  for (const page of pages) {
    const styles = [...page.matchAll(/<style>([\s\S]*?)<\/style>/g)];
    assert.equal(styles.length, 1);
    const script = scriptOf(page);
    const policy = page.match(/content="(default-src[^"]*)"/)[1];
    assert.equal(policy, `default-src 'none'; script-src 'sha256-${sha256b64(script)}'; ` +
      `style-src 'sha256-${sha256b64(styles[0][1])}'; img-src data:; base-uri 'none'; form-action 'none'`);
    const images = [...page.matchAll(/<img\b[^>]*>/g)];
    assert.equal(images.length, 1, 'one image');
    assert.equal(images[0][0], `<img src="${LOGO_DATA_URI}" width="44" height="44" alt="">`);
    assert.ok(page.indexOf('<header class="brand">') < page.indexOf('<main>') && page.includes('<span>PiQrypt MCP Server</span></header>'));
    assert.ok(page.includes('<meta name="color-scheme" content="light">'));
    assert.ok(!styles[0][1].includes('prefers-color-scheme'));
    const markup = page.replace(styles[0][0], '').replace(/<script[^>]*>[\s\S]*?<\/script>/g, '');
    for (const bad of [/\sstyle\s*=/i, /<[^>]*\son[a-z]+\s*=/i, /javascript:/i, /https?:/i]) {
      assert.ok(!bad.test(markup), `the page matches ${bad}`);
    }
  }
});

test('95. report page: every text colour has a contrast of at least 4.5:1 on its background', async () => {
  const { page } = await reportModules();
  const colour = new Map([...page.PAGE_CSS.matchAll(/--([a-z-]+):(#[0-9a-f]{6});/g)].map((m) => [m[1], m[2]]));
  const luminance = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
    .reduce((sum, c, i) => sum + c * [0.2126, 0.7152, 0.0722][i], 0);
  const contrast = (a, b) => {
    const [low, high] = [luminance(colour.get(a)), luminance(colour.get(b))].sort((x, y) => x - y);
    return (high + 0.05) / (low + 0.05);
  };
  for (const [ink, paper] of [['ink', 'bg'], ['ink', 'card'], ['muted', 'bg'], ['muted', 'card'], ['link', 'card'],
    ['link', 'bg'], ['ok-ink', 'ok-bg'], ['bad', 'bad-bg'], ['ink', 'code'], ['muted', 'code'], ['muted', 'ok-bg'],
    ['muted', 'bad-bg'], ['muted', 'warn-bg'], ['ink', 'warn-bg']]) {
    assert.ok(contrast(ink, paper) >= 4.5, `${ink} on ${paper}: ${contrast(ink, paper).toFixed(2)}`);
  }
});

test('96. report page: green is used by the verdict only, and no accent colour is left', async () => {
  const { page } = await reportModules();
  const users = [...page.PAGE_CSS.matchAll(/([^{}]+)\{([^{}]*)\}/g)].filter((m) => m[2].includes('var(--ok-'))
    .map((m) => m[1].trim());
  assert.ok(users.length > 0 && users.every((s) => /^\.badge( |$)/.test(s)), users.join(' | '));
  assert.ok(!page.PAGE_CSS.includes('--accent'));
});

const READABLE_CASES = [
  [{ a: 'x', n: 2 }, 'a: x\nn: 2'],
  [{ o: { k: 'v', p: { q: 1 } }, z: {} }, 'o:\n  k: v\n  p:\n    q: 1\nz: {}'],
  [{ list: [1, 'two', null], none: [] }, 'list:\n  - 1\n  - two\n  - null\nnone: []'],
  [{ items: [{ a: 1, b: 2 }, [3], {}] }, 'items:\n  -\n    a: 1\n    b: 2\n  -\n    - 3\n  - {}'],
  [{ o: { t: 'one\ntwo' } }, 'o:\n  t: one\n    two'],
  [{ e: '' }, 'e: (empty)'],
  [{ t: 'first\r\nsecond\r\nthird' }, 't: first\n  second\n  third'],
  [{ t: 'a\rb' }, 't: a\\u{D}b'],
  [{ t: 'a\tb' }, 't: a\\u{9}b'],
  [{ n: null, t: true, f: false, num: -1.5 }, 'n: null\nt: true\nf: false\nnum: -1.5'],
  ['hello\nworld', 'hello\nworld'],
  [[1, { a: 2 }], '- 1\n-\n  a: 2'],
  [42, '42'],
  [{}, '{}'],
  [{ a: { b: { c: { d: { e: { f: { g: { h: 1 } } } } } } } },
    'a:\n  b:\n    c:\n      d:\n        e:\n          f: {"g":{"h":1}}'],
  [JSON.parse('{"__proto__":{"x":1},"constructor":"c","</script>":"a\\u0007b\\u202ec\\td"}'),
    '__proto__:\n  x: 1\nconstructor: c\n</script>: a\\u{7}b\\u{202E}c\\u{9}d'],
];

test('97. report page: the payload as readable lines, exactly', async () => {
  for (const [payload, expected] of READABLE_CASES) assert.equal(await readableFor(payload), expected, JSON.stringify(payload));
  const deep = await readableFor({ a: { b: { c: { d: { e: { f: ['z'.repeat(300)] } } } } } });
  assert.equal(deep.split('\n').pop(), `          f: ["${'z'.repeat(198)}`);
  // a cut payload is no longer JSON: it is shown as it is
  const cut = await synthPage([item(1, { payload: { long: 'w'.repeat(9000) } })]);
  const run = runPage(cut);
  assert.equal(readableShown(run)[0], dataBlock(cut).rows[0].x);
  assert.ok(run.text.includes('truncated, '));
});

test('98. report page: the text filter searches the readable text', async () => {
  const run = runPage(await synthPage([item(1, { payload: { q: 'He said "go"\nthen left' } }), item(2, { payload: { q: 'nothing' } })]));
  for (const [typed, count] of [['said "go"', 1], ['THEN LEFT', 1], ['q: nothing', 1], ['":', 0], ['{', 0], ['', 2]]) {
    run.set('f-text', typed, 'input');
    assert.ok(run.text.includes(`${count} of 2 loaded events match the filters.`), typed);
  }
});

test('99. report page: chain head, then summary, then events; one summary box', async () => {
  const items = Array.from({ length: 12 }, (_, i) => item(i + 1, {
    event_type: `t${String(i).padStart(2, '0')}`, payload: { _mcp: { client: { name: 'cl', version: '1' } } },
  }));
  const run = runPage(await synthPage(items));
  const titles = run.root.children.map((n) => {
    const head = n.tag === 'h2' ? n : n.children.find((c) => c.tag === 'h2');
    return head ? textOf(head) : null;
  }).filter(Boolean);
  assert.deepEqual(titles, ['Chain head', 'Summary', 'Events', 'What this page does and does not prove']);
  assert.ok(!run.allText.includes('Events by'));
  const summary = run.root.children.find((n) => n.children.some((c) => c.tag === 'h2' && textOf(c) === 'Summary'));
  const facts = summary.children.find((n) => n.tag === 'dl').children.map(textOf);
  const types = items.slice(0, 10).map((i) => `${i.event_type}: 1`).join(', ');
  assert.deepEqual(facts, ['By type', `${types}, and 2 more`, 'By client', 'cl: 12']);
  const empty = runPage(await synthPage([], { verdict: { state: 'empty', checked: 0, position: null, reason: 'no events' } }));
  assert.ok(!empty.allText.includes('Chain head') && !empty.allText.includes('Summary'));
});

test('100. report page: the card shows the readable text and a short hash, the detail keeps everything', async () => {
  const hash = 'abcdef012345' + 'f'.repeat(116);
  const run = runPage(await synthPage([item(1), item(2, { event_hash: hash, payload: { note: 'seen' } })]));
  const card = textOf(run.find('e2'));
  assert.ok(card.includes('note: seen') && card.includes('abcdef012345'));
  assert.ok(!card.includes('abcdef012345f') && !card.includes('previous event') && !card.includes('"note"'));
  run.click('Details of #2');
  const detail = textOf(run.nodes((n) => n.tag === 'section' && n.attrs.get('id') === 'e2')[0]);
  assert.ok(detail.includes(hash) && detail.includes(`hash of the previous event (position 1): ${HASH(1)}`));
  assert.ok(detail.indexOf('Payload') < detail.indexOf('note: seen'));
  assert.ok(detail.indexOf('note: seen') < detail.indexOf('As signed (JSON)'));
  assert.ok(detail.indexOf('As signed (JSON)') < detail.indexOf('"note": "seen"'));
});

// ── 101 to 103: the plain views and the index show the event text (1.8.0, lot 5d) ─────────────────────
const unesc = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
const plainTexts = (fallback) => [...fallback.matchAll(/<pre class="txt">\n([\s\S]*?)<\/pre>/g)].map((m) => unesc(m[1]));
const plainItems = (fallback) => [...fallback.matchAll(/<li>(<div class="head">[\s\S]*?)<\/li>/g)].map((m) => m[1]);
/** A page with one event whose row.x is replaced, to compare both functions on text no payload gives. */
async function pageWithText(x) {
  const html = await synthPage([item(1)]);
  const data = dataBlock(html);
  data.rows[0].x = x;
  return readableShown(runPage(html, { json: JSON.stringify(data) }))[0];
}

test('101. readableText gives exactly the text the page script shows', async () => {
  const { html } = await reportModules();
  const BEL = String.fromCharCode(7);
  const payloads = [
    ...READABLE_CASES.map(([payload]) => payload),
    { long: 'w'.repeat(9000) },
    { t: 'first\r\nsecond\r\n', u: '\r\n', v: 'a\rb\nc\td', 'key\r\nkey': 1 },
    '\nleading line feed',
    JSON.parse('{"__proto__":{"constructor":null},"toString":"x"}'),
    { [EVIL]: [EVIL, { [EVIL]: EVIL }], s: `</script><b>x</b>${RLO}${LS}${PS}${BEL}\ud800` },
    { many: Array.from({ length: 40 }, () => 'z'.repeat(60)) },
    { a: { b: { c: { d: { e: { f: { g: { h: [BEL, RLO, 'y'.repeat(400)] } } } } } } } },
    { a: [[[[[[[[1]]]]]]]] },
  ];
  for (const payload of payloads) {
    const page = await synthPage([item(1, { payload })]);
    const x = dataBlock(page).rows[0].x;
    const shown = readableShown(runPage(page))[0];
    assert.equal(html.readableText(x), shown, JSON.stringify(payload).slice(0, 120));
  }
  for (const x of ['', 'not json\r\n' + BEL + RLO, '(payload could not be displayed)', '"\\ud800"', '  [ ]  ', '1e999']) {
    assert.equal(html.readableText(x), await pageWithText(x), JSON.stringify(x));
  }
});

test('102. report plain view: the latest 100 events as cards, with their text; hostile values stay inert', async () => {
  const { html } = await reportModules();
  const hostile = `</script><b>x</b>"'${RLO}${LS}`;
  const items = Array.from({ length: 120 }, (_, i) => {
    const p = i + 1;
    let payload = { note: `event ${p}`, ...(p % 2 ? metaOf('cl', 's') : {}) };
    if (p === 119) payload = { long: 'q'.repeat(9000) };
    if (p === 120) payload = { [hostile]: hostile, ...metaOf(hostile, hostile) };
    return item(p, { payload, ...(p === 120 ? { event_type: hostile } : {}) });
  });
  const page = await synthPage(items);
  const rows = dataBlock(page).rows.slice(-100).reverse();
  const fb = appFallback(page);
  const cards = plainItems(fb);
  assert.equal(cards.length, 100);
  assert.ok(fb.includes('<h2>Latest events (newest first, at most 100)</h2>\n<ol class="rail">'));
  assert.ok(!/<table|<tr|<td/.test(fb), 'no table');
  assert.deepEqual(plainTexts(fb), rows.map((r) => html.readableText(r.x)));
  cards.forEach((card, i) => {
    const r = rows[i];
    assert.ok(card.includes(`<span class="pos">#${r.p}</span>`) && card.includes(`<span class="when">`), `#${r.p}`);
    assert.ok(card.includes(`<p class="hashline">hash <code>${r.h.slice(0, 12)}</code></p>`), `hash of #${r.p}`);
    assert.ok(!card.includes(r.h.slice(0, 13)), 'only 12 characters');
    assert.equal(card.includes('declared by the client process: '), r.c !== undefined || r.s !== undefined, `#${r.p}`);
    assert.equal(card.includes('truncated, '), r.xt > 0, `#${r.p}`);
  });
  assert.ok(cards[3].includes('<p class="hashline">declared by the client process: cl 1, session s</p>'));
  assert.ok(cards[3].includes('<span class="type">step</span>'));
  assert.match(cards[1], /<p class="trunc">truncated, [0-9]+ more characters, see the export<\/p>/);
  assert.equal([...page.matchAll(/<\/script>/g)].length, 2, 'the data block cannot be closed');
  assert.ok(!page.includes(RLO) && !page.includes(LS));
  assert.ok(!fb.includes('<b>') && !/<\/?script/i.test(fb) && fb.includes('&lt;/script&gt;&lt;b&gt;x&lt;/b&gt;&quot;&#39;\\u{202E}\\u{2028}'));
  // empty chain: the same sentences as before; invalid chain: verdict and head sentence as before
  const empty = appFallback(await synthPage([], { verdict: { state: 'empty', checked: 0, position: null, reason: 'no events' } }));
  assert.ok(empty.trim().endsWith('<p>No events were found in this store for this agent.</p>'));
  assert.ok(!empty.includes('<ol') && !empty.includes('<h2') && empty.includes('the detail of each event.</p>'));
  const invalid = appFallback(await synthPage([item(1), item(2)], { verdict: { state: 'invalid', checked: 2, position: 2, reason: 'bad' } }));
  assert.ok(invalid.includes('<p><strong>Chain INVALID: first failure at position 2: bad</strong></p>'));
  assert.ok(invalid.includes(`<h2>Chain head</h2>\n<p>${HEAD_SENTENCES.invalid}</p>`));
  assert.equal(plainItems(invalid).length, 2);
});

test('103. report index: the extract of each event on the live cards and in the plain view', async () => {
  const { html, data } = await reportModules();
  const hostile = `</script><b>x</b>"${RLO}${LS}`;
  const payloads = [
    { a: 1, b: 2, c: 3 }, // 3 lines: whole
    { a: 1, b: 2, c: 3, d: 4 }, // 4 lines
    'n'.repeat(200), // exactly 200
    'm'.repeat(201),
    '\u{1F600}'.repeat(250), // counted as code points
    { [hostile]: hostile },
  ];
  const wanted = ['a: 1\nb: 2\nc: 3', 'a: 1\nb: 2\nc: 3 ...', 'n'.repeat(200), `${'m'.repeat(200)} ...`,
    `${'\u{1F600}'.repeat(200)} ...`];
  const all = [...payloads, ...Array.from({ length: 24 }, (_, i) => ({ n: i }))];
  const rows = all.map((payload, i) => data.shapeRow(item(i + 1, {
    timestamp: 1700000000 - i, payload: typeof payload === 'string' ? payload : { ...payload, ...metaOf('cl', 's') },
  })));
  const page = html.buildIndexPage({ generatedAt: new Date(1700001000000), version: '9.9.9', notes: [], skipped: [],
    withoutIdentity: 0, pages: { a: 'report-a-1.html' },
    agents: [{ label: 'a', file: 'report-a-1.html', events: rows.length, last: 1, state: 'valid', checked: rows.length, rows }] });
  const d = dataBlock(page);
  assert.deepEqual(d.timeline.slice(0, 5).map((e) => e.x), wanted);
  assert.ok(d.timeline.every((e) => typeof e.x === 'string' && Array.from(e.x).length <= 204 && e.x.split('\n').length <= 3));
  // live cards: head line, extract, then the declared line
  const run = runPage(page);
  const cards = run.nodes((n) => n.tag === 'li');
  assert.deepEqual(cards[0].children.map((c) => c.attrs.get('class')), ['head', 'txt', 'hashline']);
  assert.equal(textOf(cards[0].children[1]), wanted[0]);
  assert.ok(textOf(cards[5].children[1]).includes('</script><b>x</b>"\\u{202E}\\u{2028}'));
  // an item without an extract shows nothing extra
  const bare = { ...d, timeline: d.timeline.map(({ x, ...rest }, i) => (i ? { ...rest, x: '' } : rest)) };
  assert.equal(readableShown(runPage(page, { json: JSON.stringify(bare) })).length, 0);
  // the plain view: the latest 20, no links but the agent list
  const fb = appFallback(page);
  assert.ok(fb.includes('<p>This is the plain summary of the page. With scripts enabled it also offers filters and links to each event.</p>'));
  assert.ok(fb.includes('<h2>Latest events (newest first, at most 20)</h2>\n<ol class="rail">'));
  assert.ok(fb.indexOf('<h2>Latest events') > fb.indexOf('</ul>'));
  assert.equal(plainItems(fb).length, 20);
  assert.deepEqual(plainTexts(fb), d.timeline.slice(0, 20).map((e) => e.x));
  assert.ok(plainItems(fb)[0].startsWith('<div class="head"><span class="pos">a #1</span> <span class="type">step</span>'));
  assert.equal([...fb.matchAll(/<a /g)].length, 1);
  assert.ok(!page.includes(RLO) && !fb.includes('<b>') && !/<\/?script/i.test(fb));
  assert.equal([...page.matchAll(/<\/script>/g)].length, 2);
});

// ── real home untouched ─────────────────────────────────────────────────────
after(() => {
  assert.equal(snapshot(join(REAL_HOME, '.piqrypt')), REAL_BEFORE.piqrypt, 'the real .piqrypt changed');
  assert.equal(snapshot(join(REAL_HOME, '.aiss')), REAL_BEFORE.aiss, 'the real .aiss changed');
  assert.equal(snapshot(join(REAL_HOME, '.piqrypt-mcp')), REAL_BEFORE.mcp, 'the real .piqrypt-mcp changed');
});
