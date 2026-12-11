/**
 * Python engine discovery and first-run bootstrap.
 *
 * No shell is ever used: every process is started with an argument array, requests are
 * sent as JSON on stdin and answers read as JSON on stdout. Nothing built from tool
 * arguments reaches a command line.
 *
 * Interpreter, in this order:
 *   1. PIQRYPT_PYTHON, if it already has aiss-standard >= 2.1.0 with a working
 *      post-quantum self-test;
 *   2. the dedicated venv at <home>/.piqrypt-mcp/venv (override: PIQRYPT_MCP_HOME);
 *   3. that venv, created on first use with `pip install` of the standard.
 */

import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, rmSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

export const ENGINE_SPEC = 'aiss-standard[post-quantum-native]>=2.1.0,<3';
/** OS keystore access for the secret of a new agent's keys; installed into the dedicated venv only. */
export const KEYRING_SPEC = 'keyring>=25,<26';
export const BOOTSTRAP_TIMEOUT_MS = 5 * 60 * 1000;
const PROBE_TIMEOUT_MS = 60 * 1000;
const STALE_LOCK_MS = 10 * 60 * 1000;

/** Constant program: it contains no tool argument. Prints one JSON line. */
const PROBE_CODE = [
  'import json',
  'out = {"version": None, "pq": False, "piqrypt": False, "backend": None, "error": None, "keyring": None}',
  'try:',
  '    from importlib import metadata',
  '    out["version"] = metadata.version("aiss-standard")',
  'except Exception as exc:',
  '    out["error"] = "aiss-standard is not installed"',
  'try:',
  '    from importlib import metadata as _m',
  '    _m.version("piqrypt")',
  '    out["piqrypt"] = True',
  'except Exception:',
  '    pass',
  'try:',
  '    from importlib import metadata as _k',
  '    out["keyring"] = _k.version("keyring")',
  'except Exception:',
  '    pass',
  'if out["version"]:',
  '    try:',
  '        import aiss',
  '        from aiss.crypto import dilithium',
  '        ok = dilithium is not None and dilithium.is_available()',
  '        if ok:',
  '            priv, pub = dilithium.generate_keypair()',
  '            sig = dilithium.sign(priv, b"probe")',
  '            ok = bool(dilithium.verify(pub, b"probe", sig))',
  '        out["pq"] = ok',
  '        out["backend"] = dilithium.get_backend_info()["backend"] if dilithium else None',
  '    except Exception as exc:',
  '        out["error"] = type(exc).__name__ + ": " + str(exc)',
  'print(json.dumps(out))',
].join('\n');

export interface RunResult {
  code: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  spawnError?: string;
}

export interface RunOptions {
  input?: string;
  timeoutMs: number;
  env?: NodeJS.ProcessEnv;
  forwardStderr?: boolean;
}

export function runProcess(command: string, args: string[], opts: RunOptions): Promise<RunResult> {
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(command, args, {
        shell: false,
        windowsHide: true,
        env: opts.env ?? process.env,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (err: any) {
      resolve({ code: null, stdout: '', stderr: '', timedOut: false, spawnError: err.message });
      return;
    }
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;
    const done = (r: RunResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(r);
    };
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, Math.max(1000, opts.timeoutMs));
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d: string) => {
      stdout += d;
    });
    child.stderr.on('data', (d: string) => {
      stderr += d;
      if (opts.forwardStderr) process.stderr.write(d);
    });
    child.on('error', (err) =>
      done({ code: null, stdout, stderr, timedOut, spawnError: err.message }));
    child.on('close', (code) => done({ code, stdout, stderr, timedOut }));
    child.stdin.on('error', () => {});
    child.stdin.end(opts.input ?? '');
  });
}

export function lastJsonLine(text: string): any {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.startsWith('{'));
  if (lines.length === 0) return undefined;
  try {
    return JSON.parse(lines[lines.length - 1]);
  } catch {
    return undefined;
  }
}

export interface EngineInfo {
  version: string | null;
  pq: boolean;
  piqrypt: boolean;
  backend: string | null;
  error: string | null;
  /** Version of the keyring package, or null when it is not installed. */
  keyring?: string | null;
}

export async function probe(python: string, timeoutMs = PROBE_TIMEOUT_MS): Promise<EngineInfo | undefined> {
  const r = await runProcess(python, ['-I', '-X', 'utf8', '-c', PROBE_CODE], { timeoutMs });
  if (r.spawnError || r.timedOut || r.code !== 0) return undefined;
  return lastJsonLine(r.stdout) as EngineInfo | undefined;
}

export function versionOk(version: string | null): boolean {
  if (!version) return false;
  const m = /^(\d+)\.(\d+)(?:\.(\d+))?/.exec(version);
  if (!m) return false;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  return major === 2 && minor >= 1;
}

export function engineOk(info: EngineInfo | undefined): boolean {
  return !!info && versionOk(info.version) && info.pq === true;
}

export function mcpHome(): string {
  return process.env.PIQRYPT_MCP_HOME || join(homedir(), '.piqrypt-mcp');
}

export function venvDir(): string {
  return join(mcpHome(), 'venv');
}

export function venvPython(): string {
  return process.platform === 'win32'
    ? join(venvDir(), 'Scripts', 'python.exe')
    : join(venvDir(), 'bin', 'python');
}

export class BootstrapError extends Error {}

function manualCommands(basePython: string): string {
  const venv = venvDir();
  return [
    `${basePython} -m venv "${venv}"`,
    `"${venvPython()}" -m pip install "${ENGINE_SPEC}"`,
  ].join('  &&  ');
}

async function findBasePython(): Promise<{ command: string; args: string[] } | undefined> {
  const candidates: Array<{ command: string; args: string[] }> = [
    { command: 'py', args: ['-3'] },
    { command: 'python', args: [] },
    { command: 'python3', args: [] },
  ];
  const code = 'import sys; print("%d.%d" % sys.version_info[:2])';
  for (const c of candidates) {
    const r = await runProcess(c.command, [...c.args, '-c', code], { timeoutMs: 20000 });
    if (r.spawnError || r.code !== 0) continue;
    const m = /^(\d+)\.(\d+)/.exec(r.stdout.trim());
    if (m && (Number(m[1]) > 3 || (Number(m[1]) === 3 && Number(m[2]) >= 9))) return c;
  }
  return undefined;
}

async function withBootstrapLock<T>(deadline: number, fn: () => Promise<T>): Promise<T> {
  const home = mcpHome();
  mkdirSync(home, { recursive: true });
  const lock = join(home, 'bootstrap.lock');
  for (;;) {
    try {
      mkdirSync(lock);
      break;
    } catch {
      try {
        if (Date.now() - statSync(lock).mtimeMs > STALE_LOCK_MS) {
          rmSync(lock, { recursive: true, force: true });
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() > deadline) {
        throw new BootstrapError(
          `Another PiQrypt setup is running (lock: ${lock}). Retry in a few minutes.`);
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  try {
    return await fn();
  } finally {
    rmSync(lock, { recursive: true, force: true });
  }
}

/**
 * Install the keyring package into the dedicated venv. Returns an error text, or undefined on
 * success. Never called for an interpreter the user supplied (PIQRYPT_PYTHON), and never during
 * a stamp: only by the first-run bootstrap and by --setup.
 */
export async function installKeyring(python: string, timeoutMs: number): Promise<string | undefined> {
  const r = await runProcess(
    python, ['-m', 'pip', 'install', '--disable-pip-version-check', KEYRING_SPEC],
    { timeoutMs, forwardStderr: true });
  if (r.spawnError || r.timedOut || r.code !== 0) {
    return r.timedOut ? 'timeout' : (r.spawnError || 'exit ' + r.code);
  }
  return undefined;
}

/** Create the dedicated venv if needed and install the standard. Returns its Python. */
export async function bootstrap(): Promise<string> {
  const deadline = Date.now() + BOOTSTRAP_TIMEOUT_MS;
  const remaining = () => Math.max(1000, deadline - Date.now());
  return withBootstrapLock(deadline, async () => {
    const vpy = venvPython();
    // Another process may have finished the job while we waited for the lock.
    if (existsSync(vpy)) {
      const early = await probe(vpy);
      if (engineOk(early) && !early!.piqrypt) return vpy;
    }
    const base = await findBasePython();
    if (!base) {
      throw new BootstrapError(
        'No Python >= 3.9 found (tried "py -3", "python", "python3"). Install Python, or set ' +
        'PIQRYPT_PYTHON to an interpreter that has: pip install "' + ENGINE_SPEC + '"');
    }
    const baseText = [base.command, ...base.args].join(' ');
    const manual = manualCommands(baseText);
    const fail = (why: string) =>
      new BootstrapError(`${why}\nTo set it up by hand, run:\n  ${manual}`);

    process.stderr.write(`[piqrypt-mcp] first run: preparing the engine in ${venvDir()}\n`);
    if (!existsSync(vpy)) {
      mkdirSync(mcpHome(), { recursive: true });
      const created = await runProcess(
        base.command, [...base.args, '-m', 'venv', venvDir()],
        { timeoutMs: remaining(), forwardStderr: true });
      if (created.spawnError || created.code !== 0) {
        throw fail(`Could not create the virtual environment (${created.timedOut ? 'timeout' : (created.spawnError || 'exit ' + created.code)}).`);
      }
    }
    process.stderr.write(`[piqrypt-mcp] installing ${ENGINE_SPEC} (this can take a minute)\n`);
    const installed = await runProcess(
      vpy, ['-m', 'pip', 'install', '--disable-pip-version-check', ENGINE_SPEC],
      { timeoutMs: remaining(), forwardStderr: true });
    if (installed.spawnError || installed.code !== 0) {
      throw fail(`pip install failed (${installed.timedOut ? 'timeout after 5 minutes' : (installed.spawnError || 'exit ' + installed.code)}).`);
    }
    const info = await probe(vpy, remaining());
    if (!info) throw fail('The installed engine could not be started.');
    if (info.piqrypt) {
      throw fail(`The distribution "piqrypt" is installed in ${venvDir()}; it must hold only aiss-standard. Delete that folder and run setup again.`);
    }
    if (!engineOk(info)) {
      throw fail(`The engine is not usable (version ${info.version}, post-quantum ${info.pq ? 'ok' : 'unavailable'}${info.error ? ', ' + info.error : ''}).`);
    }
    process.stderr.write(`[piqrypt-mcp] engine ready (aiss-standard ${info.version}, backend ${info.backend})\n`);
    if (!info.keyring) {
      process.stderr.write(`[piqrypt-mcp] installing ${KEYRING_SPEC} (OS keystore access)\n`);
      const failed = await installKeyring(vpy, remaining());
      if (failed) {
        process.stderr.write(
          `[piqrypt-mcp] WARNING: keyring could not be installed (${failed}); the OS keystore is ` +
          'unavailable until you run: piqrypt-mcp-server --setup\n');
      }
    }
    return vpy;
  });
}

let resolved: Promise<string> | undefined;

/** Resolve the Python to use (memoised for the life of the process). */
export function resolvePython(): Promise<string> {
  if (!resolved) {
    resolved = doResolve().catch((err) => {
      resolved = undefined; // allow a retry on the next call
      throw err;
    });
  }
  return resolved;
}

async function doResolve(): Promise<string> {
  const explicit = process.env.PIQRYPT_PYTHON;
  if (explicit) {
    const info = await probe(explicit);
    if (engineOk(info)) return explicit;
    process.stderr.write(
      `[piqrypt-mcp] PIQRYPT_PYTHON does not provide aiss-standard >= 2.1.0 with a working ` +
      `post-quantum backend; falling back to the dedicated environment\n`);
  }
  const vpy = venvPython();
  if (existsSync(vpy)) {
    const info = await probe(vpy);
    if (engineOk(info) && !info!.piqrypt) return vpy;
  }
  return bootstrap();
}

/** Call the bridge: request on stdin, one JSON answer on stdout. */
export async function callBridge(bridgePath: string, command: string, params: unknown): Promise<any> {
  const python = await resolvePython();
  const r = await runProcess(
    python, ['-I', '-X', 'utf8', bridgePath],
    {
      input: JSON.stringify({ command, params }),
      timeoutMs: 120000,
      forwardStderr: true, // the bridge logs no payload, key or passphrase
      env: { ...process.env, PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8' },
    });
  if (r.spawnError) throw new Error(`Could not start Python: ${r.spawnError}`);
  if (r.timedOut) throw new Error('The signing engine did not answer within 120 seconds');
  const answer = lastJsonLine(r.stdout);
  if (answer === undefined) {
    const tail = r.stderr.trim().split(/\r?\n/).slice(-5).join('\n');
    throw new Error(`The signing engine failed (exit ${r.code}). ${tail}`);
  }
  if (answer.error) throw new Error(String(answer.error));
  return answer;
}
