/**
 * Session id of this server process, written (with the client name and version) into the
 * reserved `_mcp` key of every event it stamps.
 *
 * Resolved once, at first use, because the Python bridge is started afresh for every call:
 *   1. PIQRYPT_SESSION_ID, when set                         -> "env:<value>"
 *   2. the variable NAMED by PIQRYPT_SESSION_ENV, when set  -> "ext:<value>"
 *   3. a random run id made at process start                -> "run:<id>"
 * so one server process is one session. Values are cut down to the slug alphabet. The value
 * of the variable named by PIQRYPT_SESSION_ENV is signed into every event: never name a
 * variable that holds a secret.
 */

import { randomBytes } from 'node:crypto';

const MAX_SESSION_CHARS = 64;
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Lowercase; anything outside [a-z0-9_.-] becomes "-"; repeated "-" collapse; leading and
 *  trailing "-" and "." are removed; at most `max` characters. May return "". */
export function slugify(value: string, max: number): string {
  const text = value.toLowerCase().replace(/[^a-z0-9_.-]/g, '-').replace(/-{2,}/g, '-')
    .replace(/^[-.]+|[-.]+$/g, '');
  return text.slice(0, max).replace(/[-.]+$/g, '');
}

export function resolveSessionId(env: NodeJS.ProcessEnv = process.env): string {
  const direct = slugify(env.PIQRYPT_SESSION_ID ?? '', MAX_SESSION_CHARS);
  if (direct) return `env:${direct}`;
  const name = env.PIQRYPT_SESSION_ENV;
  if (name && ENV_NAME_RE.test(name)) {
    const external = slugify(env[name] ?? '', MAX_SESSION_CHARS);
    if (external) return `ext:${external}`;
  }
  return `run:${randomBytes(8).toString('hex')}`;
}

let cached: string | undefined;

/** The session id of this process: the same value for every call. */
export function sessionId(): string {
  if (cached === undefined) cached = resolveSessionId();
  return cached;
}
