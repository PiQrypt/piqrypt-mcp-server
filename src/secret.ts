/**
 * `--backup-secret <agent_id>` and `--restore-secret <agent_id>`: terminal commands for the
 * keystore secret of an agent. They are not MCP tools and nothing in the server can start them.
 *
 * Both refuse to run unless standard input and standard output are interactive terminals, and
 * they refuse before the Python engine is started. The secret is never taken from the command
 * line or the environment: restore reads it from a hidden prompt; backup prints it once, on the
 * terminal, after the user typed the agent_id. It is written nowhere else: no file, no log.
 * The work itself is done by the bridge commands backup_secret and restore_secret.
 */

import { createInterface } from 'node:readline';
import { StringDecoder } from 'node:string_decoder';
import { callBridge } from './python-env.js';

const AGENT_ID_RE = /^[A-Za-z0-9_.-]{1,64}$/;

/** Streams and bridge call, replaceable in tests. The defaults are the real terminal. */
export interface SecretIo {
  input?: any;
  output?: any;
  bridgeCall?: (bridge: string, command: string, params: unknown) => Promise<any>;
}

export interface SecretOptions {
  bridge: string;
  io?: SecretIo;
}

function parseAgent(flag: string, argv: string[]): string | undefined {
  const agentId = argv[0];
  if (agentId === undefined || agentId.startsWith('--') || argv.length > 1) {
    console.error(`Usage: piqrypt-mcp-server ${flag} <agent_id>`);
    return undefined;
  }
  if (!AGENT_ID_RE.test(agentId)) {
    console.error('Invalid agent_id: use 1 to 64 characters among letters, digits, "_", "." and "-".');
    return undefined;
  }
  return agentId;
}

function needTerminal(flag: string, input: any, output: any): boolean {
  if (input.isTTY && output.isTTY) return true;
  console.error(
    `${flag} needs an interactive terminal (standard input and output must both be a terminal). ` +
    'Run it yourself in a terminal window; nothing was read or printed.');
  return false;
}

/** Read one line. Resolves "" when the input closes without an answer. */
export function askLine(
  question: string, input: any = process.stdin, output: any = process.stdout,
): Promise<string> {
  return new Promise((resolve) => {
    const rl = createInterface({ input, output, terminal: Boolean(input.isTTY) });
    let answered = false;
    rl.question(question, (line) => { answered = true; rl.close(); resolve(line); });
    rl.once('close', () => { if (!answered) resolve(''); });
  });
}

/** Read one line without echo. Resolves undefined on Ctrl-C / Ctrl-D. Raw mode is always
 *  switched off again, and the typed characters are never written to the output. */
export function askHidden(
  prompt: string, input: any = process.stdin, output: any = process.stdout,
): Promise<string | undefined> {
  return new Promise((resolve) => {
    const decoder = new StringDecoder('utf8');
    let value = '';
    output.write(prompt);
    input.setRawMode(true);
    input.resume();
    const finish = (result: string | undefined) => {
      input.removeListener('data', onData);
      input.setRawMode(false);
      input.pause();
      output.write('\n');
      resolve(result);
    };
    const onData = (chunk: Buffer | string) => {
      const text = typeof chunk === 'string' ? chunk : decoder.write(chunk);
      for (const ch of text) {
        if (ch === '\r' || ch === '\n') return finish(value);
        if (ch === '\u0003' || ch === '\u0004') return finish(undefined);
        if (ch === '\u007f' || ch === '\b') {
          value = Array.from(value).slice(0, -1).join('');
        } else if (ch >= ' ') {
          value += ch;
        }
      }
    };
    input.on('data', onData);
  });
}

/** Returns the process exit code. */
export async function runBackupSecret(argv: string[], opts: SecretOptions): Promise<number> {
  const input = opts.io?.input ?? process.stdin;
  const output = opts.io?.output ?? process.stdout;
  const call = opts.io?.bridgeCall ?? callBridge;
  const say = (text: string) => { output.write(text + '\n'); };
  const agentId = parseAgent('--backup-secret', argv);
  if (agentId === undefined) return 1;
  if (!needTerminal('--backup-secret', input, output)) return 1;

  say(
    `This prints the secret that encrypts the keys of agent "${agentId}". Anyone who holds it and ` +
    'a copy of the agent folder can sign as this agent. Keep it in a password manager, and nowhere ' +
    'else: not in a file, a chat or a note.');
  const typed = (await askLine('Type the agent_id to confirm: ', input, output)).trim();
  if (typed !== agentId) {
    console.error('The agent_id typed does not match: nothing was printed.');
    return 1;
  }
  let answer: any;
  try {
    answer = await call(opts.bridge, 'backup_secret', { agent_id: agentId, confirm: typed });
  } catch (error: any) {
    console.error(`Cannot back up "${agentId}": ${error.message}`);
    return 1;
  }
  if (answer?.status === 'env') {
    say(
      `Agent "${agentId}": its keys are encrypted with the secret in the environment variable ` +
      'PIQRYPT_KEY_PASSPHRASE. That value is the secret: keep your own copy of it.');
    return 0;
  }
  if (answer?.status === 'none') {
    say(`Agent "${agentId}": its keys are not encrypted, so there is nothing to back up.`);
    return 0;
  }
  if (typeof answer?.secret !== 'string') {
    console.error('The engine returned no secret.');
    return 1;
  }
  say('Secret (shown once):');
  say(answer.secret);
  say(
    'Store it in a password manager now, then clear this terminal. To use it on another machine, ' +
    `copy the agent folder there and run: piqrypt-mcp-server --restore-secret ${agentId}`);
  return 0;
}

/** Returns the process exit code. */
export async function runRestoreSecret(argv: string[], opts: SecretOptions): Promise<number> {
  const input = opts.io?.input ?? process.stdin;
  const output = opts.io?.output ?? process.stdout;
  const call = opts.io?.bridgeCall ?? callBridge;
  const say = (text: string) => { output.write(text + '\n'); };
  const agentId = parseAgent('--restore-secret', argv);
  if (agentId === undefined) return 1;
  if (!needTerminal('--restore-secret', input, output)) return 1;

  const secret = await askHidden(`Secret for agent "${agentId}" (typed text is not shown): `, input, output);
  if (secret === undefined || secret === '') {
    console.error('No secret was entered: nothing was changed.');
    return 1;
  }
  let answer: any;
  try {
    answer = await call(opts.bridge, 'restore_secret', { agent_id: agentId, secret });
  } catch (error: any) {
    console.error(`Cannot restore "${agentId}": ${error.message}`);
    return 1;
  }
  if (answer?.status === 'already-restored') {
    say(`Agent "${agentId}": the keystore of this machine already holds this secret.`);
  } else {
    say(`Agent "${agentId}": the secret is now kept in the keystore of this machine.`);
  }
  return 0;
}
