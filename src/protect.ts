/**
 * `--protect <agent_id>`: encrypt the keys of an agent that has them in clear, in place.
 *
 * Terminal only: it is not an MCP tool. The work is done by the bridge command "protect"
 * (read the clear keys, write and check the encrypted files, update the marker, delete the
 * clear file last). Nothing printed here is, or contains, a secret.
 */

import { callBridge } from './python-env.js';

const AGENT_ID_RE = /^[A-Za-z0-9_.-]{1,64}$/;

export interface ProtectOptions {
  bridge: string;
}

const SOURCE_TEXT: Record<string, string> = {
  'os-keystore': "the keystore of this machine",
  env: 'the environment variable PIQRYPT_KEY_PASSPHRASE',
};

/** Returns the process exit code. */
export async function runProtect(argv: string[], opts: ProtectOptions): Promise<number> {
  const agentId = argv[0];
  if (agentId === undefined || agentId.startsWith('--') || argv.length > 1) {
    console.error('Usage: piqrypt-mcp-server --protect <agent_id>');
    return 1;
  }
  if (!AGENT_ID_RE.test(agentId)) {
    console.error('Invalid agent_id: use 1 to 64 characters among letters, digits, "_", "." and "-".');
    return 1;
  }

  let answer: any;
  try {
    answer = await callBridge(opts.bridge, 'protect', { agent_id: agentId });
  } catch (error: any) {
    console.error(`Cannot protect "${agentId}": ${error.message}`);
    return 1;
  }

  const where = SOURCE_TEXT[String(answer?.key_source)] ?? String(answer?.key_source);
  if (answer?.status === 'already-protected') {
    console.log(`Agent "${agentId}": the keys are already encrypted (secret kept in ${where}).`);
    if (answer.clear_file_removed) {
      console.log('A leftover clear key file was deleted.');
    }
  } else {
    console.log(`Agent "${agentId}": the keys are now encrypted (secret kept in ${where}).`);
    if (answer?.clear_file_removed) {
      console.log('The clear key file was deleted.');
    } else {
      console.error(
        'WARNING: the clear key file could not be deleted and is still in the agent folder. ' +
        'Delete it yourself, or run this command again.');
      return 1;
    }
  }
  if (answer?.clear_file_removed) {
    console.log(
      'Deleting a file does not securely erase it on an SSD or a journaled file system. ' +
      'For high-stakes use, create a new agent instead.');
  }
  return 0;
}
