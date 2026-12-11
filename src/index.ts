#!/usr/bin/env node
/**
 * PiQrypt MCP Server
 *
 * Signs and hash-chains agent events with hybrid AISS-2.1 signatures
 * (Ed25519 + ML-DSA-65) through the open AISS standard (aiss-standard, MIT).
 *
 * Security model:
 * - Cryptography runs in a separate Python process; this server never reads a key.
 * - No shell: arguments are passed as an array, requests as JSON on stdin.
 * - Keys are local (~/.aiss). Set PIQRYPT_KEY_PASSPHRASE to encrypt them at rest.
 *
 * Usage:
 *   npx @piqrypt/mcp-server            run the MCP server on stdio
 *   npx @piqrypt/mcp-server --setup    prepare the Python engine, then exit
 *   npx @piqrypt/mcp-server --report <agent_id> [--no-open]
 *                                      write an HTML page of an agent's chain, then exit
 *   npx @piqrypt/mcp-server --protect <agent_id>
 *   npx @piqrypt/mcp-server --backup-secret <agent_id>     (interactive terminal only)
 *   npx @piqrypt/mcp-server --restore-secret <agent_id>    (interactive terminal only)
 *                                      encrypt the keys of an agent that has them in clear, then exit
 */

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  Tool,
} from '@modelcontextprotocol/sdk/types.js';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import {
  callBridge, resolvePython, probe, installKeyring, venvPython, ENGINE_SPEC, KEYRING_SPEC,
} from './python-env.js';
import { runReport } from './report.js';
import { runProtect } from './protect.js';
import { runBackupSecret, runRestoreSecret } from './secret.js';
import { sessionId } from './session.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// Path to Python bridge
const PYTHON_BRIDGE = join(__dirname, '../src/python/bridge.py');

// Version reported by the server: read from package.json
const PACKAGE_VERSION: string = JSON.parse(
  readFileSync(join(__dirname, '../package.json'), 'utf-8')
).version;

/**
 * Tool definitions
 */
const tools: Tool[] = [
  {
    name: 'piqrypt_stamp_event',
    description: 'Record an agent decision as a signed, hash-chained event. Each event is signed with hybrid Ed25519 + ML-DSA-65 (a FIPS 204 algorithm) and linked to the previous event of the same agent_id; the first event of an agent starts its chain. Keys are generated and kept locally, encrypted at rest: the secret that opens them is kept in this machine\'s OS keystore, or comes from PIQRYPT_KEY_PASSPHRASE when it is set. A new agent is refused when neither is available, unless PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS=1 stores its keys unencrypted. Returns the event hash, its position in the chain, whether the keys are encrypted at rest (key_protection) and where their secret is kept (key_source: os-keystore, env or none); when the keys are not encrypted, the answer carries a key_warning. Pass compact true for a short answer. Optional refs (up to 8 {agent_id, event_hash}) tie the event to events of other agents of this store. Omit agent_id unless the user names an agent. Every event carries a reserved _mcp key added by the server (client name and version as the client declared them, and a session id): signed, but not authenticated. The recorded time is this machine\'s clock; the free edition has no third-party timestamp.',
    inputSchema: {
      type: 'object',
      properties: {
        agent_id: {
          type: 'string',
          description: 'Agent identifier, 1 to 64 characters among letters, digits, "_", "." and "-" (e.g., "trading_bot_v1"). Omit it unless the user names an agent: events are then recorded for a default agent of this client ("default-" followed by the client name). The same agent_id always means the same identity and the same chain.',
        },
        payload: {
          type: 'object',
          description: 'Event payload containing decision data (JSON object, 256 KiB at most, the server\'s _mcp key included). The key _mcp is reserved: the server adds it to every event (client name and version, session id) and a payload that contains it is refused. Those values are declared by the client process: they are signed, not authenticated.',
        },
        previous_hash: {
          type: 'string',
          description: 'Optional hash of the previous event. Must equal the current chain tip, otherwise the call is refused.',
        },
        refs: {
          type: 'array',
          maxItems: 8,
          description: 'Optional cross references: up to 8 events of other agents of this store that this event points to. Each item is {agent_id, event_hash} with the full event hash (128 lowercase hexadecimal characters) returned by piqrypt_stamp_event or piqrypt_search_events. Every reference is checked before anything is written: the agent must exist here and its chain must contain that event; a reference to the agent being stamped, or a duplicate, is refused. Recorded and signed in the _mcp key. It proves that the event existed in this local store when this one was stamped; it does not authenticate the client.',
          items: {
            type: 'object',
            properties: {
              agent_id: { type: 'string', description: 'Label of the referenced agent' },
              event_hash: { type: 'string', description: 'Full hash of the referenced event' },
            },
            required: ['agent_id', 'event_hash'],
            additionalProperties: false,
          },
        },
        compact: {
          type: 'boolean',
          description: 'Set true to leave the signed event (about 5 KB) out of the answer. The event is still signed, verified and stored; agent_id, position, event_hash and previous_hash are enough to chain and to find it again with piqrypt_search_events.',
          default: false,
        },
      },
      required: ['payload'],
    },
  },
  {
    name: 'piqrypt_verify_chain',
    description: 'Verify events: signatures (both algorithms), hash links and agent identity, using the public keys of the agent\'s local identity. Pass events, or only an agent_id to verify that agent\'s whole stored chain without resending it. Reports the first failing event and why. A valid chain shows that no event was changed or inserted, and that none was removed from the middle of the chain. Deleting the most recent events cannot be detected from the chain alone. An empty list or a single event is not proof of a chain; events_checked says how many were examined.',
    inputSchema: {
      type: 'object',
      properties: {
        events: {
          type: 'array',
          description: 'Array of PiQrypt events to verify. Optional when agent_id is given: the agent\'s stored chain is then verified.',
          items: { type: 'object' },
        },
        agent_id: {
          type: 'string',
          description: 'Optional agent identifier whose local identity is used for verification. Without events, its whole stored chain is verified. If both are omitted the call is an error; with events only, the identity is looked up from the first event.',
        },
      },
      required: [],
    },
  },
  {
    name: 'piqrypt_export_audit',
    description: 'Export an agent\'s events as a portable JSON archive with the public keys and a chain verification summary. The archive is written to a file under ~/.aiss/exports and its path is returned; it is also returned inline when it is 64 KiB or less. The archive is never certified (certified is always false): certified exports and .pqz archives belong to the full PiQrypt edition.',
    inputSchema: {
      type: 'object',
      properties: {
        agent_id: {
          type: 'string',
          description: 'Agent ID to export',
        },
        certified: {
          type: 'boolean',
          description: 'Accepted for compatibility; the answer states certified: false and why',
          default: false,
        },
        output_format: {
          type: 'string',
          enum: ['json', 'pqz'],
          description: 'Only json is produced; pqz is answered with a json archive and a note',
          default: 'json',
        },
      },
      required: ['agent_id'],
    },
  },
  {
    name: 'piqrypt_search_events',
    description: 'Search stored events, newest first. Filter by agent_id, event type (payload field event_type or type), time range, or text contained in the payload. Results are compact (position, timestamp, event_type, event_hash, payload); set full to also get the signed events. Filter by session or client with the values stored in the _mcp key. Page with offset and the next_offset of the previous answer. The answer is capped at 512 KiB and sets truncated when results were left out; next_offset then still points at the first event not returned.',
    inputSchema: {
      type: 'object',
      properties: {
        agent_id: {
          type: 'string',
          description: 'Optional agent identifier; omit to search every agent created by this server',
        },
        event_type: {
          type: 'string',
          description: 'Filter by event type (e.g., "trade_executed", "decision_made")',
        },
        from_timestamp: {
          type: 'number',
          description: 'Start timestamp (Unix UTC seconds)',
        },
        to_timestamp: {
          type: 'number',
          description: 'End timestamp (Unix UTC seconds)',
        },
        contains: {
          type: 'string',
          description: 'Case-insensitive text that must appear in the payload',
        },
        session: {
          type: 'string',
          description: 'Only events recorded in this session: exact, case-sensitive match against the session_id stored in the event\'s _mcp key (for example "env:my-session-1"). Events recorded before the _mcp key existed never match. Self-declared by the client process: signed, not authenticated.',
        },
        client: {
          type: 'string',
          description: 'Only events recorded by this client name: exact, case-sensitive match against the name stored in the event\'s _mcp key (not the default-<slug> agent label). Events recorded before the _mcp key existed never match. Self-declared by the client process: signed, not authenticated.',
        },
        limit: {
          type: 'number',
          description: 'Maximum number of results (up to 1000)',
          default: 100,
        },
        offset: {
          type: 'integer',
          minimum: 0,
          description: 'Number of matching events to skip, after the newest-first sort and before limit (default 0). The answer gives next_offset, the offset of the first event not returned, or null when nothing more matches.',
          default: 0,
        },
        full: {
          type: 'boolean',
          description: 'Also return the complete signed event of each result (about 5 KB each)',
          default: false,
        },
      },
    },
  },
];

/**
 * MCP Server instance
 */
const server = new Server(
  {
    name: 'piqrypt-mcp-server',
    version: PACKAGE_VERSION,
  },
  {
    capabilities: {
      tools: {},
    },
  }
);

/**
 * List available tools
 */
server.setRequestHandler(ListToolsRequestSchema, async () => {
  return { tools };
});

/**
 * Handle tool calls
 */
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;

  if (!args) {
    throw new Error('Missing arguments');
  }

  try {
    let result: any;

    switch (name) {
      case 'piqrypt_stamp_event':
        // Client identity as announced at initialize: untrusted text, cleaned in the bridge.
        const client = server.getClientVersion();
        result = await callBridge(PYTHON_BRIDGE, 'stamp', {
          agent_id: args.agent_id,
          payload: args.payload,
          previous_hash: args.previous_hash,
          compact: args.compact === true,
          refs: args.refs,
          client_name: client?.name,
          client_version: client?.version,
          session_id: sessionId(),
        });
        break;

      case 'piqrypt_verify_chain':
        result = await callBridge(PYTHON_BRIDGE, 'verify', {
          events: args.events,
          agent_id: args.agent_id,
        });
        break;

      case 'piqrypt_export_audit':
        result = await callBridge(PYTHON_BRIDGE, 'export', {
          agent_id: args.agent_id,
          certified: args.certified || false,
          output_format: args.output_format || 'json',
        });
        break;

      case 'piqrypt_search_events':
        result = await callBridge(PYTHON_BRIDGE, 'search', {
          agent_id: args.agent_id,
          event_type: args.event_type,
          from_timestamp: args.from_timestamp,
          to_timestamp: args.to_timestamp,
          contains: args.contains,
          session: args.session,
          client: args.client,
          offset: args.offset,
          limit: args.limit || 100,
          full: args.full === true,
        });
        break;

      default:
        throw new Error(`Unknown tool: ${name}`);
    }

    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(result, null, 2),
        },
      ],
    };
  } catch (error: any) {
    return {
      content: [
        {
          type: 'text',
          text: `Error: ${error.message}`,
        },
      ],
      isError: true,
    };
  }
});

/**
 * --setup: prepare the Python engine and exit
 */
async function setup(): Promise<void> {
  try {
    const python = await resolvePython();
    let info = await probe(python);
    console.log(
      `PiQrypt engine ready: ${python} (aiss-standard ${info?.version}, backend ${info?.backend})`);
    if (!info?.keyring) {
      if (python === venvPython()) {
        const failed = await installKeyring(python, 5 * 60 * 1000);
        if (failed) console.error(`Could not install ${KEYRING_SPEC} (${failed}).`);
        info = await probe(python);
      }
    }
    if (info?.keyring) {
      console.log(`OS keystore support: keyring ${info.keyring}`);
    } else {
      console.log(
        'OS keystore support: not available (keyring is not installed in this Python environment). ' +
        'New agents then need PIQRYPT_KEY_PASSPHRASE.');
    }
  } catch (error: any) {
    console.error(`PiQrypt setup failed: ${error.message}`);
    console.error(`Expected engine: pip install "${ENGINE_SPEC}"`);
    process.exit(1);
  }
}

/**
 * Start server
 */
async function main() {
  if (process.argv.includes('--setup')) {
    await setup();
    return;
  }
  const reportAt = process.argv.indexOf('--report');
  if (reportAt >= 0) {
    // Writes an HTML page and exits: the stdio server is not started.
    process.exitCode = await runReport(process.argv.slice(reportAt + 1), {
      bridge: PYTHON_BRIDGE,
      version: PACKAGE_VERSION,
    });
    return;
  }
  const protectAt = process.argv.indexOf('--protect');
  if (protectAt >= 0) {
    // Terminal only, not an MCP tool: encrypts an agent's keys in place, then exits.
    process.exitCode = await runProtect(process.argv.slice(protectAt + 1), { bridge: PYTHON_BRIDGE });
    return;
  }
  const backupAt = process.argv.indexOf('--backup-secret');
  if (backupAt >= 0) {
    // Terminal only, not an MCP tool: prints the keystore secret of an agent, once.
    process.exitCode = await runBackupSecret(process.argv.slice(backupAt + 1), { bridge: PYTHON_BRIDGE });
    return;
  }
  const restoreAt = process.argv.indexOf('--restore-secret');
  if (restoreAt >= 0) {
    // Terminal only, not an MCP tool: stores a saved secret in this machine's keystore.
    process.exitCode = await runRestoreSecret(process.argv.slice(restoreAt + 1), { bridge: PYTHON_BRIDGE });
    return;
  }
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error('PiQrypt MCP Server running on stdio');
}

main().catch((error) => {
  console.error('Fatal error:', error);
  process.exit(1);
});
