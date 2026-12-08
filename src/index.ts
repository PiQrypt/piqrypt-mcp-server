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
import { callBridge, resolvePython, probe, ENGINE_SPEC } from './python-env.js';
import { runReport } from './report.js';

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
    description: 'Record an agent decision as a signed, hash-chained event. Each event is signed with hybrid Ed25519 + ML-DSA-65 (a FIPS 204 algorithm) and linked to the previous event of the same agent_id; the first event of an agent starts its chain. Keys are generated and kept locally. Returns the event hash, its position in the chain and whether the keys are encrypted at rest; when they are not, the answer carries a key_warning. The recorded time is this machine\'s clock; the free edition has no third-party timestamp.',
    inputSchema: {
      type: 'object',
      properties: {
        agent_id: {
          type: 'string',
          description: 'Agent identifier, 1 to 64 characters among letters, digits, "_", "." and "-" (e.g., "trading_bot_v1")',
        },
        payload: {
          type: 'object',
          description: 'Event payload containing decision data (JSON object, 256 KiB at most)',
        },
        previous_hash: {
          type: 'string',
          description: 'Optional hash of the previous event. Must equal the current chain tip, otherwise the call is refused.',
        },
      },
      required: ['agent_id', 'payload'],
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
    description: 'Search stored events, newest first. Filter by agent_id, event type (payload field event_type or type), time range, or text contained in the payload. Results are compact (position, timestamp, event_type, event_hash, payload); set full to also get the signed events. The answer is capped at 512 KiB and sets truncated when results were left out.',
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
        limit: {
          type: 'number',
          description: 'Maximum number of results (up to 1000)',
          default: 100,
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
        result = await callBridge(PYTHON_BRIDGE, 'stamp', {
          agent_id: args.agent_id,
          payload: args.payload,
          previous_hash: args.previous_hash,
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
    const info = await probe(python);
    console.log(
      `PiQrypt engine ready: ${python} (aiss-standard ${info?.version}, backend ${info?.backend})`);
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
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error('PiQrypt MCP Server running on stdio');
}

main().catch((error) => {
  console.error('Fatal error:', error);
  process.exit(1);
});
