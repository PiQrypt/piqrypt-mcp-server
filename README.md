# PiQrypt MCP Server
<!-- mcp-name: io.github.PiQrypt/audit-trail -->

**Signed, hash-chained agent events over the Model Context Protocol**

[![MCP](https://img.shields.io/badge/MCP-Compatible-blue)](https://modelcontextprotocol.io)
[![npm downloads](https://img.shields.io/npm/dt/%40piqrypt%2Fmcp-server?style=flat-square&color=00e09a)](https://www.npmjs.com/package/@piqrypt/mcp-server)
[![AISS](https://img.shields.io/badge/AISS-2.1-green)](https://aiss-standard.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.9+-blue)](https://python.org)
[![Node](https://img.shields.io/badge/node-18+-green)](https://nodejs.org)

---

## What it does

Each event your agent records is signed with **hybrid Ed25519 + ML-DSA-65** signatures
(ML-DSA-65 is the FIPS 204 algorithm) and linked by hash to the previous event of the same
agent. Anyone holding the agent's public keys can check that no event was changed or
inserted, and that none was removed from the middle of the chain. Deleting the most recent
events cannot be detected from the chain alone. Everything runs on your machine, on the open
[AISS standard](https://aiss-standard.org) (`aiss-standard`, MIT).

This server does not give legal advice and makes no compliance claim. It produces a
verifiable record; what that record is worth to an auditor or a court is for them to decide.

## Quick start

You need **Node.js 18+** and **Python 3.9+**. Nothing else: the first tool call creates a
private Python environment and installs the engine (about a minute, network needed once).
To do that step ahead of time:

```bash
npx -y @piqrypt/mcp-server --setup
```

### Desktop chat clients

Add this to the client's MCP configuration file (the `mcpServers` section of its JSON settings):

```json
{
  "mcpServers": {
    "piqrypt": {
      "command": "npx",
      "args": ["-y", "@piqrypt/mcp-server"]
    }
  }
}
```

### Any MCP client

Command `npx`, arguments `-y @piqrypt/mcp-server`, stdio transport. On Windows, a client that
cannot start `npx` directly can use `cmd` with arguments `/c npx -y @piqrypt/mcp-server`.

### Docker

```bash
docker build -t piqrypt-mcp-server .
docker run -i --rm -v piqrypt-data:/data piqrypt-mcp-server
```

The image has the engine installed and keeps keys and events in the `/data` volume.

### Build from source

```bash
git clone https://github.com/PiQrypt/piqrypt-mcp-server
cd piqrypt-mcp-server
npm install
npm run build
node dist/index.js --setup
```

## Environment variables

| Variable | Purpose |
|----------|---------|
| `PIQRYPT_KEY_PASSPHRASE` | Passphrase (8 characters or more). When set, new agent keys are encrypted on disk and the same value is needed to use them. Read from the environment only, never from tool arguments. |
| `PIQRYPT_PYTHON` | Python interpreter to use. Used only if it already has `aiss-standard` 2.1.0 or later with a working post-quantum backend; otherwise the dedicated environment is used. |
| `PIQRYPT_MCP_HOME` | Folder of the dedicated Python environment. Default: `~/.piqrypt-mcp` (the environment is `venv` inside it). |

## First run

If `PIQRYPT_PYTHON` does not point to a ready interpreter, the first tool call creates
`~/.piqrypt-mcp/venv` and runs `pip install "aiss-standard[post-quantum-native]>=2.1.0,<3"`
in it. Progress is written to stderr, the step is capped at 5 minutes, and if it fails the
tool error shows the exact commands to run by hand. `--setup` does the same and exits.

## Tools

| Tool | What it does |
|------|--------------|
| `piqrypt_stamp_event` | Records an event for an `agent_id`. The first event starts the chain, later ones chain automatically. |
| `piqrypt_verify_chain` | Verifies events with the agent's public keys and reports the first failing event. |
| `piqrypt_export_audit` | Exports an agent's events, public keys and a verification summary as JSON. |
| `piqrypt_search_events` | Searches stored events, newest first. |

### `piqrypt_stamp_event`

- `agent_id` (string, required): 1 to 64 characters among letters, digits, `_`, `.`, `-`. One
  hybrid identity is created per `agent_id` on first use.
- `payload` (object, required): up to 256 KiB.
- `previous_hash` (string, optional): must equal the current chain tip, otherwise the call is
  refused. Leave it out and the server chains for you.

Returns `agent_id`, `event_hash`, `previous_hash`, `position` (1 for the first event),
`algorithm` (`AISS-2.1 Ed25519 + ML-DSA-65`), `key_protection` (`none` or `encrypted`), a
`key_warning` text whenever `key_protection` is `none`, and the signed `event`. Stamping is serialized by a cross-process lock, so several clients can write
to the same agent safely.

### `piqrypt_verify_chain`

- `events` (array, optional): events to verify.
- `agent_id` (string, optional): verify against that agent's stored identity. With `agent_id`
  and no `events`, the agent's whole stored chain is verified, so nothing has to be pasted
  back. With `events` and no `agent_id`, the identity is looked up from the first event.
  Giving neither is an error.

Returns `valid` and `events_checked`; on failure, `first_failure` gives the index of the first
bad event and the reason. The agent id is derived from the public keys, and the check refuses
an identity whose keys do not produce that id. An empty list is `valid: false`; a single event
carries a note that it proves no continuity.

### `piqrypt_export_audit`

- `agent_id` (string, required)
- `certified`, `output_format`: accepted for compatibility. The answer always has
  `certified: false`.

The archive (events, public keys, verification summary) is always written to
`~/.aiss/exports/<agent>-<UTC timestamp>.json` (file mode 0600 where the platform honours it)
and the answer returns `path`, `events_count` and `chain_verification`. The `archive` itself is
also returned inline only when it is 64 KiB or less. Asking for `certified: true` or `pqz` returns the JSON archive plus a
  `note`: certified exports and `.pqz` archives belong to the full PiQrypt edition.

### `piqrypt_search_events`

- `agent_id`, `event_type` (payload field `event_type` or `type`), `from_timestamp`,
  `to_timestamp` (Unix seconds), `contains` (text in the payload), `limit` (default 100,
  at most 1000). Without `agent_id`, every agent created by this server is searched.
- `full` (boolean, default false): results are compact (`position`, `timestamp`, `event_type`,
  `event_hash`, `payload`, no signatures); `full: true` adds the complete signed event of each
  result (about 5 KB each).

The answer is capped at 512 KiB: results beyond it are left out and `truncated` is `true`
(`total_matches` still counts every match).

## Where keys and events are stored

Under `~/.aiss/agents/<agent>/` (the AISS standard's own location). Nothing is written to
`~/.piqrypt`.

**Keys are not encrypted unless `PIQRYPT_KEY_PASSPHRASE` is set when the agent is created.**
Without it, the private keys are stored in clear in the agent folder, with owner-only
permissions where the platform supports them (on Windows they rely on the folder's user
permissions). Every stamp answer for such an agent says `"key_protection": "none"` and carries
a `key_warning` text, and the warning is also written to the server's stderr. Anyone who can
read that folder can sign as that agent. With the passphrase set at creation, both keys are
encrypted at rest (scrypt, AES-256-GCM) and a wrong passphrase is refused. The passphrase does
not apply to an agent created without one: its keys stay unencrypted even if the variable is
set later, and the `key_warning` says so. There is no automatic migration; use a new
`agent_id` to get encrypted keys. The server logs no payload, key or passphrase.

## Free edition: what is and is not included

Included: hybrid Ed25519 + ML-DSA-65 signing, hash chaining, local keys, verification,
search, uncertified JSON export, the open standard.

Not included: certified exports, `.pqz` archives, trusted timestamps (RFC 3161), and the
Vigil and TrustGate products. Those belong to the full [PiQrypt](https://piqrypt.com) edition.

## Security notes

- No shell is used anywhere: Python is started with an argument array, the request goes in as
  JSON on stdin and the answer comes back as JSON on stdout.
- The Node server never reads a key; signing happens in the Python process.
- `agent_id` becomes a folder name, so it is validated strictly.
- Versions 1.5.0 to 1.5.8 passed tool arguments to a shell. Upgrade to 1.6.0.

## Troubleshooting

- **First call is slow or fails:** run `npx -y @piqrypt/mcp-server --setup` and read the
  messages. It prints the commands to run by hand if the automatic step cannot work.
- **No Python found:** install Python 3.9 or later, or set `PIQRYPT_PYTHON`.
- **"wrong passphrase" or "keys are encrypted":** the agent was created with
  `PIQRYPT_KEY_PASSPHRASE`; give the same value.

## License

MIT, see [LICENSE](LICENSE). Engine: [aiss-standard](https://github.com/PiQrypt/aiss-standard), MIT.
