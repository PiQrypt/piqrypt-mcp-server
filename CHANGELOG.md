# Changelog — PiQrypt MCP Server

All notable changes to the PiQrypt MCP Server will be documented in this file.

## [Unreleased]

### Added
- `--protect <agent_id>` encrypts the keys of an existing agent in place
- `--backup-secret <agent_id>` and `--restore-secret <agent_id>`, for an interactive terminal only:
  print the keystore secret of an agent once, and store a saved secret in another machine's keystore
- `key_source` (`env`, `os-keystore` or `none`) in stamp answers
- `agent_id` can be omitted when stamping: the event goes to a default agent of the calling client,
  `default-<client name>`
- Every new event carries a reserved, signed `_mcp` key: client name and version as the client
  declared them, and a session id (`PIQRYPT_SESSION_ID`, or the variable named by
  `PIQRYPT_SESSION_ENV`, or a random id per server process). These values are not authenticated.
- Cross references: `piqrypt_stamp_event` accepts `refs`, up to 8 events of other agents of the same
  store, each checked before anything is written
- `compact` option of `piqrypt_stamp_event`: leaves the signed event out of the answer
- `piqrypt_search_events`: filters `session` and `client`; paging with `offset`, and `next_offset` in
  the answer; a single result larger than the answer cap is left out with a note
- `--report --all`: one page per agent (the 50 most recently active) and an index page with their
  verdicts and a merged timeline of the latest events
- Report page: filters, paging, a detail view for each event, links between identities, readable
  event text, a summary by type, client and session, and a chain head statement to copy and keep
- Report page without scripts: a plain view with the text of the latest events
- README: quick start in three steps, and a section on backing up and anchoring the chain
- `SECURITY.md`: how to report a vulnerability
- `server.json` lists the environment variables; `package.json` has a homepage, a bug tracker and
  more keywords

### Changed
- A new agent now gets encrypted keys by default. The secret comes from `PIQRYPT_KEY_PASSPHRASE` when
  set (8 characters or more), otherwise from a random secret kept in the OS keystore. When neither is
  available the agent is refused, unless `PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS=1`.
- The dedicated Python environment also installs `keyring`; `--setup` says whether the OS keystore is
  available
- New events carry the `_mcp` key in their payload, and a payload that already contains `_mcp` is
  refused. Events recorded earlier verify as before.
- Existing tool parameters keep their defaults
- The report page has a new, light layout with a logo. It now runs one fixed script, and its security
  policy allows that script and the stylesheet by hash, and images only as `data:` URIs.
- A single report reads up to 5000 events per agent; `--all` reads up to 1000 per agent
- Descriptions in `package.json`, `server.json` and `smithery.json` rewritten; the tool list in
  `smithery.json` is the one the server answers
- `SKILL.md`, `llms.txt` and the instruction profiles brought up to date; the `dev` profile names its
  example payload key `links`
- Node.js 20 or later is now required (it was 18 or later). The tests run on Node.js 20 and 22.

### Security
- Private keys of new agents are encrypted at rest with scrypt and AES-256-GCM
- `@modelcontextprotocol/sdk` moved from `^0.5.0` to `^1.32.2`, and `zod` `^4.6.6` is a direct
  dependency

### Upgrade notes
- After upgrading from 1.7.0, run `npx -y @piqrypt/mcp-server --setup` once so that `keyring` is
  installed in the dedicated environment. Until then a new agent is refused unless
  `PIQRYPT_KEY_PASSPHRASE` is set.
- Agents created by earlier versions keep unencrypted keys until you run `--protect`.
- 1.7.0 and earlier cannot open an agent protected by the keystore, unless `PIQRYPT_KEY_PASSPHRASE`
  is set to the stored secret.
- Node.js 20 or later is required. On Node.js 18, npm only prints a warning, but this version is not
  tested there.

## [1.7.0] - 2026-12-08

### Added
- Instruction profiles in `instructions/` (`dev`, `publish`, `deliverable`, `agent-service`) with a
  guide to adapt them: when to sign, what an event contains, what never to store
- `--report <agent_id>`: writes a self-contained HTML page of an agent's chain and its verification
  result under `~/.aiss/reports/` and opens it (`--no-open` prints the path only)
- README rewritten: what it does in 30 seconds, what a valid chain does and does not prove, key
  handling, Windows and antivirus notes, global install alternative, `@latest` guidance

### Changed
- Stamp answers and stored events no longer carry the unsigned `trusted_timestamp: pending`
  placeholder: the free edition has no third-party timestamp, so it could only mislead. Events
  signed by earlier versions that carry it still verify. The description of
  `piqrypt_stamp_event` states that the time is the machine's clock.
- The engine's `[AISS] Event signed (hash: …)` line, whose five characters were a prefix of the
  event's nonce and not of its hash, is replaced on stderr by one line giving the position and the
  first 12 characters of the event hash
- `SKILL.md` rewritten: it still described an Apache-2.0 licence, Ed25519 only and regulatory
  claims that this package does not make (it is not part of the npm package)
- The security note now says versions 1.4.0 to 1.5.8 passed tool arguments to a shell
- `instructions/` is included in the npm package

## [1.6.0] - 2026-12-07

### Added
- Hybrid AISS-2.1 signatures (Ed25519 + ML-DSA-65) through the open `aiss-standard` engine; one
  hybrid identity per `agent_id`, stored under `~/.aiss`
- Automatic chaining: the first event of an agent starts its chain, later events link to the tip
  under a cross-process lock; a `previous_hash` that is not the tip is refused
- `piqrypt_verify_chain`: optional `agent_id`, verification with the agent's public keys bound to
  its id, first failing event reported, `events_checked` returned
- `piqrypt_search_events`: optional `agent_id` and `contains`, newest first
- `PIQRYPT_KEY_PASSPHRASE` encrypts keys at rest; `key_protection` is reported on every stamp
- Dedicated Python environment created on first use (`~/.piqrypt-mcp/venv`), `--setup`,
  `PIQRYPT_MCP_HOME`; `Dockerfile`
- End-to-end test suite (`npm test`)
- `piqrypt_verify_chain` with only an `agent_id` verifies the agent's whole stored chain; `events`
  is now optional (giving neither is an error)
- `piqrypt_search_events`: optional `full` to include the signed events
- `key_warning` text on every stamp answer whose `key_protection` is `none`; the bridge's stderr
  is forwarded to the server's stderr

### Changed
- No shell anywhere: Python is started with an argument array and a JSON request on stdin
- `piqrypt_export_audit` returns the archive in the answer, always `certified: false`; `certified`
  and `pqz` requests get a `note` (certified exports belong to the full PiQrypt edition)
- Tool descriptions and README no longer claim legal admissibility or regulatory compliance
- Server version is read from `package.json`
- `piqrypt_search_events` answers are compact by default (`position`, `timestamp`, `event_type`,
  `event_hash`, `payload`) and capped at 512 KiB (`truncated`, `total_matches`)
- `piqrypt_export_audit` writes the archive to `~/.aiss/exports/<agent>-<UTC timestamp>.json` and
  returns its `path`; the archive is returned inline only when it is 64 KiB or less
- The verification wording states that deleting the most recent events cannot be detected from the
  chain alone
- Removed `docs/rfc-compliance.md` and `docs/n8n-integration.md` (they described certified exports
  and regulatory standing that this server does not provide; still in git history)
- `agent_id` is validated (it maps to a folder); payloads are capped at 256 KiB

### Fixed
- `piqrypt_search_events` always returned zero results
- Nothing is read from or written to `~/.piqrypt` any more

### Removed
- `mcp-publisher.exe` from the repository (still in history)

---

## [1.5.12] - 2026-05-06

### Changed
- docs: README updated with agent management, Vigil setup, PIQRYPT_PYTHON variable

---

## [1.5.11] - 2026-05-06

### Fixed
- bridge.py: clear error message when piqrypt not installed — replaces silent pip auto-install with actionable JSON error on stderr + exit(1)

---

## [1.5.10] - 2026-05-06

### Fixed
- package.json: removed `postinstall` script causing fatal npm install error on Windows (`2>/dev/null`, `true` are Linux-only shell syntax)

---

## [1.5.9] - 2026-05-06

### Fixed
- index.ts: Windows compatibility — `execSync` shell replaced by `spawnSync` (no shell, no quoting issues)
- index.ts: cross-platform Python detection (`python` on Windows, `python3` on Linux/Mac, override via `PIQRYPT_PYTHON` env var)
- index.ts: JSON parsed with `indexOf('{')` guard to handle any preamble in bridge stdout

---

## [1.5.8] - 2026-04-24

### Fixed
- index.ts: appel bridge via `/app/.venv/bin/python` au lieu de `python3` (incompatible avec le container Glama)
- Glama deployment: création d'un venv dédié `/app/.venv` au build avec `piqrypt` installé dedans
- bridge.py: auto-install `piqrypt` via `subprocess` si `aiss` absent (fallback pour installs locales)
- .npmignore: `src/python/bridge.py` inclus dans le package npm publié (était exclu par `src/`)
- package.json: `files` explicite pour garantir la présence du bridge dans le tarball npm

### Added
- package.json: script `postinstall` pour installer `piqrypt` automatiquement lors d'un `npm install` local

### Glama deployment notes
- Build steps: `["pnpm install", "pnpm run build", "python -m venv /app/.venv && /app/.venv/bin/pip install piqrypt --quiet"]`
- Runtime: `/app/.venv/bin/python` — indépendant du Python système Debian (externally managed)
- Testé et validé sur Glama (Python 3.14 uv + Debian bookworm-slim)

---
# Changelog â€” PiQrypt MCP Server

All notable changes to the PiQrypt MCP Server will be documented in this file.

## [1.5.0] - 2026-04-17

### Fixed
- bridge.py: real AISS v2.0 signatures replacing mocks
- bridge.py: removed hardcoded paths (a hardcoded home path)
- bridge.py: direct aiss import (no subprocess CLI)
- bridge.py: fd-level stdout redirect so aiss verbose output does not corrupt JSON

### Added
- Vigil URL hint in all tool responses
- `chain_length` in stamp_event response
- `llms.txt` â€” LLM-readable server description
- `server.json` â€” MCP Registry metadata
- `bin` entry: `piqrypt-mcp-server` global command
- npx installation support

### Updated
- AISS v2.0 references (was AISS-1.1)
- Tool descriptions optimized for LLM discovery
- package.json keywords enriched for registry search
- README: Vigil section, npx install, bin command

---

## [1.4.0] - 2026-02-18

### ðŸš€ Initial Release â€” MCP Integration

**MCP Server (TypeScript/Node.js)**
- Model Context Protocol server for PiQrypt
- 4 tools exposed: `piqrypt_stamp_event`, `piqrypt_verify_chain`, `piqrypt_export_audit`, `piqrypt_search_events`
- Stdio transport (local IPC, no network)
- Input validation + error handling
- Compatible with any MCP-compatible client (desktop MCP clients, n8n 1.88+, and others)

**Python Bridge**
- `src/python/bridge.py` â€” subprocess wrapper for PiQrypt CLI
- Process isolation (no crypto in TypeScript layer)
- Security: private keys never exposed to MCP server
- Identical output to direct CLI invocation

**Documentation**
- README with installation, configuration, examples
- RFC Appendix F â€” MCP Integration Compliance
- Tools reference, security model, n8n integration guide

**Compliance**
- âœ… RFC AISS-1.1 compliant (all events identical to CLI)
- âœ… Ed25519 / Dilithium3 signatures (same algorithms)
- âœ… RFC 8785 canonical JSON (same implementation)
- âœ… Authority Binding Layer compatible
- âœ… Canonical History Rule compatible
- âœ… External certification compatible

**Use Cases**
- AI agents (desktop MCP clients)
- n8n workflow automation (no-code audit trail)
- Trading bots (SEC/FINRA compliance)
- HR automation (GDPR compliance)
- Healthcare AI (HIPAA audit trail)

**Distribution**
- npm: `@piqrypt/mcp-server`
- GitHub: https://github.com/piqrypt/piqrypt-mcp-server
- Smithery: indexed
- MCP Registry: submission in progress
- n8n Marketplace: submission in progress

---

## [Unreleased]

