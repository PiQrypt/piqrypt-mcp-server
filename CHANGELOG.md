# Changelog — PiQrypt MCP Server

All notable changes to the PiQrypt MCP Server will be documented in this file.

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

