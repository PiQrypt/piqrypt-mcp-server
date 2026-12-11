---
name: piqrypt-audit-log
description: Keep a signed, hash-chained log of what an AI assistant decides and does, using the PiQrypt MCP server. Use when the user wants to record, prove or verify decisions, actions or published texts.
license: MIT
metadata:
  npm: "@piqrypt/mcp-server"
  github: https://github.com/PiQrypt/piqrypt-mcp-server
---

# PiQrypt audit log

## When to use it
- The user wants a verifiable record of what the assistant decided or did.
- The user wants to prove later that a text, a decision or a hand-over existed in a given order.
- The user asks to verify, search or export an existing log.

## What it is
Each event is signed with hybrid Ed25519 + ML-DSA-65 (AISS-2.1) and chained by hash to the
previous event of the same `agent_id`. Keys and events stay on the user's machine. It gives no
legal advice and makes no compliance claim.

## Tools
| Tool | Use |
|------|-----|
| `piqrypt_stamp_event` | Record an event for an `agent_id` (chains automatically). |
| `piqrypt_verify_chain` | Verify an agent's stored chain; report `valid` and `events_checked`. |
| `piqrypt_search_events` | Search the log, newest first. |
| `piqrypt_export_audit` | Write a JSON archive (events, public keys, verification summary) to a file. |

## How to behave
- Sign before an irreversible action and proceed only if the call returned an `event_hash`.
- Never put secrets or personal data in a payload. Never invent a hash.
- Answer "what did you do" from `piqrypt_search_events` followed by `piqrypt_verify_chain`.
- Say the limits: timestamps are the machine's clock, deleting the latest events cannot be detected
  from the chain alone, and keys of agents created by earlier versions may be unencrypted (the
  stamp answer says `key_protection`).

Ready-made instruction profiles: https://github.com/PiQrypt/piqrypt-mcp-server/tree/main/instructions

## Install
```
npx -y @piqrypt/mcp-server@latest
```
Node.js 18+ and Python 3.9+. Standard: https://aiss-standard.org
