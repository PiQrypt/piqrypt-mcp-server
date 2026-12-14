---
name: piqrypt-audit-log
description: Keep a tamper-evident, signed and hash-chained audit trail of what an AI assistant decides and does, using the PiQrypt MCP server. Use when the user wants to record, prove or verify decisions, actions or published texts.
license: MIT
metadata:
  npm: "@piqrypt/mcp-server"
  github: https://github.com/PiQrypt/piqrypt-mcp-server
---

# PiQrypt audit trail

## When to use it
- The user wants a verifiable record of what the assistant decided or did.
- The user wants to prove later that a text, a decision or a hand-over existed in a given order.
- The user asks to verify, search or export an existing log.

## What it is
Each event is signed with hybrid Ed25519 + ML-DSA-65 (AISS-2.1) and chained by hash to the previous
event of the same `agent_id`. Keys and events stay on the user's machine. The keys of new agents are
encrypted at rest. It gives no legal advice and makes no compliance claim.

## Tools
| Tool | Use |
|------|-----|
| `piqrypt_stamp_event` | Record an event for an `agent_id` (chains automatically). |
| `piqrypt_verify_chain` | Verify an agent's stored chain; report `valid` and `events_checked`. |
| `piqrypt_search_events` | Search the log, newest first. |
| `piqrypt_export_audit` | Write a JSON archive (events, public keys, verification summary) to a file. |

## How to behave
- Sign before an irreversible action and proceed only if the call returned an `event_hash`. If
  signing fails, stop and tell the user.
- Leave `previous_hash` out: the server chains for you, even when several sessions or clients write
  to the same agent.
- Pass `compact` true to get a short answer. The signed event is then left out of the answer; it
  stays stored and can be found again with `piqrypt_search_events`.
- Use the `agent_id` the user names. If the user names none, leave it out: the event goes to a
  default agent of the calling client.
- When `agent_id` is left out, the answer returns the name of the default agent. Use that name for
  `piqrypt_verify_chain` and `piqrypt_export_audit`, which need it.
- `piqrypt_verify_chain` needs only the `agent_id`: it verifies the agent's whole stored chain.
- A payload is a JSON object of at most 256 KiB. Put an `event_type` in it (for example `decision`,
  `result`, `publication` or `milestone`): searches filter on it. Example:
  `{"event_type":"decision","summary":"<what>","reason":"<why>"}`.
- If a new agent is refused because there is no keystore and no passphrase, tell the user what the
  error says; the user chooses the way out (a keystore, `PIQRYPT_KEY_PASSPHRASE`, or
  `PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS=1`, which stores unencrypted keys). Do not pick the unsafe one
  for the user.
- To tie an event to events recorded under other agents, pass `refs` (up to 8 items
  `{"agent_id": ..., "event_hash": ...}`, with the full event hash returned by an earlier call).
  Never invent a hash.
- Never put secrets or personal data in a payload. Never put an `_mcp` key in a payload: the server
  adds it, with the client name, version and session id as the client declared them (signed, not
  authenticated).
- If a stamp answer carries a `key_warning`, tell the user that the agent's keys are not
  encrypted; `npx -y @piqrypt/mcp-server --protect <agent_id>` encrypts them.
- Answer "what did you do" from `piqrypt_search_events` followed by `piqrypt_verify_chain`. Search
  can filter by `event_type`, `contains`, time range, `session` and `client`, and pages with
  `offset` and `next_offset`.
- Say the limits: timestamps are the machine's clock, and deleting the latest events cannot be
  detected from the chain alone. Tell the user to keep the chain head (agent, number of events, hash
  of the latest event, date) somewhere else: `--report <agent_id>`, run in a terminal, shows it in a
  box ready to copy when the chain is valid and fully loaded.

Ready-made instruction profiles: https://github.com/PiQrypt/piqrypt-mcp-server/tree/main/instructions

## Install
```
npx -y @piqrypt/mcp-server@latest
```
Node.js 18+ and Python 3.9+. Standard: https://aiss-standard.org
