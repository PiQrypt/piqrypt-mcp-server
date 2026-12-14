# Instruction profiles

The PiQrypt MCP server signs and chains what an assistant tells it to record. It does not watch
the assistant. These profiles are short sets of instructions that tell the assistant **when to
sign, what to put in an event, and what never to put in one**. Copy one, change the parameters,
and your assistant starts keeping a verifiable logbook.

| Profile | For |
|---|---|
| [`dev.md`](dev.md) | Software work: deployments, migrations, deletions, merges |
| [`publish.md`](publish.md) | Texts you publish: show later what you released |
| [`deliverable.md`](deliverable.md) | Work delivered to a client with AI assistance |
| [`agent-service.md`](agent-service.md) | An agent you operate for customers, one chain per customer |

## Use a profile in two minutes

1. Open the profile and copy everything below its horizontal line.
2. Paste it where your client keeps instructions that apply to every conversation: custom or
   project instructions in a chat client, the instruction file of a coding assistant (often
   named `AGENTS.md`), or the system prompt of your own agent.
3. Edit the PARAMETERS at the top of what you pasted.
4. Test it: ask the assistant to do something covered by the profile, then ask *"show me the log
   for `<AGENT_ID>` and verify it"*.

## What to adapt

- **`AGENT_ID`.** One chain per agent id. Use one per project, client or customer, so that an
  export contains only what concerns that one. Letters, digits, `_`, `.`, `-`, 64 characters at
  most. Changing it later starts a new chain.
- **What counts as irreversible, or as a milestone.** The profile lists examples. Replace them
  with your own, in plain words.
- **Event types and fields.** Searches filter on `event_type`. Keep your names stable (for
  example `decision`, `result`, `publication`, `milestone`) so that you can find them later.
- **What never goes in.** Events are stored unencrypted on your machine (only the keys can be
  encrypted) and are copied into every export. Keep secrets, personal data and confidential
  contents out. Refer to things by name, version or identifier.

## Rules every profile shares

- **Sign first, act second** for anything you could not undo, and **stop if signing fails**.
  A log that is silently skipped is worse than none.
- **Several sessions or clients on one agent:** leave `previous_hash` out. The server chains for
  you, and refuses a value that is no longer the tip of the chain.
- **Ask for a compact answer:** pass `compact` true when signing. The answer then leaves out the
  signed event (about 5 KB); the event is still stored and can be found again with
  `piqrypt_search_events`.
- **Link events of different agents:** when a decision rests on an event recorded under another
  `agent_id`, pass `refs` (up to 8 items `{"agent_id": ..., "event_hash": ...}`) with the full event
  hash that an earlier call returned. The server checks every reference before it writes anything.
- **Never invent a hash.** A language model cannot compute one reliably. Hash a file only with a
  tool that really computes it; otherwise store names and descriptions.
- **Answer from the log, not from memory.** "What did you do?" means search, then verify.
- **Say the limits.** A valid chain shows that nothing was changed, inserted or removed from the
  middle. It does not show when, who holds the keys, that the latest events are all still there,
  or that the action happened.

## An instruction is not a guarantee

A model can forget or misread an instruction. For work where a gap matters, capture events from
your own code or framework instead of relying on a prompt, and use the profile as a second line
of defence. The full [PiQrypt](https://piqrypt.com) edition has bridges for common agent
frameworks and a policy layer (TrustGate) for this.

## Anchor your chain

Two cheap habits make a log much harder to dispute:

- **Keep the chain head elsewhere:** the agent, its cryptographic id, the number of events, the
  hash of the latest event and the date, on another disk, a synced folder or a note. If the most
  recent events are ever deleted, the copy will show it. The report page of an agent
  (`--report <agent_id>`) shows it in a box ready to copy; see
  [Back up and anchor your chain](../README.md#back-up-and-anchor-your-chain).
- **Publish the hash of your latest event** from time to time somewhere you do not control (a public
  post, a repository), if you want to fix a date: it then existed at least at that date.
- **Publish the agent's public identity** (it is in every export) in your profile or repository, so
  that your keys are tied to you before you need them to be.

Improvements and new profiles are welcome as pull requests.
