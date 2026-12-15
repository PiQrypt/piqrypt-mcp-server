# PiQrypt MCP Server
<!-- mcp-name: io.github.PiQrypt/audit-trail -->

**A tamper-evident audit trail for your AI assistant. Every event is signed (Ed25519 + ML-DSA-65), chained by hash and kept on your machine. Free, no account.**

[![MCP](https://img.shields.io/badge/MCP-Compatible-blue)](https://modelcontextprotocol.io)
[![npm](https://img.shields.io/npm/v/%40piqrypt%2Fmcp-server?style=flat-square&color=00e09a)](https://www.npmjs.com/package/@piqrypt/mcp-server)
[![npm downloads](https://img.shields.io/npm/dt/%40piqrypt%2Fmcp-server?style=flat-square&color=00e09a)](https://www.npmjs.com/package/@piqrypt/mcp-server)
[![AISS](https://img.shields.io/badge/AISS-2.1-green)](https://aiss-standard.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Your assistant decides things and does things. A chat history can be edited or deleted. This MCP server lets your assistant sign what it decides and does, one event after another, into an audit log that is chained by hash and stored on your machine. Months later, you (or anyone you hand the log to) can check that no event was changed, inserted or removed from the middle. A valid chain does not prove the time, who holds the keys, or that the latest events are all present: see [what a valid chain proves, and what it does not](#what-a-valid-chain-proves-and-what-it-does-not).

Recording is explicit. The assistant signs an event when your instructions tell it to (see [Make your assistant use it](#make-your-assistant-use-it)). The server does not watch everything the assistant does.

**Tested with** Claude (desktop app), Claude Code and Mistral Vibe CLI, on Windows. Any other client that starts local MCP servers over stdio should work, but has not been tested.

**Jump to:** [Demo](#see-it-in-30-seconds) · [Quick start](#quick-start-three-steps) · [Back up and anchor your chain](#back-up-and-anchor-your-chain) · [Tools](#tools) · [Keys](#keys-read-this-once) · [Report](#report-see-your-log-as-a-page) · [Security](#security) · [Troubleshooting](#troubleshooting)

---

## See it in 30 seconds

> **You:** Record a decision for the agent `deploy-bot`: "Ship v2.3 to production, all tests green."
>
> **Assistant:** Signed. `position 1` · `event_hash 3f9a1c…e07b` · Ed25519 + ML-DSA-65
>
> **You:** Now record the result: "Deployed, health check OK."
>
> **Assistant:** Signed. `position 2`, chained to `3f9a1c…`
>
> **You:** Verify the chain.
>
> **Assistant:** `valid: true`, 2 events checked.

Change one character of event 1 afterwards, and the same check answers `valid: false` and names
the event that fails. (Illustrative values, answers abridged. A real answer also carries the full
signed event, unless `compact` is `true`.)

![Animation in three steps. First, a report page shows a valid chain of two events. Second, one character of event 1 is changed in the stored file. Third, the same page shows the chain as invalid: the signature no longer matches the text.](https://raw.githubusercontent.com/PiQrypt/piqrypt-mcp-server/main/docs/demo-falsification.gif)

*Real report pages, made by `--report` for a demo agent. The middle image shows the edit made to the stored file.*

**Six months later:** ask "what did `deploy-bot` do in December?". The assistant searches the log,
verifies it, and you can export it as a file for a client, a colleague or an auditor.

**Try it yourself.** Once the server is installed (next section) and your assistant has signed two events for an agent called `deploy-bot`, open the file `~/.aiss/agents/deploy-bot/events/plain/<year>-<month>.json` (on Windows, the folder `%USERPROFILE%\.aiss\agents\deploy-bot\events\plain\`; the file name is the year and month of the events, for example `2026-12.json`). Change one character in the text of event 1 and save the file. Ask the assistant to verify the chain: the answer is `valid: false` and names the first event that fails (its `index` counts from 0, so event 1 is index 0). Change the character back and the answer is `valid: true` again. Do this on a demo agent only.

## Tested clients

This server runs on your machine and does not depend on any model or vendor. It was tested on Windows with version 1.8.0 in these clients: Claude (desktop app), Claude Code, Mistral Vibe CLI. Any other client that starts local MCP servers over stdio should work with the same command, but has not been tested. Clients that only accept a remote server URL cannot use this server: it has no network transport, because your keys stay on your machine.

Product names are used only to say what was tested. No affiliation or endorsement.

## Quick start: three steps

### 1. Check Node.js and Python

You need **Node.js 20 or later** and **Python 3.9 or later**. Open a terminal and run these two
commands. Each must print a version number.

```bash
node --version
python --version
```

On some systems the second command is `python3 --version`.

If one of them is missing, install it first: Node.js from [nodejs.org](https://nodejs.org) and
Python from [python.org](https://www.python.org). A terminal is the Terminal app on macOS and Linux,
and PowerShell on Windows.

### 2. Connect it to your client

Your client is the application where you talk to your assistant. Add the server to its MCP
configuration, then **restart the client fully** (quit it completely, also from the system tray or
the menu bar, then open it again).

Most clients use the `mcpServers` section of a JSON settings file (desktop chat clients usually
have it under Settings, Developer):

```json
{
  "mcpServers": {
    "piqrypt": {
      "command": "npx",
      "args": ["-y", "@piqrypt/mcp-server@latest"]
    }
  }
}
```

If your file already lists other servers, add the `"piqrypt": { ... }` entry inside the existing
`mcpServers` block, separated from the others by a comma. If you cannot find the file, look for
"MCP" or "Developer" in your client's settings or documentation.

Clients that use a TOML file for their MCP servers take the same command and arguments:

```toml
[mcp_servers.piqrypt]
command = "npx"
args = ["-y", "@piqrypt/mcp-server@latest"]
```

**Use `@latest`.** Without a version, `npx` can keep serving an old copy from its cache.

**Mistral Vibe CLI** does not read the TOML block above. It uses a list of `[[mcp_servers]]` tables in `~/.vibe/config.toml`, each with a `name` and a `transport`. This is the shape that was tested on Windows, with the direct `node` command (the section "Windows, slow networks, antivirus that inspects HTTPS" below shows how to install the server globally and find the path):

```toml
[[mcp_servers]]
name = "piqrypt"
transport = "stdio"
command = "node"
args = ['C:\Users\YOU\AppData\Roaming\npm\node_modules\@piqrypt\mcp-server\dist\index.js']
startup_timeout_sec = 30
tool_timeout_sec = 120
```

`command = "node"` works when `node` is on your PATH; if your client cannot find it, put the full path to `node.exe` there instead, in single quotes (`where.exe node` prints it). In `args`, use the output of `npm root -g` followed by `\@piqrypt\mcp-server\dist\index.js`. The single quotes are TOML literal strings: backslashes stay as they are. The first tool call installs the Python engine, which can take about a minute; `tool_timeout_sec = 120` leaves room for it, and `piqrypt-mcp-server --setup` does it in advance.

### 3. Sign and verify

Ask your assistant: *"Record a test decision for the agent `demo`, then verify the chain."*

The first call prepares a private Python environment. This takes about a minute and needs the
network once. To do it ahead of time: `npx -y @piqrypt/mcp-server@latest --setup`.

Your client may ask you to allow the tool the first time it is used: allow it.

The answer must say `valid: true`. Your keys and events are now under `~/.aiss` (the `.aiss`
folder in your home folder).

**Your keys, in short.** A new agent gets encrypted keys. The secret that opens them is kept in your system's keystore, or taken from `PIQRYPT_KEY_PASSPHRASE` if you set it. Copying the agent folder to another machine does not copy that secret, and without it nobody can sign new events for that agent, so back the secret up once: see [Keys: read this once](#keys-read-this-once).

On a Linux machine with no keystore, the first signature is refused with a message that lists the
ways out; see [Troubleshooting](#troubleshooting).

If the tools do not appear, see [Troubleshooting](#troubleshooting).

<details>
<summary><b>Windows, slow networks, antivirus that inspects HTTPS</b></summary>

- A client that cannot start `npx` directly (typically one that starts programs without a
  shell) can use the command `cmd` with the arguments `["/c", "npx", "-y", "@piqrypt/mcp-server@latest"]`.
- If the first start is slow or fails with a certificate error (an antivirus that inspects HTTPS
  traffic can cause this), install once and start Node directly. `npx` is then out of the picture:

  ```bash
  npm install -g @piqrypt/mcp-server
  npm root -g
  ```

  Use the program `node` and, as its only argument, the full path to
  `<npm root -g>/@piqrypt/mcp-server/dist/index.js`. Update later with
  `npm install -g @piqrypt/mcp-server@latest`.
- Docker: `docker build -t piqrypt-mcp-server .` then
  `docker run -i --rm -v piqrypt-data:/data piqrypt-mcp-server` (keys and events live in the
  `/data` volume).
- From source: `git clone https://github.com/PiQrypt/piqrypt-mcp-server`, then `npm install`,
  `npm run build`, `node dist/index.js --setup`.
</details>

To make the assistant sign by itself when it matters, see
[Make your assistant use it](#make-your-assistant-use-it).

## Why it is different from a chat history

| | Chat history | Log file or database | PiQrypt MCP Server |
|---|---|---|---|
| Can be edited or deleted afterwards | Yes | Yes, by anyone who can write to it | An edit, an insertion or a removal in the middle is detected |
| Checkable by someone else | No | Only if they trust whoever kept it | Yes, with the agent's public keys |
| Signed | No | Not by default | Ed25519 **and** ML-DSA-65 (a FIPS 204 algorithm), both required |
| Where it lives | Usually the provider's servers | Wherever you put it | Your machine (`~/.aiss`) |
| Account, quota, telemetry | Yes | Depends on the tool | None |
| Effort | None | You write the logging code | One configuration entry, plus instructions for the assistant |

A plain log file is enough when you trust the machine and everyone who can write to it. This server adds a check that does not depend on that trust: a change made by someone who does not hold the agent's keys is detected. It does not stop someone who does hold them, and it does not prove that the latest events are all there; see [what a valid chain proves, and what it does not](#what-a-valid-chain-proves-and-what-it-does-not).

Built on the open [AISS standard](https://aiss-standard.org) (`aiss-standard`, MIT).

## Make your assistant use it

The server records what the assistant is told to record. It does not watch everything the
assistant does. So the useful part is a short set of **instructions**: when to sign, what to put
in an event, what never to put in one.

Pick a profile, copy it into your client's custom instructions (or the instruction file of your
project), and change the parameters at the top:

| Profile | For |
|---|---|
| [`dev`](https://github.com/PiQrypt/piqrypt-mcp-server/blob/main/instructions/dev.md) | Software work: deployments, migrations, deletions, merges |
| [`publish`](https://github.com/PiQrypt/piqrypt-mcp-server/blob/main/instructions/publish.md) | Texts you publish: prove later what you released and when it was drafted |
| [`deliverable`](https://github.com/PiQrypt/piqrypt-mcp-server/blob/main/instructions/deliverable.md) | Work delivered to a client with AI assistance: sources, steps, hand-over |
| [`agent-service`](https://github.com/PiQrypt/piqrypt-mcp-server/blob/main/instructions/agent-service.md) | An agent you operate for customers: one chain per customer, what it did on their behalf |

How to adapt them, in two minutes: [`instructions/README.md`](https://github.com/PiQrypt/piqrypt-mcp-server/blob/main/instructions/README.md).
An instruction is not a guarantee: a model can forget to sign. The profiles tell it to stop and
say so when signing fails, and to answer "what did you do" from the log, not from memory.

<!-- REPORT-START -->
## Report: see your log as a page

```bash
npx -y @piqrypt/mcp-server@latest --report deploy-bot
npx -y @piqrypt/mcp-server@latest --report --all
```

`--report <agent_id>` writes one HTML page for that agent and opens it. `--report --all` writes one
page per agent (the 50 with the most recent activity) plus an index page that lists the agents, their
verdicts and a merged timeline of the latest events; it opens the index. Add `--no-open` to only
print the path (one line: the page, or the index). Files are saved under `~/.aiss/reports/` as
`report-<agent>-<time>.html` and `report-index-<time>.html`; each is a snapshot of the chain at that
moment, so run the command again to see events added since. `--all` cannot be combined with an
agent id.

**What a page shows.** Pages are light only. From the top: the agent, its cryptographic id, the
algorithm, the number of events and the generation time; the verdict of the chain verification
(computed when the page was generated; the page does not check the signatures again); the chain head
statement; a Summary (counts by event type, client and session); then the events, with filters
(text, type, client, session, date range), newest or oldest first, 50 per page. Each event shows its
position, type and UTC time, its payload as readable `key: value` lines, a short hash, and the
client name, version and session that the client process declared. The text filter searches that
readable text. The detail view of an event adds the full hash, the hash of the previous event,
references to events of other identities (a link when the page of the other identity was written in
the same run) and, under "As signed (JSON)", the payload as JSON (without the `_mcp` key, whose
values are shown as the client details). An address ending in `#e<position>` opens that event. The
chain head statement (agent, cryptographic id, number of events, hash of the latest event,
generation time) appears only when the chain is valid and fully loaded; see
[Back up and anchor your chain](#back-up-and-anchor-your-chain).

**Without scripts**, a plain view is shown instead. For an agent: the verdict, the facts, the latest
100 events with their readable text, and the chain head statement. The index page shows its agent list
and the latest 20 events, with the first three lines of each (at most 200 characters).

**How a page is built.** One file, no network request, no external resource. It contains one script and
one stylesheet, both fixed, and a Content-Security-Policy that allows exactly those two by hash, and
images only as `data:` URIs (the page has one, the embedded logo); nothing else. Event data is embedded
as inert JSON and shown as text only; control and format characters (including bidirectional controls)
are shown as visible escapes. Nothing is stored by the page. Links between pages use file names
generated by the command, never text from a payload.

**What it does not prove.** Client name, version and session are declared by the client process: they
are signed with the event but not authenticated. The time is this machine's clock. A valid chain does
not show that the latest events are all present, who holds the keys, or that the recorded actions
happened.

**Limits.** A single report reads up to 5000 events per agent, `--all` up to 1000 per agent. A page
holds at most 8 MiB of data, and a whole `--all` run at most 64 MiB; the page says "showing the latest
N of M events" when it is cut, and an event too large for the answer limit is listed as not loaded
(read it with the export tool). Agents whose events cannot be read get no page and are listed on the
index as not read. An agent name outside letters, digits, `_`, `.` and `-` (1 to 64 characters) gets no
page. Reading is done through the same bridge as the tools, so a chain of 5000 events takes several
seconds. A payload whose JSON text (indented, without `_mcp`) is longer than 4000 characters is cut: it
is shown as the start of its JSON, the agent page says how many characters were left out, and the text
filter only searches what is shown.

A page is for reading. To hand the log to someone else, use the export tool
(`piqrypt_export_audit`).

The page comes from this command, not from one of the four tools, so an assistant that only has the
PiQrypt tools (a plain chat window, for example) cannot open it. An assistant that can run shell
commands, such as a coding agent in a terminal, can: ask it to run the command above with your agent
id. Otherwise run it yourself in a terminal, or open a saved page.
<!-- REPORT-END -->

## What a valid chain proves, and what it does not

**It proves** that each event was signed by the holder of the agent's keys, that no event was
changed or inserted, and that none was removed from the middle of the chain.

**It does not prove**

- **When.** The time is your machine's clock. The free edition has no third-party timestamp
  (RFC 3161 is in the full PiQrypt edition). See
  [Back up and anchor your chain](#back-up-and-anchor-your-chain); publishing the hash of your latest
  event in public (a post, a repository) is also possible, as an option: it then existed at least at
  that date.
- **That the latest events are still there.** Deleting the most recent events cannot be detected
  from the chain alone. Keep the chain head as described in
  [Back up and anchor your chain](#back-up-and-anchor-your-chain): if the chain you show later is
  shorter than what you kept (or published), someone cut it.
- **Who holds the keys.** A key proves continuity, not a person. To tie an agent to you, publish
  its public identity (it is in every export) in your profile or repository before you need it.
- **That keys were not copied.** See [Keys](#keys-read-this-once).
- **That the action really happened.** An event records what the assistant said it decided or
  did. It is evidence of a record, not of the world.

This server gives no legal advice and makes no compliance claim. What a record is worth to an
auditor or a court is for them to decide.

## Back up and anchor your chain

**Back up.** Copy the whole `~/.aiss` folder. The keys of a new agent are encrypted inside it (an
agent from an earlier version, or one created with `PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS=1`, has
unencrypted keys until you run `--protect`). Keep the secret that opens the keys apart from the copy:
it is your passphrase if you set one; otherwise `--backup-secret <agent_id>` prints it (see
[Keys](#keys-read-this-once)). Never keep the copy and the secret in the same place.

**Keep the chain head elsewhere.** Deleting the most recent events cannot be detected from the chain
alone. So keep the chain head somewhere you control and this machine's files cannot reach: another
disk, a synced folder, a note. The chain head is five facts: the agent, its cryptographic id, the
number of events, the hash of the latest event and the date. A report page whose chain is valid and
fully loaded shows it in a box titled "Chain head", ready to copy:

```bash
npx -y @piqrypt/mcp-server@latest --report <agent_id>
```

If the most recent events are ever deleted, the copy will show it. A copy is not an independent
timestamp: an independent timestamp (RFC 3161) is a feature of the full PiQrypt edition.

There is no automatic anchoring command in this version: you copy the statement yourself.

## Tools

| Tool | What it does |
|------|--------------|
| `piqrypt_stamp_event` | Records an event for an `agent_id`. The first event starts the chain, later ones chain automatically. |
| `piqrypt_verify_chain` | Verifies events with the agent's public keys and reports the first failing event. |
| `piqrypt_export_audit` | Exports an agent's events, public keys and a verification summary as a JSON file. |
| `piqrypt_search_events` | Searches stored events, newest first. |

### `piqrypt_stamp_event`

- `agent_id` (string, optional): 1 to 64 characters among letters, digits, `_`, `.`, `-`. One
  hybrid identity is created per `agent_id` on first use, and the same `agent_id` always means the
  same identity and the same chain, whatever the client. Omit it unless the user names an agent:
  the events then go to a default agent of the calling client, named `default-` followed by the
  client name as the client announced it (lowercase, characters outside `a-z 0-9 _ . -` replaced
  by `-`, 32 characters at most; `default-unknown-client` when the client announced no name).
- `payload` (object, required): up to 256 KiB, the `_mcp` key added by the server included.
- `previous_hash` (string, optional): must equal the current chain tip, otherwise the call is
  refused. Leave it out and the server chains for you. When several sessions or clients may write
  to the same agent, always leave it out: a value read earlier can be stale by the time it is used.
- `refs` (array, optional): up to 8 references to events of other agents of this store, each
  `{"agent_id": ..., "event_hash": ...}` with the full event hash (128 lowercase hexadecimal
  characters, as returned by `piqrypt_stamp_event` and `piqrypt_search_events`; no prefix, no
  uppercase). Absent, `null` or `[]` mean no references and the event is the same as without this
  parameter. See [Cross references](#cross-references).
- `compact` (boolean, default false): only `true` switches it on. The answer is then the same
  without the `event` key (the signed event, about 5 KB); the event is still signed, verified and
  stored exactly as before. `agent_id`, `position`, `event_hash` and `previous_hash` are enough to
  chain and to find the event again with `piqrypt_search_events`.

**The reserved key `_mcp`.** The server adds one key, `_mcp`, to the payload of every new event,
before signing: `{"client": {"name": ..., "version": ...}, "session_id": "<prefix>:<id>"}`. The client
name and version are what the client process announced when it connected (`unknown-client` and
`null` if it announced nothing); control characters are removed and the name is cut to 128
characters, the version to 64. **These values are declared by the client process: they are signed,
but not authenticated.** Anyone who can run a client can announce any name. A payload that
contains an `_mcp` key is refused, never merged. Events recorded by earlier versions have no
`_mcp` and verify exactly as before.

**Session id.** One server process is one session. The id is, in this order: `env:<value>` from
`PIQRYPT_SESSION_ID` if it is set; `ext:<value>` from the variable whose *name* is held in
`PIQRYPT_SESSION_ENV`, if that variable is set; otherwise `run:<random id>` made when the server
starts. Values are reduced to `a-z 0-9 _ . -` and 64 characters. The value of the variable named by
`PIQRYPT_SESSION_ENV` is written into every signed event: never name a variable that holds a
secret.

Returns `agent_id`, `event_hash`, `previous_hash`, `position` (1 for the first event),
`algorithm` (`AISS-2.1 Ed25519 + ML-DSA-65`), `key_protection` (`none` or `encrypted`),
`key_source` (`env`, `os-keystore` or `none`), a `key_warning` text whenever `key_protection` is
`none`, and the signed `event`. Stamping is
serialized by a cross-process lock, so several clients can write to the same agent safely.

#### Cross references

`refs` links an event to events of other agents, for example when a decision of one agent rests on
a result recorded by another. Every reference is checked **before anything is written**: the
referenced agent must exist in this store, its chain must contain an event with exactly that
hash, a reference to the agent being stamped (including the default agent when `agent_id` is
omitted) is refused because `previous_hash` already links it, and so is a duplicate. Two
different events of the same agent are allowed. An error names the failing item, for example
`refs[2]: ...`, and a refused call leaves no trace: no new agent, no keystore entry, no event.
Only public data of the referenced agents is read; no key is opened.

The references are recorded in the signed `_mcp` key, after `client` and `session_id`, as
`"refs": [{"agent_id": <cryptographic id>, "label": <agent_id as used here>, "event_hash": ...,
"position": <1-based position in the referenced chain>}]`. They count toward the 256 KiB limit.

**What a reference proves, and what it does not.** It proves that, when the event was stamped, the
referenced event existed in this local store, and it ties the two chains together. It does not
authenticate the client or the model, and when all the keys are held on one machine by one user it
is a consistency check, not an independent witness.

To find the events that reference a given event, use `piqrypt_search_events` with `contains` set
to its `event_hash` (the references are inside the signed payload). Verifying a chain checks that
chain only: `piqrypt_verify_chain` does not follow references and reads nothing of the agents they
point to, so a valid chain says nothing about whether its references still resolve.

### `piqrypt_verify_chain`

- `events` (array, optional): events to verify.
- `agent_id` (string, optional): verify against that agent's stored identity. With `agent_id`
  and no `events`, the agent's whole stored chain is verified, so nothing has to be pasted
  back. With `events` and no `agent_id`, the identity is looked up from the first event.
  Giving neither is an error.

Returns `valid` and `events_checked`; on failure, `first_failure` gives the index of the first
bad event (counted from 0) and the reason. The agent id is derived from the public keys, and the check refuses
an identity whose keys do not produce that id. An empty list is `valid: false`; a single event
carries a note that it proves no continuity.

### `piqrypt_export_audit`

- `agent_id` (string, required)
- `certified`, `output_format`: reserved. They are accepted so that older calls keep working, and
  they change nothing: the answer always has `certified: false`.

The archive (events, public keys, identity document, verification summary) is always written to
`~/.aiss/exports/<agent>-<UTC timestamp>.json` (file mode 0600 where the platform honours it;
for an `agent_id` that contains a dot, the file name starts with `x-` and a hash instead of the
name) and the answer returns `path`, `events_count` and `chain_verification`. The `archive` itself is
also returned inline only when it is 64 KiB or less. Asking for `certified: true` or `pqz`
returns the JSON archive plus a `note`: certified exports and `.pqz` archives belong to the full
PiQrypt edition.

### `piqrypt_search_events`

- `agent_id`, `event_type` (payload field `event_type` or `type`), `from_timestamp`,
  `to_timestamp` (Unix seconds), `contains` (text in the payload), `limit` (default 100,
  at most 1000). Without `agent_id`, every agent created by this server is searched.
- `session` (string): only events whose `_mcp.session_id` equals this value, exactly, as stored
  (for example `env:my-session-1`, not the raw value that was set).
- `client` (string): only events whose `_mcp.client.name` equals this value, exactly, as stored
  (the cleaned name, not the `default-<slug>` agent label).
- `offset` (integer >= 0, default 0): matching events to skip, after the newest-first sort and
  before `limit`.
- `full` (boolean, default false): results are compact (`position`, `timestamp`, `event_type`,
  `event_hash`, `payload`, no signatures); `full: true` adds the complete signed event of each
  result (about 5 KB each).

The filters combine with AND. An empty string or `null` for `session` or `client` means "not
given"; any other value that is not a string is an error, as is an `offset` that is not an
integer >= 0 (`10.0` is accepted). Events recorded before the `_mcp` key existed never match
`session` or `client`. The `session` and `client` values are self-declared by the client process:
signed, not authenticated.

The answer is capped at 512 KiB: results beyond it are left out and `truncated` is `true`
(`total_matches` still counts every match, after all filters and before `offset` and `limit`).

#### Paging

The answer carries `offset` (the value used) and `next_offset`: the offset of the first event not
returned, or `null` when nothing more matches. It counts the events actually returned, so when the
512 KiB cap cuts a page short, `next_offset` still points at the first event left out. To read
everything, call again with `offset` set to the previous `next_offset` until it is `null`.

If a single result alone is larger than the cap (possible with `full: true`), it is left out of
that page, the answer says so in a `note` (naming its `agent_id` and `position`), `truncated` is
`true`, and `next_offset` moves past it; retry that event without `full`.

Each call is computed from the stored chains at that moment, so events stamped between two calls
shift the later pages by that many positions. To page a stable view, set `to_timestamp` on the first call (for example to the current time, in
Unix seconds) and pass the same value on every following call; an event stamped in that same
second can still shift a later page by one.

## Keys: read this once

Keys and events live under `~/.aiss/agents/<agent>/` (for an `agent_id` that contains a dot, the
folder name is `x-` followed by a hash).

**A new agent gets encrypted keys.** The keys are encrypted at rest with scrypt and AES-256-GCM.
The secret that opens them comes, in this order, from:

1. `PIQRYPT_KEY_PASSPHRASE`, if it is set (8 characters or more). This is the weakest choice: the
   secret is written in your client configuration.
2. The keystore of this machine (Windows Credential Manager, macOS Keychain, or the Secret Service
   on Linux), through the Python package `keyring`, which the server installs in its dedicated
   environment. The server generates a random secret and keeps it there; you never see it.
3. Neither: the agent is **not created** and the tool returns an error naming the ways out. Set
   `PIQRYPT_KEY_PASSPHRASE`, make a keystore available, or set
   `PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS=1` to accept unencrypted keys. That last option is unsafe:
   anyone who can read the key folder can sign as the agent.

This protects the key files against a stolen disk, a leaked backup or a copied folder. It does not
protect against another program running under the same operating-system account, which can ask the
keystore for the secret as the server does. The design uses standard primitives (scrypt and AES-256-GCM). No
conformity with any standard or certification is claimed.

After upgrading from 1.7.0, run `piqrypt-mcp-server --setup` once (or `npx -y @piqrypt/mcp-server --setup`)
so that `keyring` is installed in the dedicated environment; until then, a new agent is refused
unless `PIQRYPT_KEY_PASSPHRASE` is set. At release time the keystore access was tested on Windows
only; macOS and Linux rely on the `keyring` package and were not tested.

Every stamp answer says `"key_protection"` (`encrypted` or `none`) and `"key_source"` (`env`,
`os-keystore` or `none`), and carries a `key_warning` when the keys are unencrypted.

**Agents that already exist are never changed implicitly.** An agent created by an earlier version
with unencrypted keys keeps working and keeps its warning. To encrypt it, run once:

```
piqrypt-mcp-server --protect <agent_id>
```

(or `npx -y @piqrypt/mcp-server --protect <agent_id>` if you start the server with npx). The
command encrypts the keys in place, checks that they open, then deletes the unencrypted file. The
events and the chain are not touched. If it is interrupted, run it again. It cannot securely erase
the old file: on an SSD or a journaled filesystem copies of it may remain on the disk, so for
high-stakes use create a new `agent_id` instead. With `PIQRYPT_KEY_PASSPHRASE` set, the command uses
it (8 characters or more); otherwise it uses the keystore.

**The keys of a keystore-protected agent are tied to this machine's keystore.** Copying the folder
elsewhere does not copy the secret. Version 1.7.0 and earlier cannot open such an agent, unless
`PIQRYPT_KEY_PASSPHRASE` is set to the stored secret. If you go back to an earlier version, that is
the way back, and `--backup-secret` (below) prints that secret.

Two commands, **for a terminal only** (they are not MCP tools, and they refuse to run unless
standard input and output are both interactive terminals), deal with that secret:

- `piqrypt-mcp-server --backup-secret <agent_id>` (or the `npx -y @piqrypt/mcp-server` form), on
  the machine that holds the keystore entry. You type the `agent_id` to confirm, and the secret is
  printed once. Store it in a password manager: anyone who has it and a copy of the agent folder can
  sign as the agent. It is never written to a file or a log.
- `piqrypt-mcp-server --restore-secret <agent_id>`, on a machine where the agent folder was copied
  (or after the keystore entry was lost). The secret is typed at a hidden prompt, never taken from
  the command line or the environment. The command first checks that it opens the agent's keys, and
  only then stores it in this machine's keystore. If anything fails, the agent is left as it was.

**Do not delete keystore entries by hand without a copy of the secret.** On Windows, Credential Manager lists the secrets as `<folder>:<number>@piqrypt-mcp-server`, where `<folder>` is the name of the agent's folder under `~/.aiss/agents` (the `agent_id` itself, except for an `agent_id` that contains a dot), plus one entry named only `piqrypt-mcp-server`: it holds the secret stored most recently, and it looks like a leftover but is not. If you delete an entry, that agent can no longer sign (its chain can still be verified) until you run `--restore-secret` with the copy made by `--backup-secret`. Without that copy, create a new `agent_id`.

To use the environment secret instead of the keystore, set `PIQRYPT_KEY_PASSPHRASE` **before the
agent is created**, in the `env` block of the client configuration:

```json
{
  "mcpServers": {
    "piqrypt": {
      "command": "npx",
      "args": ["-y", "@piqrypt/mcp-server@latest"],
      "env": { "PIQRYPT_KEY_PASSPHRASE": "a long phrase only you know" }
    }
  }
}
```

It does not protect against someone who can read your client configuration, where the passphrase
is written. The passphrase does not apply to an agent created with another source: use
`--protect` or a new `agent_id`. It is read from the environment only, never
from tool arguments. (The full PiQrypt command line uses a different variable,
`PIQRYPT_PASSPHRASE`; the two are not interchangeable.)

## Environment variables

| Variable | Purpose |
|----------|---------|
| `PIQRYPT_KEY_PASSPHRASE` | Secret that encrypts new agent keys on disk, taking precedence over the keystore (see above). Read from the environment only. |
| `PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS` | Set to `1` to let a new agent be created with **unencrypted** keys when neither the passphrase nor a keystore is available. Unsafe; ignored when either is available. |
| `PIQRYPT_PYTHON` | Python interpreter to use. Used only if it already has `aiss-standard` 2.1.0 or later with a working post-quantum backend; otherwise the dedicated environment is used. |
| `PIQRYPT_SESSION_ID` | Session id signed into every event (`env:<value>`). Optional; without it the session is one server process. |
| `PIQRYPT_SESSION_ENV` | Name of another environment variable whose value is the session id (`ext:<value>`). That value is signed into every event: never name a variable that holds a secret. |
| `PIQRYPT_MCP_HOME` | Folder of the dedicated Python environment. Default: `~/.piqrypt-mcp` (the environment is `venv` inside it). |

## First run

If `PIQRYPT_PYTHON` does not point to a ready interpreter, the first tool call creates
`~/.piqrypt-mcp/venv` and runs `pip install "aiss-standard[post-quantum-native]>=2.1.0,<3"` in it,
then `keyring` (access to the OS keystore). Progress is written to stderr, the step is capped at 5
minutes, and if it fails the tool error shows the exact commands to run by hand. `--setup` does the
same and exits.

## Free edition and the full PiQrypt

Included here: hybrid Ed25519 + ML-DSA-65 signing, hash chaining, local keys, verification,
search, JSON export, the open standard, the instruction profiles.

Not included: certified exports, `.pqz` archives, third-party timestamps (RFC 3161), and the
Vigil and TrustGate products for supervising fleets of agents. Those belong to the full
[PiQrypt](https://piqrypt.com) edition.

This is a standalone MCP server that your assistant calls to record its own decisions. It is not the
MCP bridge of the PiQrypt Python library (`pip install piqrypt[mcp]`), which records the tool calls
made by a Python MCP client. With the default private environment, the two are independent and do
not share a store.

## Security

**What this server does**

- Runs on your machine.
- Makes no network call while it signs, verifies, exports or searches. Its only network use is the
  one-time installation of the Python environment (first use, or `--setup`). Fetching the package
  itself with `npx` is separate.
- Uses no shell: Python is started with an argument array, the request goes in as JSON on stdin and
  the answer comes back as JSON on stdout.
- Never reads a key in the Node process: signing happens in the Python process.
- Validates `agent_id` strictly, because it becomes a folder name.
- Logs no payload, key or passphrase.
- Encrypts new agent keys at rest (see [Keys](#keys-read-this-once)).
- Builds report pages under a strict policy (see [Report](#report-see-your-log-as-a-page)).

**What it does not do**

- It does not protect against another program running under the same operating-system account, which
  can ask the keystore for the secret as the server does.
- It does not authenticate the client name, version or session: the client process declares them.
- It gives no independent timestamp.
- It does not prove that the recorded actions happened.
- It makes no claim of conformity with any standard or regulation.

**Versions 1.4.0 to 1.5.8 passed tool arguments to a shell** (command injection). Upgrade to 1.5.9
or later; use the current version. The published advisory is
[GHSA-jmmc-j99h-wg9h](https://github.com/PiQrypt/piqrypt-mcp-server/security/advisories/GHSA-jmmc-j99h-wg9h).

The MCP SDK that this server depends on also brings HTTP server code, which this stdio server does
not use.

**Dependencies.** The package has two direct dependencies: the MCP SDK (`@modelcontextprotocol/sdk`)
and `zod`. The production tree has 95 packages, most of them brought by the SDK. On 14 December 2026,
`npm audit --omit=dev` found no known vulnerability in it. To check again, run that command in a clone
of this repository.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Troubleshooting

- **The tools do not appear in the client:** quit the client completely (also from the system tray
  or the menu bar) and open it again. Check that `node --version` prints a version number, then run
  `npx -y @piqrypt/mcp-server@latest --setup` in a terminal and read the messages. If your settings
  file already listed other servers, check its commas and braces: a missing one is a common cause.
- **First call is slow or fails:** run `npx -y @piqrypt/mcp-server@latest --setup` and read the
  messages. It prints the commands to run by hand if the automatic step cannot work.
- **The client takes a minute to show the tools, or reports a certificate error:** see the
  global install in the Windows section above.
- **An old behaviour after an update:** your client is running a cached copy. Use `@latest`.
- **No Python found:** install Python 3.9 or later, or set `PIQRYPT_PYTHON`.
- **"wrong passphrase" or "keys are encrypted":** the agent was created with
  `PIQRYPT_KEY_PASSPHRASE`; give the same value.
- **"no usable keystore" when creating an agent:** no OS keystore is reachable (typical on a
  headless Linux server or in a container). Set `PIQRYPT_KEY_PASSPHRASE`, install and unlock a
  Secret Service provider, or, knowing the risk, set `PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS=1`.
- **"protected by the keystore of the machine where they were created":** the secret is not in
  this machine's keystore (another machine, another account, or the entry was deleted).

## Feedback

If this server is useful to you, a star on the [GitHub repository](https://github.com/PiQrypt/piqrypt-mcp-server) helps other people find it. Questions and bug reports are welcome as [issues](https://github.com/PiQrypt/piqrypt-mcp-server/issues). For a security problem, read [SECURITY.md](SECURITY.md) and do not open a public issue.

## License

MIT, see [LICENSE](LICENSE). Engine: [aiss-standard](https://github.com/PiQrypt/aiss-standard), MIT.

Created, designed and maintained by Frédéric Destrez (PiQrypt). Written with the help of an AI coding assistant, under his direction. Every release is tested and reviewed by a human before publication.
