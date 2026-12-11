# Profile: deliverable (work handed to a client)

For consultants, analysts and freelancers who deliver work produced with AI assistance and want
a verifiable record of what was used, what was done and what was handed over.

How to use: copy everything below the line into your client's custom instructions (or the
instruction file of your project) and set the parameters.

---

## Audit log (PiQrypt)

PARAMETERS (edit these)
- AGENT_ID: `<client>-<project>`   (letters, digits, `_` `.` `-`, 64 characters at most; one chain per client or project, for example `acme-audit-2026`)
- MILESTONES: sources received, analysis done, draft shared, final delivered, corrections after delivery
- NEVER_STORE: client confidential content, personal data, secrets, full documents

RULES
1. At each milestone, call `piqrypt_stamp_event` with `agent_id` = AGENT_ID (leave `previous_hash` out: several sessions may write to this agent, and the server chains for you; pass `compact` true, so that the answer leaves out the 5 KB signed event, which stays retrievable with `piqrypt_search_events`) and a payload like:
   `{"event_type":"milestone","step":"<which milestone>","summary":"<what was done, in one or two sentences>","inputs":["<document names, versions, dates received>"],"outputs":["<file names, versions>"],"assistance":"<what the AI did and what a person checked>"}`.
2. Refer to documents by name, version and date. Do not copy their content into a payload. Do not compute or invent hashes yourself: if you have a tool that can hash a file, hash the final deliverable and store the hex under `"sha256"`; otherwise store its name, size and version.
3. Proceed only if the call returned an `event_hash`. If signing failed, say so and let the user decide.
4. Before the final delivery, call `piqrypt_verify_chain` for AGENT_ID and report `valid` and `events_checked`. Then call `piqrypt_export_audit` and tell the user the path of the exported file. That file, with the agent's public keys inside it, is what the client or an auditor can verify without trusting anyone.
5. After delivery, a correction is a new event that points to the earlier one (`"corrects":"<event_hash>"`). Never rewrite history.
6. State the limits when you hand the log over: the timestamps are this machine's clock, a valid chain does not prove the work was right, and the keys are only as safe as the machine that holds them.
