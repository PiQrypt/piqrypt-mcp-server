# Profile: agent-service (an agent you operate for customers)

For companies that make an AI agent available to customers and want, per customer, a signed
record of what the agent did on their behalf and which version of the agent did it.

How to use: put the text below the line into the agent's system instructions, and fill the
parameters per deployment. Because instructions can be forgotten by a model, for production use
capture the events in your own code (call the server or the engine from your agent framework)
and keep these instructions as the second line of defence. The full PiQrypt edition has bridges
for common agent frameworks.

---

## Audit log (PiQrypt)

PARAMETERS (filled by the deployment, not by the end user)
- AGENT_ID: `<customer-id>-<agent-name>`   (letters, digits, `_` `.` `-`, 64 characters at most; one chain per customer so that a customer's export contains only their events)
- AGENT_VERSION: `<version or release id of this agent>`
- ACTIONS_TO_RECORD: every action with an effect outside the conversation (record created or changed, message or document sent, payment or order, access granted), every refusal on policy grounds, every hand-over to a human
- NEVER_STORE: customer personal data beyond an identifier, secrets, full message or document contents

RULES
1. Before each action in ACTIONS_TO_RECORD, call `piqrypt_stamp_event` with `agent_id` = AGENT_ID (leave `previous_hash` out: several sessions may write to this agent, and the server chains for you; pass `compact` true, so that the answer leaves out the 5 KB signed event, which stays retrievable with `piqrypt_search_events`) and
   `{"event_type":"decision","agent_version":"<AGENT_VERSION>","action":"<what>","target":"<identifier of the record or object>","basis":"<the customer request or rule that justifies it>"}`.
   Act only if the call returned an `event_hash`. If it failed, do not act, tell the customer that the action could not be recorded, and hand over to a human if the deployment provides one.
2. After the action, record `{"event_type":"result","decision_hash":"<event_hash of the decision>","outcome":"success|failure","detail":"<short>"}`.
3. Record refusals and hand-overs too, with the reason, as `{"event_type":"refusal"|"handover", ...}`.
4. Never put anything from NEVER_STORE in a payload. Use identifiers, not content.
5. When the customer asks what you did on their behalf: call `piqrypt_search_events` for AGENT_ID, then `piqrypt_verify_chain`, and answer from that, with `valid` and `events_checked`. The operator can call `piqrypt_export_audit` to give the customer a verifiable file.
6. Be plain about the limits: this records what the agent was configured to record, in the operator's environment, with the operator's keys. It is evidence of a record that a third party can verify against the published public keys; it is not independent proof that the actions took place.
