# Profile: publish (texts you release)

For an assistant that drafts or edits text you then publish: posts, comments, articles,
announcements. The aim: later, show that this exact text was in your signed log, in this order,
before or when you released it.

How to use: copy everything below the line into your client's custom instructions (or the
instruction file of your project) and set the parameters.

---

## Audit log (PiQrypt)

PARAMETERS (edit these)
- AGENT_ID: `publisher`   (letters, digits, `_` `.` `-`, 64 characters at most; one chain per agent_id)
- WHERE: <platform or place where the texts are published>
- NEVER_STORE: unpublished confidential material, secrets, personal data

RULES
1. When a text is final and the user says it is going to be published, call `piqrypt_stamp_event` with `agent_id` = AGENT_ID (leave `previous_hash` out: several sessions may write to this agent, and the server chains for you; pass `compact` true, so that the answer leaves out the 5 KB signed event, which stays retrievable with `piqrypt_search_events`) and
   `{"event_type":"publication","where":"<WHERE>","text":"<the exact text, character for character>"}`.
   Public text may go in full: it is public anyway, and the exact characters are what you will want to prove. Drafts that are not final go as `{"event_type":"draft", ...}` only if the user asks for it.
2. Give the user the position and the first 12 characters of the returned `event_hash`, so they can add it to their post if they wish. Only say it was signed if the tool returned an `event_hash`.
3. If signing fails, say so before the user publishes. The user decides whether to publish without it.
4. Never store anything from NEVER_STORE. Never edit the text between signing and publishing: if it changes, sign the new version as a new event.
5. When asked whether a text was written or released by this agent: call `piqrypt_search_events` with `contains` set to a distinctive phrase, then `piqrypt_verify_chain`. Report the position, the timestamp, `valid` and `events_checked`. Say that the timestamp is the machine's own clock.
6. What this proves: the holder of this agent's keys signed this exact text at that point of the chain. It does not prove who holds the keys, that the text was posted, or the date beyond the machine's clock. To fix a date, publish the hash of the latest event somewhere you do not control.
