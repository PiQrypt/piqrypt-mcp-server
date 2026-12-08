#!/usr/bin/env python3
"""
PiQrypt MCP bridge.

The Node server starts this file with an argument array (no shell), writes one JSON
request on stdin, and reads one JSON response on stdout:

    request : {"command": "stamp" | "verify" | "search" | "export", "params": {...}}
    response: the result object, or {"error": "<message>"}

Everything else (library output, warnings, progress) goes to stderr.

Signing uses the open AISS standard (aiss-standard >= 2.1.0): one hybrid AISS-2.1
identity (Ed25519 + ML-DSA-65) per agent_id, stored under ~/.aiss, and a hash chain
appended under a cross-process lock.

Keys: when PIQRYPT_KEY_PASSPHRASE is set while an agent is created, both private keys are
encrypted on disk (scrypt + AES-256-GCM, done by the standard). Otherwise they are stored in
clear in the agent folder (mode 0600 where the platform honours it). The passphrase applies
only to agents created while it is set: an agent created without one keeps its clear keys
even if the variable is set later (no automatic migration). Every stamp answer for such an
agent says "key_protection": "none" and carries a "key_warning" text.

stderr (forwarded by the Node server) carries the engine's warnings and errors, agent folder
paths, one "stamped agent=... position=... hash=..." line per stamp and the key warning. No
payload, key or passphrase is written to it.
"""

import base64
import hashlib
import json
import os
import re
import sys
import time

# ── stdout is reserved for the single JSON response ──────────────────────────
# Library output written to fd 1 (Python level or C level) is sent to stderr.
_REAL_STDOUT_FD = os.dup(1)
os.dup2(2, 1)

# The engine's INFO and HINT lines ("[AISS] ...") are noise here, and its "Event signed" line
# shows a prefix of the event nonce, not of the event hash. The engine reads this level when
# it is imported, so it is set before any engine import. WARNING and ERROR lines still pass.
# A value already set in the environment is respected.
os.environ.setdefault("PIQRYPT_LOG_LEVEL", "WARNING")

MAX_PAYLOAD_BYTES = 256 * 1024
MAX_REQUEST_BYTES = 64 * 1024 * 1024
DEFAULT_LIMIT = 100
MAX_LIMIT = 1000
MAX_SEARCH_BYTES = 512 * 1024
MAX_INLINE_ARCHIVE_BYTES = 64 * 1024
ALGORITHM = "AISS-2.1 Ed25519 + ML-DSA-65"
PASSPHRASE_ENV = "PIQRYPT_KEY_PASSPHRASE"

AGENT_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
STORAGE_NAME_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL"} | {"COM%d" % i for i in range(1, 10)} \
    | {"LPT%d" % i for i in range(1, 10)}

MARKER_FILE = "bridge_agent.json"
CLEAR_KEY_FILE = "private_hybrid.key.json"
KEY_WARNING_NO_PASSPHRASE = (
    "This agent's private keys are stored unencrypted. Set PIQRYPT_KEY_PASSPHRASE before "
    "creating agents to encrypt them."
)
KEY_WARNING_CREATED_CLEAR = (
    "This agent was created without a passphrase: its keys stay unencrypted and "
    "PIQRYPT_KEY_PASSPHRASE does not apply to it. Use a new agent_id to get encrypted keys."
)
CERTIFIED_NOTE = (
    "Certified exports and .pqz archives belong to the full PiQrypt edition. "
    "This export is an uncertified JSON archive (certified: false)."
)


class BridgeError(Exception):
    """An error whose message is safe and useful to show to the caller."""


def _log(message):
    sys.stderr.write("[piqrypt-mcp] %s\n" % message)
    sys.stderr.flush()


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _unb64(text, what):
    try:
        return base64.b64decode(text.split(":", 1)[1] if text.startswith("base64:") else text)
    except Exception:
        raise BridgeError("%s is not valid base64" % what)


# ── engine import ────────────────────────────────────────────────────────────

def _load_engine():
    try:
        import aiss  # noqa: F401
        from aiss import agent_registry, statefile
        from aiss.chain import compute_event_hash
        from aiss.crypto import dilithium
        from aiss.exceptions import InvalidChainError
        from aiss.identity import (
            create_agent_identity, derive_agent_id_aiss21, export_identity_aiss21,
            generate_keypair, load_agent_pq_key,
        )
        from aiss.key_store import load_encrypted_key
        from aiss.memory import load_events, store_event
        from aiss.stamp_aiss2 import (
            stamp_event_aiss2_hybrid, stamp_genesis_event_aiss2_hybrid, verify_aiss2_hybrid,
        )
        from aiss.verify import verify_chain
    except ImportError as exc:
        raise BridgeError(
            "the AISS standard is not installed in this Python environment (%s). "
            "Run: npx @piqrypt/mcp-server --setup" % exc
        )
    if dilithium is None or not dilithium.is_available():
        raise BridgeError(
            "no post-quantum (ML-DSA-65) backend is available in this Python environment. "
            "Run: npx @piqrypt/mcp-server --setup"
        )
    return {
        "agent_registry": agent_registry, "statefile": statefile,
        "compute_event_hash": compute_event_hash, "dilithium": dilithium,
        "InvalidChainError": InvalidChainError,
        "create_agent_identity": create_agent_identity,
        "derive_agent_id_aiss21": derive_agent_id_aiss21,
        "export_identity_aiss21": export_identity_aiss21,
        "generate_keypair": generate_keypair, "load_agent_pq_key": load_agent_pq_key,
        "load_encrypted_key": load_encrypted_key,
        "load_events": load_events, "store_event": store_event,
        "stamp_event": stamp_event_aiss2_hybrid,
        "stamp_genesis": stamp_genesis_event_aiss2_hybrid,
        "verify_event": verify_aiss2_hybrid, "verify_chain": verify_chain,
    }


E = {}


def _engine():
    if not E:
        E.update(_load_engine())
    return E


# ── agent_id -> folder ───────────────────────────────────────────────────────

def _validate_agent_id(value):
    if not isinstance(value, str) or not AGENT_ID_RE.fullmatch(value):
        raise BridgeError(
            "invalid agent_id: use 1 to 64 characters among letters, digits, '_', '.' and '-'"
        )
    if set(value) <= {"."} or value.endswith("."):
        raise BridgeError("invalid agent_id: it cannot be made of dots only or end with a dot")
    if value.split(".")[0].upper() in RESERVED_NAMES:
        raise BridgeError("invalid agent_id: reserved name")
    return value


def _storage_name(agent_id):
    """Folder name under ~/.aiss/agents. Injective for the names the standard keeps as is;
    other names (containing a dot) get a hash name, and a marker file catches collisions."""
    if STORAGE_NAME_RE.fullmatch(agent_id) and agent_id.upper() not in RESERVED_NAMES:
        return agent_id
    return "x-" + hashlib.sha256(agent_id.encode("utf-8")).hexdigest()[:48]


def _agent_dir(storage):
    return _engine()["agent_registry"].AGENTS_DIR / storage


def _lock(storage):
    e = _engine()
    return e["statefile"].locked(e["agent_registry"].AGENTS_DIR / ".locks" / storage)


def _check_marker(agent_dir, label):
    marker = agent_dir / MARKER_FILE
    if marker.exists():
        try:
            data = json.loads(marker.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise BridgeError("unreadable agent marker file in the agent folder")
        if data.get("agent_id") != label:
            raise BridgeError(
                "agent_id %r maps to the folder of another agent_id; choose another name" % label
            )


def _write_marker(agent_dir, label):
    _engine()["statefile"].atomic_write_json(
        agent_dir / MARKER_FILE, {"agent_id": label, "format": 1}, mode=0o600)


# ── identity ─────────────────────────────────────────────────────────────────

def _passphrase():
    value = os.environ.get(PASSPHRASE_ENV)
    return value if value else None


def _has_identity(agent_dir):
    return (agent_dir / "identity.json").exists()


def _read_identity(agent_dir):
    try:
        identity = json.loads((agent_dir / "identity.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise BridgeError("the identity file of this agent is unreadable")
    _check_identity_binding(identity)
    return identity


def _check_identity_binding(identity):
    """An agent id is derived from the public keys: never trust one without the other."""
    e = _engine()
    try:
        ed = _unb64(identity["public_key_classical"], "public_key_classical")
        pq = _unb64(identity["public_key_pq"], "public_key_pq")
        derived = e["derive_agent_id_aiss21"](ed, pq)
    except BridgeError:
        raise
    except Exception:
        raise BridgeError("the identity document is malformed")
    if derived != identity.get("agent_id"):
        raise BridgeError("the identity does not match its public keys (agent id mismatch)")
    return ed, pq


def _create_identity(label, storage):
    e = _engine()
    agent_dir = _agent_dir(storage)
    passphrase = _passphrase()
    if passphrase:
        try:
            e["create_agent_identity"](storage, passphrase=passphrase, hybrid=True)
        except ValueError as exc:
            raise BridgeError("cannot create the identity: %s" % exc)
    else:
        priv, pub = e["generate_keypair"]()
        priv_pq, pub_pq = e["dilithium"].generate_keypair()
        agent_id = e["derive_agent_id_aiss21"](pub, pub_pq)
        identity = e["export_identity_aiss21"](agent_id, pub, pub_pq)
        agent_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(str(agent_dir), 0o700)
        except OSError:
            pass
        sf = e["statefile"]
        sf.atomic_write_json(agent_dir / CLEAR_KEY_FILE, {
            "format": "piqrypt-mcp-clear-hybrid-1",
            "ed25519": _b64(bytes(priv)),
            "ml_dsa_65": _b64(bytes(priv_pq)),
        }, mode=0o600)
        sf.atomic_write_json(agent_dir / "identity.json", identity, mode=0o644)
        e["agent_registry"].register_agent(storage, agent_id, tier="free")
    _write_marker(agent_dir, label)
    return _read_identity(agent_dir)


def _load_private_keys(agent_dir, storage):
    """Return (ed25519 private, ML-DSA-65 private, key_protection)."""
    e = _engine()
    encrypted = (agent_dir / "private.key.enc").exists() \
        and (agent_dir / "private_pq.key.enc").exists()
    if encrypted:
        passphrase = _passphrase()
        if not passphrase:
            raise BridgeError(
                "this agent's keys are encrypted: set %s to the passphrase used at creation"
                % PASSPHRASE_ENV
            )
        try:
            priv = e["load_encrypted_key"](agent_dir / "private.key.enc", passphrase)
            priv_pq = e["load_agent_pq_key"](storage, passphrase)
        except Exception as exc:
            if type(exc).__name__ in ("InvalidPassphraseError", "ValueError"):
                raise BridgeError(
                    "wrong passphrase: %s does not open this agent's keys" % PASSPHRASE_ENV
                )
            raise BridgeError("cannot read the encrypted keys (%s)" % type(exc).__name__)
        return bytes(priv), bytes(priv_pq), "encrypted"
    clear = agent_dir / CLEAR_KEY_FILE
    if clear.exists():
        try:
            data = json.loads(clear.read_text(encoding="utf-8"))
            return _unb64(data["ed25519"], "key"), _unb64(data["ml_dsa_65"], "key"), "none"
        except BridgeError:
            raise
        except Exception:
            raise BridgeError("the key file of this agent is unreadable")
    raise BridgeError("no private key found for this agent")


# ── chain helpers ────────────────────────────────────────────────────────────

def _ordered_chain(events):
    """Order events by their hash links; fall back to stored order when links are broken."""
    if len(events) < 2:
        return list(events)
    compute = _engine()["compute_event_hash"]
    try:
        hashes = [compute(ev) for ev in events]
    except Exception:
        return list(events)
    by_hash = {}
    for ev, h in zip(events, hashes):
        by_hash[h] = ev
    if len(by_hash) != len(events):
        return list(events)
    referenced = set(ev.get("previous_hash") for ev in events)
    tips = [h for h in hashes if h not in referenced]
    if len(tips) != 1:
        return list(events)
    chain, current, seen = [], tips[0], set()
    while current in by_hash and current not in seen:
        seen.add(current)
        ev = by_hash[current]
        chain.append(ev)
        current = ev.get("previous_hash")
    if len(chain) != len(events):
        return list(events)
    chain.reverse()
    return chain


def _load_chain(storage, crypto_agent_id):
    events = _engine()["load_events"](agent_name=storage, agent_id=crypto_agent_id)
    return _ordered_chain(events)


def _event_hash(event):
    return _engine()["compute_event_hash"](event)


def _verify_summary(events, identity):
    """Verify a list of events against an identity; never raises."""
    n = len(events)
    if n == 0:
        return {"valid": False, "events_checked": 0,
                "reason": "no events: an empty list proves nothing"}
    try:
        ok = _engine()["verify_chain"](events, identity)
    except Exception as exc:
        index = getattr(exc, "event_index", None)
        return {"valid": False, "events_checked": n,
                "first_failure": {"index": index, "reason": str(exc)}}
    if not ok:
        return {"valid": False, "events_checked": n,
                "first_failure": {"index": None, "reason": "verification refused the chain"}}
    result = {"valid": True, "events_checked": n}
    if n == 1:
        result["note"] = "a single event proves no chain continuity"
    return result


def _find_identity_by_crypto_id(crypto_id):
    agents_dir = _engine()["agent_registry"].AGENTS_DIR
    if not agents_dir.exists():
        return None
    for entry in agents_dir.iterdir():
        if not (entry / MARKER_FILE).exists() or not (entry / "identity.json").exists():
            continue
        try:
            identity = json.loads((entry / "identity.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if identity.get("agent_id") == crypto_id:
            _check_identity_binding(identity)
            return identity
    return None


def _managed_agents():
    """(label, storage) of every agent created through this bridge."""
    agents_dir = _engine()["agent_registry"].AGENTS_DIR
    found = []
    if agents_dir.exists():
        for entry in sorted(agents_dir.iterdir()):
            marker = entry / MARKER_FILE
            if entry.is_dir() and marker.exists():
                try:
                    label = json.loads(marker.read_text(encoding="utf-8")).get("agent_id")
                except (OSError, ValueError):
                    continue
                if isinstance(label, str):
                    found.append((label, entry.name))
    return found


# ── commands ─────────────────────────────────────────────────────────────────

def cmd_stamp(params):
    e = _engine()
    label = _validate_agent_id(params.get("agent_id"))
    payload = params.get("payload")
    if not isinstance(payload, dict):
        raise BridgeError("payload must be a JSON object")
    if len(json.dumps(payload, ensure_ascii=False).encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise BridgeError("payload is larger than %d KiB" % (MAX_PAYLOAD_BYTES // 1024))
    supplied = params.get("previous_hash")
    if supplied in ("", None):
        supplied = None
    elif not isinstance(supplied, str):
        raise BridgeError("previous_hash must be a string")

    storage = _storage_name(label)
    agent_dir = _agent_dir(storage)
    with _lock(storage):
        _check_marker(agent_dir, label)
        if _has_identity(agent_dir):
            identity = _read_identity(agent_dir)
        else:
            identity = _create_identity(label, storage)
        priv, priv_pq, protection = _load_private_keys(agent_dir, storage)
        crypto_id = identity["agent_id"]
        pub, pub_pq = _check_identity_binding(identity)

        chain = _load_chain(storage, crypto_id)
        if not chain:
            if supplied:
                raise BridgeError(
                    "previous_hash given but this agent has no events yet: omit it for the first event"
                )
            event = e["stamp_genesis"](
                priv, priv_pq, pub, crypto_id, payload,
                public_key_pq=pub_pq, tsa_stamp_after=False)
        else:
            tip_hash = _event_hash(chain[-1])
            if supplied and supplied != tip_hash:
                raise BridgeError(
                    "previous_hash does not match the current chain tip; refusing to fork the "
                    "chain (current tip: %s)" % tip_hash
                )
            event = e["stamp_event"](
                priv, priv_pq, crypto_id, payload,
                previous_hash=tip_hash, tsa_stamp_after=False)

        # The engine adds the unsigned placeholder {"status": "pending"}. This edition has no
        # timestamp authority, so it would never resolve: drop it. It is outside the signed
        # document and outside the event hash, so nothing else changes.
        event.pop("trusted_timestamp", None)

        if not e["verify_event"](event, pub, pub_pq):
            raise BridgeError("the new event does not verify with the agent's public keys; not stored")
        e["store_event"](event, agent_name=storage)
        position = len(chain) + 1

    result = {
        "agent_id": label,
        "cryptographic_agent_id": crypto_id,
        "event_hash": _event_hash(event),
        "previous_hash": event.get("previous_hash"),
        "position": position,
        "algorithm": ALGORITHM,
        "key_protection": protection,
    }
    _log("stamped agent=%s position=%d hash=%s" % (label, position, result["event_hash"][:12]))
    if protection == "none":
        warning = KEY_WARNING_CREATED_CLEAR if _passphrase() else KEY_WARNING_NO_PASSPHRASE
        result["key_warning"] = warning
        _log("WARNING: %s" % warning)
    result["event"] = event
    return result


def cmd_verify(params):
    events = params.get("events")
    label = params.get("agent_id")
    if events is None and label is None:
        raise BridgeError("give events, an agent_id, or both: with only an agent_id, the "
                          "agent's whole stored chain is verified")
    if events is not None and (
            not isinstance(events, list) or not all(isinstance(ev, dict) for ev in events)):
        raise BridgeError("events must be an array of event objects")
    if events is None:
        label = _validate_agent_id(label)
        storage = _storage_name(label)
        agent_dir = _agent_dir(storage)
        _check_marker(agent_dir, label)
        if not _has_identity(agent_dir):
            raise BridgeError("no identity stored for this agent_id")
        with _lock(storage):
            identity = _read_identity(agent_dir)
            events = _load_chain(storage, identity["agent_id"])
        result = _verify_summary(events, identity)
        result["cryptographic_agent_id"] = identity["agent_id"]
        result["agent_id"] = label
        result["source"] = "stored chain"
        return result
    if label is not None:
        label = _validate_agent_id(label)
        storage = _storage_name(label)
        agent_dir = _agent_dir(storage)
        _check_marker(agent_dir, label)
        if not _has_identity(agent_dir):
            raise BridgeError("no identity stored for this agent_id")
        identity = _read_identity(agent_dir)
    else:
        if not events:
            return {"valid": False, "events_checked": 0,
                    "reason": "no events: an empty list proves nothing"}
        crypto_id = events[0].get("agent_id")
        identity = _find_identity_by_crypto_id(crypto_id) if isinstance(crypto_id, str) else None
        if identity is None:
            return {"valid": False, "events_checked": len(events),
                    "reason": "no local identity for the agent of the first event; "
                              "pass agent_id to verify against a stored identity"}
    result = _verify_summary(events, identity)
    result["cryptographic_agent_id"] = identity["agent_id"]
    if label is not None:
        result["agent_id"] = label
    return result


def _event_type(event):
    payload = event.get("payload")
    if isinstance(payload, dict):
        return payload.get("event_type") or payload.get("type")
    return None


def cmd_search(params):
    label = params.get("agent_id")
    targets = []
    if label is not None:
        label = _validate_agent_id(label)
        storage = _storage_name(label)
        _check_marker(_agent_dir(storage), label)
        targets = [(label, storage)]
    else:
        targets = _managed_agents()

    event_type = params.get("event_type")
    contains = params.get("contains")
    start = params.get("from_timestamp", params.get("from"))
    end = params.get("to_timestamp", params.get("to"))
    limit = params.get("limit", DEFAULT_LIMIT)
    if not isinstance(limit, (int, float)) or isinstance(limit, bool) or limit < 1:
        limit = DEFAULT_LIMIT
    limit = min(int(limit), MAX_LIMIT)
    needle = contains.lower() if isinstance(contains, str) and contains else None

    matches = []
    for name, storage in targets:
        agent_dir = _agent_dir(storage)
        if not _has_identity(agent_dir):
            continue
        with _lock(storage):
            identity = _read_identity(agent_dir)
            chain = _load_chain(storage, identity["agent_id"])
        for position, event in enumerate(chain, start=1):
            ts = event.get("timestamp", 0)
            if isinstance(start, (int, float)) and ts < start:
                continue
            if isinstance(end, (int, float)) and ts > end:
                continue
            if event_type and _event_type(event) != event_type:
                continue
            if needle is not None:
                text = json.dumps(event.get("payload"), ensure_ascii=False).lower()
                if needle not in text:
                    continue
            matches.append((ts, position, name, event))
    matches.sort(key=lambda m: (m[0], m[1]), reverse=True)

    full = params.get("full") is True
    results = []
    used = 0
    truncated = False
    for ts, position, name, event in matches[:limit]:
        item = {
            "agent_id": name,
            "position": position,
            "timestamp": ts,
            "event_type": _event_type(event),
            "event_hash": _event_hash(event),
            "payload": event.get("payload"),
        }
        if full:
            item["event"] = event
        size = len(json.dumps(item, ensure_ascii=True)) + 2
        if used + size > MAX_SEARCH_BYTES:
            truncated = True
            break
        used += size
        results.append(item)
    return {
        "events": results,
        "count": len(results),
        "total_matches": len(matches),
        "truncated": truncated,
        "full": full,
        "order": "newest first",
    }


def _write_export_file(storage, archive):
    """Write the archive under ~/.aiss/exports; the name comes from the storage name only."""
    exports = _engine()["agent_registry"].AGENTS_DIR.parent / "exports"
    exports.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(exports), 0o700)
    except OSError:
        pass
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    data = json.dumps(archive, indent=2, ensure_ascii=True).encode("ascii")
    for attempt in range(100):
        suffix = "" if attempt == 0 else "-%d" % attempt
        path = exports / ("%s-%s%s.json" % (storage, stamp, suffix))
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        return path
    raise BridgeError("could not create a new export file")


def cmd_export(params):
    label = _validate_agent_id(params.get("agent_id"))
    storage = _storage_name(label)
    agent_dir = _agent_dir(storage)
    _check_marker(agent_dir, label)
    if not _has_identity(agent_dir):
        raise BridgeError("no identity stored for this agent_id")
    with _lock(storage):
        identity = _read_identity(agent_dir)
        chain = _load_chain(storage, identity["agent_id"])
    ed, pq = _check_identity_binding(identity)
    summary = _verify_summary(chain, identity)
    archive = {
        "format": "piqrypt-mcp-audit-export",
        "format_version": 1,
        "agent_id": label,
        "cryptographic_agent_id": identity["agent_id"],
        "algorithm": ALGORITHM,
        "exported_at": int(time.time()),
        "public_keys": {"ed25519": _b64(ed), "ml_dsa_65": _b64(pq)},
        "identity": identity,
        "events": chain,
        "chain_verification": summary,
        "certified": False,
    }
    result = {
        "status": "success",
        "agent_id": label,
        "events_count": len(chain),
        "certified": False,
        "output_format": "json",
        "chain_verification": summary,
    }
    if chain:
        result["path"] = str(_write_export_file(storage, archive))
        if len(json.dumps(archive, ensure_ascii=True)) <= MAX_INLINE_ARCHIVE_BYTES:
            result["archive"] = archive
    else:
        result["archive"] = archive
    if params.get("certified") or params.get("output_format") == "pqz":
        result["note"] = CERTIFIED_NOTE
    return result


COMMANDS = {
    "stamp": cmd_stamp,
    "verify": cmd_verify,
    "search": cmd_search,
    "export": cmd_export,
}


def _respond(obj):
    data = (json.dumps(obj, ensure_ascii=True) + "\n").encode("ascii")
    view = memoryview(data)
    while view:
        written = os.write(_REAL_STDOUT_FD, view)
        view = view[written:]


def main():
    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
        if len(raw) > MAX_REQUEST_BYTES:
            raise BridgeError("request too large")
        try:
            request = json.loads(raw.decode("utf-8"))
        except ValueError:
            raise BridgeError("the request is not valid JSON")
        if not isinstance(request, dict):
            raise BridgeError("the request must be a JSON object")
        command = request.get("command")
        handler = COMMANDS.get(command) if isinstance(command, str) else None
        if handler is None:
            raise BridgeError("unknown command")
        params = request.get("params")
        if not isinstance(params, dict):
            raise BridgeError("params must be a JSON object")
        _engine()
        _respond(handler(params))
    except BridgeError as exc:
        _respond({"error": str(exc)})
    except Exception as exc:  # unexpected: details to stderr, short message to the caller
        import traceback
        traceback.print_exc(file=sys.stderr)
        _respond({"error": "internal error (%s): %s" % (type(exc).__name__, exc)})


if __name__ == "__main__":
    main()
