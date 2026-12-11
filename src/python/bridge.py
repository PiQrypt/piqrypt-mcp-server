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

Keys: both private keys of a new agent are encrypted on disk (scrypt + AES-256-GCM, done by
the standard). The secret that opens them comes, in this order, from PIQRYPT_KEY_PASSPHRASE
(key_source "env"), else from a random secret kept in the OS keystore through the Python
package keyring (key_source "os-keystore"; its entry name is recorded in the agent marker,
which is written before the secret). When neither is available the agent is not created,
unless PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS=1, which stores the keys in clear in the agent folder
(mode 0600 where the platform honours it; key_source "none"). Existing agents are never
changed implicitly: an agent with clear keys keeps them, and says so in every stamp answer
("key_protection": "none" and a "key_warning" text), until "--protect <agent_id>" encrypts it
in place. An agent created by 1.7.0 with the environment passphrase keeps opening with it.

stderr (forwarded by the Node server) carries the engine's warnings and errors, agent folder
paths, one "stamped agent=... position=... hash=..." line per stamp and the key warning. No
payload, key or passphrase is written to it.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
import unicodedata
import uuid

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
UNSAFE_ENV = "PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS"
KEYSTORE_SERVICE = "piqrypt-mcp-server"
KEYSTORE_TIMEOUT = 10.0  # seconds, for every keystore call (some backends wait for the user)
KEYSTORE_USER_RE = re.compile(r"[A-Za-z0-9_-]{1,64}:[0-9a-f]{32}")
MIN_SECRET_CHARS = 8
SOURCE_ENV, SOURCE_KEYSTORE, SOURCE_NONE = "env", "os-keystore", "none"
KEY_WARNING_NO_PASSPHRASE = (
    "This agent's private keys are stored unencrypted. Run piqrypt-mcp-server --protect "
    "<agent_id> (or npx -y @piqrypt/mcp-server --protect <agent_id> if you start the server "
    "with npx) to encrypt them."
)
KEY_WARNING_CREATED_CLEAR = (
    "This agent was created with PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS set: its keys are stored "
    "unencrypted. Run piqrypt-mcp-server --protect <agent_id> (or npx -y @piqrypt/mcp-server "
    "--protect <agent_id> if you start the server with npx) to encrypt them."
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
        from aiss.crypto import ed25519
        from aiss.exceptions import InvalidChainError
        from aiss.identity import (
            create_agent_identity, derive_agent_id_aiss21, export_identity_aiss21,
            generate_keypair, load_agent_pq_key,
        )
        from aiss.key_store import (
            load_encrypted_key, load_encrypted_pq_key, save_encrypted_key,
            save_encrypted_pq_key,
        )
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
        "load_encrypted_pq_key": load_encrypted_pq_key,
        "save_encrypted_key": save_encrypted_key,
        "save_encrypted_pq_key": save_encrypted_pq_key,
        "ed_sign": ed25519.sign, "ed_verify": ed25519.verify,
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


def _read_marker(agent_dir):
    """The marker as a dict, or None when the agent folder has none."""
    marker = agent_dir / MARKER_FILE
    if not marker.exists():
        return None
    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise BridgeError("unreadable agent marker file in the agent folder")
    if not isinstance(data, dict):
        raise BridgeError("unreadable agent marker file in the agent folder")
    return data


def _write_marker(agent_dir, label, extra=None):
    """Write the marker atomically. 1.7.0 reads only agent_id, so added fields are harmless."""
    data = {"agent_id": label, "format": 1}
    for key, value in (extra or {}).items():
        if value is not None:
            data[key] = value
    _engine()["statefile"].atomic_write_json(agent_dir / MARKER_FILE, data, mode=0o600)


def _set_marker(agent_dir, label, **changes):
    """Change marker fields (a None value removes the field), keeping the others."""
    data = _read_marker(agent_dir) or {"agent_id": label, "format": 1}
    for key, value in changes.items():
        if value is None:
            data.pop(key, None)
        else:
            data[key] = value
    _engine()["statefile"].atomic_write_json(agent_dir / MARKER_FILE, data, mode=0o600)


# ── OS keystore (Python package keyring) ─────────────────────────────────────

class KeystoreUnavailable(Exception):
    """The keystore cannot be used; the message is safe to show (it never holds a secret)."""


def _keystore_run(fn, *args):
    """Run one keystore call in a daemon thread, bounded by KEYSTORE_TIMEOUT. Every failure,
    including a timeout (some backends wait for the user), is reported as unavailable."""
    box = {}

    def work():
        try:
            box["value"] = fn(*args)
        except BaseException as exc:  # noqa: BLE001 - any failure means "unavailable"
            box["error"] = exc

    thread = threading.Thread(target=work, name="keystore", daemon=True)
    thread.start()
    thread.join(KEYSTORE_TIMEOUT)
    if thread.is_alive():
        raise KeystoreUnavailable(
            "the keystore did not answer within %d seconds" % int(KEYSTORE_TIMEOUT))
    error = box.get("error")
    if error is not None:
        if isinstance(error, KeystoreUnavailable):
            raise error
        raise KeystoreUnavailable("the keystore failed (%s)" % type(error).__name__)
    return box.get("value")


def _keyring_module():
    try:
        import keyring
    except ImportError:
        raise KeystoreUnavailable(
            "the Python package keyring is not installed in this environment "
            "(run: piqrypt-mcp-server --setup)")
    backend = keyring.get_keyring()
    module = type(backend).__module__
    if module.startswith("keyring.backends.fail") or module.startswith("keyring.backends.null"):
        raise KeystoreUnavailable("no usable keystore backend on this machine")
    return keyring


def _keystore_probe():
    """Raise KeystoreUnavailable unless a real keystore backend can be used."""
    _keystore_run(_keyring_module)


def _ks_get(user):
    return _keystore_run(lambda: _keyring_module().get_password(KEYSTORE_SERVICE, user))


def _ks_set(user, secret):
    _keystore_run(lambda: _keyring_module().set_password(KEYSTORE_SERVICE, user, secret))


def _ks_delete(user):
    """True when the entry is gone (deleted, or never there). KeystoreUnavailable when unsure."""
    def go():
        kr = _keyring_module()
        try:
            kr.delete_password(KEYSTORE_SERVICE, user)
        except Exception as exc:  # noqa: BLE001
            if type(exc).__name__ != "PasswordDeleteError":
                raise
        return kr.get_password(KEYSTORE_SERVICE, user) is None
    return bool(_keystore_run(go))


def _same_secret(a, b):
    return isinstance(a, str) and isinstance(b, str) \
        and hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _new_keystore_secret(storage):
    """A random secret and a unique entry name: two data homes never share an entry."""
    return secrets.token_urlsafe(32), "%s:%s" % (storage, uuid.uuid4().hex)


def _marker_user(marker, storage):
    user = marker.get("keystore_user") if marker else None
    if not isinstance(user, str) or not KEYSTORE_USER_RE.fullmatch(user) \
            or not user.startswith(storage + ":"):
        raise BridgeError("the agent marker holds an invalid keystore entry name")
    return user


def _check_env_secret(secret):
    """Same minimum as the engine for a hybrid identity: not blank, 8 characters (NFKC)."""
    if not secret.strip():
        raise BridgeError("%s is blank" % PASSPHRASE_ENV)
    if len(unicodedata.normalize("NFKC", secret)) < MIN_SECRET_CHARS:
        raise BridgeError(
            "%s must have at least %d characters" % (PASSPHRASE_ENV, MIN_SECRET_CHARS))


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


def _enc_paths(agent_dir):
    return [agent_dir / "private.key.enc", agent_dir / "private_pq.key.enc"]


def _unlink_quiet(path):
    try:
        os.unlink(str(path))
    except OSError:
        pass


def _has_stored_events(agent_dir):
    """Chains live in <agent>/events/plain/YYYY-MM.json (and events/encrypted/ in the full
    edition). Any entry there counts as stored events: the check errs on the side of keeping."""
    for sub in ("plain", "encrypted"):
        folder = agent_dir / "events" / sub
        try:
            if folder.is_dir() and any(folder.iterdir()):
                return True
        except OSError:
            return True
    return False


def _create_with_engine(label, storage, agent_dir, secret):
    """Encrypted keys under a secret given by the caller (environment, or generated)."""
    try:
        _engine()["create_agent_identity"](storage, passphrase=secret, hybrid=True)
    except ValueError as exc:
        raise BridgeError("cannot create the identity: %s" % exc)


def _create_clear(label, storage, agent_dir):
    """Keys in clear: only with PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS=1 (same files as 1.7.0)."""
    e = _engine()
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
    _write_marker(agent_dir, label, {"key_source": SOURCE_NONE})


def _recover_interrupted_creation(label, storage, agent_dir):
    """An earlier keystore creation of this agent was cut short (marker with a keystore entry
    name, no identity.json). Remove its leftovers, but never an agent that has signed anything:
    with stored events, or when the keystore cannot confirm the removal, change nothing."""
    marker = _read_marker(agent_dir)
    if not marker or marker.get("key_source") != SOURCE_KEYSTORE or "keystore_user" not in marker:
        return
    if _has_identity(agent_dir):
        return  # a complete (or unreadable) identity: the caller opens it or reports it
    if _has_stored_events(agent_dir):
        raise BridgeError(
            "an earlier creation of this agent was interrupted, but events are already stored "
            "for it: nothing was changed. Choose another agent_id, or inspect the agent folder "
            "before deleting anything")
    user = _marker_user(marker, storage)
    try:
        gone = _ks_delete(user)
    except KeystoreUnavailable as exc:
        gone = False
        why = str(exc)
    else:
        why = "the entry is still there"
    if not gone:
        raise BridgeError(
            "an earlier creation of this agent was interrupted and its keystore entry could not "
            "be removed (%s): nothing was changed. Make the keystore available and retry" % why)
    for path in _enc_paths(agent_dir):
        _unlink_quiet(path)
        _unlink_quiet(path.parent / (path.name + ".tmp"))
    _unlink_quiet(agent_dir / MARKER_FILE)
    _log("removed the leftovers of an interrupted creation of agent %s" % label)


def _cleanup_failed_creation(agent_dir, user, remove_keys, created_dir):
    """Undo a failed keystore creation. The marker is the pointer to the entry: it is removed
    only once the entry is confirmed gone."""
    try:
        gone = _ks_delete(user)
    except KeystoreUnavailable:
        gone = False
    if not gone:
        _log("could not remove the keystore entry %s: the agent marker keeps it, and the next "
             "attempt removes it" % user)
        return
    if remove_keys:
        for path in _enc_paths(agent_dir):
            _unlink_quiet(path)
            _unlink_quiet(path.parent / (path.name + ".tmp"))
    _unlink_quiet(agent_dir / MARKER_FILE)
    if created_dir:
        try:
            agent_dir.rmdir()
        except OSError:
            pass


def _create_with_keystore(label, storage, agent_dir):
    """Encrypted keys whose random secret lives in the OS keystore. Returns None when the agent
    is created, or the reason (a safe text) when the keystore proved unusable: nothing is left
    behind then, except the marker's pointer when the entry could not be removed.

    Order: marker (names the entry) -> secret stored and read back -> identity. The marker
    comes first so that no instant exists with a secret that no file points to; the identity
    comes last because its file is written last by the engine, so its presence means complete."""
    e = _engine()
    pre_existing_keys = any(p.exists() for p in _enc_paths(agent_dir))
    created_dir = not agent_dir.exists()
    secret, user = _new_keystore_secret(storage)
    try:
        if _ks_get(user) is not None:
            raise KeystoreUnavailable("the keystore already holds an entry of this name")
    except KeystoreUnavailable as exc:
        _log("keystore not used: %s" % exc)
        return str(exc)
    agent_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(agent_dir), 0o700)
    except OSError:
        pass
    _write_marker(agent_dir, label, {"key_source": SOURCE_KEYSTORE, "keystore_user": user})
    try:
        _ks_set(user, secret)
        if not _same_secret(_ks_get(user), secret):
            raise KeystoreUnavailable("the keystore did not return the secret it was given")
    except KeystoreUnavailable as exc:
        _log("keystore not used: %s" % exc)
        _cleanup_failed_creation(agent_dir, user, False, created_dir)
        return str(exc)
    try:
        _create_with_engine(label, storage, agent_dir, secret)
    except BaseException as exc:
        # The engine ignores errors while removing its own files: when identity.json is still
        # there, the agent is complete and its secret must stay.
        if _has_identity(agent_dir):
            if isinstance(exc, Exception) and not isinstance(exc, BridgeError):
                raise BridgeError(
                    "the identity was written but an error followed (%s); the marker and the "
                    "keystore entry were kept, so stamping again continues with this agent"
                    % type(exc).__name__)
            raise
        _cleanup_failed_creation(agent_dir, user, not pre_existing_keys, created_dir)
        raise
    return None


def _create_identity(label, storage):
    """A new agent never gets clear keys by default. Secret for its keys, in this order:
    a. PIQRYPT_KEY_PASSPHRASE; b. a random secret in the OS keystore; c. refuse (or clear
    keys when PIQRYPT_UNSAFE_ALLOW_CLEAR_KEYS=1)."""
    agent_dir = _agent_dir(storage)
    _recover_interrupted_creation(label, storage, agent_dir)
    env_secret = _passphrase()
    if env_secret:
        _create_with_engine(label, storage, agent_dir, env_secret)
        _write_marker(agent_dir, label, {"key_source": SOURCE_ENV})
        return _read_identity(agent_dir)
    why = ""
    try:
        _keystore_probe()
        reason = _create_with_keystore(label, storage, agent_dir)
        if reason is None:
            return _read_identity(agent_dir)
        why = " (%s)" % reason
    except KeystoreUnavailable as exc:
        why = " (%s)" % exc
    if os.environ.get(UNSAFE_ENV) == "1":
        _create_clear(label, storage, agent_dir)
        return _read_identity(agent_dir)
    raise BridgeError(
        "cannot create keys for this agent: no protection is available%s. Choose one: "
        "set %s to a passphrase of at least %d characters; or make an OS keystore available "
        "(run piqrypt-mcp-server --setup, and unlock the keystore of this account); or set "
        "%s=1 to store the keys unencrypted (unsafe)"
        % (why, PASSPHRASE_ENV, MIN_SECRET_CHARS, UNSAFE_ENV))


def _keystore_lost_message(label, why):
    return (
        "this agent's keys are protected by the keystore of the machine where they were "
        "created, and they cannot be opened here: %s. With a saved copy of the secret, run: "
        "piqrypt-mcp-server --restore-secret %s (or npx -y @piqrypt/mcp-server "
        "--restore-secret %s); on the original machine, --backup-secret %s prints it"
        % (why, label, label, label))


def _resolve_source(agent_dir, marker):
    """Which secret opens this agent's keys: "env", "os-keystore" or "none" (clear keys).

    A marker without key_source is an agent of 1.7.0: encrypted files mean the environment
    passphrase. When the clear file and encrypted files coexist without key_source, a
    --protect was interrupted: the clear file still works and the encrypted ones are ignored."""
    enc = all(p.exists() for p in _enc_paths(agent_dir))
    clear = (agent_dir / CLEAR_KEY_FILE).exists()
    source = marker.get("key_source") if marker else None
    pending = bool(marker and marker.get("keystore_user"))
    if source not in (None, SOURCE_ENV, SOURCE_KEYSTORE, SOURCE_NONE):
        raise BridgeError("the agent marker holds an unknown key_source")
    if clear and source in (None, SOURCE_NONE) and (enc or pending):
        return SOURCE_NONE
    if enc:
        return source if source in (SOURCE_ENV, SOURCE_KEYSTORE) else SOURCE_ENV
    if clear:
        return SOURCE_NONE
    raise BridgeError("no private key found for this agent")


def _load_private_keys_ex(agent_dir, storage, marker=None):
    """Return (ed25519 private, ML-DSA-65 private, key_protection, key_source)."""
    e = _engine()
    if marker is None:
        marker = _read_marker(agent_dir)
    source = _resolve_source(agent_dir, marker)
    if source == SOURCE_NONE:
        clear = agent_dir / CLEAR_KEY_FILE
        try:
            data = json.loads(clear.read_text(encoding="utf-8"))
            return _unb64(data["ed25519"], "key"), _unb64(data["ml_dsa_65"], "key"), \
                "none", SOURCE_NONE
        except BridgeError:
            raise
        except Exception:
            raise BridgeError("the key file of this agent is unreadable")
    label = (marker or {}).get("agent_id", "<agent_id>")
    if source == SOURCE_ENV:
        passphrase = _passphrase()
        if not passphrase:
            raise BridgeError(
                "this agent's keys are encrypted: set %s to the passphrase used at creation"
                % PASSPHRASE_ENV
            )
        wrong = "wrong passphrase: %s does not open this agent's keys" % PASSPHRASE_ENV
    else:
        user = _marker_user(marker, storage)
        try:
            _keystore_probe()
            passphrase = _ks_get(user)
        except KeystoreUnavailable as exc:
            raise BridgeError(_keystore_lost_message(label, "the keystore cannot be used (%s)" % exc))
        if not passphrase:
            raise BridgeError(_keystore_lost_message(label, "its secret is not in the keystore"))
        wrong = _keystore_lost_message(label, "the secret in the keystore does not open the keys")
    try:
        priv = e["load_encrypted_key"](agent_dir / "private.key.enc", passphrase)
        priv_pq = e["load_agent_pq_key"](storage, passphrase)
    except Exception as exc:
        if type(exc).__name__ in ("InvalidPassphraseError", "ValueError"):
            raise BridgeError(wrong)
        raise BridgeError("cannot read the encrypted keys (%s)" % type(exc).__name__)
    return bytes(priv), bytes(priv_pq), "encrypted", source


def _load_private_keys(agent_dir, storage):
    """Return (ed25519 private, ML-DSA-65 private, key_protection)."""
    return _load_private_keys_ex(agent_dir, storage)[:3]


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


# ── client identity and signed metadata ──────────────────────────────────────

UNKNOWN_CLIENT = "unknown-client"
RESERVED_PAYLOAD_KEY = "_mcp"
CLIENT_NAME_MAX = 128
CLIENT_VERSION_MAX = 64
SLUG_MAX = 32
SESSION_ID_RE = re.compile(r"(env|ext|run):[a-z0-9_.-]{1,64}")


def _clean_text(value, limit):
    """Text announced by a client process is untrusted: drop control and format characters,
    trim, and cut it to `limit` characters. Returns "" when nothing is left."""
    if not isinstance(value, str):
        return ""
    kept = "".join(
        ch for ch in value if unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Zl", "Zp"))
    return kept.strip()[:limit].strip()


def _client_slug(name):
    """Lowercase; characters outside [a-z0-9_.-] become "-"; repeated "-" collapse; leading and
    trailing "-" and "." go; at most 32 characters; "unknown-client" when nothing is left."""
    text = re.sub(r"[^a-z0-9_.-]", "-", name.lower())
    text = re.sub(r"-{2,}", "-", text).strip("-.")
    text = text[:SLUG_MAX].strip("-.")
    return text or UNKNOWN_CLIENT


def _client_info(params):
    """(name, version-or-None) as they go into the signed metadata."""
    name = _clean_text(params.get("client_name"), CLIENT_NAME_MAX) or UNKNOWN_CLIENT
    version = _clean_text(params.get("client_version"), CLIENT_VERSION_MAX) or None
    return name, version


def _session_id(params):
    value = params.get("session_id")
    if value is None:
        return "run:none"
    if not isinstance(value, str) or not SESSION_ID_RE.fullmatch(value):
        raise BridgeError("invalid session_id")
    return value


def _add_metadata(payload, client_name, client_version, params, refs=None):
    """A copy of the payload with the reserved _mcp key added last. `refs` are the resolved
    cross references (see _resolve_refs): recorded after client and session_id, only when there
    is at least one."""
    payload = dict(payload)
    meta = {
        "client": {"name": client_name, "version": client_version},
        "session_id": _session_id(params),
    }
    if refs:
        meta["refs"] = list(refs)
    payload[RESERVED_PAYLOAD_KEY] = meta
    return payload


# ── cross references between identities ──────────────────────────────────────

MAX_REFS = 8
EVENT_HASH_RE = re.compile(r"[0-9a-f]{128}")  # compute_event_hash of AISS-2.1: SHA-512, hex


def _ref_error(index, text):
    return BridgeError("refs[%d]: %s" % (index, text))


def _short_key_names(keys):
    return ", ".join(repr(str(k)[:40]) for k in sorted(keys, key=str)[:5])


def _parse_refs(params):
    """The refs parameter as a list of (agent label, event hash). None and [] mean no references.
    Every error names the item by its index and never prints a payload or a key."""
    refs = params.get("refs")
    if refs is None or (isinstance(refs, list) and not refs):
        return []
    if not isinstance(refs, list):
        raise BridgeError("refs must be an array of {agent_id, event_hash} objects")
    if len(refs) > MAX_REFS:
        raise BridgeError("refs has %d items: at most %d are allowed" % (len(refs), MAX_REFS))
    parsed = []
    for index, item in enumerate(refs):
        if not isinstance(item, dict):
            raise _ref_error(index, "must be an object with agent_id and event_hash")
        missing = {"agent_id", "event_hash"} - set(item)
        extra = set(item) - {"agent_id", "event_hash"}
        if missing:
            raise _ref_error(index, "missing key %s" % _short_key_names(missing))
        if extra:
            raise _ref_error(index, "unexpected key %s: only agent_id and event_hash are allowed"
                             % _short_key_names(extra))
        try:
            label = _validate_agent_id(item["agent_id"])
        except BridgeError as exc:
            raise _ref_error(index, str(exc))
        event_hash = item["event_hash"]
        if not isinstance(event_hash, str) or not EVENT_HASH_RE.fullmatch(event_hash):
            raise _ref_error(
                index, "event_hash must be a full event hash: 128 lowercase hexadecimal "
                "characters, as returned by piqrypt_stamp_event and piqrypt_search_events")
        parsed.append((label, event_hash))
    return parsed


def _resolve_refs(parsed, own_label):
    """Check every reference against the local store and return the records for _mcp.refs.

    Nothing is created, locked for the agent being stamped, or written here. The agents are
    visited one at a time, each under its own lock, taken and released before the next one: no
    two agent locks are ever held together. Only public data is read: no key file, no keystore.
    Chains are append-only, so a reference that is valid now stays valid."""
    seen = {}
    for index, (label, event_hash) in enumerate(parsed):
        if label == own_label:
            raise _ref_error(
                index, "it refers to the agent being stamped (%s): previous_hash already links "
                "its own events" % label)
        if (label, event_hash) in seen:
            raise _ref_error(index, "duplicate of refs[%d]" % seen[(label, event_hash)])
        seen[(label, event_hash)] = index
    by_agent = {}
    for index, (label, _hash) in enumerate(parsed):
        by_agent.setdefault(label, []).append(index)
    resolved = [None] * len(parsed)
    for label, indexes in by_agent.items():
        first = indexes[0]
        storage = _storage_name(label)
        agent_dir = _agent_dir(storage)
        try:
            _check_marker(agent_dir, label)
        except BridgeError as exc:
            raise _ref_error(first, str(exc))
        if _read_marker(agent_dir) is None or not _has_identity(agent_dir):
            raise _ref_error(first, "unknown agent %s in this store" % label)
        with _lock(storage):
            identity = _read_identity(agent_dir)
            chain = _load_chain(storage, identity["agent_id"])
            positions = {}
            for position, event in enumerate(chain, start=1):
                positions.setdefault(_event_hash(event), position)
        for index in indexes:
            event_hash = parsed[index][1]
            if event_hash not in positions:
                raise _ref_error(index, "no event with this hash in the chain of agent %s" % label)
            resolved[index] = {
                "agent_id": identity["agent_id"], "label": label,
                "event_hash": event_hash, "position": positions[event_hash],
            }
    return resolved


# ── commands ─────────────────────────────────────────────────────────────────

def cmd_stamp(params):
    e = _engine()
    client_name, client_version = _client_info(params)
    if "agent_id" in params:
        label = _validate_agent_id(params.get("agent_id"))
    else:
        # No agent_id: one default agent per client name. Same client, same identity.
        label = _validate_agent_id("default-" + _client_slug(client_name))
    payload = params.get("payload")
    if not isinstance(payload, dict):
        raise BridgeError("payload must be a JSON object")
    if RESERVED_PAYLOAD_KEY in payload:
        raise BridgeError(
            "the payload key %s is reserved: the server adds it to every event (client name and "
            "version, session id). Remove it from the payload" % RESERVED_PAYLOAD_KEY)
    # Declared by the client process: signed, not authenticated. Added before the size check so
    # that the limit counts it.
    parsed_refs = _parse_refs(params)
    # Every reference is checked before anything is created or written for this agent.
    refs = _resolve_refs(parsed_refs, label) if parsed_refs else None
    payload = _add_metadata(payload, client_name, client_version, params, refs)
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
        marker = _read_marker(agent_dir)
        priv, priv_pq, protection, key_source = _load_private_keys_ex(agent_dir, storage, marker)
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

    compact = params.get("compact") is True
    result = {
        "agent_id": label,
        "cryptographic_agent_id": crypto_id,
        "event_hash": _event_hash(event),
        "previous_hash": event.get("previous_hash"),
        "position": position,
        "algorithm": ALGORITHM,
        "key_protection": protection,
        "key_source": key_source,
    }
    _log("stamped agent=%s position=%d hash=%s" % (label, position, result["event_hash"][:12]))
    if protection == "none":
        created_clear = bool(marker) and marker.get("key_source") == SOURCE_NONE
        warning = KEY_WARNING_CREATED_CLEAR if created_clear else KEY_WARNING_NO_PASSPHRASE
        result["key_warning"] = warning
        _log("WARNING: %s" % warning)
    if not compact:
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


def _mcp_of(event):
    """The _mcp dict of a stored event, or None. Stored chains may hold events written by other
    tools: every level may be absent or of another type, and nothing here raises."""
    payload = event.get("payload") if isinstance(event, dict) else None
    mcp = payload.get("_mcp") if isinstance(payload, dict) else None
    return mcp if isinstance(mcp, dict) else None


def _event_session(event):
    mcp = _mcp_of(event)
    value = mcp.get("session_id") if mcp is not None else None
    return value if isinstance(value, str) else None


def _event_client(event):
    mcp = _mcp_of(event)
    client = mcp.get("client") if mcp is not None else None
    name = client.get("name") if isinstance(client, dict) else None
    return name if isinstance(name, str) else None


def _text_filter(params, key):
    """A string filter: None or "" means "not given"; anything else that is not text is an error
    (ignoring it would silently return unfiltered results)."""
    value = params.get(key)
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise BridgeError("%s must be a string" % key)
    return value


def _offset_param(params):
    value = params.get("offset")
    if value is None:
        return 0
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BridgeError("offset must be an integer >= 0")
    if isinstance(value, float) and not value.is_integer():
        raise BridgeError("offset must be an integer >= 0")
    if value < 0:
        raise BridgeError("offset must be an integer >= 0")
    return int(value)


def cmd_search(params):
    session = _text_filter(params, "session")
    client = _text_filter(params, "client")
    offset = _offset_param(params)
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
            if session is not None and _event_session(event) != session:
                continue
            if client is not None and _event_client(event) != client:
                continue
            if needle is not None:
                text = json.dumps(event.get("payload"), ensure_ascii=False).lower()
                if needle not in text:
                    continue
            matches.append((ts, position, name, event))
    # Newest first. Two events can share a timestamp, and events of two agents can share both
    # timestamp and position: the sort is stable and the agents come in a fixed order
    # (_managed_agents sorts by folder name), so the order is total and the same on every call,
    # which is what makes paging exact.
    matches.sort(key=lambda m: (m[0], m[1]), reverse=True)

    full = params.get("full") is True
    results = []
    used = 0
    truncated = False
    note = None
    for ts, position, name, event in matches[offset:offset + limit]:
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
            if not results:
                # One result alone is larger than the answer limit. It is left out, said so, and
                # the next page starts after it: paging never loops and never skips silently.
                if full:
                    note = (
                        "one result was larger than the answer limit and is not in this answer "
                        "(agent_id %s, position %d): retry without full to read it"
                        % (name, position))
                else:
                    note = (
                        "one result was larger than the answer limit even without full and is "
                        "not in this answer (agent_id %s, position %d): read it with "
                        "piqrypt_export_audit" % (name, position))
            break
        used += size
        results.append(item)
    consumed = len(results) + (1 if note else 0)
    next_offset = offset + consumed
    answer = {
        "events": results,
        "count": len(results),
        "total_matches": len(matches),
        "truncated": truncated,
        "full": full,
        "order": "newest first",
        "offset": offset,
        "next_offset": next_offset if next_offset < len(matches) else None,
    }
    if note:
        answer["note"] = note
    return answer


def cmd_agents(params):
    """Read-only list of the agents created by this server, for the multi-agent report.

    Per agent: label (as stored in its marker, cut to 256 characters), cryptographic id, number of
    events and time of the last one. No key file is opened and the keystore is not used: only
    the marker, the public identity and the stored events are read, one agent at a time, each
    under its own lock. Agents without a readable identity are only counted."""
    found = []
    without_identity = 0
    for label, storage in _managed_agents():
        agent_dir = _agent_dir(storage)
        if not _has_identity(agent_dir):
            without_identity += 1
            continue
        try:
            with _lock(storage):
                identity = _read_identity(agent_dir)
                chain = _load_chain(storage, identity["agent_id"])
        except BridgeError:
            without_identity += 1
            continue
        times = [ev.get("timestamp") for ev in chain
                 if isinstance(ev.get("timestamp"), (int, float)) and not isinstance(ev.get("timestamp"), bool)]
        found.append({
            "agent_id": label[:256],
            "cryptographic_agent_id": identity["agent_id"],
            "events": len(chain),
            "last_timestamp": max(times) if times else None,
        })
    return {"agents": found, "without_identity": without_identity}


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


# ── protect: encrypt an existing clear-key agent in place ───────────────────

def _read_clear_keys(agent_dir):
    try:
        data = json.loads((agent_dir / CLEAR_KEY_FILE).read_text(encoding="utf-8"))
        return _unb64(data["ed25519"], "key"), _unb64(data["ml_dsa_65"], "key")
    except BridgeError:
        raise
    except Exception:
        raise BridgeError("the key file of this agent is unreadable")


def _protect_temp_paths(agent_dir):
    """Temporary names under which the encrypted files are written and checked."""
    return [agent_dir / "private.key.enc.new", agent_dir / "private_pq.key.enc.new"]


def _protect_unlink_temps(agent_dir):
    for path in _protect_temp_paths(agent_dir):
        _unlink_quiet(path)
        _unlink_quiet(path.parent / (path.name + ".tmp"))


def _protect_secret(storage):
    """Secret for --protect, in the same order as for a new agent: the environment passphrase
    (checked against the engine's minimum), else a random secret for the keystore, else refuse.
    Returns (source, secret, keystore user or None)."""
    env_secret = _passphrase()
    if env_secret:
        _check_env_secret(env_secret)
        return SOURCE_ENV, env_secret, None
    try:
        _keystore_probe()
    except KeystoreUnavailable as exc:
        raise BridgeError(
            "cannot protect this agent: no secret is available (%s). Set %s to a passphrase of "
            "at least %d characters, or make an OS keystore available (run "
            "piqrypt-mcp-server --setup, and unlock the keystore of this account)"
            % (exc, PASSPHRASE_ENV, MIN_SECRET_CHARS))
    secret, user = _new_keystore_secret(storage)
    return SOURCE_KEYSTORE, secret, user


def _protect_already(label, storage, agent_dir, marker):
    """The agent already has encrypted keys: report it; finish a half-done --protect by
    removing a leftover clear key file, after checking that the encrypted keys open."""
    source = (marker or {}).get("key_source")
    if source not in (SOURCE_ENV, SOURCE_KEYSTORE):
        source = SOURCE_ENV
    removed = False
    clear_file = agent_dir / CLEAR_KEY_FILE
    if clear_file.exists():
        ed_clear, pq_clear = _read_clear_keys(agent_dir)
        ed, pq, _protection, _src = _load_private_keys_ex(agent_dir, storage, marker)
        if not (hmac.compare_digest(ed, ed_clear) and hmac.compare_digest(pq, pq_clear)):
            raise BridgeError(
                "the encrypted keys do not match the clear key file: nothing was changed")
        _unlink_quiet(clear_file)
        removed = not clear_file.exists()
        if not removed:
            raise BridgeError("the clear key file could not be deleted: %s" % clear_file)
        _log("agent %s: removed a leftover clear key file" % label)
    return {"agent_id": label, "status": "already-protected", "key_source": source,
            "clear_file_removed": removed}


def cmd_protect(params):
    e = _engine()
    label = _validate_agent_id(params.get("agent_id"))
    storage = _storage_name(label)
    agent_dir = _agent_dir(storage)
    with _lock(storage):
        _check_marker(agent_dir, label)
        if not _has_identity(agent_dir):
            raise BridgeError("this agent does not exist here: nothing to protect")
        identity = _read_identity(agent_dir)
        pub, pub_pq = _check_identity_binding(identity)
        marker = _read_marker(agent_dir)
        source_now = (marker or {}).get("key_source")
        clear_file = agent_dir / CLEAR_KEY_FILE
        enc = all(p.exists() for p in _enc_paths(agent_dir))
        if enc and not (clear_file.exists() and source_now in (None, SOURCE_NONE)):
            return _protect_already(label, storage, agent_dir, marker)
        if not clear_file.exists():
            raise BridgeError("no private key found for this agent")

        # Clear keys: they must be readable and sign for the public keys of the identity before
        # anything else is touched (a throwaway message; nothing is stored).
        ed_clear, pq_clear = _read_clear_keys(agent_dir)
        message = b"piqrypt-mcp protect check " + os.urandom(16)
        ok_ed = e["ed_verify"](pub, message, e["ed_sign"](ed_clear, message))
        ok_pq = e["dilithium"].verify(pub_pq, message, e["dilithium"].sign(pq_clear, message))
        if not (ok_ed and ok_pq):
            raise BridgeError(
                "the keys do not match the public keys of this agent: nothing was changed")

        # An earlier --protect may have been cut short: its leftovers are removed first
        # (encrypted files without key_source are ignored by every other command).
        leftover_user = (marker or {}).get("keystore_user")
        if leftover_user:
            user_old = _marker_user(marker, storage)
            try:
                gone = _ks_delete(user_old)
            except KeystoreUnavailable:
                gone = False
            if not gone:
                raise BridgeError(
                    "an earlier --protect of this agent left a keystore entry that cannot be "
                    "removed now: nothing was changed. Make the keystore available and retry")
            _set_marker(agent_dir, label, keystore_user=None)
            marker = _read_marker(agent_dir)
        for path in _enc_paths(agent_dir):
            _unlink_quiet(path)
        _protect_unlink_temps(agent_dir)

        source, secret, user = _protect_secret(storage)
        original_marker = dict(marker) if marker else None
        tmp_ed, tmp_pq = _protect_temp_paths(agent_dir)
        final_ed, final_pq = _enc_paths(agent_dir)
        moved = []
        pointer = False
        try:
            if source == SOURCE_KEYSTORE:
                _set_marker(agent_dir, label, keystore_user=user)  # pointer first
                pointer = True
                _ks_set(user, secret)
                if not _same_secret(_ks_get(user), secret):
                    raise KeystoreUnavailable("the keystore did not return the secret it was given")
            e["save_encrypted_key"](bytearray(ed_clear), secret, tmp_ed)
            e["save_encrypted_pq_key"](bytearray(pq_clear), secret, tmp_pq)
            # The encrypted copies must give back exactly the keys that signed above.
            if not (hmac.compare_digest(bytes(e["load_encrypted_key"](tmp_ed, secret)), ed_clear)
                    and hmac.compare_digest(
                        bytes(e["load_encrypted_pq_key"](tmp_pq, secret)), pq_clear)):
                raise BridgeError("the encrypted copies do not match the keys: nothing was changed")
            os.replace(str(tmp_ed), str(final_ed))
            moved.append(final_ed)
            os.replace(str(tmp_pq), str(final_pq))
            moved.append(final_pq)
            _set_marker(agent_dir, label, key_source=source)
        except BaseException as exc:
            _protect_unlink_temps(agent_dir)
            for path in moved:
                _unlink_quiet(path)
            if pointer:
                try:
                    gone = _ks_delete(user)
                except KeystoreUnavailable:
                    gone = False
                if gone:
                    try:
                        if original_marker is None:
                            _unlink_quiet(agent_dir / MARKER_FILE)
                        else:
                            _engine()["statefile"].atomic_write_json(
                                agent_dir / MARKER_FILE, original_marker, mode=0o600)
                    except Exception:  # noqa: BLE001
                        pass
                else:
                    _log("could not remove the keystore entry %s: the marker keeps it, and the "
                         "next --protect removes it" % user)
            if isinstance(exc, KeystoreUnavailable):
                raise BridgeError(
                    "the keystore could not be used (%s): the agent was not changed" % exc)
            raise

        # The agent is protected now; the clear file is the last thing to go.
        removed = True
        _unlink_quiet(clear_file)
        if clear_file.exists():
            removed = False
            _log("WARNING: the encrypted keys are in place but the clear key file could not be "
                 "deleted: %s" % clear_file)
    _log("agent %s: keys encrypted, secret source %s" % (label, source))
    return {"agent_id": label, "status": "protected", "key_source": source,
            "clear_file_removed": removed}


# ── backup and restore of the keystore secret (terminal commands only) ─────
# Neither command is reachable from an MCP tool: the tool handlers in index.ts call only
# stamp, verify, export and search. The terminal layer (src/secret.ts) refuses to run
# without an interactive terminal; this module never writes a secret anywhere but the answer
# of backup_secret and the keystore.

def _secret_command_agent(label, storage, agent_dir):
    """Common checks; returns (marker, source) of an existing agent."""
    _check_marker(agent_dir, label)
    if not _has_identity(agent_dir):
        raise BridgeError("this agent does not exist here")
    _check_identity_binding(_read_identity(agent_dir))
    marker = _read_marker(agent_dir)
    return marker, _resolve_source(agent_dir, marker)


def _not_keystore_text(source):
    if source == SOURCE_ENV:
        return ("this agent's keys are encrypted with the secret in the environment variable %s: "
                "there is no keystore secret" % PASSPHRASE_ENV)
    return ("this agent's keys are not encrypted (or --protect did not finish), so there is "
            "nothing to back up or restore: run --protect first")


def cmd_backup_secret(params):
    label = _validate_agent_id(params.get("agent_id"))
    if params.get("confirm") != label:
        raise BridgeError("the agent_id typed to confirm does not match: nothing was printed")
    storage = _storage_name(label)
    agent_dir = _agent_dir(storage)
    with _lock(storage):
        marker, source = _secret_command_agent(label, storage, agent_dir)
        if source == SOURCE_ENV:
            return {"agent_id": label, "status": "env"}
        if source == SOURCE_NONE:
            return {"agent_id": label, "status": "none"}
        # The keys must open with the stored secret: a copy of a wrong secret is worthless.
        _load_private_keys_ex(agent_dir, storage, marker)
        try:
            secret = _ks_get(_marker_user(marker, storage))
        except KeystoreUnavailable as exc:
            raise BridgeError("the keystore cannot be used (%s)" % exc)
    return {"agent_id": label, "status": "ok", "secret": secret}


def _opens_keys(agent_dir, storage, secret):
    e = _engine()
    try:
        e["load_encrypted_key"](agent_dir / "private.key.enc", secret)
        e["load_agent_pq_key"](storage, secret)
    except Exception as exc:  # noqa: BLE001
        if type(exc).__name__ in ("InvalidPassphraseError", "ValueError"):
            return False
        raise BridgeError("cannot read the encrypted keys (%s)" % type(exc).__name__)
    return True


def cmd_restore_secret(params):
    label = _validate_agent_id(params.get("agent_id"))
    secret = params.get("secret")
    if not isinstance(secret, str) or not secret:
        raise BridgeError("no secret was given")
    storage = _storage_name(label)
    agent_dir = _agent_dir(storage)
    with _lock(storage):
        marker, source = _secret_command_agent(label, storage, agent_dir)
        if source != SOURCE_KEYSTORE:
            raise BridgeError(_not_keystore_text(source))
        # 1. The secret must open the keys before anything else happens.
        if not _opens_keys(agent_dir, storage, secret):
            raise BridgeError("this secret does not open the keys of this agent: nothing was changed")
        # 2. The keystore must be usable; a secret that is already stored needs no work.
        try:
            _keystore_probe()
            try:
                old_user = _marker_user(marker, storage)
            except BridgeError:
                old_user = None
            if old_user and _same_secret(_ks_get(old_user), secret):
                return {"agent_id": label, "status": "already-restored", "key_source": source,
                        "old_entry_removed": False}
        except KeystoreUnavailable as exc:
            raise BridgeError("the keystore cannot be used (%s): the agent was not changed" % exc)
        # 3. Pointer first: a new unique entry name in the marker, then the secret, read back.
        user = "%s:%s" % (storage, uuid.uuid4().hex)
        original_marker = dict(marker)
        pointer = False
        try:
            _set_marker(agent_dir, label, keystore_user=user)
            pointer = True
            _ks_set(user, secret)
            if not _same_secret(_ks_get(user), secret):
                raise KeystoreUnavailable("the keystore did not return the secret it was given")
            _load_private_keys_ex(agent_dir, storage)  # the agent opens through the new entry
        except BaseException as exc:
            if pointer:
                try:
                    gone = _ks_delete(user)
                except KeystoreUnavailable:
                    gone = False
                if gone:
                    try:
                        _engine()["statefile"].atomic_write_json(
                            agent_dir / MARKER_FILE, original_marker, mode=0o600)
                    except Exception:  # noqa: BLE001
                        pass
                else:
                    _log("could not remove the keystore entry %s: the marker keeps it" % user)
            if isinstance(exc, KeystoreUnavailable):
                raise BridgeError(
                    "the keystore could not be used (%s): the agent was not changed" % exc)
            if isinstance(exc, BridgeError):
                raise BridgeError("the restored secret did not open the agent: the agent was "
                                  "not changed")
            raise
        # 4. The old, unreachable entry is replaced: removed when it is there to remove.
        removed = False
        if old_user and old_user != user:
            try:
                removed = _ks_delete(old_user)
            except KeystoreUnavailable:
                _log("the old keystore entry could not be removed; it is no longer used")
    _log("agent %s: keystore secret restored" % label)
    return {"agent_id": label, "status": "restored", "key_source": source,
            "old_entry_removed": removed}


COMMANDS = {
    "stamp": cmd_stamp,
    "backup_secret": cmd_backup_secret,
    "restore_secret": cmd_restore_secret,
    "protect": cmd_protect,
    "agents": cmd_agents,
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
