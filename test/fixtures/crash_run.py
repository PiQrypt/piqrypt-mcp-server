"""Run one bridge command with a fault injected at a named point (tests only).

    python -I -X utf8 crash_run.py <bridge.py> <point>[,<point>...]  < request.json

The request is the usual bridge request (JSON on stdin). The bridge module is loaded from the
given path and patched here, so the code under test carries no test hook. A "crash" point ends
the process abruptly with exit status 137 (no cleanup runs, like a kill or a power cut); a
"raise" point raises an ordinary exception at that step.

Points:
  ks_set_before / ks_set_after         crash just before / after the keystore stores a secret
  legacy_events                        stamp like 1.7.0: no _mcp metadata (events of an older agent)
  ks_set_raise_after                   raise just after the keystore stored a secret
  ks_delete_before / ks_delete_after   crash just before / after the keystore deletes an entry
  engine_before                        raise before the engine creates the identity
  engine_after                         raise after the identity is complete (identity.json there)
  engine_crash_after                   crash after the identity is complete
  engine_crash_between_keys            crash after the first encrypted key file, before the second
  replace_1 / replace_2                crash before the 1st / 2nd move of an encrypted file
                                       into place (protect)
  marker_key_source                    crash before the marker gets its key_source (protect)
  clear_unlink                         crash before the clear key file is deleted (protect)
  timeout=<seconds>                    shorten the keystore timeout
"""

import importlib.util
import os
import sys

bridge_path = sys.argv[1]
points = [p for p in (sys.argv[2] if len(sys.argv) > 2 else "").split(",") if p]

spec = importlib.util.spec_from_file_location("bridge", bridge_path)
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)


def die():
    sys.stderr.flush()
    os._exit(137)


def wrap(owner, name, before=None, after=None):
    original = getattr(owner, name)

    def patched(*args, **kwargs):
        if before:
            before(*args, **kwargs)
        result = original(*args, **kwargs)
        if after:
            after(*args, **kwargs)
        return result

    setattr(owner, name, patched)


class Boom(RuntimeError):
    pass


def raise_boom(*_a, **_k):
    raise Boom("injected failure")


for point in points:
    if point == "ks_set_before":
        wrap(b, "_ks_set", before=lambda *a, **k: die())
    elif point == "ks_set_after":
        wrap(b, "_ks_set", after=lambda *a, **k: die())
    elif point == "legacy_events":
        b._add_metadata = lambda payload, name, version, params, refs=None: dict(payload)
    elif point == "ks_set_raise_after":
        wrap(b, "_ks_set", after=raise_boom)
    elif point == "ks_delete_before":
        wrap(b, "_ks_delete", before=lambda *a, **k: die())
    elif point == "ks_delete_after":
        wrap(b, "_ks_delete", after=lambda *a, **k: die())
    elif point == "engine_before":
        wrap(b, "_create_with_engine", before=raise_boom)
    elif point == "engine_after":
        wrap(b, "_create_with_engine", after=raise_boom)
    elif point == "engine_crash_after":
        wrap(b, "_create_with_engine", after=lambda *a, **k: die())
    elif point == "engine_crash_between_keys":
        import aiss.key_store as ks
        wrap(ks, "save_encrypted_pq_key", before=lambda *a, **k: die())
    elif point in ("replace_1", "replace_2"):
        wanted = 1 if point == "replace_1" else 2
        seen = {"n": 0}
        real_replace = os.replace

        def replace(src, dst, _wanted=wanted, _seen=seen, _real=real_replace):
            if str(src).endswith(".new"):
                _seen["n"] += 1
                if _seen["n"] == _wanted:
                    die()
            return _real(src, dst)

        os.replace = replace
    elif point == "marker_key_source":
        original_set_marker = b._set_marker

        def set_marker(agent_dir, label, _orig=original_set_marker, **changes):
            if changes.get("key_source"):
                die()
            return _orig(agent_dir, label, **changes)

        b._set_marker = set_marker
    elif point == "clear_unlink":
        original_unlink = b._unlink_quiet

        def unlink_quiet(path, _orig=original_unlink):
            if os.path.basename(str(path)) == b.CLEAR_KEY_FILE:
                die()
            return _orig(path)

        b._unlink_quiet = unlink_quiet
    elif point.startswith("timeout="):
        b.KEYSTORE_TIMEOUT = float(point.split("=", 1)[1])
    else:
        sys.stderr.write("unknown fault point: %s\n" % point)
        sys.exit(2)

b.main()
