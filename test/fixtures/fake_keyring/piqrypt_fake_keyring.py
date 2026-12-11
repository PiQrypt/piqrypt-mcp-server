"""A file-backed fake OS keystore for the tests. It is selected through the keyring package's own
configuration file (keyringrc.cfg), so the server code under test contains no test hook.

State: the JSON file named by FAKE_KEYSTORE_FILE, {service: {user: secret}}. All values in it are
test values. Behaviour, from FAKE_KEYSTORE_MODE:
  ok (default)   normal
  fail-get / fail-set / fail-delete   that call raises
  hang           every call sleeps (a backend waiting for the user)
  drop-set       set_password succeeds but stores nothing (the read-back finds nothing)
  mismatch       set_password stores a different value than it was given
  mismatch-nodelete   like mismatch, and delete_password raises (a store that cannot clean up)
"""

import json
import os
import time

from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError


class FakeKeyring(KeyringBackend):
    priority = 5

    def _mode(self):
        return os.environ.get("FAKE_KEYSTORE_MODE", "ok")

    def _load(self):
        try:
            with open(os.environ["FAKE_KEYSTORE_FILE"], "r", encoding="utf-8") as handle:
                return json.load(handle)
        except FileNotFoundError:
            return {}

    def _save(self, data):
        with open(os.environ["FAKE_KEYSTORE_FILE"], "w", encoding="utf-8") as handle:
            json.dump(data, handle)

    def _gate(self, operation):
        mode = self._mode()
        if mode == "hang":
            time.sleep(3600)
        if mode == "fail-" + operation or (mode == "mismatch-nodelete" and operation == "delete"):
            raise RuntimeError("fake keystore failure on " + operation)

    def get_password(self, service, username):
        self._gate("get")
        return self._load().get(service, {}).get(username)

    def set_password(self, service, username, password):
        self._gate("set")
        mode = self._mode()
        if mode == "drop-set":
            return
        data = self._load()
        wrong = mode in ("mismatch", "mismatch-nodelete")
        data.setdefault(service, {})[username] = password + "x" if wrong else password
        self._save(data)

    def delete_password(self, service, username):
        self._gate("delete")
        data = self._load()
        if username not in data.get(service, {}):
            raise PasswordDeleteError("not found")
        del data[service][username]
        self._save(data)
