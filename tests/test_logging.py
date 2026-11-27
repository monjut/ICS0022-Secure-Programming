"""Structured logging: events are recorded, and no secret can reach the log."""
import contextlib
import io
import json
import logging
import os
import unittest
from unittest import mock

try:
    from helpers import FAST, PW, VaultTestCase, pw
except ImportError:
    from tests.helpers import FAST, PW, VaultTestCase, pw

from pwmanager import audit, users
from pwmanager.secure import SecretBytes


class AuditLogMechanics(VaultTestCase):
    def setUp(self):
        super().setUp()
        audit.configure(self.log)

    def lines(self):
        return [json.loads(line) for line in self.read_log().splitlines()]

    def test_each_event_is_one_json_line_with_timestamp_level_and_name(self):
        audit.log_event("vault_created")
        audit.log_event("access_denied", "warning", action="read", reason="locked")
        rows = self.lines()
        self.assertEqual([r["event"] for r in rows], ["vault_created", "access_denied"])
        self.assertEqual(rows[1]["level"], "WARNING")
        self.assertRegex(rows[0]["ts"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}\+00:00$")
        self.assertEqual((rows[1]["action"], rows[1]["reason"]), ("read", "locked"))

    def test_unknown_events_are_a_programming_error(self):
        with self.assertRaises(ValueError):
            audit.log_event("made_up_event")

    def test_unknown_fields_are_dropped(self):
        audit.log_event("entry_added", password="hunter2", name="MyBank", entry_id="abc123")
        text = self.read_log()
        self.assertNotIn("hunter2", text)
        self.assertNotIn("MyBank", text)
        self.assertIn("abc123", text)

    def test_unsafe_values_are_redacted_and_cannot_inject_lines(self):
        audit.log_event("command_failed", error_type="bad value\nwith newline",
                        reason="x" * 100, entry_id=object())
        audit.log_event("command_failed", error_type='x"},{"event":"forged')
        rows = self.lines()  # still exactly one record per call
        self.assertEqual(len(rows), 2)
        for row in rows:
            for key in ("error_type", "reason", "entry_id"):
                if key in row:
                    self.assertEqual(row[key], "[redacted]")
        self.assertEqual({r["event"] for r in rows}, {"command_failed"})

    def test_ints_and_bools_pass_through(self):
        audit.log_event("unlock_backoff", attempt=3, delay_s=4, count=True)
        row = self.lines()[0]
        self.assertEqual((row["attempt"], row["delay_s"], row["count"]), (3, 4, True))

    def test_logging_never_raises(self):
        with mock.patch.object(audit._logger, "log", side_effect=OSError("disk full")):
            audit.log_event("session_locked")  # must not raise

    def test_nothing_is_printed_or_propagated(self):
        root_records = []

        class Catcher(logging.Handler):
            def emit(self, record):
                root_records.append(record)

        catcher = Catcher()
        logging.getLogger().addHandler(catcher)
        self.addCleanup(logging.getLogger().removeHandler, catcher)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            audit.log_event("vault_created")
        self.assertEqual((out.getvalue(), err.getvalue(), root_records), ("", "", []))

    def test_unconfigured_logger_is_silent(self):
        audit.close()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            audit.log_event("vault_created")
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_log_file_and_directory_are_private(self):
        audit.log_event("vault_created")
        self.assertEqual(os.stat(self.log).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.dirname(self.log)).st_mode & 0o777, 0o700)

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_existing_loose_log_is_tightened_and_rotated_files_stay_private(self):
        audit.close()
        os.chmod(self.log, 0o666)
        audit.configure(self.log, max_bytes=300, backups=2)
        self.assertEqual(os.stat(self.log).st_mode & 0o777, 0o600)
        for i in range(30):
            audit.log_event("unlock_backoff", attempt=i, delay_s=i)
        audit.close()
        rotated = [f for f in os.listdir(os.path.dirname(self.log)) if f != os.path.basename(self.log)]
        self.assertTrue(rotated, "expected the log to rotate")
        for name in rotated + [os.path.basename(self.log)]:
            self.assertEqual(os.stat(os.path.join(os.path.dirname(self.log), name)).st_mode & 0o777, 0o600)


class NoSecretReachesTheLog(VaultTestCase):
    S = {
        "master": "Sentinel-Master-Pass-123", "new_master": "Sentinel-New-Master-456",
        "entry_pw": "SentinelEntryPw!987", "entry_pw2": "SentinelEntryPw2!654",
        "name": "SentinelSiteName", "user": "sentinel_user_name",
        "url": "https://sentinel.example.com/path", "notes": "sentinel note text", "tag": "sentineltag",
    }
    WRONG = ["wrong-master-sentinel", "weak-sent"]

    def assert_clean(self, text, *, also=()):
        for value in list(self.S.values()) + self.WRONG + list(also):
            self.assertNotIn(value, text, msg=f"{value!r} leaked")
        self.assertNotIn(self._tmp.name, text)  # no filesystem paths either

    def test_full_lifecycle_through_the_api(self):
        audit.configure(self.log)
        S = self.S
        s = users.create_vault(self.path, bytearray(S["master"].encode()), kdf=FAST)
        s.add_entry(S["name"], S["user"], S["entry_pw"], url=S["url"], notes=S["notes"], tags=[S["tag"]])
        s.get_entry(S["name"])["password"].wipe()
        s.update_entry(S["name"], password=S["entry_pw2"], notes=S["notes"] + " more")
        with self.assertRaises(users.UnlockError):
            users.unlock(self.path, bytearray(self.WRONG[0].encode()))
        s._entries.append({"id": "f" * 16, "name": S["name"] + "X", "username": S["user"], "url": "",
                           "notes": S["notes"], "tags": [], "created": "c", "modified": "m",
                           "owner": "0" * 16, "password": SecretBytes(S["entry_pw"].encode())})
        with self.assertRaises(users.AccessDenied):
            s.get_entry("f" * 16)
        s.change_password(bytearray(S["master"].encode()), bytearray(S["new_master"].encode()))
        with self.assertRaises(users.WeakPasswordError):
            s.change_password(bytearray(S["new_master"].encode()), bytearray(self.WRONG[1].encode()))
        s.delete_entry(S["name"])
        s.lock()
        with self.assertRaises(users.SessionLocked):
            s.list_entries()
        with self.assertRaises(users.WeakPasswordError):
            users.create_vault(self.path + "2", bytearray(self.WRONG[1].encode()), kdf=FAST)

        text = self.read_log()
        self.assert_clean(text)
        events = {json.loads(line)["event"] for line in text.splitlines()}
        self.assertTrue({"vault_created", "entry_added", "entry_read", "entry_updated", "unlock_failure",
                         "access_denied", "master_password_changed", "master_password_change_failed",
                         "entry_deleted", "session_locked", "vault_create_failed"} <= events, events)

    def test_full_lifecycle_through_the_cli(self):
        S = self.S
        M, N = S["master"], S["new_master"]
        runs = [
            (["init"], [M, M]),
            (["add", S["name"], "--username", S["user"], "--url", S["url"], "--notes", S["notes"],
              "--tags", S["tag"]], [M, S["entry_pw"]]),
            (["list"], [M]),
            (["get", S["name"]], [M]),
            (["list"], [self.WRONG[0]] * 3),
            (["edit", S["name"], "--password"], [M, S["entry_pw2"]]),
            (["passwd"], [M, M, N, N]),
            (["rm", S["name"], "-y"], [N]),
        ]
        streams = []
        for argv, secrets in runs:
            code, out, err = self.run_cli(argv, secrets)
            streams.append(out + err)
        code, shown, _ = self.run_cli(["get", S["name"], "--show"], [N])  # entry is gone: nothing to show
        streams.append(shown)
        for text in streams:  # no command ever echoes a master password or a masked entry password
            for secret in (M, N, S["entry_pw"], S["entry_pw2"], self.WRONG[0]):
                self.assertNotIn(secret, text)
        self.assert_clean(self.read_log())

    def test_get_show_prints_to_the_terminal_but_never_to_the_log(self):
        M = self.S["master"]
        self.run_cli(["init"], [M, M])
        self.run_cli(["add", "Site"], [M, self.S["entry_pw"]])
        code, out, err = self.run_cli(["get", "Site", "--show"], [M])
        self.assertIn(self.S["entry_pw"], out)  # explicitly requested
        text = self.read_log()
        self.assertNotIn(self.S["entry_pw"], text)
        self.assertIn('"event": "password_revealed"', text)

    def test_unexpected_exception_text_is_neither_printed_nor_logged(self):
        self.run_cli(["init"], [PW, PW])
        with mock.patch("pwmanager.users.unlock", side_effect=RuntimeError("TOPSECRET-in-message")):
            code, out, err = self.run_cli(["list"], [PW])
        self.assertEqual(code, 1)
        text = self.read_log()
        for stream in (out, err, text):
            self.assertNotIn("TOPSECRET", stream)
        self.assertNotIn("Traceback", err)
        self.assertIn("operation failed", err)
        self.assertIn('"error_type": "RuntimeError"', text)

    def test_os_error_text_is_neither_printed_nor_logged(self):
        self.run_cli(["init"], [PW, PW])
        with mock.patch("pwmanager.storage.write_vault", side_effect=OSError("disk full at /secret/place")):
            code, out, err = self.run_cli(["add", "X"], [PW, "pw-for-x"])
        self.assertEqual(code, 1)
        self.assertIn("could not read or write", err)
        for stream in (out, err, self.read_log()):
            self.assertNotIn("/secret/place", stream)


if __name__ == "__main__":
    unittest.main()
