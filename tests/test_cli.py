"""CLI: argument validation, generic errors, escaped output, clipboard safety,
and the interactive shell with its idle timeout."""
import os
import types
import unittest
from unittest import mock

try:
    from helpers import FAST, PW, VaultTestCase, pw, secret_of
except ImportError:
    from tests.helpers import FAST, PW, VaultTestCase, pw, secret_of

from pwmanager import cli, users


class CliTestCase(VaultTestCase):
    def setUp(self):
        super().setUp()
        s = self.make()
        s.add_entry("Site", "bob", "site-secret-1", notes="first note")
        s.lock()


class ArgumentValidation(CliTestCase):
    def test_bad_arguments_exit_2_without_echoing_the_value(self):
        cases = [
            (["add", "bad\nname"], "invalid name"),
            (["add", "n", "--url", "javascript:alert(1)"], "invalid url"),
            (["add", "n", "--tags", "bad tag"], "invalid tags"),
            (["add", "n", "--username", "x" * 200], "invalid username"),
            (["add", "n", "--length", "7"], "invalid length"),
            (["gen", "--length", "abc"], "whole number"),
            (["gen", "--length", "999"], "invalid length"),
            (["edit", "Site", "--url", "ftp://x"], "invalid url"),
            (["edit", "Site", "--password", "--generate"], "not allowed"),
            (["--idle-timeout", "1", "list"], "idle timeout"),
            (["frobnicate"], "invalid choice"),
            ([], "required"),
        ]
        for argv, expected in cases:
            code, out, err = self.run_cli(argv)
            self.assertEqual(code, 2, msg=argv)
            self.assertIn(expected, err, msg=argv)
            self.assertEqual(out, "")

    def test_help_exits_cleanly(self):
        code, out, _ = self.run_cli(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("usage", out.lower())

    def test_hostile_vault_path_arguments(self):
        for bad in ("bad\x00path", "bad\npath", "\x1b[31m"):
            code, out, err = cli_run(["--vault", bad, "list"])
            self.assertEqual(code, 1)
            self.assertIn("invalid vault path", err)

    def test_log_path_problem_does_not_stop_the_command(self):
        code, out, err = cli_run(["--vault", self.path, "--log", "bad\npath", "gen"])
        self.assertEqual(code, 0)


def cli_run(argv):
    import contextlib
    import io

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class GenericErrors(CliTestCase):
    def test_missing_vault_does_not_prompt_and_suggests_init(self):
        os.remove(self.path)
        code, out, err = self.run_cli(["list"], [])  # no secrets queued: a prompt would crash the test
        self.assertEqual(code, 1)
        self.assertIn("init", err)

    def test_unknown_entry(self):
        code, out, err = self.run_cli(["get", "Nope"], [PW])
        self.assertEqual((code, out), (1, ""))
        self.assertIn("no such entry", err)

    def test_init_refuses_to_overwrite(self):
        code, out, err = self.run_cli(["init"], [PW, PW])
        self.assertEqual(code, 1)
        self.assertIn("already exists", err)

    def test_weak_master_password_on_init(self):
        os.remove(self.path)
        code, out, err = self.run_cli(["init"], ["short", "short", "short", "short", "short", "short"])
        self.assertEqual(code, 1)
        self.assertIn("at least 12 characters", err)
        self.assertFalse(os.path.exists(self.path))

    def test_duplicate_entry_message(self):
        code, out, err = self.run_cli(["add", "site"], [PW, "pw"])
        self.assertEqual(code, 1)
        self.assertIn("already exists", err)

    def test_keyboard_interrupt_exit_code(self):
        with mock.patch("pwmanager.cli.dispatch", side_effect=KeyboardInterrupt):
            code, _, _ = self.run_cli(["list"], [PW])
        self.assertEqual(code, 130)

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_insecure_vault_permissions(self):
        os.chmod(self.path, 0o644)
        code, out, err = self.run_cli(["list"], [PW])
        self.assertEqual(code, 1)
        self.assertIn("not private", err)
        self.assertEqual(out, "")

    def test_end_of_input_is_a_clean_error(self):
        with mock.patch("pwmanager.cli.read_secret", side_effect=EOFError):
            code, _, err = cli_run(["--vault", self.path, "--log", self.log, "list"])
        self.assertEqual(code, 1)
        self.assertIn("input ended", err)


class Commands(CliTestCase):
    def test_edit_fields_and_password_prompt(self):
        code, out, err = self.run_cli(["edit", "Site", "--username", "alice", "--notes", "changed",
                                       "--tags", "work,Dev", "--password"], [PW, "prompted-new-pass"])
        self.assertEqual(code, 0, err)
        s = self.unlock()
        e = s.get_entry("Site")
        self.assertEqual((e["username"], e["notes"], e["tags"]), ("alice", "changed", ["work", "dev"]))
        self.assertEqual(secret_of(s, "Site"), "prompted-new-pass")

    def test_edit_generate_replaces_the_password_and_prints_nothing_secret(self):
        code, out, err = self.run_cli(["edit", "Site", "--generate", "--length", "30"], [PW])
        self.assertEqual(code, 0, err)
        new = secret_of(self.unlock(), "Site")
        self.assertEqual(len(new), 30)
        self.assertNotIn(new, out + err)

    def test_edit_can_clear_optional_fields(self):
        self.run_cli(["edit", "Site", "--notes", ""], [PW])
        self.assertEqual(self.unlock().get_entry("Site")["notes"], "")

    def test_edit_with_nothing_to_change(self):
        code, _, err = self.run_cli(["edit", "Site"], [PW])
        self.assertEqual(code, 1)
        self.assertIn("nothing to change", err)

    def test_rename_collision(self):
        self.run_cli(["add", "Other"], [PW, "pw"])
        code, _, err = self.run_cli(["edit", "Site", "--name", "other"], [PW])
        self.assertEqual(code, 1)
        self.assertIn("already exists", err)

    def test_rm_confirmation(self):
        with mock.patch("builtins.input", return_value="n"):
            code, out, _ = self.run_cli(["rm", "Site"], [PW])
        self.assertIn("Cancelled", out)
        self.assertEqual(len(self.unlock().list_entries()), 1)
        with mock.patch("builtins.input", return_value="y"):
            self.run_cli(["rm", "Site"], [PW])
        self.assertEqual(self.unlock().list_entries(), [])

    def test_gen_prints_a_password_and_creates_no_log(self):
        code, out, _ = self.run_cli(["gen", "--length", "12"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip()), 12)
        self.assertFalse(os.path.exists(self.log))

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_audit_log_is_created_private(self):
        self.run_cli(["list"], [PW])
        self.assertEqual(os.stat(self.log).st_mode & 0o777, 0o600)

    def test_hardening_runs_on_every_invocation(self):
        with mock.patch("pwmanager.secure.harden_process") as harden:
            self.run_cli(["list"], [PW])
        harden.assert_called_once()


class EscapedOutput(CliTestCase):
    def test_hostile_stored_values_cannot_inject_terminal_sequences(self):
        s = self.unlock()
        e = s._entries[0]
        e["name"] = "evil\x1b[31m\u202egnp.exe"
        e["username"] = "u\x1b]0;pwned\x07"
        e["notes"] = "line\n\x1b[2J cleared"
        e["url"] = "https://x\u2028.test"
        s._save()
        entry_id = e["id"]
        s.lock()
        for argv in (["list"], ["get", entry_id]):
            code, out, err = self.run_cli(argv, [PW])
            self.assertEqual(code, 0, err)
            for bad in ("\x1b", "\u202e", "\x07", "\u2028"):
                self.assertNotIn(bad, out)
            self.assertIn("\\x1b", out)


class ClipboardSafety(CliTestCase):
    def test_secret_goes_to_stdin_only_with_a_fixed_argv_and_no_shell(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return types.SimpleNamespace(stdout=b"site-secret-1" if cmd == ["fakepaste"] else b"")

        with mock.patch("pwmanager.cli._clipboard_cmds", return_value=(["fakecopy"], ["fakepaste"])), \
                mock.patch("pwmanager.cli.subprocess.run", side_effect=fake_run), \
                mock.patch("pwmanager.cli.time.sleep"):
            code, out, err = self.run_cli(["get", "Site", "--copy"], [PW])
        self.assertEqual(code, 0, err)
        self.assertEqual([c[0] for c in calls], [["fakecopy"], ["fakepaste"], ["fakecopy"]])
        self.assertEqual(calls[0][1]["input"], b"site-secret-1")
        self.assertEqual(calls[2][1]["input"], b"")  # cleared because it was still ours
        for cmd, kwargs in calls:
            self.assertIsInstance(cmd, list)
            self.assertFalse(kwargs.get("shell"))
            self.assertNotIn("site-secret-1", " ".join(cmd))
        self.assertNotIn("site-secret-1", out + err)
        text = self.read_log()
        self.assertIn('"event": "password_copied"', text)
        self.assertIn('"event": "clipboard_cleared"', text)

    def test_clipboard_is_not_cleared_if_the_user_copied_something_else(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            return types.SimpleNamespace(stdout=b"something the user copied meanwhile")

        with mock.patch("pwmanager.cli._clipboard_cmds", return_value=(["fakecopy"], ["fakepaste"])), \
                mock.patch("pwmanager.cli.subprocess.run", side_effect=fake_run), \
                mock.patch("pwmanager.cli.time.sleep"):
            self.run_cli(["get", "Site", "--copy"], [PW])
        self.assertEqual(calls, [["fakecopy"], ["fakepaste"]])

    def test_the_vault_is_locked_before_the_clipboard_timer_starts(self):
        live, states = [], []
        real_unlock = users.Unlocker.unlock

        def tracking(self, *a, **k):
            s = real_unlock(self, *a, **k)
            live.append(s)
            return s

        def fake_copy(secret, entry_id=""):
            states.append([s.locked for s in live])  # state at the moment the 20 s wait would begin
            return True

        with mock.patch.object(users.Unlocker, "unlock", tracking), \
                mock.patch("pwmanager.cli.copy_with_autoclear", side_effect=fake_copy):
            code, _, err = self.run_cli(["get", "Site", "--copy"], [PW])
        self.assertEqual(code, 0, err)
        self.assertEqual(states, [[True]])

    def test_missing_clipboard_tool_is_reported_cleanly(self):
        with mock.patch("pwmanager.cli._clipboard_cmds", return_value=None):
            code, out, err = self.run_cli(["get", "Site", "--copy"], [PW])
        self.assertEqual(code, 1)
        self.assertIn("no clipboard tool", err)
        self.assertNotIn("site-secret-1", out + err)

    def test_clipboard_failure_is_reported_cleanly(self):
        import subprocess

        with mock.patch("pwmanager.cli._clipboard_cmds", return_value=(["c"], ["p"])), \
                mock.patch("pwmanager.cli.subprocess.run",
                           side_effect=subprocess.CalledProcessError(1, ["c"])):
            code, out, err = self.run_cli(["get", "Site", "--copy"], [PW])
        self.assertEqual(code, 1)
        self.assertIn("could not access the clipboard", err)


class Shell(CliTestCase):
    def test_a_normal_session(self):
        lines = ["add Other --username bob --tags work\n", "list\n", "get Other\n",
                 "edit Other --notes 'two words'\n", "help\n", "frobnicate\n",
                 "get Nope\n", "add 'unterminated\n", "x" * 5000 + "\n", "\n", "quit\n"]
        code, out, err = self.run_cli(["shell"], [PW, "shell-entry-pass-9"], lines=lines)
        self.assertEqual(code, 0, err)
        self.assertIn("Saved 'Other'", out)
        self.assertIn("********", out)
        self.assertIn("Updated.", out)
        self.assertIn("commands:", out)
        self.assertIn("invalid choice", err)       # unknown command, shell keeps running
        self.assertIn("no such entry", err)        # command error, shell keeps running
        self.assertIn("unbalanced quotes", err)
        self.assertIn("line too long", err)
        self.assertNotIn("shell-entry-pass-9", out + err)
        s = self.unlock()
        self.assertEqual(s.get_entry("Other")["notes"], "two words")
        self.assertEqual(secret_of(s, "Other"), "shell-entry-pass-9")

    def test_idle_timeout_locks_and_exits(self):
        code, out, err = self.run_cli(["shell"], [PW], lines=[cli.TIMEOUT])
        self.assertEqual(code, 0)
        self.assertIn("Idle timeout", err)
        text = self.read_log()
        self.assertIn('"event": "shell_idle_timeout"', text)
        self.assertIn('"reason": "idle"', text)

    def test_idle_timeout_value_is_passed_to_the_wait(self):
        seen = []

        def fake_read_line(prompt, timeout):
            seen.append(timeout)
            return "quit\n"

        with mock.patch("pwmanager.cli.read_line", side_effect=fake_read_line), \
                mock.patch("pwmanager.cli.read_secret", side_effect=lambda p: pw()):
            cli_run(["--vault", self.path, "--log", self.log, "--idle-timeout", "45", "shell"])
        self.assertEqual(seen, [45])

    def test_end_of_input_leaves_cleanly(self):
        code, _, _ = self.run_cli(["shell"], [PW], lines=[None])
        self.assertEqual(code, 0)

    def test_commands_that_only_exist_outside_the_shell_are_refused(self):
        code, _, err = self.run_cli(["shell"], [PW], lines=["init\n", "shell\n", "--vault x\n", "quit\n"])
        self.assertEqual(code, 0)
        self.assertGreaterEqual(err.count("error:"), 3)

    def test_validation_errors_do_not_end_the_session(self):
        lines = ['add "bad\x1bname"\n', "add ok --url ftp://x\n", "list\n", "quit\n"]
        code, out, err = self.run_cli(["shell"], [PW], lines=lines)
        self.assertEqual(code, 0)
        self.assertIn("invalid name", err)
        self.assertIn("invalid url", err)
        self.assertIn("Site", out)

    def test_delete_inside_the_shell(self):
        code, out, _ = self.run_cli(["shell"], [PW], lines=["rm Site -y\n", "list\n", "quit\n"])
        self.assertIn("Deleted.", out)
        self.assertIn("(vault is empty)", out)

    def test_lock_command_ends_the_session(self):
        code, out, _ = self.run_cli(["shell"], [PW], lines=["lock\n"])
        self.assertEqual(code, 0)

    def test_wrong_master_password_never_reaches_the_prompt(self):
        code, out, err = self.run_cli(["shell"], ["bad one 1", "bad one 2", "bad one 3"], lines=[])
        self.assertEqual(code, 1)
        self.assertNotIn("pwmanager shell", out)

    def test_session_locked_by_the_idle_clock_ends_the_loop(self):
        def fake_read_line(prompt, timeout):
            session = holder[0]
            session._last -= 10_000  # pretend the user went away for hours
            return "list\n"

        holder = []
        real_open = cli.open_session

        def capturing(*a, **k):
            s = real_open(*a, **k)
            holder.append(s)
            return s

        with mock.patch("pwmanager.cli.open_session", capturing), \
                mock.patch("pwmanager.cli.read_line", side_effect=fake_read_line), \
                mock.patch("pwmanager.cli.read_secret", side_effect=lambda p: pw()):
            code, out, err = cli_run(["--vault", self.path, "--log", self.log, "shell"])
        self.assertEqual(code, 0)
        self.assertIn("session is locked", err)
        self.assertTrue(holder[0].locked)


class ReadLine(unittest.TestCase):
    def test_returns_none_at_end_of_input_and_the_line_otherwise(self):
        for data, expected in (("", None), ("hello\n", "hello\n")):
            fake = types.SimpleNamespace(isatty=lambda: False, readline=lambda d=data: d)
            with mock.patch("pwmanager.cli.sys.stdin", fake), mock.patch("pwmanager.cli.sys.stdout"):
                self.assertEqual(cli.read_line("> ", 5), expected)

    @unittest.skipIf(os.name == "nt", "select on a terminal is POSIX only")
    def test_times_out_on_a_silent_terminal(self):
        fake = types.SimpleNamespace(isatty=lambda: True, readline=lambda: "never\n")
        with mock.patch("pwmanager.cli.sys.stdin", fake), mock.patch("pwmanager.cli.sys.stdout"), \
                mock.patch("pwmanager.cli.select.select", return_value=([], [], [])):
            self.assertIs(cli.read_line("> ", 5), cli.TIMEOUT)


if __name__ == "__main__":
    unittest.main()
