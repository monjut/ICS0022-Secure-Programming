"""Interface component: a thin shell.

Parses commands, prompts for secrets without echo, prints results and handles
the clipboard. No crypto and no direct file I/O of the vault. Everything stored
is escaped before printing, every failure is reported with a generic message
(details go to the audit log as an exception *type* only), and nothing is ever
passed to a shell.
"""
from __future__ import annotations

import argparse
import hmac
import os
import select
import shlex
import shutil
import subprocess
import sys
import time

from . import audit, crypto, secure, storage, users, validation

CLIPBOARD_CLEAR_S = 20
UNLOCK_ATTEMPTS = 3
DEFAULT_DIR = os.path.join("~", ".pwmanager")
DEFAULT_VAULT = os.path.join(DEFAULT_DIR, "vault.pwm")
DEFAULT_LOG = os.path.join(DEFAULT_DIR, "pwmanager.log")
MAX_SHELL_LINE = 4096
TIMEOUT = object()  # sentinel: the idle timeout expired while waiting for input

SHELL_HELP = """commands:
  list                         list entries (no passwords)
  get NAME [--show] [--copy]   show an entry; password hidden unless --show
  add NAME [--username U] [--url URL] [--notes N] [--tags a,b]
  edit NAME [--name NEW] [--username U] [--url URL] [--notes N] [--tags a,b]
            [--password | --generate]
  rm NAME [-y]                 delete an entry
  passwd                       change the master password
  gen [--length N]             print a random password
  lock | quit                  lock the vault and leave the shell
Secrets are always prompted for, never typed as arguments."""


def read_secret(prompt: str) -> bytearray:
    """Indirection so tests (and a future GUI) can supply secrets."""
    return secure.read_secret(prompt)


# ---- argument parsing --------------------------------------------------------
class UsageError(Exception):
    pass


class _ParserExit(Exception):
    def __init__(self, status: int):
        super().__init__(status)
        self.status = status


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError(message)

    def exit(self, status=0, message=None):
        if message:
            sys.stderr.write(message)
        raise _ParserExit(status)


def _arg(validator):
    def convert(text):
        try:
            return validator(text)
        except validation.ValidationError as exc:
            raise argparse.ArgumentTypeError(str(exc)) from None
    return convert


def _whole_number(text):
    try:
        return int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a whole number") from None


def _length(text):
    return _arg(validation.validate_length)(_whole_number(text))


def _idle(text):
    n = _whole_number(text)
    if not 5 <= n <= 3600:
        raise argparse.ArgumentTypeError("idle timeout must be between 5 and 3600 seconds")
    return n


_tags = _arg(lambda text: validation.validate_tags([t for t in text.split(",") if t.strip()]))


def build_parser(for_shell: bool = False) -> argparse.ArgumentParser:
    p = _Parser(prog="pwm" if for_shell else "pwmanager", description="Local offline password manager.")
    if not for_shell:
        p.add_argument("--vault", help=f"vault file (default: $PWM_VAULT or {DEFAULT_VAULT})")
        p.add_argument("--log", help=f"audit log file (default: $PWM_LOG or {DEFAULT_LOG})")
        p.add_argument("--idle-timeout", type=_idle, default=users.IDLE_TIMEOUT_S, metavar="SECONDS",
                       help="shell mode: lock after this many idle seconds (default 120)")
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")
    if not for_shell:
        sub.add_parser("init", help="create a new vault")
        sub.add_parser("shell", help="interactive session with idle auto-lock")

    a = sub.add_parser("add", help="add an entry (secrets are prompted, never arguments)")
    a.add_argument("name", type=_arg(validation.validate_name))
    a.add_argument("--username", type=_arg(validation.validate_username))
    a.add_argument("--url", type=_arg(validation.validate_url))
    a.add_argument("--notes", type=_arg(validation.validate_notes))
    a.add_argument("--tags", type=_tags, help="comma separated")
    a.add_argument("--length", type=_length, default=20, help="length if generating (8-128, default 20)")
    a.add_argument("--no-symbols", action="store_true")

    e = sub.add_parser("edit", help="change an entry; use --password to be prompted for a new one")
    e.add_argument("name", type=_arg(validation.validate_ref))
    e.add_argument("--name", dest="new_name", type=_arg(validation.validate_name))
    e.add_argument("--username", type=_arg(validation.validate_username))
    e.add_argument("--url", type=_arg(validation.validate_url))
    e.add_argument("--notes", type=_arg(validation.validate_notes))
    e.add_argument("--tags", type=_tags, help="comma separated (replaces existing tags)")
    group = e.add_mutually_exclusive_group()
    group.add_argument("--password", action="store_true", help="prompt for a new entry password")
    group.add_argument("--generate", action="store_true", help="replace the password with a generated one")
    e.add_argument("--length", type=_length, default=20)
    e.add_argument("--no-symbols", action="store_true")

    sub.add_parser("list", help="list entries (no passwords)")

    g = sub.add_parser("get", help="show an entry; password hidden by default")
    g.add_argument("name", type=_arg(validation.validate_ref))
    g.add_argument("--show", action="store_true", help="print the password in cleartext")
    g.add_argument("--copy", action="store_true", help="copy password to clipboard, auto-clear after 20s")

    r = sub.add_parser("rm", help="delete an entry")
    r.add_argument("name", type=_arg(validation.validate_ref))
    r.add_argument("-y", "--yes", action="store_true")

    sub.add_parser("passwd", help="change the master password")

    gen = sub.add_parser("gen", help="print a random password")
    gen.add_argument("--length", type=_length, default=20)
    gen.add_argument("--no-symbols", action="store_true")
    return p


# ---- output helpers ----------------------------------------------------------
def _show(text, multiline: bool = False) -> str:
    return validation.escape_for_terminal(text, keep_newlines=multiline)


def _error(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)


def _clear_screen() -> None:
    try:
        if sys.stdout.isatty():
            sys.stdout.write("\033[2J\033[H")
            sys.stdout.flush()
    except Exception:
        pass


def handle_error(exc: BaseException) -> int:
    """Map any exception to a generic, safe message. The audit log gets only the
    exception TYPE, never its text or traceback (which could contain data)."""
    if isinstance(exc, users.UnlockError):
        msg = "cannot unlock"
    elif isinstance(exc, users.SessionLocked):
        msg = "session is locked"
    elif isinstance(exc, users.AccessDenied):
        msg = "access denied"
    elif isinstance(exc, (validation.ValidationError, users.WeakPasswordError, users.EntryError)):
        msg = str(exc)  # our own messages: they name a field and a rule, never a value
    elif isinstance(exc, users.VaultExistsError):
        msg = "a vault already exists at that path"
    elif isinstance(exc, users.InsecureVaultError):
        msg = "the vault file is not private: it must be a regular file, owned by you, with mode 600"
    elif isinstance(exc, FileNotFoundError):
        msg = "no vault found at that path. Run 'init' first"
    elif isinstance(exc, EOFError):
        msg = "input ended"
    elif isinstance(exc, ValueError):
        msg = "invalid input"
    elif isinstance(exc, (OSError, storage.StorageError)):
        msg = "could not read or write the vault file"
    else:
        msg = "operation failed (details are in the log)"
    audit.log_event("command_failed", "error", error_type=type(exc).__name__)
    _error(msg)
    return 1


# ---- clipboard (design I2) ---------------------------------------------------
def _clipboard_cmds():
    if sys.platform == "darwin":
        return ["pbcopy"], ["pbpaste"]
    if sys.platform.startswith("win"):
        return ["clip"], ["powershell", "-NoProfile", "-Command", "Get-Clipboard"]
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        return ["wl-copy"], ["wl-paste", "-n"]
    if shutil.which("xclip"):
        return ["xclip", "-selection", "clipboard"], ["xclip", "-selection", "clipboard", "-o"]
    if shutil.which("xsel"):
        return ["xsel", "-b", "-i"], ["xsel", "-b", "-o"]
    return None


def _clip_set(cmd: list[str], value: bytes) -> None:
    # Fixed argv list, no shell; the secret travels on stdin, never in argv.
    subprocess.run(cmd, input=value, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _clip_get(cmd: list[str]) -> bytes:
    return subprocess.run(cmd, check=True, capture_output=True).stdout


def copy_with_autoclear(secret: secure.SecretBytes, entry_id: str = "") -> bool:
    cmds = _clipboard_cmds()
    if cmds is None:
        _error("no clipboard tool found (install xclip, xsel or wl-clipboard)")
        return False
    copy_cmd, paste_cmd = cmds
    data = secret.reveal_bytes()
    try:
        try:
            _clip_set(copy_cmd, data)
        except (OSError, subprocess.CalledProcessError):
            _error("could not access the clipboard")
            return False
        audit.log_event("password_copied", entry_id=entry_id)
        print(f"Copied. Clipboard clears in {CLIPBOARD_CLEAR_S}s (Ctrl+C clears now).")
        try:
            time.sleep(CLIPBOARD_CLEAR_S)
        except KeyboardInterrupt:
            pass
        try:
            current = _clip_get(paste_cmd)
            if current.strip() == data.strip():  # only clear if it is still ours
                _clip_set(copy_cmd, b"")
                audit.log_event("clipboard_cleared")
            secure.wipe_bytes(current)
        except (OSError, subprocess.CalledProcessError):
            pass
        return True
    finally:
        secure.wipe_bytes(data)


# ---- sessions ----------------------------------------------------------------
def open_session(path: str, idle_timeout: float = users.IDLE_TIMEOUT_S):
    if not storage.exists(path):  # do not ask for a password that cannot open anything
        raise FileNotFoundError("no vault")
    unlocker = users.Unlocker(path)
    for _ in range(UNLOCK_ATTEMPTS):
        secret = read_secret("Master password: ")
        try:
            return unlocker.unlock(secret, idle_timeout=idle_timeout)
        except users.UnlockError:
            _error("cannot unlock")
    audit.log_event("unlock_gave_up", "warning", attempt=UNLOCK_ATTEMPTS)
    return None


# ---- commands ----------------------------------------------------------------
def cmd_init(args, path: str) -> int:
    for _ in range(UNLOCK_ATTEMPTS):
        first = read_secret("New master password: ")
        second = read_secret("Repeat master password: ")
        same = hmac.compare_digest(first, second)
        secure.wipe(second)
        if not same:
            secure.wipe(first)
            _error("passwords do not match")
            continue
        try:
            session = users.create_vault(path, first)
        except users.WeakPasswordError as exc:
            _error(str(exc))
            continue
        session.lock()
        print(f"Vault created at {_show(path)}")
        print("There is no recovery: if you forget the master password the data is lost.")
        return 0
    return 1


def cmd_add(args, session) -> int:
    secret = read_secret("Entry password (empty = generate): ")
    try:
        generated = len(secret) == 0
        if generated:
            secure.wipe(secret)
            secret = crypto.generate_password_secret(args.length, symbols=not args.no_symbols)
        session.add_entry(args.name, args.username or "", secret, args.url or "",
                          args.notes or "", args.tags or [])
        print(f"Saved '{_show(args.name)}'."
              + (" A password was generated (use 'get --copy')." if generated else ""))
        return 0
    finally:
        secure.wipe(secret)


def cmd_edit(args, session) -> int:
    changes: dict = {}
    for dest, value in (("name", args.new_name), ("username", args.username), ("url", args.url),
                        ("notes", args.notes), ("tags", args.tags)):
        if value is not None:
            changes[dest] = value
    secret = None
    try:
        if args.password:
            secret = read_secret("New entry password: ")
        elif args.generate:
            secret = crypto.generate_password_secret(args.length, symbols=not args.no_symbols)
        if secret is not None:
            changes["password"] = secret
        if not changes:
            _error("nothing to change (give --name, --username, --url, --notes, --tags, --password or --generate)")
            return 1
        session.update_entry(args.name, **changes)
        print("Updated.")
        return 0
    finally:
        secure.wipe(secret)


def cmd_list(args, session) -> int:
    rows = session.list_entries()
    if not rows:
        print("(vault is empty)")
        return 0
    cols = (("NAME", "name"), ("USERNAME", "username"), ("URL", "url"), ("MODIFIED", "modified"))
    cells = [{k: _show(r[k]) for _, k in cols} for r in rows]
    widths = [max(len(h), *(len(c[k]) for c in cells)) for h, k in cols]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    print(fmt.format(*(h for h, _ in cols)))
    for c in cells:
        print(fmt.format(*(c[k] for _, k in cols)))
    return 0


def cmd_get(args, session) -> int:
    entry = session.get_entry(args.name)
    try:
        print(f"name:      {_show(entry['name'])}")
        print(f"username:  {_show(entry['username'])}")
        print(f"url:       {_show(entry['url'])}")
        if entry["tags"]:
            print(f"tags:      {_show(', '.join(entry['tags']))}")
        if entry["notes"]:
            print(f"notes:     {_show(entry['notes'], multiline=True)}")
        if args.show:
            audit.log_event("password_revealed", entry_id=entry["id"])
            print(f"password:  {entry['password'].reveal_text()}")
        else:
            print("password:  ******** (use --copy, or --show to display)")
        if args.copy:
            if not getattr(args, "in_shell", False):
                session.lock()  # do not keep the vault unlocked while the clipboard timer runs
            return 0 if copy_with_autoclear(entry["password"], entry["id"]) else 1
        return 0
    finally:
        entry["password"].wipe()


def cmd_rm(args, session) -> int:
    if not args.yes and input(f"Delete '{_show(args.name)}'? [y/N] ").strip().lower() != "y":
        print("Cancelled.")
        return 0
    session.delete_entry(args.name)
    print("Deleted.")
    return 0


def cmd_passwd(args, session) -> int:
    old = read_secret("Current master password (again): ")
    new = read_secret("New master password: ")
    again = read_secret("Repeat new master password: ")
    same = hmac.compare_digest(new, again)
    secure.wipe(again)
    if not same:
        secure.wipe(old)
        secure.wipe(new)
        _error("passwords do not match")
        return 1
    session.change_password(old, new)  # wipes both buffers
    print("Master password changed.")
    return 0


def cmd_gen(args) -> int:
    print(crypto.generate_password(args.length, symbols=not args.no_symbols))
    return 0


SESSION_COMMANDS = {
    "add": cmd_add, "edit": cmd_edit, "list": cmd_list,
    "get": cmd_get, "rm": cmd_rm, "passwd": cmd_passwd,
}


# ---- interactive shell -------------------------------------------------------
def read_line(prompt: str, timeout: float):
    """One line from stdin, or TIMEOUT if nothing arrives in ``timeout`` seconds
    (terminals on POSIX), or None at end of input. Where the platform cannot
    wait with a timeout, the session's own idle check applies on the next command."""
    sys.stdout.write(prompt)
    sys.stdout.flush()
    try:
        interactive = sys.stdin.isatty()
    except Exception:
        interactive = False
    if interactive and os.name != "nt":
        ready, _, _ = select.select([sys.stdin], [], [], timeout)
        if not ready:
            return TIMEOUT
    line = sys.stdin.readline()
    return None if line == "" else line


def _run_shell_command(parser, tokens: list[str], session) -> None:
    try:
        args = parser.parse_args(tokens)
        args.in_shell = True
        if args.command == "gen":
            cmd_gen(args)
        else:
            SESSION_COMMANDS[args.command](args, session)
    except _ParserExit:
        pass
    except UsageError as exc:
        _error(_show(str(exc))[:200])
    except KeyboardInterrupt:
        print(file=sys.stderr)
    except Exception as exc:
        handle_error(exc)


def cmd_shell(args, path: str) -> int:
    session = open_session(path, args.idle_timeout)
    if session is None:
        return 1
    audit.log_event("shell_started")
    parser = build_parser(for_shell=True)
    print(f"pwmanager shell. 'help' lists commands, 'quit' locks and exits. "
          f"Idle timeout: {session.idle_timeout:g}s.")
    try:
        while not session.locked:
            line = read_line("pwm> ", session.idle_timeout)
            if line is TIMEOUT:
                audit.log_event("shell_idle_timeout", "warning")
                session.lock(reason="idle")
                _clear_screen()
                print("Idle timeout: vault locked.", file=sys.stderr)
                return 0
            if line is None:
                return 0
            line = line.strip()
            if not line:
                continue
            if len(line) > MAX_SHELL_LINE:
                _error("line too long")
                continue
            try:
                tokens = shlex.split(line)  # tokenising only: nothing is ever run by a shell
            except ValueError:
                _error("unbalanced quotes")
                continue
            if tokens[0] in ("quit", "exit", "lock"):
                if tokens[0] == "lock":
                    _clear_screen()
                return 0
            if tokens[0] == "help":
                print(SHELL_HELP)
                continue
            _run_shell_command(parser, tokens, session)
        if session.locked:
            print("Session locked.", file=sys.stderr)
        return 0
    finally:
        session.lock()


# ---- entry point -------------------------------------------------------------
def dispatch(args, path: str) -> int:
    if args.command == "init":
        return cmd_init(args, path)
    if args.command == "gen":
        return cmd_gen(args)
    if args.command == "shell":
        return cmd_shell(args, path)
    session = open_session(path, args.idle_timeout)
    if session is None:
        return 1
    try:
        return SESSION_COMMANDS[args.command](args, session)
    finally:
        session.lock()


def _setup_logging(args) -> None:
    if args.command == "gen":
        return
    target = args.log or os.environ.get("PWM_LOG") or DEFAULT_LOG
    try:
        audit.configure(validation.validate_vault_path(target, "log path"))
    except (OSError, validation.ValidationError):
        print("warning: the audit log is unavailable; continuing without it", file=sys.stderr)


def main(argv=None) -> int:
    secure.harden_process()
    try:
        args = build_parser().parse_args(argv)
        path = validation.validate_vault_path(
            args.vault or os.environ.get("PWM_VAULT") or DEFAULT_VAULT, "vault path")
        _setup_logging(args)
        return dispatch(args, path)
    except _ParserExit as exc:
        return exc.status
    except UsageError as exc:
        _error(_show(str(exc))[:200])
        return 2
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    except Exception as exc:  # generic text only: never echo data that could hold secrets
        return handle_error(exc)
    finally:
        audit.close()
