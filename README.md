# Password Manager

A local, offline, single-user command-line password manager. Credentials live in one
encrypted vault file. Design: see Checkpoint 1 (Argon2id + AES-256-GCM, two-level key hierarchy).
The security write-up is in [REPORT.md](REPORT.md).

## Requirements

- Python 3.11 or newer
- `pip` (dependencies: `cryptography`, `argon2-cffi`; both ship prebuilt wheels for Windows, macOS and Linux)
- Optional, for `get --copy`: a clipboard tool. macOS (`pbcopy`) and Windows (`clip`) work out of the box;
  on Linux install `xclip`, `xsel` or `wl-clipboard`.

## Build and run (clean machine)

```bash
git clone https://github.com/monjut/ICS0022-Secure-Programming pwmanager && cd pwmanager

python3 -m venv .venv
source .venv/bin/activate            # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

python -m unittest discover -s tests -v      # run the test suite (218 tests, a few seconds)
python -m pwmanager --help
```

In VS Code: open the folder, run **Python: Select Interpreter** and pick `.venv`, then use the
integrated terminal for the commands above.

## Usage

The vault defaults to `~/.pwmanager/vault.pwm` and the audit log to `~/.pwmanager/pwmanager.log`.
Override with `--vault PATH` / `--log PATH` or the `PWM_VAULT` / `PWM_LOG` environment variables
(paths, never secrets).

```bash
python -m pwmanager init                       # create the vault (asks for a master password, min 12 chars)
python -m pwmanager add GitHub --username alice --url https://github.com --tags work,dev
                                               # prompts for the entry password; leave empty to generate one
python -m pwmanager list                       # names, usernames, URLs; never passwords
python -m pwmanager get GitHub                 # password shown as ********
python -m pwmanager get GitHub --copy          # clipboard, auto-cleared after 20 s
python -m pwmanager get GitHub --show          # explicit cleartext, only when you ask for it
python -m pwmanager edit GitHub --username bob --notes "new note"
python -m pwmanager edit GitHub --password     # prompts for a new password (or --generate)
python -m pwmanager passwd                     # change the master password
python -m pwmanager rm GitHub
python -m pwmanager gen --length 24            # standalone password generator (8-128)
python -m pwmanager shell                      # interactive session, locks after 120 s idle
```

Inside `shell` the same commands work without the `python -m pwmanager` prefix (`list`, `get NAME`,
`add NAME`, `edit NAME ...`, `rm NAME`, `passwd`, `gen`), plus `help` and `quit` / `lock`.
Use `--idle-timeout SECONDS` (5-3600) to change the idle limit.

Example vault for a throwaway try-out:
`python -m pwmanager --vault ./demo.pwm --log ./demo.log init`
(`*.pwm` and `*.log` files are git-ignored).

A vault created by Checkpoint 2 opens unchanged and is upgraded to the new body format on its next save.

## Security notes

- **Secrets:** only read from a no-echo prompt, never from arguments or environment variables. Passwords are
  never printed unless you pass `--show`. Entry passwords are held in wipeable buffers (not `str`) and zeroed
  on lock, delete, update, failed save and garbage collection.
- **Input validation:** every field has a length cap and a character allow-list (no control, bidi or
  zero-width characters), URLs must be plain `http(s)` without credentials, tags are `[\w-]{1,32}`,
  paths may not be symlinks or directories. Error messages name the field and rule, never the value.
- **Injection:** nothing is ever passed to a shell; the clipboard helper is called with a fixed argument list
  and the secret goes on stdin. Stored text is escaped before printing, so it cannot move the cursor or
  recolour the terminal.
- **Access control:** a vault belongs to one owner id; every record operation checks that the session is
  unlocked, not idle-expired and that the record belongs to its owner. The vault file must be a regular file,
  owned by you, with mode 600, or it is refused before any key derivation.
- **Logging:** structured JSON lines in the audit log (mode 0600, rotated). Only a fixed list of events and
  fields can be written, so secrets, entry names and free-text errors cannot reach it. Failures show a
  generic message on screen; the log holds only the error type.
- There is **no recovery**: a forgotten master password means the data is gone.
- Three wrong master passwords end the command, with exponentially growing delays between tries.

Known limits (details in REPORT.md): Python cannot guarantee that every copy of a secret is erased, and
`--show` / `--copy` necessarily create a plaintext copy for display or the clipboard.

## Layout

| File | Role |
|---|---|
| `pwmanager/cli.py` | Interface: commands, shell, prompts, clipboard, generic error messages |
| `pwmanager/users.py` | Master credential lifecycle, session, owner and lock checks, back-off, idle timeout |
| `pwmanager/crypto.py` | Argon2id, AES-256-GCM, RNG, password generator |
| `pwmanager/storage.py` | File parsing/validation, atomic writes, backup, permission checks |
| `pwmanager/secure.py` | `SecretBytes`, wiping, page locking, no-echo input, process hardening |
| `pwmanager/body.py` | Vault body format that keeps passwords out of `str` objects |
| `pwmanager/validation.py` | Validation and sanitisation of every input and of displayed text |
| `pwmanager/audit.py` | Allow-list structured audit log |
| `tests/` | `test_vault` (round trip, tamper, auth), `test_validation`, `test_access`, `test_memory`, `test_logging`, `test_cli`, `test_static` |
