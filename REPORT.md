# Password Manager: Secure Programming Report (DRAFT)

Author: Monju Tanakajima, ICS0022 Secure Programming
Status: draft for Checkpoint 3 (Week 12). The four sections below follow the Checkpoint 3 list
(Introduction, Implementation, Security Analysis, Conclusion); rename or reorder them if the Section 1.3 template differs.

---

## 1. Introduction

### 1.1 Purpose and scope
This project is a local, offline, single-user command-line password manager written in Python 3.11+. It keeps a
user's credentials (entry name, username, password, URL, notes, tags) in one encrypted vault file and lets the
user add, list, show, edit, copy, delete and generate them. "User management" means the life cycle of the
user's master credential (create, unlock, change, lock) and of the unlocked session; it is not a multi-account
system. The design and threat model were fixed in Checkpoint 1, the core (storage, encryption, master password
authentication, interface) was delivered in Checkpoint 2, and this checkpoint completes the security features.

### 1.2 Adversaries and assets
- **A1:** someone who obtains a copy of the vault file (stolen laptop, leaked backup).
- **A2:** a local, unprivileged process or user on the same machine while the user is logged in.
- **A3:** a shoulder-surfer, or someone with brief physical access to an unlocked terminal.

Out of scope: root or kernel malware, keyloggers, cold-boot and hardware attacks.
Assets: (1) the stored credentials, (2) the master password, (3) vault integrity.

### 1.3 Requirements addressed in this checkpoint
Secure memory handling; input validation and sanitisation of all fields; structured logging with secure error
handling; per-user access control on every record operation; tests covering validation edge cases and memory
handling; this report.

---

## 2. Implementation

### 2.1 Architecture
The program is split by responsibility, and a test (`tests/test_static.py`) checks that each component respects
the "must never" rules from the Checkpoint 1 architecture table.

| Module | Responsibility | Must never |
|---|---|---|
| `cli.py` | Commands, interactive shell, prompts, clipboard, generic error messages | do crypto or vault file I/O |
| `users.py` | Master credential life cycle, `Session`, owner and lock checks, back-off, idle timeout | touch ciphers or the file format |
| `crypto.py` | Argon2id, AES-256-GCM, RNG, password generator | read or write files |
| `storage.py` | Parse and validate the file, atomic writes, backup, permission checks | see plaintext or keys |
| `secure.py` | `SecretBytes`, wiping, page locking, no-echo input, process hardening | know about vaults |
| `body.py` | Vault body format that keeps passwords out of `str` objects | do I/O |
| `validation.py` | Validation and sanitisation of all input and displayed text | do I/O |
| `audit.py` | Allow-list structured log | write anything outside its allow-lists |

Unlock: the CLI reads the master password without echo into a `bytearray` and hands it to `users.unlock`.
That function checks the file is private, parses the header (`storage`), derives the key (`crypto`), unwraps the
vault key, decrypts and decodes the body (`body`) and returns a `Session`. Plaintext and keys exist only inside
the `Session`. Saving serialises the entries, encrypts them with a fresh nonce and writes the file atomically.

### 2.2 Cryptography and file format
- **Key hierarchy:** master password, Argon2id (64 MiB, t=3, p=1, 16-byte random salt) gives a key-encryption
  key; that key unwraps a random 32-byte vault key; the vault key encrypts the body with AES-256-GCM using a
  fresh random 96-bit nonce on every save. Only vetted libraries are used (`cryptography`, `argon2-cffi`).
- **Authenticated header:** `magic | version | canonical KDF block` is the associated data for both the wrapped
  key and the body, so any change to the version or KDF parameters fails authentication. Minimum KDF
  parameters (m >= 19456 KiB, t >= 2) are enforced on load, and upper bounds stop a hostile file from asking
  for gigabytes of memory.
- **Fail closed, one message:** a wrong password, a modified field and a corrupt file all give the same
  "cannot unlock" error.
- **Body format 2:** metadata as JSON (no passwords) followed by length-prefixed password bytes, inside the
  encrypted blob. Version 1 bodies from Checkpoint 2 still open and are rewritten in version 2 on the next save.
- **Durability:** temp file in the same directory, `fsync`, copy of the old file to `.bak`, atomic rename,
  mode 0600 in a 0700 directory.

### 2.3 Authentication and session
The master password must be at least 12 characters, valid UTF-8, free of control characters, at most 1024 bytes
and not on a small deny list. Failed unlocks are slowed by exponential back-off (1, 2, 4 ... capped at 30 s)
and the CLI gives three attempts per run. A `Session` locks itself after an idle timeout (default 120 s); the
interactive `shell` waits for input with a timeout, then locks, wipes and clears the screen. `get --copy` locks
the vault before the 20-second clipboard timer starts.

### 2.4 Secure memory handling
Python cannot guarantee erasure, so the approach is to keep secrets in mutable buffers, keep them out of `str`
wherever possible, wipe what can be wiped, and be honest about the rest.

| Secret | Where it lives | Handling |
|---|---|---|
| Master password | `bytearray` read from the terminal (`secure.read_secret`, no `str` on a POSIX terminal) | wiped after use on every path, including failures |
| Key-encryption key, vault key | `bytearray`, vault key `mlock`-ed | wiped on lock; temporary `bytes` copies needed by the libraries are wiped (CPython only, after a layout check) |
| Entry passwords | `SecretBytes` objects | masked `repr`, cannot be pickled or deep-copied, wiped on lock, delete, update, failed save, context exit and garbage collection |
| Decrypted body | `bytearray` | wiped right after decoding; passwords are copied straight into `SecretBytes` (body format 2) |
| Rollback snapshot of entries | copies of `SecretBytes` | wiped after success or restored after failure |

Process hardening sets a private umask, disables core dumps and (Linux) sets `PR_SET_DUMPABLE=0`. Tests check
each row, for example that the vault key and every password buffer are all zero after `lock()`, that a failed
save wipes the new secret and restores the old one, and that `read_secret` returns a `bytearray` without echo
on a real pseudo-terminal.

### 2.5 Input validation and sanitisation
Validation lives in `validation.py` and is enforced inside `Session` (the trust boundary), so any front end is
covered, with the CLI validating arguments early for better messages.

| Field | Rules |
|---|---|
| name | 1-64 chars, NFC normalised, trimmed, no control / format / separator characters (bidi override, zero-width space and similar are rejected; ZWJ and ZWNJ are allowed), unique after NFC + casefold |
| username | 0-128 chars, same character rules |
| password | 1-1024 bytes, no C0 control bytes or DEL; treated as opaque bytes |
| URL | optional; `http` or `https` only, host required, no whitespace, no embedded credentials, valid port, 2048 chars max |
| notes | 0-4096 chars; newline and tab allowed, other control characters rejected |
| tags | at most 10, each 1-32 of letters, digits, `_` or `-`; lower-cased, de-duplicated |
| entry reference | same rules as a name |
| generator length | whole number 8-128 |
| vault / log path | no NUL or control characters, not a directory, not a symbolic link |

Rules: allow-lists and length caps, normalisation before comparison, and error messages that name the field and
the rule but never the value (it might be a secret). On output, every stored string is escaped so control or
bidi characters appear as visible escapes and cannot recolour or rewrite the terminal.

**Command injection:** nothing is passed to a shell. The only subprocess is the clipboard helper, called with a
fixed argument list and the secret on stdin. The shell mode tokenises lines with `shlex`, which only splits
text. **Path traversal:** the vault path is a user-chosen location, so `..` and `~` are resolved rather than
blocked; what is refused is a symlink, a directory, or control characters, and a vault that is not a regular
file owned by the user with mode 600.

### 2.6 Access control
A vault is bound to one owner id (random, fixed at creation, stored inside the encrypted body). Every operation
first passes `Session._require` (authenticated, not locked, not idle-expired) and every operation on a record
passes `Session._authorize` (record owner equals session owner), so access is denied by default. Lookups by
name only consider the owner's records. A body whose records do not match its owner id is rejected at unlock.
At file level, the vault must be owned by the current user and not accessible to group or others, and symlinks
are refused for both reading and writing. Every denial is written to the audit log.

### 2.7 Logging and error handling
`audit.py` writes one JSON object per line (timestamp, level, event, fields) to a file with mode 0600 in a 0700
directory, rotated at 256 KiB. Safety is structural: only 22 named events and 9 named fields can be written, and
every value must be a boolean, an integer or a short token matching `[A-Za-z0-9_.:-]{1,64}`; anything else
becomes `[redacted]`. Logged events include vault creation, unlock success and failure, back-off, lock (manual,
idle), access denials, entry added / read / updated / deleted, password revealed or copied, master password
change and unexpected command failures. Entry ids are logged; names, usernames, URLs, notes, passwords, paths
and exception messages are not. Logging never raises and never prints.

On screen, every exception maps to a short generic message ("cannot unlock", "access denied", "operation
failed (details are in the log)"); the log receives only the exception type, no text and no traceback.

### 2.8 Testing
`python -m unittest discover -s tests -v` runs 218 tests:

| File | Tests | Covers |
|---|---|---|
| `test_vault.py` | 47 | round trip, no plaintext in the file, nonces, permissions, backup, rollback, wrong and weak passwords, tampering of every field, downgrade, back-off, lock, idle, password change, CLI never prints passwords |
| `test_validation.py` | 34 | each field's boundaries and hostile values, error text never echoes input, injection strings are inert, path rules, output escaping |
| `test_access.py` | 21 | every operation refused when locked or idle, foreign records, owner binding, file permission and symlink checks, Checkpoint 2 vault migration |
| `test_memory.py` | 48 | `SecretBytes`, wiping helpers, crypto-layer copies, body format (every truncation rejected), session wiping, no-echo input on a pty, hardening |
| `test_logging.py` | 15 | log format, allow-lists, redaction, permissions and rotation, and full lifecycles (API and CLI) with sentinel secrets proving none reaches the log or screen |
| `test_cli.py` | 39 | argument validation, generic errors, escaped output, clipboard safety, interactive shell and idle timeout |
| `test_static.py` | 14 | no `eval`, `exec`, pickle, `shell=True` or string-built commands; no hidden invisible or bidirectional characters in the source ("Trojan Source"); component boundaries from Checkpoint 1 |

During development the real CLI was also driven through a pseudo-terminal: nothing is echoed, wrong passwords give
the generic error, and the shell locked itself at the idle timeout.

---

## 3. Security Analysis

### 3.1 Threats, mitigations and evidence

| Threat | Mitigation | Evidence | Residual risk |
|---|---|---|---|
| Offline guessing against a stolen vault (A1) | Argon2id 64 MiB, per-vault salt, 12-character minimum, deny list | `Authentication` tests | A weak but accepted passphrase can still fall |
| Tampering, bit rot, field swapping | GCM tags on body and wrapped key, header as AAD, strict parsing, generic failure | `Tamper` tests (every field, truncation, garbage) | Denial of service by deleting or corrupting the file |
| KDF downgrade or memory-exhaustion header | enforced minimum and maximum parameters, authenticated header | `test_downgrade_below_minimum`, `test_absurd_memory_cost_rejected` | none significant |
| Rollback to an older valid vault | `.bak` kept; counter stored | not prevented | accepted: an attacker with write access can restore an old version |
| Crash during save | temp file, `fsync`, atomic rename; in-memory rollback | `test_failed_write_keeps_old_file_and_memory_state` | disk-level failure |
| Other local users read the file (A2) | mode 0600 / 0700; ownership and mode checked before use; symlinks refused | `FileLevelAccess` tests | root or same-user process |
| Secrets linger in memory | `SecretBytes`, wiped buffers, str-free body format, wiped library copies | `test_memory.py`, `SessionMemory` | see 3.2 |
| Swap, core dumps | `mlock` (best effort), core dumps off, not dumpable | `Hardening`, lock-page tests | not guaranteed; full-disk encryption advised |
| Shoulder surfing (A3) | no echo, masked output, `--show` only on request | `CliNeverPrintsPasswords` | scrollback after `--show` |
| Clipboard leakage | cleared after 20 s only if still ours; vault locked while waiting | `ClipboardSafety` | clipboard managers that keep history |
| Terminal-escape / bidi injection through stored text | validation on input and escaping on output | `EscapedOutput`, `TextFields` | none significant |
| Command injection | no shell anywhere; fixed argv; secret on stdin | `InjectionStringsAreInert`, `test_static.py` | none significant |
| Path traversal and symlink attacks | path validation, symlink refusal, ownership check | `Paths`, `FileLevelAccess` | user-chosen paths are allowed by design |
| Secrets in the log | allow-list of events, fields and token-shaped values | `NoSecretReachesTheLog` | none known |
| Internals leaked in errors | generic messages, exception type only in the log | `test_unexpected_exception_text_is_neither_printed_nor_logged` | the error type is visible in the local log |
| Unattended unlocked session (A3) | idle timeout, shell timeout, explicit lock, screen clear | `test_idle_timeout_locks`, `Shell` tests | window before the timeout |
| Using or tampering with another owner's records | owner check on every record operation, body checked against owner | `RecordOwnership`, `VaultIsBoundToItsOwner` | none significant within the single-owner model |

### 3.2 Residual risks and limitations
- **Python memory model.** Strings and bytes are immutable and the garbage collector may copy objects, so
  zeroing is best effort. Known remaining copies: the text returned by `getpass` when input is not a terminal
  (pipes, IDE consoles, Windows), the `str` created when `--show` prints a password, the immutable copies inside
  the cryptography libraries, and pages the OS swaps despite `mlock`. A native core (for example Rust) remains
  the stronger answer, as noted in Checkpoint 1.
- **`wipe_bytes` relies on CPython's object layout.** It verifies the layout before writing and refuses to
  write otherwise, but it is still a deliberate use of `ctypes` and works only on CPython.
- **Same-user attackers.** A process running as the same user can read process memory or the unlocked clipboard;
  this is outside the stated threat model (Checkpoint 1, section 1).
- **Platform coverage.** Development and the pseudo-terminal check used POSIX systems. The Windows paths (no
  `termios`, no wait-with-timeout in the shell, no ownership check) have not been exercised.
- **Timing.** A malformed header fails faster than a wrong password, which tells a local attacker only that the
  file is malformed.
- **No recovery and no rollback protection** are documented design decisions.

### 3.3 Changes from the Checkpoint 1 design
- Per-user access control is implemented as a single-owner model (see 2.6), consistent with the single-user scope
  of Checkpoint 1, instead of a multi-user vault file.
- A second body format keeps passwords out of `str` objects; the outer file format is unchanged.
- Master password change re-encrypts the body, because the salt is part of the authenticated header.
- Entries are decrypted together at unlock, but the passwords stay in `SecretBytes` and the caller gets a copy
  that it must wipe.

### 3.4 What was and was not verified
Verified by automated tests and a pseudo-terminal run (section 2.8). Not done: an independent security review,
fuzzing beyond the truncation and field-mutation tests, and a measurement of the real Argon2 timing on target
hardware. [TODO before submission: run the full suite on your own machine and note the result and Python version.]

---

## 4. Conclusion
The password manager now meets the Checkpoint 3 list. Secrets are encrypted at rest with authenticated
encryption, held in wipeable buffers while in use, validated on the way in and escaped on the way out, and only
reachable through a session that checks both the lock state and record ownership on every operation. Key events
are logged in a structure that cannot carry secrets, and failures are reported with generic messages. The test
suite (218 tests) checks each of these claims, including negative cases, and the source is scanned for dangerous
constructs.

Main lessons: in Python the realistic goal for secret handling is to shrink the number and lifetime of copies and
to make accidental leaks structurally hard (masked types, allow-list logging), not to promise erasure; and that
enforcing rules at the trust boundary (the `Session`), not only in the interface, is what makes them hold for
every future front end.

Future work: a recovery key wrapping the vault key, a persisted failed-attempt counter, rollback protection using
the stored counter, a larger common-password list, a native crypto core, Windows testing, and a graphical front
end on top of the unchanged `users.py` API.

---

## Appendix: reproducing the results
```bash
git clone https://github.com/monjut/ICS0022-Secure-Programming pwmanager && cd pwmanager
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```
