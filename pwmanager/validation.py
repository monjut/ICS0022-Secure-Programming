"""Input validation and sanitisation.

Every value that enters the vault (or is shown from it) passes through here.
Rules are allow-lists with length caps; error messages name the field and the
rule but NEVER echo the rejected value, because it might be a secret.
"""
from __future__ import annotations

import os
import re
import unicodedata
from urllib.parse import urlsplit

from .secure import SecretBytes

MAX_NAME = 64
MAX_USERNAME = 128
MAX_URL = 2048
MAX_NOTES = 4096
MAX_TAGS = 10
MAX_TAG = 32
MAX_PASSWORD_BYTES = 1024
MAX_PATH = 4096
MIN_GEN_LENGTH, MAX_GEN_LENGTH = 8, 128

# Control, format (bidi overrides, zero-width), surrogate, private-use,
# unassigned, and line/paragraph separators.
_FORBIDDEN = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}
_ALLOWED_INVISIBLE = {"\u200c", "\u200d"}  # joiners used by real scripts and emoji
_TAG_RE = re.compile(r"^[\w-]{1,32}$")


class ValidationError(ValueError):
    """A field failed validation. ``str(exc)`` never contains the value."""

    def __init__(self, field: str, rule: str):
        super().__init__(f"invalid {field}: {rule}")
        self.field = field
        self.rule = rule


def _bad_char(ch: str, multiline: bool) -> bool:
    if multiline and ch in "\n\t":
        return False
    return unicodedata.category(ch) in _FORBIDDEN and ch not in _ALLOWED_INVISIBLE


def clean_text(value, field: str, max_len: int, *, required: bool = True,
               multiline: bool = False) -> str:
    """Normalise to NFC, trim, reject control/invisible characters, cap length."""
    if not isinstance(value, str):
        raise ValidationError(field, "must be text")
    if len(value) > max_len * 4:  # cheap cap before doing any per-character work
        raise ValidationError(field, f"is too long (max {max_len} characters)")
    text = unicodedata.normalize("NFC", value).strip()
    if any(_bad_char(ch, multiline) for ch in text):
        raise ValidationError(field, "contains control or invisible characters")
    if len(text) > max_len:
        raise ValidationError(field, f"is too long (max {max_len} characters)")
    if required and not text:
        raise ValidationError(field, "must not be empty")
    return text


def validate_name(value) -> str:
    return clean_text(value, "name", MAX_NAME)


def name_key(name: str) -> str:
    """Comparison key for uniqueness: NFC + casefold."""
    return unicodedata.normalize("NFC", name).casefold()


def validate_ref(value) -> str:
    """An entry reference typed by the user (a name or a 16-hex id)."""
    return clean_text(value, "entry", MAX_NAME)


def validate_username(value) -> str:
    return clean_text(value, "username", MAX_USERNAME, required=False)


def validate_notes(value) -> str:
    return clean_text(value, "notes", MAX_NOTES, required=False, multiline=True)


def validate_url(value) -> str:
    text = clean_text(value, "url", MAX_URL, required=False)
    if not text:
        return ""
    if any(ch.isspace() for ch in text):
        raise ValidationError("url", "must not contain whitespace")
    try:
        parts = urlsplit(text)
        parts.port  # raises ValueError for a bad port
    except ValueError:
        raise ValidationError("url", "is malformed") from None
    if parts.scheme.lower() not in ("http", "https"):
        raise ValidationError("url", "must start with http:// or https://")
    if not parts.hostname:
        raise ValidationError("url", "must include a host")
    if "@" in parts.netloc:
        raise ValidationError("url", "must not contain credentials")
    return text


def validate_tags(value) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValidationError("tags", "must be a list")
    if len(value) > MAX_TAGS:
        raise ValidationError("tags", f"at most {MAX_TAGS} tags")
    out: list[str] = []
    for tag in value:
        if not isinstance(tag, str):
            raise ValidationError("tags", "each tag must be text")
        t = unicodedata.normalize("NFC", tag).strip().casefold()
        if not _TAG_RE.match(t):
            raise ValidationError("tags", f"tags are 1-{MAX_TAG} letters, digits, '_' or '-'")
        if t not in out:
            out.append(t)
    return out


def password_secret(value, field: str = "password") -> SecretBytes:
    """Validate a password and return it as a new SecretBytes (the input is left
    untouched; the caller wipes its own copy). Passwords are opaque bytes:
    non-empty, at most 1024 bytes, and no ASCII control characters."""
    if isinstance(value, SecretBytes):
        secret = value.copy()
    elif isinstance(value, str):
        try:
            raw = value.encode("utf-8")
        except UnicodeEncodeError:
            raise ValidationError(field, "contains invalid characters") from None
        secret = SecretBytes(raw)
    elif isinstance(value, (bytes, bytearray, memoryview)):
        secret = SecretBytes(value)
    else:
        raise ValidationError(field, "must be text or bytes")
    try:
        n = len(secret)
        if n < 1:
            raise ValidationError(field, "must not be empty")
        if n > MAX_PASSWORD_BYTES:
            raise ValidationError(field, f"is too long (max {MAX_PASSWORD_BYTES} bytes)")
        view = secret.reveal()
        try:
            if any(b < 0x20 or b == 0x7F for b in view):
                raise ValidationError(field, "contains control characters")
        finally:
            view.release()
    except BaseException:
        secret.wipe()
        raise
    return secret


def validate_entry_fields(*, name, username="", url="", notes="", tags=None) -> dict:
    return {
        "name": validate_name(name),
        "username": validate_username(username),
        "url": validate_url(url),
        "notes": validate_notes(notes),
        "tags": validate_tags(tags),
    }


_FIELD_VALIDATORS = {
    "name": validate_name,
    "username": validate_username,
    "url": validate_url,
    "notes": validate_notes,
    "tags": validate_tags,
}


def validate_update(fields: dict) -> dict:
    """Validate only the supplied (non-password) fields of an update."""
    out = {}
    for key, value in fields.items():
        validator = _FIELD_VALIDATORS.get(key)
        if validator is None:
            raise ValidationError(str(key)[:32], "is not an editable field")
        out[key] = validator(value)
    return out


def validate_length(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError("length", "must be a whole number")
    if not MIN_GEN_LENGTH <= value <= MAX_GEN_LENGTH:
        raise ValidationError("length", f"must be between {MIN_GEN_LENGTH} and {MAX_GEN_LENGTH}")
    return value


def validate_vault_path(path, field: str = "path") -> str:
    """Absolute, normalised path for a vault or log file.

    Rejects NUL/control characters (which also stops terminal and log injection),
    directories and symbolic links. ``..`` and ``~`` are resolved, not blocked:
    the user legitimately chooses where their own vault lives.
    """
    if isinstance(path, os.PathLike):
        path = os.fspath(path)
    if not isinstance(path, str):
        raise ValidationError(field, "must be text")
    if not path or len(path) > MAX_PATH:
        raise ValidationError(field, "must be between 1 and 4096 characters")
    if any(unicodedata.category(ch) in ("Cc", "Cs") for ch in path):
        raise ValidationError(field, "contains control characters")
    full = os.path.abspath(os.path.expanduser(path))
    base = os.path.basename(full)
    if not base or len(base) > 255:
        raise ValidationError(field, "must name a file")
    if os.path.isdir(full):
        raise ValidationError(field, "must be a file, not a directory")
    if os.path.islink(full):
        raise ValidationError(field, "must not be a symbolic link")
    return full


def escape_for_terminal(text, *, keep_newlines: bool = False) -> str:
    """Make a stored string safe to print: control and invisible characters are
    shown as visible escapes, so a hostile value cannot move the cursor, recolour
    the screen or hide text with bidi tricks."""
    out = []
    for ch in str(text):
        if keep_newlines and ch in "\n\t":
            out.append(ch)
        elif unicodedata.category(ch) in _FORBIDDEN and ch not in _ALLOWED_INVISIBLE:
            cp = ord(ch)
            out.append(f"\\x{cp:02x}" if cp < 0x100 else f"\\u{cp:04x}" if cp < 0x10000 else f"\\U{cp:08x}")
        else:
            out.append(ch)
    return "".join(out)
