"""Structured audit log (one JSON object per line).

Safety by construction: only events from a fixed list and fields from a fixed
allow-list can be written, and every value must be a bool, an int or a short
token made of ``[A-Za-z0-9_.:-]``. Anything else is replaced by "[redacted]".
So a password, entry name, note, URL or free-text error message cannot reach
the log even if a caller passes one by mistake. Logging never raises.
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import os
import re
from datetime import datetime, timezone

LOGGER_NAME = "pwmanager.audit"

EVENTS = frozenset({
    "vault_created", "vault_create_failed", "vault_migrated",
    "unlock_success", "unlock_failure", "unlock_backoff", "unlock_gave_up",
    "insecure_vault", "session_locked", "access_denied",
    "entry_added", "entry_updated", "entry_deleted", "entry_read",
    "password_revealed", "password_copied", "clipboard_cleared",
    "master_password_changed", "master_password_change_failed",
    "shell_started", "shell_idle_timeout", "command_failed",
})
FIELDS = frozenset({
    "entry_id", "attempt", "delay_s", "count", "action", "reason",
    "error_type", "outcome", "via",
})
_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_LEVELS = {"debug": logging.DEBUG, "info": logging.INFO,
           "warning": logging.WARNING, "error": logging.ERROR}

_logger = logging.getLogger(LOGGER_NAME)
_logger.setLevel(logging.INFO)
_logger.propagate = False  # never fall through to a console/root handler
_logger.addHandler(logging.NullHandler())


class _PrivateRotatingHandler(logging.handlers.RotatingFileHandler):
    """Rotating file handler whose files are always created with mode 0600."""

    def _open(self):
        fd = os.open(self.baseFilename, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        return os.fdopen(fd, self.mode, encoding=self.encoding)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "event": getattr(record, "pwm_event", "unknown"),
        }
        payload.update(getattr(record, "pwm_fields", {}))
        return json.dumps(payload, sort_keys=True)


def _safe(value):
    if isinstance(value, bool) or isinstance(value, int):
        return value
    if isinstance(value, str) and _SAFE_TOKEN.match(value):
        return value
    return "[redacted]"


def configure(path: str, max_bytes: int = 256 * 1024, backups: int = 3) -> None:
    """Send audit events to ``path`` (directory 0700, file 0600, size-rotated)."""
    close()
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    handler = _PrivateRotatingHandler(path, maxBytes=max_bytes, backupCount=backups, encoding="utf-8")
    handler.setFormatter(JsonFormatter())
    _logger.addHandler(handler)


def close() -> None:
    """Flush and detach every file handler."""
    for handler in list(_logger.handlers):
        if not isinstance(handler, logging.NullHandler):
            _logger.removeHandler(handler)
            try:
                handler.close()
            except Exception:
                pass


def log_event(event: str, level: str = "info", **fields) -> None:
    """Record a key event. Unknown events raise (a programming error); unknown or
    unsafe fields are dropped or redacted; I/O problems are swallowed."""
    if event not in EVENTS:
        raise ValueError("unknown audit event")
    try:
        clean = {key: _safe(val) for key, val in fields.items() if key in FIELDS}
        _logger.log(_LEVELS.get(level, logging.INFO), event,
                    extra={"pwm_event": event, "pwm_fields": clean})
    except Exception:
        pass
