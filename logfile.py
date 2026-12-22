"""Dedicated match log file for custom-dangerous-patterns.

Writes structured JSONL entries to ``~/.hermes/logs/custom-dangerous-patterns.log``
every time a command is matched by a custom pattern, including the command
text, pattern type, description, regex, and user's selection when available.

Log rotation: when the file exceeds 10 MB, it is rotated (``.log.1`` → ``.log.5``).

This is separate from Hermes's main log — it captures only custom-dangerous-
patterns match events in a machine-readable format.
"""

from __future__ import annotations

import heapq
import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


def _hermes_home() -> Path:
    """Resolve the Hermes home directory (honours HERMES_HOME when available)."""
    try:
        from hermes_constants import get_hermes_home

        return Path(get_hermes_home())
    except Exception:
        return Path.home() / ".hermes"


def get_log_directory() -> Path:
    """Resolve the Hermes log directory on demand.

    Shared by the match-log writer and the default reader so the two cannot
    drift: ``hermes_constants.get_hermes_home()`` when importable, otherwise
    ``Path.home() / '.hermes'``, with ``logs`` appended. Resolution happens per
    call and is never cached.
    """
    return _hermes_home() / "logs"


_MATCH_LOG_FILENAME = "custom-dangerous-patterns.log"
_MAX_LOG_ENTRIES = 10000

_LOG_DIR = get_log_directory()
_LOG_FILE = _LOG_DIR / _MATCH_LOG_FILENAME
_MAX_LOG_BYTES = 10 * 1024 * 1024  # 10 MB


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _ensure_log_dir() -> None:
    """Create the log directory if it doesn't exist."""
    _LOG_DIR.mkdir(parents=True, exist_ok=True)


def _private_log_opener(path: str, flags: int) -> int:
    """Open the match log owner-only.

    Passed as ``open(..., opener=...)`` so every creation -- the first write
    and each one after rotation -- gets mode ``0o600`` before any bytes are
    written. The mode argument is ignored for an existing file, so historical
    permissions are never tightened or changed here. POSIX enforces the mode;
    on other platforms it is best-effort.
    """
    return os.open(path, flags, 0o600)


def _rotate() -> None:
    """Rotate the log file if it exceeds the maximum size.

    Keeps at most 5 rotated files (``.log.1`` … ``.log.5``).
    """
    if not _LOG_FILE.is_file():
        return
    file_size = _LOG_FILE.stat().st_size
    if file_size <= _MAX_LOG_BYTES:
        return
    for i in range(4, 0, -1):
        old = _LOG_FILE.with_suffix(f".log.{i}")
        new = _LOG_FILE.with_suffix(f".log.{i + 1}")
        if old.is_file():
            old.rename(new)
    _LOG_FILE.rename(_LOG_FILE.with_suffix(".log.1"))


# ---------------------------------------------------------------------------
# Reader — parse match log entries for the CLI logs command
# ---------------------------------------------------------------------------


class _BoundedEntries:
    """Retain the ``limit`` greatest entries with O(limit) memory.

    Entries are ordered by their existing timestamp string and a unique
    increasing scan index -- never by the entry mapping -- so equal
    timestamps keep scan order exactly like the stable sort this replaces.
    """

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._heap: list[tuple[str, int, dict[str, Any]]] = []
        self._index = 0

    def offer(self, entry: dict[str, Any]) -> None:
        """Consider one entry in scan order."""
        if self._limit <= 0:
            return
        item = (entry["timestamp"], self._index, entry)
        self._index += 1
        if len(self._heap) < self._limit:
            heapq.heappush(self._heap, item)
        elif item > self._heap[0]:
            heapq.heapreplace(self._heap, item)

    def entries(self) -> list[dict[str, Any]]:
        """Retained entries, ascending by timestamp then scan order."""
        return [entry for _timestamp, _index, entry in sorted(self._heap)]


def _parse_iso_timestamp(raw: Any) -> datetime | None:
    """Parse an ISO-8601 match-log timestamp, normalized to local naive time.

    Naive values keep the writer's local-time convention; timezone-bearing
    values (external records) are converted to local time before the tzinfo is
    dropped, so every comparison uses one consistent clock.
    """
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except (ValueError, TypeError):
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone().replace(tzinfo=None)
    return parsed


def parse_match_log_line(
    line: str,
    source: str = "",
) -> dict[str, Any] | None:
    """Parse one JSONL match-log line into a display entry, or None.

    Shared by the batch reader and follow mode so both apply the same schema
    validation. Malformed records -- a non-mapping root, an unparseable
    timestamp, or a nested field of the wrong type -- are skipped, and a raw
    record is never displayed.

    The returned entry carries a private ``_dt`` key with the parsed datetime;
    callers that filter by date pop it, and it never reaches the public API.
    """
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    parsed_dt = _parse_iso_timestamp(data.get("timestamp"))
    if parsed_dt is None:
        return None

    pattern = data.get("pattern", {})
    if pattern is None:
        pattern = {}
    if not isinstance(pattern, dict):
        return None
    description = pattern.get("description", "")
    regex = pattern.get("regex", "")
    if not isinstance(description, str) or not isinstance(regex, str):
        return None

    match_type = data.get("type", "unknown")
    command = data.get("command", "")
    if not isinstance(match_type, str) or not isinstance(command, str):
        return None
    selection = data.get("user_selection")
    if selection is not None and not isinstance(selection, str):
        return None
    deferred = data.get("deferred", False)
    if not isinstance(deferred, bool):
        return None

    ts_str = parsed_dt.strftime("%Y-%m-%d %H:%M:%S") + f",{parsed_dt.microsecond // 1000:03d}"
    parts = [f"[{match_type.upper()}] {command}"]
    parts.append(f"matched '{description}' ({regex})")
    if selection:
        parts.append(f"→ user selection: {selection}")
    if deferred:
        parts.append("→ deferred to Hermes built-in gate")

    return {
        "timestamp": ts_str,
        "level": "MATCH",
        "source": source,
        "message": " ".join(parts),
        "_dt": parsed_dt,
    }


def read_match_log_entries(
    limit: int = 100,
    since_dt: datetime | None = None,
    path: Path | None = None,
) -> list[dict[str, Any]]:
    """Read and parse entries from a match log file.

    Returns entries in chronological order (earliest first) with
    ``timestamp``, ``level``, ``message`` and ``source`` keys, compatible with
    the format used by :func:`logs.extract_logs`.

    Args:
        limit: Maximum number of entries to return (most recent). Zero
            returns none; a negative value raises ValueError; values above
            10000 are capped.
        since_dt: If provided, only entries at or after this datetime.
        path: Match log to read. Defaults to the module's match log; an
            explicit path selects only that file and never merges this
            directory's records.

    Returns:
        List of dicts with ``timestamp``, ``level``, ``message`` keys.
        Empty list if the file doesn't exist or is unreadable.

    Raises:
        ValueError: If *limit* is negative.
    """
    if limit < 0:
        raise ValueError("limit must be zero or greater")
    if limit == 0:
        return []
    limit = min(limit, _MAX_LOG_ENTRIES)

    log_file = _LOG_FILE if path is None else Path(path)
    if not log_file.is_file():
        return []

    selector = _BoundedEntries(limit)

    try:
        with open(log_file, encoding="utf-8", errors="replace") as f:
            for line in f:
                entry = parse_match_log_line(line, source=log_file.name)
                if entry is None:
                    continue
                entry_dt = entry.pop("_dt")
                if since_dt is not None and entry_dt < since_dt:
                    continue
                selector.offer(entry)
    except OSError:
        return []

    # The selector keeps the most recent entries in chronological order.
    return selector.entries()


# ---------------------------------------------------------------------------
# Writer
# ---------------------------------------------------------------------------


def log_match(
    command: str,
    match_type: str,
    pattern_description: str,
    pattern_regex: str,
    user_selection: str | None = None,
    deferred: bool = False,
) -> None:
    """Write a structured JSONL entry for a pattern match.

    The entry is a JSON object with keys:
      - ``timestamp``: ISO-8601 local timestamp (consistent with Hermes logs)
      - ``event``: always ``"pattern_match"``
      - ``command``: the matched command string
      - ``type``: ``"allow"``, ``"block"``, or ``"deny"``
      - ``pattern.description``: human-readable pattern name
      - ``pattern.regex``: the regex string that matched
      - ``user_selection``: (optional) ``"once"``, ``"session"``, ``"always"``,
        or ``"deny"`` — only present for block patterns where an approval
        prompt was shown

    Args:
        command: The command string that was matched.
        match_type: ``'allow'``, ``'block'``, or ``'deny'``.
        pattern_description: Human-readable description of the matched pattern.
        pattern_regex: The regex pattern string that matched.
        user_selection: User's choice from the approval prompt, if available.
                        ``None`` for allow/deny patterns where no interactive
                        selection is involved.
        deferred: True when a block match was handed off to Hermes's built-in
                   gate instead of escalating (it also matched a built-in
                   pattern). Recorded so the audit trail shows which rule was
                   actually gating the command.
    """
    _ensure_log_dir()
    _rotate()

    entry: dict[str, Any] = {
        "timestamp": datetime.now().isoformat(),
        "event": "pattern_match",
        "command": command,
        "type": match_type,
        "pattern": {
            "description": pattern_description,
            "regex": pattern_regex,
        },
    }
    if user_selection is not None:
        entry["user_selection"] = user_selection
    if deferred:
        entry["deferred"] = True

    try:
        with open(_LOG_FILE, "a", encoding="utf-8", opener=_private_log_opener) as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError as exc:
        logger.warning("custom-dangerous-patterns: failed to write match log: %s", exc)
