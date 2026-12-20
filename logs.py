"""Log extraction and filtering for the custom-dangerous-patterns plugin.

Extracts plugin-specific log entries from all *.log files under
~/.hermes/logs/. Supports level filtering, date filtering,
limit, and follow (tail -f) mode.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from rich.text import Text

# Match log filename (written by logfile.log_match)
_MATCH_LOG_FILENAME = "custom-dangerous-patterns.log"

# Pattern to identify plugin-specific log entries.
# Matches the logger format used by the plugin: logger.info("custom-dangerous-patterns: ...")
_PLUGIN_LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:,\d+)?)"
    r"\s+(?P<level>[A-Z]+)"
    r"\s+.*custom-dangerous-patterns:\s+(?P<message>.*)$"
)

_LEVEL_RANK = {"DEBUG": 0, "INFO": 1, "WARNING": 2, "ERROR": 3, "CRITICAL": 4}
_MAX_LOG_LIMIT = 10000


def _min_level_rank(level: str | None) -> int:
    """Minimum severity rank for a level filter (0 when unset or unknown)."""
    return _LEVEL_RANK.get(level.upper(), 0) if level else 0


def _validate_limit(limit: int) -> int:
    """Validate and cap a log limit.

    Raises:
        ValueError: If *limit* is negative (the reader API contract).
    """
    if limit < 0:
        raise ValueError("limit must be zero or greater")
    return min(limit, _MAX_LOG_LIMIT)


def _parse_timestamp(value: str) -> datetime | None:
    """Parse a Hermes log timestamp, with or without fractional seconds."""
    value = value.strip()
    for fmt in ("%Y-%m-%d %H:%M:%S,%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


def _parse_standard_line(line: str) -> dict[str, Any] | None:
    """Parse one Hermes standard-log line into a plugin entry, or None.

    Shared by batch extraction and follow mode so both validate identically.
    ``_dt`` carries the parsed datetime (None when the timestamp is present
    but invalid); callers pop it.
    """
    match = _PLUGIN_LOG_PATTERN.search(line)
    if not match:
        return None
    timestamp = match.group("timestamp").strip()
    return {
        "timestamp": timestamp,
        "level": match.group("level"),
        "message": match.group("message"),
        "_dt": _parse_timestamp(timestamp),
    }


def extract_logs(
    log_path: Path | None = None,
    level: str | None = None,
    limit: int = 100,
    since: str | None = None,
    include_match_log: bool = True,
) -> list[dict[str, Any]]:
    """Extract plugin-specific log entries from Hermes logs and the match log.

    Scans all ``*.log`` files under the Hermes log directory for
    ``custom-dangerous-patterns:`` prefixed entries (Hermes's standard
    Python logging). Also reads the dedicated match log
    (``custom-dangerous-patterns.log``) from the SAME directory if
    **include_match_log** is True -- an explicit **log_path** never merges
    another home's match records.

    All entries are merged, sorted chronologically (earliest first), and
    the most recent **limit** entries are returned.

    The standard severity filter applies only to standard-log records.
    Match-log records (level ``MATCH``) are independently included: they are
    structured audit events, not Python severity records. A date filter does
    apply to both, and a record whose timestamp cannot be parsed is never
    treated as recent.

    Args:
        log_path: Path to the Hermes log directory. Defaults to the shared
            resolved log directory.
        level: Minimum log level filter (e.g. ``"WARNING"``, ``"ERROR"``).
        limit: Maximum number of entries to return (most recent, max 10000).
            Zero returns none; negative raises ValueError.
        since: Date string (``YYYY-MM-DD``) for entries after this date.
        include_match_log: Whether to include entries from the dedicated
                           match log file. Defaults to True.

    Returns:
        List of dicts with ``'timestamp'``, ``'level'``, ``'message'`` and
        ``'source'`` keys, sorted earliest to latest.

    Raises:
        ValueError: If *limit* is negative or *since* is not a date.
    """
    if log_path is None:
        log_path = get_default_log_path()

    limit = _validate_limit(limit)
    if limit == 0:
        return []

    if not log_path.is_dir():
        return []

    since_dt = _parse_since(since) if since else None
    min_rank = _min_level_rank(level)

    entries: list[dict[str, Any]] = []

    # 1. Extract from Hermes *.log files (standard Python logging). The match
    # log has its own structured reader below and must not be scanned here.
    log_files = sorted(
        [
            f for f in log_path.glob("*.log") if f.is_file()
            and f.name != _MATCH_LOG_FILENAME
        ],
        key=lambda p: p.stat().st_mtime,
    )

    for log_file in log_files:
        try:
            with open(log_file, encoding="utf-8", errors="replace") as f:
                for line in f:
                    entry = _parse_standard_line(line)
                    if entry is None:
                        continue
                    entry_dt = entry.pop("_dt")

                    # Level filter
                    if _LEVEL_RANK.get(entry["level"], 0) < min_rank:
                        continue

                    # Date filter. An unknown timestamp cannot be proven to
                    # pass, so it is dropped rather than treated as recent.
                    if since_dt is not None and (
                        entry_dt is None or entry_dt < since_dt
                    ):
                        continue

                    entry["source"] = log_file.name
                    entries.append(entry)
        except OSError:
            continue

    # 2. Extract from the dedicated match log (JSONL) in the same directory.
    if include_match_log:
        try:
            from .logfile import read_match_log_entries
        except ImportError:
            read_match_log_entries = None  # type: ignore[assignment]
        if read_match_log_entries is not None:
            entries.extend(
                read_match_log_entries(
                    limit=limit,
                    since_dt=since_dt,
                    path=log_path / _MATCH_LOG_FILENAME,
                )
            )

    # 3. Sort chronologically (earliest first), return most recent `limit`
    entries.sort(key=lambda e: e["timestamp"])
    return entries[-limit:]


def _follow_sources(log_path: Path) -> list[Path]:
    """Every current ``*.log`` file, match log included, in stable order."""
    return sorted(f for f in log_path.glob("*.log") if f.is_file())


def _plain_entry_line(entry: dict[str, Any]) -> str:
    """One-line plain rendering of an entry for follow output."""
    source = entry.get("source", "")
    label = "[Match]" if entry["level"] == "MATCH" else "[Plugin]"
    prefix = f"[{entry['timestamp']}] " + (f"[{source}] " if source else "")
    return f"{prefix}[{entry['level']}] {label} {entry['message']}"


def _print_follow_line(
    path: Path,
    raw: bytes,
    min_rank: int,
    since_dt: datetime | None,
) -> None:
    """Parse, filter and print one complete followed line."""
    line = raw.decode("utf-8", errors="replace")
    if path.name == _MATCH_LOG_FILENAME:
        try:
            from .logfile import parse_match_log_line
        except ImportError:
            try:
                from logfile import parse_match_log_line
            except ImportError:
                return
        entry = parse_match_log_line(line, source=path.name)
        if entry is None:
            return
        entry_dt = entry.pop("_dt")
        # MATCH records are not subject to the standard severity filter.
        if since_dt is not None and entry_dt < since_dt:
            return
    else:
        entry = _parse_standard_line(line)
        if entry is None:
            return
        entry_dt = entry.pop("_dt")
        if _LEVEL_RANK.get(entry["level"], 0) < min_rank:
            return
        if since_dt is not None and (entry_dt is None or entry_dt < since_dt):
            return
        entry["source"] = path.name
    print(_plain_entry_line(entry))


def _poll_follow_sources(
    log_path: Path,
    states: dict[Path, dict[str, Any]],
    min_rank: int,
    since_dt: datetime | None,
) -> None:
    """Read new bytes from every followed file once.

    Per-file state is ``{"offset", "inode", "buffer"}``. Files are opened only
    for the duration of a poll, so deleted or replaced sources are dropped and
    no handle outlives the read. An inode change (rotation/recreation) or a
    smaller size (truncation) resets the offset to zero; a partial final line
    stays buffered until its newline arrives.
    """
    current = set(_follow_sources(log_path))
    for path in list(states):
        if path not in current:
            del states[path]
    for path in sorted(current):
        try:
            stat = path.stat()
        except OSError:
            states.pop(path, None)
            continue
        state = states.get(path)
        if (
            state is None
            or state["inode"] != stat.st_ino
            or stat.st_size < state["offset"]
        ):
            # New, replaced or truncated: read it from the beginning.
            state = {"offset": 0, "inode": stat.st_ino, "buffer": b""}
            states[path] = state
        try:
            with open(path, "rb") as handle:
                handle.seek(state["offset"])
                chunk = handle.read()
                state["offset"] = handle.tell()
        except OSError:
            continue
        if not chunk:
            continue
        data = state["buffer"] + chunk
        *lines, state["buffer"] = data.split(b"\n")
        for raw in lines:
            _print_follow_line(path, raw, min_rank, since_dt)


def follow_logs(
    log_path: Path | None = None,
    level: str | None = None,
    since: str | None = None,
) -> None:
    """Tail every Hermes log file and the match log, printing plugin entries.

    Blocks until interrupted (Ctrl+C). All current ``*.log`` files plus the
    match log in the selected directory are followed. Existing files start at
    EOF; files created or replaced later are read from the start, and an
    in-place truncation resets the offset. Partial final lines are buffered
    until complete. ``limit`` does not apply here: follow streams indefinitely.
    """
    import time

    if log_path is None:
        log_path = get_default_log_path()

    if not log_path.is_dir():
        print(f"Hermes log directory not found at {log_path}")
        return

    sources = _follow_sources(log_path)
    if not sources:
        print(f"No *.log files found in {log_path}")
        return

    since_dt = _parse_since(since) if since else None
    min_rank = _min_level_rank(level)

    states: dict[Path, dict[str, Any]] = {}
    for path in sources:
        try:
            stat = path.stat()
        except OSError:
            continue
        states[path] = {"offset": stat.st_size, "inode": stat.st_ino, "buffer": b""}

    print(f"Following: {log_path} ({len(sources)} file(s), Ctrl+C to stop)")

    try:
        while True:
            _poll_follow_sources(log_path, states, min_rank, since_dt)
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass


def format_log_entries(
    entries: list[dict[str, Any]],
    level: str | None = None,
) -> list[Text]:
    """Format log entries for display.

    Entries from the Hermes standard log are labelled ``[Plugin]``.
    Entries from the dedicated match log (``MATCH`` level) are labelled
    ``[Match]`` to distinguish them visually.

    Returns a list of :class:`rich.text.Text` objects ready for printing,
    earliest first.  Using ``Text`` avoids Rich markup misinterpreting
    square brackets in source filenames (e.g. ``[agent.log]``).  The
    no-entries placeholder is a ``Text`` too, so the caller can always join
    the result without mixing strings and ``Text``.
    """
    from rich.text import Text

    if not entries:
        return [Text("No plugin-specific log entries found.")]

    lines = []
    for entry in entries:
        ts = entry["timestamp"]
        lvl = entry["level"]
        msg = entry["message"]
        src = entry.get("source", "")

        t = Text()
        t.append(f"[{ts}] ")
        if src:
            t.append(f"[{src}]")
            t.append(" ")
        if lvl == "MATCH":
            t.append(f"[{lvl}] [Match] {msg}")
        else:
            t.append(f"[{lvl}] [Plugin] {msg}")
        lines.append(t)

    return lines


def _parse_since(date_str: str) -> datetime:
    """Parse a YYYY-MM-DD date string into a datetime.

    Returns datetime at 00:00:00 of that day.
    """
    return datetime.strptime(date_str.strip(), "%Y-%m-%d")


def get_default_log_path() -> Path:
    """Return the Hermes log directory.

    Delegates to the match-log writer's lazy resolver so the reader and the
    writer share one home-resolution rule.
    """
    try:
        from .logfile import get_log_directory
    except ImportError:
        from logfile import get_log_directory  # type: ignore[import-untyped]
    return get_log_directory()
