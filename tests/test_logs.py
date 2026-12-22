"""Tests for logfile.py (match-log writer/reader/rotation) and logs.py
(the `logs` CLI command's extraction/filtering/formatting).

Both modules resolve log paths through logfile.py's module-level globals
(_LOG_DIR / _LOG_FILE); logs.py asks logfile.get_log_directory(). The fixture
below loads them under the hermes_plugins package (logs.py uses a deferred
relative import `from .logfile import ...`) and redirects those globals to a
tmp dir so no real ~/.hermes state is touched.
"""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import stat
import sys
import types
from datetime import datetime
from pathlib import Path

import pytest


@pytest.fixture
def logs_modules(monkeypatch, tmp_path):
    """Load logfile.py and logs.py under hermes_plugins.* with tmp log paths."""
    plugin_dir = Path(__file__).resolve().parent.parent

    pkg = types.ModuleType("hermes_plugins")
    pkg.__path__ = [str(plugin_dir)]
    monkeypatch.setitem(sys.modules, "hermes_plugins", pkg)

    modules = {}
    for name in ("logfile", "logs"):
        spec = importlib.util.spec_from_file_location(
            f"hermes_plugins.{name}", plugin_dir / f"{name}.py"
        )
        mod = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, f"hermes_plugins.{name}", mod)
        spec.loader.exec_module(mod)
        modules[name] = mod

    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    assert log_dir.resolve().is_relative_to(tmp_path.resolve())
    match_log = log_dir / "custom-dangerous-patterns.log"

    # Redirect every module-level path global to the tmp dir.
    monkeypatch.setattr(modules["logfile"], "_LOG_DIR", log_dir)
    monkeypatch.setattr(modules["logfile"], "_LOG_FILE", match_log)
    # The shared lazy resolver is what the reader defaults to.
    monkeypatch.setattr(modules["logfile"], "get_log_directory", lambda: log_dir)

    return types.SimpleNamespace(
        logfile=modules["logfile"],
        logs=modules["logs"],
        log_dir=log_dir,
        match_log=match_log,
    )


def _write_match_line(match_log: Path, ts_iso: str, **fields) -> None:
    """Append a single controlled JSONL match-log entry."""
    entry = {
        "timestamp": ts_iso,
        "event": "pattern_match",
        "command": fields.get("command", "vultr instance list"),
        "type": fields.get("type", "block"),
        "pattern": {
            "description": fields.get("desc", "Vultr CLI"),
            "regex": fields.get("regex", r"\bvultr\b"),
        },
    }
    if "user_selection" in fields:
        entry["user_selection"] = fields["user_selection"]
    with open(match_log, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def _plugin_log_line(ts: str, level: str, message: str) -> str:
    """Build a Hermes-log line that matches _PLUGIN_LOG_PATTERN."""
    logger_name = "hermes_plugins.custom_dangerous_patterns"
    return f"{ts} {level} {logger_name} custom-dangerous-patterns: {message}"


# ---------------------------------------------------------------------------
# logfile.py — log_match (writer)
# ---------------------------------------------------------------------------


def test_log_match_writes_jsonl_entry(logs_modules):
    """log_match appends a valid JSON object with all required fields."""
    logs_modules.logfile.log_match(
        "vultr instance delete",
        "block",
        "Vultr destructive",
        r"\bvultr\s+instance\s+delete\b",
    )
    raw = logs_modules.match_log.read_text(encoding="utf-8").strip()
    data = json.loads(raw)
    assert data["event"] == "pattern_match"
    assert data["command"] == "vultr instance delete"
    assert data["type"] == "block"
    assert data["pattern"]["description"] == "Vultr destructive"
    assert data["pattern"]["regex"] == r"\bvultr\s+instance\s+delete\b"
    assert "user_selection" not in data  # omitted when None
    # timestamp parses as ISO-8601
    datetime.fromisoformat(data["timestamp"])


def test_log_match_includes_user_selection_when_provided(logs_modules):
    """user_selection appears only when explicitly passed."""
    cmd = "rm " + "-rf /tmp"
    logs_modules.logfile.log_match(
        cmd,
        "block",
        "rm rf",
        r"\brm\s+-rf\b",
        user_selection="session",
    )
    data = json.loads(logs_modules.match_log.read_text(encoding="utf-8"))
    assert data["user_selection"] == "session"


def test_log_match_creates_log_dir(monkeypatch, tmp_path):
    """_ensure_log_dir creates the directory tree on first write."""
    plugin_dir = Path(__file__).resolve().parent.parent
    pkg = types.ModuleType("hermes_plugins")
    pkg.__path__ = [str(plugin_dir)]
    monkeypatch.setitem(sys.modules, "hermes_plugins", pkg)
    spec = importlib.util.spec_from_file_location(
        "hermes_plugins.logfile", plugin_dir / "logfile.py"
    )
    logfile = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "hermes_plugins.logfile", logfile)
    spec.loader.exec_module(logfile)

    fresh = tmp_path / "deep" / "nested" / "logs"
    match = fresh / "custom-dangerous-patterns.log"
    monkeypatch.setattr(logfile, "_LOG_DIR", fresh)
    monkeypatch.setattr(logfile, "_LOG_FILE", match)

    assert not fresh.exists()
    logfile.log_match("cmd", "allow", "d", "r")
    assert fresh.is_dir()
    assert match.is_file()


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@contextlib.contextmanager
def _umask(mask: int):
    """Set the process umask for one test, restoring it in finally."""
    previous = os.umask(mask)
    try:
        yield
    finally:
        os.umask(previous)


posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")


@posix_only
def test_match_log_permissions_new_file_is_private(logs_modules):
    """A new match log is owner-only even under a permissive umask."""
    with _umask(0o022):
        logs_modules.logfile.log_match("cmd", "block", "d", "r")

    assert _mode(logs_modules.match_log) == 0o600


@posix_only
def test_match_log_permissions_stricter_umask_cannot_gain(logs_modules):
    """A stricter umask never adds group/other bits."""
    with _umask(0o077):
        logs_modules.logfile.log_match("cmd", "block", "d", "r")

    mode = _mode(logs_modules.match_log)
    assert mode == 0o600
    assert mode & 0o077 == 0


@posix_only
def test_match_log_permissions_existing_mode_preserved(logs_modules):
    """An existing file keeps its mode, and appending keeps earlier lines."""
    logs_modules.match_log.write_text('{"event": "earlier"}\n', encoding="utf-8")
    os.chmod(logs_modules.match_log, 0o640)

    with _umask(0o022):
        logs_modules.logfile.log_match("cmd", "block", "d", "r")

    assert _mode(logs_modules.match_log) == 0o640
    lines = logs_modules.match_log.read_text(encoding="utf-8").splitlines()
    assert lines[0] == '{"event": "earlier"}'
    assert len(lines) == 2


@posix_only
def test_match_log_permissions_rotation_keeps_private(logs_modules, monkeypatch):
    """The rotated backup and the recreated active file are both owner-only."""
    with _umask(0o022):
        logs_modules.logfile.log_match("first", "block", "d", "r")
        monkeypatch.setattr(logs_modules.logfile, "_MAX_LOG_BYTES", 1)
        logs_modules.logfile.log_match("second", "block", "d", "r")

    rotated = logs_modules.log_dir / "custom-dangerous-patterns.log.1"
    assert rotated.is_file()
    assert _mode(logs_modules.match_log) == 0o600
    assert _mode(rotated) == 0o600


def test_match_log_permissions_open_failure_is_nonfatal(logs_modules, monkeypatch, caplog):
    """A failed log open is a warning, never an exception."""

    def fail(_path, _flags):
        raise OSError("permission denied")

    monkeypatch.setattr(logs_modules.logfile, "_private_log_opener", fail)

    with caplog.at_level("WARNING"):
        logs_modules.logfile.log_match("cmd", "block", "d", "r")

    assert any("failed to write match log" in message for message in caplog.messages)


def test_log_resolution_falls_back_to_isolated_home(
    blocked_hermes_constants, monkeypatch, tmp_path
):
    """Without hermes_constants, logfile resolves under the test HOME.

    blocked_hermes_constants makes the import fail the way it does on a host
    with no Hermes package; the autouse isolated_home fixture has already
    redirected HOME, so the fallback must land inside tmp_path -- never the
    operator's real ~/.hermes.
    """
    plugin_dir = Path(__file__).resolve().parent.parent
    pkg = types.ModuleType("hermes_plugins")
    pkg.__path__ = [str(plugin_dir)]
    monkeypatch.setitem(sys.modules, "hermes_plugins", pkg)
    spec = importlib.util.spec_from_file_location(
        "hermes_plugins.logfile", plugin_dir / "logfile.py"
    )
    logfile = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "hermes_plugins.logfile", logfile)
    spec.loader.exec_module(logfile)

    assert logfile._LOG_DIR == Path.home() / ".hermes" / "logs"
    assert logfile._LOG_DIR.resolve().is_relative_to(tmp_path.resolve())


# ---------------------------------------------------------------------------
# logfile.py — read_match_log_entries (reader)
# ---------------------------------------------------------------------------


def test_read_match_log_entries_parses_and_sorts(logs_modules):
    """Entries are returned earliest-first with parsed timestamps."""
    for i in range(3):
        _write_match_line(
            logs_modules.match_log,
            f"2026-06-0{i + 1}T10:00:00",
            command=f"cmd{i}",
            type="block",
        )
    entries = logs_modules.logfile.read_match_log_entries()
    assert len(entries) == 3
    # earliest first
    assert entries[0]["timestamp"] < entries[1]["timestamp"] < entries[2]["timestamp"]
    assert entries[0]["level"] == "MATCH"
    assert "[BLOCK]" in entries[0]["message"]
    assert "matched" in entries[0]["message"]


def test_read_match_log_entries_limit_returns_most_recent(logs_modules):
    """limit returns the most recent N entries (after sort)."""
    for i in range(5):
        _write_match_line(logs_modules.match_log, f"2026-06-01T10:0{i}:00")
    entries = logs_modules.logfile.read_match_log_entries(limit=2)
    assert len(entries) == 2
    # the two most recent (latest timestamps)
    assert "10:03" in entries[0]["timestamp"] or "10:04" in entries[0]["timestamp"]
    assert entries[0]["timestamp"] < entries[1]["timestamp"]


def test_read_match_log_entries_since_filter(logs_modules):
    """since_dt excludes entries before the cutoff."""
    _write_match_line(logs_modules.match_log, "2026-06-01T08:00:00")
    _write_match_line(logs_modules.match_log, "2026-06-02T08:00:00")
    _write_match_line(logs_modules.match_log, "2026-06-03T08:00:00")
    since = datetime(2026, 6, 2, 12, 0, 0)
    entries = logs_modules.logfile.read_match_log_entries(since_dt=since)
    assert len(entries) == 1
    assert "2026-06-03" in entries[0]["timestamp"]


def test_read_match_log_entries_missing_file_returns_empty(logs_modules):
    """No log file -> empty list, no error."""
    assert logs_modules.logfile.read_match_log_entries() == []


def test_read_match_log_entries_skips_malformed_lines(logs_modules):
    """Malformed JSON and unparseable timestamps are skipped, not fatal."""
    logs_modules.match_log.write_text(
        "not json at all\n"
        + json.dumps({"no_timestamp": True})
        + "\n"
        + json.dumps({"timestamp": "not-a-date", "type": "block"})
        + "\n"
        + json.dumps(
            {
                "timestamp": "2026-06-01T10:00:00",
                "type": "block",
                "command": "good",
                "pattern": {"description": "d", "regex": "r"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    entries = logs_modules.logfile.read_match_log_entries()
    assert len(entries) == 1
    assert "good" in entries[0]["message"]


# ---------------------------------------------------------------------------
# logfile.py — _rotate
# ---------------------------------------------------------------------------


def test_rotate_no_rotation_under_limit(logs_modules):
    """A small file is not rotated."""
    logs_modules.match_log.write_text("x" * 1024, encoding="utf-8")
    logs_modules.logfile._rotate()
    assert logs_modules.match_log.is_file()
    assert not logs_modules.match_log.with_suffix(".log.1").exists()


def test_rotate_rotates_when_over_limit(monkeypatch, logs_modules):
    """A file exceeding _MAX_LOG_BYTES is rotated to .log.1."""
    logs_modules.match_log.write_text("payload", encoding="utf-8")  # 7 bytes
    monkeypatch.setattr(logs_modules.logfile, "_MAX_LOG_BYTES", 4)  # below payload

    logs_modules.logfile._rotate()

    rotated = logs_modules.log_dir / "custom-dangerous-patterns.log.1"
    assert rotated.is_file()
    assert rotated.read_text(encoding="utf-8") == "payload"
    # original moved away
    assert not logs_modules.match_log.exists()


def test_rotate_shifts_existing_rotated_files(monkeypatch, logs_modules):
    """Existing .log.N files are shifted up before the active file rotates."""
    logs_modules.match_log.write_text("active", encoding="utf-8")
    # Pre-create .log.1 .. .log.3 with markers
    for i in (1, 2, 3):
        (logs_modules.log_dir / f"custom-dangerous-patterns.log.{i}").write_text(
            f"old{i}", encoding="utf-8"
        )
    monkeypatch.setattr(logs_modules.logfile, "_MAX_LOG_BYTES", 1)

    logs_modules.logfile._rotate()

    d = logs_modules.log_dir
    assert (d / "custom-dangerous-patterns.log.1").read_text() == "active"
    assert (d / "custom-dangerous-patterns.log.2").read_text() == "old1"
    assert (d / "custom-dangerous-patterns.log.3").read_text() == "old2"
    assert (d / "custom-dangerous-patterns.log.4").read_text() == "old3"
    # original moved away
    assert not logs_modules.match_log.exists()


# ---------------------------------------------------------------------------
# logs.py — extract_logs
# ---------------------------------------------------------------------------


def test_get_default_log_path_is_under_hermes_home(logs_modules):
    """get_default_log_path returns the module global (redirected in fixture)."""
    assert logs_modules.logs.get_default_log_path() == logs_modules.log_dir


def test_parse_since():
    """_parse_since returns midnight of the given day."""
    from logs import _parse_since

    dt = _parse_since("2026-06-15")
    assert dt == datetime(2026, 6, 15, 0, 0, 0)


def test_extract_logs_missing_dir_returns_empty(monkeypatch, tmp_path):
    """A non-existent log dir yields an empty list."""
    from logs import extract_logs

    assert extract_logs(log_path=tmp_path / "nope") == []


def test_extract_logs_parses_plugin_entries(logs_modules):
    """Plugin entries matching the pattern are extracted with metadata."""
    agent_log = logs_modules.log_dir / "agent.log"
    agent_log.write_text(
        "\n".join(
            [
                "2026-06-22 10:00:00,111 INFO other.logger unrelated line",
                _plugin_log_line("2026-06-22 10:01:00", "WARNING", "CONFIG CHANGED"),
                _plugin_log_line("2026-06-22 10:02:00", "INFO", "loaded 3 patterns"),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    entries = logs_modules.logs.extract_logs(log_path=logs_modules.log_dir)
    assert len(entries) == 2
    assert all(e["level"] in ("WARNING", "INFO") for e in entries)
    # earliest first
    assert entries[0]["message"] == "CONFIG CHANGED"
    assert entries[1]["message"] == "loaded 3 patterns"
    assert entries[0]["source"] == "agent.log"


def test_extract_logs_level_filter(logs_modules):
    """Minimum level excludes lower-severity entries."""
    agent_log = logs_modules.log_dir / "agent.log"
    agent_log.write_text(
        "\n".join(
            [
                _plugin_log_line("2026-06-22 10:00:00", "INFO", "loaded 1"),
                _plugin_log_line("2026-06-22 10:01:00", "WARNING", "config changed"),
                _plugin_log_line("2026-06-22 10:02:00", "ERROR", "boom"),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    entries = logs_modules.logs.extract_logs(
        log_path=logs_modules.log_dir,
        level="WARNING",
    )
    levels = {e["level"] for e in entries}
    assert levels == {"WARNING", "ERROR"}


def test_extract_logs_since_filter(logs_modules):
    """since (YYYY-MM-DD) excludes earlier entries."""
    agent_log = logs_modules.log_dir / "agent.log"
    agent_log.write_text(
        "\n".join(
            [
                _plugin_log_line("2026-06-20 10:00:00", "INFO", "old"),
                _plugin_log_line("2026-06-22 10:00:00", "INFO", "new"),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    entries = logs_modules.logs.extract_logs(
        log_path=logs_modules.log_dir,
        since="2026-06-21",
    )
    assert len(entries) == 1
    assert entries[0]["message"] == "new"


def test_extract_logs_limit_returns_most_recent(logs_modules):
    """limit returns the most recent N after chronological sort."""
    agent_log = logs_modules.log_dir / "agent.log"
    lines = [_plugin_log_line(f"2026-06-22 10:0{i}:00", "INFO", f"m{i}") for i in range(5)]
    agent_log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    entries = logs_modules.logs.extract_logs(
        log_path=logs_modules.log_dir,
        limit=2,
    )
    assert len(entries) == 2
    assert [e["message"] for e in entries] == ["m3", "m4"]


def test_extract_logs_merges_match_log(logs_modules):
    """The dedicated match log is merged into the results with level MATCH."""
    agent_log = logs_modules.log_dir / "agent.log"
    agent_log.write_text(
        _plugin_log_line("2026-06-22 10:00:00", "INFO", "loaded") + "\n",
        encoding="utf-8",
    )
    _write_match_line(logs_modules.match_log, "2026-06-22T09:00:00", command="cmd")

    entries = logs_modules.logs.extract_logs(log_path=logs_modules.log_dir)
    levels = [e["level"] for e in entries]
    assert "INFO" in levels
    assert "MATCH" in levels
    # match entry sorted before the later INFO entry
    match_entry = next(e for e in entries if e["level"] == "MATCH")
    assert "[BLOCK]" in match_entry["message"]


def test_extract_logs_excludes_match_log_from_plugin_scan(logs_modules):
    """The match log file is not double-counted as a plugin-log source."""
    # Write a valid match entry, and the match log filename must NOT be parsed
    # by the *.log plugin-line scanner (only by read_match_log_entries).
    _write_match_line(logs_modules.match_log, "2026-06-22T09:00:00")
    entries = logs_modules.logs.extract_logs(log_path=logs_modules.log_dir)
    # Exactly one entry, from the match log reader (not duplicated by the
    # generic scanner which would have produced zero matches anyway).
    assert len(entries) == 1
    assert entries[0]["level"] == "MATCH"


# ---------------------------------------------------------------------------
# logs.py — format_log_entries
# ---------------------------------------------------------------------------


def test_format_log_entries_labels_plugin_and_match(logs_modules):
    """Plugin entries render as [Plugin], match entries as [Match]."""
    entries = [
        {
            "timestamp": "2026-06-22 10:00:00",
            "level": "INFO",
            "message": "hi",
            "source": "agent.log",
        },
        {
            "timestamp": "2026-06-22 10:01:00",
            "level": "MATCH",
            "message": "blocked",
            "source": "custom-dangerous-patterns.log",
        },
    ]
    out = logs_modules.logs.format_log_entries(entries)
    assert any("[Plugin]" in t.plain for t in out)
    assert any("[Match]" in t.plain for t in out)
    # source filename appears
    assert any("agent.log" in t.plain for t in out)


def test_format_log_entries_empty_message():
    """No entries yields the not-found placeholder as Text."""
    from logs import format_log_entries

    out = format_log_entries([])
    assert len(out) == 1
    assert "No plugin-specific log entries" in out[0].plain


# ---------------------------------------------------------------------------
# logs.py — follow_logs (early returns + clean interrupt exit)
# ---------------------------------------------------------------------------


def test_follow_logs_missing_dir_prints_message(monkeypatch, tmp_path, capsys):
    """A missing log dir prints a message and returns without blocking."""
    from logs import follow_logs

    follow_logs(log_path=tmp_path / "missing")
    captured = capsys.readouterr()
    assert "not found" in captured.out


def test_follow_logs_no_log_files(monkeypatch, tmp_path, capsys):
    """An empty log dir prints a message and returns without blocking."""
    from logs import follow_logs

    follow_logs(log_path=tmp_path)
    captured = capsys.readouterr()
    assert "No *.log files" in captured.out


def test_follow_logs_exits_cleanly_on_interrupt(monkeypatch, tmp_path, capsys):
    """A KeyboardInterrupt from the tail loop exits cleanly (Ctrl-C path).

    Real tail blocks on time.sleep; we monkeypatch sleep to raise
    KeyboardInterrupt on first call so the open/seek/readline path runs
    once and then unwinds via the existing `except KeyboardInterrupt`.
    This guards the 0.3.3 fix (ValueError on Ctrl-C in follow mode).
    """
    import logs

    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    (log_dir / "agent.log").write_text(
        _plugin_log_line("2026-06-22 10:00:00", "INFO", "loaded") + "\n",
        encoding="utf-8",
    )

    def _boom(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr("time.sleep", _boom)

    # Must return, not raise.
    logs.follow_logs(log_path=log_dir)
    captured = capsys.readouterr()
    assert "Following" in captured.out


# ---------------------------------------------------------------------------
# Source, format and lifecycle contracts (plan 026)
# ---------------------------------------------------------------------------
#
# Every test uses inert log text in tmp dirs; nothing executes a command and
# follow mode is driven by a finite monkeypatched sleep, never a real tail.


def _append(path: Path, text: str) -> None:
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(text)


def _drive_follow(monkeypatch, actions):
    """Replace time.sleep so each poll is followed by one scripted action.

    ``actions`` is a list of callables; after they are exhausted sleep raises
    KeyboardInterrupt, which is follow's normal Ctrl-C exit.
    """
    remaining = list(actions)

    def fake_sleep(_seconds):
        if remaining:
            remaining.pop(0)()
            return
        raise KeyboardInterrupt

    monkeypatch.setattr("time.sleep", fake_sleep)


# --- source isolation ------------------------------------------------------


def test_log_source_contract_explicit_dir_ignores_other_match_log(logs_modules, tmp_path):
    """An explicit log_path never merges another home's match records."""
    other_dir = tmp_path / "other" / "logs"
    other_dir.mkdir(parents=True)
    other_match = other_dir / "custom-dangerous-patterns.log"
    _write_match_line(other_match, "2026-06-22T09:00:00", command="other-cmd")
    _write_match_line(logs_modules.match_log, "2026-06-22T10:00:00", command="global-cmd")

    entries = logs_modules.logs.extract_logs(log_path=other_dir)

    assert [e["level"] for e in entries] == ["MATCH"]
    assert "other-cmd" in entries[0]["message"]
    assert all("global-cmd" not in e["message"] for e in entries)


def test_log_source_contract_default_reads_shared_match_log(logs_modules):
    """The default path resolves through the shared log-directory helper."""
    _write_match_line(logs_modules.match_log, "2026-06-22T10:00:00", command="default-cmd")

    entries = logs_modules.logs.extract_logs()

    assert len(entries) == 1
    assert "default-cmd" in entries[0]["message"]


def test_log_source_contract_read_match_entries_explicit_path(logs_modules, tmp_path):
    """The match reader's optional path selects only that file."""
    _write_match_line(logs_modules.match_log, "2026-06-22T10:00:00", command="global-cmd")
    other_match = tmp_path / "elsewhere.log"
    _write_match_line(other_match, "2026-06-22T11:00:00", command="elsewhere-cmd")

    explicit = logs_modules.logfile.read_match_log_entries(path=other_match)

    assert len(explicit) == 1
    assert "elsewhere-cmd" in explicit[0]["message"]
    assert explicit[0]["source"] == "elsewhere.log"


def test_log_source_contract_two_homes_stay_separate(logs_modules, tmp_path):
    """Standard-log entries follow the selected directory too."""
    home_a = tmp_path / "a"
    home_b = tmp_path / "b"
    for home, message in ((home_a, "from-a"), (home_b, "from-b")):
        home.mkdir()
        (home / "agent.log").write_text(
            _plugin_log_line("2026-06-22 10:00:00", "INFO", message) + "\n",
            encoding="utf-8",
        )

    entries_a = logs_modules.logs.extract_logs(log_path=home_a)
    entries_b = logs_modules.logs.extract_logs(log_path=home_b)

    assert [e["message"] for e in entries_a] == ["from-a"]
    assert [e["message"] for e in entries_b] == ["from-b"]


# --- date parsing ----------------------------------------------------------


def test_log_source_contract_fractional_timestamp_since(logs_modules):
    """A millisecond suffix is parsed, not silently exempted from --since."""
    (logs_modules.log_dir / "agent.log").write_text(
        _plugin_log_line("2026-06-20 10:00:00,123", "INFO", "old")
        + "\n"
        + _plugin_log_line("2026-06-22 10:00:00,456", "INFO", "new")
        + "\n",
        encoding="utf-8",
    )

    entries = logs_modules.logs.extract_logs(log_path=logs_modules.log_dir, since="2026-06-21")

    assert [e["message"] for e in entries] == ["new"]


def test_log_source_contract_invalid_timestamp_not_treated_as_recent(logs_modules):
    """An unparseable timestamp is dropped by a date filter, never kept as new."""
    (logs_modules.log_dir / "agent.log").write_text(
        _plugin_log_line("2026-13-40 10:00:00", "INFO", "broken")
        + "\n"
        + _plugin_log_line("2026-06-22 10:00:00", "INFO", "ok")
        + "\n",
        encoding="utf-8",
    )

    entries = logs_modules.logs.extract_logs(log_path=logs_modules.log_dir, since="2026-06-21")

    assert [e["message"] for e in entries] == ["ok"]


def test_log_source_contract_timezone_record_normalized(logs_modules):
    """A timezone-bearing match record parses and compares on the local clock."""
    _write_match_line(logs_modules.match_log, "2026-06-22T09:00:00.123456+02:00", command="tz-cmd")

    included = logs_modules.logfile.read_match_log_entries(since_dt=datetime(2020, 1, 1))
    excluded = logs_modules.logfile.read_match_log_entries(since_dt=datetime(2030, 1, 1))

    assert len(included) == 1
    assert included[0]["timestamp"].endswith(",123")
    assert excluded == []


# --- limits ----------------------------------------------------------------


def test_log_source_contract_limit_zero_returns_none(logs_modules):
    """limit=0 means no entries, not the whole list."""
    (logs_modules.log_dir / "agent.log").write_text(
        _plugin_log_line("2026-06-22 10:00:00", "INFO", "one") + "\n",
        encoding="utf-8",
    )
    _write_match_line(logs_modules.match_log, "2026-06-22T10:00:00")

    assert logs_modules.logs.extract_logs(log_path=logs_modules.log_dir, limit=0) == []
    assert logs_modules.logfile.read_match_log_entries(limit=0) == []


@pytest.mark.parametrize("reader", ["extract", "match"])
def test_log_source_contract_limit_negative_raises(logs_modules, reader):
    """A negative limit is a caller error in both reader APIs."""
    with pytest.raises(ValueError):
        if reader == "extract":
            logs_modules.logs.extract_logs(log_path=logs_modules.log_dir, limit=-1)
        else:
            logs_modules.logfile.read_match_log_entries(limit=-1)


def test_log_source_contract_limit_one_returns_most_recent(logs_modules):
    """limit=1 keeps exactly the most recent merged entry."""
    (logs_modules.log_dir / "agent.log").write_text(
        _plugin_log_line("2026-06-22 10:00:00", "INFO", "early")
        + "\n"
        + _plugin_log_line("2026-06-22 12:00:00", "INFO", "late")
        + "\n",
        encoding="utf-8",
    )

    entries = logs_modules.logs.extract_logs(log_path=logs_modules.log_dir, limit=1)

    assert [e["message"] for e in entries] == ["late"]


def test_log_source_contract_limit_above_cap_reads_all(logs_modules):
    """A limit over the 10000 cap is capped, not rejected."""
    (logs_modules.log_dir / "agent.log").write_text(
        _plugin_log_line("2026-06-22 10:00:00", "INFO", "a")
        + "\n"
        + _plugin_log_line("2026-06-22 10:01:00", "INFO", "b")
        + "\n",
        encoding="utf-8",
    )

    entries = logs_modules.logs.extract_logs(log_path=logs_modules.log_dir, limit=10001)

    assert len(entries) == 2


# --- malformed records -----------------------------------------------------


def test_log_source_contract_malformed_records_skipped(logs_modules):
    """Bad JSONL roots, timestamps and nested types are skipped, never shown raw."""
    good = json.dumps(
        {
            "timestamp": "2026-06-01T10:00:00",
            "type": "block",
            "command": "good",
            "pattern": {"description": "d", "regex": "r"},
        }
    )
    logs_modules.match_log.write_text(
        "not json at all\n"
        + json.dumps([1, 2, 3])
        + "\n"
        + json.dumps({"timestamp": "2026-06-01T10:00:00", "pattern": "not-a-map"})
        + "\n"
        + json.dumps({"timestamp": "2026-06-01T10:00:00", "type": 5})
        + "\n"
        + json.dumps({"timestamp": "not-a-date", "type": "block"})
        + "\n"
        + good
        + "\n",
        encoding="utf-8",
    )

    entries = logs_modules.logfile.read_match_log_entries()

    assert len(entries) == 1
    assert "good" in entries[0]["message"]
    assert "not-a-map" not in entries[0]["message"]


# --- mixed sources ---------------------------------------------------------


def test_log_source_contract_mixed_sources_sorted(logs_modules):
    """Standard and match entries merge into one chronological sequence."""
    (logs_modules.log_dir / "agent.log").write_text(
        _plugin_log_line("2026-06-22 10:00:00", "INFO", "standard-early")
        + "\n"
        + _plugin_log_line("2026-06-22 12:00:00", "INFO", "standard-late")
        + "\n",
        encoding="utf-8",
    )
    _write_match_line(logs_modules.match_log, "2026-06-22T11:00:00", command="match-mid")

    entries = logs_modules.logs.extract_logs(log_path=logs_modules.log_dir)

    assert [e["level"] for e in entries] == ["INFO", "MATCH", "INFO"]
    assert "match-mid" in entries[1]["message"]


# --- follow ----------------------------------------------------------------


def test_log_source_contract_follow_both_formats(logs_modules, monkeypatch, capsys):
    """Follow prints standard and match entries, including a new match log."""
    agent = logs_modules.log_dir / "agent.log"
    agent.write_text("", encoding="utf-8")

    def write_both():
        _append(agent, _plugin_log_line("2026-06-22 10:00:00", "INFO", "std-msg") + "\n")
        _write_match_line(logs_modules.match_log, "2026-06-22T11:00:00", command="match-msg")

    _drive_follow(monkeypatch, [write_both])

    logs_modules.logs.follow_logs(log_path=logs_modules.log_dir)

    out = capsys.readouterr().out
    assert "[Plugin] std-msg" in out
    assert "[Match]" in out and "match-msg" in out


def test_log_source_contract_follow_no_duplicates(logs_modules, monkeypatch, capsys):
    """A line appended once is printed once, across several polls."""
    agent = logs_modules.log_dir / "agent.log"
    agent.write_text("", encoding="utf-8")
    _drive_follow(
        monkeypatch,
        [
            lambda: _append(agent, _plugin_log_line("2026-06-22 10:00:00", "INFO", "once") + "\n"),
            lambda: None,
            lambda: None,
        ],
    )

    logs_modules.logs.follow_logs(log_path=logs_modules.log_dir)

    assert capsys.readouterr().out.count("once") == 1


def test_log_source_contract_follow_rotation_recreation(logs_modules, monkeypatch, capsys):
    """A rotated-and-recreated file is read from the start under its new inode."""
    agent = logs_modules.log_dir / "agent.log"
    agent.write_text(
        _plugin_log_line("2026-06-22 09:00:00", "INFO", "before-follow") + "\n",
        encoding="utf-8",
    )

    def rotate():
        agent.rename(logs_modules.log_dir / "agent.log.1")
        agent.write_text(
            _plugin_log_line("2026-06-22 10:00:00", "INFO", "after-rotation") + "\n",
            encoding="utf-8",
        )

    _drive_follow(monkeypatch, [rotate])

    logs_modules.logs.follow_logs(log_path=logs_modules.log_dir)

    out = capsys.readouterr().out
    assert "after-rotation" in out
    assert "before-follow" not in out  # existing content starts at EOF


def test_log_source_contract_follow_truncation_resets(logs_modules, monkeypatch, capsys):
    """An in-place truncation resets the offset instead of stalling."""
    agent = logs_modules.log_dir / "agent.log"
    agent.write_text(
        _plugin_log_line("2026-06-22 09:00:00", "INFO", "old-long-content")
        + "\n"
        + _plugin_log_line("2026-06-22 09:01:00", "INFO", "old-more-content")
        + "\n",
        encoding="utf-8",
    )

    def truncate():
        agent.write_text(
            _plugin_log_line("2026-06-22 10:00:00", "INFO", "short") + "\n",
            encoding="utf-8",
        )

    _drive_follow(monkeypatch, [truncate])

    logs_modules.logs.follow_logs(log_path=logs_modules.log_dir)

    assert "short" in capsys.readouterr().out


def test_log_source_contract_follow_partial_line_buffered(logs_modules, monkeypatch, capsys):
    """A partial final line is held until its newline arrives."""
    agent = logs_modules.log_dir / "agent.log"
    agent.write_text("", encoding="utf-8")
    full = _plugin_log_line("2026-06-22 10:00:00", "INFO", "complete-message")
    half = len(full) // 2

    _drive_follow(
        monkeypatch,
        [
            lambda: _append(agent, full[:half]),
            lambda: _append(agent, full[half:] + "\n"),
        ],
    )

    logs_modules.logs.follow_logs(log_path=logs_modules.log_dir)

    out = capsys.readouterr().out
    assert out.count("complete-message") == 1
    assert "complete-messag" not in out.replace("complete-message", "")


def test_log_source_contract_follow_level_filter(logs_modules, monkeypatch, capsys):
    """Follow applies the standard severity filter to standard records."""
    agent = logs_modules.log_dir / "agent.log"
    agent.write_text("", encoding="utf-8")

    def write_levels():
        _append(agent, _plugin_log_line("2026-06-22 10:00:00", "INFO", "info-msg") + "\n")
        _append(agent, _plugin_log_line("2026-06-22 10:01:00", "ERROR", "error-msg") + "\n")

    _drive_follow(monkeypatch, [write_levels])

    logs_modules.logs.follow_logs(log_path=logs_modules.log_dir, level="ERROR")

    out = capsys.readouterr().out
    assert "error-msg" in out
    assert "info-msg" not in out


def test_log_source_contract_follow_since_filter(logs_modules, monkeypatch, capsys):
    """Follow applies the date filter to both record formats."""
    agent = logs_modules.log_dir / "agent.log"
    agent.write_text("", encoding="utf-8")

    def write_dates():
        _append(agent, _plugin_log_line("2026-06-20 10:00:00", "INFO", "too-old") + "\n")
        _append(agent, _plugin_log_line("2026-06-22 10:00:00", "INFO", "recent") + "\n")
        _write_match_line(logs_modules.match_log, "2026-06-20T10:00:00", command="match-old")
        _write_match_line(logs_modules.match_log, "2026-06-22T10:00:00", command="match-new")

    _drive_follow(monkeypatch, [write_dates])

    logs_modules.logs.follow_logs(log_path=logs_modules.log_dir, since="2026-06-21")

    out = capsys.readouterr().out
    assert "recent" in out and "match-new" in out
    assert "too-old" not in out and "match-old" not in out


def test_log_source_contract_follow_clean_interrupt(logs_modules, monkeypatch, capsys):
    """Interrupt exits cleanly and prints nothing after it."""
    agent = logs_modules.log_dir / "agent.log"
    agent.write_text("", encoding="utf-8")

    _drive_follow(monkeypatch, [])

    logs_modules.logs.follow_logs(log_path=logs_modules.log_dir)

    out = capsys.readouterr().out
    assert "Following" in out


# ---------------------------------------------------------------------------
# Bounded selection (plan 065)
# ---------------------------------------------------------------------------
#
# Characterizes the existing "merge, stable-sort by timestamp, keep the last
# limit" contract with an independent oracle before the readers are bounded.
# Inert log text only; nothing executes a represented command.


def _oracle(entries: list[dict], limit: int) -> list[dict]:
    """Independent stable timestamp sort + final slice; zero handled."""
    if limit < 0:
        raise ValueError("limit must be zero or greater")
    if limit == 0:
        return []
    limit = min(limit, 10000)
    return sorted(entries, key=lambda entry: entry["timestamp"])[-limit:]


def _match_oracle(logs_modules, path: Path, limit: int = 100, since_dt=None) -> list[dict]:
    entries = []
    if not path.is_file():
        return []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        entry = logs_modules.logfile.parse_match_log_line(line, source=path.name)
        if entry is None:
            continue
        entry_dt = entry.pop("_dt")
        if since_dt is not None and entry_dt < since_dt:
            continue
        entries.append(entry)
    return _oracle(entries, limit)


def _extract_oracle(
    logs_modules,
    log_path: Path,
    limit: int = 100,
    level: str | None = None,
    since: str | None = None,
    include_match_log: bool = True,
) -> list[dict]:
    entries: list[dict] = []
    min_rank = logs_modules.logs._min_level_rank(level)
    since_dt = logs_modules.logs._parse_since(since) if since else None
    files = sorted(
        [
            f
            for f in log_path.glob("*.log")
            if f.is_file() and f.name != "custom-dangerous-patterns.log"
        ],
        key=lambda p: p.stat().st_mtime,
    )
    for log_file in files:
        for line in log_file.read_text(encoding="utf-8", errors="replace").splitlines():
            entry = logs_modules.logs._parse_standard_line(line)
            if entry is None:
                continue
            entry_dt = entry.pop("_dt")
            if logs_modules.logs._LEVEL_RANK.get(entry["level"], 0) < min_rank:
                continue
            if since_dt is not None and (entry_dt is None or entry_dt < since_dt):
                continue
            entry["source"] = log_file.name
            entries.append(entry)
    if include_match_log:
        entries.extend(
            _match_oracle(
                logs_modules,
                log_path / "custom-dangerous-patterns.log",
                limit=limit,
                since_dt=since_dt,
            )
        )
    return _oracle(entries, limit)


def _seed_match_history(logs_modules) -> None:
    """Unsorted timestamps, ties with different messages, and malformed lines."""
    stamps = [
        "2026-06-01T10:03:00",
        "2026-06-01T10:01:00",
        "2026-06-01T10:03:00",
        "2026-06-01T10:00:00",
        "2026-06-01T10:02:00",
        "2026-06-01T10:03:00",
    ]
    with open(logs_modules.match_log, "a", encoding="utf-8") as handle:
        for index, stamp in enumerate(stamps):
            handle.write(
                json.dumps(
                    {
                        "timestamp": stamp,
                        "type": "block",
                        "command": f"cmd-{index}",
                        "pattern": {"description": "d", "regex": "r"},
                    }
                )
                + "\n"
            )
        handle.write("not json\n")
        handle.write(json.dumps({"timestamp": "not-a-date"}) + "\n")


@pytest.mark.parametrize("limit", [0, 1, 3, 10001])
def test_bounded_selection_match_reader_matches_oracle(logs_modules, limit):
    """The match reader equals the stable sort + slice for every limit shape."""
    _seed_match_history(logs_modules)

    entries = logs_modules.logfile.read_match_log_entries(limit=limit)

    assert entries == _match_oracle(logs_modules, logs_modules.match_log, limit=limit)


def test_bounded_selection_match_reader_since_and_explicit_path(logs_modules, tmp_path):
    """Date filtering and an explicit path stay isolated and match the oracle."""
    _seed_match_history(logs_modules)
    other = tmp_path / "elsewhere.log"
    _write_match_line(other, "2026-06-02T09:00:00", command="other-old")
    _write_match_line(other, "2026-06-02T11:00:00", command="other-new")
    since = datetime(2026, 6, 2, 10, 0, 0)

    entries = logs_modules.logfile.read_match_log_entries(limit=5, since_dt=since, path=other)

    assert entries == _match_oracle(logs_modules, other, limit=5, since_dt=since)
    assert [entry["source"] for entry in entries] == ["elsewhere.log"]
    assert "other-new" in entries[0]["message"]


def _seed_standard_history(logs_modules) -> None:
    """Two files with distinct mtimes, unsorted entries and a cross-source tie."""
    early = logs_modules.log_dir / "alpha.log"
    late = logs_modules.log_dir / "beta.log"
    early.write_text(
        _plugin_log_line("2026-06-22 10:04:00", "INFO", "a-late")
        + "\n"
        + _plugin_log_line("2026-06-22 10:01:00", "INFO", "a-early")
        + "\n"
        + _plugin_log_line("2026-06-22 10:02:00", "INFO", "tie")
        + "\n"
        + "2026-06-22 10:02:00 INFO other.logger unrelated\n",
        encoding="utf-8",
    )
    late.write_text(
        _plugin_log_line("2026-06-22 10:02:00", "WARNING", "tie")
        + "\n"
        + _plugin_log_line("2026-06-22 09:59:00", "INFO", "b-oldest")
        + "\n",
        encoding="utf-8",
    )
    os.utime(early, (100, 100))
    os.utime(late, (200, 200))


@pytest.mark.parametrize("limit", [0, 1, 3, 4, 10001])
def test_bounded_selection_extract_matches_oracle(logs_modules, limit):
    """Merged extraction equals the oracle over actual scan order."""
    _seed_standard_history(logs_modules)
    _seed_match_history(logs_modules)

    entries = logs_modules.logs.extract_logs(log_path=logs_modules.log_dir, limit=limit)

    assert entries == _extract_oracle(logs_modules, logs_modules.log_dir, limit=limit)


def test_bounded_selection_extract_filters(logs_modules):
    """Level, since and include_match_log narrow the same oracle."""
    _seed_standard_history(logs_modules)
    _seed_match_history(logs_modules)

    filtered = logs_modules.logs.extract_logs(
        log_path=logs_modules.log_dir,
        limit=3,
        level="WARNING",
        since="2026-06-22",
        include_match_log=False,
    )

    assert filtered == _extract_oracle(
        logs_modules,
        logs_modules.log_dir,
        limit=3,
        level="WARNING",
        since="2026-06-22",
        include_match_log=False,
    )
    assert all(entry["level"] == "WARNING" for entry in filtered)


def test_bounded_selection_fewer_results_than_requested(logs_modules):
    """A limit above the history keeps every qualifying record, in order."""
    _write_match_line(logs_modules.match_log, "2026-06-01T10:00:00", command="one")
    _write_match_line(logs_modules.match_log, "2026-06-01T09:00:00", command="two")

    entries = logs_modules.logfile.read_match_log_entries(limit=100)

    assert [entry["timestamp"] for entry in entries] == sorted(
        entry["timestamp"] for entry in entries
    )
    assert len(entries) == 2


def test_bounded_selection_missing_sources(logs_modules, tmp_path):
    """Missing match log and log directory both yield an empty selection."""
    assert logs_modules.logfile.read_match_log_entries() == []
    assert logs_modules.logs.extract_logs(log_path=tmp_path / "missing") == []


@pytest.mark.parametrize("reader", ["extract", "match"])
def test_bounded_selection_negative_limit_raises(logs_modules, reader):
    """Negative limits keep raising before any selection."""
    with pytest.raises(ValueError):
        if reader == "extract":
            logs_modules.logs.extract_logs(log_path=logs_modules.log_dir, limit=-1)
        else:
            logs_modules.logfile.read_match_log_entries(limit=-1)


def test_bounded_retention_selector_peak_and_oracle(logs_modules):
    """The selector retains at most K entries and equals the oracle on ties."""
    bounded = logs_modules.logfile._BoundedEntries
    peaks = []

    class Tracked(bounded):
        def offer(self, entry):
            super().offer(entry)
            peaks.append(len(self._heap))

    entries = [
        {"timestamp": f"2026-06-01 00:00:{index % 17:02d}", "message": f"m{index}"}
        for index in range(50000)
    ]
    selector = Tracked(7)
    for entry in entries:
        selector.offer(entry)

    assert peaks
    assert max(peaks) <= 7
    assert selector.entries() == _oracle(entries, 7)


def _stream_probe(monkeypatch, module, parser_name, selector_module):
    """Track parsed objects created vs offered; return the peak backlog."""
    created = 0
    offered = 0
    peak = 0
    bounded = selector_module._BoundedEntries
    real_parse = getattr(module, parser_name)

    class Probe(bounded):
        def offer(self, entry):
            nonlocal offered, peak
            offered += 1
            peak = max(peak, created - offered)
            super().offer(entry)

    def parse(*args, **kwargs):
        nonlocal created
        entry = real_parse(*args, **kwargs)
        if entry is not None:
            created += 1
        return entry

    monkeypatch.setattr(selector_module, "_BoundedEntries", Probe)
    monkeypatch.setattr(module, parser_name, parse)
    return lambda: peak


def test_bounded_retention_match_reader_streams(logs_modules, monkeypatch):
    """The match reader never holds the parsed history before selecting."""
    peak = _stream_probe(
        monkeypatch, logs_modules.logfile, "parse_match_log_line", logs_modules.logfile
    )
    with open(logs_modules.match_log, "a", encoding="utf-8") as handle:
        for index in range(10000):
            handle.write(
                json.dumps(
                    {
                        "timestamp": f"2026-06-01T10:{index % 60:02d}:00",
                        "type": "block",
                        "command": f"cmd-{index}",
                        "pattern": {"description": "d", "regex": "r"},
                    }
                )
                + "\n"
            )

    entries = logs_modules.logfile.read_match_log_entries(limit=7)

    assert len(entries) == 7
    assert peak() < 100


def test_bounded_retention_extract_reader_streams(logs_modules, monkeypatch):
    """The merged reader streams standard records into the selector."""
    peak = _stream_probe(
        monkeypatch, logs_modules.logs, "_parse_standard_line", logs_modules.logfile
    )
    agent_log = logs_modules.log_dir / "agent.log"
    agent_log.write_text(
        "\n".join(
            _plugin_log_line(f"2026-06-22 10:{index % 60:02d}:00", "INFO", f"m{index}")
            for index in range(10000)
        )
        + "\n",
        encoding="utf-8",
    )

    entries = logs_modules.logs.extract_logs(
        log_path=logs_modules.log_dir, limit=7, include_match_log=False
    )

    assert len(entries) == 7
    assert peak() < 100
