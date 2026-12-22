"""Unit tests for activation records and policy identity (plan 062).

Everything here uses disposable homes and inert ``echo`` rules: no represented
command is executed and no approval gate is opened.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import os
import re
import subprocess
import sys
import types
from pathlib import Path

import pytest

# Real process facts (signal zero, /proc tokens) are only safe to assert on
# POSIX; the non_posix tests cover the unsupported branch explicitly.
_POSIX_ONLY = pytest.mark.skipif(
    os.name != "posix", reason="requires real POSIX process liveness probes"
)


@pytest.fixture
def activation_module(monkeypatch):
    """Import config, patterns and activation under the plugin package."""
    plugin_dir = Path(__file__).resolve().parent.parent

    pkg = types.ModuleType("hermes_plugins")
    pkg.__path__ = [str(plugin_dir)]
    monkeypatch.setitem(sys.modules, "hermes_plugins", pkg)

    for name in ("config", "patterns", "activation"):
        spec = importlib.util.spec_from_file_location(
            f"hermes_plugins.{name}",
            plugin_dir / f"{name}.py",
        )
        mod = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, f"hermes_plugins.{name}", mod)
        spec.loader.exec_module(mod)

    return sys.modules["hermes_plugins.activation"]


def _rules(*items: tuple[str, str]):
    return [(re.compile(pattern), description) for pattern, description in items]


def _config_dir(tmp_path: Path) -> Path:
    path = tmp_path / "policy"
    path.mkdir()
    return path


def _identities(activation_module, block=(), deny=()):
    return activation_module.policy_identities(_rules(*block), _rules(*deny))


def _record(
    pid: int,
    *,
    revision: str = "policy:000000000000",
    block_keys=(),
    deny_keys=(),
    start_token="linux:1",
    started_at="2026-12-20T09:58:12Z",
    profile="default",
    schema=1,
    recorded_at="2026-12-20T10:02:44Z",
):
    return {
        "schema": schema,
        "pid": pid,
        "profile": profile,
        "plugin_version": "test",
        "revision": revision,
        "block_keys": list(block_keys),
        "deny_keys": list(deny_keys),
        "start_token": start_token,
        "started_at": started_at,
        "recorded_at": recorded_at,
    }


def _write_record(activation_module, config_path: Path, record: dict) -> Path:
    directory = activation_module.activation_dir(config_path)
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"{record['pid']}.json"
    target.write_text(json.dumps(record), encoding="utf-8")
    return target


def _dead_pid() -> int:
    process = subprocess.Popen([sys.executable, "-c", "pass"])
    process.wait()
    return process.pid


def _foreign_pid(offset: int = 1) -> int:
    """A positive pid that cannot be this test process's own."""
    return os.getpid() + offset


# ---------------------------------------------------------------------------
# Policy identity and revision
# ---------------------------------------------------------------------------


def test_revision_tracks_block_order_and_collapses_duplicates(activation_module):
    first = _identities(
        activation_module,
        block=[(r"\becho\b", "Echo"), (r"\baws\b", "AWS")],
        deny=[(r"\bruby\b", "Ruby")],
    )
    reordered = _identities(
        activation_module,
        block=[(r"\baws\b", "AWS"), (r"\becho\b", "Echo"), (r"\baws\b", "AWS again")],
        deny=[(r"\bruby\b", "Ruby"), (r"\bruby\b", "Ruby again")],
    )
    duplicated = _identities(
        activation_module,
        block=[(r"\becho\b", "Echo"), (r"\baws\b", "AWS"), (r"\baws\b", "AWS again")],
        deny=[(r"\bruby\b", "Ruby"), (r"\bruby\b", "Ruby again")],
    )
    # Reordering overlapping block rules changes the first match, so the
    # revision must change even though the key SET is identical.
    assert first["revision"] != reordered["revision"]
    assert first["block_keys"] == reordered["block_keys"] == sorted(first["block_keys"])
    # A duplicate after the first occurrence adds no enforcement.
    assert first["revision"] == duplicated["revision"]
    assert first["block_count"] == 2
    assert first["deny_count"] == 1


def test_revision_changes_when_block_rule_changes(activation_module):
    before = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    after = _identities(activation_module, block=[(r"\becho\s+hi\b", "Echo hi")])
    assert before["revision"] != after["revision"]


def test_revision_changes_when_deny_rule_changes(activation_module):
    before = _identities(activation_module, deny=[(r"\becho\b", "Echo")])
    after = _identities(activation_module, deny=[(r"\becho\s+deny\b", "Echo deny")])
    assert before["revision"] != after["revision"]


def test_revision_ignores_description_edits(activation_module):
    before = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    after = _identities(activation_module, block=[(r"\becho\b", "Renamed label")])
    assert before["revision"] == after["revision"]


def test_revision_keeps_block_and_deny_distinct(activation_module):
    as_block = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    as_deny = _identities(activation_module, deny=[(r"\becho\b", "Echo")])
    assert as_block["revision"] != as_deny["revision"]
    assert as_block["block_keys"] == as_deny["deny_keys"]


def test_revision_ignores_disabled_entries(activation_module):
    policy = {
        "patterns": [
            {"pattern": r"\becho\b", "description": "Echo", "enabled": True},
            {"pattern": r"\baws\b", "description": "AWS", "enabled": False},
        ],
        "deny_patterns": [],
    }
    identities = activation_module.identities_for_config(policy)
    enabled_only = activation_module.identities_for_config(
        {"patterns": [{"pattern": r"\becho\b", "description": "Echo"}], "deny_patterns": []}
    )
    assert identities["revision"] == enabled_only["revision"]
    assert identities["block_count"] == 1


# ---------------------------------------------------------------------------
# Block precedence in the revision (plan 071)
# ---------------------------------------------------------------------------
#
# The first matching block rule selects the approval key, so the revision
# follows first-occurrence order. It is still a set for counts and
# missing/extra, and deny order stays canonical.


def _first_match_key(activation_module, rules, command: str):
    for regex, _description in rules:
        if regex.search(command):
            return activation_module.rule_key_for(regex.pattern)
    return None


def test_activation_order_first_match_key_changes_on_reversal(activation_module):
    broad = (r"\becho\b", "Broad echo")
    narrow = (r"\becho\s+deny\b", "Narrow echo")

    assert _first_match_key(
        activation_module, _rules(broad, narrow), "echo deny"
    ) == activation_module.rule_key_for(broad[0])
    assert _first_match_key(
        activation_module, _rules(narrow, broad), "echo deny"
    ) == activation_module.rule_key_for(narrow[0])


def test_activation_order_reversal_changes_revision_not_key_set(activation_module):
    broad = (r"\becho\b", "Broad echo")
    narrow = (r"\becho\s+deny\b", "Narrow echo")
    forward = _identities(activation_module, block=[broad, narrow])
    reversed_ = _identities(activation_module, block=[narrow, broad])

    assert forward["block_keys"] == reversed_["block_keys"]
    assert forward["block_count"] == reversed_["block_count"] == 2
    assert forward["revision"] != reversed_["revision"]


def test_activation_order_unchanged_block_order_is_stable(activation_module):
    rules = [(r"\becho\b", "Echo"), (r"\baws\b", "AWS")]
    assert (
        _identities(activation_module, block=rules)["revision"]
        == _identities(activation_module, block=rules)["revision"]
    )


def test_activation_order_deny_order_is_canonical(activation_module):
    forward = _identities(activation_module, deny=[(r"\becho\b", "Echo"), (r"\baws\b", "AWS")])
    reversed_ = _identities(activation_module, deny=[(r"\baws\b", "AWS"), (r"\becho\b", "Echo")])
    assert forward["revision"] == reversed_["revision"]


def test_activation_order_disabled_entries_do_not_shift_order(activation_module):
    enabled = activation_module.identities_for_config(
        {
            "patterns": [
                {"pattern": r"\becho\b", "description": "Echo"},
                {"pattern": r"\baws\b", "description": "AWS"},
            ],
            "deny_patterns": [],
        }
    )
    with_disabled = activation_module.identities_for_config(
        {
            "patterns": [
                {"pattern": r"\becho\b", "description": "Echo"},
                {"pattern": r"\bruby\b", "description": "Ruby", "enabled": False},
                {"pattern": r"\baws\b", "description": "AWS"},
            ],
            "deny_patterns": [],
        }
    )
    assert enabled["revision"] == with_disabled["revision"]


# ---------------------------------------------------------------------------
# Record location, round-trip and rejection
# ---------------------------------------------------------------------------


def test_activation_dir_inside_directory_config(activation_module, tmp_path):
    config_path = _config_dir(tmp_path)
    assert activation_module.activation_dir(config_path) == config_path / "activation"


def test_activation_dir_beside_legacy_file(activation_module, tmp_path):
    legacy = tmp_path / "custom-dangerous-patterns.yaml"
    legacy.write_text("patterns: []\n", encoding="utf-8")
    assert (
        activation_module.activation_dir(legacy)
        == tmp_path / "custom-dangerous-patterns.yaml.activation"
    )


def test_record_round_trip(activation_module, tmp_path):
    config_path = _config_dir(tmp_path)
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])

    written = activation_module.write_activation_record(config_path, identities, "0.6.0")
    assert written is not None
    assert written.name == f"{os.getpid()}.json"

    records = activation_module.read_activation_records(config_path)
    assert len(records) == 1
    record = records[0]
    assert record["pid"] == os.getpid()
    assert record["revision"] == identities["revision"]
    assert record["block_keys"] == identities["block_keys"]
    assert record["plugin_version"] == "0.6.0"
    assert record["schema"] == 1


def test_atomic_replacement_leaves_one_valid_file(activation_module, tmp_path):
    config_path = _config_dir(tmp_path)
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])

    activation_module.write_activation_record(config_path, identities, "0.6.0")
    activation_module.write_activation_record(config_path, identities, "0.6.0")

    directory = activation_module.activation_dir(config_path)
    files = list(directory.iterdir())
    assert [entry.suffix for entry in files] == [".json"]
    assert activation_module.read_activation_records(config_path)


def test_malformed_record_is_ignored_without_raising(activation_module, tmp_path):
    config_path = _config_dir(tmp_path)
    directory = activation_module.activation_dir(config_path)
    directory.mkdir()
    (directory / "1.json").write_text("{not json", encoding="utf-8")
    (directory / "2.json").write_text(json.dumps({"schema": 1}), encoding="utf-8")
    (directory / "3.json").write_text(json.dumps([1, 2, 3]), encoding="utf-8")

    assert activation_module.read_activation_records(config_path) == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"revision": "not-a-revision"},
        {"block_keys": ["not-a-key"]},
        {"deny_keys": ["cdp:XYZ"]},
        {"profile": "bad\nname"},
        {"profile": ""},
    ],
)
def test_malformed_identity_fields_are_ignored(activation_module, tmp_path, overrides):
    """Identity fields have a canonical grammar; odd text never reaches output."""
    config_path = _config_dir(tmp_path)
    _write_record(activation_module, config_path, _record(os.getpid(), **overrides))
    assert activation_module.read_activation_records(config_path) == []


def test_unknown_schema_is_ignored(activation_module, tmp_path):
    config_path = _config_dir(tmp_path)
    _write_record(activation_module, config_path, _record(os.getpid(), schema=3))
    assert activation_module.read_activation_records(config_path) == []


def test_oversized_record_is_ignored(activation_module, tmp_path):
    config_path = _config_dir(tmp_path)
    directory = activation_module.activation_dir(config_path)
    directory.mkdir()
    (directory / "1.json").write_text(
        json.dumps(_record(os.getpid(), block_keys=["x" * 100_000])),
        encoding="utf-8",
    )
    assert activation_module.read_activation_records(config_path) == []


def test_write_failure_returns_none_and_logs(activation_module, tmp_path, caplog):
    config_path = _config_dir(tmp_path)
    # A file where the activation directory belongs makes mkdir fail.
    (config_path / "activation").write_text("not a directory", encoding="utf-8")
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])

    with caplog.at_level(logging.WARNING):
        result = activation_module.write_activation_record(config_path, identities, "0.6.0")

    assert result is None
    assert any("could not record" in message for message in caplog.messages)


def test_write_skips_missing_config_path(activation_module, tmp_path):
    """Creating <config>/activation would make a later init think config exists."""
    missing = tmp_path / "not-created"
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])

    assert activation_module.write_activation_record(missing, identities, "0.6.0") is None
    assert not missing.exists()


# ---------------------------------------------------------------------------
# Liveness
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_liveness_live_pid_is_verified(activation_module, tmp_path):
    config_path = _config_dir(tmp_path)
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    token, _started = activation_module.process_start_info(os.getpid())
    _write_record(
        activation_module,
        config_path,
        _record(
            os.getpid(),
            revision=identities["revision"],
            block_keys=identities["block_keys"],
            start_token=token,
        ),
    )

    classified = activation_module.classify_activation_records(config_path, identities)
    assert [record["state"] for record in classified] == ["current"]


def test_liveness_dead_pid_is_omitted(activation_module, tmp_path, monkeypatch):
    config_path = _config_dir(tmp_path)
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    _write_record(activation_module, config_path, _record(4100003))
    monkeypatch.setattr(activation_module, "process_is_alive", lambda pid: False)

    assert activation_module.classify_activation_records(config_path, identities) == []


def test_liveness_pid_reuse_is_omitted(activation_module, tmp_path, monkeypatch):
    config_path = _config_dir(tmp_path)
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    _write_record(
        activation_module,
        config_path,
        _record(4100005, start_token="linux:0"),
    )
    monkeypatch.setattr(activation_module, "process_is_alive", lambda pid: True)
    monkeypatch.setattr(activation_module, "process_start_info", lambda pid: ("linux:1", None))

    assert activation_module.classify_activation_records(config_path, identities) == []


def test_liveness_missing_token_is_unverified(activation_module, tmp_path):
    config_path = _config_dir(tmp_path)
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    _write_record(
        activation_module,
        config_path,
        _record(
            os.getpid(),
            revision=identities["revision"],
            block_keys=identities["block_keys"],
            start_token=None,
            started_at=None,
        ),
    )

    classified = activation_module.classify_activation_records(config_path, identities)
    assert [record["state"] for record in classified] == ["unverified"]


def test_liveness_cross_family_token_is_unverified(activation_module, tmp_path):
    """A ps-written record read where /proc works cannot prove reuse."""
    config_path = _config_dir(tmp_path)
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    _write_record(
        activation_module,
        config_path,
        _record(
            os.getpid(),
            revision=identities["revision"],
            block_keys=identities["block_keys"],
            start_token="ps:some other format",
        ),
    )

    classified = activation_module.classify_activation_records(config_path, identities)
    assert [record["state"] for record in classified] == ["unverified"]


def test_out_of_range_pid_is_not_alive_and_ignored(activation_module, tmp_path, monkeypatch):
    """An impossible pid raises OverflowError; info must not crash."""

    def overflow(_pid, _signal):
        raise OverflowError

    monkeypatch.setattr(activation_module, "_signal_zero_supported", lambda: True)
    monkeypatch.setattr(activation_module.os, "kill", overflow)
    assert activation_module.process_is_alive(2**40) is False

    config_path = _config_dir(tmp_path)
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    _write_record(activation_module, config_path, _record(2**40))

    assert activation_module.classify_activation_records(config_path, identities) == []


def test_permission_error_means_alive(activation_module, monkeypatch):
    monkeypatch.setattr(activation_module, "_signal_zero_supported", lambda: True)

    def deny(_pid, _signal):
        raise PermissionError

    monkeypatch.setattr(activation_module.os, "kill", deny)
    assert activation_module.process_is_alive(1234) is True


# ---------------------------------------------------------------------------
# Non-POSIX liveness (plan 074)
# ---------------------------------------------------------------------------
#
# Windows can terminate the target for signal zero, so process probing is
# unsupported there. A module-local seam stands in for the platform without
# mutating global os.name, and both probes are forbidden during these tests.


def _without_signal_probes(activation_module, monkeypatch):
    """Declare the platform non-POSIX and forbid both process probes."""
    monkeypatch.setattr(activation_module, "_signal_zero_supported", lambda: False, raising=False)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("process probe ran without signal support")

    monkeypatch.setattr(activation_module.os, "kill", forbidden)
    monkeypatch.setattr(activation_module, "process_start_info", forbidden)


def test_non_posix_direct_probe_is_unknown(activation_module, monkeypatch):
    """Signal zero is never sent where it could terminate the target."""
    _without_signal_probes(activation_module, monkeypatch)

    assert activation_module.process_is_alive(os.getpid()) is None
    # Invalid pids stay rejected: no process can have them, no probe needed.
    assert activation_module.process_is_alive(0) is False
    assert activation_module.process_is_alive(True) is False


def test_non_posix_listing_marks_records_unverified(activation_module, tmp_path, monkeypatch):
    config_path = _config_dir(tmp_path)
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    _write_record(
        activation_module,
        config_path,
        _record(
            4100001,
            revision=identities["revision"],
            block_keys=identities["block_keys"],
        ),
    )
    _without_signal_probes(activation_module, monkeypatch)

    classified = activation_module.classify_activation_records(config_path, identities)

    assert [record["state"] for record in classified] == ["unverified"]
    assert activation_module.activation_exit_code(classified) == 2


def _prune_directory(activation_module, directory_path):
    """Run one prune pass over *directory_path* with nothing to keep."""
    directory = activation_module._ActivationDirectory.open(directory_path)
    assert directory is not None
    with directory:
        activation_module._prune_records(directory, keep="999999.json")


def test_non_posix_old_records_survive_age_cleanup(activation_module, tmp_path, monkeypatch):
    config_path = _config_dir(tmp_path)
    directory = activation_module.activation_dir(config_path)
    directory.mkdir()
    old = directory / "4100002.json"
    old.write_text(json.dumps(_record(4100002)), encoding="utf-8")
    _age(old, 0)
    _without_signal_probes(activation_module, monkeypatch)

    _prune_directory(activation_module, directory)

    assert old.exists()


def test_non_posix_records_remain_subject_to_cap(activation_module, tmp_path, monkeypatch):
    config_path = _config_dir(tmp_path)
    directory = activation_module.activation_dir(config_path)
    directory.mkdir()
    monkeypatch.setattr(activation_module, "_MAX_RECORDS", 2)
    for index in range(4):
        entry = directory / f"{4100010 + index}.json"
        entry.write_text(json.dumps(_record(4100010 + index)), encoding="utf-8")
        _age(entry, index)
    _without_signal_probes(activation_module, monkeypatch)

    _prune_directory(activation_module, directory)

    assert len(list(directory.glob("*.json"))) == 2


# ---------------------------------------------------------------------------
# Classification and exit codes
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_classification_counts_missing_and_extra(activation_module, tmp_path):
    config_path = _config_dir(tmp_path)
    disk = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    # rule_key_for is imported into activation's namespace.
    other = activation_module.rule_key_for(r"\baws\b")
    _write_record(
        activation_module,
        config_path,
        _record(
            os.getpid(),
            revision="policy:ffffffffffff",
            block_keys=[other],
            start_token=activation_module.process_start_info(os.getpid())[0],
        ),
    )

    classified = activation_module.classify_activation_records(config_path, disk)
    assert classified[0]["state"] == "stale"
    assert classified[0]["missing"] == 1
    assert classified[0]["extra"] == 1


def test_activation_exit_codes(activation_module):
    assert activation_module.activation_exit_code([]) == 2
    assert activation_module.activation_exit_code([{"state": "current"}]) == 0
    assert (
        activation_module.activation_exit_code([{"state": "current"}, {"state": "unverified"}]) == 2
    )
    assert (
        activation_module.activation_exit_code([{"state": "unverified"}, {"state": "stale"}]) == 1
    )


# ---------------------------------------------------------------------------
# Process facts and pruning
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_process_start_info_for_this_process(activation_module):
    token, started_at = activation_module.process_start_info(os.getpid())
    assert token
    assert started_at and started_at.endswith("Z")


def test_process_profile_is_a_label_not_a_role(activation_module, monkeypatch):
    monkeypatch.delenv("HERMES_PROFILE_NAME", raising=False)
    monkeypatch.delenv("HERMES_PROFILE", raising=False)
    monkeypatch.delenv("HERMES_HOME", raising=False)
    assert activation_module.process_profile() == "default"

    monkeypatch.setenv("HERMES_PROFILE", "work")
    assert activation_module.process_profile() == "work"


def test_process_profile_from_hermes_home(activation_module, monkeypatch, tmp_path):
    """Without an env pin, the home path names the profile (never a role)."""
    monkeypatch.delenv("HERMES_PROFILE_NAME", raising=False)
    monkeypatch.delenv("HERMES_PROFILE", raising=False)
    home = Path.home()

    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    assert activation_module.process_profile() == "default"

    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes" / "profiles" / "work"))
    assert activation_module.process_profile() == "work"

    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "elsewhere"))
    assert activation_module.process_profile() == "custom"


def test_plugin_version_reads_manifest(activation_module):
    assert re.fullmatch(r"\d+\.\d+\.\d+", activation_module.plugin_version())


def test_prune_caps_directory_and_drops_old_dead_records(activation_module, tmp_path):
    config_path = _config_dir(tmp_path)
    directory = activation_module.activation_dir(config_path)
    directory.mkdir()

    dead_pid = _dead_pid()
    old_record = directory / f"{dead_pid}.json"
    old_record.write_text(json.dumps(_record(dead_pid)), encoding="utf-8")
    os.utime(old_record, (0, 0))
    for index in range(activation_module._MAX_RECORDS + 5):
        pid = 800000 + index
        entry = directory / f"{pid}.json"
        entry.write_text(json.dumps(_record(pid)), encoding="utf-8")

    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    assert activation_module.write_activation_record(config_path, identities, "0.6.0")

    remaining = list(directory.glob("*.json"))
    assert len(remaining) <= activation_module._MAX_RECORDS
    assert not old_record.exists()


# ---------------------------------------------------------------------------
# Activation ownership (plan 068)
# ---------------------------------------------------------------------------
#
# Records live in a directory the operator may have pointed at something
# else: a symlink, a foreign JSON file, a future schema. Writes, reads and
# pruning must only touch entries this plugin owns -- a canonical positive
# PID filename whose validated payload names the same PID -- and must never
# follow a symlink or overwrite unknown contents.


def _activation_layout(activation_module, tmp_path: Path, legacy: bool):
    """Return ``(config_path, activation_directory)`` for both layouts."""
    if legacy:
        config_path = tmp_path / "policy.yaml"
        config_path.write_text("patterns: []\n", encoding="utf-8")
    else:
        config_path = tmp_path / "policy"
        config_path.mkdir()
    return config_path, activation_module.activation_dir(config_path)


def _age(path: Path, seconds: float) -> None:
    os.utime(path, (seconds, seconds))


@pytest.mark.parametrize("legacy", [False, True], ids=["directory", "file-fallback"])
def test_activation_ownership_refuses_symlinked_directory(activation_module, tmp_path, legacy):
    config_path, directory = _activation_layout(activation_module, tmp_path, legacy)
    real = tmp_path / "elsewhere"
    real.mkdir()
    victim = real / "999999.json"
    victim.write_text(json.dumps(_record(999999)), encoding="utf-8")
    _age(victim, 0)
    victim_before = victim.read_bytes()
    directory.parent.mkdir(parents=True, exist_ok=True)
    directory.symlink_to(real, target_is_directory=True)
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])

    assert activation_module.write_activation_record(config_path, identities, "0.6.0") is None
    assert activation_module.read_activation_records(config_path) == []
    assert sorted(entry.name for entry in real.iterdir()) == ["999999.json"]
    assert victim.read_bytes() == victim_before


@pytest.mark.parametrize("legacy", [False, True], ids=["directory", "file-fallback"])
def test_activation_ownership_refuses_symlinked_pid_file(activation_module, tmp_path, legacy):
    config_path, directory = _activation_layout(activation_module, tmp_path, legacy)
    directory.mkdir(parents=True, exist_ok=True)
    victim = tmp_path / "victim.json"
    victim.write_text(json.dumps(_record(424242)), encoding="utf-8")
    victim_before = victim.read_bytes()
    target = directory / f"{os.getpid()}.json"
    target.symlink_to(victim)
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])

    assert activation_module.write_activation_record(config_path, identities, "0.6.0") is None
    assert target.is_symlink()
    assert victim.read_bytes() == victim_before
    assert activation_module.read_activation_records(config_path) == []


@pytest.mark.parametrize("legacy", [False, True], ids=["directory", "file-fallback"])
def test_activation_ownership_preserves_foreign_entries(activation_module, tmp_path, legacy):
    config_path, directory = _activation_layout(activation_module, tmp_path, legacy)
    directory.mkdir(parents=True, exist_ok=True)
    dead_pid = _dead_pid()
    foreign = {
        "notes.json": json.dumps(_record(dead_pid)),
        "7.json": json.dumps(_record(8)),
        "future.json": json.dumps(_record(9, schema=2)),
        "broken.json": "{not json",
        ".123.json.orphan.tmp": "ambiguous old temp",
    }
    for name, text in foreign.items():
        entry = directory / name
        entry.write_text(text, encoding="utf-8")
        _age(entry, 0)
    snapshots = {name: (directory / name).read_bytes() for name in foreign}
    assert activation_module.read_activation_records(config_path) == []

    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    target = activation_module.write_activation_record(config_path, identities, "0.6.0")

    assert target is not None
    assert sorted(entry.name for entry in directory.iterdir()) == sorted([*foreign, target.name])
    for name, data in snapshots.items():
        assert (directory / name).read_bytes() == data
    records = activation_module.read_activation_records(config_path)
    assert [record["pid"] for record in records] == [os.getpid()]


@pytest.mark.parametrize("legacy", [False, True], ids=["directory", "file-fallback"])
@pytest.mark.parametrize(
    "contents",
    [
        "{not json",
        json.dumps(_record(_foreign_pid(), schema=2)),
        json.dumps(_record(_foreign_pid(2))),
    ],
    ids=["malformed", "future-schema", "mismatched-pid"],
)
def test_activation_ownership_never_overwrites_current_pid_collision(
    activation_module, tmp_path, legacy, contents
):
    config_path, directory = _activation_layout(activation_module, tmp_path, legacy)
    directory.mkdir(parents=True, exist_ok=True)
    collision = directory / f"{os.getpid()}.json"
    collision.write_text(contents, encoding="utf-8")
    before = collision.read_bytes()
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])

    assert activation_module.write_activation_record(config_path, identities, "0.6.0") is None
    assert collision.read_bytes() == before


def test_activation_ownership_cap_counts_only_owned_records(
    activation_module, tmp_path, monkeypatch
):
    config_path = _config_dir(tmp_path)
    directory = activation_module.activation_dir(config_path)
    directory.mkdir()
    monkeypatch.setattr(activation_module, "_MAX_RECORDS", 4)

    live = {4100001, 4100002, 4100003}
    monkeypatch.setattr(
        activation_module,
        "process_is_alive",
        lambda pid: pid in live or pid == os.getpid(),
    )
    monkeypatch.setattr(activation_module, "process_start_info", lambda pid: ("linux:1", None))

    dead = 4100010
    dead_entry = directory / f"{dead}.json"
    dead_entry.write_text(json.dumps(_record(dead)), encoding="utf-8")
    _age(dead_entry, 50)
    for pid in sorted(live):
        entry = directory / f"{pid}.json"
        entry.write_text(json.dumps(_record(pid)), encoding="utf-8")
        _age(entry, pid - 4100000)

    foreign = {}
    for index in range(6):
        name = f"notes-{index}.json"
        entry = directory / name
        entry.write_text(json.dumps(_record(4100001 + index)), encoding="utf-8")
        _age(entry, 10 + index)
        foreign[name] = entry.read_bytes()

    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    assert activation_module.write_activation_record(config_path, identities, "0.6.0")

    owned = {
        entry.name: entry
        for entry in directory.glob("*.json")
        if entry.name in {f"{pid}.json" for pid in live | {os.getpid()}}
    }
    assert len(owned) == activation_module._MAX_RECORDS
    assert not dead_entry.exists()
    assert {f"{pid}.json" for pid in live} <= set(owned)
    for name, data in foreign.items():
        assert (directory / name).read_bytes() == data


# ---------------------------------------------------------------------------
# Record size and compact overflow (plan 072)
# ---------------------------------------------------------------------------
#
# Writer and reader share one size cap. A policy with thousands of rules used
# to produce a full record the reader then ignored, so the process vanished
# from `info --check`. Overflow keeps the revision evidence in a compact
# schema-2 record without key arrays.


def _synthetic_keys(count: int) -> list[str]:
    return [f"cdp:{index:012x}" for index in range(count)]


def _compact(pid: int, **overrides) -> dict:
    record = _record(pid, **overrides)
    record["schema"] = 2
    record.pop("block_keys", None)
    record.pop("deny_keys", None)
    return record


def _deterministic_writer(activation_module, monkeypatch) -> None:
    monkeypatch.setattr(activation_module, "_now_iso", lambda: "2026-12-21T00:00:00Z")
    monkeypatch.setattr(activation_module, "process_profile", lambda: "default")
    monkeypatch.setattr(activation_module, "process_is_alive", lambda pid: True)
    monkeypatch.setattr(
        activation_module,
        "process_start_info",
        lambda pid: ("linux:1", "2026-12-21T00:00:00Z"),
    )


def test_activation_size_small_record_round_trip(activation_module, tmp_path, monkeypatch):
    _deterministic_writer(activation_module, monkeypatch)
    config_path = _config_dir(tmp_path)
    identities = _identities(
        activation_module,
        block=[(r"\becho\b", "Echo")],
        deny=[(r"\becho\s+deny\b", "Deny")],
    )

    path = activation_module.write_activation_record(config_path, identities, "0.6.0")

    assert path is not None
    data = path.read_bytes()
    assert data.endswith(b"\n")
    assert len(data) <= activation_module._MAX_RECORD_BYTES
    record = activation_module.read_activation_records(config_path)[0]
    assert record["schema"] == 1
    assert record["block_keys"] == identities["block_keys"]
    classified = activation_module.classify_activation_records(config_path, identities)
    assert [(r["state"], r["missing"], r["extra"]) for r in classified] == [("current", 0, 0)]


def test_activation_size_schema_one_is_byte_compatible(activation_module, tmp_path, monkeypatch):
    _deterministic_writer(activation_module, monkeypatch)
    config_path = _config_dir(tmp_path)
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])

    path = activation_module.write_activation_record(config_path, identities, "0.6.0")
    record = activation_module.read_activation_records(config_path)[0]

    assert path.read_bytes() == (json.dumps(record, sort_keys=True) + "\n").encode("utf-8")


def test_activation_size_large_policy_writes_compact_record(
    activation_module, tmp_path, monkeypatch
):
    _deterministic_writer(activation_module, monkeypatch)
    config_path = _config_dir(tmp_path)
    block = _synthetic_keys(2000)
    deny = _synthetic_keys(1300)
    identities = {
        "revision": "policy:0123456789ab",
        "block_keys": block,
        "deny_keys": deny,
        "block_count": len(block),
        "deny_count": len(deny),
    }

    path = activation_module.write_activation_record(config_path, identities, "0.6.0")

    assert path is not None
    data = path.read_bytes()
    assert data.endswith(b"\n")
    assert len(data) <= activation_module._MAX_RECORD_BYTES
    stored = json.loads(data)
    assert stored["schema"] == 2
    assert "block_keys" not in stored
    assert "deny_keys" not in stored
    assert stored["revision"] == identities["revision"]

    record = activation_module.read_activation_records(config_path)[0]
    assert record["block_keys"] is None
    assert record["deny_keys"] is None
    classified = activation_module.classify_activation_records(config_path, identities)
    assert [(r["state"], r["missing"], r["extra"]) for r in classified] == [("current", None, None)]


def test_activation_size_exact_cap_keeps_full_record(activation_module, tmp_path, monkeypatch):
    _deterministic_writer(activation_module, monkeypatch)
    config_path = _config_dir(tmp_path)
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])
    path = activation_module.write_activation_record(config_path, identities, "0.6.0")
    exact = path.stat().st_size
    path.unlink()

    monkeypatch.setattr(activation_module, "_MAX_RECORD_BYTES", exact)
    assert activation_module.write_activation_record(config_path, identities, "0.6.0")
    assert json.loads(path.read_text(encoding="utf-8"))["schema"] == 1

    path.unlink()
    monkeypatch.setattr(activation_module, "_MAX_RECORD_BYTES", exact - 1)
    assert activation_module.write_activation_record(config_path, identities, "0.6.0")
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert stored["schema"] == 2
    assert "block_keys" not in stored


def test_activation_size_metadata_overflow_keeps_existing(
    activation_module, tmp_path, monkeypatch, caplog
):
    config_path = _config_dir(tmp_path)
    directory = activation_module.activation_dir(config_path)
    directory.mkdir()
    existing = directory / f"{os.getpid()}.json"
    existing.write_text(
        json.dumps(_record(os.getpid(), profile="p", start_token=None, recorded_at="")),
        encoding="utf-8",
    )
    before = existing.read_bytes()
    _deterministic_writer(activation_module, monkeypatch)
    monkeypatch.setattr(activation_module, "process_profile", lambda: "p" * 64)
    monkeypatch.setattr(
        activation_module,
        "process_start_info",
        lambda pid: ("linux:" + "1" * 190, None),
    )
    monkeypatch.setattr(activation_module, "_MAX_RECORD_BYTES", len(before))
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])

    with caplog.at_level(logging.WARNING):
        result = activation_module.write_activation_record(config_path, identities, "0.6.0")

    assert result is None
    assert existing.read_bytes() == before
    assert any("compact" in message for message in caplog.messages)


@pytest.mark.parametrize(
    "mutation",
    [
        {"block_keys": []},
        {"deny_keys": []},
        {"revision": "not-a-revision"},
        {"profile": "bad\nname"},
    ],
    ids=["block-keys", "deny-keys", "revision", "profile"],
)
def test_activation_size_malformed_compact_is_rejected(activation_module, tmp_path, mutation):
    config_path = _config_dir(tmp_path)
    record = _compact(os.getpid())
    record.update(mutation)
    _write_record(activation_module, config_path, record)

    assert activation_module.read_activation_records(config_path) == []


@_POSIX_ONLY
def test_activation_size_compact_dead_record_is_pruned(activation_module, tmp_path):
    config_path = _config_dir(tmp_path)
    directory = activation_module.activation_dir(config_path)
    directory.mkdir()
    dead_pid = _dead_pid()
    dead = directory / f"{dead_pid}.json"
    dead.write_text(json.dumps(_compact(dead_pid)), encoding="utf-8")
    os.utime(dead, (0, 0))
    identities = _identities(activation_module, block=[(r"\becho\b", "Echo")])

    assert activation_module.write_activation_record(config_path, identities, "0.6.0")
    assert not dead.exists()
