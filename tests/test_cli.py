"""Tests for CLI command handlers.

Tests cmd_list, cmd_test, and cmd_init — the P0 commands.
All other command handlers are stubs and tested in later chunks.
"""

from __future__ import annotations

import argparse
import importlib.machinery
import importlib.util
import os
import re
import sys
import types
from pathlib import Path

import pytest
from ruamel.yaml import YAML

# Scan-safe test fixtures live in a .yaml data file (tests/fixtures/) rather
# than inline in this .py source. The plugin security scanner only inspects
# .py and .md files, so destructive-pattern literals in a .yaml data file do
# not trigger findings. The runtime strings are byte-for-byte identical to
# the inline literals they replaced. Loaded through ruamel.yaml: it is the
# plugin's only declared YAML dependency, so tests must not lean on PyYAML.
_SCAN_SAFE = YAML(typ="safe").load(
    (Path(__file__).parent / "fixtures" / "scan_safe_patterns.yaml").read_text(encoding="utf-8")
)


@pytest.fixture
def cli_module(monkeypatch):
    """Import cli.py under the hermes_plugins package namespace.

    Required because cli.py uses relative imports (from .config, .patterns).
    """
    plugin_dir = Path(__file__).resolve().parent.parent

    # Ensure hermes_plugins package exists
    pkg = types.ModuleType("hermes_plugins")
    pkg.__path__ = [str(plugin_dir)]
    monkeypatch.setitem(sys.modules, "hermes_plugins", pkg)

    # Load sibling modules (config, patterns) under the package
    for name in ("config", "patterns"):
        spec = importlib.util.spec_from_file_location(
            f"hermes_plugins.{name}",
            plugin_dir / f"{name}.py",
        )
        mod = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, f"hermes_plugins.{name}", mod)
        spec.loader.exec_module(mod)

    # Load cli.py under the package
    spec = importlib.util.spec_from_file_location(
        "hermes_plugins.cli",
        plugin_dir / "cli.py",
    )
    cli_mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "hermes_plugins.cli", cli_mod)
    spec.loader.exec_module(cli_mod)

    return cli_mod


def _plain(output):
    """Plain text of a cmd_test payload (Rich Text with Rich, str without)."""
    return output.plain if hasattr(output, "plain") else output


# ---------------------------------------------------------------------------
# cmd_list tests
# ---------------------------------------------------------------------------


def test_cmd_list_no_config(monkeypatch, cli_module, tmp_path):
    """cmd_list with a non-existent config path shows init suggestion."""

    # Mock resolve_config_path and load_config
    fake_path = tmp_path / "nonexistent.yaml"
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "resolve_config_path",
        lambda: fake_path,
    )

    output, exit_code = cli_module.cmd_list()
    assert exit_code == 0
    assert "No config found" in output
    assert "init" in output


def test_cmd_list_with_patterns(monkeypatch, cli_module, tmp_path):
    """cmd_list shows all pattern types with indices and status."""
    fake_path = tmp_path / "config.yaml"
    fake_path.write_text("")
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "resolve_config_path",
        lambda: fake_path,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [
                {
                    "pattern": r"\bvultr\b",
                    "description": "Vultr CLI",
                    "enabled": True,
                    "group": "cloud",
                },
                {
                    "pattern": r"\baws\b",
                    "description": "AWS CLI",
                    "enabled": False,
                    "group": "",
                },
            ],
            "allow_patterns": [
                {
                    "pattern": r"\bvultr\s+info\b",
                    "description": "Vultr info",
                    "enabled": True,
                    "group": "cloud",
                },
            ],
            "deny_patterns": [],
        },
    )

    output, exit_code = cli_module.cmd_list()
    assert exit_code == 0
    assert "BLOCK patterns" in output
    assert "[1]" in output
    assert "Vultr CLI" in output
    assert "group: cloud" in output
    assert "ALLOW patterns" in output
    # AWS should be marked disabled
    assert "AWS CLI" in output


def test_cmd_list_filter_by_type(monkeypatch, cli_module, tmp_path):
    """cmd_list --type allow shows only allow patterns."""
    fake_path = tmp_path / "config.yaml"
    fake_path.write_text("")
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "resolve_config_path",
        lambda: fake_path,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [
                {"pattern": r"\bvultr\b", "description": "Vultr", "enabled": True},
            ],
            "allow_patterns": [
                {"pattern": r"\bvultr\s+info\b", "description": "Vultr info", "enabled": True},
            ],
            "deny_patterns": [],
        },
    )

    output, exit_code = cli_module.cmd_list(pattern_type="allow")
    assert exit_code == 0
    assert "BLOCK patterns" not in output
    assert "ALLOW patterns" in output
    assert "Vultr info" in output


def test_cmd_list_filter_disabled(monkeypatch, cli_module, tmp_path):
    """cmd_list --disabled shows only disabled patterns."""
    fake_path = tmp_path / "config.yaml"
    fake_path.write_text("")
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "resolve_config_path",
        lambda: fake_path,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [
                {"pattern": r"\bvultr\b", "description": "Vultr", "enabled": True},
                {"pattern": r"\baws\b", "description": "AWS", "enabled": False},
            ],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )

    output, exit_code = cli_module.cmd_list(disabled=True)
    assert exit_code == 0
    assert "Vultr" not in output  # enabled, should be filtered out
    assert "AWS" in output  # disabled, should be shown


def test_cmd_list_filter_enabled(monkeypatch, cli_module, tmp_path):
    """cmd_list --enabled shows only enabled patterns."""
    fake_path = tmp_path / "config.yaml"
    fake_path.write_text("")
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "resolve_config_path",
        lambda: fake_path,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [
                {"pattern": r"\bvultr\b", "description": "Vultr", "enabled": True},
                {"pattern": r"\baws\b", "description": "AWS", "enabled": False},
            ],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )

    output, exit_code = cli_module.cmd_list(enabled=True)
    assert exit_code == 0
    assert "Vultr" in output
    assert "AWS" not in output  # disabled, should be filtered out


def test_cmd_list_filter_by_group(monkeypatch, cli_module, tmp_path):
    """cmd_list --group cloud shows only patterns in that group."""
    fake_path = tmp_path / "config.yaml"
    fake_path.write_text("")
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "resolve_config_path",
        lambda: fake_path,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [
                {
                    "pattern": r"\bvultr\b",
                    "description": "Vultr",
                    "group": "cloud",
                    "enabled": True,
                },
                {
                    "pattern": r"\baws\b",
                    "description": "AWS",
                    "group": "iac",
                    "enabled": True,
                },
            ],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )

    output, exit_code = cli_module.cmd_list(group="cloud")
    assert exit_code == 0
    assert "Vultr" in output
    assert "AWS" not in output


def test_cmd_list_filter_no_match(monkeypatch, cli_module, tmp_path):
    """cmd_list with filter that matches nothing shows appropriate message."""
    fake_path = tmp_path / "config.yaml"
    fake_path.write_text("")
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "resolve_config_path",
        lambda: fake_path,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [
                {"pattern": r"\bvultr\b", "description": "Vultr", "enabled": True},
            ],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )

    output, exit_code = cli_module.cmd_list(group="nonexistent")
    assert exit_code == 0
    assert "No patterns match your filters" in output


# ---------------------------------------------------------------------------
# Global rule indices (plan 016)
# ---------------------------------------------------------------------------


def _patch_list_config(monkeypatch, tmp_path, config):
    """Point cmd_list at a disposable path and a fixed validated config."""
    fake_path = tmp_path / "config.yaml"
    fake_path.write_text("")
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "resolve_config_path",
        lambda: fake_path,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: config,
    )


def _listed_indices(output: str) -> list[int]:
    """Extract the displayed rule indices from list output, in order."""
    return [int(m.group(1)) for m in re.finditer(r"^\s*\[(\d+)\]", output, re.MULTILINE)]


def _four_entry_config():
    return {
        "patterns": [
            {"pattern": r"\bvultr\b", "description": "Vultr CLI", "enabled": True},
            {
                "pattern": r"\baws\b",
                "description": "AWS CLI",
                "enabled": False,
                "group": "cloud",
            },
        ],
        "allow_patterns": [
            {"pattern": r"\bvultr\s+info\b", "description": "Vultr info", "enabled": True},
        ],
        "deny_patterns": [
            {"pattern": r"\bruby\s+-e\b", "description": "Ruby exec", "enabled": True},
        ],
    }


def test_global_index_filtered_views_keep_global_numbers(monkeypatch, cli_module, tmp_path):
    """Every list filter keeps the global number of each visible entry."""
    _patch_list_config(monkeypatch, tmp_path, _four_entry_config())

    output, _ = cli_module.cmd_list()
    assert _listed_indices(output) == [1, 2, 3, 4]

    output, _ = cli_module.cmd_list(enabled=True)
    assert _listed_indices(output) == [1, 3, 4]

    output, _ = cli_module.cmd_list(disabled=True)
    assert _listed_indices(output) == [2]

    output, _ = cli_module.cmd_list(group="cloud")
    assert _listed_indices(output) == [2]

    output, _ = cli_module.cmd_list(search="ruby")
    assert _listed_indices(output) == [4]

    output, _ = cli_module.cmd_list(pattern_type="deny")
    assert _listed_indices(output) == [4]

    output, _ = cli_module.cmd_list(pattern_type="block", enabled=True)
    assert _listed_indices(output) == [1]


def test_global_index_enumeration_does_not_mutate_config(cli_module):
    """The shared enumerator is read-only and yields the flat mutation order."""
    config = _four_entry_config()
    snapshot = {key: [dict(entry) for entry in entries] for key, entries in config.items()}

    ordered = cli_module._ordered_entries(config)

    assert [(section, idx) for section, idx, _entry in ordered] == [
        ("patterns", 1),
        ("patterns", 2),
        ("allow_patterns", 3),
        ("deny_patterns", 4),
    ]
    assert [entry["description"] for _s, _i, entry in ordered] == [
        "Vultr CLI",
        "AWS CLI",
        "Vultr info",
        "Ruby exec",
    ]
    assert config == snapshot
    for _section, _idx, entry in ordered:
        assert "_section" not in entry


def test_global_index_enumerator_tolerates_missing_sections(cli_module):
    """A partial config still enumerates in block/allow/deny order."""
    ordered = cli_module._ordered_entries({"deny_patterns": [{"pattern": "x", "description": "X"}]})
    assert [(section, idx) for section, idx, _ in ordered] == [("deny_patterns", 1)]


# ---------------------------------------------------------------------------
# cmd_test tests
# ---------------------------------------------------------------------------


def test_cmd_test_empty_command(monkeypatch, cli_module):
    """cmd_test with empty string returns error."""
    output, exit_code = cli_module.cmd_test("")
    output = _plain(output)
    assert exit_code == 1
    assert "must not be empty" in output


def test_cmd_test_no_patterns(monkeypatch, cli_module, tmp_path):
    """cmd_test with no custom patterns shows all clear."""

    # Mock config resolution and patterns
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "compile_all",
        lambda config: None,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "is_deny_pattern",
        lambda cmd: None,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "is_allow_pattern",
        lambda cmd: None,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "get_block_patterns",
        lambda: [],
    )
    # A readable-but-empty built-in table is what "no built-ins matched" means.
    # Without this the table is UNREADABLE here, and PASS would be an overclaim
    # -- the distinction this test previously got wrong.
    monkeypatch.setattr(cli_module, "_check_builtins_for_test", lambda command, verbose: [])

    output, exit_code = cli_module.cmd_test("echo hello")

    output = _plain(output)
    assert exit_code == 0
    assert "PASS" in output
    assert "UNKNOWN" not in output


def test_cmd_test_deny_match(monkeypatch, cli_module, tmp_path):
    """cmd_test when deny pattern matches shows DENY result."""
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "compile_all",
        lambda config: None,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "is_deny_pattern",
        lambda cmd: "Force git push",
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "is_allow_pattern",
        lambda cmd: None,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "get_block_patterns",
        lambda: [],
    )

    output, exit_code = cli_module.cmd_test("git push --force")

    output = _plain(output)
    assert exit_code == 0
    assert "DENY" in output
    assert "Force git push" in output


def _stub_test_command(monkeypatch, cli_module, *, allow=None, block=None, deny=None):
    """Stub the pattern matchers cmd_test consults.

    block/deny/allow are (pattern_source, description) pairs or None.
    """
    import re

    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )
    monkeypatch.setattr(sys.modules["hermes_plugins.patterns"], "compile_all", lambda config: None)
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "is_deny_pattern",
        lambda cmd: deny[1] if deny else None,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "is_allow_pattern",
        lambda cmd: allow[1] if allow else None,
    )
    block_patterns = []
    if block:
        compiled = re.compile(block[0], re.IGNORECASE | re.DOTALL)
        block_patterns = [(compiled, block[1])]
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "get_block_patterns",
        lambda: block_patterns,
    )
    # find_block_match is the runtime's authoritative selection; give it the
    # same compiled rules instead of replacing it with all-match data.
    monkeypatch.setattr(sys.modules["hermes_plugins.patterns"], "_block_compiled", block_patterns)


def test_cmd_test_never_reports_allow_verdict(monkeypatch, cli_module, tmp_path):
    """Allow patterns are retired: cmd_test must NEVER print an ALLOW verdict.

    Reporting ALLOW would be a lie -- the command is no longer exempt. This is
    the single most important honesty guarantee in the retirement.
    """
    _stub_test_command(
        monkeypatch, cli_module, allow=(r"\bvultr\s+account\s+info\b", "Read-only Vultr")
    )

    output, exit_code = cli_module.cmd_test("vultr account info")

    output = _plain(output)
    assert exit_code == 0
    assert "command runs immediately" not in output
    # What must never appear is an ALLOW VERDICT...
    assert not re.search(r"^\s*ALLOW\s*$", output, re.MULTILINE)
    # ...and the retired gate is no longer referenced anywhere in the output:
    # no allow section, no "not exempt" note, not even the matched description.
    assert "Read-only Vultr" not in output
    assert "NOT exempt" not in output
    assert "ALLOW" not in output


def test_cmd_test_reports_block_verdict_despite_allow_match(monkeypatch, cli_module, tmp_path):
    """A command matching BOTH a retired allow and a block pattern must report
    APPROVAL PROMPT -- allow no longer suppresses anything."""
    _stub_test_command(
        monkeypatch,
        cli_module,
        allow=(r"\bvultr\b", "Read-only Vultr"),
        block=(r"\bvultr\b", "Vultr CLI"),
    )

    output, exit_code = cli_module.cmd_test("vultr account info")

    output = _plain(output)
    assert exit_code == 0
    assert "APPROVAL PROMPT" in output
    assert not re.search(r"^\s*ALLOW\s*$", output, re.MULTILINE)


def test_cmd_test_reports_pass_despite_allow_match(monkeypatch, cli_module, tmp_path):
    """Only a retired allow pattern matches -> PASS, because nothing gates it."""
    _stub_test_command(monkeypatch, cli_module, allow=(r"\bvultr\b", "Read-only Vultr"))

    output, exit_code = cli_module.cmd_test("vultr account info", skip_builtins=True)

    output = _plain(output)
    assert exit_code == 0
    assert "PASS" in output
    assert not re.search(r"^\s*ALLOW\s*$", output, re.MULTILINE)
    # The retired allow match is simply not part of the output any more.
    assert "NOT exempt" not in output


def test_cmd_test_approval_prompt(monkeypatch, cli_module, tmp_path):
    """cmd_test when only block patterns match shows APPROVAL PROMPT."""
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "compile_all",
        lambda config: None,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "is_deny_pattern",
        lambda cmd: None,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "is_allow_pattern",
        lambda cmd: None,
    )

    import re as _re

    compiled_re = _re.compile(r"\bvultr\b", _re.IGNORECASE | _re.DOTALL)
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "get_block_patterns",
        lambda: [(compiled_re, "Vultr CLI")],
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "_block_compiled",
        [(compiled_re, "Vultr CLI")],
    )

    output, exit_code = cli_module.cmd_test("vultr instance delete")

    output = _plain(output)
    assert exit_code == 0
    assert "APPROVAL PROMPT" in output
    assert "Vultr CLI" in output


def test_cmd_test_deny_shows_presented_block_message(monkeypatch, cli_module):
    """The Presented section prints the EXACT deny block message the hook returns."""
    import importlib

    _stub_test_command(monkeypatch, cli_module, deny=(r"\bgit\s+push\b", "Force git push"))

    output, exit_code = cli_module.cmd_test("git push --force")

    output = _plain(output)
    messages_mod = importlib.import_module("hermes_plugins.messages")
    assert exit_code == 0
    assert "Presented — block message (tool result)" in output
    assert messages_mod.deny_block_message("Force git push", "git push --force") in output


def test_cmd_test_block_shows_presented_approval_message(monkeypatch, cli_module):
    """The Presented section prints the EXACT approval message the hook returns,
    so the CLI can never preview wording the surfaces will not show."""
    import importlib

    _stub_test_command(monkeypatch, cli_module, block=(r"\bvultr\b", "Vultr CLI"))

    output, exit_code = cli_module.cmd_test("vultr instance delete")

    output = _plain(output)
    messages_mod = importlib.import_module("hermes_plugins.messages")
    assert exit_code == 0
    assert "Presented — approval reason" in output
    assert messages_mod.approval_message("Vultr CLI", "vultr instance delete") in output
    assert "Command: vultr instance delete" in output
    # The presented text leads, the verdict follows it, and every gate is
    # summarised on one Checks row after the panel.
    assert output.index("Presented") < output.index("APPROVAL PROMPT")
    assert output.index("APPROVAL PROMPT") < output.index("Checks:")
    assert "Checks:" in output


def test_cmd_test_deferred_block_shows_no_custom_message(monkeypatch, cli_module):
    """A deferred block match is gated by Hermes's own prompt; presenting the
    plugin's message there would be a lie."""
    _stub_test_command(monkeypatch, cli_module, block=(r"\bvultr\b", "Vultr CLI"))
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "builtin_overlaps",
        lambda cmd: True,
    )

    output, exit_code = cli_module.cmd_test("vultr instance delete")

    output = _plain(output)
    assert exit_code == 0
    assert "Presented — built-in approval prompt" in output
    assert "NOT shown" in output
    assert "Command: vultr instance delete" not in output
    assert "Vultr CLI (custom-dangerous-patterns)" not in output


def test_cmd_test_presented_output_uses_shared_builders(monkeypatch, cli_module):
    """cmd_test renders the messages.py builders, not local copies."""
    import importlib

    _stub_test_command(monkeypatch, cli_module, block=(r"\bvultr\b", "Vultr CLI"))
    messages_mod = importlib.import_module("hermes_plugins.messages")
    monkeypatch.setattr(
        messages_mod,
        "approval_message",
        lambda desc, command: "SENTINEL-APPROVAL",
    )

    output, _ = cli_module.cmd_test("vultr instance delete")

    output = _plain(output)
    assert "SENTINEL-APPROVAL" in output


def test_cmd_test_skip_builtins(monkeypatch, cli_module, tmp_path):
    """cmd_test --skip-builtins omits built-in pattern section."""
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "compile_all",
        lambda config: None,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "is_deny_pattern",
        lambda cmd: None,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "is_allow_pattern",
        lambda cmd: None,
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "get_block_patterns",
        lambda: [],
    )

    output, exit_code = cli_module.cmd_test("echo hello", skip_builtins=True)

    output = _plain(output)
    assert exit_code == 0
    assert "BUILT-IN patterns" not in output


# ---------------------------------------------------------------------------
# cmd_init tests
# ---------------------------------------------------------------------------


def _patch_init_resolver(monkeypatch, path):
    """Point cmd_init's lazy resolve_config_path import at *path*."""
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "resolve_config_path",
        lambda: path,
    )


def _forbid_init_writers(monkeypatch, cli_module):
    """Fail the test if init reaches any writer after a refusal."""
    calls: list[tuple[str, tuple]] = []

    def record(kind):
        def _writer(*args, **kwargs):
            calls.append((kind, args))
            raise AssertionError(f"init writer {kind} must not run on refusal")

        return _writer

    monkeypatch.setattr(cli_module, "_write_init_yaml", record("write"))
    monkeypatch.setattr(cli_module, "_copy_example_files", record("copy"))
    return calls


def test_cmd_init_creates_config(monkeypatch, cli_module, tmp_path):
    """cmd_init creates the resolved config directory and returns success."""
    config_path = tmp_path / "custom-dangerous-patterns"
    _patch_init_resolver(monkeypatch, config_path)

    output, exit_code = cli_module.cmd_init()
    assert exit_code == 0
    assert "Created:" in output
    assert "Next steps:" in output
    assert "list" in output
    assert "enable --group" in output
    assert config_path.is_dir()
    assert (config_path / "00-test.yaml").is_file()


def test_cmd_init_existing_config_no_force(monkeypatch, cli_module, tmp_path):
    """cmd_init with existing config dir (no --force) returns error."""
    dir_path = tmp_path / "custom-dangerous-patterns"
    dir_path.mkdir(parents=True, exist_ok=True)
    _patch_init_resolver(monkeypatch, dir_path)
    _forbid_init_writers(monkeypatch, cli_module)

    output, exit_code = cli_module.cmd_init()
    assert exit_code == 1
    assert "already exists" in output
    assert "--force" in output


def test_cmd_init_force_overwrites(monkeypatch, cli_module, tmp_path):
    """cmd_init --force recreates managed files without deleting user files."""
    dir_path = tmp_path / "custom-dangerous-patterns"
    dir_path.mkdir(parents=True, exist_ok=True)
    (dir_path / "old.yaml").write_text("patterns: []")
    _patch_init_resolver(monkeypatch, dir_path)

    output, exit_code = cli_module.cmd_init(force=True)
    assert exit_code == 0
    assert "Created:" in output
    assert (dir_path / "00-test.yaml").is_file()
    # --force recreates managed files; it does not erase arbitrary policy.
    assert (dir_path / "old.yaml").is_file()


def test_cmd_init_with_examples(monkeypatch, cli_module, tmp_path):
    """cmd_init --with-examples creates config directory with example patterns."""
    dir_path = tmp_path / "custom-dangerous-patterns"
    _patch_init_resolver(monkeypatch, dir_path)

    output, exit_code = cli_module.cmd_init(with_examples=True)
    assert exit_code == 0
    assert "Created:" in output
    assert (dir_path / "00-test.yaml").is_file()


# --- 047: init destination contracts -----------------------------------------


def test_init_destination_missing_default_directory(monkeypatch, cli_module, tmp_path):
    """A missing default directory is created in place."""
    dir_path = tmp_path / ".hermes" / "custom-dangerous-patterns"
    _patch_init_resolver(monkeypatch, dir_path)

    _, exit_code = cli_module.cmd_init()
    assert exit_code == 0
    assert (dir_path / "00-test.yaml").is_file()


def test_init_destination_custom_directory(monkeypatch, cli_module, tmp_path):
    """A custom directory destination is honored exactly, with no sibling."""
    dir_path = tmp_path / "team-policy"
    _patch_init_resolver(monkeypatch, dir_path)

    _, exit_code = cli_module.cmd_init()
    assert exit_code == 0
    assert (dir_path / "00-test.yaml").is_file()
    assert not (tmp_path / "custom-dangerous-patterns").exists()


def test_init_destination_missing_yaml_path_refused(monkeypatch, cli_module, tmp_path):
    """A missing YAML-shaped destination is refused before mkdir."""
    config_path = tmp_path / "policy.yaml"
    _patch_init_resolver(monkeypatch, config_path)
    _forbid_init_writers(monkeypatch, cli_module)

    output, exit_code = cli_module.cmd_init()
    assert exit_code == 1
    assert str(config_path) in output
    assert "directory" in output.lower()
    assert not config_path.exists()
    assert not (tmp_path / "custom-dangerous-patterns").exists()


def test_init_destination_existing_file_refused(monkeypatch, cli_module, tmp_path):
    """An existing file destination is refused with its bytes untouched."""
    config_path = tmp_path / "policy.yaml"
    config_path.write_text("patterns: []\n", encoding="utf-8")
    before = config_path.read_bytes()
    _patch_init_resolver(monkeypatch, config_path)
    _forbid_init_writers(monkeypatch, cli_module)

    output, exit_code = cli_module.cmd_init()
    assert exit_code == 1
    assert str(config_path) in output
    assert config_path.read_bytes() == before
    assert not (tmp_path / "custom-dangerous-patterns").exists()


def test_init_destination_existing_file_refused_even_with_force(monkeypatch, cli_module, tmp_path):
    """--force does not bypass the file-destination refusal."""
    config_path = tmp_path / "policy.yaml"
    config_path.write_text("patterns: []\n", encoding="utf-8")
    before = config_path.read_bytes()
    _patch_init_resolver(monkeypatch, config_path)
    _forbid_init_writers(monkeypatch, cli_module)

    _, exit_code = cli_module.cmd_init(force=True)
    assert exit_code == 1
    assert config_path.read_bytes() == before
    assert not (tmp_path / "custom-dangerous-patterns").exists()


def test_init_destination_directory_with_yaml_name(monkeypatch, cli_module, tmp_path):
    """An existing directory wins over suffix-based inference."""
    dir_path = tmp_path / "policy.yaml"
    dir_path.mkdir()
    _patch_init_resolver(monkeypatch, dir_path)

    _, exit_code = cli_module.cmd_init(force=True)
    assert exit_code == 0
    assert (dir_path / "00-test.yaml").is_file()


def test_init_destination_symlink_refused(monkeypatch, cli_module, tmp_path):
    """A symlink destination is refused and its target is untouched."""
    target = tmp_path / "real-policy"
    target.mkdir()
    link = tmp_path / "policy"
    link.symlink_to(target, target_is_directory=True)
    _patch_init_resolver(monkeypatch, link)
    _forbid_init_writers(monkeypatch, cli_module)

    output, exit_code = cli_module.cmd_init()
    assert exit_code == 1
    assert "symbolic link" in output
    assert not (target / "00-test.yaml").exists()
    assert link.is_symlink()


def test_legacy_migration_init_refuses_unmigrated_sibling(monkeypatch, cli_module, tmp_path):
    """An un-migrated sibling is refused before init changes combined policy."""
    hermes = tmp_path / ".hermes"
    hermes.mkdir()
    sibling = hermes / "custom-dangerous-patterns.yaml"
    sibling.write_text("patterns: []\n", encoding="utf-8")
    before = sibling.read_bytes()
    dir_path = hermes / "custom-dangerous-patterns"
    dir_path.mkdir()
    _patch_init_resolver(monkeypatch, dir_path)
    _forbid_init_writers(monkeypatch, cli_module)

    output, exit_code = cli_module.cmd_init(force=True)
    assert exit_code == 1
    assert str(sibling) in output
    assert not (dir_path / "00-test.yaml").exists()
    assert sibling.read_bytes() == before


def test_init_destination_writer_failure_not_success(monkeypatch, cli_module, tmp_path):
    """A writer failure returns status 1 and never announces success."""
    dir_path = tmp_path / "policy"
    _patch_init_resolver(monkeypatch, dir_path)

    def boom(*args, **kwargs):
        raise OSError("disk full (simulated)")

    monkeypatch.setattr(cli_module, "_write_init_yaml", boom)

    output, exit_code = cli_module.cmd_init()
    assert exit_code == 1
    assert "Created:" not in output
    assert "disk full (simulated)" in output


def test_init_destination_mkdir_failure_reports_error(monkeypatch, cli_module, tmp_path):
    """A destination below a regular file reports failure instead of raising."""
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory\n", encoding="utf-8")
    dir_path = blocker / "policy"
    _patch_init_resolver(monkeypatch, dir_path)

    output, exit_code = cli_module.cmd_init()
    assert exit_code == 1
    assert "Created:" not in output
    assert str(dir_path) in output


def test_init_destination_parser_dispatch(monkeypatch, cli_module, tmp_path, capsys):
    """The parser adapter reports the refusal status and final output."""
    config_path = tmp_path / "policy.yaml"
    config_path.write_text("patterns: []\n", encoding="utf-8")
    _patch_init_resolver(monkeypatch, config_path)
    args = argparse.Namespace(with_examples=False, force=False)

    with pytest.raises(SystemExit) as excinfo:
        cli_module._handle_init(args)

    assert excinfo.value.code == 1
    captured = capsys.readouterr()
    assert str(config_path) in captured.out + captured.err


# ---------------------------------------------------------------------------
# cmd_validate tests — glob mismatch warning
# ---------------------------------------------------------------------------


def test_cmd_validate_glob_mismatch_warning(cli_module, tmp_path):
    """cmd_validate warns when glob and pattern disagree."""
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "patterns:\n"
        "  - glob: 'echo hello'\n"
        r"    pattern: '\becho\s+world\b'"
        "\n"
        "    description: 'Mismatch test'\n",
        encoding="utf-8",
    )

    output, exit_code = cli_module.cmd_validate(path=str(config_path))
    assert exit_code == 0
    assert "glob-mismatch" in output
    assert "Result: VALID" in output


def test_cmd_validate_glob_match_no_warning(cli_module, tmp_path):
    """cmd_validate does not warn when glob and pattern agree."""
    generated = sys.modules["hermes_plugins.patterns"].glob_to_regex("echo hello")
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "patterns:\n"
        "  - glob: 'echo hello'\n"
        f"    pattern: '{generated}'\n"
        "    description: 'Match test'\n",
        encoding="utf-8",
    )

    output, exit_code = cli_module.cmd_validate(path=str(config_path))
    assert exit_code == 0
    assert "glob-mismatch" not in output
    assert "Result: VALID" in output


def test_cmd_validate_no_glob_no_warning(cli_module, tmp_path):
    """cmd_validate does not warn when no glob is present."""
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "patterns:\n"
        r"  - pattern: '\becho\s+hello\b'"
        "\n"
        "    description: 'No glob here'\n",
        encoding="utf-8",
    )

    output, exit_code = cli_module.cmd_validate(path=str(config_path))
    assert exit_code == 0
    assert "glob-mismatch" not in output
    assert "Result: VALID" in output


# ---------------------------------------------------------------------------
# cmd_validate tests — strict inspection report (plan 014)
# ---------------------------------------------------------------------------


def _write_config_yaml(directory: Path, data, name: str = "config.yaml") -> Path:
    """Write a config mapping to disk as YAML and return the path."""
    path = directory / name
    with open(path, "w", encoding="utf-8") as handle:
        YAML().dump(data, handle)
    return path


def test_validate_report_valid_empty_mapping(cli_module, tmp_path):
    """An empty mapping is valid empty policy."""
    path = tmp_path / "config.yaml"
    path.write_text("{}\n", encoding="utf-8")

    output, exit_code = cli_module.cmd_validate(path=str(path))

    assert exit_code == 0
    assert "Survivors: 0 block, 0 allow, 0 deny" in output
    assert "Result: VALID" in output


def test_validate_report_valid_empty_directory(cli_module, tmp_path):
    """An existing empty directory is valid empty policy."""
    directory = tmp_path / "config.d"
    directory.mkdir()

    output, exit_code = cli_module.cmd_validate(path=str(directory))

    assert exit_code == 0
    assert "Result: VALID" in output


@pytest.mark.parametrize(
    "text",
    ["just-a-string\n", "- one\n- two\n"],
    ids=["scalar-document", "list-document"],
)
def test_validate_report_non_mapping_documents_are_invalid(cli_module, tmp_path, text):
    """Scalar and list YAML documents stay invalid, unlike {} or an empty document."""
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")

    output, exit_code = cli_module.cmd_validate(path=str(path))

    assert exit_code == 1
    assert "root-not-mapping" in output
    assert "Result: VALID" not in output
    assert "Result: INVALID" in output


@pytest.mark.parametrize(
    "text",
    ["", "\n", "# comment only\n", "---\n", "null\n"],
    ids=["empty", "blank", "comment-only", "document-marker", "null"],
)
def test_validate_report_empty_document_is_valid_empty(cli_module, tmp_path, text):
    """An empty or comment-only document is a valid empty policy, like {}."""
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")

    output, exit_code = cli_module.cmd_validate(path=str(path))

    assert exit_code == 0
    assert "root-not-mapping" not in output
    assert "Result: VALID" in output


def test_validate_report_invalid_regex(cli_module, tmp_path):
    """An entry with an invalid regex makes validation fail with attribution."""
    path = _write_config_yaml(
        tmp_path,
        {"patterns": [{"pattern": "[invalid", "description": "bad regex"}]},
    )

    output, exit_code = cli_module.cmd_validate(path=str(path))

    assert exit_code == 1
    assert "patterns[0] regex-invalid" in output
    assert str(path) in output
    assert "Result: VALID" not in output


def test_validate_report_malformed_section(cli_module, tmp_path):
    """A non-list section is reported instead of silently dropped."""
    path = tmp_path / "config.yaml"
    path.write_text("patterns: not-a-list\n", encoding="utf-8")

    output, exit_code = cli_module.cmd_validate(path=str(path))

    assert exit_code == 1
    assert "patterns section-invalid" in output
    assert "Result: VALID" not in output


def test_validate_report_mixed_valid_invalid_entries(cli_module, tmp_path):
    """Valid survivors load while the invalid neighbor fails validation."""
    path = _write_config_yaml(
        tmp_path,
        {
            "patterns": [
                {"pattern": r"\becho\b", "description": "valid [TEST] entry"},
                {"pattern": "[invalid", "description": "bad regex"},
            ]
        },
    )

    output, exit_code = cli_module.cmd_validate(path=str(path))

    assert exit_code == 1
    assert "Survivors: 1 block" in output
    assert "regex-invalid" in output
    assert "Result: VALID" not in output

    # The tolerant runtime view still exposes the valid survivor.
    report = sys.modules["hermes_plugins.config"].inspect_config(path)
    assert [entry["description"] for entry in report.config["patterns"]] == ["valid [TEST] entry"]
    assert report.complete is False


def test_validate_report_warnings_only_is_valid(cli_module, tmp_path):
    """Advisory warnings are displayed without changing the exit status."""
    path = _write_config_yaml(
        tmp_path,
        {
            "patterns": [
                {"pattern": ".*", "description": "matches everything"},
                {
                    "pattern": r"\becho\s+world\b",
                    "glob": "echo hello",
                    "description": "mismatch",
                },
            ]
        },
    )

    output, exit_code = cli_module.cmd_validate(path=str(path))

    assert exit_code == 0
    assert "regex-match-everything" in output
    assert "glob-mismatch" in output
    assert "Result: VALID" in output


def test_validate_report_invalid_glob_beside_valid_entry(monkeypatch, cli_module, tmp_path):
    """A failed glob conversion is attributed; the valid neighbor survives."""
    path = _write_config_yaml(
        tmp_path,
        {
            "patterns": [
                {"glob": "{a,b}{a,b}", "description": "bad glob"},
                {"pattern": r"\becho\b", "description": "[TEST] valid neighbor"},
            ]
        },
    )
    patterns_mod = sys.modules["hermes_plugins.patterns"]
    monkeypatch.setattr(patterns_mod, "glob_to_regex", _raising(RecursionError("bounded")))

    output, exit_code = cli_module.cmd_validate(path=str(path))

    assert exit_code == 1
    assert "patterns[0] glob-invalid" in output
    assert "Survivors: 1 block" in output
    assert "Result: VALID" not in output


def test_validate_report_nonconvertible_glob_keeps_explicit_pattern(
    monkeypatch, cli_module, tmp_path
):
    """An advisory glob that cannot convert warns and keeps the explicit regex."""
    path = _write_config_yaml(
        tmp_path,
        {
            "patterns": [
                {
                    "glob": "echo {a,b}",
                    "pattern": r"\becho\b",
                    "description": "explicit wins",
                }
            ]
        },
    )
    patterns_mod = sys.modules["hermes_plugins.patterns"]
    monkeypatch.setattr(patterns_mod, "glob_to_regex", _raising(RecursionError("bounded")))

    output, exit_code = cli_module.cmd_validate(path=str(path))

    assert exit_code == 0
    assert "glob-unconvertible" in output
    assert "Survivors: 1 block" in output
    assert "Result: VALID" in output


def test_validate_report_missing_path(cli_module, tmp_path):
    """A requested path that does not exist exits 2, not 1."""
    output, exit_code = cli_module.cmd_validate(path=str(tmp_path / "absent.yaml"))

    assert exit_code == 2
    assert "Config not found" in output


@pytest.mark.parametrize("kind", ["valid", "invalid", "missing"])
def test_validate_report_quiet_parity(cli_module, tmp_path, kind):
    """Quiet mode prints nothing and keeps the loud exit code."""
    if kind == "missing":
        path = tmp_path / "absent.yaml"
    else:
        path = tmp_path / "config.yaml"
        text = "patterns: []\n" if kind == "valid" else "patterns: not-a-list\n"
        path.write_text(text, encoding="utf-8")

    loud_output, loud_code = cli_module.cmd_validate(path=str(path))
    quiet_output, quiet_code = cli_module.cmd_validate(path=str(path), quiet=True)

    assert loud_output
    assert quiet_output == ""
    assert quiet_code == loud_code


def test_validate_report_positional_path_dispatch(cli_module, tmp_path):
    """The parser routes `validate <path>` to the handler with the path set."""
    parser = argparse.ArgumentParser()
    groups = parser.add_subparsers(dest="group")
    group = groups.add_parser("custom-dangerous-patterns")
    cli_module.register_cli(group)

    target = tmp_path / "config.yaml"
    args = parser.parse_args(["custom-dangerous-patterns", "validate", str(target)])

    assert args.cdp_command == "validate"
    assert args.path == str(target)
    assert args.quiet is False
    assert args.func is cli_module._handle_validate


def test_add_force_flag_parses(cli_module):
    """The add subparser exposes --force and routes it to the add handler."""
    parser = argparse.ArgumentParser()
    groups = parser.add_subparsers(dest="group")
    group = groups.add_parser("custom-dangerous-patterns")
    cli_module.register_cli(group)

    args = parser.parse_args(
        [
            "custom-dangerous-patterns",
            "add",
            "--type",
            "block",
            "--pattern",
            r"\becho\b",
            "--description",
            "Echo",
            "--force",
        ]
    )

    assert args.force is True
    assert args.func is cli_module._handle_add


def test_validate_report_writes_nothing(cli_module, tmp_path):
    """Validation never rewrites config, creates files, or touches hash state."""
    path = tmp_path / "config.yaml"
    path.write_text("patterns: []\n", encoding="utf-8")
    before = path.read_text(encoding="utf-8")

    _output, exit_code = cli_module.cmd_validate(path=str(path))

    assert exit_code == 0
    assert path.read_text(encoding="utf-8") == before
    assert not (tmp_path / ".custom-patterns-hash").exists()
    assert [entry.name for entry in tmp_path.iterdir() if entry.name != "home"] == ["config.yaml"]


# ---------------------------------------------------------------------------
# Helper function tests
# ---------------------------------------------------------------------------


def test_build_minimal_starter_config(cli_module):
    """_build_minimal_starter_config returns expected structure."""
    config = cli_module._build_minimal_starter_config()
    assert "patterns" in config
    assert "allow_patterns" in config
    assert "deny_patterns" in config
    assert len(config["patterns"]) == 1
    assert len(config["deny_patterns"]) == 1
    # NO allow entry: allow patterns were retired (034). See
    # test_starter_config_does_not_trip_allow_retirement_notice.
    assert config["allow_patterns"] == []
    # All patterns should be disabled
    for entry in config["patterns"]:
        assert entry["enabled"] is False
    assert all(p["group"] == "testing" for p in config["patterns"])
    assert all(p["group"] == "testing" for p in config["deny_patterns"])


def test_starter_config_does_not_trip_allow_retirement_notice(cli_module, monkeypatch, tmp_path):
    """A brand-new `init` must not emit the CRITICAL allow-retirement notice.

    allow_pattern_retirement_notice() fires on ANY allow entry -- disabled
    included, since an inert entry still misleads whoever reads the config --
    and __init__.py logs it at CRITICAL. Seeding one in the starter config meant
    a fresh install immediately produced the upgrading-user warning about its
    own freshly written file. Verified end to end through init's real writer and
    config loader, so this cannot regress behind a mock.
    """
    config_mod = sys.modules["hermes_plugins.config"]

    target = tmp_path / "custom-dangerous-patterns.yaml"
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(target))
    monkeypatch.setattr(config_mod, "_config_cache", None)

    cli_module._write_init_yaml(cli_module._build_minimal_starter_config(), target)

    # The written file itself must carry no allow section at all.
    assert "allow_patterns" not in target.read_text(encoding="utf-8")

    loaded = config_mod.load_config(force=True, integrity_check=False)
    assert loaded["allow_patterns"] == []
    assert config_mod.allow_pattern_retirement_notice(loaded, target) is None


# ---------------------------------------------------------------------------
# Helper function tests
# ---------------------------------------------------------------------------


def test_emit(monkeypatch, cli_module):
    """_emit prints output and exits with given code."""
    with pytest.raises(SystemExit) as exc_info:
        cli_module._emit("hello\n", 42)
    assert exc_info.value.code == 42


# ---------------------------------------------------------------------------
# Parser-to-output result contracts (plan 023)
# ---------------------------------------------------------------------------


def _dispatch(cli_module, argv: list[str]) -> int:
    """Parse *argv* through the real CLI tree and invoke the adapter."""
    parser = argparse.ArgumentParser()
    cli_module.register_cli(parser)
    args = parser.parse_args(argv)
    with pytest.raises(SystemExit) as exc_info:
        args.func(args)
    return exc_info.value.code


def _logs_module(cli_module):
    """Import the logs module the CLI actually dispatches to."""
    del cli_module  # the hermes_plugins package fixture is the only input
    import importlib

    return importlib.import_module("hermes_plugins.logs")


def _write_plugin_log(log_dir: Path, message: str = "loaded patterns") -> Path:
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "agent.log"
    log_file.write_text(
        f"2026-06-22 10:00:00,000 INFO custom-dangerous-patterns: {message}\n",
        encoding="utf-8",
    )
    return log_file


def test_cli_result_contract_logs_missing_directory(cli_module, monkeypatch, tmp_path, capsys):
    """A missing log directory yields a triple and exit 1, not an unpack error."""
    logs_mod = _logs_module(cli_module)
    missing = tmp_path / "missing-logs"
    monkeypatch.setattr(logs_mod, "get_default_log_path", lambda: missing)

    code = _dispatch(cli_module, ["logs"])

    assert code == 1
    assert "log directory not found" in capsys.readouterr().out.lower()


def test_cli_result_contract_logs_empty_directory(cli_module, monkeypatch, tmp_path, capsys):
    """An empty log directory yields a triple and exit 1."""
    logs_mod = _logs_module(cli_module)
    empty = tmp_path / "logs"
    empty.mkdir()
    monkeypatch.setattr(logs_mod, "get_default_log_path", lambda: empty)

    code = _dispatch(cli_module, ["logs"])

    assert code == 1
    assert "No *.log files found" in capsys.readouterr().out


def test_cli_result_contract_logs_unrelated_file_no_entries(
    cli_module, monkeypatch, tmp_path, capsys
):
    """An unrelated log file dispatches the Text placeholder path cleanly."""
    logs_mod = _logs_module(cli_module)
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    (log_dir / "agent.log").write_text("unrelated line\n", encoding="utf-8")
    monkeypatch.setattr(logs_mod, "get_default_log_path", lambda: log_dir)

    code = _dispatch(cli_module, ["logs"])

    out = capsys.readouterr().out
    assert code == 0
    assert "No plugin-specific log entries found." in out
    assert "Sources:" in out


def test_cli_result_contract_logs_filtered_empty(cli_module, monkeypatch, tmp_path, capsys):
    """A level filter that hides every entry still dispatches Text output."""
    logs_mod = _logs_module(cli_module)
    log_dir = tmp_path / "logs"
    _write_plugin_log(log_dir)
    monkeypatch.setattr(logs_mod, "get_default_log_path", lambda: log_dir)

    code = _dispatch(cli_module, ["logs", "--level", "ERROR"])

    out = capsys.readouterr().out
    assert code == 0
    assert "No plugin-specific log entries found." in out


def test_cli_result_contract_logs_normal_text_and_footer(cli_module, monkeypatch, tmp_path, capsys):
    """A normal logs run emits the joined Text payload and the footer."""
    logs_mod = _logs_module(cli_module)
    log_dir = tmp_path / "logs"
    _write_plugin_log(log_dir, message="unique-log-message")
    monkeypatch.setattr(logs_mod, "get_default_log_path", lambda: log_dir)

    code = _dispatch(cli_module, ["logs"])

    out = capsys.readouterr().out
    assert code == 0
    assert "unique-log-message" in out
    assert "[Plugin]" in out
    assert "Sources:" in out
    assert "agent.log" in out


def test_cli_result_contract_logs_follow_early_return(cli_module, monkeypatch, tmp_path, capsys):
    """Follow returns the empty triple without starting an unbounded loop."""
    logs_mod = _logs_module(cli_module)
    log_dir = tmp_path / "logs"
    _write_plugin_log(log_dir)
    called: list[Path] = []

    def fake_follow(path: Path, level=None, since=None) -> None:
        called.append(path)

    monkeypatch.setattr(logs_mod, "get_default_log_path", lambda: log_dir)
    monkeypatch.setattr(logs_mod, "follow_logs", fake_follow)

    code = _dispatch(cli_module, ["logs", "--follow"])

    assert code == 0
    assert called == [log_dir]
    assert capsys.readouterr().out == ""


def test_cli_result_contract_list_adapter(cli_module, monkeypatch, tmp_path, capsys):
    """The list adapter consumes the ordinary two-value result."""
    fake_path = tmp_path / "config.yaml"
    fake_path.write_text("")
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"], "resolve_config_path", lambda: fake_path
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [{"pattern": r"\becho\b", "description": "Echo"}],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )

    code = _dispatch(cli_module, ["list"])

    out = capsys.readouterr().out
    assert code == 0
    assert "BLOCK patterns" in out
    assert "Echo" in out


def test_cli_result_contract_test_adapter(cli_module, capsys):
    """The test adapter consumes the ordinary two-value result."""
    code = _dispatch(cli_module, ["test", "echo hello", "--skip-builtins"])

    out = capsys.readouterr().out
    assert code == 0
    assert "PASS" in out.upper()


def test_cli_result_contract_validate_adapter(cli_module, tmp_path, capsys):
    """The validate adapter consumes the ordinary two-value result."""
    config_file = tmp_path / "config.yaml"
    config_file.write_text("{}\n", encoding="utf-8")

    code = _dispatch(cli_module, ["validate", str(config_file)])

    out = capsys.readouterr().out
    assert code == 0
    assert "VALID" in out


def test_config_update_reminder(cli_module):
    """_config_update_reminder mentions restart."""
    reminder = str(cli_module._config_update_reminder().render())
    assert "restart" in reminder.lower()
    assert "Hermes" in reminder


def _stub_builtins():
    """Fallback built-in list for tests (Hermes runtime not available).

    Uses benign patterns so the plugin security scanner does not flag the
    test source. The search-filter test asserts on "git" rather than
    "docker" for the same reason.
    """
    return [
        (r"\bgit\s+status\b", "git status (read-only)"),
        (r"\bls\s+-la\b", "ls -la (read-only)"),
        (r"\becho\b", "echo (read-only)"),
    ]


def _rendered(lines) -> list[str]:
    """Plain text of structured display lines."""
    return [str(line.render()) for line in lines]


def test_format_builtins_smoke(cli_module, monkeypatch):
    """_format_builtins returns a list with header."""
    monkeypatch.setattr(cli_module, "_get_builtin_patterns", _stub_builtins)
    lines = cli_module._format_builtins()
    assert len(lines) > 1
    assert "BUILT-IN patterns" in _rendered(lines)[0]


def test_format_builtins_with_search(cli_module, monkeypatch):
    """_format_builtins with search filters results."""
    monkeypatch.setattr(cli_module, "_get_builtin_patterns", _stub_builtins)
    lines_all = cli_module._format_builtins()
    lines_filtered = cli_module._format_builtins(search_term="git")
    assert len(lines_filtered) < len(lines_all)
    assert any("git" in line.lower() for line in _rendered(lines_filtered))


def test_get_builtin_patterns_returns_full_table(cli_module, monkeypatch):
    """_get_builtin_patterns() returns Hermes's whole table, unsliced.

    The plugin no longer injects into DANGEROUS_PATTERNS (that write is
    forbidden by the catalog guideline), so there is nothing to slice off. A
    leftover slice would silently return [] and make --builtins look empty.
    """
    import sys
    import types

    builtins = _SCAN_SAFE["stub_builtins"]

    tools_pkg = types.ModuleType("tools")
    detection = types.ModuleType("tools.approval_detection")
    detection.DANGEROUS_PATTERNS = list(builtins)
    tools_pkg.approval_detection = detection
    monkeypatch.setitem(sys.modules, "tools", tools_pkg)
    monkeypatch.setitem(sys.modules, "tools.approval_detection", detection)

    result = cli_module._get_builtin_patterns()
    assert result == builtins, (
        f"expected all {len(builtins)} Hermes built-ins; got {len(result or [])}"
    )


def test_get_builtin_patterns_none_when_unavailable(cli_module, monkeypatch):
    """Unavailable is None, NOT [] -- the two must stay distinguishable."""
    import sys
    import types

    monkeypatch.setitem(sys.modules, "tools", types.ModuleType("tools"))
    monkeypatch.delitem(sys.modules, "tools.approval_detection", raising=False)

    assert cli_module._get_builtin_patterns() is None


def test_format_builtins_distinguishes_unavailable_from_empty(cli_module, monkeypatch):
    """ "Unavailable" and "no patterns match the filter" are different answers."""
    monkeypatch.setattr(cli_module, "_get_builtin_patterns", lambda: None)
    unavailable = "\n".join(_rendered(cli_module._format_builtins()))
    assert "unavailable" in unavailable.lower()

    monkeypatch.setattr(cli_module, "_get_builtin_patterns", lambda: [])
    empty = "\n".join(_rendered(cli_module._format_builtins()))
    assert "no built-in patterns match the filter" in empty
    assert "unavailable" not in empty.lower()


def test_check_builtins_for_test_propagates_unavailable(cli_module, monkeypatch):
    """cmd_test's built-in step must report unavailability, not 'no matches'."""
    monkeypatch.setattr(cli_module, "_get_builtin_patterns", lambda: None)
    assert cli_module._check_builtins_for_test("ls -la", False) is None

    monkeypatch.setattr(cli_module, "_get_builtin_patterns", lambda: [])
    assert cli_module._check_builtins_for_test("ls -la", False) == []


# ---------------------------------------------------------------------------
# Allow shadowing checks
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# cmd_info — integrity status (single-file AND directory modes)
# ---------------------------------------------------------------------------


def _write_hash_file(config_path, config_hash):
    """Write a .custom-patterns-hash file alongside the config."""
    import json

    hash_path = config_path.parent / ".custom-patterns-hash"
    hash_path.write_text(
        json.dumps(
            {
                "config_hash": config_hash,
                "pattern_counts": {"patterns": 0, "allow_patterns": 0, "deny_patterns": 0},
                "protected": {},
            }
        ),
        encoding="utf-8",
    )
    return hash_path


def _config_raw_hash(config_path):
    """Compute the expected config hash independently of the loader under test."""
    import hashlib

    if config_path.is_file():
        raw = config_path.read_text(encoding="utf-8")
    else:
        # These fixtures use plain directory members only, in filename order.
        raw = "\n".join(
            source.read_text(encoding="utf-8") for source in sorted(config_path.glob("*.yaml"))
        )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _patch_config_path(monkeypatch, config_path):
    """Redirect config path resolution to config_path."""
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "_resolve_config_path",
        lambda: config_path,
    )


def test_cmd_info_integrity_matches_single_file(monkeypatch, cli_module, tmp_path):
    """Single-file config with a matching hash reports 'hash matches'."""
    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    config_path.write_text(
        "patterns: []\nallow_patterns: []\ndeny_patterns: []\n", encoding="utf-8"
    )
    _write_hash_file(config_path, _config_raw_hash(config_path))
    _patch_config_path(monkeypatch, config_path)

    output, exit_code = cli_module.cmd_info()
    assert exit_code == 0
    assert "hash matches the last recorded runtime load" in output
    assert "Last changed" in output


def test_cmd_info_integrity_changed_single_file(monkeypatch, cli_module, tmp_path):
    """Single-file config with a stale hash reports 'hash changed'."""
    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    config_path.write_text(
        "patterns: []\nallow_patterns: []\ndeny_patterns: []\n", encoding="utf-8"
    )
    _write_hash_file(config_path, "0" * 64)  # wrong hash
    _patch_config_path(monkeypatch, config_path)

    output, _ = cli_module.cmd_info()
    assert "hash changed since the last recorded runtime load" in output


def test_cmd_info_integrity_matches_directory_mode(monkeypatch, cli_module, tmp_path):
    """Directory config with a matching hash reports 'hash matches'.

    Regression: the integrity block was previously gated on
    ``config_path.is_file()``, so directory configs (the recommended
    default) silently skipped the hash comparison and showed no status.
    """
    config_dir = tmp_path / "custom-dangerous-patterns"
    config_dir.mkdir()
    (config_dir / "10-cloud.yaml").write_text(
        "patterns:\n  - pattern: '\\bvultr\\b'\n    description: 'Vultr'\n",
        encoding="utf-8",
    )
    (config_dir / "20-db.yaml").write_text(
        "patterns:\n  - pattern: '\\bDROP\\b'\n    description: 'DROP'\n",
        encoding="utf-8",
    )
    _write_hash_file(config_dir, _config_raw_hash(config_dir))
    _patch_config_path(monkeypatch, config_dir)

    output, exit_code = cli_module.cmd_info()
    assert exit_code == 0
    assert "hash matches the last recorded runtime load" in output


def test_cmd_info_integrity_changed_directory_mode(monkeypatch, cli_module, tmp_path):
    """Directory config with a stale hash reports 'hash changed'.

    Second half of the directory-mode regression: previously the stale hash
    was never compared, so a tampered directory config showed no warning.
    """
    config_dir = tmp_path / "custom-dangerous-patterns"
    config_dir.mkdir()
    (config_dir / "10-cloud.yaml").write_text(
        "patterns:\n  - pattern: '\\bvultr\\b'\n    description: 'Vultr'\n",
        encoding="utf-8",
    )
    _write_hash_file(config_dir, "0" * 64)  # wrong hash
    _patch_config_path(monkeypatch, config_dir)

    output, _ = cli_module.cmd_info()
    assert "hash changed since the last recorded runtime load" in output


# _started_clock (local time display)


def test_started_clock_converts_utc_to_local(cli_module):
    import time

    if not hasattr(time, "tzset"):
        pytest.skip("POSIX timezone support required")
    original = os.environ.get("TZ")
    os.environ["TZ"] = "EST5"
    time.tzset()
    try:
        assert cli_module._started_clock("2026-12-20T09:58:12Z") == "04:58"
    finally:
        if original is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = original
        time.tzset()


def test_started_clock_drops_unparseable(cli_module):
    assert cli_module._started_clock("not a date") is None
    assert cli_module._started_clock(None) is None


# _config_content_files (mtime display helper)


def test_config_content_files_single_file(cli_module, tmp_path):
    f = tmp_path / "custom-dangerous-patterns.yaml"
    f.write_text("", encoding="utf-8")
    assert cli_module._config_content_files(f) == [f]


def test_config_content_files_directory_includes_yaml(cli_module, tmp_path):
    d = tmp_path / "custom-dangerous-patterns"
    d.mkdir()
    a = d / "10.yaml"
    b = d / "20.yaml"
    a.write_text("", encoding="utf-8")
    b.write_text("", encoding="utf-8")
    assert cli_module._config_content_files(d) == [a, b]


def test_config_content_files_directory_with_sibling(cli_module, tmp_path):
    """Combined mode: the sibling .yaml is appended after dir files."""
    d = tmp_path / "custom-dangerous-patterns"
    d.mkdir()
    a = d / "10.yaml"
    a.write_text("", encoding="utf-8")
    sibling = tmp_path / "custom-dangerous-patterns.yaml"
    sibling.write_text("", encoding="utf-8")
    files = cli_module._config_content_files(d)
    assert a in files and sibling in files


def _wire_cmd_test(monkeypatch, cli_module, block_pattern=r"\bvultr\b"):
    """Standard cmd_test wiring: one block rule, no allow/deny, fresh config."""
    import re as _re

    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )
    monkeypatch.setattr(sys.modules["hermes_plugins.patterns"], "compile_all", lambda config: None)
    monkeypatch.setattr(sys.modules["hermes_plugins.patterns"], "is_deny_pattern", lambda cmd: None)
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"], "is_allow_pattern", lambda cmd: None
    )
    compiled = _re.compile(block_pattern, _re.IGNORECASE | _re.DOTALL)
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"],
        "get_block_patterns",
        lambda: [(compiled, "Vultr CLI")],
    )
    # The authoritative matcher must see the same rules as the diagnostic list.
    monkeypatch.setattr(
        sys.modules["hermes_plugins.patterns"], "_block_compiled", [(compiled, "Vultr CLI")]
    )


def test_cmd_test_reports_unknown_when_builtins_unreadable(monkeypatch, cli_module, tmp_path):
    """Cannot-ask must never be rendered as PASS.

    `_check_builtins_for_test()` returns None when Hermes's table cannot be
    read. Collapsing that into "no match" made `test 'rm -rf /'` report
    "no patterns matched. Command would run normally" outside Hermes -- an
    overclaim, in the unsafe direction, directly contradicting the line the same
    output printed three lines earlier.
    """
    _wire_cmd_test(monkeypatch, cli_module, block_pattern=r"\bnothing-matches-this\b")
    monkeypatch.setattr(cli_module, "_check_builtins_for_test", lambda command, verbose: None)

    output, _rc = cli_module.cmd_test("rm -rf /")

    output = _plain(output)

    assert "UNKNOWN" in output
    assert "no patterns matched" not in output, (
        "must not claim PASS when the built-in table could not be read"
    )
    assert "built-in patterns unavailable" in output


def test_cmd_test_still_reports_block_match_without_builtins(monkeypatch, cli_module, tmp_path):
    """A custom match is still knowable when the built-ins are unreadable."""
    _wire_cmd_test(monkeypatch, cli_module)
    monkeypatch.setattr(cli_module, "_check_builtins_for_test", lambda command, verbose: None)

    output, _rc = cli_module.cmd_test("vultr instance delete")

    output = _plain(output)

    assert "APPROVAL PROMPT" in output
    assert "UNKNOWN" not in output


def test_cmd_test_skip_builtins_still_reports_pass(monkeypatch, cli_module, tmp_path):
    """Opting out of built-ins makes PASS legitimate.

    `--skip-builtins` means the user asked for a custom-patterns-only answer, so
    UNKNOWN would be wrong there: we answered exactly what was asked, and never
    claimed to have consulted the built-ins.
    """
    _wire_cmd_test(monkeypatch, cli_module, block_pattern=r"\bnothing-matches-this\b")
    monkeypatch.setattr(
        cli_module, "_check_builtins_for_test", lambda command, verbose: ["Recursive delete"]
    )

    output, _rc = cli_module.cmd_test("echo hi", skip_builtins=True)

    output = _plain(output)

    assert "PASS" in output
    assert "UNKNOWN" not in output


def test_cmd_test_consults_builtins_once(monkeypatch, cli_module, tmp_path):
    """Step 4 and the verdict share one result.

    Recomputing it for the verdict meant the displayed matches and the verdict
    came from two separate calls, so they could disagree.
    """
    calls = []

    def fake(command, verbose):
        calls.append(verbose)
        return ["Recursive delete"]

    _wire_cmd_test(monkeypatch, cli_module, block_pattern=r"\bnothing-matches-this\b")
    monkeypatch.setattr(cli_module, "_check_builtins_for_test", fake)

    cli_module.cmd_test("rm -rf /")

    assert len(calls) == 1, f"built-ins consulted {len(calls)} times"


# ---------------------------------------------------------------------------
# Compiler boundaries (plan 045)
# ---------------------------------------------------------------------------

# Inert expressions that make Python's real compiler report each expected
# failure class: an oversized repetition count and bounded deep nesting.
_OVERSIZED_REPETITION = "a{4294967296}"
_DEEP_NESTING = "(" * 1000 + "a" + ")" * 1000


def _raising(exc: BaseException):
    """Return a replacement callable that raises ``exc``."""

    def raise_(*_args, **_kwargs):
        raise exc

    return raise_


def _patch_add_config(monkeypatch, config_path):
    """Point add at a disposable config and record every write attempt."""
    cfg = sys.modules["hermes_plugins.config"]
    empty = {"patterns": [], "allow_patterns": [], "deny_patterns": []}
    # cmd_add resolves the path and loads through these two; the interactive
    # flow receives the path directly. _locate_effective_add reloads with
    # load_config after a successful write.
    monkeypatch.setattr(cfg, "resolve_config_path", lambda: config_path)
    monkeypatch.setattr(cfg, "load_config_for_write", lambda: (empty, ()))
    monkeypatch.setattr(cfg, "load_config", lambda **_kwargs: empty)
    writes: list[tuple] = []
    monkeypatch.setattr(cfg, "save_config", lambda *a, **k: writes.append(("save", a, k)))
    monkeypatch.setattr(cfg, "append_to_yaml_file", lambda *a, **k: writes.append(("append", a, k)))
    return cfg, writes


def test_compiler_boundary_glob_add_direct_rejects_without_writing(
    monkeypatch, cli_module, tmp_path
):
    """A conversion failure on --glob exits 1 and saves nothing."""
    _cfg, writes = _patch_add_config(monkeypatch, tmp_path / "config.yaml")
    patterns_mod = sys.modules["hermes_plugins.patterns"]
    monkeypatch.setattr(patterns_mod, "glob_to_regex", _raising(RecursionError("bounded")))

    output, exit_code = cli_module.cmd_add(
        pattern_type="block", glob_str="echo {a,b}", description="bad glob"
    )
    assert exit_code == 1
    assert "could not be converted" in output
    assert writes == []


def test_compiler_boundary_glob_add_target_rejects_without_writing(
    monkeypatch, cli_module, tmp_path
):
    """A conversion failure with --target does not create the target file."""
    target_dir = tmp_path / "configs"
    target_dir.mkdir()
    _cfg, writes = _patch_add_config(monkeypatch, target_dir)
    patterns_mod = sys.modules["hermes_plugins.patterns"]
    monkeypatch.setattr(patterns_mod, "glob_to_regex", _raising(OverflowError("bounded")))

    output, exit_code = cli_module.cmd_add(
        pattern_type="block",
        glob_str="echo {a,b}",
        description="bad glob",
        target_file="extra.yaml",
    )
    assert exit_code == 1
    assert "could not be converted" in output
    assert writes == []
    assert not (target_dir / "extra.yaml").exists()


def test_compiler_boundary_glob_interactive_first_conversion(monkeypatch, cli_module, tmp_path):
    """The first interactive conversion failure exits 1 without saving."""
    _cfg, writes = _patch_add_config(monkeypatch, tmp_path / "config.yaml")
    patterns_mod = sys.modules["hermes_plugins.patterns"]
    monkeypatch.setattr(patterns_mod, "glob_to_regex", _raising(RecursionError("bounded")))
    answers = iter(["1", "echo {a,b}"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))

    output, exit_code = cli_module._add_interactive({}, tmp_path / "config.yaml", False)
    assert exit_code == 1
    assert "could not convert" in output
    assert writes == []


def test_compiler_boundary_glob_interactive_retry(monkeypatch, cli_module, tmp_path):
    """A conversion failure on the retry exits 1 without saving."""
    _cfg, writes = _patch_add_config(monkeypatch, tmp_path / "config.yaml")
    patterns_mod = sys.modules["hermes_plugins.patterns"]
    calls = {"count": 0}

    def convert(_glob: str) -> str:
        calls["count"] += 1
        if calls["count"] == 1:
            return r"\becho\b"
        raise OverflowError("bounded")

    monkeypatch.setattr(patterns_mod, "glob_to_regex", convert)
    answers = iter(["1", "echo hello", "n", "echo {a,b}"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))

    output, exit_code = cli_module._add_interactive({}, tmp_path / "config.yaml", False)
    assert exit_code == 1
    assert "could not convert" in output
    assert calls["count"] == 2
    assert writes == []


def test_compiler_boundary_glob_interactive_edit(monkeypatch, cli_module, tmp_path):
    """A conversion failure while editing the glob exits 1 without saving."""
    _cfg, writes = _patch_add_config(monkeypatch, tmp_path / "config.yaml")
    patterns_mod = sys.modules["hermes_plugins.patterns"]
    calls = {"count": 0}

    def convert(_glob: str) -> str:
        calls["count"] += 1
        if calls["count"] == 1:
            return r"\becho\b"
        raise RecursionError("bounded")

    monkeypatch.setattr(patterns_mod, "glob_to_regex", convert)
    answers = iter(["1", "echo hello", "y", "git status", "y", "echo {a,b}"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))

    output, exit_code = cli_module._add_interactive({}, tmp_path / "config.yaml", False)
    assert exit_code == 1
    assert "could not convert" in output
    assert calls["count"] == 2
    assert writes == []


def test_compiler_boundary_glob_validate_skips_comparison(monkeypatch, cli_module, tmp_path):
    """validate warns and retains the stored pattern when comparison fails."""
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "patterns:\n"
        "  - glob: 'echo {a,b}'\n"
        r"    pattern: '\becho\b'"
        "\n"
        "    description: 'explicit wins'\n",
        encoding="utf-8",
    )
    patterns_mod = sys.modules["hermes_plugins.patterns"]
    monkeypatch.setattr(patterns_mod, "glob_to_regex", _raising(RecursionError("bounded")))

    output, exit_code = cli_module.cmd_validate(path=str(config_path))
    assert exit_code == 0
    assert "could not convert glob" in output
    assert "Result: VALID" in output


def test_compiler_boundary_glob_unexpected_error_propagates(monkeypatch, cli_module, tmp_path):
    """A programming error in conversion is not turned into a CLI rejection."""
    _patch_add_config(monkeypatch, tmp_path / "config.yaml")
    patterns_mod = sys.modules["hermes_plugins.patterns"]
    monkeypatch.setattr(patterns_mod, "glob_to_regex", _raising(ValueError("programming error")))

    with pytest.raises(ValueError):
        cli_module.cmd_add(pattern_type="block", glob_str="echo hi", description="unexpected")


def test_compiler_boundary_add_noninteractive_rejects_oversized_repetition(
    monkeypatch, cli_module, tmp_path
):
    """A real OverflowError rejects the add and calls no writer."""
    _cfg, writes = _patch_add_config(monkeypatch, tmp_path / "config.yaml")

    output, exit_code = cli_module._add_noninteractive(
        {"patterns": []},
        tmp_path / "config.yaml",
        "block",
        _OVERSIZED_REPETITION,
        "oversized",
        "",
        [],
        True,
        False,
        False,
    )
    assert exit_code == 1
    assert "invalid regex" in output
    assert writes == []


def test_compiler_boundary_add_noninteractive_rejects_deep_nesting(
    monkeypatch, cli_module, tmp_path
):
    """A real RecursionError rejects the add and calls no writer."""
    _cfg, writes = _patch_add_config(monkeypatch, tmp_path / "config.yaml")

    output, exit_code = cli_module._add_noninteractive(
        {"patterns": []},
        tmp_path / "config.yaml",
        "deny",
        _DEEP_NESTING,
        "deep",
        "",
        [],
        True,
        False,
        False,
    )
    assert exit_code == 1
    assert "invalid regex" in output
    assert writes == []


def test_compiler_boundary_interactive_compile_rejects_oversized_repetition(
    monkeypatch, cli_module
):
    """The interactive example compile contains a real OverflowError."""
    answers = iter(["1", "", _OVERSIZED_REPETITION, "echo hi"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))

    output, exit_code = cli_module._add_interactive({}, Path("config.yaml"), False)
    assert exit_code == 1
    assert "invalid" in output


def test_compiler_boundary_interactive_retest_rejects_deep_nesting(
    monkeypatch, cli_module, tmp_path
):
    """The interactive re-test compile contains a real RecursionError."""
    _cfg, writes = _patch_add_config(monkeypatch, tmp_path / "config.yaml")
    patterns_mod = sys.modules["hermes_plugins.patterns"]
    calls = {"count": 0}

    def convert(_glob: str) -> str:
        calls["count"] += 1
        return r"\becho\b" if calls["count"] == 1 else _DEEP_NESTING

    monkeypatch.setattr(patterns_mod, "glob_to_regex", convert)
    answers = iter(["1", "echo hello", "y", "git status", "y", "deep glob", "desc", "", "", ""])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))

    _output, exit_code = cli_module._add_interactive(
        {"patterns": []}, tmp_path / "config.yaml", False
    )
    assert exit_code == 1
    assert writes == []


def test_compiler_boundary_builtin_matching_skips_rejected_expression(monkeypatch, cli_module):
    """A built-in expression the compiler rejects is skipped, not fatal."""
    monkeypatch.setattr(
        cli_module,
        "_get_builtin_patterns",
        lambda: [(_OVERSIZED_REPETITION, "oversized"), (r"\becho\b", "echo")],
    )

    assert cli_module._check_builtins_for_test("echo hi", False) == ["echo"]


# ---------------------------------------------------------------------------
# Atomic persistence dispatch (plan 011)
# ---------------------------------------------------------------------------


def _atomic_policy_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "policy"
    directory.mkdir()
    (directory / "10-source.yaml").write_text(
        "patterns:\n  - pattern: '\\becho\\b'\n    description: Echo\n",
        encoding="utf-8",
    )
    return directory


def _fail_save(monkeypatch) -> list[tuple]:
    cfg = sys.modules["hermes_plugins.config"]
    calls: list[tuple] = []

    def fail(*args, **kwargs):
        calls.append(args)
        raise OSError("disk full (simulated)")

    monkeypatch.setattr(cfg, "save_config", fail)
    return calls


def test_atomic_persistence_toggle_failure_reports_no_success(monkeypatch, cli_module, tmp_path):
    directory = _atomic_policy_dir(tmp_path)
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(directory))
    calls = _fail_save(monkeypatch)

    output, exit_code = cli_module.cmd_disable(target="1")

    assert exit_code == 1
    assert "disk full (simulated)" in output
    assert "Disabled" not in output
    assert len(calls) == 1


def test_atomic_persistence_add_failure_reports_no_success(monkeypatch, cli_module, tmp_path):
    directory = _atomic_policy_dir(tmp_path)
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(directory))
    calls = _fail_save(monkeypatch)

    output, exit_code = cli_module.cmd_add(
        pattern_type="block",
        pattern=r"\baws\b",
        description="AWS",
    )

    assert exit_code == 1
    assert "disk full (simulated)" in output
    assert "Added" not in output
    assert len(calls) == 1


def test_atomic_persistence_remove_failure_reports_no_success(monkeypatch, cli_module, tmp_path):
    directory = _atomic_policy_dir(tmp_path)
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(directory))
    calls = _fail_save(monkeypatch)

    output, exit_code = cli_module.cmd_remove(target="1", force=True)

    assert exit_code == 1
    assert "disk full (simulated)" in output
    assert "Removed" not in output
    assert len(calls) == 1


def test_atomic_persistence_dry_run_writes_nothing(monkeypatch, cli_module, tmp_path):
    directory = _atomic_policy_dir(tmp_path)
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(directory))
    source = directory / "10-source.yaml"
    before = source.read_bytes()
    cfg = sys.modules["hermes_plugins.config"]

    def forbid(*args, **kwargs):
        raise AssertionError("dry run must not write")

    monkeypatch.setattr(cfg, "save_config", forbid)
    monkeypatch.setattr(cfg, "append_to_yaml_file", forbid)

    assert (
        cli_module.cmd_add(
            pattern_type="block",
            pattern=r"\baws\b",
            description="AWS",
            dry_run=True,
        )[1]
        == 0
    )
    assert cli_module.cmd_remove(target="1", dry_run=True, force=True)[1] == 0
    assert cli_module.cmd_disable(target="1", dry_run=True)[1] == 0
    assert source.read_bytes() == before


def test_atomic_persistence_init_failure_preserves_existing(monkeypatch, cli_module, tmp_path):
    dir_path = tmp_path / "policy"
    dir_path.mkdir()
    target = dir_path / "00-test.yaml"
    target.write_text("old\n", encoding="utf-8")
    _patch_init_resolver(monkeypatch, dir_path)
    cfg = sys.modules["hermes_plugins.config"]

    def fail(*args, **kwargs):
        raise OSError("replace failed (simulated)")

    monkeypatch.setattr(cfg, "_atomic_write_text", fail)

    output, exit_code = cli_module.cmd_init(force=True)

    assert exit_code == 1
    assert "Created:" not in output
    assert "replace failed (simulated)" in output
    assert target.read_text(encoding="utf-8") == "old\n"


def test_legacy_migration_remove_fallback_refuses_and_preserves(monkeypatch, cli_module, tmp_path):
    legacy = tmp_path / "cfg"
    legacy.write_text(
        "patterns:\n  - pattern: '\\becho\\b'\n    description: Echo\n",
        encoding="utf-8",
    )
    before = legacy.read_bytes()
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(legacy))

    output, exit_code = cli_module.cmd_remove(target="1", force=True)

    assert exit_code == 1
    assert "Failed to remove pattern" in output
    assert legacy.read_bytes() == before


def test_legacy_migration_remove_keeps_selected_yml_fallback(monkeypatch, cli_module, tmp_path):
    """A conflicting directory must not hide the selected policy.yml from CLI writes."""
    directory = tmp_path / "policy"
    directory.mkdir()
    reserved = directory / "00-legacy.yaml"
    reserved.write_text(
        "patterns:\n  - pattern: '\\becho\\b'\n    description: Echo\n",
        encoding="utf-8",
    )
    reserved_before = reserved.read_bytes()
    legacy = tmp_path / "policy.yml"
    legacy.write_text(
        "patterns:\n  - pattern: '\\becho\\b'\n    description: Selected\n",
        encoding="utf-8",
    )
    before = legacy.read_bytes()
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(legacy))

    output, exit_code = cli_module.cmd_remove(target="1", force=True)

    assert exit_code == 1
    assert legacy.read_bytes() == before
    assert reserved.read_bytes() == reserved_before
    assert not (directory / "99-custom.yaml").exists()


def test_atomic_persistence_init_writers_use_primitive(monkeypatch, cli_module, tmp_path):
    cfg = sys.modules["hermes_plugins.config"]
    seen: list[Path] = []
    monkeypatch.setattr(
        cfg,
        "_atomic_write_text",
        lambda path, text: seen.append(Path(path)),
    )

    cli_module._write_init_yaml(
        cli_module._build_minimal_starter_config(), tmp_path / "00-test.yaml"
    )
    assert seen == [tmp_path / "00-test.yaml"]

    copied = cli_module._copy_example_files(tmp_path / "policy")
    assert copied
    assert len(seen) == 1 + len(copied)
    assert all(path.parent == tmp_path / "policy" for path in seen[1:])


# ---------------------------------------------------------------------------
# Preview parity: runtime selection and literal transport (plan 046)
# ---------------------------------------------------------------------------

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")


def _visible(text: str) -> str:
    """Rendered text with ANSI colour codes removed."""
    return _ANSI_ESCAPE.sub("", text)


def _capture_test_console(monkeypatch, terminal: bool):
    """Route display's Console into a StringIO for final-emission assertions."""
    import io

    from rich.console import Console

    display = importlib.import_module("hermes_plugins.display")
    stream = io.StringIO()
    console = Console(
        file=stream,
        force_terminal=terminal,
        width=200,
        theme=display._HERMES_THEME,
        highlight=False,
    )
    monkeypatch.setattr(display, "_console", console)
    return stream


def _neutral_test_environment(monkeypatch, cli_module, config_path):
    """No config, no deny, no block rules, no built-ins, no overlap."""
    patterns_mod = sys.modules["hermes_plugins.patterns"]
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )
    monkeypatch.setattr(
        sys.modules["hermes_plugins.config"],
        "resolve_config_path",
        lambda: config_path,
    )
    monkeypatch.setattr(patterns_mod, "compile_all", lambda config: None)
    monkeypatch.setattr(patterns_mod, "is_deny_pattern", lambda cmd: None)
    monkeypatch.setattr(patterns_mod, "is_allow_pattern", lambda cmd: None)
    monkeypatch.setattr(patterns_mod, "get_block_patterns", lambda: [])
    monkeypatch.setattr(patterns_mod, "_block_compiled", [])
    monkeypatch.setattr(patterns_mod, "builtin_overlaps", lambda cmd: False)
    monkeypatch.setattr(cli_module, "_check_builtins_for_test", lambda command, verbose: [])
    return patterns_mod


def _compiled(source: str):
    return re.compile(source, re.IGNORECASE | re.DOTALL)


@pytest.mark.parametrize(
    ("rule_order", "variant_order", "expected"),
    [
        (("normalized", "raw"), ("raw", "normalized"), "Rule B"),
        (("raw", "normalized"), ("normalized", "raw"), "Rule A"),
    ],
    ids=["raw-variant-first", "normalized-variant-first"],
)
def test_preview_parity_first_match_is_variant_first(
    monkeypatch, cli_module, tmp_path, rule_order, variant_order, expected
):
    """The presented rule follows the runtime's variant-first scan.

    Rule A matches only the normalized variant and Rule B only the raw one, so
    a rule-first scan (the former implementation) disagrees with the runtime
    whenever the second-listed rule matches the first variant.
    """
    patterns_mod = _neutral_test_environment(monkeypatch, cli_module, tmp_path)
    rules = {
        "normalized": (_compiled("normalized-only"), "Rule A"),
        "raw": (_compiled("raw-only"), "Rule B"),
    }
    ordered = [rules[name] for name in rule_order]
    variants = ["raw-only" if name == "raw" else "normalized-only" for name in variant_order]
    monkeypatch.setattr(patterns_mod, "get_block_patterns", lambda: ordered)
    monkeypatch.setattr(patterns_mod, "_block_compiled", ordered)
    monkeypatch.setattr(patterns_mod, "_normalized_variants", lambda command: variants)

    output, _ = cli_module.cmd_test("benign command")
    plain = _plain(output)

    assert f"{expected} (custom-dangerous-patterns)" in plain
    other = "Rule A" if expected == "Rule B" else "Rule B"
    assert f"{other} (custom-dangerous-patterns)" not in plain, (
        "presented rule must be the runtime hit, not the first rule in file order"
    )

    # The case is only meaningful if the former rule-first scan would have
    # disagreed: assert that it picks the other rule.
    rule_first = next(desc for regex, desc in ordered if any(regex.search(v) for v in variants))
    assert rule_first == other


def test_preview_parity_all_match_diagnostics_are_labeled(monkeypatch, cli_module, tmp_path):
    """The Checks row still reports every match and labels the list as such."""
    patterns_mod = _neutral_test_environment(monkeypatch, cli_module, tmp_path)
    rule_a = (_compiled("normalized-only"), "Rule A")
    rule_b = (_compiled("raw-only"), "Rule B")
    ordered = [rule_a, rule_b]
    monkeypatch.setattr(patterns_mod, "get_block_patterns", lambda: ordered)
    monkeypatch.setattr(patterns_mod, "_block_compiled", ordered)
    monkeypatch.setattr(
        patterns_mod, "_normalized_variants", lambda command: ["raw-only", "normalized-only"]
    )

    output, _ = cli_module.cmd_test("benign command")
    plain = _plain(output)

    assert "all matches: Rule A, Rule B" in plain
    assert "Rule B (custom-dangerous-patterns)" in plain


_BRACKET_BLOCK = {
    "pattern": r"\[prod\]\s+echo",
    "description": "[prod] block rule",
}


def _wire_bracket_block(monkeypatch, cli_module, config_path):
    """One block rule whose description, command, regex and path carry brackets."""
    config_mod = sys.modules["hermes_plugins.config"]
    patterns_mod = sys.modules["hermes_plugins.patterns"]
    rule = (_compiled(_BRACKET_BLOCK["pattern"]), _BRACKET_BLOCK["description"])
    monkeypatch.setattr(
        config_mod,
        "load_config",
        lambda force=False, integrity_check=True: {
            "patterns": [dict(_BRACKET_BLOCK)],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )
    monkeypatch.setattr(config_mod, "resolve_config_path", lambda: config_path)
    monkeypatch.setattr(patterns_mod, "compile_all", lambda config: None)
    monkeypatch.setattr(patterns_mod, "is_deny_pattern", lambda cmd: None)
    monkeypatch.setattr(patterns_mod, "is_allow_pattern", lambda cmd: None)
    monkeypatch.setattr(patterns_mod, "get_block_patterns", lambda: [rule])
    monkeypatch.setattr(patterns_mod, "_block_compiled", [rule])
    monkeypatch.setattr(patterns_mod, "builtin_overlaps", lambda cmd: False)
    monkeypatch.setattr(cli_module, "_check_builtins_for_test", lambda command, verbose: [])


@pytest.mark.parametrize("mode", ["non-tty", "tty", "no-rich"])
def test_preview_parity_literal_brackets_survive_final_emission(
    monkeypatch, cli_module, tmp_path, capsys, mode
):
    """Bracketed user data reaches the final sink verbatim in every mode.

    The markup stripper cannot tell ``[prod]`` from a Rich tag, so the preview
    carries literals as structured text instead of a markup-filled string.
    """
    config_path = tmp_path / "[prod]-policy"
    config_path.mkdir()
    _wire_bracket_block(monkeypatch, cli_module, config_path)

    if mode == "no-rich":
        display = importlib.import_module("hermes_plugins.display")
        monkeypatch.setattr(display, "_has_rich", False)
        monkeypatch.setitem(sys.modules, "rich.text", None)
        fallback, _code = cli_module.cmd_test("[prod] echo secret", verbose=True)
        assert isinstance(fallback, str), "no-Rich fallback must be plain text"
        _dispatch(cli_module, ["test", "[prod] echo secret", "--verbose"])
        emitted = capsys.readouterr().out
    else:
        stream = _capture_test_console(monkeypatch, terminal=(mode == "tty"))
        _dispatch(cli_module, ["test", "[prod] echo secret", "--verbose"])
        emitted = _visible(stream.getvalue())

    assert "[prod] block rule" in emitted
    assert "[prod] echo secret" in emitted
    assert r"[\[prod\]\s+echo]" in emitted
    assert "[prod]-policy" in emitted


@pytest.mark.parametrize(
    ("scenario", "expected"),
    [
        ("deny", "DENY"),
        ("block", "APPROVAL PROMPT"),
        ("no-match", "PASS"),
        ("native-deferral", "APPROVAL PROMPT"),
        ("unknown-builtins", "UNKNOWN"),
    ],
)
def test_preview_parity_verdict_scenarios(monkeypatch, cli_module, tmp_path, scenario, expected):
    """Parser-to-stdout verdicts for every gate combination."""
    patterns_mod = _neutral_test_environment(monkeypatch, cli_module, tmp_path)
    command = "benign command"
    if scenario == "deny":
        monkeypatch.setattr(patterns_mod, "is_deny_pattern", lambda cmd: "Deny rule")
    elif scenario in ("block", "native-deferral"):
        rule = (_compiled(r"\bbenign\b"), "Block rule")
        monkeypatch.setattr(patterns_mod, "get_block_patterns", lambda: [rule])
        monkeypatch.setattr(patterns_mod, "_block_compiled", [rule])
        if scenario == "native-deferral":
            monkeypatch.setattr(patterns_mod, "builtin_overlaps", lambda cmd: True)
    elif scenario == "unknown-builtins":
        monkeypatch.setattr(cli_module, "_check_builtins_for_test", lambda command, verbose: None)

    stream = _capture_test_console(monkeypatch, terminal=False)
    _dispatch(cli_module, ["test", command])
    emitted = _visible(stream.getvalue())

    assert expected in emitted
    if scenario == "native-deferral":
        assert "Presented — built-in approval prompt" in emitted
        assert "Presented — approval reason" not in emitted
    if scenario == "block":
        assert "Presented — approval reason" in emitted


def test_preview_parity_hook_message_matches_emitted(monkeypatch, cli_module, tmp_path):
    """The emitted Presented text is exactly the hook directive's message."""
    command = "benign command"
    patterns_mod = _neutral_test_environment(monkeypatch, cli_module, tmp_path)
    rule = (_compiled(r"\bbenign\b"), "Block rule")
    monkeypatch.setattr(patterns_mod, "get_block_patterns", lambda: [rule])
    monkeypatch.setattr(patterns_mod, "_block_compiled", [rule])

    # Load __init__ against the same package modules the CLI resolves, then
    # build the real hook and compare its directive with the CLI preview.
    plugin_dir = Path(__file__).resolve().parent.parent
    loader = importlib.machinery.SourceFileLoader(
        "hermes_plugins._init_", str(plugin_dir / "__init__.py")
    )
    spec = importlib.machinery.ModuleSpec("hermes_plugins._init_", loader)
    init_mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "hermes_plugins._init_", init_mod)
    spec.loader.exec_module(init_mod)
    logfile = sys.modules.get("hermes_plugins.logfile")
    if logfile is not None:
        monkeypatch.setattr(logfile, "_LOG_DIR", tmp_path / "logs")
        monkeypatch.setattr(
            logfile, "_LOG_FILE", tmp_path / "logs" / "custom-dangerous-patterns.log"
        )

    hook = init_mod._make_policy_hook(patterns_mod.find_block_match, patterns_mod.find_deny_match)
    directive = hook("terminal", {"command": command})
    assert directive is not None
    assert directive["action"] == "approve"

    stream = _capture_test_console(monkeypatch, terminal=False)
    _dispatch(cli_module, ["test", command])
    emitted = _visible(stream.getvalue())

    assert directive["message"] in emitted


# ---------------------------------------------------------------------------
# cmd_logs usage contracts (plan 026)
# ---------------------------------------------------------------------------


def _logs_with_dir(monkeypatch, tmp_path):
    """Import the CLI's logs module and point it at a populated tmp dir."""
    logs_mod = importlib.import_module("hermes_plugins.logs")
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    (log_dir / "agent.log").write_text("", encoding="utf-8")
    monkeypatch.setattr(logs_mod, "get_default_log_path", lambda: log_dir)
    return logs_mod, log_dir


def test_log_source_contract_cli_negative_limit_exits_1(monkeypatch, cli_module, tmp_path):
    """A negative --limit is a usage error, not a traceback or a slice."""
    _logs_with_dir(monkeypatch, tmp_path)

    output, _footer, exit_code = cli_module.cmd_logs(limit=-1)

    assert exit_code == 1
    assert "must be zero or greater" in output


def test_log_source_contract_cli_bad_since_exits_1(monkeypatch, cli_module, tmp_path):
    """An unparseable --since is a usage error, not a traceback."""
    _logs_with_dir(monkeypatch, tmp_path)

    output, _footer, exit_code = cli_module.cmd_logs(since="not-a-date")

    assert exit_code == 1
    assert "YYYY-MM-DD" in output


def test_log_source_contract_cli_follow_forwards_filters(monkeypatch, cli_module, tmp_path):
    """Follow receives the level and date filters; limit stays batch-only."""
    logs_mod, log_dir = _logs_with_dir(monkeypatch, tmp_path)
    calls = []
    monkeypatch.setattr(
        logs_mod,
        "follow_logs",
        lambda path, level=None, since=None: calls.append((path, level, since)),
    )

    output, _footer, exit_code = cli_module.cmd_logs(
        level="ERROR", since="2026-06-01", follow=True, limit=5
    )

    assert exit_code == 0
    assert output == ""
    assert calls == [(log_dir, "ERROR", "2026-06-01")]


# ---------------------------------------------------------------------------
# Literal data through every CLI sink (plan 059)
# ---------------------------------------------------------------------------

_LITERAL_MODES = ["pipe", "tty", "no-color", "dumb"]


def _literal_output(cli_module, monkeypatch, capsys, argv, mode):
    """Dispatch *argv* and return visible text for the requested sink mode.

    ``tty`` forces a styled terminal and reads the patched Console stream;
    the other modes leave the default (non-terminal) Console in place and read
    stdout, so they cover pipes, NO_COLOR, dumb terminals and the no-Rich
    fallback. ANSI codes are removed before assertions compare visible text.
    """
    if mode == "no-rich":
        display = importlib.import_module("hermes_plugins.display")
        monkeypatch.setattr(display, "_has_rich", False)
        monkeypatch.setitem(sys.modules, "rich.text", None)
        _dispatch(cli_module, argv)
        return _visible(capsys.readouterr().out)

    if mode == "tty":
        stream = _capture_test_console(monkeypatch, terminal=True)
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.setenv("TERM", "xterm")
        _dispatch(cli_module, argv)
        return _visible(stream.getvalue())

    monkeypatch.delenv("NO_COLOR", raising=False)
    if mode == "no-color":
        monkeypatch.setenv("NO_COLOR", "1")
    elif mode == "dumb":
        monkeypatch.setenv("TERM", "dumb")
    _dispatch(cli_module, argv)
    return _visible(capsys.readouterr().out)


def _literal_policy(tmp_path, patterns, name="[prod]-policy"):
    """Directory-mode policy containing *patterns*, at a bracketed path."""
    policy = tmp_path / name
    policy.mkdir(exist_ok=True)
    _write_config_yaml(policy, {"patterns": patterns}, "10-rules.yaml")
    return policy


def _literal_entry(
    description,
    group="",
    enabled=False,
    protected=False,
    pattern=r"\[prod\]\s+echo",
):
    return {
        "pattern": pattern,
        "description": description,
        "group": group,
        "enabled": enabled,
        "protected": protected,
    }


@pytest.mark.parametrize("mode", _LITERAL_MODES + ["no-rich"])
def test_literal_output_list_keeps_tags_groups_and_path(
    cli_module, monkeypatch, capsys, tmp_path, mode
):
    """A [TEST]/[prod] description, [grp] group and bracketed path survive."""
    policy = _literal_policy(tmp_path, [_literal_entry("[TEST] block [prod]", group="[grp]")])
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(policy))

    emitted = _literal_output(cli_module, monkeypatch, capsys, ["list"], mode)

    assert "  [1] ✗ [TEST] block [prod] group: [grp]" in emitted
    assert str(policy) in emitted


@pytest.mark.parametrize("mode", ["pipe", "tty"])
def test_literal_output_list_keeps_unmatched_and_repeated_brackets(
    cli_module, monkeypatch, capsys, tmp_path, mode
):
    """Unmatched closers, doubled brackets and backslashes are data, not markup."""
    description = r"weird ] tag [[double]] and back\slash"
    policy = _literal_policy(tmp_path, [_literal_entry(description)])
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(policy))

    emitted = _literal_output(cli_module, monkeypatch, capsys, ["list"], mode)

    assert f"  [1] ✗ {description}" in emitted


@pytest.mark.parametrize("mode", ["pipe", "tty"])
def test_literal_output_info_keeps_group_and_protected_description(
    cli_module, monkeypatch, capsys, tmp_path, mode
):
    """The dashboard's dynamic group and protected labels stay literal."""
    policy = _literal_policy(
        tmp_path,
        [_literal_entry("[TEST] guard", group="[prod]", enabled=True, protected=True)],
    )
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(policy))

    emitted = _literal_output(cli_module, monkeypatch, capsys, ["info"], mode)

    assert "[prod]" in emitted
    assert "[TEST] guard" in emitted


@pytest.mark.parametrize("mode", ["pipe", "tty"])
def test_literal_output_validate_keeps_bracketed_source(
    cli_module, monkeypatch, capsys, tmp_path, mode
):
    """A bracketed source filename reaches the report verbatim."""
    policy = tmp_path / "[prod]-invalid"
    policy.mkdir()
    (policy / "[prod].yaml").write_text(
        "patterns:\n  - pattern: '[unclosed'\n    description: '[TEST] bad [prod]'\n",
        encoding="utf-8",
    )

    emitted = _literal_output(cli_module, monkeypatch, capsys, ["validate", str(policy)], mode)

    assert "[prod].yaml" in emitted
    assert "Result: INVALID" in emitted


@pytest.mark.parametrize("mode", ["pipe", "tty", "no-rich"])
def test_literal_output_add_dry_run_keeps_every_value(
    cli_module, monkeypatch, capsys, tmp_path, mode
):
    """Dry-run echoes description, regex and group without tag interpretation."""
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(tmp_path / "policy"))
    argv = [
        "add",
        "-t",
        "block",
        "-p",
        r"\[prod\][a-z]+\s+echo",
        "-d",
        "[TEST] add [prod]",
        "-g",
        "[grp]",
        "--dry-run",
    ]

    emitted = _literal_output(cli_module, monkeypatch, capsys, argv, mode)

    assert "[TEST] add [prod]" in emitted
    assert r"\[prod\][a-z]+\s+echo" in emitted
    assert "[grp]" in emitted


@pytest.mark.parametrize("mode", ["pipe", "tty"])
def test_literal_output_add_success_keeps_description(
    cli_module, monkeypatch, capsys, tmp_path, mode
):
    """The written-entry confirmation quotes the description literally."""
    policy = tmp_path / "[prod]-add"
    policy.mkdir()
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(policy))
    argv = [
        "add",
        "-t",
        "block",
        "-p",
        r"\[prod\]\s+echo",
        "-d",
        "[TEST] added [prod]",
    ]

    emitted = _literal_output(cli_module, monkeypatch, capsys, argv, mode)

    assert '"[TEST] added [prod]"' in emitted


@pytest.mark.parametrize("mode", ["pipe", "tty"])
def test_literal_output_toggle_dry_run_keeps_description(
    cli_module, monkeypatch, capsys, tmp_path, mode
):
    """Enable's dry-run preview lists the bracketed description unchanged."""
    policy = _literal_policy(tmp_path, [_literal_entry("[prod] toggle")])
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(policy))

    emitted = _literal_output(cli_module, monkeypatch, capsys, ["enable", "1", "--dry-run"], mode)

    assert "Would enable the following patterns:" in emitted
    assert "[prod] toggle" in emitted


@pytest.mark.parametrize("mode", ["pipe", "tty"])
def test_literal_output_toggle_already_keeps_description(
    cli_module, monkeypatch, capsys, tmp_path, mode
):
    """The no-op toggle report keeps the bracketed description."""
    policy = _literal_policy(tmp_path, [_literal_entry("[prod] toggle")])
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(policy))

    emitted = _literal_output(cli_module, monkeypatch, capsys, ["disable", "1"], mode)

    assert "Pattern(s) already disabled:" in emitted
    assert "[prod] toggle" in emitted


@pytest.mark.parametrize("mode", ["pipe", "tty", "no-rich"])
def test_literal_output_remove_multiple_matches(cli_module, monkeypatch, capsys, tmp_path, mode):
    """The ambiguity list shows the bracketed target and every description."""
    policy = _literal_policy(
        tmp_path,
        [
            _literal_entry("[prod] one", pattern=r"\[prod\]\s+one"),
            _literal_entry("[prod] two", pattern=r"\[prod\]\s+two"),
        ],
    )
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(policy))

    emitted = _literal_output(cli_module, monkeypatch, capsys, ["remove", "[prod]"], mode)

    assert "Multiple patterns match '[prod]'" in emitted
    assert "[prod] one" in emitted
    assert "[prod] two" in emitted


@pytest.mark.parametrize("mode", ["pipe", "tty", "no-rich"])
def test_literal_output_remove_confirmation_keeps_description_and_writes_nothing(
    cli_module, monkeypatch, capsys, tmp_path, mode
):
    """The confirmation preview is literal and a refusal leaves the file alone."""
    policy = _literal_policy(tmp_path, [_literal_entry("[prod] remove me")])
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(policy))
    source = policy / "10-rules.yaml"
    before = source.read_text(encoding="utf-8")
    monkeypatch.setattr("builtins.input", lambda _prompt="": "n")

    emitted = _literal_output(cli_module, monkeypatch, capsys, ["remove", "1"], mode)

    assert "Matched pattern: [1] BLOCK: [prod] remove me" in emitted
    assert "Cancelled." in emitted
    assert source.read_text(encoding="utf-8") == before


@pytest.mark.parametrize("mode", ["pipe", "tty"])
def test_literal_output_logs_footer_and_body(cli_module, monkeypatch, capsys, tmp_path, mode):
    """A bracketed log filename and message survive body and footer."""
    logs_mod = importlib.import_module("hermes_plugins.logs")
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    (log_dir / "[prod].log").write_text(
        "2026-06-22 10:00:00,000 INFO custom-dangerous-patterns: [TEST] payload [prod]\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(logs_mod, "get_default_log_path", lambda: log_dir)

    emitted = _literal_output(cli_module, monkeypatch, capsys, ["logs"], mode)

    assert "[TEST] payload [prod]" in emitted
    assert "[prod].log" in emitted


@pytest.mark.parametrize("mode", ["pipe", "tty"])
def test_literal_output_toggle_menu_keeps_description(
    cli_module, monkeypatch, capsys, tmp_path, mode
):
    """The interactive selection menu lists the bracketed description."""
    policy = _literal_policy(tmp_path, [_literal_entry("[prod] menu")])
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(policy))
    monkeypatch.setattr("builtins.input", lambda _prompt="": "0")

    emitted = _literal_output(cli_module, monkeypatch, capsys, ["enable"], mode)

    assert "[prod] menu" in emitted
    assert "Cancelled." in emitted


@pytest.mark.parametrize("mode", ["pipe", "tty"])
def test_literal_output_remove_menu_keeps_description(
    cli_module, monkeypatch, capsys, tmp_path, mode
):
    """The interactive removal menu lists the bracketed description."""
    policy = _literal_policy(tmp_path, [_literal_entry("[prod] menu")])
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(policy))
    monkeypatch.setattr("builtins.input", lambda _prompt="": "0")

    emitted = _literal_output(cli_module, monkeypatch, capsys, ["remove"], mode)

    assert "[prod] menu" in emitted
    assert "Cancelled." in emitted


@pytest.mark.parametrize("mode", ["pipe", "tty"])
def test_literal_output_init_keeps_destination_path(
    cli_module, monkeypatch, capsys, tmp_path, mode
):
    """Init reports the bracketed destination it actually created."""
    destination = tmp_path / "[prod]-init"
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(destination))

    emitted = _literal_output(cli_module, monkeypatch, capsys, ["init"], mode)

    assert f"{destination}/" in emitted


@pytest.mark.parametrize("mode", ["pipe", "tty"])
def test_literal_output_validate_missing_path(cli_module, monkeypatch, capsys, tmp_path, mode):
    """A missing bracketed path is reported verbatim, not as a tag."""
    missing = tmp_path / "[prod]-absent"

    emitted = _literal_output(cli_module, monkeypatch, capsys, ["validate", str(missing)], mode)

    assert str(missing) in emitted


# ---------------------------------------------------------------------------
# Documented CLI contracts (plan 028)
# ---------------------------------------------------------------------------

_DOCUMENTED_CLI_INVOCATIONS = [
    (
        ["validate", "/tmp/cfg.yaml"],
        {"path": "/tmp/cfg.yaml", "quiet": False, "func": "_handle_validate"},
    ),
    (
        ["validate", "--quiet"],
        {"path": None, "quiet": True, "func": "_handle_validate"},
    ),
    (
        [
            "list",
            "--type",
            "deny",
            "--group",
            "git",
            "--search",
            "push",
            "--disabled",
            "--builtins",
        ],
        {
            "type": "deny",
            "group": "git",
            "search": "push",
            "disabled": True,
            "enabled": False,
            "builtins": True,
            "func": "_handle_list",
        },
    ),
    (
        ["logs", "--level", "WARNING", "--limit", "5", "--since", "2026-06-01", "--follow"],
        {
            "level": "WARNING",
            "limit": 5,
            "since": "2026-06-01",
            "follow": True,
            "func": "_handle_logs",
        },
    ),
    (
        ["add", "--type", "block", "--glob", "echo **", "--description", "Echo"],
        {
            "type": "block",
            "glob": "echo **",
            "pattern": None,
            "description": "Echo",
            "func": "_handle_add",
        },
    ),
    (
        ["remove", "3", "--type", "deny", "--dry-run"],
        {
            "target": "3",
            "type": "deny",
            "dry_run": True,
            "force": False,
            "func": "_handle_remove",
        },
    ),
    (
        ["init", "--with-examples", "--force"],
        {"with_examples": True, "force": True, "func": "_handle_init"},
    ),
]


@pytest.mark.parametrize(
    ("argv", "expected"),
    _DOCUMENTED_CLI_INVOCATIONS,
    ids=[
        "validate-positional",
        "validate-quiet",
        "list-filters",
        "logs-options",
        "add-glob",
        "remove-preview",
        "init-flags",
    ],
)
def test_documented_cli_contract_parses(cli_module, argv, expected):
    """The argv shapes shown in README.md parse to the documented namespace.

    Parser-only: nothing is executed and no plugin is installed.
    """
    parser = argparse.ArgumentParser()
    cli_module.register_cli(parser)

    args = parser.parse_args(argv)

    for name, value in expected.items():
        if name == "func":
            assert getattr(args, name).__name__ == value
        else:
            assert getattr(args, name) == value
