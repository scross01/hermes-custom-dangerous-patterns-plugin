"""Tests for the plugin entry point and the pre_tool_call enforcement hook.

The plugin used to inject patterns into DANGEROUS_PATTERNS and monkey-patch
tools.approval. It no longer does either. The tests below cover the hook
contract, the stable rule key, and the rule-9 guarantee that nothing under
Hermes's control is mutated.
"""

from __future__ import annotations

import argparse
import importlib
import logging
import os
import re
import sys
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from ruamel.yaml import YAML

BLOCK_CONFIG = {
    "patterns": [{"pattern": r"\bvultr\b", "description": "Vultr CLI"}],
    "allow_patterns": [],
    "deny_patterns": [],
}

DENY_CONFIG = {
    "patterns": [{"pattern": r"\becho\b", "description": "Echo"}],
    "allow_patterns": [],
    "deny_patterns": [
        {"pattern": r"\bruby\s+-e\s+.*system\b", "description": "Ruby system exec"},
    ],
}

BOTH_CONFIG = {
    "patterns": [{"pattern": r"\becho\b", "description": "Echo"}],
    "allow_patterns": [],
    "deny_patterns": [
        {"pattern": r"\becho\s+deny\b", "description": "Deny echo deny"},
    ],
}


def _install_fake_approval(monkeypatch):
    """Install a fake ``tools.approval_detection`` with observable pattern lists.

    The lists are real Python lists so a mutation would be visible. The plugin
    must never write to them.
    """
    patterns: list = []
    compiled: list = []

    approval_detection = types.ModuleType("tools.approval_detection")
    approval_detection.DANGEROUS_PATTERNS = patterns
    approval_detection.DANGEROUS_PATTERNS_COMPILED = compiled

    tools = types.ModuleType("tools")
    tools.approval_detection = approval_detection

    monkeypatch.setitem(sys.modules, "tools", tools)
    monkeypatch.setitem(sys.modules, "tools.approval_detection", approval_detection)
    return patterns, compiled


def _hook_from_register(ctx):
    """Extract the registered pre_tool_call hook from a MagicMock ctx."""
    calls = [c for c in ctx.register_hook.call_args_list if c.args and c.args[0] == "pre_tool_call"]
    assert len(calls) == 1, f"expected exactly one pre_tool_call registration, got {calls}"
    return calls[0].args[1]


@pytest.fixture
def activation_module(init_register):
    """Import activation against the fixture's package, then detach it."""
    module = importlib.import_module("hermes_plugins.activation")
    yield module
    sys.modules.pop("hermes_plugins.activation", None)


# ---------------------------------------------------------------------------
# register(): rule-9 guarantees
# ---------------------------------------------------------------------------


def test_register_does_not_touch_core_tables(monkeypatch, tmp_path, init_register):
    """register() must leave Hermes's pattern tables untouched (catalog rule 9).

    Table writes are NOT detected by `hermes plugins validate`, so this is the
    only automated check that they have not crept back in.
    """
    monkeypatch.setattr(init_register.config, "load_config", lambda: dict(BLOCK_CONFIG))
    patterns, compiled = _install_fake_approval(monkeypatch)

    init_register.register(MagicMock())

    assert patterns == [], "plugin wrote to DANGEROUS_PATTERNS"
    assert compiled == [], "plugin wrote to DANGEROUS_PATTERNS_COMPILED"


def test_register_does_not_rebind_core_functions(monkeypatch, tmp_path, init_register):
    """register() must not replace any tools.approval function."""
    monkeypatch.setattr(init_register.config, "load_config", lambda: dict(BLOCK_CONFIG))

    approval = types.ModuleType("tools.approval")
    original_detect = lambda cmd: (False, None, None)  # noqa: E731
    original_guards = lambda *a, **k: {"approved": True}  # noqa: E731
    approval.detect_dangerous_command = original_detect
    approval.check_all_command_guards = original_guards

    tools = types.ModuleType("tools")
    tools.approval = approval
    monkeypatch.setitem(sys.modules, "tools", tools)
    monkeypatch.setitem(sys.modules, "tools.approval", approval)

    init_register.register(MagicMock())

    assert approval.detect_dangerous_command is original_detect
    assert approval.check_all_command_guards is original_guards


def test_deleted_patch_helpers_are_absent(init_register):
    """The five monkey-patch helpers were deleted in the hook-only migration."""
    for name in (
        "_patch_block_logging",
        "_patch_detect_function",
        "_patch_deny_handler",
        "_patch_detect_function_for_deny",
        "_extract_guard_command",
        "_check_allow_shadowing",
    ):
        assert not hasattr(init_register, name), f"{name} still present"


def test_register_registers_pre_tool_call_hook(monkeypatch, tmp_path, init_register):
    """The hook is registered exactly once, for the pre_tool_call event."""
    monkeypatch.setattr(init_register.config, "load_config", lambda: dict(BLOCK_CONFIG))
    ctx = MagicMock()

    init_register.register(ctx)

    assert ctx.register_hook.call_count == 1
    assert ctx.register_hook.call_args.args[0] == "pre_tool_call"


def test_register_is_idle_without_patterns(monkeypatch, tmp_path, init_register):
    """With no patterns the plugin still registers its hook and logs idleness.

    Registering unconditionally keeps the manifest's provides_hooks declaration
    in agreement with runtime registration, which Hermes doctor checks.
    """
    monkeypatch.setattr(
        init_register.config,
        "load_config",
        lambda: {"patterns": [], "allow_patterns": [], "deny_patterns": []},
    )

    messages: list[str] = []

    class Handler(logging.Handler):
        def emit(self, record):
            messages.append(record.getMessage())

    log = logging.getLogger("hermes_plugins._init_")
    log.addHandler(Handler())
    log.setLevel(logging.INFO)

    ctx = MagicMock()
    init_register.register(ctx)

    assert any("no active patterns" in m for m in messages)
    assert ctx.register_hook.call_count == 1


def test_register_count_logs_are_process_scoped(
    monkeypatch, tmp_path, init_register, activation_module
):
    """The activation line pins revision, pid and the process-scope warning.

    Issue #8: an operator read "N deny patterns will block" as a global
    protection claim while an already-running process kept its old policy.
    """
    monkeypatch.setattr(init_register.config, "load_config", lambda: dict(BOTH_CONFIG))
    messages: list[str] = []

    class Handler(logging.Handler):
        def emit(self, record):
            messages.append(record.getMessage())

    log = logging.getLogger("hermes_plugins._init_")
    handler = Handler()
    log.addHandler(handler)
    try:
        log.setLevel(logging.INFO)
        init_register.register(MagicMock())
    finally:
        log.removeHandler(handler)

    expected = activation_module.policy_identities(
        init_register.patterns.get_block_patterns(),
        init_register.patterns.get_deny_patterns(),
    )["revision"]
    line = next(m for m in messages if "active in this process" in m)
    assert f"policy {expected.removeprefix('policy:')} active" in line
    assert f"pid {os.getpid()}" in line
    assert "1 block, 1 deny" in line
    assert "Other running Hermes processes may hold older policy until restarted." in line


def test_register_writes_activation_record(monkeypatch, tmp_path, init_register, activation_module):
    """Registration records this process's loaded policy beside the config."""
    config_dir = tmp_path / "policy"
    config_dir.mkdir()
    monkeypatch.setattr(init_register.config, "load_config", lambda: dict(BLOCK_CONFIG))
    monkeypatch.setattr(init_register.config, "resolve_config_path", lambda: config_dir)

    init_register.register(MagicMock())

    records = activation_module.read_activation_records(config_dir)
    mine = [record for record in records if record["pid"] == os.getpid()]
    assert len(mine) == 1
    expected = activation_module.policy_identities(
        init_register.patterns.get_block_patterns(),
        init_register.patterns.get_deny_patterns(),
    )["revision"]
    assert mine[0]["revision"] == expected


def test_register_survives_unwritable_activation_dir(monkeypatch, tmp_path, init_register, caplog):
    """A record write failure is a warning, never a failed registration."""
    config_dir = tmp_path / "policy"
    config_dir.mkdir()
    (config_dir / "activation").write_text("not a directory", encoding="utf-8")
    monkeypatch.setattr(init_register.config, "load_config", lambda: dict(BLOCK_CONFIG))
    monkeypatch.setattr(init_register.config, "resolve_config_path", lambda: config_dir)
    ctx = MagicMock()

    with caplog.at_level(logging.WARNING):
        init_register.register(ctx)

    assert ctx.register_hook.call_count == 1
    assert any("could not record" in message for message in caplog.messages)


def test_register_survives_symlinked_activation_dir(monkeypatch, tmp_path, init_register):
    """An unsafe activation directory is refused without failing registration."""
    config_dir = tmp_path / "policy"
    config_dir.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (config_dir / "activation").symlink_to(elsewhere, target_is_directory=True)
    monkeypatch.setattr(init_register.config, "load_config", lambda: dict(BLOCK_CONFIG))
    monkeypatch.setattr(init_register.config, "resolve_config_path", lambda: config_dir)
    ctx = MagicMock()

    init_register.register(ctx)

    assert ctx.register_hook.call_count == 1
    assert list(elsewhere.iterdir()) == []


def _inspection_diagnostics(init_register, *codes):
    """ConfigDiagnostic tuple for monkeypatched last_inspection_state."""
    diagnostic = init_register.config.ConfigDiagnostic
    return tuple(
        diagnostic("error", "10-source.yaml", None, None, code, "rejected") for code in codes
    )


def test_register_partial_policy_logs_counts_not_idle(
    monkeypatch, tmp_path, init_register, activation_module, caplog
):
    """Valid survivors from an incomplete load are disclosed as partial."""
    config_dir = tmp_path / "policy"
    config_dir.mkdir()
    monkeypatch.setattr(init_register.config, "load_config", lambda: dict(BLOCK_CONFIG))
    monkeypatch.setattr(init_register.config, "resolve_config_path", lambda: config_dir)
    monkeypatch.setattr(
        init_register.config,
        "last_inspection_state",
        lambda: (
            False,
            _inspection_diagnostics(
                init_register, "regex-invalid", "regex-invalid", "source-unreadable"
            ),
        ),
    )
    ctx = MagicMock()

    with caplog.at_level(logging.INFO):
        init_register.register(ctx)

    line = next(m for m in caplog.messages if "PARTIAL POLICY" in m)
    record = next(r for r in caplog.records if "PARTIAL POLICY" in r.message)
    assert record.levelno == logging.ERROR
    assert f"pid {os.getpid()}" in line
    assert "1 block, 0 deny" in line
    assert "3 error(s)" in line
    assert "regex-invalid×2, source-unreadable×1" in line
    assert "validate" in line
    assert not any("plugin idle" in m for m in caplog.messages)
    assert ctx.register_hook.call_count == 1
    assert activation_module.read_activation_records(config_dir)


def test_register_unavailable_policy_logs_critical_not_idle(
    monkeypatch, tmp_path, init_register, activation_module, caplog
):
    """An incomplete load with no survivors enforces nothing and says so."""
    config_dir = tmp_path / "policy"
    config_dir.mkdir()
    monkeypatch.setattr(
        init_register.config,
        "load_config",
        lambda: {"patterns": [], "allow_patterns": [], "deny_patterns": []},
    )
    monkeypatch.setattr(init_register.config, "resolve_config_path", lambda: config_dir)
    monkeypatch.setattr(
        init_register.config,
        "last_inspection_state",
        lambda: (False, _inspection_diagnostics(init_register, "source-unreadable")),
    )
    ctx = MagicMock()

    with caplog.at_level(logging.INFO):
        init_register.register(ctx)

    record = next(r for r in caplog.records if "POLICY UNAVAILABLE" in r.message)
    assert record.levelno == logging.CRITICAL
    assert "source-unreadable×1" in record.message
    assert "nothing is enforced" in record.message
    assert not any("plugin idle" in m for m in caplog.messages)
    assert ctx.register_hook.call_count == 1
    assert activation_module.read_activation_records(config_dir)


def test_register_missing_config_stays_idle(monkeypatch, tmp_path, init_register, caplog):
    """A fresh install with no config is idle, not a critical policy failure."""
    monkeypatch.setattr(
        init_register.config,
        "load_config",
        lambda: {"patterns": [], "allow_patterns": [], "deny_patterns": []},
    )
    monkeypatch.setattr(
        init_register.config,
        "last_inspection_state",
        lambda: (False, _inspection_diagnostics(init_register, "source-missing")),
    )
    monkeypatch.setattr(init_register.config, "resolve_config_path", lambda: tmp_path / "absent")

    with caplog.at_level(logging.INFO):
        init_register.register(MagicMock())

    assert any("plugin idle" in m for m in caplog.messages)
    assert not any("POLICY UNAVAILABLE" in m for m in caplog.messages)


def test_register_source_missing_with_survivors_logs_error(
    monkeypatch, tmp_path, init_register, activation_module, caplog
):
    """A source that vanished mid-read is not a fresh install: stay loud."""
    config_dir = tmp_path / "policy"
    config_dir.mkdir()
    monkeypatch.setattr(init_register.config, "load_config", lambda: dict(BLOCK_CONFIG))
    monkeypatch.setattr(init_register.config, "resolve_config_path", lambda: config_dir)
    monkeypatch.setattr(
        init_register.config,
        "last_inspection_state",
        lambda: (False, _inspection_diagnostics(init_register, "source-missing")),
    )

    with caplog.at_level(logging.INFO):
        init_register.register(MagicMock())

    record = next(r for r in caplog.records if "PARTIAL POLICY" in r.message)
    assert record.levelno == logging.ERROR
    assert "source-missing×1" in record.message
    assert not any("active in this process" in m for m in caplog.messages)


def test_register_complete_inspection_keeps_policy_line(
    monkeypatch, tmp_path, init_register, activation_module, caplog
):
    """A complete inspection keeps 062's policy line unchanged."""
    config_dir = tmp_path / "policy"
    config_dir.mkdir()
    monkeypatch.setattr(init_register.config, "load_config", lambda: dict(BLOCK_CONFIG))
    monkeypatch.setattr(init_register.config, "resolve_config_path", lambda: config_dir)
    monkeypatch.setattr(init_register.config, "last_inspection_state", lambda: (True, ()))
    ctx = MagicMock()

    with caplog.at_level(logging.INFO):
        init_register.register(ctx)

    assert any("active in this process" in m for m in caplog.messages)
    assert not any("PARTIAL POLICY" in m for m in caplog.messages)
    assert not any("POLICY UNAVAILABLE" in m for m in caplog.messages)
    assert ctx.register_hook.call_count == 1
    assert activation_module.read_activation_records(config_dir)


# ---------------------------------------------------------------------------
# Hook: argument handling
# ---------------------------------------------------------------------------


def _hook(init_register, config):
    """Build a hook against a compiled config, without a full register()."""
    init_register.patterns.compile_all(config)
    return init_register._make_policy_hook(
        init_register.patterns.find_block_match,
        init_register.patterns.find_deny_match,
    )


def test_hook_returns_none_for_non_terminal_tool(init_register):
    hook = _hook(init_register, BLOCK_CONFIG)
    assert hook("read_file", {"path": "/tmp/x"}) is None


def test_hook_returns_none_for_empty_command(init_register):
    hook = _hook(init_register, BLOCK_CONFIG)
    assert hook("terminal", {}) is None
    assert hook("terminal", {"command": ""}) is None


def test_hook_returns_none_for_non_str_command(init_register):
    """A malformed arg must not raise: Hermes fails closed on hook exceptions,
    so a crash would block every terminal call, not just this one."""
    hook = _hook(init_register, BLOCK_CONFIG)
    assert hook("terminal", {"command": 123}) is None
    assert hook("terminal", {"command": ["a", "b"]}) is None


def test_hook_returns_none_when_no_patterns_match(init_register):
    hook = _hook(init_register, BLOCK_CONFIG)
    assert hook("terminal", {"command": "ls -la"}) is None


def test_hook_returns_none_for_empty_config(init_register):
    hook = _hook(init_register, {"patterns": [], "allow_patterns": [], "deny_patterns": []})
    assert hook("terminal", {"command": "anything at all"}) is None


# ---------------------------------------------------------------------------
# Hook: directives
# ---------------------------------------------------------------------------


def test_hook_denies_matching_command(init_register):
    hook = _hook(init_register, DENY_CONFIG)
    result = hook("terminal", {"command": "ruby -e 'system(\"ls\")'"})
    assert result is not None
    assert result["action"] == "block"
    assert "Ruby system exec" in result["message"]


def test_hook_denies_before_blocking(init_register):
    """Deny wins when a command matches both a deny and a block pattern."""
    hook = _hook(init_register, BOTH_CONFIG)
    result = hook("terminal", {"command": "echo deny"})
    assert result["action"] == "block", "deny must take precedence over block"
    assert "Deny echo deny" in result["message"]


def test_hook_block_returns_approve_with_rule_key(init_register):
    hook = _hook(init_register, BLOCK_CONFIG)
    result = hook("terminal", {"command": "vultr instance list"})
    assert result is not None
    assert result["action"] == "approve"
    assert result["rule_key"].startswith("cdp:")
    assert "Vultr CLI" in result["message"]


def test_hook_deny_has_no_rule_key(init_register):
    """A deny match blocks outright; an approval grain would be meaningless."""
    hook = _hook(init_register, DENY_CONFIG)
    result = hook("terminal", {"command": "ruby -e 'system(\"ls\")'"})
    assert "rule_key" not in result


def test_deny_message_is_two_lines_rule_first(init_register):
    """Same slim layout as the approval message: matched rule (attribution)
    then the blocked command. The first line keeps the BLOCKED lead because
    the tool result has no framing title around it."""
    hook = _hook(init_register, DENY_CONFIG)
    message = hook("terminal", {"command": "ruby -e 'system(\"ls\")'"})["message"]
    lines = message.splitlines()
    assert lines == [
        "BLOCKED by deny pattern: Ruby system exec (custom-dangerous-patterns)",
        "Command: ruby -e 'system(\"ls\")'",
    ]
    assert "To permit this command" not in message


# ---------------------------------------------------------------------------
# Hook: approval message shows the matched command (issue #6)
# ---------------------------------------------------------------------------


def _stub_agent_redact(monkeypatch, fn):
    """Install a fake ``agent.redact`` whose redact_sensitive_text is ``fn``."""
    agent_pkg = types.ModuleType("agent")
    agent_redact = types.ModuleType("agent.redact")
    agent_redact.redact_sensitive_text = fn
    agent_pkg.redact = agent_redact
    monkeypatch.setitem(sys.modules, "agent", agent_pkg)
    monkeypatch.setitem(sys.modules, "agent.redact", agent_redact)


def test_block_message_contains_command_and_description(init_register):
    """The matched command must be visible in the approval message: Hermes
    hardcodes the card's 'Requested command' slot to
    ``<terminal> (plugin approval rule)``, so the message is the only channel
    to the human (issue #6)."""
    hook = _hook(init_register, BLOCK_CONFIG)
    result = hook("terminal", {"command": "vultr instance list --region ams"})
    assert result["action"] == "approve"
    assert "Command: vultr instance list --region ams" in result["message"]
    assert "Vultr CLI (custom-dangerous-patterns)" in result["message"]


def test_block_message_is_two_lines_rule_first(init_register):
    """Layout: `{desc} (custom-dangerous-patterns)` then `Command: …`, and
    nothing else. The TUI glues the message to its `⚠ approval required ·`
    title row, so the rule line completes that sentence and the command sits
    below; the approval actions are rendered by every surface's own UI and
    must NOT be repeated in the message."""
    hook = _hook(init_register, BLOCK_CONFIG)
    message = hook("terminal", {"command": "vultr instance list"})["message"]
    lines = message.splitlines()
    assert lines == [
        "Vultr CLI (custom-dangerous-patterns)",
        "Command: vultr instance list",
    ]
    assert "Approve once" not in message
    assert "allow for this session" not in message


def test_block_message_collapses_multiline_command(init_register):
    """A heredoc must not explode the prompt layout."""
    hook = _hook(init_register, BLOCK_CONFIG)
    message = hook("terminal", {"command": "vultr instance list\n  --region  ams"})["message"]
    assert "Command: vultr instance list --region ams" in message
    assert "vultr instance list\n" not in message


def test_block_message_bounds_long_command(init_register):
    """The embedded command is capped (300 chars + ellipsis) so the
    unbounded-reason adapters cannot be handed a giant payload."""
    long_command = "vultr " + "x" * 5000
    hook = _hook(init_register, BLOCK_CONFIG)
    message = hook("terminal", {"command": long_command})["message"]
    assert long_command not in message
    shown = next(line for line in message.splitlines() if line.startswith("Command: "))
    assert shown.endswith("…")
    assert len(shown) <= len("Command: ") + 300 + 1


def test_block_message_redacts_secrets(init_register, monkeypatch):
    """Gateway surfaces redact the message themselves, but the CLI approval
    prompt and the pending-approval payload do not — the plugin redacts up
    front."""
    _stub_agent_redact(monkeypatch, lambda s: s.replace("hunter2token", "REDACTED"))
    hook = _hook(init_register, BLOCK_CONFIG)
    message = hook("terminal", {"command": "vultr instance list --token hunter2token"})["message"]
    assert "hunter2token" not in message
    assert "Command: vultr instance list --token REDACTED" in message


def test_block_message_survives_redaction_failure(init_register, monkeypatch):
    """A broken redactor degrades to the raw command and the gate still
    escalates: Hermes fails closed on hook exceptions, so a raise would block
    every terminal call, not just this one."""

    def boom(text):
        raise RuntimeError("redactor exploded")

    _stub_agent_redact(monkeypatch, boom)
    hook = _hook(init_register, BLOCK_CONFIG)
    result = hook("terminal", {"command": "vultr instance list --token hunter2token"})
    assert result["action"] == "approve"
    assert "Command: vultr instance list --token hunter2token" in result["message"]


def test_hook_deny_uses_shared_message_builder(init_register, monkeypatch):
    """The hook's message comes from messages.py so
    ``custom-dangerous-patterns test`` (which prints the same builders) can
    never drift from what the surfaces show — same parity rule as matchers."""
    import importlib

    messages_mod = importlib.import_module("hermes_plugins.messages")
    monkeypatch.setattr(
        messages_mod,
        "deny_block_message",
        lambda desc, command: f"SENTINEL-DENY {desc}",
    )
    hook = _hook(init_register, DENY_CONFIG)
    result = hook("terminal", {"command": "ruby -e 'system(\"ls\")'"})
    assert result["message"] == "SENTINEL-DENY Ruby system exec"


def test_hook_block_uses_shared_message_builder(init_register, monkeypatch):
    import importlib

    messages_mod = importlib.import_module("hermes_plugins.messages")
    monkeypatch.setattr(
        messages_mod,
        "approval_message",
        lambda desc, command: f"SENTINEL-APPROVE {desc}",
    )
    hook = _hook(init_register, BLOCK_CONFIG)
    result = hook("terminal", {"command": "vultr x"})
    assert result["message"] == "SENTINEL-APPROVE Vultr CLI"


# ---------------------------------------------------------------------------
# Rule key stability -- the load-bearing property
# ---------------------------------------------------------------------------


def test_rule_key_is_stable_across_description_edits(init_register):
    """Editing a pattern's description must not reset the user's [a]lways.

    request_tool_approval() falls back to hashing the *description*, so a
    description-derived rule_key would silently drop permanent approvals. This
    builds two configs that differ ONLY in description and asserts the emitted
    rule_key is byte-identical.
    """
    hook_before = _hook(
        init_register,
        {
            "patterns": [{"pattern": r"\bvultr\b", "description": "Old label"}],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )
    key_before = hook_before("terminal", {"command": "vultr instance list"})["rule_key"]

    hook_after = _hook(
        init_register,
        {
            "patterns": [{"pattern": r"\bvultr\b", "description": "Totally new label"}],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )
    key_after = hook_after("terminal", {"command": "vultr instance list"})["rule_key"]

    assert key_before == key_after, "description edit must not change the rule_key"


def test_rule_key_changes_when_regex_changes(init_register):
    hook_a = _hook(
        init_register,
        {
            "patterns": [{"pattern": r"\bvultr\b", "description": "A"}],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )
    key_a = hook_a("terminal", {"command": "vultr x"})["rule_key"]

    hook_b = _hook(
        init_register,
        {
            "patterns": [{"pattern": r"\baws\b", "description": "A"}],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )
    key_b = hook_b("terminal", {"command": "aws x"})["rule_key"]

    assert key_a != key_b


def test_rule_key_is_deterministic_across_calls(init_register):
    """No dependence on hash() or PYTHONHASHSEED -- keys must survive restarts."""
    hook = _hook(init_register, BLOCK_CONFIG)
    first = hook("terminal", {"command": "vultr x"})["rule_key"]
    second = hook("terminal", {"command": "vultr x"})["rule_key"]
    assert first == second


def test_distinct_patterns_get_distinct_rule_keys(init_register):
    """Guards against every rule collapsing into one allowlist entry.

    Hermes passes `details.rule_key or tool_name` to request_tool_approval, so
    an omitted or shared rule_key would allowlist every custom terminal rule at
    once. Distinct patterns MUST produce distinct keys.
    """
    hook = _hook(
        init_register,
        {
            "patterns": [
                {"pattern": r"\bvultr\b", "description": "Vultr"},
                {"pattern": r"\baws\b", "description": "AWS"},
            ],
            "allow_patterns": [],
            "deny_patterns": [],
        },
    )
    key_vultr = hook("terminal", {"command": "vultr x"})["rule_key"]
    key_aws = hook("terminal", {"command": "aws x"})["rule_key"]
    assert key_vultr != key_aws


def test_same_regex_gives_same_key(init_register):
    """Identical regex source must yield an identical key (deterministic)."""
    assert init_register._rule_key_for(r"\bvultr\b") == init_register._rule_key_for(r"\bvultr\b")


def test_rule_key_format(init_register):
    """Keys are namespaced and short: Hermes stores them in command_allowlist
    as plugin_rule:<rule_key>, so an unbounded or unprefixed key would be
    confusing in the user's config."""
    key = init_register._rule_key_for(r"\bvultr\b")
    assert key.startswith("cdp:")
    digest = key[len("cdp:") :]
    assert len(digest) == 12
    assert all(c in "0123456789abcdef" for c in digest)


# ---------------------------------------------------------------------------
# Logging must never break enforcement
# ---------------------------------------------------------------------------


def test_hook_logs_block_match(init_register, monkeypatch):
    seen: list[tuple] = []
    monkeypatch.setattr(init_register, "log_match", lambda *a: seen.append(a), raising=False)
    hook = _hook(init_register, BLOCK_CONFIG)
    hook("terminal", {"command": "vultr instance list"})
    assert seen
    assert seen[0][1] == "block"


def test_hook_logs_deny_match(init_register, monkeypatch):
    seen: list[tuple] = []
    monkeypatch.setattr(init_register, "log_match", lambda *a: seen.append(a), raising=False)
    hook = _hook(init_register, DENY_CONFIG)
    hook("terminal", {"command": "ruby -e 'system(\"ls\")'"})
    assert seen
    assert seen[0][1] == "deny"


def test_hook_swallows_logging_errors(init_register, monkeypatch):
    """A logging failure must never propagate: Hermes fails closed on hook
    exceptions, so a raise would block every terminal call."""

    def boom(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(init_register, "log_match", boom, raising=False)
    hook = _hook(init_register, BLOCK_CONFIG)
    result = hook("terminal", {"command": "vultr instance list"})
    assert result is not None
    assert result["action"] == "approve"


# ---------------------------------------------------------------------------
# patterns._patterns_overlap / _extract_tokens
#
# The overlap helpers live in patterns.py (shared with cli.py). They are tested
# here against their canonical location.
# ---------------------------------------------------------------------------


def test_patterns_overlap_broad():
    """Broad patterns like '.*' shadow everything."""
    import re

    from patterns import _patterns_overlap

    r1 = re.compile(".*")
    r2 = re.compile(r"\brm\b")
    assert _patterns_overlap(r1, r2) is True


def test_patterns_overlap_token_match():
    """Patterns with shared tokens overlap."""
    import re

    from patterns import _patterns_overlap

    r1 = re.compile(r"\baws\b.*")
    r2 = re.compile(r"\baws\s+ec2\b")
    assert _patterns_overlap(r1, r2) is True


def test_patterns_overlap_no_match():
    """Unrelated patterns don't overlap."""
    import re

    from patterns import _patterns_overlap

    r1 = re.compile(r"\bvultr\b")
    r2 = re.compile(r"\baws\b")
    assert _patterns_overlap(r1, r2) is False


def test_extract_tokens():
    """Extracts word tokens >= 3 chars from regex."""
    from patterns import _extract_tokens

    tokens = _extract_tokens(r"\baws\s+(ec2|s3|rds)\b")
    assert "aws" in tokens
    assert "ec2" in tokens
    assert "rds" in tokens
    # s3 is only 2 chars, filtered out by >=3 token rule


# ---------------------------------------------------------------------------
# Declared dependency contract (plan 029)
# ---------------------------------------------------------------------------

PLUGIN_DIR = Path(__file__).resolve().parent.parent

_FIXTURE_LOADER_FILES = (
    "test_cli.py",
    "test_patterns.py",
    "test_examples_ruleset.py",
    "test_overlap.py",
)


def test_dependency_contract_pyproject_matches_plugin_manifest():
    """pyproject and plugin.yaml must declare the same runtime bounds.

    Hermes enforces plugin.yaml's python_dependencies at install time; a
    looser pyproject range lets a dev environment resolve versions the
    deployed plugin can never run with, and a tighter upper bound than
    Hermes's own pin makes the plugin unadmittable.
    """
    import tomllib

    project = tomllib.loads((PLUGIN_DIR / "pyproject.toml").read_text(encoding="utf-8"))
    manifest = YAML(typ="safe").load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    assert sorted(project["project"]["dependencies"]) == sorted(manifest["python_dependencies"])


def test_dependency_contract_fixture_loaders_use_ruamel():
    """Test fixtures must parse YAML with the declared dependency, not PyYAML.

    PyYAML was imported by several test modules while being absent from every
    manifest -- it worked only because the developer environment happened to
    have it installed.
    """
    for name in _FIXTURE_LOADER_FILES:
        source = (Path(__file__).parent / name).read_text(encoding="utf-8")
        assert not re.search(r"(?m)^\s*import yaml\s*$", source), f"{name} imports PyYAML"
        assert not re.search(r"(?m)^\s*from yaml import", source), f"{name} imports PyYAML"
        assert re.search(r'YAML\(typ="safe"\)', source), (
            f"{name} does not load YAML fixtures with ruamel's safe loader"
        )


# ---------------------------------------------------------------------------
# Host contracts through the production-shaped package (plan 029)
# ---------------------------------------------------------------------------

HOST_BLOCK_CONFIG = {
    "patterns": [{"pattern": r"\becho\s+host-block\b", "description": "Host block"}],
    "allow_patterns": [],
    "deny_patterns": [],
}

HOST_DENY_CONFIG = {
    "patterns": [],
    "allow_patterns": [],
    "deny_patterns": [{"pattern": r"\becho\s+host-deny\b", "description": "Host deny"}],
}

HOST_EMPTY_CONFIG = {"patterns": [], "allow_patterns": [], "deny_patterns": []}


def _cli_parser(plugin_package, through_register: bool = True):
    """Build the CLI parser the way Hermes does: from the registered setup_fn."""
    if through_register:
        plugin_package.register(HOST_EMPTY_CONFIG)
        registration = plugin_package.context.cli_commands[0]
    else:
        cli_mod = importlib.import_module("hermes_plugins.audit_plugin.cli")
        registration = {"name": "custom-dangerous-patterns", "setup_fn": cli_mod.register_cli}
    parser = argparse.ArgumentParser(prog="hermes custom-dangerous-patterns")
    registration["setup_fn"](parser)
    return parser, registration


def test_host_contract_package_relative_imports(plugin_package):
    """__init__ and its siblings load as hermes_plugins.audit_plugin.*."""
    assert plugin_package.module.__package__ == "hermes_plugins.audit_plugin"
    assert plugin_package.config.__name__ == "hermes_plugins.audit_plugin.config"
    assert plugin_package.patterns.__name__ == "hermes_plugins.audit_plugin.patterns"
    assert Path(plugin_package.config.__file__).name == "config.py"
    # register()'s lazy relative imports resolve in this real package shape.
    plugin_package.register(HOST_EMPTY_CONFIG)


def test_host_contract_registers_hook_without_patterns(plugin_package):
    """provides_hooks matches runtime: the hook registers even with zero rules."""
    plugin_package.register(HOST_EMPTY_CONFIG)
    assert [name for name, _fn in plugin_package.context.hooks] == ["pre_tool_call"]
    assert len(plugin_package.context.cli_commands) == 1


def test_host_contract_deny_only_hook_blocks(plugin_package):
    hook = plugin_package.register(HOST_DENY_CONFIG)
    result = hook("terminal", {"command": "echo host-deny"})
    assert result is not None
    assert result["action"] == "block"
    assert "rule_key" not in result
    assert "Host deny" in result["message"]


def test_host_contract_deny_wins_over_block(plugin_package):
    """Deny-first is deliberate: deny is promptless and must win a tie."""
    config = {
        "patterns": [{"pattern": r"\becho\b", "description": "Echo block"}],
        "allow_patterns": [],
        "deny_patterns": [{"pattern": r"\becho\s+tie\b", "description": "Echo deny"}],
    }
    hook = plugin_package.register(config)
    result = hook("terminal", {"command": "echo tie"})
    assert result["action"] == "block"
    assert "Echo deny" in result["message"]


def test_host_contract_block_match_returns_approve_with_regex_rule_key(plugin_package):
    hook = plugin_package.register(HOST_BLOCK_CONFIG)
    result = hook("terminal", {"command": "echo host-block"})
    assert result is not None
    assert result["action"] == "approve"
    regex = HOST_BLOCK_CONFIG["patterns"][0]["pattern"]
    assert result["rule_key"] == plugin_package.module._rule_key_for(regex)
    assert "Host block" in result["message"]
    assert "echo host-block" in plugin_package.variant_calls, (
        "the hook did not go through Hermes's command-normalization helper"
    )


def test_host_contract_no_match_returns_none(plugin_package):
    hook = plugin_package.register(HOST_BLOCK_CONFIG)
    assert hook("terminal", {"command": "ls -la"}) is None
    assert hook("read_file", {"path": "/tmp/x"}) is None


def test_host_contract_block_match_defers_to_native_gate(plugin_package):
    """A block match the built-in gate would also flag defers, not double-prompts."""
    plugin_package.detect_state["result"] = (True, "k", "Recursive delete (test double)")
    hook = plugin_package.register(HOST_BLOCK_CONFIG)
    assert hook("terminal", {"command": "echo host-block"}) is None
    assert plugin_package.log_calls
    _args, kwargs = plugin_package.log_calls[-1]
    assert kwargs.get("deferred") is True


def test_host_contract_rule9_scan_is_clean(plugin_package):
    """The rule-9 guard from test_core_surface still finds nothing in the tree."""
    from tests.test_core_surface import _runtime_findings

    assert _runtime_findings() == []


def test_host_contract_rule9_probes_still_detect(plugin_package):
    """Reuse the rule-9 probes: the scanner must still flag known violations."""
    from tests.test_core_surface import _VIOLATIONS, _scan

    misses = [label for label, snippet in _VIOLATIONS if not _scan(snippet, label)]
    assert not misses, f"rule-9 scanner stopped detecting: {misses}"


def test_host_contract_cli_setup_fn_builds_parser(plugin_package):
    parser, registration = _cli_parser(plugin_package)
    assert registration["name"] == "custom-dangerous-patterns"
    args = parser.parse_args(["list"])
    assert args.cdp_command == "list"
    assert callable(args.func)


def test_host_contract_cli_list_dispatch_on_temporary_config(
    plugin_package, monkeypatch, tmp_path, capsys
):
    """Parser -> handler -> config load, against a temporary config file."""
    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    config_path.write_text(
        "patterns:\n  - pattern: '\\becho\\b'\n    description: 'Echo from temp config'\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(config_path))
    parser, _registration = _cli_parser(plugin_package, through_register=False)
    args = parser.parse_args(["list"])
    with pytest.raises(SystemExit) as excinfo:
        args.func(args)
    assert excinfo.value.code == 0
    assert "Echo from temp config" in capsys.readouterr().out


def test_host_contract_cli_help_dispatch(plugin_package, capsys):
    parser, _registration = _cli_parser(plugin_package)
    with pytest.raises(SystemExit) as excinfo:
        parser.parse_args(["--help"])
    assert excinfo.value.code == 0
    assert "custom-dangerous-patterns" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Hook containment of the optional ANSI helper (plan 058)
# ---------------------------------------------------------------------------


def _enabled_test_config() -> dict:
    """The shipped [TEST] entries with their enabled flags turned on in memory."""
    path = Path(__file__).resolve().parent.parent / "examples" / "00-test.yaml"
    document = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    for section in ("patterns", "deny_patterns"):
        for entry in document.get(section) or []:
            entry["enabled"] = True
    return document


def test_ansi_fallback_hook_survives_broken_helper(init_register, monkeypatch):
    """A broken ANSI helper must not break deny, block or no-match decisions.

    The helper runs inside the pre_tool_call hook, and Hermes fails closed on
    hook exceptions, so a raise would block every terminal call.
    """
    ansi_strip = types.ModuleType("tools.ansi_strip")

    def _boom(_text):
        raise ValueError("ansi helper changed")

    ansi_strip.strip_ansi = _boom
    tools = types.ModuleType("tools")
    tools.ansi_strip = ansi_strip
    monkeypatch.setitem(sys.modules, "tools", tools)
    monkeypatch.setitem(sys.modules, "tools.ansi_strip", ansi_strip)
    monkeypatch.setattr(init_register.patterns, "builtin_overlaps", lambda command: False)

    hook = _hook(init_register, _enabled_test_config())

    denied = hook("terminal", {"command": "echo deny"})
    assert denied is not None
    assert denied["action"] == "block"

    approved = hook("terminal", {"command": "echo hello"})
    assert approved is not None
    assert approved["action"] == "approve"
    assert approved["rule_key"].startswith("cdp:")

    # The rule key is derived from the regex, so it must not depend on the
    # helper: the same command under a working helper keeps the same grain.
    ansi_strip.strip_ansi = lambda text: text
    working = hook("terminal", {"command": "echo hello"})
    assert working["rule_key"] == approved["rule_key"]

    assert hook("terminal", {"command": "ls -la"}) is None


# ---------------------------------------------------------------------------
# Optional trailing wildcard boundaries: rule identity (plan 054)
# ---------------------------------------------------------------------------

# Baseline keys recorded before the repair: unaffected regexes must keep their
# approval grain byte for byte.
_OPTIONAL_BOUNDARY_STABLE_KEYS = [
    (r"\becho(?!/)\s+hello\b", "cdp:471ec8e86567"),
    (r"\becho(?!/)\s+hello(?:\s+.*)?", "cdp:c4638b0b4722"),
    (r"\baz(?!/)\s+account\s+list\b", "cdp:2960e201b944"),
]


@pytest.mark.parametrize(("regex", "expected_key"), _OPTIONAL_BOUNDARY_STABLE_KEYS)
def test_optional_boundary_unaffected_rule_key_unchanged(init_register, regex, expected_key):
    """Unchanged regexes keep their permanent-approval key."""
    assert init_register._rule_key_for(regex) == expected_key


def test_optional_boundary_az_rule_key_changes(init_register):
    """The repaired az glob is a new identity: existing approvals do not carry."""
    assert init_register._rule_key_for(r"\baz(?!/)(?:\s+.*)?") == "cdp:5ef22831b191"
    assert init_register._rule_key_for(r"\baz\b(?!/)(?:\s+.*)?") == "cdp:24e6213235fe"


def test_optional_boundary_hook_matches_az_not_azureedge(init_register):
    """End to end: the hook gates az but not a longer Azure word."""
    az_regex = init_register.patterns.glob_to_regex("az **")
    config = {
        "patterns": [{"pattern": az_regex, "description": "Azure CLI"}],
        "allow_patterns": [],
        "deny_patterns": [],
    }
    hook = _hook(init_register, config)

    assert hook("terminal", {"command": "az account list"}) is not None
    assert hook("terminal", {"command": "azureedge list"}) is None
