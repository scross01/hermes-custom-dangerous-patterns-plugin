"""Tests for the fail-soft redaction wrapper (issue #6).

``agent.redact`` only exists inside a Hermes runtime, so the happy path injects
a stub module through ``sys.modules``; the fallback paths are exercised against
real failure modes (module absent, helper raising, helper returning garbage).
The wrapper's contract — never raise, degrade to raw text — is what lets the
enforcement hook carry the command in its message at all: Hermes fails CLOSED
on ``pre_tool_call`` exceptions, so a raise here would block every terminal
call, not just the one being matched.
"""

from __future__ import annotations

import sys
import types

import redact as redact_mod


def _stub_agent_redact(monkeypatch, fn) -> None:
    """Install a fake ``agent.redact`` whose redact_sensitive_text is ``fn``."""
    agent_pkg = types.ModuleType("agent")
    agent_redact = types.ModuleType("agent.redact")
    if fn is not None:
        agent_redact.redact_sensitive_text = fn
    agent_pkg.redact = agent_redact
    monkeypatch.setitem(sys.modules, "agent", agent_pkg)
    monkeypatch.setitem(sys.modules, "agent.redact", agent_redact)


def test_redacts_via_hermes_helper(monkeypatch):
    _stub_agent_redact(monkeypatch, lambda s: s.replace("hunter2", "REDACTED"))
    assert redact_mod.redact_for_display("echo hunter2") == "echo REDACTED"


def test_falls_back_to_raw_text_when_helper_unavailable(monkeypatch):
    """``None`` in sys.modules makes the import raise ModuleNotFoundError,
    deterministically simulating a world without Hermes."""
    monkeypatch.setitem(sys.modules, "agent.redact", None)
    assert redact_mod.redact_for_display("echo hunter2") == "echo hunter2"


def test_falls_back_when_helper_attribute_missing(monkeypatch):
    """``from agent.redact import redact_sensitive_text`` fails on a module
    without the name; the raw text must survive."""
    _stub_agent_redact(monkeypatch, None)
    assert redact_mod.redact_for_display("echo hunter2") == "echo hunter2"


def test_never_raises_when_helper_raises(monkeypatch):
    def boom(text):
        raise RuntimeError("redactor exploded")

    _stub_agent_redact(monkeypatch, boom)
    assert redact_mod.redact_for_display("echo hunter2") == "echo hunter2"


def test_falls_back_when_helper_returns_non_string(monkeypatch):
    _stub_agent_redact(monkeypatch, lambda s: None)
    assert redact_mod.redact_for_display("echo hunter2") == "echo hunter2"


def test_non_string_input_passes_through(monkeypatch):
    """The fail-soft contract made explicit: a non-str argument is returned
    unchanged instead of being handed to the redactor."""
    _stub_agent_redact(monkeypatch, lambda s: s)
    assert redact_mod.redact_for_display(None) is None
    assert redact_mod.redact_for_display(42) == 42


def test_display_command_non_string_does_not_raise(monkeypatch):
    """``display_command`` runs in the hook path; a non-str command must pass
    through rather than raise on ``.split()`` (Hermes fails closed)."""
    import importlib
    import types
    from pathlib import Path

    # messages.py uses relative imports, so load it under a package namespace
    # (same setup as test_logs.py / the cli_module fixture).
    plugin_dir = Path(__file__).resolve().parent.parent
    pkg = types.ModuleType("hermes_plugins")
    pkg.__path__ = [str(plugin_dir)]
    monkeypatch.setitem(sys.modules, "hermes_plugins", pkg)

    messages_mod = importlib.import_module("hermes_plugins.messages")
    assert messages_mod.display_command(None) is None
    assert messages_mod.display_command(42) == 42
