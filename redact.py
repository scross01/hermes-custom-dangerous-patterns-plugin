"""Fail-soft secret redaction for user-visible plugin text.

Wraps Hermes's own display helper (``agent.redact.redact_sensitive_text``) so the
approval message can carry the matched command without leaking secrets on the
surfaces Hermes does NOT redact itself: the CLI approval prompt
(``_ACTION_GATE.redact_cli = False``), the pending-approval payload
(``pending_keys = False``), and unattended-context log lines. Gateway surfaces
redact the message again before painting it — harmless, since masking is
idempotent.

Fail-soft by contract: the plugin's enforcement hook must NEVER raise — Hermes
fails closed on ``pre_tool_call`` exceptions, so a crash there blocks every
terminal call, not just the one being matched. If Hermes's redactor is
unavailable (outside a Hermes runtime), errors, or returns a non-string, the
raw text is returned unchanged.
"""

from __future__ import annotations


def redact_for_display(text: str) -> str:
    """Best-effort secret redaction for user-visible text. Never raises."""
    if not isinstance(text, str):
        return text  # fail-soft: non-str input passes through untouched
    try:
        from agent.redact import redact_sensitive_text

        result = redact_sensitive_text(text)
    except Exception:
        return text  # fail-soft: raw text beats a hook that raises
    return result if isinstance(result, str) else text
