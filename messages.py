"""Message builders shared by the runtime hook and the CLI.

Single source of truth for the text a match produces: the enforcement hook in
``__init__.py`` returns these strings in its directive dict, and
``custom-dangerous-patterns test`` prints them verbatim as its "presented
output" section. "Verbatim" is byte-exact on non-TTY output (what the tests
assert); on a TTY the CLI runs the text through ``display.literal`` first, so
the bytes carry Rich escaping and only the *rendered* text is identical.
Sharing the builders is what keeps that preview honest — the
same parity rule AGENTS.md states for matchers: share the code, or the CLI
starts lying.

No Hermes imports here (``__init__.py`` may not import Hermes at all, and this
module is in its import closure); the only dependency is the fail-soft
:mod:`redact` wrapper.
"""

from __future__ import annotations

from .redact import redact_for_display

# Chat surfaces cut the approval reason at a fixed budget (Discord: 300 chars)
# and the unbounded ones would forward a megabyte, so the embedded command is
# capped.
COMMAND_DISPLAY_LIMIT = 300


def display_command(command: str, limit: int = COMMAND_DISPLAY_LIMIT) -> str:
    """User-visible preview of the matched command for the approval message.

    Order matters: redact first (the raw command may carry secrets, and Hermes
    redacts the message only on gateway surfaces), collapse whitespace (a
    heredoc must not explode the prompt layout), truncate LAST so the ``limit``
    bound holds on the final text. An over-long command is still shown (cut
    with an ellipsis), matching how every surface treats over-long built-in
    command previews. Never raises — a non-str command passes through
    unchanged (fail-soft, like :func:`redact_for_display`).
    """
    if not isinstance(command, str):
        return command  # fail-soft: a non-str must not raise in the hook path
    shown = " ".join(redact_for_display(command).split())
    return shown if len(shown) <= limit else shown[:limit] + "…"


def deny_block_message(description: str, command: str) -> str:
    """Exact hook message for a deny match (``{"action": "block"}``).

    Becomes the blocked tool result. Same slim two-line layout as
    :func:`approval_message` — matched rule (with plugin attribution) then
    the blocked command (redacted) — and nothing else: the old explanatory
    paragraph restated the verdict without giving the reader anything new.
    Unlike the approval message the first line keeps its ``BLOCKED by deny
    pattern:`` lead: this text is a standalone tool result with no framing
    title around it, so the block semantics must be in the message itself.
    """
    return (
        f"BLOCKED by deny pattern: {description} "
        f"(custom-dangerous-patterns)\n"
        f"Command: {display_command(command)}"
    )


def approval_message(description: str, command: str) -> str:
    """Exact hook message for a block match (``{"action": "approve"}``).

    Two lines — matched rule first, command second — and nothing else:
    every surface's own card already renders the approval actions
    (once/session/always/deny), so repeating them here was pure noise. The
    message carries only what the surface cannot know: which rule matched
    (plus the plugin attribution, so the user can tell WHICH plugin
    escalated) and the command under review (redacted).

    Line order is load-bearing: the TUI glues the whole message to its own
    ``⚠ approval required ·`` title row (``ui-tui`` prompts.tsx), so the rule
    line completes that sentence and the command sits right below it; chat
    cards show the message as the reason under a synthetic
    ``<terminal> (plugin approval rule)`` label. #6
    """
    return (
        f"{description} (custom-dangerous-patterns)\n"
        f"Command: {display_command(command)}"
    )
