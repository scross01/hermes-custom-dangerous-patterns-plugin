"""custom-dangerous-patterns plugin -- enforce user-defined patterns through
Hermes's public ``pre_tool_call`` hook.

What it does:
  1. Reads the policy directory ~/.hermes/custom-dangerous-patterns/
     (migrating a legacy single file on first run)
  2. Compiles user-defined regex patterns (block, deny)
  3. Registers ONE pre_tool_call hook that:
     - returns {"action": "block"}   for deny matches  (immediate, no prompt)
     - returns {"action": "approve"} for block matches (escalates to Hermes's
       own human approval gate, with a stable per-pattern rule_key)

Result: custom patterns get the full once/session/always/deny approval flow on
every surface (CLI, TUI, desktop, chat channels), rendered and persisted by
Hermes itself. The plugin implements no approval logic.

This plugin does NOT modify Hermes internals. It does not write to
DANGEROUS_PATTERNS / DANGEROUS_PATTERNS_COMPILED and does not rebind any
tools.approval function. Both are forbidden by the catalog guideline
("No runtime overrides of Hermes core"); note that Hermes's own admission lint
(`hermes plugins validate`) detects rebinding but NOT table writes, so passing
that lint is necessary but not sufficient. tests/test_core_surface.py is the
real guard.
"""

from __future__ import annotations

import logging
import os
from collections import Counter
from typing import Any

logger = logging.getLogger(__name__)

try:
    from .logfile import log_match
except ImportError:

    def log_match(*args: Any, **kwargs: Any) -> None:  # type: ignore[misc]
        pass


def _policy_error_summary(diagnostics: Any) -> str:
    """``code×N`` summary of error diagnostics, most frequent code first."""
    counts = Counter(
        diagnostic.code
        for diagnostic in diagnostics
        if diagnostic.severity == "error"
    )
    if not counts:
        return "no error diagnostics"
    return ", ".join(
        f"{code}×{count}"
        for code, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    )


def register(ctx: Any) -> None:
    """Plugin entry point. Called by Hermes at startup."""
    from .config import (
        allow_pattern_retirement_notice,
        last_inspection_state,
        load_config,
        resolve_config_path,
    )
    from .patterns import (
        compile_all,
        find_block_match,
        find_deny_match,
        get_block_patterns,
        get_deny_patterns,
    )

    # 1. Load and compile config
    config = load_config()
    compile_all(config)

    # Allow patterns were retired: no supported Hermes surface can express
    # "do not apply a gate". Warn loudly (CRITICAL, not warning) so nobody
    # believes an exemption is still in force.
    notice = allow_pattern_retirement_notice(config, resolve_config_path())
    if notice:
        logger.critical("custom-dangerous-patterns: %s", notice)

    # Disclose block patterns that defer to the built-in gate. Without this the
    # deferral would be a silent enforcement change for anyone who grants
    # "always" on the resulting prompt.
    _warn_builtin_overlap()

    # 2. Register the single enforcement hook.
    #
    #    Everything is enforced through this one public hook. The plugin does
    #    NOT write to Hermes's DANGEROUS_PATTERNS tables and does NOT rebind any
    #    tools.approval function -- both are forbidden by the catalog guideline,
    #    and the table writes are not even detected by `hermes plugins validate`,
    #    so a human reviewer is the only real check.
    #
    #    The hook is registered unconditionally so the manifest's provides_hooks
    #    declaration matches runtime registration (Hermes doctor warns when they
    #    disagree). With no patterns it returns None after two cheap checks.
    ctx.register_hook("pre_tool_call", _make_policy_hook(find_block_match, find_deny_match))

    # 3. Report and record THIS process's policy.
    #
    #    Counts come from the compiled rules (what survived compile_all), not
    #    config entries: an invalid regex is skipped with a WARNING, so a raw
    #    entry count would overstate enforcement.
    #
    #    The counts and the revision describe this process only. A long-lived
    #    gateway or worker that never rediscovered keeps enforcing its old
    #    policy, so an unscoped "N deny patterns will block" is exactly the
    #    claim issue #8 was filed against. The record lets `info` compare this
    #    process (and any other live one) with the policy currently on disk.
    from .activation import (
        plugin_version,
        policy_identities,
        short_revision,
        write_activation_record,
    )

    identities = policy_identities(get_block_patterns(), get_deny_patterns())
    pid = os.getpid()
    write_activation_record(resolve_config_path(), identities, plugin_version())

    # A partial inspection still enforces every valid survivor, so it must not
    # be reported as either a healthy policy or an idle plugin. The state comes
    # from the startup read cached by load_config: never re-read the disk here.
    complete, diagnostics = last_inspection_state()
    errors = [d for d in diagnostics if d.severity == "error"]
    # A not-yet-created config is a normal fresh-install state, not a broken
    # policy: keep 062's idle line for it and stay loud only for real errors.
    # source-missing can also mean a source vanished mid-read, so the
    # exemption requires the whole path to be absent.
    only_missing = (
        bool(errors)
        and all(d.code == "source-missing" for d in errors)
        and not resolve_config_path().exists()
    )
    if not complete and not only_missing:
        summary = _policy_error_summary(errors)
        if identities["block_count"] or identities["deny_count"]:
            logger.error(
                "custom-dangerous-patterns: PARTIAL POLICY in this process "
                "(pid %d): %d block, %d deny rule(s) loaded from an incomplete "
                "configuration inspection (%d error(s): %s). Valid rules are "
                "still enforced. Run `hermes custom-dangerous-patterns validate` "
                "to see every rejected source or entry.",
                pid,
                identities["block_count"],
                identities["deny_count"],
                len(errors),
                summary,
            )
        else:
            logger.critical(
                "custom-dangerous-patterns: POLICY UNAVAILABLE in this process "
                "(pid %d): no rules could be loaded and the configuration "
                "inspection was incomplete (%d error(s): %s); nothing is "
                "enforced in this process. Run `hermes "
                "custom-dangerous-patterns validate` to see every rejected "
                "source or entry.",
                pid,
                len(errors),
                summary,
            )
    elif identities["block_count"] or identities["deny_count"]:
        logger.info(
            "custom-dangerous-patterns: policy %s active in this process (pid %d): "
            "%d block, %d deny. Other running Hermes processes may hold older "
            "policy until restarted.",
            short_revision(identities["revision"]),
            pid,
            identities["block_count"],
            identities["deny_count"],
        )
    else:
        logger.info(
            "custom-dangerous-patterns: policy %s has no active patterns in this "
            "process (pid %d); plugin idle.",
            short_revision(identities["revision"]),
            pid,
        )

    # 4. Register CLI subcommands
    _register_cli(ctx)


# ---------------------------------------------------------------------------
# CLI registration
# ---------------------------------------------------------------------------


def _register_cli(ctx: Any) -> None:
    """Register ``hermes custom-dangerous-patterns`` CLI command.

    Produces ``hermes custom-dangerous-patterns <subcommand>`` with
    sub-subcommands: list, test, init, enable, disable, validate,
    info, logs, add, remove.

    The setup_fn (cli.register_cli) builds the argparse tree; each
    subcommand dispatches to its _handle_* adapter in cli.py.
    """
    try:
        from . import cli

        ctx.register_cli_command(
            name="custom-dangerous-patterns",
            help="Manage custom dangerous command patterns",
            setup_fn=cli.register_cli,
            handler_fn=None,
            description=(
                "Add, list, test, enable, disable, and remove custom "
                "dangerous command patterns that integrate with Hermes's "
                "built-in approval system."
            ),
        )
    except Exception:
        logger.warning(
            "custom-dangerous-patterns: failed to register CLI commands",
            exc_info=True,
        )


# ---------------------------------------------------------------------------
# Enforcement hook
# ---------------------------------------------------------------------------


def _rule_key_for(pattern_str: str) -> str:
    """Stable per-pattern allowlist grain for the native approval gate.

    Thin wrapper: the derivation lives in :func:`patterns.rule_key_for` so the
    runtime hook, the CLI and activation records share one identity. Kept here
    because ``_make_policy_hook`` and existing tests import this name.
    """
    from .patterns import rule_key_for

    return rule_key_for(pattern_str)


def _log_match(
    command: str,
    match_type: str,
    description: str,
    regex: str,
    deferred: bool = False,
) -> None:
    """Log a pattern match to the dedicated log file.

    ``deferred`` marks a block match that was handed off to Hermes's built-in
    gate instead of escalating (see :func:`_make_policy_hook`). It is recorded
    because a deferred match is the only audit trail that a custom rule is not
    the thing gating the command.

    Wraps the module-level log_match (a no-op when logfile is unavailable) so a
    logging failure can never propagate into the hook: Hermes FAILS CLOSED on
    hook exceptions, so a raise here would block every terminal call, not just
    the one being matched. The blanket except is deliberate.
    """
    try:
        log_match(command, match_type, description, regex, deferred=deferred)
    except TypeError:
        # log_match predates the deferred keyword; fall back to the 4-arg form.
        try:
            log_match(command, match_type, description, regex)
        except Exception:
            logger.debug("custom-dangerous-patterns: match logging failed", exc_info=True)
    except Exception:
        logger.debug("custom-dangerous-patterns: match logging failed", exc_info=True)


def _make_policy_hook(block_checker, deny_checker):
    """Build the single pre_tool_call hook enforcing deny + block patterns.

    deny  -> {"action": "block",  ...}   immediate, no prompt, yolo cannot bypass
    block -> {"action": "approve", ...}  escalates to Hermes's native gate
    other -> None

    ``block_checker``/``deny_checker`` return ``(description, regex_source)`` for
    the first matching pattern, or None. Returning the regex source (not just
    the description) is required for the stable rule key above.

    Ordering is deny > block, matching the documented evaluation order. Deny
    patterns are checked first because they are unconditional and promptless.
    """

    def _hook(tool_name: str, args: dict, **kwargs) -> dict | None:
        # Imported here, never at module scope: __init__.py must stay
        # importable as a bare top-level module (pytest's root Package node
        # imports it standalone, where a relative import has no parent
        # package) — the same reason register() imports .config/.patterns
        # lazily. messages.py is the single source of truth for the text,
        # shared with `custom-dangerous-patterns test` so its preview cannot
        # drift from this. #6
        from .messages import approval_message, deny_block_message

        if tool_name != "terminal":
            return None

        command = args.get("command", "")
        # A malformed arg must not raise: Hermes fails closed on hook
        # exceptions, so a crash here would block EVERY terminal call rather
        # than the one being matched.
        if not command or not isinstance(command, str):
            return None

        # 1. Deny first: immediate block, no prompt. Not bypassed by --yolo or
        #    approvals.mode: off, which is the documented point of a deny rule.
        deny_hit = deny_checker(command)
        if deny_hit is not None:
            desc, regex = deny_hit
            _log_match(command, "deny", desc, regex)
            return {
                "action": "block",
                # Built by messages.py — shared with `custom-dangerous-patterns
                # test`, so its preview cannot drift from this. #6
                "message": deny_block_message(desc, command),
            }

        # 2. Block patterns escalate to the native human approval gate.
        block_hit = block_checker(command)
        if block_hit is None:
            return None
        desc, regex = block_hit

        # Defer to Hermes's own gate when it would flag this command anyway.
        # check_all_command_guards presents custom+built-in findings as ONE
        # prompt; escalating separately would prompt twice, and "once" on the
        # first would not satisfy the second.
        from .patterns import builtin_overlaps

        if builtin_overlaps(command):
            _log_match(command, "block", desc, regex, deferred=True)
            return None

        _log_match(command, "block", desc, regex)
        return {
            "action": "approve",
            # Built by messages.py — shared with `custom-dangerous-patterns
            # test`, so its preview cannot drift from this. #6
            "message": approval_message(desc, command),
            "rule_key": _rule_key_for(regex),
        }

    return _hook


def _warn_builtin_overlap() -> None:
    """Warn about block patterns that will be enforced by the built-in gate.

    A block pattern that also matches a Hermes built-in pattern is DEFERRED to
    the built-in gate (see :func:`_make_policy_hook`), so only one prompt
    appears. The built-in description is shown instead of the custom one, and
    granting ``always`` on that prompt permanently allowlists the built-in key —
    which stops the custom rule firing for that command class.

    That trade is accepted to avoid double-prompting, but it must not be silent.
    Users already know how to read an allow-shadowing WARNING, so this uses the
    same shape and the same level.
    """
    from .patterns import builtin_overlap_report

    for description, builtin_desc in builtin_overlap_report():
        logger.warning(
            "custom-dangerous-patterns: BUILT-IN OVERLAP -- block pattern "
            "'%s' looks similar to Hermes's built-in '%s'. Commands matching "
            "both are enforced by the built-in gate, so the prompt shows the "
            "built-in description and granting `always` on it stops this custom "
            "rule firing for those commands. This is a similarity estimate, not "
            "a verdict: check a specific command with "
            "`custom-dangerous-patterns test '<command>'`, which asks Hermes "
            "directly. Narrow the pattern if you want your own description and "
            "an independent allowlist entry.",
            description,
            builtin_desc,
        )
