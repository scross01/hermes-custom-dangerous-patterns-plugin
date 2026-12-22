"""CLI command handlers for hermes custom-dangerous-patterns.

Pure config management and introspection — no monkey-patching, no Hermes
runtime dependencies. Each command handler is a standalone function that
operates on config dicts and returns (output: str, exit_code: int).

Commands are registered individually via ctx.register_cli_command() in
__init__.py, producing:
    hermes custom-dangerous-patterns list
    hermes custom-dangerous-patterns test "..."
    etc.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from rich.text import Text

    from .config import ConfigRevision
    from .display import Output

    # CLI payloads are structured Text on styled terminals and plain strings
    # (PlainText) everywhere else; both keep the two-value tuple shape.
    Rendered = str | Text

# ---------------------------------------------------------------------------
# Command handlers — each returns (output: str, exit_code: int)
# ---------------------------------------------------------------------------


def cmd_list(
    pattern_type: str | None = None,
    group: str | None = None,
    search: str | None = None,
    disabled: bool = False,
    enabled: bool = False,
    builtins: bool = False,
) -> tuple[str | Text, int]:
    """List all user-defined patterns with their type, status, and description."""
    from .config import (
        get_config_path_display,
        last_inspection_state,
        load_config,
        resolve_config_path,
    )

    config_path = resolve_config_path()
    config = load_config(force=True, integrity_check=False)

    from .display import Output, path_info, pattern_entry

    if not config_path.exists():
        out = Output()
        out.add("✗ ", "error").add("No config found at ").add(str(config_path), "path")
        out.add("\n\n")
        out.add("Run `hermes custom-dangerous-patterns init` to create a starter config.\n")
        return out.render(), 0

    # Build config path display at start (reports an unreadable directory as
    # such instead of claiming zero files).
    path_display = get_config_path_display(config_path)

    lines: list[Output] = []
    lines.append(path_info("Config", path_display))
    lines.append(Output())

    sections: list[tuple[str, str, bool]] = [
        ("BLOCK", "patterns", False),
        ("ALLOW", "allow_patterns", True),
        ("DENY", "deny_patterns", False),
    ]

    # Section colour mapping
    section_colours = {"BLOCK": "yellow", "ALLOW": "green", "DENY": "red"}

    # Enumerate every entry with its global index BEFORE filtering: a filtered
    # view may hide rows, but the numbers it shows must keep identifying the
    # same entries that the mutating selectors (enable/disable/remove) use.
    ordered = _ordered_entries(config)
    total_shown = 0

    for section_label, config_key, retired in sections:
        indexed = [(idx, e) for key, idx, e in ordered if key == config_key]
        if pattern_type and pattern_type.upper() != section_label:
            continue
        if disabled:
            indexed = [(idx, e) for idx, e in indexed if not e.get("enabled", True)]
        elif enabled:
            indexed = [(idx, e) for idx, e in indexed if e.get("enabled", True)]
        if group:
            indexed = [(idx, e) for idx, e in indexed if e.get("group", "") == group]
        if search:
            term = search.lower()
            indexed = [
                (idx, e)
                for idx, e in indexed
                if term in e.get("description", "").lower() or term in e.get("pattern", "").lower()
            ]

        if not indexed:
            continue

        active_count = sum(1 for _idx, e in indexed if e.get("enabled", True))
        disabled_count = len(indexed) - active_count

        colour = section_colours.get(section_label, "white")
        section_line = Output().add(f"◆ {section_label}", f"bold {colour}").add(" patterns")
        if active_count and disabled_count:
            section_line.add(f" ({active_count} active, {disabled_count} disabled)", "dim")
        elif active_count:
            section_line.add(f" ({active_count} active)", "dim")
        else:
            section_line.add(f" ({disabled_count} disabled)", "dim")
        if retired:
            section_line.add(" (retired — no longer enforced)", "dim")
        lines.append(section_line)

        for idx, entry in indexed:
            is_enabled = entry.get("enabled", True)
            desc = entry.get("description", entry.get("pattern", ""))
            grp = entry.get("group", "")
            entry_line = pattern_entry(idx, is_enabled, desc, grp)
            if retired:
                entry_line.add(" ⚠ INERT", "dim")
            lines.append(entry_line)
            total_shown += 1

    has_any_patterns = any(
        config.get(key) for key in ("patterns", "allow_patterns", "deny_patterns")
    )
    if total_shown == 0:
        message_line = Output().add("\n")
        policy_complete, _policy_diagnostics = last_inspection_state()
        if not has_any_patterns and not policy_complete:
            message_line.add(
                "Policy could not be inspected completely. "
                "Run `hermes custom-dangerous-patterns validate`.",
                "muted",
            )
        elif has_any_patterns and (pattern_type or group or search or disabled or enabled):
            message_line.add("No patterns match your filters.", "muted")
        else:
            message_line.add(
                "No custom patterns defined. "
                "Edit your config file or use `hermes custom-dangerous-patterns add`.",
                "muted",
            )
        lines.append(message_line)

    if builtins:
        lines.append(Output())
        lines.extend(_format_builtins(search_term=search))

    result = Output().extend_lines(lines)
    notice = _activation_notice(config_path, config)
    if notice is not None:
        result.extend(notice).add("\n")
    return result.render(), 0


def cmd_test(
    command: str,
    verbose: bool = False,
    skip_builtins: bool = False,
) -> tuple[str | Text, int]:
    """Test a command against all pattern types and show the result.

    Simulates the exact evaluation order used at runtime:
      1. Deny patterns (block immediately, no prompt)
      2. Block patterns (trigger approval prompt)
      3. Built-in patterns (alongside block patterns)

    Layout is presented-first: the exact text the surfaces will present
    leads (built by the same builders the runtime hook returns --
    messages.py -- so this preview cannot drift), then the result panel
    verdict, then one aligned ``Checks:`` row summarising every gate in
    evaluation order, then the config path used. The old numbered 1-5
    walkthrough spent most of its lines printing "(no matches)" and
    re-stating evaluation order; the Checks row carries that in a single
    line, and there are no section headings.

    Allow patterns are RETIRED and are not referenced anywhere in the output:
    reporting "ALLOW" would be a lie, and documenting a gate that no longer
    exists is noise.

    Returns a Rich ``Text`` payload when Rich is available -- styles are
    carried structurally and user data is never markup-parsed -- and an
    already-plain string when it is not. Both keep the two-tuple shape.
    """
    from .config import get_config_path_display, load_config, resolve_config_path
    from .display import result_panel
    from .messages import approval_message, deny_block_message
    from .patterns import (
        _normalized_variants,
        builtin_overlaps,
        compile_all,
        find_block_match,
        get_block_patterns,
        is_deny_pattern,
    )

    # Output fragments as ``(text, Rich style)`` pairs. Formatting is carried
    # as styles and user data is appended as literal text, so a bracketed
    # command, description, regex or path is never parsed as markup.
    pieces: list[tuple[Any, str | None]] = []

    def add(text: str, style: str | None = None) -> None:
        pieces.append((text, style))

    def add_rendered(text: str) -> None:
        """Append console-rendered text, keeping its colours as styles.

        ``result_panel`` returns text captured from the Console; on a TTY its
        ANSI codes must become Text styles instead of being printed as escape
        characters. Only this fixed, plugin-authored fragment is ANSI-parsed --
        never user data.
        """
        try:
            from rich.text import Text
        except ImportError:
            pieces.append((text, None))
            return
        pieces.append((Text.from_ansi(text), None))

    if not command or not command.strip():
        add("✗ ", "error")
        add("Error: command must not be empty.\n")
        return _assemble_test_output(pieces), 1

    config = load_config(force=True, integrity_check=False)
    compile_all(config)
    from .config import last_inspection_state

    policy_complete, _policy_diagnostics = last_inspection_state()

    config_path = resolve_config_path()
    path_display = get_config_path_display(config_path)

    # ── Evaluate, in runtime order ─────────────────────────────────────────

    # Step 1: deny patterns — unconditional and promptless.
    deny_match = is_deny_pattern(command)

    # Step 2: block patterns (only while deny has not already decided).
    #
    # Two views, deliberately: ``authoritative`` is the runtime's own choice
    # (variant-first, then rule order) and is what the Presented section
    # shows; ``block_matches`` is the all-match diagnostic list behind the
    # Checks row. They share one variant collection -- it used to be
    # recomputed for every rule.
    block_matches: list[tuple[str, str]] = []
    authoritative: tuple[str, str] | None = None
    deferred = False
    if deny_match is None:
        variants = _normalized_variants(command)
        for regex_obj, desc in get_block_patterns():
            if any(regex_obj.search(v) for v in variants):
                block_matches.append((regex_obj.pattern, desc))
        authoritative = find_block_match(command)
        # A block match that Hermes's own gate would flag anyway DEFERDS to
        # the built-in gate rather than prompting separately: the prompt the
        # user actually sees shows the BUILT-IN description, not this rule's,
        # so reporting a bare hit would overstate what happens. This probe is
        # exact -- unlike the startup overlap report, it asks Hermes about
        # this specific command.
        if authoritative is not None:
            deferred = builtin_overlaps(command)

    # Step 3: built-in patterns.
    #
    # Resolved ONCE and reused by the verdict. `None` means Hermes's table
    # could not be read at all -- which is NOT "no built-ins matched", and must
    # never be collapsed into one. Outside Hermes the old `or []` did exactly
    # that, so `test 'rm -rf /'` printed "built-in patterns unavailable" and
    # then reported PASS: an overclaim, in the unsafe direction.
    builtin_matches = None if skip_builtins else _check_builtins_for_test(command, verbose)
    # Distinguish "user opted out of built-ins" (PASS is then legitimate) from
    # "Hermes's table could not be read" (PASS would be an overclaim).
    builtins_unavailable = not skip_builtins and builtin_matches is None

    # ── Presented: the exact text the surfaces will show ────────────────────
    #
    # Built by the same builders the runtime hook returns (messages.py) and
    # selected by the runtime's own matcher, so this preview cannot drift from
    # what the user is shown. Every dynamic value is a literal fragment; only
    # fixed labels carry styles.
    if deny_match is not None:
        add("Presented — block message (tool result)", "section")
        add("\n")
        add(deny_block_message(deny_match, command))
        add("\n")
    elif authoritative is not None:
        if deferred:
            add("Presented — built-in approval prompt", "section")
            add("\n")
            add(
                "This plugin's message is NOT shown: the command is gated "
                "by Hermes's own prompt (see the Checks row below).",
                "muted",
            )
            add("\n")
        else:
            add("Presented — approval reason", "section")
            add("\n")
            add(approval_message(authoritative[0], command))
            add("\n")
            add(
                "+ harness adds '<terminal> (plugin approval rule)' and the approval actions",
                "muted",
            )
            add("\n")

    # ── Verdict: follows the text it is judging ─────────────────────────────
    #
    # Computed from deny -> block -> built-ins ONLY. Allow patterns are
    # retired and deliberately excluded: reporting ALLOW here would be a lie,
    # because the command is no longer exempt. When there is presented content
    # above, one blank line separates it from the panel; PASS and UNKNOWN have
    # none, so the panel then leads the output on its own.
    if deny_match is not None or authoritative is not None:
        add("\n")
    if deny_match is not None:
        add_rendered(result_panel("DENY", "command BLOCKED immediately, no prompt shown", "red"))
    elif authoritative is not None or builtin_matches:
        add_rendered(
            result_panel(
                "APPROVAL PROMPT",
                (
                    "one prompt, but shown by Hermes's BUILT-IN gate — your rule "
                    "defers to it, so (a)lways would allowlist the built-in key, "
                    "not your pattern"
                    if deferred
                    else "user will see (o)nce/(s)ession/(a)lways/(d)eny"
                ),
                "yellow",
            )
        )
    elif builtins_unavailable:
        # Built-ins were in scope but could not be read. Saying PASS here would
        # assert we checked and found nothing, when we never managed to look.
        add_rendered(
            result_panel(
                "UNKNOWN",
                "custom patterns did not match, but Hermes's built-in patterns "
                "could not be read, so this command's real outcome is undetermined. "
                "Re-run inside Hermes.",
                "yellow",
            )
        )
    else:
        add_rendered(
            result_panel("PASS", "no patterns matched. Command would run normally", "green")
        )

    # ── Checks: every gate, evaluation order, one row ───────────────────────
    #
    # Each gate is a fragment list so marks can be styled while matched
    # descriptions and regexes stay literal.
    gates: list[list[tuple[str, str | None]]] = []

    def gate(
        label: str,
        hit: bool,
        detail: list[tuple[str, str | None]] | None = None,
    ) -> None:
        """``label ✗`` (miss, dim) or ``label ⚠ detail`` (hit, flagged)."""
        fragments: list[tuple[str, str | None]] = [
            (f"{label} ", None),
            ("⚠", "warning") if hit else ("✗", "muted"),
        ]
        if detail:
            fragments.append((" ", None))
            fragments.extend(detail)
        gates.append(fragments)

    if deny_match is not None:
        gate("deny", True, [(deny_match, None)])
        gates.append([("block ", None), ("skipped (deny wins)", "muted")])
    elif block_matches:
        detail: list[tuple[str, str | None]] = []
        for position, (pattern, desc) in enumerate(block_matches):
            if position:
                detail.append((", ", None))
            detail.append((desc, None))
            if verbose:
                detail.append((f" [{pattern}]", None))
        if len(block_matches) > 1:
            detail.insert(0, ("all matches: ", None))
        if deferred:
            detail.append((" (defers to built-in gate)", None))
        gate("block", True, detail)
    else:
        gate("block", False)
    if skip_builtins:
        gates.append([("built-in ", None), ("skipped (--skip-builtins)", "muted")])
    elif builtin_matches is None:
        # Never rendered as "no match": the table could not be read at all.
        gates.append(
            [
                ("built-in patterns unavailable", "warning"),
                (" (run inside Hermes)", None),
            ]
        )
    elif builtin_matches:
        detail = []
        for position, match in enumerate(builtin_matches):
            if position:
                detail.append((", ", None))
            detail.append((match, None))
        gate("built-in", True, detail)
    else:
        gate("built-in", False)

    add("\n")
    add("\n")
    add(f"{'Checks:':<9}", "label")
    for position, fragments in enumerate(gates):
        if position:
            add(" · ")
        for text, style in fragments:
            add(text, style)
    add("\n")
    add(f"{'Config:':<9}", "label")
    add(path_display, "path")
    add("\n")

    notice = _test_activation_notice(config_path, config)
    if notice:
        add(notice, "muted")
        add("\n")
    if not policy_complete and config_path.exists():
        add("⚠ ", "warning")
        add(
            "The disk policy could not be inspected completely; this preview "
            "may be missing rules. Run `hermes custom-dangerous-patterns validate`.\n"
        )

    return _assemble_test_output(pieces), 0


def _assemble_test_output(pieces: list[tuple[Any, str | None]]) -> str | Text:
    """Join ``(text, style)`` fragments into cmd_test's output payload.

    Returns a Rich ``Text`` when Rich is importable: styles are carried
    structurally and literal values are never markup-parsed, so brackets in a
    command, description, regex or path survive every rendering pass. Without
    Rich it returns the already-plain joined string, which ``_emit`` writes
    verbatim (no second markup-stripping pass).
    """
    try:
        from rich.text import Text
    except ImportError:
        return "".join(
            fragment if isinstance(fragment, str) else fragment.plain for fragment, _style in pieces
        )

    output = Text()
    for fragment, style in pieces:
        if isinstance(fragment, str):
            output.append(fragment, style=style)
        else:
            # Already styled (console-rendered panel): never re-parse it.
            output.append_text(fragment)
    return output


def _check_builtins_for_test(
    command: str,
    verbose: bool,
) -> list[str] | None:
    """Built-in descriptions matching ``command``, or None if unavailable.

    None means Hermes's pattern table could not be read at all (running outside
    Hermes, or in unit tests) — which is NOT the same as an empty match list.
    Callers must distinguish the two so they never report "Hermes exposes no
    dangerous patterns" when the truth is "we could not ask".
    """
    import re as _re

    from .patterns import EXPECTED_REGEX_ERRORS, _normalized_variants

    builtins = _get_builtin_patterns()
    if builtins is None:
        return None

    # Same variants the runtime uses, so step 4 cannot under-report relative
    # to the built-in gate that actually fires.
    variants = _normalized_variants(command)
    matches: list[str] = []
    for pat, desc in builtins:
        try:
            if any(_re.search(pat, v, _re.IGNORECASE | _re.DOTALL) for v in variants):
                if verbose:
                    matches.append(f"{desc} (pattern: {pat})")
                else:
                    matches.append(desc)
        except EXPECTED_REGEX_ERRORS:
            # A built-in expression the compiler rejects (oversized repetition,
            # deep nesting) is skipped like any other uncompilable pattern; the
            # remaining table entries still report.
            pass
    return matches


def _init_destination_refusal(config_path: Path, detail: str) -> tuple[str | Text, int]:
    """Explain why init will not use *config_path* as its destination.

    init only ever creates a policy directory. It must not silently create a
    sibling directory when the configured destination is a file, and --force
    must not turn a file or symlink into a directory.
    """
    from .display import Output

    lines = [
        Output()
        .add("✗ ", "error")
        .add("Config destination cannot be initialized: ")
        .add(str(config_path), "path"),
        Output().add(f"  {detail}"),
        Output(),
        Output().add(
            "init only creates a policy directory; it never writes to or replaces a file."
        ),
        Output()
        .add("Even ")
        .add("--force", "bold")
        .add(" will not change a file or symlink into a directory."),
        Output(),
        Output().add("To choose a directory:"),
        Output()
        .add("  - set ")
        .add("HERMES_CUSTOM_PATTERNS_PATH", "bold")
        .add(" to a directory path, or"),
        Output().add("  - move the existing policy into a directory manually."),
        Output(),
        Output().add(
            "Existing single-file configs remain supported for loading and management.",
            "dim",
        ),
    ]
    return Output().extend_lines(lines).render(), 1


def cmd_init(
    with_examples: bool = False,
    force: bool = False,
) -> tuple[Rendered, int]:
    """Create a starter config directory and guide the user.

    Creates the directory returned by :func:`resolve_config_path` with
    starter patterns. Test patterns are DISABLED by default — the user
    must review and enable them. Use --with-examples to also copy all
    files from the bundled ``examples/`` directory (enabled by default).

    The destination must be a directory (or a missing path that is not
    YAML-file-shaped). A resolved file destination is refused without
    writing anything; it is never redirected to a sibling directory.

    Init is an explicit overwrite operation, not a merge: it is not guarded by
    the stale-revision check that protects incremental mutations, and
    ``--force`` recreates the managed starter/example files by design.

    Args:
        with_examples: Copy all bundled example files into the config.
        force: Recreate managed starter/example files in an existing directory.
    """
    from .config import legacy_config_source, resolve_config_path

    config_path = resolve_config_path()

    from .display import Output, bold, success

    # Check the actual kind before inferring anything from the name: an
    # existing directory is a directory even when it ends in .yaml, while a
    # file or symlink is never an init destination.
    if config_path.is_symlink():
        return _init_destination_refusal(
            config_path,
            "It is a symbolic link.",
        )
    if config_path.exists() and not config_path.is_dir():
        return _init_destination_refusal(
            config_path,
            "It exists but is not a directory.",
        )
    if not config_path.exists() and config_path.suffix.lower() in (".yaml", ".yml"):
        return _init_destination_refusal(
            config_path,
            "The path ends in a YAML suffix, so it looks like a file path.",
        )

    # A legacy source that could not be migrated must be dealt with before
    # init creates a directory: combined loading would otherwise change policy.
    legacy = legacy_config_source(config_path)
    if legacy is not None:
        out = Output()
        out.add("✗ ", "error").add("A legacy single-file config still exists at ")
        out.add(str(legacy), "path").add("\n")
        out.add(
            "  It could not be migrated automatically. Merge it into the "
            "directory or fix the\n"
            "  migration error logged at startup before running init.\n"
        )
        return out.render(), 1

    # Check if config already exists
    if config_path.exists():
        if not force:
            out = Output()
            out.add("⚠ ", "warning").add("Config already exists at ")
            out.add(str(config_path), "path").add("\n")
            out.add("Use ").add("--force", "bold").add(" to overwrite.\n")
            return out.render(), 1

    example_files: list[tuple[str, int, int, int]] = []
    try:
        config_path.mkdir(parents=True, exist_ok=True)

        # Always write the test config (disabled)
        test_config = _build_minimal_starter_config()
        _write_init_yaml(test_config, config_path / "00-test.yaml")

        if with_examples:
            # Copy all bundled example files (enabled by default — no `enabled: false`)
            example_files = _copy_example_files(config_path)
    except OSError as exc:
        out = Output().add("✗ ", "error").add("Failed to initialize ")
        out.add(str(config_path), "path").add(": ").add(str(exc)).add("\n")
        out.add("No success was reported. Review the directory before retrying.\n", "dim")
        return out.render(), 1

    saved_files = ["00-test.yaml"] + [fname for fname, _b, _a, _d in example_files]
    total_block = len(test_config.get("patterns", []))
    total_allow = len(test_config.get("allow_patterns", []))
    total_deny = len(test_config.get("deny_patterns", []))
    for _fname, b, a, d in example_files:
        total_block += b
        total_allow += a
        total_deny += d

    lines = [
        success("Created: ")
        .add(f"{config_path}/", "path")
        .add(f" ({', '.join(sorted(saved_files))})", "dim"),
        Output().add(
            f"  {total_block} block, {total_allow} allow, {total_deny} deny patterns", "dim"
        ),
        Output(),
        bold("Next steps:"),
        Output()
        .add("  1. Review the config: ")
        .extend(bold("hermes custom-dangerous-patterns list")),
        Output()
        .add("  2. Enable test patterns: ")
        .extend(bold("hermes custom-dangerous-patterns enable --group testing")),
        Output()
        .add("  3. Add new patterns: ")
        .extend(bold("hermes custom-dangerous-patterns add")),
        Output().add("  4. Restart Hermes for changes to take effect"),
    ]
    stale = _stale_activation_note(config_path)
    if stale is not None:
        lines.append(stale)
    return Output().extend_lines(lines).render(), 0


def _write_init_yaml(config_dict: dict[str, Any], target: Path) -> None:
    """Write a config dict to a YAML file during init (not delta-based)."""
    from .config import _clean_for_serialization, _write_yaml

    output: dict[str, Any] = {}
    for key in ("patterns", "allow_patterns", "deny_patterns"):
        entries = config_dict.get(key, [])
        if entries:
            output[key] = _clean_for_serialization(entries)
    if output:
        _write_yaml(output, target)


def _build_minimal_starter_config() -> dict[str, Any]:
    """Build a minimal starter config with [TEST] patterns only.

    Deliberately ships NO allow_patterns entry. Allow patterns were retired in
    plan 034, and allow_pattern_retirement_notice() fires on ANY allow entry --
    disabled included, because an inert entry still misleads whoever reads the
    config. Since __init__.py logs that notice at CRITICAL, seeding one here
    meant a brand-new `init` immediately emitted the upgrading-user warning
    about its own config. An empty/absent key is the honest starter state.
    """
    return {
        "patterns": [
            {
                "pattern": r"\becho\b",
                "description": "[TEST] Block any echo command",
                "enabled": False,
                "group": "testing",
            },
        ],
        "allow_patterns": [],
        "deny_patterns": [
            {
                "pattern": r"\becho\s+deny\b",
                "description": "[TEST] Deny echo deny",
                "enabled": False,
                "group": "testing",
            },
        ],
    }


def _copy_example_files(config_path: Path) -> list[tuple[str, int, int, int]]:
    """Copy all bundled example YAML files into the config directory.

    Discovers ``*.yaml`` files in the plugin's ``examples/`` directory
    (excluding ``00-test.yaml``) and copies each as-is into
    *config_path*. Patterns are written with their original enabled
    state — the example files are enabled by default.

    Returns a list of ``(filename, block_count, allow_count, deny_count)``
    tuples for the init output message.
    """
    from .config import _clean_for_serialization, _load_single_yaml, _validate_config, _write_yaml

    # Try the shipped examples directory first, then the installed plugin path
    candidates = [
        Path(__file__).resolve().parent / "examples",
        Path.home() / ".hermes" / "plugins" / "custom-dangerous-patterns" / "examples",
    ]

    examples_dir = next((p for p in candidates if p.is_dir()), None)
    if examples_dir is None:
        return []

    saved: list[tuple[str, int, int, int]] = []

    for yaml_file in sorted(examples_dir.glob("*.yaml")):
        if yaml_file.name == "00-test.yaml":
            continue  # Handled separately by cmd_init

        raw = _load_single_yaml(yaml_file)
        if not raw:
            continue

        try:
            config = _validate_config(raw)
        except Exception:
            continue

        # Write the file (preserving original enabled state)
        output: dict[str, Any] = {}
        for key in ("patterns", "allow_patterns", "deny_patterns"):
            entries = config.get(key, [])
            if entries:
                output[key] = _clean_for_serialization(entries)

        if output:
            target_path = config_path / yaml_file.name
            _write_yaml(output, target_path)

            block_count = len(config.get("patterns", []))
            allow_count = len(config.get("allow_patterns", []))
            deny_count = len(config.get("deny_patterns", []))
            saved.append((yaml_file.name, block_count, allow_count, deny_count))

    return saved


def cmd_enable(
    target: str | None = None,
    pattern_type: str | None = None,
    group: str | None = None,
    dry_run: bool = False,
) -> tuple[Rendered, int]:
    """Enable patterns by index, description, or group.

    With no arguments, launches interactive selection.
    """
    return _toggle_patterns(
        enable=True, target=target, pattern_type=pattern_type, group=group, dry_run=dry_run
    )


def cmd_disable(
    target: str | None = None,
    pattern_type: str | None = None,
    group: str | None = None,
    dry_run: bool = False,
) -> tuple[Rendered, int]:
    """Disable patterns by index, description, or group.

    With no arguments, launches interactive selection.
    """
    return _toggle_patterns(
        enable=False, target=target, pattern_type=pattern_type, group=group, dry_run=dry_run
    )


def _toggle_patterns(
    enable: bool,
    target: str | None,
    pattern_type: str | None,
    group: str | None,
    dry_run: bool,
) -> tuple[Rendered, int]:
    """Shared implementation for enable/disable commands.

    When no target, group, or type is specified, launches interactive
    selection automatically.
    """
    from .config import load_config_for_write, resolve_config_path, save_config

    config_path = resolve_config_path()
    if not config_path.exists():
        from .display import Output

        out = Output()
        out.add("✗ ", "error").add("No config found at ").add(str(config_path), "path")
        out.add("\n\n")
        out.add("Run `hermes custom-dangerous-patterns init` to create a starter config.\n")
        return out.render(), 1

    config, revision = load_config_for_write()
    action = "enabled" if enable else "disabled"
    new_state = True if enable else False

    # Build flat list of all patterns (add _section to originals so
    # modifications below affect the real config dict entries)
    all_entries: list[dict[str, Any]] = []
    for section_key, _index, entry in _ordered_entries(config):
        entry["_section"] = section_key
        all_entries.append(entry)

    if not all_entries:
        return ("[error]✗[/error] No custom patterns defined. Nothing to change.\n", 1)

    # With no target/group/type, go interactive by default
    if target is None and group is None and pattern_type is None:
        return _toggle_interactive(config, config_path, all_entries, enable, dry_run, revision)

    # Find matching patterns
    matched: list[dict[str, Any]] = []

    if group:
        # Match by group
        matched = [e for e in all_entries if e.get("group", "") == group]
        if not matched:
            from .display import Output

            out = Output().add("⚠ ", "warning").add("No patterns found in group '")
            out.add(group, "bold").add("'.\n")
            return out.render(), 1
    elif target is not None:
        # Try index first
        try:
            idx = int(target)
            if 1 <= idx <= len(all_entries):
                matched = [all_entries[idx - 1]]
        except ValueError:
            pass

        # Fall back to description substring match
        if not matched:
            matched = [e for e in all_entries if target.lower() in e.get("description", "").lower()]
            if pattern_type:
                type_map = {"block": "patterns", "allow": "allow_patterns", "deny": "deny_patterns"}
                section = type_map.get(pattern_type.lower(), "")
                matched = [e for e in matched if e["_section"] == section]

            if len(matched) > 1:
                from .display import Output

                lines = [
                    Output()
                    .add("⚠ ", "warning")
                    .add("Multiple patterns match '")
                    .add(target, "bold")
                    .add("'. Use index or be more specific:")
                ]
                for i, e in enumerate(all_entries):
                    if e in matched:
                        type_label = e["_section"].replace("_patterns", "").upper()
                        lines.append(
                            Output()
                            .add(f"  [{i + 1}] ")
                            .add(f"{type_label}:", "bold")
                            .add(f" {e['description']}")
                        )
                return Output().extend_lines(lines).render(), 1

        if not matched:
            from .display import Output

            out = Output().add("⚠ ", "warning").add("No patterns matched '")
            out.add(target, "bold").add("'.\n")
            return out.render(), 1
    else:
        return _toggle_interactive(config, config_path, all_entries, enable, dry_run, revision)

    # Partition once: the same change set drives protection, preview and
    # application, so a dry run can never predict changes the real command
    # would refuse or skip.
    already = [e for e in matched if e.get("enabled", True) == new_state]
    to_change = [e for e in matched if e.get("enabled", True) != new_state]

    if not to_change:
        from .display import Output

        out = Output().add(f"Pattern(s) already {action}: ", "dim")
        for position, e in enumerate(already):
            if position:
                out.add(", ", "dim")
            out.add(f"[{get_index(e, all_entries)}] ", "dim")
            out.add(f'"{e["description"]}"', "bold")
        out.add("\n")
        return out.render(), 0

    # Check protected entries within the change set only: an already-disabled
    # protected entry must not block disabling other changeable group members.
    protected = [e for e in to_change if e.get("protected")]
    if protected and not enable:
        from .display import Output

        out = Output().add("✗ ", "error").add("Cannot disable protected patterns: ")
        for position, e in enumerate(protected):
            if position:
                out.add(", ")
            out.add(f'"{e["description"]}"', "bold")
        out.add(".\n")
        out.add("Edit the config file directly to modify protected patterns.\n")
        return out.render(), 1

    if dry_run:
        from .display import Output, pattern_entry

        lines = [
            Output().add(
                f"Would {('enable' if enable else 'disable')} the following patterns:",
                "bold",
            )
        ]
        for e in to_change:
            lines.append(
                pattern_entry(
                    get_index(e, all_entries),
                    e.get("enabled", True),
                    e.get("description", ""),
                    e.get("group", ""),
                )
            )
        if already:
            lines.append(Output().add(f"Already {action}: {len(already)} pattern(s)", "dim"))
        return Output().extend_lines(lines).render(), 0

    # Apply the toggle to exactly the previewed change set
    changed = []
    for entry in to_change:
        if enable:
            # Remove enabled key so it defaults to True (omitted from YAML output)
            entry.pop("enabled", None)
        else:
            entry["enabled"] = False
        changed.append(entry)

    _cleanup_sections(all_entries)
    try:
        save_config(config, config_path, expected_revision=revision)
    except OSError as exc:
        from .display import Output

        out = Output().add("✗ ", "error").add("Failed to save configuration: ")
        out.add(str(exc)).add("\n")
        return out.render(), 1

    from .display import Output

    lines = [Output().add(f"{action.capitalize()} {len(changed)} pattern(s):", "bold")]
    for e in changed:
        lines.append(Output().add(f"  [{get_index(e, all_entries)}] {e['description']}"))
    if already:
        lines.append(Output().add(f"Already {action}: {len(already)} pattern(s)", "dim"))
    lines.append(_config_update_reminder())
    return Output().extend_lines(lines).render(), 0


def _toggle_interactive(
    config: dict[str, Any],
    config_path: Path,
    all_entries: list[dict[str, Any]],
    enable: bool,
    dry_run: bool,
    revision: ConfigRevision,
) -> tuple[Rendered, int]:
    """Interactive enable/disable with numbered selection."""
    from rich.text import Text

    from .config import save_config
    from .display import _console

    _cprint = _console.print if _console is not None else lambda *a, **kw: None

    # In enable mode, only show disabled patterns (ones that need enabling).
    # In disable mode, only show enabled patterns (ones that need disabling).
    show_disabled = enable

    action = "enable" if enable else "disable"
    action_past = "enabled" if enable else "disabled"

    # Build filtered list (by section, only patterns in the target state)
    section_styles = {
        "patterns": "yellow",
        "allow_patterns": "green",
        "deny_patterns": "red",
    }
    section_labels = {
        "patterns": "BLOCK",
        # Allow patterns are retired (plan 034): the entries may still exist on disk
        # but are INERT. Say so here, exactly as `list` (INERT), the add menu
        # ("Allow (retired)") and `test` do -- otherwise a user can enable an
        # inert entry from this menu without being told nothing enforces it.
        "allow_patterns": "ALLOW (retired, inert)",
        "deny_patterns": "DENY",
    }

    # Build a visible-entries list (1-based displayed numbering)
    visible_entries: list[dict[str, Any]] = []
    _cprint()
    _cprint(f"Select pattern to {action}:")
    _cprint()

    for section_key in ("patterns", "allow_patterns", "deny_patterns"):
        entries = [e for e in all_entries if e["_section"] == section_key]
        # Filter: show disabled for enable, enabled for disable
        if show_disabled:
            entries = [e for e in entries if not e.get("enabled", True)]
        else:
            entries = [e for e in entries if e.get("enabled", True)]
        if not entries:
            continue
        colour = section_styles[section_key]
        label = section_labels[section_key]
        _cprint(f"[{colour} bold]\u25c6 {label}[/{colour} bold] patterns")
        for i, e in enumerate(entries):
            idx = get_index(e, all_entries)
            is_enabled = e.get("enabled", True)
            line = Text()
            line.append(f"  [{idx}] ")
            if is_enabled:
                line.append("\u2713 ", style="success")
            else:
                line.append("\u2717 ", style="error")
            line.append(e["description"])
            grp = e.get("group", "")
            if grp:
                line.append(f"  group: {grp}", style="dim")
            _cprint(line)
            visible_entries.append(e)
        _cprint()

    if not visible_entries:
        from .display import Output

        out = Output().add(f"All patterns are already {action_past}. Nothing to {action}.", "dim")
        out.add("\n")
        return out.render(), 0

    try:
        choice = input(f"Enter index to {action} (or 0 to cancel): ").strip()
    except (EOFError, KeyboardInterrupt):
        return ("\nCancelled.\n", 1)

    try:
        idx = int(choice)
    except ValueError:
        from .display import Output

        return Output().add(f"Invalid index: {choice}\n").render(), 1

    if idx == 0:
        return ("Cancelled.\n", 0)

    # Look up the entry in visible_entries by its global index
    entry = next((e for e in visible_entries if get_index(e, all_entries) == idx), None)
    if entry is None:
        from .display import Output

        return (
            Output().add(f"Invalid index: {idx}. Valid range: visible pattern indices.\n").render(),
            1,
        )

    # Check protected (only on disable)
    if not enable and entry.get("protected"):
        from .display import Output

        out = Output().add(f'Pattern [{idx}] "{entry["description"]}" is protected.\n')
        out.add("Edit the config file directly to modify protected patterns.\n")
        return out.render(), 1

    # Check if already in desired state
    already = entry.get("enabled", True) == enable
    if already:
        from .display import Output

        return Output().add(
            f'Pattern [{idx}] "{entry["description"]}" is already {action_past}.\n'
        ).render(), 0

    type_label = _section_label(entry["_section"])
    print(f'\nYou selected: [{idx}] "{entry["description"]}" ({type_label})')

    try:
        confirm = input(f"{action.capitalize()} this pattern? [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return ("\nCancelled.\n", 1)

    if confirm != "y":
        return ("Cancelled.\n", 0)

    if dry_run:
        from .display import Output

        out = Output().add(
            f"Would {('enable' if enable else 'disable')} {type_label} pattern [{idx}]: "
        )
        out.add(f'"{entry["description"]}"\n')
        out.add("Use without --dry-run to confirm.\n")
        return out.render(), 0

    # Apply the toggle
    if enable:
        # Remove enabled key so it defaults to True (omitted from YAML output)
        entry.pop("enabled", None)
    else:
        entry["enabled"] = False

    _cleanup_sections(all_entries)
    try:
        save_config(config, config_path, expected_revision=revision)
    except OSError as exc:
        from .display import Output

        out = Output().add("✗ ", "error").add("Failed to save configuration: ")
        out.add(str(exc)).add("\n")
        return out.render(), 1

    from .display import Output

    out = Output().add(f"\u2713 {action_past.capitalize()} {type_label} pattern [{idx}]: ")
    out.add(f'"{entry["description"]}"\n')
    out.extend(_config_update_reminder())
    return out.render(), 0


def cmd_validate(
    path: str | None = None,
    quiet: bool = False,
) -> tuple[Rendered, int]:
    """Validate config syntax and regexes.

    Strict validation for the CLI: every constituent source is inspected and
    any rejected entry or unreadable source makes the result invalid. Runtime
    loading stays tolerant (see :func:`config.inspect_config`).
    """
    from .config import inspect_config, resolve_config_path
    from .display import Output, check, cross, muted, path_info, success, warn_mark

    config_path = Path(path) if path else resolve_config_path()

    # A path that does not exist is a usage error (2), distinct from a config
    # that exists but is invalid (1).
    if not config_path.exists():
        if quiet:
            return ("", 2)
        out = Output().add("✗ ", "error").add("Config not found: ")
        out.add(str(config_path), "path").add("\n\n")
        out.add("Result: INVALID", "bold red").add(" — file not found\n")
        return out.render(), 2

    inspection = inspect_config(config_path)
    errors = [d for d in inspection.diagnostics if d.severity == "error"]
    warnings = [d for d in inspection.diagnostics if d.severity != "error"]
    exit_code = 0 if inspection.complete and not errors else 1

    if quiet:
        return ("", exit_code)

    if config_path.is_dir():
        yaml_files = sorted(config_path.glob("*.yaml"))
        path_display = f"{config_path} ({len(yaml_files)} files)"
    else:
        path_display = f"{config_path} (legacy single-file input)"

    # Source-level failures (unreadable/invalid YAML, absent file) are
    # reported separately from schema failures inside a readable source.
    source_error_codes = {
        "source-missing",
        "source-unreadable",
        "yaml-unavailable",
        "yaml-invalid",
        "root-not-mapping",
    }
    source_errors = [d for d in errors if d.code in source_error_codes]
    schema_errors = [d for d in errors if d.code not in source_error_codes]

    lines: list[Output] = [path_info("Config", path_display), Output()]
    if source_errors:
        lines.append(cross(f"YAML: {len(source_errors)} source problem(s)"))
    elif inspection.raw is None and not errors:
        lines.append(check("YAML syntax: valid (no configuration sources)"))
    elif inspection.raw is None:
        lines.append(cross("YAML syntax: invalid"))
    else:
        lines.append(check("YAML syntax: valid"))

    if schema_errors:
        lines.append(cross(f"Schema: {len(schema_errors)} rejected section/entry diagnostic(s)"))
    elif source_errors:
        # Neutral statement: a failing report must not carry a success claim.
        lines.append(muted("Schema: no rejected entries in loaded sources"))
    else:
        lines.append(check("Schema: valid"))

    validated = inspection.config
    block_count = len(validated.get("patterns", []))
    allow_count = len(validated.get("allow_patterns", []))
    deny_count = len(validated.get("deny_patterns", []))

    lines.append(Output())
    lines.append(muted(f"Survivors: {block_count} block, {allow_count} allow, {deny_count} deny"))

    for title, group, mark in (
        ("Errors", errors, cross),
        ("Warnings", warnings, warn_mark),
    ):
        if not group:
            continue
        lines.append(Output())
        lines.append(Output().add(f"{title}:"))
        for diagnostic in group:
            location = diagnostic.section or "config"
            if diagnostic.index is not None:
                location += f"[{diagnostic.index}]"
            line = mark(f"{location} {diagnostic.code}: ")
            line.add(diagnostic.message)
            lines.append(line)
            if diagnostic.source:
                lines.append(muted("    source: ").add(diagnostic.source))

    # Allow patterns are retired. Warn, but do NOT change the exit code: a
    # previously-valid config must not start failing CI or any gating script.
    if allow_count:
        lines.append(Output())
        lines.append(
            warn_mark("")
            .add(f"allow[{allow_count}]", "yellow")
            .add(
                " retired: allow patterns are no longer enforced. These entries "
                "are inert; remove them with "
                "`custom-dangerous-patterns remove --type allow <index>`."
            )
        )

    lines.append(Output())
    if exit_code == 0:
        lines.append(
            success("All regexes compile successfully ").add(
                f"(patterns: {block_count} block, {allow_count} allow, {deny_count} deny)",
                "dim",
            )
        )
        lines.append(Output())
        lines.append(Output().add("Result: VALID", "bold green").add(" — config is well-formed"))
    else:
        lines.append(
            Output()
            .add("Result: INVALID", "bold red")
            .add(" — fix the reported errors before restarting Hermes")
        )

    result = Output().extend_lines(lines)
    notice = _activation_notice(config_path, inspection.config)
    if notice is not None:
        result.extend(notice).add("\n")
    return result.render(), exit_code


def _config_content_files(config_path: Path) -> list[Path]:
    """Return the files whose content makes up the config (for mtime display).

    Mirrors the set read by ``config._load_raw_config_text``: a single file,
    or a directory's ``*.yaml`` files plus the combined-mode sibling ``.yaml``.
    """
    if config_path.is_file() or not config_path.is_dir():
        return [config_path]
    files = sorted(config_path.glob("*.yaml"))
    sibling = config_path.parent / (config_path.stem + ".yaml")
    if sibling.is_file():
        files.append(sibling)
    return files or [config_path]


def _source_revision(inspection: Any) -> str | None:
    """12-hex digest of the exact source contents captured by *inspection*.

    Distinguishes a comment-only edit (source changes, policy revision does
    not) from a rule edit (both change). ``None`` when any source was
    unreadable: a partial read has no stable identity to display.
    """
    digest = hashlib.sha256()
    if not inspection.revision and not inspection.complete:
        # Nothing was readable: an empty-input digest would look like a real
        # (empty) policy identity.
        return None
    for source, source_digest in inspection.revision:
        if source_digest is None:
            return None
        digest.update(f"{source.name}\0{source_digest}\n".encode())
    return digest.hexdigest()[:12]


def cmd_info(check: bool = False) -> tuple[str | Text, int]:
    """Show plugin configuration dashboard.

    ``check`` changes only the exit code, for scripts:

    - 0: at least one live activation record, all matching the disk policy,
      none unverified.
    - 1: any verified live process holds a different policy (stale wins over
      unknown).
    - 2: unknown -- no live record, or any unverified record (an unverified
      record is never evaluated for staleness: its revision cannot be
      attributed to a live process incarnation), no config, or a disk policy
      that could not be inspected completely.

    Human output is identical with or without it.
    """
    from .activation import (
        activation_exit_code,
        classify_activation_records,
        identities_for_config,
        short_revision,
    )
    from .config import (
        _load_hash_data,
        _load_raw_config_text,
        _resolve_hash_path,
        get_config_path_display,
        inspect_config,
        resolve_config_path,
    )
    from .display import Output, cross, muted, path_info, warn_mark
    from .display import check as check_mark

    config_path = resolve_config_path()

    lines: list[Output] = []

    if not config_path.exists():
        lines.append(cross("Config: not found"))
        lines.append(
            muted("  Run `hermes custom-dangerous-patterns init` to create a starter config.")
        )
        return Output().extend_lines(lines).render(), (2 if check else 0)

    path_display = get_config_path_display(config_path)
    lines.append(path_info("Config", path_display))

    # One inspection supplies every disk-derived line below and the activation
    # comparison, so no section can describe a different read than another.
    inspection = inspect_config(config_path)
    config = inspection.config

    disk: dict[str, Any] | None = None
    if inspection.complete:
        disk = identities_for_config(config)
        lines.append(muted(f"  Disk policy revision: {short_revision(disk['revision'])}"))
    else:
        error_count = sum(
            1 for diagnostic in inspection.diagnostics if diagnostic.severity == "error"
        )
        lines.append(
            warn_mark(
                f"Disk policy incomplete: {error_count} error(s); run "
                "`hermes custom-dangerous-patterns validate`."
            )
        )
        lines.append(muted("  Disk policy revision: unavailable"))
    source_revision = _source_revision(inspection)
    if source_revision is not None:
        lines.append(muted(f"  Disk source revision: {source_revision}"))

    # Integrity check. Works for single-file AND directory configs: the hash
    # is computed over the same raw text the runtime hashes
    # (config._load_raw_config_text), so the displayed status matches what was
    # actually checked at startup. Previously this was gated on
    # config_path.is_file(), which silently skipped the hash comparison for
    # directory configs -- the recommended default.
    hash_path = _resolve_hash_path(config_path)
    if hash_path.is_file():
        try:
            previous = _load_hash_data(hash_path)
            prev_hash = previous.get("config_hash")
            if prev_hash:
                raw_text = _load_raw_config_text(config_path)
                if raw_text:
                    current_hash = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
                    if current_hash == prev_hash:
                        lines.append(
                            check_mark(
                                "Integrity: hash matches the last recorded runtime "
                                "load (not current activation)"
                            )
                        )
                    else:
                        lines.append(
                            warn_mark(
                                "Integrity: hash changed since the last recorded "
                                "runtime load (not current activation)"
                            )
                        )
        except Exception:
            lines.append(muted("  Integrity: unknown"))

    # Last-changed time is shown exactly once, with or without an integrity
    # baseline: newest constituent file for a directory (content edits), the
    # file itself otherwise. Combined-mode sibling included so edits there are
    # reflected too.
    try:
        content_files = _config_content_files(config_path)
        mtime = max(os.path.getmtime(str(p)) for p in content_files)
        lines.append(
            muted(f"  Last changed: {datetime.fromtimestamp(mtime).strftime('%Y-%m-%d %H:%M:%S')}")
        )
    except OSError:
        lines.append(muted("  Last changed: unavailable"))

    lines.append(Output())
    lines.append(Output().add("◆ Pattern Counts", "subheading"))
    count_sections = [
        ("Block", "patterns"),
        ("Allow (retired)", "allow_patterns"),
        ("Deny", "deny_patterns"),
    ]
    for label, key in count_sections:
        entries = config.get(key, [])
        active = sum(1 for e in entries if e.get("enabled", True))
        disabled = len(entries) - active
        count_line = Output().add(f"  {label:<18}: ", "bold").add(f"{len(entries):>3}")
        if active and disabled:
            count_line.add(f" ({active} enabled, {disabled} disabled)", "dim")
        elif active:
            count_line.add(f" ({active} enabled)", "dim")
        elif entries:
            count_line.add(f" ({disabled} disabled)", "dim")
        lines.append(count_line)

    # Protected patterns
    protected_entries = []
    for section in ("patterns", "allow_patterns", "deny_patterns"):
        for entry in config.get(section, []):
            if entry.get("protected"):
                protected_entries.append(entry)

    if protected_entries:
        lines.append(Output())
        lines.append(Output().add("◆ Protected Patterns", "subheading"))
        active_protected = len([e for e in protected_entries if e.get("enabled", True)])
        lines.append(
            Output()
            .add(f"  {len(protected_entries)} registered", "bold")
            .add(", ")
            .add(f"{active_protected} enabled", "dim")
        )
        for entry in protected_entries:
            if entry.get("enabled", True):
                lines.append(check_mark(f"  {entry['description']}"))
            else:
                lines.append(cross(f"  {entry['description']}"))

    # Groups
    groups: dict[str, dict[str, int]] = {}
    for section in ("patterns", "allow_patterns", "deny_patterns"):
        for entry in config.get(section, []):
            grp = entry.get("group", "")
            if grp:
                if grp not in groups:
                    groups[grp] = {"total": 0, "active": 0}
                groups[grp]["total"] += 1
                if entry.get("enabled", True):
                    groups[grp]["active"] += 1

    if groups:
        lines.append(Output())
        lines.append(Output().add("◆ Groups", "subheading"))
        for grp in sorted(groups):
            stats = groups[grp]
            extra = ""
            if stats["active"] == 0:
                extra = ", all disabled"
            lines.append(
                Output()
                .add(f"  {grp:<18}: ", "bold")
                .add(f"{stats['total']:>2} patterns ")
                .add(f"({stats['active']} enabled{extra})", "dim")
            )

    # Activation freshness. The disk policy is identified through the same
    # helper the runtime uses, then compared with every live self-reported
    # record. A record proves what was LOADED, never what is enforced, and a
    # process that never loaded the plugin has no record at all. An incomplete
    # disk policy cannot be compared at all: a partial or empty-on-error read
    # would manufacture stale/missing/extra claims.

    lines.append(Output())
    lines.append(Output().add("◆ Activation", "subheading"))
    if disk is None:
        lines.append(Output().add("  ? ", "muted").add("Activation: unknown", "warning"))
        lines.append(muted("    disk policy is incomplete; cannot compare"))
        return Output().extend_lines(lines).render(), (2 if check else 0)

    classified = classify_activation_records(config_path, disk)
    activation_exit = activation_exit_code(classified)

    if not classified:
        lines.append(Output().add("  ? ", "muted").add("Activation: unknown", "warning"))
        lines.append(muted("    No live process has recorded loading this policy."))
    else:
        order = {"current": 0, "stale": 1, "unverified": 2}
        for record in sorted(classified, key=lambda r: (order[r["state"]], r["pid"])):
            clock = _started_clock(record.get("started_at"))
            if record["state"] == "current":
                line = Output().add("  ✓ ", "success")
                line.add(f"pid {record['pid']} ({record['profile']})")
                if clock:
                    line.add(f"  started {clock}", "muted")
                line.add(f"  loaded {record['revision']}", "muted")
                lines.append(line)
            elif record["state"] == "stale":
                line = Output().add("  ! ", "warning")
                line.add(f"pid {record['pid']} ({record['profile']})")
                if clock:
                    line.add(f"  started {clock}", "muted")
                line.add(f"  loaded {record['revision']}", "muted")
                lines.append(line)
                if record["missing"] is None or record["extra"] is None:
                    lines.append(
                        Output().add(
                            "      rule-level difference unavailable for this compact "
                            "record; restart to refresh it",
                            "muted",
                        )
                    )
                else:
                    if record["missing"]:
                        lines.append(
                            Output().add(
                                f"      does not enforce {record['missing']} "
                                "rule(s) present on disk",
                                "warning",
                            )
                        )
                    if record["extra"]:
                        lines.append(
                            Output().add(
                                f"      still enforces {record['extra']} rule(s) removed from disk",
                                "muted",
                            )
                        )
                    if not record["missing"] and not record["extra"]:
                        lines.append(
                            Output().add(
                                "      same rule set as disk; block-rule order or an "
                                "older revision format can explain the mismatch",
                                "warning",
                            )
                        )
                lines.append(muted("      Restart the gateway and any active CLI/TUI sessions."))
            else:
                line = Output().add("  ? ", "muted")
                line.add(f"pid {record['pid']} ({record['profile']})")
                line.add("  liveness unverified", "muted")
                line.add(f"  loaded {record['revision']}", "muted")
                lines.append(line)
        lines.append(
            muted(
                "  ? other processes: unknown (a process that never loaded "
                "this policy has no record)"
            )
        )

    return Output().extend_lines(lines).render(), (activation_exit if check else 0)


def _started_clock(started_at: str | None) -> str | None:
    """Local ``HH:MM`` for a stored UTC start time, or None when unparseable.

    Records store UTC; the operator compares this with local process listings,
    so it is converted to the machine's timezone. An unparseable value is
    dropped rather than echoed: it comes from a record file and would
    otherwise carry arbitrary text into the terminal.
    """
    if not started_at:
        return None
    try:
        parsed = datetime.strptime(started_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None
    return parsed.astimezone().strftime("%H:%M")


def cmd_logs(
    level: str | None = None,
    limit: int = 100,
    since: str | None = None,
    follow: bool = False,
) -> tuple[Rendered, Rendered, int]:
    """Show plugin-specific log entries from the Hermes log and match log.

    Reads from both Hermes's standard Python log (filtered for
    ``custom-dangerous-patterns:`` entries) **and** the dedicated
    match log at ``~/.hermes/logs/custom-dangerous-patterns.log``
    (JSONL format). Entries are merged and sorted earliest-to-latest.
    """
    from .display import Output
    from .logs import (
        _parse_since,
        extract_logs,
        follow_logs,
        format_log_entries,
        get_default_log_path,
    )

    log_path = get_default_log_path()

    if not log_path.is_dir():
        out = Output().add("✗ ", "error").add("Hermes log directory not found at ")
        out.add(str(log_path), "path").add("\n")
        out.add("Logs are only available when Hermes has been run at least once.\n")
        return out.render(), "", 1

    # Validate before touching the readers: both raise ValueError by contract,
    # and a CLI must report a usage error rather than a traceback.
    if limit < 0:
        return Output().add("✗ ", "error").add("--limit must be zero or greater.\n").render(), "", 1
    if since:
        try:
            _parse_since(since)
        except ValueError:
            out = Output().add("✗ ", "error").add(f"Invalid --since date '{since}' ")
            out.add("(expected YYYY-MM-DD).\n")
            return out.render(), "", 1

    # Check for any *.log files or the match log
    log_files = sorted(log_path.glob("*.log"))
    match_log = log_path / "custom-dangerous-patterns.log"
    has_match_log = match_log.is_file()
    if not log_files and not has_match_log:
        out = Output().add("✗ ", "error").add("No *.log files found in ")
        out.add(str(log_path), "path").add("\n")
        out.add("Logs are only available when Hermes has been run at least once.\n")
        return out.render(), "", 1

    if follow:
        # --limit controls the batch view only; follow streams indefinitely.
        follow_logs(log_path, level=level, since=since)
        return ("", "", 0)

    entries = extract_logs(log_path=log_path, level=level, limit=limit, since=since)
    lines = format_log_entries(entries, level=level)
    # Add a note about which files were scanned, as literal fragments: log
    # file names are user data and may contain bracketed text.
    source_parts = []
    if log_files:
        file_list = ", ".join(f.name for f in log_files)
        source_parts.append(f"{len(log_files)} log file(s) ({file_list})")
    if has_match_log:
        source_parts.append(f"match log ({match_log.name})")
    footer_out = Output()
    if source_parts:
        footer_out.add(f"Sources: {'; '.join(source_parts)}", "muted")
    from .config import resolve_config_path

    notice = _activation_notice(resolve_config_path())
    if notice is not None:
        if source_parts:
            footer_out.add("\n")
        footer_out.extend(notice)
    footer: str | Text = footer_out.render() if source_parts or notice is not None else ""
    # Return Text lines and footer separately
    from rich.text import Text as _Text

    combined = _Text("\n").join(lines) if lines else _Text()
    return (combined, footer, 0)


def cmd_add(
    pattern_type: str | None = None,
    pattern: str | None = None,
    description: str | None = None,
    group: str | None = None,
    examples: list[str] | None = None,
    enabled_flag: bool | None = None,
    protected: bool = False,
    dry_run: bool = False,
    glob_str: str | None = None,
    target_file: str | None = None,
    force: bool = False,
) -> tuple[Rendered, int]:
    """Add a custom pattern via interactive prompts or CLI flags.

    With no arguments, launches interactive entry automatically.
    Use --target FILENAME to write to a specific YAML file in the config
    directory (requires directory mode; file extension must be .yaml).

    Allow patterns are refused outright (``_refuse_allow_add``): they were
    retired because no supported Hermes surface can exempt a command from the
    approval gate, so a new allow entry would be dead weight in the user's
    config. Retired entries still load so ``list``/``remove``/``enable`` can
    report and delete them.

    ``force`` overrides the protected-rule guard: without it, an add that would
    drop ``protected: true`` or disable an effectively protected rule is
    refused before any write.
    """
    from .config import load_config_for_write, resolve_config_path
    from .patterns import EXPECTED_REGEX_ERRORS, glob_to_regex

    config_path = resolve_config_path()

    # Validate --target early
    if target_file is not None:
        if not config_path.is_dir():
            return (
                "[error]✗[/error] --target requires directory mode. "
                "Run `hermes custom-dangerous-patterns init` first.\n",
                1,
            )
        if not target_file.endswith(".yaml"):
            return (
                "[error]✗[/error] --target file must have a .yaml extension.\n",
                1,
            )
        if "/" in target_file:
            return (
                "[error]✗[/error] --target must be a filename, not a path.\n",
                1,
            )

    config, revision = load_config_for_write()

    # Go interactive when no type, pattern/glob, or description provided
    if not pattern_type and not pattern and not description and not glob_str and not target_file:
        return _add_interactive(config, config_path, dry_run, target_file, revision)

    # Handle --glob (mutually exclusive with --pattern)
    if glob_str and pattern:
        return (
            "[error]✗[/error] Error: Cannot specify both --glob and --pattern.\n"
            "Use one or the other.\n",
            1,
        )
    if glob_str:
        if not glob_str.strip():
            return (
                "[error]✗[/error] Error: --glob cannot be empty or whitespace-only.\n",
                1,
            )
        try:
            pattern = glob_to_regex(glob_str)
        except EXPECTED_REGEX_ERRORS as exc:
            from .display import Output

            out = Output().add("✗ ", "error")
            out.add("Error: --glob could not be converted to a regex: ")
            out.add(f"{exc}\nPattern not added.\n")
            return out.render(), 1
        if not pattern:
            return (
                "[error]✗[/error] Error: --glob produced an empty regex. "
                "Check that the glob contains non-whitespace characters.\n",
                1,
            )

    # Non-interactive mode: require --type, --pattern, --description
    if not pattern_type or not pattern or not description:
        return (
            "[error]✗[/error] Error: --type, --pattern, and --description are required "
            "in non-interactive mode.\n",
            1,
        )

    return _add_noninteractive(
        config,
        config_path,
        pattern_type,
        pattern,
        description,
        group or "",
        examples or [],
        enabled_flag if enabled_flag is not None else True,
        protected,
        dry_run,
        glob_str if glob_str else None,
        target_file,
        revision,
        force,
    )


def _add_interactive(
    config: dict[str, Any],
    config_path: Path,
    dry_run: bool,
    target_file: str | None = None,
    revision: ConfigRevision | None = None,
) -> tuple[Rendered, int]:
    """Guided interactive pattern entry with glob-to-regex support.

    Flow:
      1. Pattern type (block/deny — "allow" was retired, see _refuse_allow_add)
      2. Glob entry → auto-generate regex → confirm/edit
      3. Optional example testing with validation loop
      4. Description, group, enabled, protected
    """
    from .patterns import EXPECTED_REGEX_ERRORS, glob_to_regex

    print()
    print("Pattern type:")
    print("  [1] block  — triggers approval prompt (once/session/always/deny)")
    print("  [2] deny   — command blocked immediately, no prompt")
    print("  (allow is retired: no supported Hermes surface can exempt a command)")

    try:
        choice = input("Choose type [1]: ").strip() or "1"
    except (EOFError, KeyboardInterrupt):
        return ("\nCancelled.\n", 1)

    # "3" is accepted as an alias for deny so scripts and muscle memory that
    # learned the old 1/2/3 menu keep working now that allow is gone.
    type_map = {"1": "block", "2": "deny", "3": "deny"}
    pattern_type = type_map.get(choice)
    if not pattern_type:
        from .display import Output

        return Output().add(f"Invalid choice: {choice}. Use 1 or 2.\n").render(), 1

    # --- Glob entry ---
    try:
        glob_input = input("Enter a glob-style pattern (or press Enter for raw regex): ").strip()
    except (EOFError, KeyboardInterrupt):
        return ("\nCancelled.\n", 1)

    glob_str = ""
    if glob_input:
        glob_str = glob_input
        try:
            pattern = glob_to_regex(glob_input)
        except EXPECTED_REGEX_ERRORS as exc:
            from .display import Output

            return Output().add(
                f"Error: could not convert glob to a regex: {exc}\nPattern not added.\n"
            ).render(), 1
        print(f"\nGenerated regex: {pattern}")

        try:
            confirm = input("Accept generated regex? [Y/n/edit]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return ("\nCancelled.\n", 1)

        if confirm == "n":
            try:
                glob_input = input(
                    "Enter a glob-style pattern (or press Enter for raw regex): "
                ).strip()
                if not glob_input:
                    glob_str = ""  # Fall through to raw regex
                else:
                    glob_str = glob_input
                    try:
                        pattern = glob_to_regex(glob_input)
                    except EXPECTED_REGEX_ERRORS as exc:
                        from .display import Output

                        return Output().add(
                            f"Error: could not convert glob to a regex: {exc}\nPattern not added.\n"
                        ).render(), 1
                    print(f"Generated regex: {pattern}")
                    confirm2 = input("Accept generated regex? [Y/n/edit]: ").strip().lower()
                    if confirm2 == "n":
                        glob_str = ""  # Fall through to raw regex
                    elif confirm2 in ("edit", "e"):
                        glob_str = ""
            except (EOFError, KeyboardInterrupt):
                return ("\nCancelled.\n", 1)
        elif confirm in ("edit", "e"):
            glob_str = ""  # Fall through to raw regex below
    if not glob_str:
        try:
            pattern = input("Enter regex pattern: ").strip()
            if not pattern:
                return ("Pattern cannot be empty.\n", 1)
        except (EOFError, KeyboardInterrupt):
            return ("\nCancelled.\n", 1)

    # --- Example testing ---
    example: str = ""
    try:
        ex_input = input("\nEnter an example command to test (press Enter to skip): ").strip()
    except (EOFError, KeyboardInterrupt):
        return ("\nCancelled.\n", 1)

    if ex_input:
        example = ex_input
        print("\nTesting example against generated regex...")
        try:
            compiled = re.compile(pattern, re.IGNORECASE | re.DOTALL)
        except EXPECTED_REGEX_ERRORS as exc:
            from .display import Output

            return Output().add(f"Error: generated regex is invalid: {exc}\n").render(), 1

        if compiled.search(example):
            print(f"  \u2713 {example}")
        else:
            print(f"  \u2717 {example}  (does not match)")
            try:
                fix = input("Edit glob to fix? [y/N]: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                return ("\nCancelled.\n", 1)

            if fix == "y":
                try:
                    glob_input = input("Enter glob pattern: ").strip()
                    if glob_input:
                        glob_str = glob_input
                        try:
                            pattern = glob_to_regex(glob_input)
                        except EXPECTED_REGEX_ERRORS as exc:
                            from .display import Output

                            return Output().add(
                                f"Error: could not convert glob to a regex: {exc}\n"
                                "Pattern not added.\n"
                            ).render(), 1
                        print(f"Generated regex: {pattern}")
                        try:
                            compiled = re.compile(pattern, re.IGNORECASE | re.DOTALL)
                        except EXPECTED_REGEX_ERRORS as compile_exc:
                            print(f"  Error: generated regex is invalid: {compile_exc}")
                        else:
                            print("Re-testing...")
                            if compiled.search(example):
                                print(f"  \u2713 {example}")
                            else:
                                print(f"  \u2717 {example}")
                    else:
                        return ("Pattern cannot be empty.\n", 1)
                except (EOFError, KeyboardInterrupt):
                    return ("\nCancelled.\n", 1)

    # --- Description (glob is offered as default) ---
    while True:
        try:
            if glob_str:
                prompt = f"\nEnter description [{glob_str}]: "
            else:
                prompt = "\nEnter description: "
            description = input(prompt).strip()
            if not description and glob_str:
                description = glob_str
                break
            elif not description:
                print("Description cannot be empty.")
                continue
            break
        except (EOFError, KeyboardInterrupt):
            return ("\nCancelled.\n", 1)

    try:
        group = input("Group (optional, press Enter to skip): ").strip()
    except (EOFError, KeyboardInterrupt):
        return ("\nCancelled.\n", 1)

    try:
        enabled = input("Enabled? [Y/n]: ").strip().lower()
        enabled_flag = enabled != "n"
    except (EOFError, KeyboardInterrupt):
        return ("\nCancelled.\n", 1)

    try:
        prot = input("Protected? [y/N]: ").strip().lower()
        protected = prot == "y"
    except (EOFError, KeyboardInterrupt):
        return ("\nCancelled.\n", 1)

    return _add_noninteractive(
        config,
        config_path,
        pattern_type,
        pattern,
        description,
        group,
        [example] if example else [],
        enabled_flag,
        protected,
        dry_run,
        glob_str if glob_str else None,
        target_file,
        revision,
    )


def _refuse_allow_add() -> tuple[Rendered, int]:
    """Refuse ``add --type allow``: the pattern type no longer exists.

    Allow patterns were retired because no supported Hermes surface can exempt a
    command from the approval gate. Writing one to YAML would produce a dead
    entry that looks like a security exemption in the user's config but is never
    enforced -- so this refuses loudly and points at the real alternative rather
    than silently accepting it.
    """
    return (
        "[error]✗[/error] Refusing to add an allow pattern: allow patterns were "
        "removed in 0.5.0 because no supported Hermes surface can exempt a "
        "command from the approval gate.\n"
        "For a command that should not prompt, use Hermes's own "
        "`command_allowlist` in config.yaml (exact command text, or a shell "
        "glob such as `vultr account info*`).\n"
        "Nothing was written.\n",
        1,
    )


def _comparable_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Normalize an entry's known fields the way config validation does.

    The add path builds an entry from raw CLI text, while a reloaded entry has
    been stripped and validated. Comparing them without this step would report
    a perfectly effective addition as shadowed just because the user padded a
    description or group name.
    """
    from .config import _normalized_for_compare

    normalized = dict(entry)
    for field in ("pattern", "description", "group"):
        value = normalized.get(field)
        if isinstance(value, str):
            normalized[field] = value.strip()
    return _normalized_for_compare(normalized)


def _locate_effective_add(
    config_path: Path,
    section_key: str,
    entry: dict[str, Any],
    prior_entries: list[dict[str, Any]],
) -> tuple[int | None, str]:
    """Reload after an add and locate the added entry's effective global index.

    Returns ``(index, reason)``. ``index`` is None when the write cannot be
    tied to exactly one effective entry; ``reason`` then explains why:
    ``"shadowed"`` when a later config source overrides the requested state,
    or ``"review"`` when the reloaded count, order or fields disagree with the
    requested addition (never guess the first duplicate in that case).
    """
    from .config import _pattern_key, load_config

    reloaded = load_config(force=True, integrity_check=False)
    ordered = _ordered_entries(reloaded)
    requested = _comparable_entry(entry)

    if config_path.is_dir():
        # Directory mode deduplicates by effective-regex identity, keeping the
        # last source's fields at the first occurrence's position: the single
        # surviving entry IS the winner for that identity.
        identity = _pattern_key(entry)
        winners = [
            candidate
            for candidate in reloaded.get(section_key) or []
            if identity and _pattern_key(candidate) == identity
        ]
        if len(winners) != 1:
            return None, "review"
        winner = winners[0]
        if _comparable_entry(winner) != requested:
            return None, "shadowed"
        index = next(
            (idx for _section, idx, candidate in ordered if candidate is winner),
            None,
        )
        return (index, "effective") if index is not None else (None, "review")

    # Single-file mode keeps duplicates: every prior occurrence must survive
    # in order, and the addition is the one appended at the captured offset.
    section_entries = reloaded.get(section_key) or []
    if len(section_entries) != len(prior_entries) + 1:
        return None, "review"
    for position, previous in enumerate(prior_entries):
        if _comparable_entry(section_entries[position]) != _comparable_entry(previous):
            return None, "review"
    added = section_entries[len(prior_entries)]
    if _comparable_entry(added) != requested:
        return None, "review"
    index = next(
        (idx for _section, idx, candidate in ordered if candidate is added),
        None,
    )
    return (index, "effective") if index is not None else (None, "review")


def _protected_add_conflict(
    config: dict[str, Any],
    config_path: Path,
    section_key: str,
    entry: dict[str, Any],
    target_file: str | None,
) -> str | None:
    """Describe how an add would weaken an effective protected rule.

    Returns a short reason when the entry about to be written would become the
    effective winner and lose ``protected: true`` or become disabled while the
    current winner was protected and enabled. Returns None when nothing
    protected is at risk, when the change preserves protection and activation,
    or when the target is shadowed by a later source (the effective state does
    not change).

    Identity and source order come from config's own helpers, so this answer
    cannot drift from what ``load_config`` resolves.
    """
    from .config import (
        _config_source_files,
        _entry_identity,
        _load_single_yaml,
        _order_config_sources,
        _pattern_key,
    )

    # The directory is the only writable model (plan 060). A legacy single file
    # is a read-only fallback; let its write-path refusal speak for itself.
    if not config_path.is_dir():
        return None

    identity = _pattern_key(entry)
    if not identity:
        return None
    current = next(
        (
            candidate
            for candidate in config.get(section_key) or []
            if _pattern_key(candidate) == identity
        ),
        None,
    )
    if current is None:
        return None
    if not (current.get("protected") and current.get("enabled", True)):
        return None
    if entry.get("protected") and entry.get("enabled", True):
        return None

    if target_file is None:
        # The delta goes to 99-custom.yaml, enumerated last: it wins.
        wins = True
    else:
        target = config_path / target_file
        try:
            sources = _config_source_files(config_path)
        except OSError:
            # The real order cannot be established. Refuse conservatively:
            # assuming the new rule is shadowed could weaken the protected one.
            description = current.get("description", "")
            if not entry.get("enabled", True):
                return f'would disable protected rule "{description}"'
            return f'would drop protected: true from "{description}"'

        # Place the real sources and the proposed target in ONE order, so the
        # target and the last matching source share one coordinate system.
        # The target is never created to predict its position.
        ordered = _order_config_sources(config_path, [*sources, target])
        target_exists = target in sources
        target_position = ordered.index(target)

        last_position = -1
        unknown_source = False
        for position, source in enumerate(ordered):
            if source == target and not target_exists:
                # Hypothetical file: it holds no rule yet.
                continue
            raw = _load_single_yaml(source)
            if raw is None:
                # Unreadable or malformed: it may hold the rule, so its
                # position can neither be ruled out nor trusted. Refuse
                # conservatively instead of assuming the target is shadowed.
                unknown_source = True
                continue
            section = raw.get(section_key)
            if not isinstance(section, list):
                continue
            if any(
                isinstance(item, dict) and _entry_identity(item) == identity for item in section
            ):
                last_position = position
        # Appending in the winning file wins ties: the new entry is last there.
        wins = unknown_source or target_position >= last_position

    if not wins:
        return None
    description = current.get("description", "")
    if not entry.get("enabled", True):
        return f'would disable protected rule "{description}"'
    return f'would drop protected: true from "{description}"'


def _add_noninteractive(
    config: dict[str, Any],
    config_path: Path,
    pattern_type: str,
    pattern: str,
    description: str,
    group: str,
    examples: list[str],
    enabled_flag: bool,
    protected: bool,
    dry_run: bool,
    glob_str: str | None = None,
    target_file: str | None = None,
    revision: ConfigRevision | None = None,
    force: bool = False,
) -> tuple[Rendered, int]:
    """Add a pattern via CLI flags."""
    from .config import _normalize_pattern, append_to_yaml_file, save_config

    # Validate and normalize exactly as the loader will: the stored text must
    # be the text that was proven to compile.
    normalized_pattern, pattern_error = _normalize_pattern(pattern)
    if normalized_pattern is None:
        from .display import Output

        out = Output().add("✗ ", "error").add("Error: invalid regex '")
        out.add(pattern, "bold").add("': ").add(str(pattern_error)).add("\n")
        out.add("Pattern not added.\n")
        return out.render(), 1
    pattern = normalized_pattern

    # Allow patterns are retired outright — see _refuse_allow_add.
    if pattern_type == "allow":
        return _refuse_allow_add()

    section_key = {
        "block": "patterns",
        "allow": "allow_patterns",
        "deny": "deny_patterns",
    }.get(pattern_type, "patterns")

    entry = {
        "pattern": pattern,
        "description": description,
        "enabled": enabled_flag,
        "group": group,
        "protected": protected,
    }
    if examples:
        entry["examples"] = examples
    if glob_str:
        entry["glob"] = glob_str

    # Resolve target file path for display in dry-run / success output
    target_path = (config_path / target_file) if target_file else None

    # Protected-rule guard (plan 057/061): evaluate before any write, including
    # dry run, so the preview can never promise a write the real command
    # refuses. --force is the only override.
    conflict = _protected_add_conflict(config, config_path, section_key, entry, target_file)
    if conflict and not force:
        from .display import Output

        out = Output().add("✗ ", "error")
        out.add("Refusing to add ")
        out.add(f"{_section_label(section_key).lower()} pattern ", "bold")
        out.add(f'"{description}": {conflict}.\n')
        out.add("Use the flag form with ")
        out.add("--force", "bold")
        out.add(" to override, or edit the config file directly.\n")
        return out.render(), 1

    if dry_run:
        from .display import Output

        lines = [Output().add("Would add pattern:", "bold")]
        lines.append(Output().add("  Type: ", "bold").add(pattern_type))
        lines.append(Output().add("  Description: ", "bold").add(description))
        lines.append(Output().add("  Pattern: ", "bold").add(pattern))
        if target_file:
            lines.append(Output().add("  Target file: ", "bold").add(target_file))
        if glob_str:
            lines.append(Output().add("  Glob: ", "bold").add(glob_str))
        lines.append(Output().add("  Group: ", "bold").add(group or "(none)"))
        lines.append(Output().add("  Enabled: ", "bold").add(str(enabled_flag)))
        lines.append(Output().add("  Protected: ", "bold").add(str(protected)))
        if conflict and force:
            lines.append(
                Output()
                .add("⚠ ", "warning")
                .add("Overriding protected-rule guard: ", "bold")
                .add(conflict)
            )
        return Output().extend_lines(lines).render(), 0

    if target_file:
        # Write directly to the target file (skip save_config delta).
        # Clean the entry first for proper YAML field order.
        from .config import _clean_for_serialization

        prior_entries = list(config.get(section_key) or [])
        clean_entry = _clean_for_serialization([entry])[0]
        try:
            append_to_yaml_file(clean_entry, target_path, section_key, expected_revision=revision)
        except OSError as exc:
            from .display import Output

            out = Output().add("✗ ", "error").add("Failed to write ")
            out.add(str(target_path), "path").add(": ").add(str(exc)).add("\n")
            return out.render(), 1
    else:
        # Normal path: add to merged config and let save_config handle delta
        prior_entries = list(config.get(section_key) or [])
        config.setdefault(section_key, []).append(entry)
        try:
            save_config(config, config_path, expected_revision=revision)
        except OSError as exc:
            from .display import Output

            out = Output().add("✗ ", "error").add("Failed to save configuration: ")
            out.add(str(exc)).add("\n")
            return out.render(), 1

    from .display import Output

    index, index_state = _locate_effective_add(config_path, section_key, entry, prior_entries)
    if index_state == "effective" and index is not None:
        index_line = Output().add(f"  Index: [{index}]\n")
    elif index_state == "shadowed":
        index_line = Output().add("  Index: unavailable\n")
        index_line.add(
            "  The entry was written, but a later config source shadows it: "
            "the requested state is not active.\n",
            "warning",
        )
    else:
        index_line = Output().add("  Index: unavailable\n")
        index_line.add(
            "  The reloaded configuration did not match the requested "
            "entry; run `list` to review it.\n",
            "warning",
        )

    out = Output()
    if target_file:
        out.add("  ").add(f"File: {target_file}", "dim").add("\n")
    out.add("✓ ", "success").add(f"Added {pattern_type} pattern: ")
    out.add(f'"{description}"', "bold").add("\n")
    if conflict and force:
        out.add("⚠ ", "warning")
        out.add("Overriding protected-rule guard: ", "bold")
        out.add(conflict).add("\n")
    out.extend(index_line)
    out.extend(_config_update_reminder())
    return out.render(), 0


def cmd_remove(
    target: str | None = None,
    pattern_type: str | None = None,
    dry_run: bool = False,
    force: bool = False,
) -> tuple[Rendered, int]:
    """Remove a pattern interactively or by index/description.

    With no target, launches interactive selection automatically.
    With --force, bypasses the confirmation prompt in non-interactive mode.
    """
    from .config import load_config_for_write, resolve_config_path

    config_path = resolve_config_path()
    if not config_path.exists():
        from .display import Output

        out = Output()
        out.add("✗ ", "error").add("No config found at ").add(str(config_path), "path")
        out.add("\n\n")
        out.add("Run `hermes custom-dangerous-patterns init` to create a starter config.\n")
        return out.render(), 1

    config, revision = load_config_for_write()

    # Build flat index (add _section to originals for mutation tracking)
    all_entries: list[dict[str, Any]] = []
    for section_key, _index, entry in _ordered_entries(config):
        entry["_section"] = section_key
        all_entries.append(entry)

    if not all_entries:
        return ("[error]✗[/error] No patterns to remove. Config is empty.\n", 1)

    # Go interactive when no target specified
    if target is None:
        return _remove_interactive(config, config_path, all_entries, dry_run, revision)

    return _remove_by_target(
        config, config_path, all_entries, target, pattern_type, dry_run, force, revision
    )


def _remove_interactive(
    config: dict[str, Any],
    config_path: Path,
    all_entries: list[dict[str, Any]],
    dry_run: bool,
    revision: ConfigRevision,
) -> tuple[Rendered, int]:
    """Interactive pattern removal with numbered selection."""
    from rich.text import Text

    from .config import save_config
    from .display import _console

    _cprint = _console.print if _console is not None else lambda *a, **kw: None

    _cprint()
    _cprint("Select pattern to remove:")
    _cprint()

    section_styles = {
        "patterns": "yellow",
        "allow_patterns": "green",
        "deny_patterns": "red",
    }
    section_labels = {
        "patterns": "BLOCK",
        # Same retired marker as _toggle_interactive: removing an inert entry is
        # still useful, but the menu must not imply allow patterns do anything.
        "allow_patterns": "ALLOW (retired, inert)",
        "deny_patterns": "DENY",
    }

    for section_key in ("patterns", "allow_patterns", "deny_patterns"):
        entries = [e for e in all_entries if e["_section"] == section_key]
        if not entries:
            continue
        colour = section_styles[section_key]
        label = section_labels[section_key]
        _cprint(f"[{colour} bold]\u25c6 {label}[/{colour} bold] patterns")
        for e in entries:
            idx = get_index(e, all_entries)
            is_enabled = e.get("enabled", True)
            is_protected = e.get("protected", False)
            line = Text()
            line.append(f"  [{idx}] ")
            if is_enabled:
                line.append("\u2713 ", style="success")
            else:
                line.append("\u2717 ", style="error")
            line.append(e["description"])
            if is_protected:
                line.append(" \U0001f512", style="bold yellow")
            if e.get("_section") == "allow_patterns":
                line.append(" (retired — not enforced)", style="dim yellow")
            grp = e.get("group", "")
            if grp:
                line.append(f"  group: {grp}", style="dim")
            _cprint(line)
        _cprint()

    try:
        choice = input("Enter index to remove (or 0 to cancel): ").strip()
    except (EOFError, KeyboardInterrupt):
        return ("\nCancelled.\n", 1)

    try:
        idx = int(choice)
    except ValueError:
        from .display import Output

        return Output().add(f"Invalid index: {choice}\n").render(), 1

    if idx == 0:
        return ("Cancelled.\n", 0)

    if idx < 1 or idx > len(all_entries):
        return (f"Invalid index: {idx}. Valid range: 1-{len(all_entries)}\n", 1)

    entry = all_entries[idx - 1]

    # Check protected
    if entry.get("protected"):
        from .display import Output

        out = Output().add(f'Pattern [{idx}] "{entry["description"]}" is protected.\n')
        out.add("Edit the config file directly to remove protected patterns.\n")
        return out.render(), 1

    type_label = _section_label(entry["_section"])
    print(f'\nYou selected: [{idx}] "{entry["description"]}" ({type_label})')

    try:
        confirm = input("Remove this pattern? This cannot be undone. [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return ("\nCancelled.\n", 1)

    if confirm != "y":
        return ("Cancelled.\n", 0)

    if dry_run:
        from .display import Output

        out = Output().add(f"Would remove {type_label} pattern [{idx}]: ")
        out.add(f'"{entry["description"]}"\n')
        out.add("Use without --dry-run to confirm.\n")
        return out.render(), 0

    try:
        # Remove from config (by index — entry is the original with _section)
        section = config.get(entry["_section"], [])
        section.pop(section.index(entry))
        _cleanup_sections(all_entries)
        save_config(config, config_path, expected_revision=revision)
    except OSError as exc:
        from .display import Output

        out = Output().add("✗ ", "error").add("Failed to remove pattern: ")
        out.add(str(exc)).add("\n")
        return out.render(), 1

    from .display import Output

    out = Output().add(f"✓ Removed {type_label} pattern [{idx}]: ")
    out.add(f'"{entry["description"]}"\n')
    out.add("The pattern is permanently deleted.\n")
    out.extend(_config_update_reminder())
    return out.render(), 0


def _remove_by_target(
    config: dict[str, Any],
    config_path: Path,
    all_entries: list[dict[str, Any]],
    target: str,
    pattern_type: str | None,
    dry_run: bool,
    force: bool = False,
    revision: ConfigRevision | None = None,
) -> tuple[Rendered, int]:
    """Non-interactive pattern removal by index or description match.

    Shows the matched pattern and requests confirmation before removing,
    unless --force is passed.
    """
    from .config import save_config
    from .display import Output, print_output

    matched: list[dict[str, Any]] = []

    # Try index first
    try:
        idx = int(target)
        if 1 <= idx <= len(all_entries):
            matched = [all_entries[idx - 1]]
    except ValueError:
        pass

    # Fall back to description substring match
    if not matched:
        matched = [e for e in all_entries if target.lower() in e.get("description", "").lower()]
        if pattern_type:
            type_map = {"block": "patterns", "allow": "allow_patterns", "deny": "deny_patterns"}
            section = type_map.get(pattern_type.lower(), "")
            matched = [e for e in matched if e["_section"] == section]

        if len(matched) > 1:
            lines = [
                Output()
                .add("⚠ ", "warning")
                .add("Multiple patterns match '")
                .add(target, "bold")
                .add("'. Use index or be more specific:")
            ]
            for e in matched:
                idx = get_index(e, all_entries)
                type_label = e["_section"].replace("_patterns", "").upper()
                is_enabled = e.get("enabled", True)
                is_protected = e.get("protected", False)
                line = Output().add(f"  [{idx}] ").add(f"{type_label}:", "bold").add(" ")
                if is_enabled:
                    line.add("✓", "success")
                else:
                    line.add("✗", "error")
                line.add(f" {e['description']}")
                if is_protected:
                    line.add(" 🔒", "bold yellow")
                if e["_section"] == "allow_patterns":
                    line.add(" (retired)", "dim yellow")
                lines.append(line)
            return Output().extend_lines(lines).render(), 1

    if not matched:
        return (
            Output()
            .add("⚠ ", "warning")
            .add("No patterns matched '")
            .add(target, "bold")
            .add("'.\n")
            .render(),
            1,
        )

    entry = matched[0]
    eidx = get_index(entry, all_entries)
    type_label = _section_label(entry["_section"])

    # Check protected
    if entry.get("protected"):
        out = Output().add("✗ ", "error").add(f"Pattern [{eidx}] ")
        out.add(f'"{entry["description"]}"', "bold")
        out.add(" is protected.\n")
        out.add("Edit the config file directly to remove protected patterns.\n")
        return out.render(), 1

    if dry_run:
        out = Output().add(f"Would remove {type_label} pattern [{eidx}]:", "bold")
        out.add(" ")
        out.add(f'"{entry["description"]}"', "bold")
        out.add("\nUse without --dry-run to confirm.\n")
        return out.render(), 0

    # Show matched pattern and request confirmation (unless --force)
    if not force:
        preview = Output().add("\n").add("Matched pattern: ", "bold")
        preview.add(f"[{eidx}] ")
        preview.add(f"{type_label}:", "bold")
        preview.add(f" {entry['description']}")
        print_output(preview)
        try:
            confirm = input("Remove this pattern? This cannot be undone. [y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return ("\nCancelled.\n", 1)
        if confirm != "y":
            return ("Cancelled.\n", 0)

    try:
        section = config.get(entry["_section"], [])
        section.pop(section.index(entry))
        _cleanup_sections(all_entries)
        save_config(config, config_path, expected_revision=revision)
    except OSError as exc:
        out = Output().add("✗ ", "error").add("Failed to remove pattern: ")
        out.add(str(exc)).add("\n")
        return out.render(), 1

    out = Output().add("✓ ", "success").add(f"Removed {type_label} pattern [{eidx}]: ")
    out.add(f'"{entry["description"]}"', "bold").add("\n")
    out.add("The pattern is permanently deleted.\n", "dim")
    out.extend(_config_update_reminder())
    return out.render(), 0


# ---------------------------------------------------------------------------
# Adapter functions — bridge between CLI argument parsing and cmd_* handlers
# ---------------------------------------------------------------------------


def _handle_list(args: Any) -> None:
    """Adapter: parse argparse-style args and call cmd_list."""
    output, exit_code = cmd_list(
        pattern_type=getattr(args, "type", None),
        group=getattr(args, "group", None),
        search=getattr(args, "search", None),
        disabled=getattr(args, "disabled", False),
        enabled=getattr(args, "enabled", False),
        builtins=getattr(args, "builtins", False),
    )
    _emit(output, exit_code)


def _handle_test(args: Any) -> None:
    output, exit_code = cmd_test(
        command=getattr(args, "command", ""),
        verbose=getattr(args, "verbose", False),
        skip_builtins=getattr(args, "skip_builtins", False),
    )
    # cmd_test returns structured Text when Rich is present; its string form
    # exists only in the no-Rich fallback and is already plain text.
    _emit(output, exit_code, plain=isinstance(output, str))


def _handle_init(args: Any) -> None:
    output, exit_code = cmd_init(
        with_examples=getattr(args, "with_examples", False),
        force=getattr(args, "force", False),
    )
    _emit(output, exit_code)


def _handle_enable(args: Any) -> None:
    output, exit_code = cmd_enable(
        target=getattr(args, "target", None),
        pattern_type=getattr(args, "type", None),
        group=getattr(args, "group", None),
        dry_run=getattr(args, "dry_run", False),
    )
    _emit(output, exit_code)


def _handle_disable(args: Any) -> None:
    output, exit_code = cmd_disable(
        target=getattr(args, "target", None),
        pattern_type=getattr(args, "type", None),
        group=getattr(args, "group", None),
        dry_run=getattr(args, "dry_run", False),
    )
    _emit(output, exit_code)


def _handle_validate(args: Any) -> None:
    output, exit_code = cmd_validate(
        path=getattr(args, "path", None),
        quiet=getattr(args, "quiet", False),
    )
    _emit(output, exit_code)


def _handle_info(args: Any) -> None:
    output, exit_code = cmd_info(check=getattr(args, "check", False))
    _emit(output, exit_code)


def _handle_logs(args: Any) -> None:
    output, footer, exit_code = cmd_logs(
        level=getattr(args, "level", None),
        limit=getattr(args, "limit", 100),
        since=getattr(args, "since", None),
        follow=getattr(args, "follow", False),
    )
    _emit(output, exit_code, footer=footer)


def _handle_add(args: Any) -> None:
    output, exit_code = cmd_add(
        pattern_type=getattr(args, "type", None),
        pattern=getattr(args, "pattern", None),
        description=getattr(args, "description", None),
        group=getattr(args, "group", None),
        examples=getattr(args, "examples", None),
        enabled_flag=not getattr(args, "disabled", False),
        protected=getattr(args, "protected", False),
        dry_run=getattr(args, "dry_run", False),
        glob_str=getattr(args, "glob", None),
        target_file=getattr(args, "target", None),
        force=getattr(args, "force", False),
    )
    _emit(output, exit_code)


def _handle_remove(args: Any) -> None:
    output, exit_code = cmd_remove(
        target=getattr(args, "target", None),
        pattern_type=getattr(args, "type", None),
        dry_run=getattr(args, "dry_run", False),
        force=getattr(args, "force", False),
    )
    _emit(output, exit_code)


def _emit(output, exit_code: int, footer: Any = "", plain: bool = False) -> None:
    """Print output and exit with the given code.

    Renders Rich markup through the display module's Console so that
    styled output (colours, headings) appears on TTYs and degrades
    gracefully to plain text when piped or not a TTY.

    If *output* is a :class:`rich.text.Text` object it is printed
    directly (no markup re-parsing), preserving literal brackets.
    :class:`~display.PlainText` is already-plain literal output and is
    written verbatim, bypassing markup removal. The optional *footer*
    follows the same rules.

    When *plain* is true the output is already plain text and is written
    verbatim, with no markup-stripping pass. The ``test`` command's no-Rich
    fallback uses this so literal brackets in user data survive.
    """
    if output:
        from .display import write_output

        write_output(output, plain=plain)
    if footer:
        try:
            from rich.text import Text as _Text

            _has_rich_text = True
        except ImportError:
            _has_rich_text = False

        from .display import PlainText, _console, render_and_print

        if _has_rich_text and isinstance(footer, _Text):
            _console.print(_Text("\n") + footer)
        elif isinstance(footer, PlainText):
            sys.stdout.write("\n" + str(footer) + "\n")
        else:
            render_and_print("\n" + footer)
    sys.exit(exit_code)


# ---------------------------------------------------------------------------
# Helpers — shared utilities used by multiple commands
# ---------------------------------------------------------------------------


# Built-in patterns come from Hermes at runtime via tools.approval_detection.
# We do NOT bundle a static copy: that drifted from Hermes's actual list,
# bloated plugin source, and tripped the plugin security scanner on every
# dangerous-pattern reference. Resolved fresh each call.


def _get_builtin_patterns() -> list[tuple[str, str]] | None:
    """Return Hermes's built-in DANGEROUS_PATTERNS at runtime, or None.

    Resolved fresh on each call from tools.approval_detection. This used to
    slice off the plugin's own injected entries using a recorded initial
    length; the plugin no longer writes to that table (writing to it is
    forbidden by the catalog guideline), so the full list IS the built-ins.

    Returns None when Hermes's table cannot be read at all (CLI running outside
    Hermes, or in unit tests). None is deliberately distinct from an empty list:
    "Hermes exposes no patterns" and "we could not ask" are different answers,
    and conflating them would report a healthy install as unprotected.
    """
    try:
        from tools.approval_detection import DANGEROUS_PATTERNS
    except ImportError:
        return None

    return list(DANGEROUS_PATTERNS)


def _format_builtins(
    search_term: str | None = None,
) -> list[Output]:
    """Format the built-in patterns list for display as literal fragments."""
    from .display import Output

    lines = [Output().add("BUILT-IN patterns (Hermes):", "bold cyan")]
    builtins = _get_builtin_patterns()
    if builtins is None:
        lines.append(Output().add("  (built-in patterns unavailable — run inside Hermes)", "muted"))
        return lines

    shown = 0
    for pat, desc in builtins:
        if (
            search_term
            and search_term.lower() not in desc.lower()
            and search_term.lower() not in pat.lower()
        ):
            continue
        shown += 1
        lines.append(
            Output()
            .add("  [")
            .add(str(shown), "dim")
            .add("] ")
            .add("[Hermes]", "cyan")
            .add(f" {desc}")
        )
    if shown == 0:
        lines.append(Output().add("  (no built-in patterns match the filter)", "muted"))
    return lines


def _ordered_entries(config: dict[str, Any]) -> list[tuple[str, int, dict[str, Any]]]:
    """Return ``(section_key, global 1-based index, entry)`` in flat order.

    Section order is block, allow, deny: the same order every mutating
    selector uses. Read-only: neither the config nor its entries are mutated,
    so callers can filter the result freely without changing what a numeric
    target later resolves to.
    """
    ordered: list[tuple[str, int, dict[str, Any]]] = []
    for section_key in ("patterns", "allow_patterns", "deny_patterns"):
        for entry in config.get(section_key) or []:
            ordered.append((section_key, len(ordered) + 1, entry))
    return ordered


def get_index(entry: dict[str, Any], all_entries: list[dict[str, Any]]) -> int:
    """Get the 1-based flat index of a pattern entry."""
    for i, e in enumerate(all_entries):
        if e is entry:
            return i + 1
    return -1


def _cleanup_sections(all_entries: list[dict[str, Any]]) -> None:
    """Remove _section marker from all entries before saving."""
    for entry in all_entries:
        entry.pop("_section", None)


def _section_label(section_key: str) -> str:
    """Map a config section key to its display label."""
    return {"patterns": "BLOCK", "allow_patterns": "ALLOW", "deny_patterns": "DENY"}.get(
        section_key, section_key.replace("_patterns", "").upper()
    )


# ---------------------------------------------------------------------------
# Activation freshness (plan 062)
# ---------------------------------------------------------------------------
#
# These helpers only READ activation records: read-only CLI commands never
# write or prune them. Every one is contained -- a broken record or an
# unreadable directory must degrade a notice, never a command.


def _activation_snapshot(
    config_path: Path,
    policy: dict[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Return ``(disk identities, classified live records)``.

    ``policy`` is the already-loaded config when the caller has one; the path
    is still inspected for completeness, because an unreadable or invalid
    policy must never be mistaken for an empty one. ``(None, [])`` means the
    snapshot itself failed and the caller should say "unknown" rather than
    claim a state.
    """
    try:
        from .activation import classify_activation_records, identities_for_config
        from .config import inspect_config

        inspection = inspect_config(config_path)
        if not inspection.complete:
            return None, []
        if policy is None:
            policy = inspection.config
        disk = identities_for_config(policy)
        return disk, classify_activation_records(config_path, disk)
    except Exception:
        return None, []


def _activation_notice(
    config_path: Path,
    policy: dict[str, Any] | None = None,
) -> Output | None:
    """One footer line when a live process holds a different policy, else None.

    Used by ``list``, ``validate`` and ``logs``: silent when current or
    unknown, so it never becomes noise. Never writes or prunes.
    """
    from .display import Output

    disk, classified = _activation_snapshot(config_path, policy)
    if disk is None:
        return None
    stale = [record for record in classified if record["state"] == "stale"]
    if not stale:
        return None
    from .activation import short_revision

    return (
        Output()
        .add("! ", "warning")
        .add(
            f"Policy {short_revision(disk['revision'])} differs from "
            f"{len(stale)} running process(es). "
        )
        .add("Restart the gateway and active sessions.")
    )


def _test_activation_notice(
    config_path: Path,
    policy: dict[str, Any],
) -> str | None:
    """Disk-only warning for ``test``, the command mistaken for proof.

    Shown when a live process is stale or when nothing is known (no record, or
    only unverified ones); silent only when every live record matches disk.
    """
    disk, classified = _activation_snapshot(config_path, policy)
    if disk is None:
        return None
    stale = [record for record in classified if record["state"] == "stale"]
    unverified = [record for record in classified if record["state"] == "unverified"]
    if classified and not stale and not unverified:
        return None

    from .activation import short_revision

    line = (
        f"Preview uses disk policy {short_revision(disk['revision'])} only; "
        "running processes are not checked."
    )
    if stale:
        line += f" {len(stale)} running process(es) hold older policy."
    return line


def _stale_activation_note(config_path: Path | None = None) -> Output | None:
    """``<n> running process(es) still hold policy <rev>.`` for write commands."""
    from .display import Output

    if config_path is None:
        from .config import resolve_config_path

        config_path = resolve_config_path()
    disk, classified = _activation_snapshot(config_path)
    if disk is None:
        return None
    stale = [record for record in classified if record["state"] == "stale"]
    if not stale:
        return None

    from .activation import short_revision

    revisions = ", ".join(sorted({short_revision(record["revision"]) for record in stale}))
    return Output().add(
        f"{len(stale)} running process(es) still hold policy {revisions}.", "warning"
    )


def _config_update_reminder() -> Output:
    """Return the standard reminder for config changes as literal fragments."""
    from .display import Output

    reminder = (
        Output()
        .add("\n")
        .add(
            "Remember to restart the Hermes gateway and any active CLI/TUI sessions\n",
            "dim",
        )
        .add("for changes to take effect.", "dim")
    )
    stale = _stale_activation_note()
    if stale is not None:
        reminder.add("\n").extend(stale)
    return reminder


# NOTE: the allow-shadowing diagnostics that used to live here were deleted with
# allow patterns (plan 034). Their underlying helpers remain in patterns.py --
# find_uncovered_allow_shadowing, _patterns_overlap, _extract_tokens -- with no
# caller outside tests/. They are retained deliberately rather than as dead
# weight: plan 034 scoped them out as "plan 032 territory" and kept their coverage in
# tests/test_patterns.py. Removing them here would churn three plans for no
# behavioural gain. The startup overlap report does NOT use them; it uses
# _regexes_suspect_overlap (patterns.py), which normalises tokens first.


# ---------------------------------------------------------------------------
# CLI registration — called by __init__.py via ctx.register_cli_command()
# ---------------------------------------------------------------------------


def register_cli(subparser: argparse.ArgumentParser) -> None:
    """Build the ``hermes custom-dangerous-patterns`` argparse tree.

    Called by __init__.py at plugin load time via ctx.register_cli_command().
    Sets up sub-subcommands: list, test, init, enable, disable, validate,
    info, logs, add, remove.
    """
    subs = subparser.add_subparsers(dest="cdp_command")

    # -- list --
    list_p = subs.add_parser("list", help="List custom patterns")
    list_p.add_argument(
        "-t",
        "--type",
        dest="type",
        choices=["block", "allow", "deny"],
        help="Filter by pattern type",
    )
    list_p.add_argument("-g", "--group", help="Filter by group name")
    list_p.add_argument("-s", "--search", help="Search in description/pattern")
    list_p.add_argument("--disabled", action="store_true", help="Show only disabled patterns")
    list_p.add_argument("--enabled", action="store_true", help="Show only enabled patterns")
    list_p.add_argument(
        "--builtins",
        action="store_true",
        help="Also show Hermes built-in patterns",
    )
    list_p.set_defaults(func=_handle_list)

    # -- test --
    test_p = subs.add_parser("test", help="Test a command against all pattern types")
    test_p.add_argument("command", help="Command string to test")
    test_p.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show matched regex patterns",
    )
    test_p.add_argument(
        "--skip-builtins",
        action="store_true",
        help="Skip built-in Hermes patterns",
    )
    test_p.set_defaults(func=_handle_test)

    # -- init --
    init_p = subs.add_parser("init", help="Create a starter config file")
    init_p.add_argument(
        "--with-examples",
        action="store_true",
        help="Include fully-enabled example patterns",
    )
    init_p.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="Overwrite existing config",
    )
    init_p.set_defaults(func=_handle_init)

    # -- enable --
    enable_p = subs.add_parser("enable", help="Enable patterns")
    enable_p.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Pattern index or description substring",
    )
    enable_p.add_argument(
        "-t",
        "--type",
        dest="type",
        choices=["block", "allow", "deny"],
        help="Filter by pattern type",
    )
    enable_p.add_argument("-g", "--group", help="Enable all patterns in group")
    enable_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would change without saving",
    )
    enable_p.set_defaults(func=_handle_enable)

    # -- disable --
    disable_p = subs.add_parser("disable", help="Disable patterns")
    disable_p.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Pattern index or description substring",
    )
    disable_p.add_argument(
        "-t",
        "--type",
        dest="type",
        choices=["block", "allow", "deny"],
        help="Filter by pattern type",
    )
    disable_p.add_argument("-g", "--group", help="Disable all patterns in group")
    disable_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would change without saving",
    )
    disable_p.set_defaults(func=_handle_disable)

    # -- validate --
    validate_p = subs.add_parser("validate", help="Validate config syntax and regexes")
    validate_p.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Config path (default: auto-detect)",
    )
    validate_p.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Exit code only, no output",
    )
    validate_p.set_defaults(func=_handle_validate)

    # -- info --
    info_p = subs.add_parser("info", help="Show plugin state dashboard")
    info_p.add_argument(
        "--check",
        action="store_true",
        help="Exit 0 when every live process matches disk policy, 1 when any "
        "verified process is stale, 2 when unknown (no record, any unverified "
        "record, or a disk policy that could not be inspected completely)",
    )
    info_p.set_defaults(func=_handle_info)

    # -- logs --
    logs_p = subs.add_parser("logs", help="Show plugin log entries")
    logs_p.add_argument(
        "-l",
        "--level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Filter by log level",
    )
    logs_p.add_argument(
        "-n",
        "--limit",
        type=int,
        default=100,
        help="Max entries to show in batch view (default: 100; follow streams)",
    )
    logs_p.add_argument(
        "--since",
        default=None,
        help="Show entries since date (YYYY-MM-DD)",
    )
    logs_p.add_argument(
        "-f",
        "--follow",
        action="store_true",
        help="Follow log file (tail -f)",
    )
    logs_p.set_defaults(func=_handle_logs)

    # -- add --
    add_p = subs.add_parser("add", help="Add a custom pattern")
    add_p.add_argument(
        "-t",
        "--type",
        dest="type",
        choices=["block", "allow", "deny"],
        help="Pattern type (required in non-interactive mode)",
    )
    add_p.add_argument(
        "-p",
        "--pattern",
        default=None,
        help="Regex pattern (required in non-interactive mode)",
    )
    add_p.add_argument(
        "-d",
        "--description",
        default=None,
        help="Description (required in non-interactive mode)",
    )
    add_p.add_argument("-g", "--group", default=None, help="Group name")
    add_p.add_argument(
        "--examples",
        nargs="+",
        default=None,
        help="Example commands that match this pattern",
    )
    add_p.add_argument(
        "--disabled",
        action="store_true",
        help="Add pattern as disabled (default: enabled)",
    )
    add_p.add_argument(
        "--protected",
        action="store_true",
        help="Protect pattern from enable/disable/remove",
    )
    add_p.add_argument(
        "--force",
        action="store_true",
        help="Override the protected-rule guard (may drop protection or disable a protected rule)",
    )
    add_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be added without saving",
    )
    add_p.add_argument(
        "--glob",
        default=None,
        help="Glob-style pattern (e.g. 'echo hello'). Converted to regex. "
        "Mutually exclusive with --pattern.",
    )
    add_p.add_argument(
        "--target",
        default=None,
        help="Write to a specific .yaml file in the config directory "
        "(requires directory mode; file must have .yaml extension)",
    )
    add_p.set_defaults(func=_handle_add)

    # -- remove --
    remove_p = subs.add_parser("remove", help="Remove a custom pattern")
    remove_p.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Pattern index or description substring",
    )
    remove_p.add_argument(
        "-t",
        "--type",
        dest="type",
        choices=["block", "allow", "deny"],
        help="Filter by pattern type",
    )
    remove_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be removed without saving",
    )
    remove_p.add_argument(
        "--force",
        action="store_true",
        help="Skip confirmation prompt",
    )
    remove_p.set_defaults(func=_handle_remove)
