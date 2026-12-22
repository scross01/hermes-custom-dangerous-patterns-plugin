# Product

<!-- impeccable:product-schema 1 -->

## Platform

adaptive

## Users

Primary users are **Hermes Agent operators** who run an AI agent that executes terminal commands and want to gate dangerous commands beyond Hermes's 100+ built-in patterns. They author their own patterns (regex or glob) in YAML and expect the same approval flow, persistence, and surfaces as built-ins. Secondary audience: plugin developers and teams needing auditable, config-driven command-level policy control.

## Product Purpose

A Hermes Agent plugin that adds **user-defined dangerous command patterns** to Hermes's built-in approval system. Users define block patterns (raise the standard approval prompt) and deny patterns (block immediately, no prompt) in YAML; the plugin enforces them through Hermes's public `pre_tool_call` hook. Success means a custom pattern is indistinguishable from a built-in one in flow, persistence, and surface coverage, while the plugin never modifies Hermes internals.

## Positioning

The product mechanism a neighboring approach could not truthfully copy: it **escalates to Hermes's own native approval gate instead of reimplementing approval logic**, so custom patterns inherit every surface (CLI, TUI, desktop, chat channels), session persistence, permanent allowlist, smart-mode LLM assessment, and cron handling for free. Two further commitments: deny patterns block unconditionally (surviving `--yolo` and `approvals.mode: off`), and the plugin touches no Hermes core table or function — enforced by `tests/test_core_surface.py`, not just `hermes plugins validate`.

## Operating Context

- Config lives at `~/.hermes/custom-dangerous-patterns/` (the only supported model); env override `HERMES_CUSTOM_PATTERNS_PATH`. A legacy single file is migrated on first run and kept as a read-only fallback if migration fails.
- Directory mode merges all `*.yaml` files alphabetically; write commands delta to `99-custom.yaml` without touching user files.
- CLI surface: `hermes custom-dangerous-patterns <verb>` (list, test, init, enable, disable, validate, info, logs, add, remove).
- Patterns are matched against Hermes's `_command_detection_variants` (not raw text), so obfuscation (`rm \-rf`, `${IFS}`, line continuations) is caught.
- Config is cached at startup; mid-session edits are ignored until restart. Integrity: SHA-256 config hash tracked in `~/.hermes/.custom-patterns-hash`; protected patterns integrity-checked across sessions.
- Match log: `~/.hermes/logs/custom-dangerous-patterns.log` (JSONL, full command text — treat as sensitive).
- Activation evidence is bounded by the host: `info` reports loaded policy and local diagnostics, but the plugin cannot certify runtime propagation to workers or every backend, and it adds no host endpoint, listener, or heartbeat.

## Capabilities and Constraints

Confirmed capabilities:
- Block patterns (approval prompt) and deny patterns (immediate block).
- Glob-to-regex conversion at config load; `pattern` or `glob` required.
- Groups, enable/disable toggles, protected patterns, integrity hash tracking.
- Built-in overlap detection and deferral to the built-in gate (single prompt).
- Retired allow patterns: loaded and reported as inert, never enforced.

Durable constraints (must preserve):
- Never write to Hermes core tables/functions (no `DANGEROUS_PATTERNS` writes, no rebinding). Enforced by `tests/test_core_surface.py`.
- Never raise from the `pre_tool_call` hook — Hermes fails closed; a raise blocks every terminal call.
- `rule_key` derived from the regex (not description), so approvals survive label edits.
- `__init__.py` must stay importable as a bare top-level module (deferred relative imports).
- Only declare manifest fields Hermes parses (`provides_hooks`; no `provides_cli_commands`).
- Relative imports everywhere (`from .x import y`).
- Config cached at startup for the running agent; CLI mutations read fresh from disk, and a write is refused when sources changed since that read (no automatic retry).

Undecided / open:
- No graphical UI surface; CLI output formatting is the only presentation layer.

## Brand Commitments

- Name: "custom-dangerous-patterns" (plugin slug) / "Custom Dangerous Patterns" (display).
- Author: Stephen Cross. License: MIT.
- Voice: direct, safety-first, explicit about limits ("use at your own risk", best-effort matching). No overpromising.
- Assets: `assets/card.png` (plugin card image). No other brand assets established.

## Evidence on Hand

- `README.md` — full user-facing documentation.
- `AGENTS.md` — developer documentation and gotchas.
- `examples/` — 9 bundled YAML example configs (`00-test.yaml` through `08-critical-destructive.yaml`).
- `tests/` — pytest suite (config, patterns, core-surface, CLI).
- `assets/card.png` — plugin card image.
- Absences that future work must not fabricate: no testimonials, case studies, benchmarks, pricing, or deployment claims exist.

## Product Principles

1. **Native over reimplemented.** Always delegate to Hermes's own gate, persistence, and surfaces rather than building parallel approval logic.
2. **Deny is absolute.** Deny patterns block without prompt and survive `--yolo`/`approvals.mode: off`; nothing in config can exempt a command.
3. **Detect, don't prevent.** Integrity checks (hash, protected patterns, overlap) are detective and logged, not preventive — be honest about limits.
4. **Fail closed, never louder.** Hook errors must never propagate; logging failures are swallowed.
5. **Read-only core.** The plugin extends Hermes only via public APIs; passing `hermes plugins validate` is necessary, not sufficient.

## Accessibility & Inclusion

Omitted: no product-specific accessibility requirement has been established. CLI output is plain text by nature.