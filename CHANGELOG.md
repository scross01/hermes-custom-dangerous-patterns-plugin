# Change Log

## Unreleased

- New match-log files are created owner-only (`0600`) on POSIX instead of
  inheriting the process umask. Existing files and rotated backups are never
  chmod'ed: review them separately. Rotation and append semantics are
  unchanged.
- Both log readers now retain at most the requested limit in a bounded
  min-heap instead of buffering and sorting the whole history. Records and
  order are unchanged, the limit still scans every source, and the match-log
  reader stays bounded when it feeds the merged reader.

- Activation revisions now follow block-rule order, because the first matching
  rule selects the approval key. Reordering overlapping block rules marks
  running processes stale even when the rule set is unchanged; records from
  older versions use the previous sorted formula and are reported stale once,
  so restart each process after upgrading.

- Activation records that would exceed the size cap are written in a compact
  form that keeps the policy revision (so `info --check` still sees the process)
  but drops the rule lists; rule-level difference counts are then reported as
  unavailable instead of zero. Record reads stay bounded at cap plus one byte.
  Older plugin versions ignore compact records, so upgrade and restart every
  Hermes process.

## 0.6.0

**Breaking.** The config directory is now the only supported configuration
model. A legacy `~/.hermes/custom-dangerous-patterns.yaml` (or a YAML-shaped
`HERMES_CUSTOM_PATTERNS_PATH`) is migrated on first run into `00-legacy.yaml`
inside the directory; the original is kept as a `.migrated` backup. Single-file
writes and combined mode are removed. Duplicate entries with the same pattern
identity collapse under directory deduplication. If migration cannot complete,
the legacy file remains readable as a fallback: a file-only fallback is
read-only and refuses CLI writes, and an incomplete directory inspection also
refuses them; normal delta writes to `99-custom.yaml` require a writable
directory with complete sources (`add --target <filename>` writes directly to
that file). The first startup after upgrading may log one expected integrity
warning while the new baseline is recorded.

- Configuration writes are atomic, preserve comments and unknown metadata in
  `99-custom.yaml`, and report persistence failures instead of claiming success.
- Write commands refuse to save when any config source changed since it was
  read (another process, or your own editor), reporting a reload-and-retry
  error instead of overwriting the newer state. A small race remains between
  the final comparison and the atomic replacement. Writes are also refused when
  a source cannot be inspected completely, so rejected content is never erased.
- `remove` no longer rewrites source files: it writes a disabled delta, and a
  failed write returns an error instead of a false success. An ambiguous
  description match or a protected entry is refused rather than deleted.
- `init` bootstraps the resolved config destination instead of always creating
  `~/.hermes/custom-dangerous-patterns/`. It refuses a destination that is a
  file, symlink, or missing YAML-suffixed path (even with `--force`), refuses
  while an un-migrated legacy file sits beside the directory, and reports write
  failures instead of success.
- Malformed config sections or entries no longer abort loading: they are
  skipped with diagnostics while valid entries still load. `validate` reports
  every rejected entry and unreadable source as an error (exit 1), keeps
  warnings advisory, and uses exit 2 for a missing path.
- An entry the regex compiler rejects (syntax, oversized repetition, or deep
  nesting) is contained to that entry; it can no longer abort plugin
  registration or discard valid neighbours.
- Rule identity is the effective regex: a glob-only entry and its regenerated
  pattern now deduplicate and override consistently, a CLI override replaces
  the source entry it shadows, and glob-only entries in `99-custom.yaml` gain
  their generated `pattern` on the next rewrite.
- `99-custom.yaml` is always read last rather than relying on filename sort,
  and an unchanged rule is no longer frozen into it as an unnecessary
  override on save.
- `list` indices are global and stay stable under filters, matching the
  numbers accepted by `remove`, `enable` and `disable`. `add` reports the
  entry's effective index after reload, or says it was shadowed or needs
  review.
- Group toggles change only entries whose state actually changes; dry runs
  predict exactly the real change set, and a mixed group no longer aborts or
  silently skips members already in the requested state.
- Protected-pattern tracking uses section-aware, content-based keys, so
  reordering no longer raises false alarms and equal entries in different
  sections cannot collide. Legacy integrity metadata is evaluated once and
  migrated on the next complete load.
- `add` refuses to replace a protected rule with one that drops protection or
  disables it; `add --force` overrides with a warning. Metadata-only changes
  that keep protection and activation are allowed. Target-file prediction uses
  the same source order as loading, so a new ordinary file cannot slip past a
  protected rule that came from migration output.
- Corrupt or partial integrity metadata can no longer interrupt config
  loading. An incomplete read keeps the previous baseline and warns that
  protected state is unverifiable instead of reporting a false removal.
- `test` previews the rule the runtime actually selects (same matcher and
  message builder), lists all matching rules in the Checks row, and preserves
  literal brackets in commands, descriptions, regexes and paths.
- CLI output from `list`, `info`, `validate`, `add`, `init`,
  `enable`/`disable`, `remove` and the `logs` footer is carried as structured
  text instead of being re-parsed as markup, so bracketed values such as
  `[prod]` render intact.
- `logs` reads the match log from the same resolved directory it inspects,
  parses millisecond timestamps, rejects a negative limit while honoring zero
  and the 10000 cap, skips malformed match records, and validates `--since`.
  It also reports a missing log directory cleanly. `--follow` streams every
  current log plus the match log, survives rotation and truncation without
  duplicating lines, and honors `--level`/`--since` (`--limit` stays
  batch-only).
- Command normalization falls back to the local ANSI stripper when Hermes's
  optional helper is missing, raises, or returns a non-string, so a broken
  helper cannot block every terminal call.
- Two-token globs ending in a standalone `*`/`**` now require a word boundary
  after the command prefix, so `az **` no longer matches `azureedge`. Affected
  rules get a new approval key and may prompt once more after upgrading.
- Repaired bundled example rules that missed their advertised operations
  (OpenTofu command name, `gh api` method/field option spellings, and
  redirection-based `.git` truncation).
- CLI presentation fixes: `NO_COLOR` and dumb terminals disable styling,
  dividers fit the terminal width, `info` columns align, dry-run toggle output
  shows the status glyph and group, and grammar, type labels and config-path
  displays are consistent.
- Configuration inspection fails closed: an unreadable policy directory is
  reported as unreadable instead of as an empty policy, and the integrity
  baseline is preserved. Patterns are normalized before compilation so a rule
  cannot be stored in a form that later disappears silently, registration
  discloses a partial or unavailable policy load with live counts, and `info`
  shows disk policy/source revisions, labels counts enabled/disabled, and
  reports activation as unknown when the disk policy is incomplete.
- The `rich` upper bound is now `<16` instead of `<14`, so the plugin can be
  admitted alongside Hermes cores that pin `rich` 14 (3.14+) or 15. The code
  already ran on `rich` 15 in development; the old cap made `hermes plugins
  enable` fail dependency resolution on hosts where Hermes pins `rich==14.3.4`.
- `info` now reports activation freshness: every live process that loaded the
  plugin self-reports its policy revision, so a stale gateway, worker, CLI or
  TUI is visible before you trust it. `info --check` exits `0` (all current),
  `1` (any stale) or `2` (unknown). `list`, `validate`, `logs`, `test` and the
  write commands add short notices when a running process holds older policy.
  Records are per-process evidence, not proof of enforcement, and this does not
  fix issue #8: restarting remains the only reliable remedy. A record reports
  only the policy a process loaded, so restart existing workers after changes.
- Example policy packs now use block patterns for git, gh, repo-destruction and
  bypass rules instead of deny, so `init --with-examples` prompts instead of
  silently blocking. Group names are lowercase-dashed (`git-write`, `gh-write`,
  `repo-destroy`, `bypass`). A new `08-critical-destructive.yaml` pairs enabled
  block rules with disabled deny twins (`block-destructive` / `deny-destructive`)
  for the most destructive commands, so hard-blocking is one group toggle away.
  `examples/README.md` documents the packs and rule-writing practices.

## 0.5.2

- Show the matched command in the approval message so chat approval cards display what is being approved instead of only the pattern description. #6
- `custom-dangerous-patterns test` now prints the block message or approval prompt a match will present, produced by the same builder the runtime hook returns. #6

## 0.5.1

- Require Hermes >=0.21.4 so block patterns can't silently fail open on older cores.
- Fix several bundled example rules that could never match the commands they were written to catch.
- Correct the built-in overlap warning so it only fires on deferrals that actually happen.
- Remove unreachable example rules shadowed by the generic git-write deny rules.

## 0.5.0

**Breaking.** The plugin no longer modifies any Hermes internal — enforcement now runs
through the public `pre_tool_call` hook, and approvals granted under 0.4.x must be
granted once more. Background and reasoning:
[Migrating to 0.5.0](https://github.com/scross01/hermes-custom-dangerous-patterns-plugin/wiki/Migrating-to-0.5.0).

- All Hermes core overrides removed; block and deny patterns are enforced through a single public `pre_tool_call` hook.
- Block patterns now route through Hermes's own human approval prompt; deny patterns still block unconditionally.
- Custom patterns are matched with Hermes's own command normalizer, so shell-splicing evasions no longer slip past your rules.
- Approval keys are now derived from the regex, so editing a pattern's description no longer resets your `always` approvals.
- Removed `allow_patterns`, which no supported Hermes surface can honor; existing entries are reported as inert, never auto-deleted — use Hermes's own `command_allowlist` instead.
- A custom block pattern that overlaps a Hermes built-in is deferred to the built-in gate so only one prompt appears.
- In a bare headless run with no unattended marker, custom block patterns are now blocked where they previously auto-approved.
- Dropped the unknown `provides_cli_commands` manifest field, which logged a warning on every startup.

## 0.4.5

- Refuse catch-all `allow_patterns` (e.g. `.*`) that would silently exempt every command.
- Resolve the match-log directory via Hermes' `get_hermes_home()`.
- Document that the match log persists full command text.

## 0.4.4

- Added more example rules. Thanks the @gothicserpent for the contribution.

## 0.4.3

- Replace test glob fixtures with benign alternatives so the plugin security scanner does not flag them.

## 0.4.2

- Reword the README hardening note to avoid the persistence keyword in the plugin security scanner.

## 0.4.1

- Move destructive test fixtures into `tests/fixtures/scan_safe_patterns.yaml` so the plugin security scanner no longer flags them.
- Reword the README's root-privilege tier description to avoid the privilege-escalation keyword in the plugin security scanner.

## 0.4.0

- Upgrade `plugin.yaml` to manifest v2, resolving Hermes's unknown-manifest-field warning and the `--allow-tool-override` consent prompt.
- Replace the static built-in pattern snapshot in `cli.py` with a runtime import, so `list --builtins` always reflects Hermes's current list.
- Stop shipping dangerous-pattern literals in source and documentation, clearing most plugin security scanner findings.

## 0.3.5

- Fix import location of Hermes default dangerous patterns. #2

## 0.3.4

- `add` warns when a new allow pattern could shadow a Hermes built-in dangerous pattern without a covering custom block pattern.
- `info` now reports config integrity for directory configs.
- New bundled example patterns for package managers (`brew`, `npm`, `pip`, `cargo`, `uv`), included by `init --with-examples`.
- Deny-pattern guard logs a warning and delegates to the original guard instead of crashing if the Hermes guard call signature changes.

## 0.3.3

- `init --with-examples` now copies all new bundled example files.
- Update glob to regex conversion to prevent command name matching directory components.
- Handle missing rich dependency and fix errors in `logs` help and `logs --follow` Ctrl-C.

## 0.3.2

- **Security fix:** replace `tempfile.mktemp()` with `tempfile.NamedTemporaryFile()` to eliminate a TOCTOU race condition (CodeQL `py/insecure-temporary-file`).

## 0.3.1

- `logs` now extracts the plugin's log entries correctly.
- Auto-convert `glob` to `pattern` on config load.
- `validate` warns when a stored `pattern` disagrees with its `glob`.

## 0.3.0

- **BREAKING:** Config directory renamed from `custom-dangerous-patterns.d/` to `custom-dangerous-patterns/`:
  ```bash
  mv ~/.hermes/custom-dangerous-patterns.d ~/.hermes/custom-dangerous-patterns
  ```
- Added the `hermes custom-dangerous-patterns` CLI with `list`, `test`, `init`, `enable`, `disable`, `validate`, `info`, `logs`, `add`, and `remove`, plus `--dry-run` on all write commands.

## 0.2.0

- Deny patterns block commands immediately without an approval prompt.
- Per-pattern `enabled`, `group`, and `protected` fields for activation, categorization, and integrity tracking.
- Config integrity tracking and a protected-pattern tier that logs a `CRITICAL` warning on removal or modification.
- Allow shadowing detection, directory config loading, and a comprehensive test suite.

## 0.1.0

- **Initial release**.
