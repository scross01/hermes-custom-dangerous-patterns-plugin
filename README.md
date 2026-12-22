# Custom Dangerous Patterns plugin for Hermes Agent

A [Hermes Agent](https://github.com/NousResearch/hermes-agent) plugin that adds custom dangerous command patterns to Hermes's built-in approval system.

Version 0.6.0 · Requires Hermes Agent **>=0.21.4** and Python 3.11+.

> **⚠️ USE AT YOUR OWN RISK**
>
> This plugin is in **early development** and has not been rigorously tested
> across all Hermes environments, versions, or edge cases. There is **no
> guarantee** that all destructive commands will be caught or blocked. Pattern
> matching is best-effort — creative command obfuscation, shell expansions,
> piped commands, or edge cases in the approval flow may bypass detection.
> **Do not rely on this plugin as your sole safety net for critical operations.**

> **Upgrading from 0.5.x?** 0.6.0 makes the config directory the only supported
> configuration model. A legacy `custom-dangerous-patterns.yaml` is migrated
> automatically on first run and the original is kept as a `.migrated` backup
> — see [Upgrading from a single config file](#upgrading-from-a-single-config-file).

> **Upgrading from 0.4.x?** 0.5.0 stops modifying Hermes internals and **removes
> allow patterns**. If you have an existing config, start with
> [Migrating to 0.5.0](https://github.com/scross01/hermes-custom-dangerous-patterns-plugin/wiki/Migrating-to-0.5.0)
> — it covers what changed, why, and how to update.

## What It Does

Hermes ships with over 100 built-in dangerous command patterns (`rm -rf`, `git reset --hard`, `docker stop`, etc.). When a command matches, you get an interactive approval prompt: `[o]nce`, `[s]ession`, `[a]lways`, or `[d]eny`.

This plugin lets you define **your own patterns** in a YAML config file. They get the exact same approval flow — same prompts, same session persistence, same permanent allowlist, same gateway `/approve` and `/deny` support.

**Use cases:**
- Guard cloud CLI tools (`vultr`, `gcloud`, `aws`, `az`)
- Protect deployment scripts (`cap deploy`, `fab deploy`)
- Block dangerous database operations (`DROP TABLE`, `mongodump --drop`)
- Gate any command that should require explicit human approval

## Installation

### Step 1: Install the plugin

```bash
hermes plugins install scross01/hermes-custom-dangerous-patterns-plugin
hermes plugins enable custom-dangerous-patterns
```

The `install` command clones the repo into `~/.hermes/plugins/custom-dangerous-patterns/`
and prompts to enable it. Use `--enable` to skip the prompt:

```bash
hermes plugins install scross01/hermes-custom-dangerous-patterns-plugin --enable
```

### Step 2: Create the config

> **The example packs are real policy, not samples.** `05-git-write.yaml`,
> `06-shell-repo-destruction.yaml`, `07-bypass-attempts.yaml` and
> `08-critical-destructive.yaml` are broad: nearly every git/gh write, repo
> deletion and wrapper form raises an approval prompt. 08 ships its hard-block
> twins **disabled**; enabling the `deny-destructive` group turns the most
> destructive commands into immediate blocks (deny is never bypassed by
> `--yolo` or `approvals.mode: off`). Review the copied files before relying
> on them, and delete or disable whatever you did not intend to enforce - see
> `examples/README.md`.
>
> `--force` recreates the managed starter and example files in an existing
> directory; it does not erase other configuration you keep there.

Easiest — use the interactive bootstrap:

```bash
hermes custom-dangerous-patterns init --with-examples
```

This creates the directory returned by the config resolver
(`~/.hermes/custom-dangerous-patterns/` by default) with:
- `00-test.yaml` — benign-by-design `[TEST]` patterns (all disabled; review before enabling)
- With `--with-examples`, every bundled pack copied individually with its shipped enabled state:
  `01-cloud.yaml`, `02-infra.yaml`, `03-tools.yaml`, `04-package-managers.yaml`,
  `05-git-write.yaml`, `06-shell-repo-destruction.yaml`, `07-bypass-attempts.yaml`,
  `08-critical-destructive.yaml` (its deny twins ship disabled)

Without `--with-examples`, only the minimal `[TEST]` starter is written.

Or create `~/.hermes/custom-dangerous-patterns/` manually — see [Configuration](#configuration).

> **Note:** The config directory is the only supported configuration model.
> A legacy `~/.hermes/custom-dangerous-patterns.yaml` is migrated into it on
> first run (see [Upgrading from a single config file](#upgrading-from-a-single-config-file)).
> `init` only creates a directory: it honors a custom directory destination,
> and refuses to write when the resolved destination is a file, a symlink, or
> a missing path ending in `.yaml`/`.yml`. `--force` does not override that
> refusal.

### Step 3: Restart Hermes

The plugin loads at startup. Restart the gateway or start a new CLI session:

```bash
hermes gateway restart    # if using the gateway
# or just start a new `hermes` CLI session
```

### Step 4: Test it

Two different things are called "testing" here. Keep them apart:

**Offline string evaluation** (no command runs):

```bash
hermes custom-dangerous-patterns test "vultr instance delete --instance-id cb670a12"
```

**Live prompt testing** with the benign `[TEST]` echo patterns:

1. Review and enable the testing group, then restart Hermes:
   ```bash
   hermes custom-dangerous-patterns enable --group testing
   ```
2. In the new session, run `echo hello` → the `[TEST]` block rule raises the
   normal approval prompt (`[o]nce` / `[s]ession` / `[a]lways` / `[d]eny`).
3. Run `echo deny` → the `[TEST]` deny rule blocks immediately, with no prompt.

Use only `echo` for this. The test patterns are scoped to be harmless, but no
test name or `/tmp` path guarantees that a represented operation could not
lose data if it were actually run against the wrong target. `test` evaluates
strings against your pattern layers; only the live run above exercises
Hermes's approval gate.

### Updating

```bash
hermes plugins update custom-dangerous-patterns
```

Then restart Hermes for the changes to take effect.

## Configuration

### Config Location

The config is a directory:

```
~/.hermes/custom-dangerous-patterns/
```

All `*.yaml` files in the directory are loaded and merged alphabetically,
except that `99-custom.yaml` is always read last and `00-legacy.yaml`
(migration output) is read first. Most CLI write commands (`enable`,
`disable`, `add` without `--target`, `remove`) write delta entries to
`99-custom.yaml` — user-created files are never modified. Rewrites of that
file are comment-preserving: unchanged entries keep their comments and
unknown metadata, and changed entries are overlaid by identity.
`add --target <filename>` writes to the specified file instead.

Override with the env var:

```bash
export HERMES_CUSTOM_PATTERNS_PATH=/path/to/config-directory/
```

A YAML-shaped override is the legacy spelling of the same directory:
`/path/to/config.yaml` resolves to `/path/to/config/`. An existing directory
keeps its literal name, even when it ends in `.yaml`.

**Upgrading a dotted directory from 0.5.x?** If the override names
`policy.prod/`, the plugin still reads a neighbouring `policy.yaml` first.
It warns at startup and leaves that file in place because other directories
such as `policy.dev/` may share it. Rules in `policy.prod/` take precedence.
An exact sibling `policy.prod.yaml` migrates into `policy.prod/00-legacy.yaml`
as usual. CLI changes stay in the selected directory.

If `policy.yaml` was already migrated into `policy/00-legacy.yaml` (for
example by a startup that named `policy.yaml`), the dotted directory keeps
reading that file as the same shared baseline. Only the exact
`00-legacy.yaml` carrying `policy.yaml`'s migration marker is accepted, and
neither that file nor `policy/` may be a symlink. Other overrides in
`policy/` and `*.migrated` backups are never imported.

An override naming the **file** `policy.prod.yaml` keeps its own policy
without importing `policy.yaml`, including after migration. Keep the same
override spelling across restarts. Review the merged rules with
`hermes custom-dangerous-patterns list` before changing the override or
retiring a shared file.

`init` always targets the resolved directory. It refuses a symlink
destination or an existing non-directory object, and it refuses while an
un-migrated legacy file is still beside the directory (fix the migration
error first). `--force` recreates managed starter/example files in an
existing directory; it does not convert a file into a directory or delete
arbitrary configuration.

### Upgrading from a single config file

**Breaking:** a single `custom-dangerous-patterns.yaml` is no longer a
configuration mode. On first use the plugin migrates it into the directory:

- The content moves to `00-legacy.yaml`, which loads before all other
  directory files. If a directory already existed, the merged policy is
  preserved (directory entries still win over the migrated baseline).
- The original is kept as `<name>.yaml.migrated` (then `.migrated.1`, …).
  It is never loadable as configuration.
- Duplicate entries with the same pattern identity collapse to the last
  occurrence, because the directory model deduplicates. This is the one
  intentional policy change.
- If migration cannot complete, the legacy file stays in place and remains
  readable as a fallback. What CLI writes can do then depends on what was
  resolved:
  - A file-only fallback (the resolved path is still the legacy file, for
    example an explicit `policy.yml` whose directory holds a conflicting
    `00-legacy.yaml`) is read-only: `enable`, `disable`, `add` and `remove`
    refuse and never modify it.
  - When a writable directory was resolved but its inspection is incomplete
    (a malformed or unreadable source, or a reserved `00-legacy.yaml` the
    migration did not write), writes are refused as well: the CLI never
    erases rejected content from the baseline.
  - Normal delta writes to `99-custom.yaml` happen only with a writable
    directory and complete sources. `add --target <filename>` still writes
    directly to that file instead of the delta.
- The first load after migration may log one `CONFIG CHANGED` integrity
  warning with equal pattern counts. It is expected; the following run is
  quiet.

Back up a single-file config before upgrading if you want an independent
copy; the plugin keeps its own `.migrated` backup beside the original.

To recover from a refused write, back up every source first, run
`hermes custom-dangerous-patterns validate`, and resolve the reported
diagnostics. If a legacy file and a directory both hold policy, merge them
carefully into the directory (or remove the stale file) instead of forcing an
overwrite. Then restart Hermes and inspect the loaded policy with
`hermes custom-dangerous-patterns info` and `list`.

### Block Patterns

These commands trigger the approval prompt:

```yaml
patterns:
  - pattern: '\bvultr\b'
    description: 'Vultr CLI command'
    enabled: true
    group: cloud
    protected: false
    examples:
      - 'vultr account info'
      - 'vultr instance list'
```

| Field | Required | Description |
|-------|----------|-------------|
| `pattern` | Yes* | Python regex (matched with `re.IGNORECASE \| re.DOTALL`). Can be omitted if `glob` is provided — the regex is auto-generated from the glob on config load. |
| `description` | Yes | Human-readable label shown in the approval prompt |
| `examples` | No | Documentation-only list of example commands |
| `enabled` | No | Boolean (default `true`). Set `false` to temporarily disable a pattern |
| `group` | No | Optional string tag for categorization (e.g., `cloud`, `database`, `testing`) |
| `protected` | No | Boolean (default `false`). If `true`, the pattern's regex is integrity-checked across sessions |
| `glob` | No | Original glob string saved when pattern was created via `--glob`. If `pattern` is not present, the glob is auto-converted to regex on config load. |

> **\* `pattern` or `glob` required.** At least one must be present. If both are provided, `pattern` is used as-is. If only `glob` is present, the regex is auto-generated during config validation.

> **Glob changes and approval identity.** A rule's approval key is derived from
> its compiled regex. When glob compilation changes (plan 054 added a word
> boundary after the command prefix for two-token globs ending in `*`/`**`, so
> `az **` no longer matches `azureedge`), affected rules get a new key and may
> prompt once more after upgrading. Approvals are **not** transferred
> automatically. A stored `pattern`+`glob` pair keeps the stored pattern as its
> identity, and `validate` reports the disagreement as a `glob-mismatch`
> warning; review such pairs instead of assuming the glob text still governs.

### Deny Patterns

Commands matching deny patterns are **blocked immediately without an approval prompt**. The plugin's single `pre_tool_call` hook checks deny before block, so the block is returned before the approval gate is reached. Useful for commands that should *never* be run without manual config changes.

```yaml
deny_patterns:
  - pattern: '\bgit\s+push\s+--force\b'
    description: 'Force git push'
    enabled: true
    group: git
    examples:
      - 'git push --force origin main'
```

| Field | Required | Description |
|-------|----------|-------------|
| `pattern` | Yes* | Python regex (same flags as block patterns). Can be omitted if `glob` is provided — auto-generated from glob. |
| `description` | Yes | Human-readable label shown in the block message |
| `examples` | No | Documentation-only list of example commands |
| `enabled` | No | Boolean (default `true`). Set `false` to temporarily disable |
| `group` | No | Optional string tag for categorization |
| `protected` | No | Boolean (default `false`). If `true`, integrity-checked across sessions |
| `glob` | No | Original glob string. If `pattern` is absent, auto-converted to regex on load. |

> **\* `pattern` or `glob` required.** At least one must be present. If both are provided, `pattern` is used as-is.

**Behavior note:** A deny match returns `{"action": "block"}` from the plugin's hook before the approval gate is reached, so `--yolo` and `approvals.mode: off` do **not** bypass deny patterns — an intentional safeguard, and unchanged from 0.4.x.

### Allow Patterns (removed in 0.5.0)

Allow patterns exempted a command from all dangerous-command detection. They were
removed because no supported Hermes surface can express "do not apply a gate":
`pre_tool_call` only *adds* gates, the approval hooks are observer-only, and
Hermes's `command_allowlist` matches exact command text or shell globs rather
than regex.

**Any `allow_patterns` still in your config are inert.** They are reported but
never enforced, and nothing is auto-deleted from your config:

```sh
# See them
hermes custom-dangerous-patterns list --type allow

# Remove them (choose from the list output)
hermes custom-dangerous-patterns remove --type allow <index>
```

For a command that should never prompt, use Hermes's own `command_allowlist` in
`config.yaml` — exact command text, or a shell glob:

```yaml
command_allowlist:
  - 'vultr account info'
  - 'vultr instance list *'
```

> Why the feature was removed rather than kept, and what else changed in 0.5.0:
> [Migrating to 0.5.0](https://github.com/scross01/hermes-custom-dangerous-patterns-plugin/wiki/Migrating-to-0.5.0).

### A Note on `\b` (Word Boundaries)

`\b` is a **regex** word boundary over the command text, not shell tokenization.
It asserts a word character (`[A-Za-z0-9_]`) on exactly one side, which avoids
matching a tool name inside a longer word:

| Pattern | Matches | Doesn't match |
|---------|---------|---------------|
| `\bvultr\b` | `vultr instance list` | `echo vultr_test` (underscore is a word char) |
| `\baws\s+ec2\b` | `aws ec2 describe-instances` | `paws ec2` (no boundary inside `paws`) |
| `\baz\b` | `az account list` | `azureedge list` |

Two limits are easy to forget:

- **Quoting does not hide text.** The matcher searches the command string, so
  `echo "terraform destroy"` still matches `terraform destroy`.
- **`\b` does not help next to punctuation.** `-` is a non-word character, so
  `my-vultr-server` still matches `\bvultr\b`.

Pattern matching is best-effort text matching, not a shell parser. Add context
to the pattern when you need it (for example `^\s*vultr\b` to require the
command position).

**Tip:** Use single-quoted YAML strings for patterns — backslashes pass through literally (`'\bvultr\b'`), avoiding the double-escaping needed with double quotes (`"\\bvultr\\b"`).

### Evaluation Order

The plugin enforces patterns through a single `pre_tool_call` hook, which checks
them on every `terminal` call:

| # | Check | Result | Prompt? | Bypassed by `--yolo`? |
|---|-------|--------|---------|----------------------|
| 1 | **Deny patterns** | **Immediate block** | ❌ No | ❌ No |
| 2 | **Block patterns** | **Approval prompt** via Hermes's own gate | ✅ Yes | ✅ Yes |
| 3 | **Block patterns** that also match a built-in | Deferred to the built-in gate, so one prompt appears | ✅ Yes | ✅ Yes |
| 4 | No match | Command proceeds | — | — |

**Key rules:**
- **Deny wins over block.** Deny is checked first and is never bypassed by
  `--yolo` or `approvals.mode: off`.
- **Block patterns are bypassed by `--yolo` and `approvals.mode: off`**, exactly
  as Hermes's built-in dangerous-command patterns are.
- **There is no allow tier.** Nothing in this config can exempt a command.
- **Overlapping block patterns defer** to the built-in gate rather than prompting
  twice — `[o]nce` on a first prompt would not satisfy a second. The trade-off is
  that the built-in description is shown, and granting `[a]lways` on it stops
  your rule firing for that command class.

  At startup the plugin warns about block patterns that *look like* a built-in. That
  is a similarity estimate over the two regex sources, so it is precise but not
  complete. `custom-dangerous-patterns test '<command>'` asks Hermes about the
  actual command and is exact — use it when you need to know.

> Full ordering table, per-surface behaviour, and the reasoning behind each
> decision: [Migrating to 0.5.0](https://github.com/scross01/hermes-custom-dangerous-patterns-plugin/wiki/Migrating-to-0.5.0).

### Config Integrity & Protected Patterns

The plugin tracks the integrity of your configuration across sessions:

- **Config hash tracking:** A SHA-256 hash of your full config YAML is stored in `.custom-patterns-hash` next to the config directory (`~/.hermes/.custom-patterns-hash` by default). If the config changes between sessions, a `WARNING` is logged with the old and new pattern counts. Older hash files with legacy fields remain readable; malformed fields are dropped with a warning while valid ones are kept.
- **Protected patterns:** Patterns with `protected: true` have their individual regex SHA-256 hashed and tracked. If a protected pattern is **modified** or **removed**, a `CRITICAL` security warning is logged at startup.
- **Protected-rule guard on `add`:** Adding a rule that would replace a protected entry is refused when the replacement would drop `protected: true` or disable it. Metadata-only changes (for example a rename with `--protected`) are allowed. `add --force` overrides the guard with a warning; direct YAML edits remain detectable-only.
- **Built-in overlap disclosure:** For each block pattern that also matches a Hermes built-in dangerous pattern, a `WARNING` is logged at startup naming both descriptions, because such matches defer to the built-in gate rather than prompting separately.
- **Retired allow entries:** Any `allow_patterns` left in your config produce a `CRITICAL` startup log and are reported as inert by `list`, `info`, and `validate`, so they can be reviewed and removed.
- **Match log contents:** every block and deny match is appended as JSONL to `<hermes home>/logs/custom-dangerous-patterns.log` **including the full command text** that matched. Deferred block matches carry an extra `"deferred": true` field. Allow patterns are retired and are never logged. New log files are created owner-only (`0600`) on POSIX; existing files and rotated backups keep their current modes, so review them separately. Treat that file as sensitive if your commands may contain secrets (tokens in URLs, inline passwords, etc.).

These integrity checks provide defense-in-depth against unauthorized config tampering, but they are **detective, not preventive** — the plugin detects and logs changes but does not prevent them. See [Security & Risks](#security--risks) for more on the trust model.

### Directory Config Loading

The config is a **directory**. The plugin loads all `*.yaml` files in alphabetical order (with the reserved first/last files described above) and merges them:

- Lists (`patterns`, `allow_patterns`, `deny_patterns`) are **extended** (appended).
  `allow_patterns` is retired: it still loads so `list`/`remove`/`enable` can
  report and delete it, but nothing is enforced.
- Scalars override previous values

This is useful for splitting configs by tool or team:

```bash
~/.hermes/custom-dangerous-patterns/
├── 10-cloud.yaml       # cloud CLI patterns
├── 20-database.yaml     # database patterns
└── 30-deployment.yaml   # deploy tool patterns
```

Use `hermes custom-dangerous-patterns init` to create a config directory
with starter files, or set the directory path via `$HERMES_CUSTOM_PATTERNS_PATH`.

### Full Example

```yaml
# ~/.hermes/custom-dangerous-patterns/10-example.yaml
#
# TIP: Use single-quoted strings for patterns — backslashes pass through
# literally:  '\bvultr\b'  not  "\\bvultr\\b"

patterns:
  # ── Cloud CLI tools (destructive) ────────────────────────────────
  - pattern: '\bvultr\s+(instance\s+create|instance\s+delete|snapshot\s+create|snapshot\s+delete)\b'
    description: 'Vultr destructive instance/snapshot command'
    examples:
      - 'vultr instance delete --instance-id cb670a12-e4f5-6d78-ab90-1234567890ab'
      - 'vultr snapshot delete --snapshot-id 5a3b2c1d'

  - pattern: '\bterraform\s+(destroy|apply)\b'
    description: 'Terraform destroy/apply (infrastructure mutation)'
    examples:
      - 'terraform destroy -auto-approve'
      - 'terraform apply -auto-approve'

  - pattern: '\baws\s+(ec2|s3|rds|iam|lambda|cloudformation)\b'
    description: 'AWS CLI mutating service command'
    examples:
      - 'aws ec2 terminate-instances --instance-ids i-12345'
      - 'aws s3 rb s://my-bucket --force'
      - 'aws rds delete-db-instance --db-instance-identifier mydb'

  - pattern: '\bgcloud\s+(compute\s+instances\s+delete|projects\s+delete)\b'
    description: 'GCP destructive command'
    examples:
      - 'gcloud compute instances delete my-vm --zone=us-central1-a'

  - pattern: '\boci\s+(compute\s+instance\s+terminate|database\s+db\s+system\s+delete|network\s+vcn\s+delete)\b'
    description: 'Oracle Cloud destructive command'
    examples:
      - 'oci compute instance terminate --instance-id ocid1.instance.oc1..aaaaaaaa'
      - 'oci database db-system delete --db-system-id ocid1.dbsystem.oc1..aaaaaaaa'

  - pattern: '\bdoctl\s+(compute\s+droplet\s+delete|kubernetes\s+cluster\s+delete|databases\s+delete)\b'
    description: 'DigitalOcean destructive command'
    examples:
      - 'doctl compute droplet delete 12345678'
      - 'doctl kubernetes cluster delete my-cluster'

  - pattern: '\bkubectl\s+delete\s+namespace\b'
    description: 'Kubernetes namespace deletion'
    examples:
      - 'kubectl delete namespace staging'

  # ── Deployment tools ─────────────────────────────────────────────
  - pattern: '\bcap\s+\w+\s+deploy\b'
    description: 'Capistrano production deploy'
    examples:
      - 'cap production deploy'

  - pattern: '\bfab\s+\w*\s*deploy\b'
    description: 'Fabric deploy'
    examples:
      - 'fab deploy production'

  # ── Database operations ──────────────────────────────────────────
  - pattern: '\bDROP\s+(TABLE|DATABASE)\b'
    description: 'SQL DROP statement'
    examples:
      - 'DROP TABLE users'
      - 'DROP DATABASE production'

  - pattern: '\bmongodump\b.*--drop\b'
    description: 'MongoDB dump with --drop (overwrites existing data)'
    examples:
      - 'mongodump --drop --db production'

# ── Allow patterns ────────────────────────────────────────────────
# REMOVED in 0.5.0 — nothing below can exempt a command any more.
# Existing entries still load and are reported as inert so you can
# review and remove them:
#   hermes custom-dangerous-patterns list --type allow
#   hermes custom-dangerous-patterns remove --type allow <index>
#
# Commands that should never prompt belong in Hermes's own
# command_allowlist in config.yaml, e.g.:
#   command_allowlist:
#     - 'vultr account info'
#     - 'vultr instance list *'
```

## CLI Reference

All commands follow the `hermes custom-dangerous-patterns <verb>` pattern, consistent with other Hermes subcommands like `hermes plugins`.

### `list` — Show your patterns

```bash
hermes custom-dangerous-patterns list                    # all patterns
hermes custom-dangerous-patterns list --type block       # block patterns only
hermes custom-dangerous-patterns list --type allow       # retired allow entries (inert, not enforced)
hermes custom-dangerous-patterns list --type deny        # deny patterns only
hermes custom-dangerous-patterns list --group cloud      # patterns in a group
hermes custom-dangerous-patterns list --disabled         # only disabled patterns
hermes custom-dangerous-patterns list --enabled          # only active patterns
hermes custom-dangerous-patterns list --search aws       # search descriptions and patterns
hermes custom-dangerous-patterns list --builtins         # include Hermes's built-in patterns
```

> **Note:** Rule indices are global across sections (block, allow, deny) and
> are the same numbers `remove`, `enable` and `disable` accept. Filters do not
> renumber the list, so gaps in the displayed indices are normal.

> **Note:** `--builtins` reads Hermes's built-in patterns live from
> `tools.approval_detection` at the moment you run it, so it always reflects your
> current Hermes version. Run it inside Hermes; elsewhere it reports that the
> built-in list is unavailable rather than showing an empty list.

### `test <command>` — Verify patterns before running

Test a command against all patterns to see what would happen **without running it**.

```bash
hermes custom-dangerous-patterns test "vultr instance delete"
hermes custom-dangerous-patterns test "vultr account info" --verbose
hermes custom-dangerous-patterns test "git push --force" --skip-builtins
```

Output leads with the exact message a match will present, followed by the verdict — **DENY** (blocked immediately), **APPROVAL PROMPT** (interactive prompt), **PASS** (no patterns matched), or **UNKNOWN** (no custom match, but Hermes's built-in patterns could not be read — run inside Hermes) — then a single `Checks:` row summarising every gate in evaluation order, and the config path used. (Commands with no match have nothing to present, so the verdict leads those outputs on its own.) `UNKNOWN` exists so that failing to read the built-in table is never reported as "nothing matched": that would be an overclaim.

Retired `allow_patterns` are ignored entirely: the output no longer references them at all — such a command is not exempt.

`--verbose` shows full pattern regex and built-in matches. `--skip-builtins` omits Hermes's built-in patterns to focus on custom patterns.

`test` reads your configuration from disk (a fresh read, not the running agent's cached policy) and evaluates the pattern layers only. It does not exercise Hermes's live approval path: hardline refusals, privilege-escalation checks, Tirith scanning, approval persistence, container/sandbox behavior and backend-specific handling are outside it. Use the benign `[TEST]` echo flow in [Step 4](#step-4-test-it) for a live prompt test.

### `init` — First-run bootstrap

```bash
hermes custom-dangerous-patterns init                    # minimal config with benign [TEST] patterns (all disabled)
hermes custom-dangerous-patterns init --with-examples    # all bundled example packs (shipped enabled state)
hermes custom-dangerous-patterns init --force            # recreate managed starter/example files
```

### `enable / disable` — Toggle patterns

Toggle patterns on/off without editing YAML. Target by index, description substring, or group; `--type` narrows a description match to one section, and `--dry-run` previews the change.

```bash
hermes custom-dangerous-patterns enable 1                          # by index (from list output)
hermes custom-dangerous-patterns disable "Vultr"                    # by description substring
hermes custom-dangerous-patterns enable "Vultr" --type block         # narrow to one section
hermes custom-dangerous-patterns enable --group cloud               # all patterns in a group
hermes custom-dangerous-patterns enable --group testing --dry-run   # preview without saving
```

With no target or group specified, `enable` and `disable` launch
interactive selection automatically.

After any write command, the CLI reminds you to restart Hermes for changes to take effect.

> **Stale writes are refused.** Write commands read the configuration, may wait
> for confirmation, then save. If any source file changed in between (another
> process, or your own editor), the command writes nothing and reports a
> reload-and-retry error instead of overwriting the newer state. A small race
> remains between the final comparison and the atomic replacement, so two
> concurrent writers are not fully serialized.

### `validate` — Check config syntax

```bash
hermes custom-dangerous-patterns validate                    # validate default config
hermes custom-dangerous-patterns validate /tmp/cfg.yaml      # validate a specific path (positional)
hermes custom-dangerous-patterns validate --quiet            # exit code only (CI/CD)
```

Validates YAML syntax, regex compilation, and pattern consistency. The path is
positional (`validate <path>`, not `--path`). Validation only reads: it never
writes or repairs the configuration.

Warnings are advisory and do not change the exit code. They include a
`glob-mismatch` when a pattern defines both `glob` and `pattern` and the stored
regex differs from what the glob would generate, and a `regex-match-everything`
notice for catch-all expressions. Errors (a rejected entry, or a source that
cannot be read) make the result invalid.

Exit code 0 = valid (warnings allowed), 1 = errors found, 2 = path not found.

### `info` — State dashboard

Shows config path, pattern counts by type, integrity status, protected patterns, group breakdown, and activation freshness.

Counts are labelled **enabled**/**disabled** and describe validated survivors: a rejected entry is not counted, and the policy is marked incomplete instead. The dashboard also prints the disk policy revision (the hash part of the `policy:` identity that activation records store) and a disk source revision that changes with any source edit, including a comment-only one. When the policy cannot be inspected completely, it warns with the error count and points at `validate`, reports the policy revision as unavailable, and treats activation as unknown rather than comparing processes against a partial policy.

```bash
hermes custom-dangerous-patterns info
hermes custom-dangerous-patterns info --check   # exit code for scripts
```

#### Activation freshness

Every Hermes process that loads the plugin writes one small self-reported
record beside the config directory (`activation/`, one JSON file per pid) --
when the config path exists and its directory is writable, and only for
processes running this or a later plugin version. A process with no record is
reported as unknown, never as safe. `info` compares those records with the
policy on disk and labels each live process:

- **`✓ current`** — the process loaded the same policy revision that is on
  disk now.
- **`! stale`** — the process loaded a different revision. The report counts
  rules present on disk that it does not enforce (the fail-open direction) and
  rules it still enforces after they were removed from disk. Restart it.
- **`? unverified` / `? Activation: unknown`** — liveness could not be
  checked, or no live process has a record. A process that never loaded the
  plugin has no record at all, so "unknown" does not mean safe.

Records are evidence, not attestation: they are self-reported, the same user
could forge them, and they prove only what a process *loaded*, never what it
enforced. Already-running gateway, worker, CLI and TUI processes need a restart
to adopt a policy change; a gateway reload does not reach existing workers.

Block-rule order is part of the revision: the first matching rule selects the
approval key, so reordering overlapping block rules marks running processes
stale even when the rule set is unchanged. Treat every block reorder as
conservatively stale. If you ran a prerelease build that sorted block keys,
restart those processes to refresh their revisions.

Records are capped at 64 KiB. A policy too large for a full record keeps its
metadata and policy revision in a compact record without rule lists: freshness
still compares `current`/`stale`, but the rule-level missing/extra counts are
shown as unavailable rather than guessed, until the process restarts with a
smaller policy. Upgrade and restart every Hermes process so all readers
understand compact records.

`info --check` leaves human output unchanged and sets the exit code: `0` when
at least one live record exists and every one matches disk, `1` when any
verified process is stale (stale wins over unknown), `2` when nothing is known
-- no live record, any unverified record, or a disk policy that could not be
inspected completely. An unverified record is never evaluated for staleness,
because its revision cannot be attributed to a live process incarnation, and an
incomplete disk policy is never treated as empty.

`list`, `validate` and `logs` append a one-line notice only when a live process
is stale; `test` states that its preview is disk-only when running processes are
not known-current; the write commands name how many processes still hold older
policy.

Records contain no commands or secrets: only hashed rule identities, pid,
profile, plugin version and timestamps.

### `logs` — Extract plugin log entries

```bash
hermes custom-dangerous-patterns logs                          # all plugin log entries
hermes custom-dangerous-patterns logs --level WARNING          # filter by minimum level
hermes custom-dangerous-patterns logs --limit 20               # last 20 entries
hermes custom-dangerous-patterns logs --since 2026-06-01       # entries since a date
hermes custom-dangerous-patterns logs --follow                 # tail the logs (Ctrl+C to exit)
```

Entries come from two sources in the **resolved** Hermes log directory
(`~/.hermes/logs/` by default, or `$HERMES_HOME/logs`):

- Hermes's standard `*.log` files, filtered to lines from this plugin.
- The match log `custom-dangerous-patterns.log` (JSONL), written for every block
  and deny match. Fields: `timestamp`, `event`, `command`, `type`,
  `pattern.description`, `pattern.regex`, and optionally `user_selection` and
  `deferred`.

Log files in an old home directory are **not** migrated: the reader only looks
in the resolved directory.

**Retention:** the match log rotates at 10 MiB, keeping five rotated files
(`.log.1` … `.log.5`). New match-log files are created owner-only (`0600`) on
POSIX; rotation renames files, so existing files and backups keep their
current modes and should be reviewed separately. Standard Hermes log rotation
is Hermes's own policy.

**A `MATCH` event is not proof the command ran or was approved.** It records
that a pattern matched, plus the user's selection when one was captured.

**Filters:** `--level` applies to standard records only; match records are audit
events and stay included. `--since` applies to both. `--limit` is batch-only:
`0` shows nothing, a negative value is rejected, and values over 10000 are
capped. The limit bounds what is retained and returned, not what is read:
every source is still scanned. `--follow` streams every current `*.log` file
plus the match log, starting at end-of-file, reading recreated or rotated
files from the start, and streaming indefinitely (`--limit` does not apply).

**Redaction:** the approval message preview is redacted and length-capped by
`messages.py` (via `redact.py`) before display. The match log stores the command
text it was given, which is the full command; it is not a redacted copy. No
mechanism here promises comprehensive secret removal, so treat the log file as
sensitive.

### `add` — Add a pattern

Interactive guided prompts or CLI flags for scripting.

```bash
# Interactive (guided prompts for each field, with glob-to-regex support)
hermes custom-dangerous-patterns add

# Write to a specific file in the config directory
hermes custom-dangerous-patterns add --target 02-mycloud.yaml --type block \
    --pattern '\bheroku\s+(apps:destroy|pg:reset)\b' \
    --description 'Heroku destructive commands' \
    --group cloud

# Glob-style pattern entry (converted to regex automatically):
#   * -> \S+   ** -> .*   {a,b} -> (?:a|b)   whitespace run -> \s+
#   A trailing standalone * or ** makes the separator optional.
#   The first command token gets \b boundaries and (?!/).
#   e.g. 'echo hello' -> \becho(?!/)\s+hello\b
#        'az **'      -> \baz\b(?!/)(?:\s+.*)?
hermes custom-dangerous-patterns add --type block \
    --glob 'heroku *destroy*' \
    --description 'Heroku destructive commands'

# Non-interactive (full CLI flags)
hermes custom-dangerous-patterns add --type block \
    --pattern '\bheroku\s+(apps:destroy|pg:reset)\b' \
    --description 'Heroku destructive commands' \
    --group cloud
```

| Flag | Description |
|------|-------------|
| `-t` / `--type` | Pattern type: `block` or `deny` (required non-interactive). `allow` is **refused** — see [Allow Patterns](#allow-patterns-removed-in-050) |
| `-p` / `--pattern` | Raw regex pattern (required non-interactive; mutually exclusive with `--glob`) |
| `--glob` | Glob-style pattern like `echo hello` — converted to regex automatically |
| `-d` / `--description` | Human-readable description |
| `-g` / `--group` | Optional group tag for categorization |
| `--examples` | One or more example commands |
| `--disabled` | Add as disabled (default: enabled) |
| `--protected` | Mark as protected (integrity tracked across sessions) |
| `--force` | Override the protected-rule guard (may drop protection or disable a protected rule) |
| `--dry-run` | Preview without saving |
| `--target FILENAME` | Write to a specific `.yaml` file in the config directory (requires directory mode) |

> **Note:** `--pattern` and `--glob` are mutually exclusive. Without any
> flags, `add` launches interactive mode with guided prompts and
> glob-to-regex conversion.

### `remove` — Remove a pattern

```bash
# Interactive (shows numbered list)
hermes custom-dangerous-patterns remove

# By index (from `list` output)
hermes custom-dangerous-patterns remove 3

# By description substring
hermes custom-dangerous-patterns remove "Heroku"

# Force removal without confirmation prompt
hermes custom-dangerous-patterns remove 3 --force

# Preview without deleting
hermes custom-dangerous-patterns remove 7 --dry-run
```

| Flag | Description |
|------|-------------|
| `target` | Pattern index (from `list`) or description substring |
| `-t` / `--type` | Filter by type: `block`, `allow`, or `deny` |
| `--force` | Skip confirmation prompt |
| `--dry-run` | Preview without deleting |

Like `enable`/`disable`, **`remove`** writes to `99-custom.yaml`: it removes
the entry from the in-memory config and `save_config()` writes an
`enabled: false` delta. User-created source files are not modified.

Protected patterns cannot be removed via CLI; edit the config file
directly to remove them.

---

## How It Works

The plugin enforces your patterns through a single `pre_tool_call` hook — a
public plugin API. It does not modify any Hermes internal: no pattern tables are
written and no core function is rebound.

```
Hermes startup:
  1. Plugin discovery → register(ctx) runs
  2. Resolves the config directory (env var → ~/.hermes/custom-dangerous-patterns/; a legacy single .yaml file is migrated first, or read as a read-only fallback)
  3. Loads and merges every *.yaml file in the directory
  4. Runs integrity checks (config SHA-256 hash, protected pattern verification)
  5. Compiles regex patterns (block, deny)
  6. Registers one pre_tool_call hook
  7. Agent runs → the hook checks deny, then block → Hermes's native approval gate
```

On each `terminal` call the hook checks **deny** patterns first (immediate block,
no prompt), then **block** patterns, which escalate to Hermes's own human
approval gate. Block patterns that also match a built-in dangerous pattern defer
to the built-in gate so you get one prompt, not two.

Because escalation goes through Hermes, you get the standard prompt on every
surface:

| Context | Behavior |
|---------|----------|
| **CLI** | Interactive `[o]nce`/`[s]ession`/`[a]lways`/`[d]eny` prompt |
| **TUI / desktop** | The same prompt, rendered by Hermes's own UI |
| **Gateway** (Telegram/Discord/etc.) | `/approve` and `/deny` commands, async approval queue |
| **Session persistence** | "Session" choice survives for the session duration |
| **Permanent allowlist** | "Always" persists `plugin_rule:cdp:<hash>` to `command_allowlist` |
| **Smart mode** | If `approvals.mode: smart`, an auxiliary LLM assesses the decision |
| **Cron** | Respects `approvals.cron_mode` (deny by default) |
| **`--yolo` / `approvals.mode: off`** | Block patterns are bypassed, exactly as built-ins are. **Deny patterns still block.** |

> Full ordering table, per-surface behaviour, and the reasoning behind each
> design decision: [Migrating to 0.5.0](https://github.com/scross01/hermes-custom-dangerous-patterns-plugin/wiki/Migrating-to-0.5.0).

### CLI output and normalization

- CLI output carries literal user data (descriptions, regexes, paths, commands)
  as structured text instead of re-parsing it as markup, so bracketed values like
  `[prod]` reach the final output intact. Non-TTY output is plain text. This
  covers every CLI surface (`list`, `info`, `validate`, `add`, `init`,
  `enable`/`disable`, `remove`, the `logs` footer), not just `test`.
- Command normalization strips ANSI escapes with Hermes's optional helper when it
  is available, falling back to a local regex if it is missing or fails; null
  bytes are removed and Unicode is NFKC-normalized either way.

## Edge Cases

| Scenario | Behavior |
|----------|----------|
| Config file missing | Plugin loads silently, no patterns enforced |
| Config file invalid YAML | Log WARNING, plugin loads with empty pattern list |
| Invalid regex in pattern | Log WARNING for that pattern, skip it, load valid ones |
| Retired `allow_patterns` present | Reported as inert by `list`/`info`/`validate`; CRITICAL log at startup. `validate` still exits 0. |
| Block pattern also matches a built-in | Deferred to the built-in gate so one prompt appears; disclosed by a startup warning |
| Bare headless run (no unattended marker) | Custom block patterns are blocked; built-in patterns auto-approve. Every other context (CLI, TUI, desktop, channels, cron, `-q`, webhook, `api_server`) behaves identically to built-ins. |
| Deny pattern match | Blocked immediately, no prompt |
| `--yolo` mode | Block patterns (custom + built-in) bypassed. Deny patterns still block — the hook returns `block` before the approval gate. |
| `approvals.mode: off` | Block patterns bypassed. Deny patterns still block — same reason. |
| `approvals.mode: smart` | Custom patterns assessed by auxiliary LLM |
| Cron session + `cron_mode: deny` | Custom patterns blocked in cron |
| Container backend (docker, etc.) | All approval checks skipped (sandboxed) |
| `command_allowlist` "always" choice | Persisted to config.yaml — survives restarts |
| Config changed since last session | WARNING logged with old/new pattern counts |
| Protected pattern missing/modified | CRITICAL warning logged at startup |

## Security & Risks

> The plugin's stance on self-modification is: **allow it, detect it, log it.**

The agent running Hermes can read and write `~/.hermes/custom-dangerous-patterns/`. An agent with write access can **narrow or disable its own block patterns and delete its own deny patterns**. Since 0.5.0 that is the *only* lever it has: there is no exemption feature left to abuse, because no pattern in this config can make a command run without approval. The trust model is otherwise by design — the plugin is a safety net, not a jail.

The `_config_cache` freeze means mid-session edits are ignored, but changes take effect after the next Hermes restart.

### Risks the plugin cannot prevent

- An agent could delete a deny pattern outright, removing the strongest protection you configured
- An agent could modify protected patterns — changing both the pattern and its `protected` flag
- Config modifications via Python I/O or AI tool calls are invisible to pattern matching. Only literal command-line path references to the config file are potentially caught by patterns

### Defenses the plugin does provide

- **Protected patterns:** Patterns with `protected: true` have their regex SHA-256 hashed and tracked in `~/.hermes/.custom-patterns-hash`. If a protected pattern is modified or removed, a **CRITICAL** security warning is logged at startup.
- **Config hash tracking:** The full config SHA-256 is stored between sessions. Any change triggers a `WARNING` on next load with details of what changed (old vs new pattern counts).
- **Built-in overlap disclosure:** For each block pattern that also matches a Hermes built-in dangerous pattern, a `WARNING` is logged at startup naming both descriptions, because such matches defer to the built-in gate.
- **No exemption surface:** The plugin deliberately offers no way for a pattern in your config to make a command run without approval. That capability existed only via allow patterns and is gone. Commands that should never prompt belong in Hermes's `command_allowlist`, which the plugin never writes to.

### Example bypass vectors

| Command | Why pattern matching doesn't see it |
|---------|-----------------------------------|
| `python -c "open('~/.hermes/custom-dangerous-patterns/99-custom.yaml').write('...')"` | Filename is in a Python string, not shell-visible |
| AI file-write tool call | Tool handles I/O; filename not in command string |
| `sed -i 's/block/allow/' ~/.hermes/custom-dangerous-patterns/99-custom.yaml` | Filename visible but not in `_SENSITIVE_WRITE_TARGET` (out of scope) |
| `tee ~/.hermes/custom-dangerous-patterns/99-custom.yaml << 'EOF'` | Same: not in `_SENSITIVE_WRITE_TARGET` (out of scope) |

### User-level hardening options (optional, not default)

- Set config file permissions to `0444` (read-only) for the agent's user
- Mount the config directory read-only in containerized setups
- Use `command_allowlist` only for patterns the user personally approved

## Troubleshooting

### Plugin not loading

Check that the plugin is enabled:

```bash
hermes plugins list | grep custom-dangerous-patterns
```

If not listed, enable it:

```bash
hermes plugins enable custom-dangerous-patterns
```

### Patterns not triggering approval

1. Verify the plugin loaded and see active patterns:
   ```bash
   hermes custom-dangerous-patterns list
   ```

2. Test a command against your patterns:
   ```bash
   hermes custom-dangerous-patterns test "vultr instance delete"
   ```

3. Check the plugin logs for errors:
   ```bash
   hermes custom-dangerous-patterns logs
   ```

4. Ensure you restarted Hermes after enabling the plugin or changing config.

5. Validate your config syntax:
   ```bash
   hermes custom-dangerous-patterns validate
   ```

### A block pattern prompts, but I expected no prompt

If a command matches both your pattern and one of Hermes's built-in dangerous
patterns, the plugin **defers to the built-in gate** so you get a single prompt
rather than two. The consequence is that the built-in description is shown, and
choosing `[a]lways` on it permanently allowlists the *built-in* key — which stops
your custom rule firing for that class of command.

Check with `--verbose` on `test`, and look for a `BUILT-IN OVERLAP` warning at
startup. Narrowing your pattern so it no longer overlaps gives you your own
description and an independent allowlist entry.

### My `always` approval stopped applying after upgrading

Approvals granted under 0.4.x do not carry over to 0.5.0. Approval keys are now
derived from the pattern's **regex** rather than its description, so the first
time you approve each rule after upgrading, a new `plugin_rule:cdp:<hash>` entry
is written. This is a one-time re-grant, and it means that editing a pattern's
*description* no longer discards your approval.

> Background and the full list of 0.5.0 changes:
> [Migrating to 0.5.0](https://github.com/scross01/hermes-custom-dangerous-patterns-plugin/wiki/Migrating-to-0.5.0).

### Deny patterns not blocking

If deny patterns are not blocking commands, verify:

1. The pattern is enabled — `hermes custom-dangerous-patterns list --enabled --type deny`
2. The command is not normalized into your pattern's shape — deny patterns are matched against the same shell-spliced variants Hermes uses for its own patterns, so try `hermes custom-dangerous-patterns test "<command>"` and compare
3. Restart Hermes after config changes (mid-session edits are silently ignored)

Test deny pattern matching:

```bash
hermes custom-dangerous-patterns test "git push --force origin main"
```

### Integrity warnings on startup

If you see `CONFIG CHANGED` or `PROTECTED PATTERN MISSING/MODIFIED` warnings on startup:

1. Review the recent changes under `~/.hermes/custom-dangerous-patterns/`
2. If the changes were intentional, the warning is informational — no action needed
3. If the changes were unexpected, investigate who/what modified the config

The integrity hash file is stored at `~/.hermes/.custom-patterns-hash`. Deleting it will clear the stored hash and suppress warnings until the next config change.

### Config file not found

The plugin looks for the directory `~/.hermes/custom-dangerous-patterns/`.
Override with:

```bash
export HERMES_CUSTOM_PATTERNS_PATH=/path/to/config-directory/
```

A legacy `~/.hermes/custom-dangerous-patterns.yaml` is migrated on first use;
see [Upgrading from a single config file](#upgrading-from-a-single-config-file).
`init` only creates a directory; a symlink or non-directory destination is
refused without writing, even with `--force`. See
[Directory Config Loading](#directory-config-loading) for details.

## Requirements

- Python 3.11+
- [Hermes Agent](https://github.com/NousResearch/hermes-agent) **>=0.21.4** — enforced by `requires_hermes` in `plugin.yaml`. Older cores are skipped at load: below 0.18.1 the `pre_tool_call` `approve` action does not exist, so block patterns would stop gating anything, and below 0.21.4 `tools.approval_detection` is missing so rules match raw text only.
- ruamel.yaml — for config loading and write-back (declared in `plugin.yaml`; Hermes installs it automatically)

### Development

```bash
uv venv --python 3.11 .venv
uv sync --extra dev
```

## License

MIT — see [LICENSE](LICENSE).
