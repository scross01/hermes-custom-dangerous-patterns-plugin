# Example policy packs

These files are **real policy, not inert samples**. `hermes custom-dangerous-patterns init
--with-examples` copies every `*.yaml` file except `00-test.yaml` into the config directory
with its original enabled state, so review what you enable.

`00-test.yaml` is always written separately by `init`, with both patterns **disabled**.

## What is included

| File | Group(s) | Rule type | Why it exists |
|---|---|---|---|
| `00-test.yaml` | `testing` | block + deny (disabled) | Exercises the prompt and block paths with harmless `echo` commands. |
| `01-cloud.yaml` | `cloud` | block | Gates cloud CLIs (`aws`, `az`, `gcloud`, `vultr`) whose subcommands can create or delete real infrastructure. |
| `02-infra.yaml` | `infra` | block | IaC, configuration management, container runtimes, VM lifecycle and certificate tools. |
| `03-tools.yaml` | `tools` | block | Backup deletion, mirror-delete sync, network scanning, traffic routing, remote control, secret scanning and quarantine. |
| `04-package-managers.yaml` | `package-managers` | block | Global installs and remote package execution, where a package's own scripts run with your privileges. |
| `05-git-write.yaml` | `git-write`, `gh-write` | block | Every git/gh subcommand that writes to a repo or a remote, including option forms that would otherwise slip past. |
| `06-shell-repo-destruction.yaml` | `repo-destroy` | block | Non-git shell commands that delete or truncate repository state. |
| `07-bypass-attempts.yaml` | `bypass` | block | The same writes hidden behind `eval`, `bash -c`, `xargs`, heredocs, `$()`, aliases, `PATH` overrides or homoglyphs. |
| `08-critical-destructive.yaml` | `block-destructive`, `deny-destructive` | block (enabled) + deny (disabled) | A severity switch for irreversible data loss. |

### How severity works

- **Block** rules raise the normal approval prompt (`[o]nce` / `[s]ession` / `[a]lways` /
  `[d]eny`). `--yolo` and `approvals.mode: off` bypass them, exactly as they bypass Hermes's
  built-in patterns.
- **Deny** rules block immediately with no prompt and are not bypassed by `--yolo`.

Only two places ship deny rules: `00-test.yaml` (disabled test rule) and the disabled
`deny-destructive` group in `08-critical-destructive.yaml`.

### The 08 severity switch

`block-destructive` ships enabled and prompts on the ten rules. Leave it
enabled: it is also the state you return to when the deny switch is turned off.

To hard-block the same commands instead:

```bash
hermes custom-dangerous-patterns enable --group deny-destructive
```

Deny is evaluated before block, so this is enough while both groups are on:
the deny copies win and the block copies never prompt. You may disable
`block-destructive` afterwards if you do not want the prompt fallback.

To go back to prompting, restore the block group first and verify it before
disabling deny:

```bash
hermes custom-dangerous-patterns enable --group block-destructive
hermes custom-dangerous-patterns list --group block-destructive --enabled
hermes custom-dangerous-patterns disable --group deny-destructive
```

Stop if the enable or the list check fails: disabling deny without an enabled
block copy would leave those commands ungated. Deny still wins while both
groups are on, so the commands stay hard-blocked during the transition.
Confirm the final state with `hermes custom-dangerous-patterns list` and
restart every Hermes process that loaded the policy; activation is per-process.

## Best practices for writing rules

1. **Anchor the command, not just a word.** Start with `\b<command>` and add `(?!/)` so
   `/opt/<command>/bin` is not mistaken for an invocation: `\bdocker(?!/)`.
2. **Use `\s+` between tokens**, never a literal space. The matcher runs on normalized
   shell variants where whitespace and splicing already changed.
3. **Prefer `pattern:` when the flag can be the first argument.** A glob needs a token on
   both sides of `**`, so `docker run ** --privileged` cannot match
   `docker run --privileged ubuntu`. The examples use regexes for exactly this reason.
4. **Match flags by presence, not position.** A fixed flag order is a bypass:
   `rm .git -rf` and `rm --recursive --force .git` both delete the repo. Use lookaheads
   (see the `rm` rules).
5. **Cover aliases and container forms.** `docker container run` is still `docker run`;
   `--volume` is `-v`; `--del` is `--delete`.
6. **One subcommand per rule.** Brace globs like `{install,uninstall}` can defer half their
   matches to a Hermes built-in while staying live on the other half, with no warning.
7. **Prefer block for judgment calls, deny only for irreversible loss.** A prompt that
   annoys is recoverable; a deny that blocks routine cleanup is not (and `--force` cannot
   override deny).
8. **Keep regexes linear.** Avoid nested unbounded quantifiers (`(?:.*)*`). Under
   `re.DOTALL`, `.*` crosses newlines - use `[^\n]` for a single line. On Python 3.11+ an
   atomic group `(?>...)` contains pathological backtracking (see the heredoc rule).
9. **Remember first match wins.** Deny rules are evaluated first, then block rules, each in
   filename order (`99-custom.yaml` always last in 0.6.0). A narrower rule in a later file
   is shadowed by a generic rule in an earlier one.

   A worked example: `05-git-write.yaml` loads before `07-bypass-attempts.yaml`, and its
   rules search the whole command string, so a wrapper is gated by 05, not 07:

   | Command | First matching rule |
   |---|---|
   | `eval 'git commit -m x'` | 05 `[GIT_WRITE] Block git commit` |
   | `bash -c 'git commit -m x'` | 05 `[GIT_WRITE] Block git commit` |
   | `xargs git commit` | 05 `[GIT_WRITE] Block git commit` |

   07's wrapper rules do match those strings (the tests assert it), but they are consulted
   only when nothing earlier matched. With both packs loaded you get 05's generic prompt;
   07 exists for installs that load it alone. Deny is checked before block, so an enabled
   deny rule (the `deny-destructive` group in 08) still wins over both.
10. **Use lowercase, dashed group names.** `--group` is an exact, case-sensitive match, so
    `--group GIT_WRITE` and `--group git-write` are different groups.
11. **Test before enabling.** `hermes custom-dangerous-patterns test '<command>'` uses the
    same matcher and message builder as the runtime, and says when a rule defers to a
    built-in. Watch the startup `BUILT-IN OVERLAP` warning too.
12. **Use single-quoted YAML strings** for patterns so backslashes pass through literally:
    `'\bgit\b'`, not `"\\bgit\\b"`.
13. **Keep test patterns harmless.** Scope file operations to `/tmp/`, use `test_` table
    names, and never put a real credential or destructive command in an example.

## Verification

The repository's `tests/test_examples_ruleset.py` loads these files and asserts that rules
match the commands they are named for, that no rule is shadowed, that bypass forms are
covered, that the heredoc rule stays linear on pathological input, and that
`08-critical-destructive.yaml` keeps its block and deny groups in sync.
