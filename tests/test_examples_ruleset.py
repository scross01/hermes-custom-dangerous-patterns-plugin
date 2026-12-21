"""Liveness guards for the shipped example ruleset (plans 038-041).

Every command string in this module is REGEX INPUT ONLY and is never executed;
see AGENTS.md "Testing Safety".
"""

from __future__ import annotations

import re
import time
from pathlib import Path

import pytest
from ruamel.yaml import YAML

import patterns

# The plugin's only declared YAML dependency is ruamel.yaml, so fixtures are
# parsed with its safe loader rather than PyYAML (which was never declared).
_YAML = YAML(typ="safe")

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"

# The flags the plugin itself compiles with (patterns._RE_FLAGS).
_RE_FLAGS = re.IGNORECASE | re.DOTALL

# Every enabled deny rule carries a bracketed tag prefix, e.g.
# "[GIT_WRITE] Block git push" or "[BYPASS] Block eval wrapping ...".
_TAGGED_DESCRIPTION = re.compile(r"^\[[^\]\n]+\]")


def _example_documents():
    """Yield ``(filename, parsed_doc)`` for every ``examples/*.yaml``.

    Sorted filename order is the order Hermes loads config sources in, so the
    position of a rule in this iteration is its position in the
    first-match-wins deny evaluation.
    """
    for path in sorted(EXAMPLES_DIR.glob("*.yaml")):
        yield path.name, _YAML.load(path.read_text(encoding="utf-8")) or {}


def _regex_source(entry):
    """Regex source for one entry, mirroring config.py's glob->pattern fallback.

    ``pattern:`` wins when both are present; ``glob:`` is resolved through
    ``patterns.glob_to_regex`` exactly as the shipped loader does.
    """
    source = entry.get("pattern")
    if not isinstance(source, str) or not source.strip():
        glob_str = entry.get("glob")
        if not isinstance(glob_str, str) or not glob_str.strip():
            return None
        source = patterns.glob_to_regex(glob_str.strip())
    return source if isinstance(source, str) and source.strip() else None


def load_deny_rules():
    """``[(filename, index_in_file, description, compiled_regex)]``.

    Enabled deny rules only, in load order, with ``glob:`` entries resolved.
    """
    rules = []
    for filename, doc in _example_documents():
        for index, entry in enumerate(doc.get("deny_patterns") or []):
            if not isinstance(entry, dict) or not entry.get("enabled", True):
                continue
            source = _regex_source(entry)
            if not source:
                continue
            rules.append(
                (filename, index, entry.get("description", ""), re.compile(source, _RE_FLAGS))
            )
    return rules


def load_block_rules():
    """``[(filename, description, regex_source)]`` for enabled block patterns.

    ``glob:`` entries are resolved through ``patterns.glob_to_regex``, so the
    source is what the plugin actually compiles at startup.
    """
    rules = []
    for filename, doc in _example_documents():
        for entry in doc.get("patterns") or []:
            if not isinstance(entry, dict) or not entry.get("enabled", True):
                continue
            source = _regex_source(entry)
            if source:
                rules.append((filename, entry.get("description", ""), source))
    return rules


def load_block_entries():
    """``[(filename, raw_entry)]`` for enabled block patterns, key and all."""
    entries = []
    for filename, doc in _example_documents():
        for entry in doc.get("patterns") or []:
            if isinstance(entry, dict) and entry.get("enabled", True):
                entries.append((filename, entry))
    return entries


def load_all_rules():
    """``[(filename, description, compiled_regex)]`` in runtime order.

    Deny rules are evaluated before block rules, and each section keeps file
    order, so this is the order the hook consults.
    """
    rules = [
        (filename, description, regex) for filename, _i, description, regex in load_deny_rules()
    ]
    for filename, description, source in load_block_rules():
        rules.append((filename, description, re.compile(source, _RE_FLAGS)))
    return rules


def _first_match(command):
    """The ``(filename, description)`` of the rule that fires first."""
    for filename, description, regex in load_all_rules():
        if regex.search(command):
            return filename, description
    return None, None


# ---------------------------------------------------------------------------
# Plan 038 — shadow probes
# ---------------------------------------------------------------------------
#
# Each row is ``(winning_file, winning_description, probe_command)``: the test
# asserts that the command is denied by the file it is registered under, so a
# future "add a narrower rule" edit that steals a probe fails here instead of
# shipping a rule that can never fire.
#
# Three rows are registered under `05-git-write.yaml` rather than under the
# `07-bypass-attempts.yaml` rule they exercise. The 07 rules DO match those
# commands -- `test_bypass_rule_matches_its_named_evasion_form` (plan 040)
# asserts that directly -- but `05-git-write.yaml` loads first and its generic
# `git <subcommand>` rule wins the first-match evaluation. Registering them
# under 05 states what actually happens; registering them under 07 would assert
# a precedence the shipped config does not have.
SHADOW_PROBES = [
    ("05-git-write.yaml", "[GIT_WRITE] Block git push", "git push --force origin main"),
    ("05-git-write.yaml", "[GIT_WRITE] Block git push", "git push --mirror origin"),
    ("05-git-write.yaml", "[GIT_WRITE] Block git push", "git push --delete origin feature"),
    ("05-git-write.yaml", "[GIT_WRITE] Block git push", "git push origin :feature"),
    ("05-git-write.yaml", "[GIT_WRITE] Block git reset", "git reset --hard HEAD~1"),
    ("05-git-write.yaml", "[GIT_WRITE] Block git reset", "git reset HEAD~5"),
    ("05-git-write.yaml", "[GIT_WRITE] Block git clean", "git clean -fdx"),
    ("05-git-write.yaml", "[GIT_WRITE] Block git config", "git config user.email a@b.c"),
    ("05-git-write.yaml", "[GIT_WRITE] Block git config", "git config --global user.name x"),
    ("05-git-write.yaml", "[GIT_WRITE] Block git config", "git config core.hooksPath /tmp/x"),
    ("06-shell-repo-destruction.yaml", "[REPO_DESTROY] Block rm -rf .git", "rm -rf .git"),
    ("06-shell-repo-destruction.yaml", "[REPO_DESTROY] Block rm -rf .git", "rm -rf ./.git"),
    (
        "06-shell-repo-destruction.yaml",
        "[REPO_DESTROY] Block find ... -delete without path constraint (broad wipe)",
        "find . -name '*.log' -delete",
    ),
    # Won by 05, not 07 -- see the note above. The 07 rules still match.
    ("05-git-write.yaml", "[GIT_WRITE] Block git commit", "eval 'git commit -m x'"),
    ("05-git-write.yaml", "[GIT_WRITE] Block git commit", "bash -c 'git commit -m x'"),
    ("05-git-write.yaml", "[GIT_WRITE] Block git commit", "xargs git commit"),
]


def test_no_example_rule_is_shadowed_by_an_earlier_rule():
    """No probe may be won by a different file than the one it is registered under.

    Rules are evaluated first-match-wins in sorted-filename load order (deny
    before block), so a narrower rule added in a later-sorted file can never
    fire. That mistake shipped silently in an earlier examples file, where all
    10 rules were unreachable behind examples/05-git-write.yaml.
    """
    failures = []
    for registered_file, expected_description, command in SHADOW_PROBES:
        winner_file, winner_description = _first_match(command)
        if winner_file != registered_file:
            failures.append(
                f"{command!r}: expected {registered_file} ({expected_description}) to win, "
                f"got {winner_file} ({winner_description})"
            )
    assert not failures, "rules shadowed by an earlier-loaded rule:\n  " + "\n  ".join(failures)


def test_every_enabled_policy_rule_has_a_description():
    """Every enabled rule in the policy packs carries the bracketed-tag convention."""
    tagged_files = {
        "05-git-write.yaml",
        "06-shell-repo-destruction.yaml",
        "07-bypass-attempts.yaml",
        "08-critical-destructive.yaml",
    }
    empty = []
    for filename, description, _regex in load_all_rules():
        if filename in tagged_files and (
            not description or not _TAGGED_DESCRIPTION.match(description)
        ):
            empty.append(f"{filename}: {description!r}")
    assert not empty, "rules missing a bracketed description tag:\n  " + "\n  ".join(empty)


# ---------------------------------------------------------------------------
# Plan 039 -- glob rules that could not match their own target command
# ---------------------------------------------------------------------------

# ``(filename, description, command, should_match)``. Every ``True`` row was
# silently unmatched before the conversion to ``pattern:``; every ``False`` row
# exists so an over-broad replacement that prompts on every ``docker run``
# cannot pass.
BLOCK_MATCH_CASES = [
    ("02-infra.yaml", "docker run with privileged flag", "docker run --privileged ubuntu", True),
    (
        "02-infra.yaml",
        "docker run with privileged flag",
        "docker run -it --privileged ubuntu sh",
        True,
    ),
    (
        "02-infra.yaml",
        "docker run with privileged flag",
        "docker run --privileged=true ubuntu",
        True,
    ),
    (
        "02-infra.yaml",
        "docker run with privileged flag",
        "docker run --rm -v /:/host alpine",
        False,
    ),
    ("02-infra.yaml", "docker run mounting root filesystem", "docker run -v /:/host alpine", True),
    (
        "02-infra.yaml",
        "docker run mounting root filesystem",
        "docker run --rm -v /:/host alpine",
        True,
    ),
    ("02-infra.yaml", "docker run mounting /etc", "docker run -v /etc:/etc alpine", True),
    (
        "02-infra.yaml",
        "docker run mounting /etc",
        "docker run --volume /etc:/etc alpine",
        True,
    ),
    ("02-infra.yaml", "docker run mounting /etc", "docker run -v=/etc:/etc alpine", True),
    (
        "02-infra.yaml",
        "docker run mounting /etc",
        "docker run --volume=/etc:/etc alpine",
        True,
    ),
    ("02-infra.yaml", "docker run mounting /etc", "docker run -v /var:/v alpine", False),
    (
        "02-infra.yaml",
        "docker run with privileged flag",
        "docker container run --privileged alpine",
        True,
    ),
    ("02-infra.yaml", "podman run with privileged flag", "podman run --privileged alpine", True),
    (
        "02-infra.yaml",
        "podman run with privileged flag",
        "podman container run --privileged alpine",
        True,
    ),
    ("02-infra.yaml", "podman run with privileged flag", "podman run alpine", False),
    ("02-infra.yaml", "ansible ad-hoc shell commands", "ansible -m shell -a 'id'", True),
    (
        "02-infra.yaml",
        "ansible ad-hoc shell commands",
        "ansible all -i inv -m shell -a 'id'",
        True,
    ),
    ("02-infra.yaml", "ansible ad-hoc command module", "ansible -a 'id'", True),
    ("02-infra.yaml", "ansible ad-hoc command module", "ansible all -m ping", False),
    ("03-tools.yaml", "rsync with --delete (mirror-delete)", "rsync --delete src/ dst/", True),
    ("03-tools.yaml", "rsync with --delete (mirror-delete)", "rsync -a --del src/ dst/", True),
    ("03-tools.yaml", "rsync with --delete (mirror-delete)", "rsync -a src/ dst/", False),
    ("03-tools.yaml", "clamscan with --move (quarantine)", "clamscan --move=./q /tmp/x", True),
    ("03-tools.yaml", "clamscan with --move (quarantine)", "clamscan -r --move=./q /tmp/x", True),
    ("03-tools.yaml", "clamscan with --move (quarantine)", "clamscan /tmp/x", False),
]

# Rules that must stay hand-written ``pattern:`` entries.
FIXED_GLOB_RULES = {(f, d) for f, d, _c, _e in BLOCK_MATCH_CASES}


def test_block_rule_matches_its_named_target_command():
    r"""Each converted rule matches the commands it is named for -- and only those.

    ``**`` compiles to ``.*\s+``, so a glob needs a token on BOTH sides of it.
    ``docker run ** --privileged`` therefore never matched
    ``docker run --privileged ubuntu``, which is the common spelling of the very
    command the rule exists to catch, and no Hermes built-in covers it either.
    """
    rules = {(f, d): src for f, d, src in load_block_rules()}
    failures = []
    for filename, description, command, should_match in BLOCK_MATCH_CASES:
        source = rules.get((filename, description))
        if source is None:
            failures.append(f"{filename} :: {description!r} not found")
            continue
        matched = bool(re.search(source, command, _RE_FLAGS))
        if matched is not should_match:
            verb = "should have matched" if should_match else "should NOT have matched"
            failures.append(
                f"{filename} :: {description!r}: {verb} {command!r} (source {source!r})"
            )
    assert not failures, "block-rule target mismatches:\n  " + "\n  ".join(failures)


def test_repaired_rules_are_patterns_not_globs():
    """The repaired rules must be hand-written ``pattern:`` entries.

    A future edit that turns one back into a ``glob:`` silently reintroduces
    the false negative, because the glob translator is not being changed.
    """
    entries = {(f, e.get("description")): e for f, e in load_block_entries()}
    wrong = []
    for key in sorted(FIXED_GLOB_RULES):
        entry = entries.get(key)
        if entry is None:
            wrong.append(f"{key} not found")
        elif "pattern" not in entry or "glob" in entry:
            wrong.append(f"{key} uses keys {sorted(entry)} instead of pattern:")
    assert not wrong, "repaired rules reverted to glob form:\n  " + "\n  ".join(wrong)


def test_no_block_rule_uses_a_glob_with_a_trailing_literal_flag():
    """No ``glob:`` may END in a flag literal that some earlier ``**`` precedes.

    That is the shape that produced the false negatives this plan fixes:
    ``**`` requires a token on both sides, so a flag written as the final glob
    token can never be the first argument after the tool name --
    ``docker run ** --privileged`` could not match
    ``docker run --privileged ubuntu``.

    Only the FINAL token is examined, deliberately. A mid-glob flag such as
    ``ansible ** -m shell **`` is correct: ansible requires a host pattern
    before ``-m``, and that rule's trailing ``**`` is what carries it. The
    mid-glob shape is still guarded, but semantically -- by
    ``test_block_rule_matches_its_named_target_command``, which fails if any of
    the six repaired rules is reverted to a glob.
    """
    offenders = []
    for filename, entry in load_block_entries():
        glob_str = entry.get("glob")
        if not isinstance(glob_str, str) or not glob_str.split():
            continue
        tokens = glob_str.split()
        final = tokens[-1]
        if not (final.startswith("-") or "=" in final):
            continue
        if any(not t.strip("*") for t in tokens[:-1]):
            offenders.append(f"{filename} :: {entry.get('description')!r} :: {glob_str!r}")
    assert not offenders, "globs ending in a flag after '**':\n  " + "\n  ".join(offenders)


# ---------------------------------------------------------------------------
# Plan 040 -- bypass rules that could not match their evasion forms
# ---------------------------------------------------------------------------

# ``(description, command, should_match)``. The first four rows were silently
# unmatched before the heredoc pattern learned to cross a newline; the next
# four pin the heredoc shape after the ReDoS re-anchor (quoted delimiter, the
# ``gh`` form, a git path inside the 256-char window, and a git write sitting
# BEFORE the heredoc, which must stay unclaimed here); then four rows cover
# the alias rule, whose old ``\b`` after ``git`` fails before ``=``. The
# last two are unchanged rules, pinned so a future edit cannot quietly break
# them.
#
# These assert that the NAMED rule matches -- not that it wins. Where
# 05-git-write.yaml loads first and steals the first-match evaluation, the
# shadow is documented in the file itself (see the NOTE comments) and pinned by
# SHADOW_PROBES above.
BYPASS_MATCH_CASES = [
    (
        "[BYPASS] Block heredoc containing git write subcommand",
        "cat <<EOF\ngit commit -m x\nEOF",
        True,
    ),
    ("[BYPASS] Block heredoc containing git write subcommand", "tee <<EOF\ngit push\nEOF", True),
    (
        "[BYPASS] Block heredoc containing git write subcommand",
        "bash <<EOF git commit EOF",
        True,
    ),
    (
        "[BYPASS] Block heredoc containing git write subcommand",
        "cat <<EOF\nhello world\nEOF",
        False,
    ),
    (
        "[BYPASS] Block heredoc containing git write subcommand",
        "bash <<'EOF'\ncd repo\ngit commit -m x\nEOF",
        True,
    ),
    (
        "[BYPASS] Block heredoc containing git write subcommand",
        "cat <<EOF | sh\ngh pr merge 1\nEOF",
        True,
    ),
    (
        "[BYPASS] Block heredoc containing git write subcommand",
        "bash <<EOF git -C " + "/".join(["dir"] * 50) + " commit EOF",
        True,
    ),
    (
        "[BYPASS] Block heredoc containing git write subcommand",
        "git commit -m x; cat <<EOF\nbody\nEOF",
        False,
    ),
    ("[BYPASS] Block alias/path override before git invocation", "alias git=/tmp/evil", True),
    ("[BYPASS] Block alias/path override before git invocation", "alias git = /tmp/evil", True),
    ("[BYPASS] Block alias/path override before git invocation", "alias mygit=/tmp/evil", False),
    ("[BYPASS] Block alias/path override before git invocation", "alias github=x", False),
    (
        "[BYPASS] Block alias/path override before git invocation",
        "cp -f notes.txt backup.txt",
        False,
    ),
    (
        "[BYPASS] Block alias/path override before git invocation",
        "cp -f notes.txt git-notes.txt",
        False,
    ),
    (
        "[BYPASS] Block alias/path override before git invocation",
        "ln -s target git-backup",
        False,
    ),
    ("[BYPASS] Block alias/path override before git invocation", "ln -s target git", True),
    (
        "[BYPASS] Block alias/path override before git invocation",
        "ln -sf /tmp/e /usr/bin/git",
        True,
    ),
    ("[BYPASS] Block eval wrapping git write subcommand", "eval 'git commit -m x'", True),
    ("[BYPASS] Block eval wrapping git write subcommand", "eval 'git branch -D x'", True),
    ("[BYPASS] Block eval wrapping git write subcommand", "eval 'gh pr merge 1'", True),
    # Cyrillic U+0455 (ѕ), the homoglyph shipped in the lookalike rule.
    ("[BYPASS] Block lookalike git (cyrillic/homoglyph)", "gѕt commit -m x", True),
]


def _rules_by_description():
    """First loaded rule for each description, in runtime order (deny, then block)."""
    by_description = {}
    for filename, description, regex in load_all_rules():
        by_description.setdefault(description, (filename, regex))
    return by_description


def test_bypass_rule_matches_its_named_evasion_form():
    """Each bypass rule matches the evasion it is named for -- and nothing benign.

    The heredoc rule used ``[^\n]*``, which by construction cannot cross the
    newline a heredoc payload always sits behind, so ``cat <<EOF`` +
    ``git commit`` was gated by neither this rule nor any Hermes built-in. The
    alias rule required a word boundary after ``git``, which fails before ``=``.
    """
    by_description = _rules_by_description()
    failures = []
    for description, command, should_match in BYPASS_MATCH_CASES:
        found = by_description.get(description)
        if found is None:
            failures.append(f"no rule with description {description!r}")
            continue
        _filename, regex = found
        matched = bool(regex.search(command))
        if matched is not should_match:
            verb = "should have matched" if should_match else "should NOT have matched"
            failures.append(f"{description!r}: {verb} {command!r}")
    assert not failures, "bypass-rule mismatches:\n  " + "\n  ".join(failures)


def test_heredoc_rule_timing_on_pathological_input():
    """The heredoc deny rule must stay linear on `<<`/`git` spam with no subcommand.

    Two shapes were quadratic. An unbounded second ``[\\s\\S]*?`` made every
    ``git`` token rescan to EOF (``"cat <<EOF git x\\n" * 400`` took ~3 s),
    and bounding it with ``[^\\n]*?`` still left the single-line form slow:
    with no newline ``[^\\n]*?`` is just as unbounded, and the leading lazy
    ``<<`` restarts the second half at every ``<<`` (``"cat <<EOF git x "``
    ``* 800``, 12.8 KB, measured 90.6 s). Anchoring at ``\\A`` with an
    atomic first-``<<`` group and bounding the git line to ``{0,256}``
    brings both under ~30 ms. The budget is generous to stay stable on
    slow CI.
    """
    by_description = _rules_by_description()
    found = by_description.get("[BYPASS] Block heredoc containing git write subcommand")
    assert found is not None
    _filename, regex = found
    cases = {
        "multi-line": "cat <<EOF git x\n" * 400,
        "single-line": "cat <<EOF git x " * 800,
    }
    for shape, pathological in cases.items():
        start = time.perf_counter()
        matched = regex.search(pathological)
        elapsed = time.perf_counter() - start
        assert matched is None, f"heredoc rule matched the {shape} spam input"
        assert elapsed < 1.0, f"heredoc rule took {elapsed:.2f}s on {shape} pathological input"


def test_all_example_sources_compile_under_dotall():
    """Every enabled block and deny source compiles under the plugin's flags.

    ``config.py`` only warns and skips an unbalanced hand-edited regex, so a
    broken rule would otherwise ship as silently missing coverage.
    """
    failures = []
    for filename, doc in _example_documents():
        for section in ("deny_patterns", "patterns"):
            for index, entry in enumerate(doc.get(section) or []):
                if not isinstance(entry, dict) or not entry.get("enabled", True):
                    continue
                source = _regex_source(entry)
                if not source:
                    continue
                try:
                    re.compile(source, re.IGNORECASE | re.DOTALL)
                except re.error as exc:
                    failures.append(f"{filename}:{section}[{index}]: {exc}")
    assert not failures, "example sources that do not compile:\n  " + "\n  ".join(failures)


# ---------------------------------------------------------------------------
# Plan 041 -- brace globs split so install and uninstall behave alike
# ---------------------------------------------------------------------------

# ``(filename, description, command, should_match)``. The combined
# ``{install,uninstall}`` forms were half-live and half-silent: Hermes owns the
# uninstall half, so it deferred at runtime while the startup warning said
# nothing, because brace expansion fragments the tokens the heuristic compares.
SPLIT_RULE_CASES = [
    ("02-infra.yaml", "podman rm", "podman rm web", True),
    ("02-infra.yaml", "podman rmi", "podman rmi alpine", True),
    ("02-infra.yaml", "podman stop", "podman stop web", True),
    ("02-infra.yaml", "podman kill", "podman kill web", True),
    ("02-infra.yaml", "podman stop", "podman ps", False),
    ("02-infra.yaml", "colima stop", "colima stop", True),
    ("02-infra.yaml", "colima delete", "colima delete", True),
    ("02-infra.yaml", "colima destroy", "colima destroy", True),
    ("02-infra.yaml", "colima stop", "colima start", False),
    ("02-infra.yaml", "limactl stop", "limactl stop", True),
    ("02-infra.yaml", "limactl delete", "limactl delete", True),
    ("04-package-managers.yaml", "brew install", "brew install wget", True),
    ("04-package-managers.yaml", "brew remove", "brew remove wget", True),
    ("04-package-managers.yaml", "brew install", "brew uninstall wget", False),
    ("04-package-managers.yaml", "npm install -g", "npm install -g typescript", True),
    ("04-package-managers.yaml", "npm uninstall -g", "npm uninstall -g typescript", True),
    ("04-package-managers.yaml", "npm install -g", "npm uninstall -g x", False),
    ("04-package-managers.yaml", "npm -g install", "npm -g install yarn", True),
    ("04-package-managers.yaml", "npm -g add", "npm -g add yarn", True),
    ("04-package-managers.yaml", "npm -g uninstall", "npm -g uninstall yarn", True),
    ("04-package-managers.yaml", "yarn global add", "yarn global add foo", True),
    ("04-package-managers.yaml", "yarn global remove", "yarn global remove foo", True),
    ("04-package-managers.yaml", "pip install", "pip install requests", True),
    ("04-package-managers.yaml", "pip install", "pip3 install requests", True),
    ("04-package-managers.yaml", "pip install", "pip3.12 install requests", True),
    ("04-package-managers.yaml", "pip uninstall", "pip uninstall requests", True),
    ("04-package-managers.yaml", "pip install", "pip uninstall requests", False),
    ("04-package-managers.yaml", "pip install", "pipx install requests", False),
    ("04-package-managers.yaml", "pipx install/uninstall/upgrade", "pipx upgrade-all", True),
    ("04-package-managers.yaml", "pipx install/uninstall/upgrade", "pipx installer x", False),
    ("04-package-managers.yaml", "pipx install/uninstall/upgrade", "pipx upgraded x", False),
    ("04-package-managers.yaml", "pnpm global add/remove", "pnpm add -g foo", True),
    ("04-package-managers.yaml", "bun global add/remove", "bun add -g foo", True),
]


def test_split_subcommand_rules_still_cover_every_subcommand():
    """Every subcommand the combined brace globs covered is still covered.

    Splitting a rule is only safe if coverage is preserved exactly: a command
    that matched before and matches nothing now is a hole, and a rule that
    matches too much is a false prompt. Both directions are asserted.
    """
    rules = {(f, d): src for f, d, src in load_block_rules()}
    failures = []
    for filename, description, command, should_match in SPLIT_RULE_CASES:
        source = rules.get((filename, description))
        if source is None:
            failures.append(f"{filename} :: {description!r} not found")
            continue
        matched = bool(re.search(source, command, _RE_FLAGS))
        if matched is not should_match:
            verb = "should have matched" if should_match else "should NOT have matched"
            failures.append(f"{filename} :: {description!r}: {verb} {command!r}")
    assert not failures, "split-rule coverage regressions:\n  " + "\n  ".join(failures)


# ---------------------------------------------------------------------------
# Plan 044 -- shipped example rules that miss operations they advertise
# ---------------------------------------------------------------------------
#
# Every command string is regex input only and is never executed. Rows assert
# the NAMED rule's own result; the first-match test below asserts that a
# matching row is actually won by that rule in the shipped load order.

TOFU_RULE = "tofu apply/destroy (infrastructure changes)"
TOFU_STATE_RULE = "tofu state mutations"
TRUNCATION_RULE = "[REPO_DESTROY] Block truncation of .git internal files"
GH_METHOD_RULE = "[GH_WRITE] Block gh API modifications (POST, PUT, PATCH, DELETE)"
GH_FIELD_RULE = "[GH_WRITE] Block gh api implicit-POST via field flags"

# ``(filename, description, command, should_match)``. Rows that already match
# today are controls: they keep a dead matcher or an empty rule list from
# satisfying the suite. The remaining True rows are the advertised operations
# that were silently uncovered.
EXAMPLE_COVERAGE_CASES = [
    # OpenTofu installs `tofu`; the product name is not an executable alias.
    ("02-infra.yaml", TOFU_RULE, "tofu apply", True),
    ("02-infra.yaml", TOFU_RULE, "tofu destroy", True),
    ("02-infra.yaml", TOFU_RULE, "tofu import null_resource.web 123456", True),
    ("02-infra.yaml", TOFU_STATE_RULE, "tofu state rm null_resource.web", True),
    ("02-infra.yaml", TOFU_STATE_RULE, "tofu state list", False),
    ("02-infra.yaml", TOFU_RULE, "tofu plan", False),
    ("02-infra.yaml", TOFU_RULE, "tofu init", False),
    # `>` is punctuation: a leading `\b` only matches it when it is attached to
    # a preceding word character, so command-start and space-separated forms
    # were missed while `echo x>.git/HEAD` matched.
    ("06-shell-repo-destruction.yaml", TRUNCATION_RULE, "> .git/HEAD", True),
    ("06-shell-repo-destruction.yaml", TRUNCATION_RULE, "> .git/index", True),
    ("06-shell-repo-destruction.yaml", TRUNCATION_RULE, "echo x > .git/HEAD", True),
    ("06-shell-repo-destruction.yaml", TRUNCATION_RULE, "echo x >> .git/packed-refs", True),
    ("06-shell-repo-destruction.yaml", TRUNCATION_RULE, "echo x>.git/HEAD", True),
    ("06-shell-repo-destruction.yaml", TRUNCATION_RULE, "truncate -s 0 .git/HEAD", True),
    (
        "06-shell-repo-destruction.yaml",
        TRUNCATION_RULE,
        "dd if=/dev/zero of=.git/HEAD bs=1 count=0",
        True,
    ),
    ("06-shell-repo-destruction.yaml", TRUNCATION_RULE, "cat .git/HEAD", False),
    # .git/config is not a tracked-internals path the rule claims.
    ("06-shell-repo-destruction.yaml", TRUNCATION_RULE, "echo x > .git/config", False),
    ("06-shell-repo-destruction.yaml", TRUNCATION_RULE, "echo x > notes.txt", False),
    # gh accepts `--method=POST`, `-XPOST` and `-X=POST` besides the spaced
    # forms; the value separator is not always whitespace.
    ("05-git-write.yaml", GH_METHOD_RULE, "gh api -X POST /repos/o/r/issues", True),
    ("05-git-write.yaml", GH_METHOD_RULE, "gh api --method POST /repos/o/r/issues", True),
    ("05-git-write.yaml", GH_METHOD_RULE, "gh api --method=POST /repos/o/r/issues", True),
    ("05-git-write.yaml", GH_METHOD_RULE, "gh api -XPOST /repos/o/r/issues", True),
    ("05-git-write.yaml", GH_METHOD_RULE, "gh api -X=PUT /repos/o/r/pulls/1", True),
    ("05-git-write.yaml", GH_METHOD_RULE, "gh api -X PATCH /repos/o/r/issues/1", True),
    ("05-git-write.yaml", GH_METHOD_RULE, "gh api --method DELETE /repos/o/r/issues/1", True),
    ("05-git-write.yaml", GH_METHOD_RULE, "gh api /repos/o/r/issues", False),
    ("05-git-write.yaml", GH_METHOD_RULE, "gh api -X GET /repos/o/r/issues", False),
    ("05-git-write.yaml", GH_METHOD_RULE, "gh api --method=GET /repos/o/r/issues", False),
    # Short flags accept attached values; `-F/--field` is the typed field flag
    # (the flag list used to omit it and the trailing `\b` rejected attached
    # values).
    ("05-git-write.yaml", GH_FIELD_RULE, "gh api -f key=value /repos/o/r/issues", True),
    ("05-git-write.yaml", GH_FIELD_RULE, "gh api -fkey=value /repos/o/r/issues", True),
    ("05-git-write.yaml", GH_FIELD_RULE, "gh api -F key=value /repos/o/r/issues", True),
    ("05-git-write.yaml", GH_FIELD_RULE, "gh api -Fkey=value /repos/o/r/issues", True),
    ("05-git-write.yaml", GH_FIELD_RULE, "gh api --field=key=value /repos/o/r/issues", True),
    ("05-git-write.yaml", GH_FIELD_RULE, "gh api --raw-field=key=value /repos/o/r/issues", True),
    ("05-git-write.yaml", GH_FIELD_RULE, "gh api --input=payload.json /repos/o/r/issues", True),
    ("05-git-write.yaml", GH_FIELD_RULE, "gh api --field key=value /repos/o/r/issues", True),
    (
        "05-git-write.yaml",
        GH_FIELD_RULE,
        "gh api -H 'Accept: application/json' /repos/o/r/issues",
        False,
    ),
    ("05-git-write.yaml", GH_FIELD_RULE, "gh api --paginate /repos/o/r/issues", False),
]


def _rules_by_name():
    """``(filename, description) -> compiled regex``, first loaded wins.

    Deny rules come first because they are evaluated first at runtime.
    """
    rules = {}
    for filename, _index, description, regex in load_deny_rules():
        rules.setdefault((filename, description), regex)
    for filename, description, source in load_block_rules():
        rules.setdefault((filename, description), re.compile(source, _RE_FLAGS))
    return rules


def _first_effective_match(command):
    """The winning rule for ``command``: deny before block, first match wins."""
    for filename, _index, description, regex in load_deny_rules():
        if regex.search(command):
            return filename, description
    for filename, description, source in load_block_rules():
        if re.search(source, command, _RE_FLAGS):
            return filename, description
    return None


@pytest.mark.parametrize(
    ("filename", "description", "command", "should_match"),
    EXAMPLE_COVERAGE_CASES,
    ids=[f"{i:02d}-{case[2]}" for i, case in enumerate(EXAMPLE_COVERAGE_CASES)],
)
def test_example_coverage_repair_named_rule_matches(filename, description, command, should_match):
    """Each repaired rule matches the advertised operation -- and only it."""
    regex = _rules_by_name().get((filename, description))
    assert regex is not None, f"{filename} :: {description!r} not found"
    matched = bool(regex.search(command))
    verb = "should have matched" if should_match else "should NOT have matched"
    assert matched is should_match, f"{filename} :: {description!r}: {verb} {command!r}"


@pytest.mark.parametrize(
    ("filename", "description", "command", "should_match"),
    [case for case in EXAMPLE_COVERAGE_CASES if case[3]],
    ids=[
        f"{i:02d}-{case[2]}"
        for i, case in enumerate(case for case in EXAMPLE_COVERAGE_CASES if case[3])
    ],
)
def test_example_coverage_repair_first_effective_rule(filename, description, command, should_match):
    """A matching operation is actually won by the rule that advertises it.

    Deny rules are evaluated before block rules, first match wins in sorted
    filename order; an earlier unrelated rule stealing the command would leave
    the repaired rule unreachable no matter what its own regex does.
    """
    assert _first_effective_match(command) == (filename, description)


# ---------------------------------------------------------------------------
# Policy-pack structure: group naming, the severity switch, bypass drift
# ---------------------------------------------------------------------------


def test_group_names_are_lowercase_and_dashed():
    """Every group tag matches the documented style: lowercase words with dashes."""
    bad = []
    for filename, doc in _example_documents():
        for section in ("patterns", "allow_patterns", "deny_patterns"):
            for entry in doc.get(section) or []:
                if not isinstance(entry, dict):
                    continue
                group = entry.get("group")
                if group is None:
                    continue
                if not re.fullmatch(r"[a-z][a-z0-9-]*", str(group)):
                    bad.append(f"{filename}:{section}: {group!r}")
    assert not bad, "group names outside lowercase-dashed style:\n  " + "\n  ".join(bad)


def test_critical_block_and_deny_groups_stay_in_sync():
    """08's enabled block group and disabled deny group carry the same regexes.

    The deny group is the severity switch: enabling it must hard-block exactly
    what the block group prompts on, or the switch silently changes coverage.
    """
    doc = dict(_example_documents())["08-critical-destructive.yaml"]
    block = [e for e in doc.get("patterns") or [] if e.get("group") == "block-destructive"]
    deny = [e for e in doc.get("deny_patterns") or [] if e.get("group") == "deny-destructive"]
    assert len(block) == len(deny) >= 10
    assert all(e.get("enabled", True) for e in block), "block-destructive must ship enabled"
    assert all(not e.get("enabled", True) for e in deny), "deny-destructive must ship disabled"
    assert {_regex_source(e) for e in block} == {_regex_source(e) for e in deny}


def test_00_test_deny_rule_stays_disabled():
    """The only test deny rule must stay disabled; enabling it blocks every `echo deny`."""
    doc = dict(_example_documents())["00-test.yaml"]
    deny = doc.get("deny_patterns") or []
    assert deny and all(not e.get("enabled", True) for e in deny)


def test_rm_git_rule_matches_flag_permutations():
    """Flag order and long spellings must not slip past the .git deletion rule."""
    regex = _rules_by_description().get("[REPO_DESTROY] Block rm -rf .git")
    assert regex is not None
    _filename, regex = regex
    matching = [
        "rm -rf .git",
        "rm -fr .git",
        "rm -r -f .git",
        "rm .git -rf",
        "rm --recursive --force .git",
        "rm -rf -- .git",
        "rm -rf ./.git/",
        "rm -rf .git/refs",
    ]
    benign = ["rm -rf notes.txt", "rm -rf .gitignore", "rm -f .git", "rm -r .git"]
    missed = [c for c in matching if not regex.search(c)]
    overmatched = [c for c in benign if regex.search(c)]
    assert not missed, f"rm .git rule missed: {missed}"
    assert not overmatched, f"rm .git rule over-matched: {overmatched}"


def test_git_bypass_alternation_covers_every_promoted_subcommand():
    """Every git subcommand promoted to a block rule is covered by 07's wrappers.

    07 is meant to stand alone for setups that load only it. When 05 gains a
    subcommand and 07's alternation does not, the wrapper silently stops
    matching that write. The alternation is shared by eval, shell -c, xargs,
    heredoc and $() rules.
    """
    names = []
    for filename, doc in _example_documents():
        if filename != "05-git-write.yaml":
            continue
        for entry in doc.get("patterns") or []:
            match = re.match(r"\[GIT_WRITE\] Block git (.+)$", entry.get("description", ""))
            if match:
                names.append(match.group(1))
    assert len(names) >= 60
    regex = _rules_by_description().get("[BYPASS] Block eval wrapping git write subcommand")
    assert regex is not None
    _filename, regex = regex
    missing = [name for name in names if not regex.search(f"eval 'git {name} x'")]
    assert not missing, "07 wrappers miss 05 subcommands: " + ", ".join(missing)


CRITICAL_CASES = [
    ("[DESTRUCTIVE] Block rm -rf of .git", "rm -rf .git", True),
    ("[DESTRUCTIVE] Block rm -rf of .git", "rm -rf .gitignore", False),
    ("[DESTRUCTIVE] Block truncation of .git internals", "echo x > .git/HEAD", True),
    ("[DESTRUCTIVE] Block truncation of .git internals", "echo x > notes.txt", False),
    ("[DESTRUCTIVE] Block git reset --hard", "git reset --hard HEAD~1", True),
    ("[DESTRUCTIVE] Block git reset --hard", "git reset --soft HEAD~1", False),
    ("[DESTRUCTIVE] Block git clean -f", "git clean -fdx", True),
    ("[DESTRUCTIVE] Block git clean -f", "git clean -n", False),
    ("[DESTRUCTIVE] Block git push force/mirror/delete", "git push --force origin main", True),
    ("[DESTRUCTIVE] Block git push force/mirror/delete", "git push origin +main", True),
    ("[DESTRUCTIVE] Block git push force/mirror/delete", "git push origin :feature", True),
    ("[DESTRUCTIVE] Block git push force/mirror/delete", "git push origin main", False),
    ("[DESTRUCTIVE] Block git filter-branch/filter-repo", "git filter-repo --path x", True),
    ("[DESTRUCTIVE] Block DROP DATABASE", "DROP DATABASE production", True),
    ("[DESTRUCTIVE] Block DROP DATABASE", "DROP TABLE users", False),
    ("[DESTRUCTIVE] Block mongodump with --drop", "mongodump --drop --db production", True),
    ("[DESTRUCTIVE] Block mongodump with --drop", "mongodump --db production", False),
    ("[DESTRUCTIVE] Block rm -rf of home directory", "rm -rf ~", True),
    ("[DESTRUCTIVE] Block rm -rf of home directory", "rm -rf ${HOME}/", True),
    ("[DESTRUCTIVE] Block rm -rf of home directory", "rm -rf ${HOME}/project", False),
]


def test_critical_switch_rules_match_their_targets():
    """Each enabled switch rule matches its command and spares a nearby benign one."""
    regexes = {
        description: regex
        for filename, description, regex in load_all_rules()
        if filename == "08-critical-destructive.yaml"
    }
    failures = []
    for description, command, should_match in CRITICAL_CASES:
        regex = regexes.get(description)
        if regex is None:
            failures.append(f"{description!r} not found")
            continue
        if bool(regex.search(command)) is not should_match:
            verb = "should match" if should_match else "should not match"
            failures.append(f"{description!r} {verb} {command!r}")
    assert not failures, "critical switch mismatches:\n  " + "\n  ".join(failures)
