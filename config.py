"""Configuration loading for custom-dangerous-patterns plugin.

Loads the policy directory ~/.hermes/custom-dangerous-patterns/, validates
the schema, and returns a structured config dict. Caches the result
per-process so repeated reads during pattern injection are free.

A legacy single YAML file is migrated into the directory on first resolution
(see _migrate_legacy_source); if migration fails it remains a read-only
fallback. The config path can be overridden via the
HERMES_CUSTOM_PATTERNS_PATH env var.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import stat
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

_DEFAULT_CONFIG_FILENAME = "custom-dangerous-patterns.yaml"
_HASH_FILENAME = ".custom-patterns-hash"
_ENV_OVERRIDE = "HERMES_CUSTOM_PATTERNS_PATH"

# Reserved migration output. Enumerated first so migrated entries keep the
# baseline precedence the legacy sibling had in combined mode.
_MIGRATED_FILENAME = "00-legacy.yaml"
_MIGRATION_MARKER_PREFIX = "# custom-dangerous-patterns: migrated from "

# Module-level cache — loaded once per process, never stale within a run.
_config_cache: dict[str, Any] | None = None
# Inspection behind the cached policy: describes the last real disk read, so
# registration can disclose a partial load without reading the disk again.
_last_inspection: ConfigInspection | None = None
# One-shot resolution result: migration is attempted at most once per process.
_migration_result: Path | None = None

_KNOWN_SECTIONS = ("patterns", "allow_patterns", "deny_patterns")

# One configuration revision: ordered ``(source, digest)`` pairs captured from
# the exact reads that produced a loaded config. ``None`` means the source
# could not be read. Kept out of the serialized policy and the runtime cache.
ConfigRevision = tuple[tuple[Path, str | None], ...]


# ---------------------------------------------------------------------------
# Inspection report
# ---------------------------------------------------------------------------


@dataclass
class ConfigDiagnostic:
    """One problem found while inspecting configuration sources.

    ``source`` is the path of the file the problem came from (None when the
    problem is not tied to one file), ``section`` is one of the known policy
    sections, and ``index`` is the zero-based entry index inside that section.
    Messages describe only the location and error class; they never embed raw
    input values.
    """

    severity: str
    source: str | None
    section: str | None
    index: int | None
    code: str
    message: str


@dataclass
class ConfigInspection:
    """Result of inspecting every configuration source for one path.

    ``config`` is the validated three-section policy (valid survivors only),
    ``raw`` the merged raw mapping kept for compatibility, ``diagnostics``
    every rejected source or entry, and ``complete`` is False whenever a
    source could not be read or a schema error was reported. ``revision``
    records the ordered sources and their content digests exactly as read.
    """

    config: dict[str, Any]
    raw: dict[str, Any] | None
    diagnostics: list[ConfigDiagnostic]
    complete: bool
    revision: ConfigRevision = ()


# ---------------------------------------------------------------------------
# Path resolution
# ---------------------------------------------------------------------------


def _resolve_config_path_plain() -> Path:
    """Return the config path before legacy migration.

    An env override that names a file is returned as-is so migration can
    normalize it. A missing YAML-shaped path already means its suffixless
    directory.
    """
    env_path = os.environ.get(_ENV_OVERRIDE, "").strip()
    if env_path:
        candidate = Path(env_path).expanduser()
        if candidate.is_dir():
            return candidate
        if candidate.is_file() or candidate.is_symlink():
            return candidate
        if candidate.suffix.lower() in (".yaml", ".yml"):
            return candidate.with_suffix("")
        return candidate

    try:
        from hermes_constants import get_hermes_home

        hermes_home = get_hermes_home()
    except ImportError:
        hermes_home = Path.home() / ".hermes"

    single_file = hermes_home / _DEFAULT_CONFIG_FILENAME
    if single_file.is_file() or single_file.is_symlink():
        return single_file
    return hermes_home / "custom-dangerous-patterns"


def _migration_marker(source: Path) -> str:
    """Return the ownership marker for a migrated file."""
    return f"{_MIGRATION_MARKER_PREFIX}{source}\n"


def _with_migration_marker(source_text: str, source: Path) -> str:
    """Prepend the marker after any leading YAML directives."""
    lines = source_text.splitlines(keepends=True)
    insert_at = 0
    while insert_at < len(lines) and lines[insert_at].startswith("%"):
        insert_at += 1
    return "".join(lines[:insert_at]) + _migration_marker(source) + "".join(lines[insert_at:])


def legacy_config_source(path: Path) -> Path | None:
    """Return the un-migrated single-file source for *path*, if any.

    For a directory this is the combined-mode sibling; for a file it is the
    file itself. ``init`` uses this to refuse before creating a directory
    that would change combined policy.
    """
    path = Path(path)
    if path.is_dir():
        sibling = _sibling_config_file(path)
        if sibling != path and (sibling.is_file() or sibling.is_symlink()):
            return sibling
        return None
    if path.is_file() or path.is_symlink():
        return path
    return None


def _policy_signature(policy: dict[str, Any]) -> dict[str, list[str]]:
    """Return a comparable multiset signature for each known section."""
    return {
        section: sorted(
            json.dumps(_normalized_for_compare(entry), sort_keys=True, default=str)
            for entry in policy.get(section, [])
        )
        for section in _KNOWN_SECTIONS
    }


def _entry_signatures(policy: dict[str, Any]) -> list[tuple[str, str]]:
    """Return one ``(section, normalized entry)`` signature per entry."""
    return [
        (
            section,
            json.dumps(_normalized_for_compare(entry), sort_keys=True, default=str),
        )
        for section in _KNOWN_SECTIONS
        for entry in policy.get(section, [])
    ]


def _log_collapsed_duplicates(policy: dict[str, Any]) -> None:
    """Report identities that directory dedup will collapse after migration."""
    collapsed = 0
    for section in _KNOWN_SECTIONS:
        identities = [_pattern_key(entry) for entry in policy.get(section, [])]
        collapsed += len(identities) - len(set(identities))
    if collapsed:
        logger.warning(
            "custom-dangerous-patterns: migration collapses %d duplicate "
            "pattern(s); directory loading keeps the last occurrence",
            collapsed,
        )


def _migration_marker_in_head(text: str, source: Path) -> bool:
    """Whether the head of *text* names *source* as its migration origin.

    The marker follows any leading YAML directive lines, so the head is
    checked rather than requiring it at byte zero.
    """
    head = "".join(text.splitlines(keepends=True)[:3])
    return _migration_marker(source) in head


def _migration_target_state(target: Path, source: Path) -> str:
    """Classify the reserved migration target as absent or already complete."""
    if not target.exists():
        return "absent"
    if target.is_symlink() or not target.is_file():
        raise OSError(f"refusing to migrate into {target}: not a regular file")

    text = target.read_text(encoding="utf-8")
    if not _migration_marker_in_head(text, source):
        raise OSError(
            f"refusing to migrate into {target}: it already exists and was "
            "not written by this migration"
        )

    source_inspection = _inspect_config(source)
    target_inspection = _inspect_config(target)
    if not source_inspection.complete or not target_inspection.complete:
        raise OSError(f"refusing to migrate into {target}: cannot verify its contents")

    available = Counter(_entry_signatures(target_inspection.config))
    required = Counter(_entry_signatures(source_inspection.config))
    if any(available[key] < count for key, count in required.items()):
        raise OSError(
            f"refusing to migrate into {target}: it is missing entries from "
            f"{source}; review it manually"
        )
    return "complete"


def _rename_legacy_source(source: Path) -> None:
    """Move *source* to the first free non-YAML backup name."""
    backup = source.with_name(source.name + ".migrated")
    counter = 1
    while backup.exists() or backup.is_symlink():
        backup = source.with_name(f"{source.name}.migrated.{counter}")
        counter += 1
    source.rename(backup)
    logger.info("custom-dangerous-patterns: migrated %s to backup %s", source, backup)


def _legacy_source_and_target(candidate: Path) -> tuple[Path | None, Path]:
    """Return the exact legacy source to migrate and its intended destination.

    An explicit file keeps its own identity and migrates to its suffixless
    directory. A directory keeps itself as the destination and only ever
    considers its own combined sibling, so a dotted directory name is never
    truncated into an unrelated baseline.
    """
    candidate = Path(candidate)
    if candidate.is_dir():
        sibling = _sibling_config_file(candidate)
        if sibling != candidate and (sibling.is_file() or sibling.is_symlink()):
            return sibling, candidate
        return None, candidate
    if candidate.is_file() or candidate.is_symlink():
        return candidate, candidate.with_suffix("")
    return None, candidate


def _migrate_legacy_source(candidate: Path) -> Path:
    """Migrate the legacy single file for *candidate* into its directory.

    Returns the effective directory on success or when there is nothing to
    migrate. Raises OSError when migration is impossible; the caller keeps a
    read-only fallback so policy is never silently lost.
    """
    source, target_dir = _legacy_source_and_target(candidate)
    if source is None:
        return candidate

    if source.is_symlink():
        raise OSError(f"refusing to migrate symlink {source}")
    if not source.is_file():
        raise OSError(f"refusing to migrate non-file {source}")
    if source.suffix.lower() not in (".yaml", ".yml"):
        raise OSError(
            f"cannot migrate {source}: only .yaml/.yml single-file configs "
            "are supported; point HERMES_CUSTOM_PATTERNS_PATH at a directory"
        )

    if target_dir.exists() and not target_dir.is_dir():
        raise OSError(f"cannot migrate {source}: {target_dir} is not a directory")
    if target_dir.is_symlink():
        raise OSError(f"refusing to migrate into symlink directory {target_dir}")

    source_text = source.read_bytes().decode("utf-8")
    if not source_text.strip():
        target_dir.mkdir(parents=True, exist_ok=True)
        _rename_legacy_source(source)
        return target_dir

    source_inspection = _inspect_config(source)
    if not source_inspection.complete:
        raise OSError(f"refusing to migrate {source}: it contains configuration errors")

    created_dir = not target_dir.exists()
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / _MIGRATED_FILENAME
    try:
        state = _migration_target_state(target, source)
        # Include the exact selected source so the comparison sees the policy
        # the operator actually had, even when it is not the directory's
        # sibling (an explicit policy.yml beside policy/).
        before = _inspect_config(target_dir, include_source=source)
        if state == "absent":
            _atomic_write_text(target, _with_migration_marker(source_text, source))
        # Exclude only that exact path: a directory child sharing the legacy
        # basename is an independent source.
        after = _inspect_config(target_dir, exclude_source=source)
        if _policy_signature(before.config) != _policy_signature(after.config):
            if state == "absent":
                target.unlink(missing_ok=True)
            raise OSError(
                "migrated policy would differ from the current effective "
                "policy; source kept in place"
            )
    except BaseException:
        if created_dir:
            try:
                target_dir.rmdir()
            except OSError:
                pass
        raise

    _log_collapsed_duplicates(source_inspection.config)
    _rename_legacy_source(source)
    return target_dir


def _resolve_config_path() -> Path:
    """Return the effective config directory, migrating a legacy file once.

    Resolution order:
      1. HERMES_CUSTOM_PATTERNS_PATH (normalized to a directory)
      2. ~/.hermes/custom-dangerous-patterns/ (directory)
      3. ~/.hermes/custom-dangerous-patterns.yaml (legacy source, migrated)

    Migration is attempted at most once per process. If it fails, the legacy
    source stays readable as a documented fallback and the failure is logged;
    resolution never raises out of startup.
    """
    global _migration_result
    if _migration_result is not None:
        return _migration_result

    candidate = _resolve_config_path_plain()
    try:
        result = _migrate_legacy_source(candidate)
    except Exception as exc:
        logger.critical(
            "custom-dangerous-patterns: could not migrate legacy config %s: %s. "
            "Continuing with a read-only legacy fallback.",
            candidate,
            exc,
        )
        if candidate.suffix.lower() in (".yaml", ".yml") and not candidate.is_dir():
            target = candidate.with_suffix("")
            # Prefer the directory only when it still exposes the selected
            # file as its combined sibling: then the policy stays readable and
            # CLI delta writes keep working. An explicit policy.yml (or a
            # dotted policy.prod.yaml) is not that sibling, so falling back to
            # the directory would silently drop its rules; keep the file.
            if target.is_dir() and _sibling_config_file(target) == candidate:
                result = target
            else:
                result = candidate
        else:
            result = candidate

    shared = _shared_dotted_baseline(result)
    if shared is not None and shared.is_file():
        logger.warning(
            "custom-dangerous-patterns: retaining 0.5.x baseline %s read-only for "
            "dotted directory %s. Review the merged rules with list.",
            shared,
            result,
        )
    _migration_result = result
    return result


def resolve_config_path() -> Path:
    """Public API for path resolution.

    Same as _resolve_config_path but importable by CLI modules.
    """
    return _resolve_config_path()


def get_config_path_display(path: Path | None = None) -> str:
    """Return a human-readable description of the config path.

    The supported model is a directory. A regular file is shown as the
    read-only legacy fallback used while migration cannot complete. *path*
    defaults to the resolved configuration path; callers that already
    resolved it pass it in so they describe the same path they read.
    """
    if path is None:
        path = _resolve_config_path()
    if path.is_dir():
        try:
            yaml_files = _directory_yaml_files(path)
        except OSError:
            return f"{path} (unreadable)"
        return f"{path} ({len(yaml_files)} files)"
    if path.is_file():
        return f"{path} (legacy single-file fallback; migration did not complete)"
    return str(path)


# ---------------------------------------------------------------------------
# YAML loading (lazy import — yaml is optional at module level)
# ---------------------------------------------------------------------------


def _empty_config() -> dict[str, Any]:
    """Return an empty three-section policy mapping."""
    return {"patterns": [], "allow_patterns": [], "deny_patterns": []}


def _add_diagnostic(
    diagnostics: list[ConfigDiagnostic] | None,
    severity: str,
    source: Path | str | None,
    section: str | None,
    index: int | None,
    code: str,
    message: str,
) -> None:
    """Append one inspection diagnostic when a sink was supplied."""
    if diagnostics is None:
        return
    diagnostics.append(
        ConfigDiagnostic(
            severity=severity,
            source=str(source) if source is not None else None,
            section=section,
            index=index,
            code=code,
            message=message,
        )
    )


def _diagnostics_complete(diagnostics: list[ConfigDiagnostic]) -> bool:
    """An inspection is complete when no error-level diagnostic was recorded."""
    return not any(d.severity == "error" for d in diagnostics)


def _read_yaml_source(
    path: Path,
    revision: list[tuple[Path, str | None]] | None = None,
) -> tuple[dict[str, Any] | None, list[ConfigDiagnostic]]:
    """Read one YAML file, returning its mapping (or None) plus diagnostics.

    This is the internal reader used by :func:`inspect_config`; it never
    recurses back through :func:`_load_single_yaml`. When *revision* is given,
    the content digest of this exact read is appended to it (``None`` when the
    source could not be read), so a caller can later prove the file did not
    change between parsing and writing.
    """
    diagnostics: list[ConfigDiagnostic] = []

    if not path.is_file():
        logger.debug("custom-dangerous-patterns: config not found at %s", path)
        _add_diagnostic(
            diagnostics,
            "error",
            path,
            None,
            None,
            "source-missing",
            "configuration source not found",
        )
        if revision is not None:
            revision.append((path, None))
        return None, diagnostics

    try:
        from ruamel.yaml import YAML
    except ImportError:
        logger.warning(
            "custom-dangerous-patterns: ruamel.yaml not installed -- cannot load config. "
            "Install the ruamel.yaml package to enable config support."
        )
        _add_diagnostic(
            diagnostics,
            "error",
            path,
            None,
            None,
            "yaml-unavailable",
            "the YAML parser is not installed",
        )
        return None, diagnostics

    try:
        data = path.read_bytes()
        text = data.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        logger.warning(
            "custom-dangerous-patterns: failed to read config at %s: %s",
            path,
            exc,
        )
        _add_diagnostic(
            diagnostics,
            "error",
            path,
            None,
            None,
            "source-unreadable",
            f"configuration source could not be read ({type(exc).__name__})",
        )
        if revision is not None:
            revision.append((path, None))
        return None, diagnostics

    if revision is not None:
        # Digest the exact bytes, not the decoded text: text newline
        # translation would make an unchanged CRLF file look modified.
        revision.append((path, _bytes_digest(data)))

    try:
        yaml = YAML(typ="safe")
        raw = yaml.load(text)
    except Exception as exc:
        logger.warning(
            "custom-dangerous-patterns: failed to parse config at %s: %s",
            path,
            exc,
        )
        _add_diagnostic(
            diagnostics,
            "error",
            path,
            None,
            None,
            "yaml-invalid",
            f"configuration source is not valid YAML ({type(exc).__name__})",
        )
        return None, diagnostics

    if raw is None:
        # An empty or comment-only document is a valid empty mapping, exactly
        # as the other readers treat it (the CLI overlay, append and remove).
        # Only an actual scalar/list document is a root-type error.
        return {}, diagnostics

    if not isinstance(raw, dict):
        logger.warning(
            "custom-dangerous-patterns: config at %s is not a YAML mapping (got %s)",
            path,
            type(raw).__name__,
        )
        _add_diagnostic(
            diagnostics,
            "error",
            path,
            None,
            None,
            "root-not-mapping",
            f"YAML root must be a mapping, got {type(raw).__name__}",
        )
        return None, diagnostics

    return raw, diagnostics


def _load_single_yaml(path: Path) -> dict[str, Any] | None:
    """Parse a single YAML file. Returns None on missing/unreadable/invalid."""
    raw, _diagnostics = _read_yaml_source(path)
    return raw


def _sibling_config_file(path: Path) -> Path:
    """Return the combined-mode sibling ``.yaml`` file for a config path.

    Only a YAML suffix is replaced. ``Path.stem`` would truncate any other
    dotted name (``policy.prod`` -> ``policy``) and silently attach an
    unrelated ``policy.yaml`` to the selected path.
    """
    name = path.name
    if path.suffix.lower() in (".yaml", ".yml"):
        name = name[: -len(path.suffix)]
    return path.parent / (name + ".yaml")


def _shared_dotted_baseline(path: Path) -> Path | None:
    """Retain the 0.5.x stem sibling only for a literal directory override.

    policy.prod/ and policy.dev/ can share policy.yaml. Never migrate that
    shared file into either directory. An explicit policy.prod.yaml override
    did not use this baseline, even after it resolves to policy.prod/.

    Once policy.yaml has been migrated into policy/00-legacy.yaml, that
    migration output is the same shared baseline: it is the exact reserved
    file, not reached through a symlink, and carrying policy.yaml's own
    ownership marker. Other files in that directory (including the CLI
    override) and ``*.migrated`` backups are never imported this way. A
    candidate that exists but cannot be read is still returned: an
    unverifiable baseline must surface as an unreadable source, never look
    like no baseline.
    """
    override = os.environ.get(_ENV_OVERRIDE, "").strip()
    if not path.suffix or not override or Path(override).expanduser() != path:
        return None
    if not path.is_dir():
        return None
    shared = path.parent / (path.stem + ".yaml")
    if shared == _sibling_config_file(path):
        return None
    if shared.exists() or shared.is_symlink():
        return shared if shared.is_file() else None

    migrated = path.parent / path.stem / _MIGRATED_FILENAME
    if migrated.parent.is_symlink() or migrated.is_symlink() or not migrated.is_file():
        return None
    try:
        text = migrated.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        # The marker cannot be verified, but dropping the file would make a
        # broken shared baseline indistinguishable from no baseline: the
        # dotted policy would silently lose those rules and inspection would
        # report a complete read. Surface it as an unreadable source instead,
        # so diagnostics and the write refusal stay honest.
        logger.warning(
            "custom-dangerous-patterns: cannot verify the migration marker in %s: %s. "
            "Treating it as an unreadable shared baseline.",
            migrated,
            exc,
        )
        return migrated
    if not _migration_marker_in_head(text, shared):
        return None
    return migrated


def _directory_yaml_files(path: Path) -> list[Path]:
    """Return *path*'s ``*.yaml`` members in filename order.

    Enumeration failures propagate as :class:`OSError`: an unreadable policy
    directory must be reported as unreadable, never mistaken for an empty one.
    """
    return [path / name for name in sorted(os.listdir(path)) if name.endswith(".yaml")]


def _order_config_sources(
    path: Path, candidates: list[Path], baseline: Path | None = None
) -> list[Path]:
    """Order *candidates* by the precedence used to read *path*'s config.

    The shared 0.5.x dotted-directory baseline precedes the exact
    sibling ``<name>.yaml``, then the reserved migration output
    ``00-legacy.yaml``, then ordinary directory members by filename, and the
    reserved CLI override ``99-custom.yaml`` last.

    *baseline* is an extra legacy source that occupies the same slot as the
    migration output: inspection before a migration can compare the exact
    selected file against the ``00-legacy.yaml`` written in its place.

    Pure ordering: nothing is stat'ed, read or created, so a proposed write
    target can be placed in the same coordinate system as the real sources.
    Duplicates keep their first occurrence.
    """
    sibling = _sibling_config_file(path)
    shared = _shared_dotted_baseline(path)

    def rank(source: Path) -> tuple[int, str]:
        if source == shared:
            return -1, source.name
        if source == sibling:
            return 0, source.name
        if baseline is not None and source == baseline:
            return 1, source.name
        if source.parent == path:
            if source.name == _MIGRATED_FILENAME:
                return 1, source.name
            if source.name == _CLI_WRITE_FILENAME:
                return 3, source.name
        return 2, source.name

    return sorted(dict.fromkeys(candidates), key=rank)


def _config_source_files(
    path: Path,
    exclude_filename: str | None = None,
    *,
    include_source: Path | None = None,
    exclude_source: Path | None = None,
) -> list[Path]:
    """Enumerate configuration sources in effective precedence order.

    A single file is its own only source; that branch is the read-only
    fallback while legacy migration cannot complete. A directory contributes
    any shared dotted baseline, the exact legacy sibling (same fallback),
    then the reserved migration file ``00-legacy.yaml``, then every other
    ``*.yaml`` file sorted by name, and finally the reserved CLI override file
    (``99-custom.yaml``) last: the reserved file must win even when another
    member sorts after it lexically. *exclude_filename* drops that basename
    from the result (used to inspect the user baseline without CLI deltas).
    *include_source* adds one exact legacy file at the baseline slot, and
    *exclude_source* drops one exact path: migration compares the selected
    source against the file written in its place without excluding an
    unrelated child that happens to share its basename.

    Missing paths yield no sources; enumeration is never recursive. A
    directory that cannot be enumerated raises :class:`OSError` instead of
    looking empty. Ordering itself lives in :func:`_order_config_sources` so
    write prediction cannot drift from this read order.
    """
    path = Path(path)
    if path.is_file():
        if path.name == exclude_filename or path == exclude_source:
            return []
        return [path]
    if not path.is_dir():
        return []

    candidates: list[Path] = []
    shared = _shared_dotted_baseline(path)
    if shared is not None and shared.is_file():
        candidates.append(shared)
    sibling = _sibling_config_file(path)
    if sibling.is_file():
        candidates.append(sibling)
    for candidate in _directory_yaml_files(path):
        if candidate.is_file():
            candidates.append(candidate)
    if include_source is not None and include_source.is_file():
        candidates.append(include_source)
    return [
        source
        for source in _order_config_sources(path, candidates, baseline=include_source)
        if source.name != exclude_filename and source != exclude_source
    ]


# ---------------------------------------------------------------------------
# Source revisions (read/write race detection)
# ---------------------------------------------------------------------------


def _bytes_digest(data: bytes) -> str:
    """Content digest of bytes already read from a source."""
    return hashlib.sha256(data).hexdigest()


def _file_digest(path: Path) -> str | None:
    """Content digest of *path* now, or None when it cannot be read."""
    try:
        return _bytes_digest(path.read_bytes())
    except OSError:
        return None


def _current_source_revision(path: Path) -> ConfigRevision:
    """Enumerate *path*'s sources now and digest their current bytes.

    Uses the same source order as loading, so a created, removed, renamed or
    rewritten source always changes the tuple. An individual unreadable source
    is recorded as ``None`` instead of aborting: the comparison reports a
    conflict and the caller's normal error handling decides what to do. An
    unreadable config directory cannot be enumerated at all, so its
    :class:`OSError` propagates and the stale-write verification refuses the
    write.
    """
    path = Path(path)
    if path.is_dir():
        sources = _config_source_files(path)
    elif path.is_file():
        sources = [path]
    else:
        return ()
    return tuple((source, _file_digest(source)) for source in sources)


_ABSENT_SOURCE = object()


def _describe_revision_change(expected: ConfigRevision, current: ConfigRevision) -> str:
    """Human-readable list of source changes between two revisions."""
    before = dict(expected)
    after = dict(current)
    changes = []
    for source in sorted(before.keys() | after.keys(), key=str):
        old = before.get(source, _ABSENT_SOURCE)
        new = after.get(source, _ABSENT_SOURCE)
        if old == new:
            continue
        if old is _ABSENT_SOURCE:
            changes.append(f"created {source}")
        elif new is _ABSENT_SOURCE:
            changes.append(f"removed {source}")
        elif new is None:
            changes.append(f"unreadable {source}")
        elif old is None:
            changes.append(f"readable {source}")
        else:
            changes.append(f"modified {source}")
    return ", ".join(changes) or "source order differs"


def _verify_config_revision(expected: ConfigRevision, path: Path) -> None:
    """Refuse to write when sources changed since *expected* was captured.

    The comparison is content-based: a source rewritten with identical bytes
    is not a conflict. It narrows, but cannot close, the window between this
    comparison and the atomic replacement -- two writers can still race after
    both comparisons pass.
    """
    current = _current_source_revision(path)
    if current == expected:
        return
    raise OSError(
        "refusing to write: configuration changed since it was loaded "
        f"({_describe_revision_change(expected, current)}); reload and retry"
    )


def inspect_config(path: Path | None = None) -> ConfigInspection:
    """Inspect every configuration source for *path* without writing anything.

    Directory mode uses :func:`_config_source_files`: the combined-mode
    sibling ``.yaml`` file first, then the directory's remaining ``*.yaml``
    files sorted by name, with the reserved CLI override file last. Each
    source is validated before any identity lookup: malformed sections and
    entries are skipped with a diagnostic instead of aborting the whole
    load, and valid neighbors keep their source order.

    ``raw`` keeps the loader's compatibility shape (None when nothing could
    be loaded), while ``config`` always contains the validated survivors and
    ``complete`` says whether every source was read and accepted.
    """
    return _inspect_config(path)


def last_inspection_state() -> tuple[bool, tuple[ConfigDiagnostic, ...]]:
    """Return ``(complete, diagnostics)`` for the startup policy.

    Describes the last real disk read performed by :func:`load_config`; a
    cache hit never changes it. Registration uses this to disclose a partial
    load without reading the disk again. Before any load it reports a
    complete, diagnostic-free state.
    """
    if _last_inspection is None:
        return True, ()
    return _last_inspection.complete, tuple(_last_inspection.diagnostics)


def _inspect_config(
    path: Path | None = None,
    exclude_filename: str | None = None,
    *,
    include_source: Path | None = None,
    exclude_source: Path | None = None,
) -> ConfigInspection:
    """Implement :func:`inspect_config`, optionally adjusting one source."""
    if path is None:
        path = _resolve_config_path()
    path = Path(path)

    diagnostics: list[ConfigDiagnostic] = []
    revision: list[tuple[Path, str | None]] = []

    if path.is_dir():
        directory_mode = True
        # Combined mode: the sibling .yaml file is the baseline and directory
        # files merge on top (later files win through dedup).
        try:
            sources = _config_source_files(
                path,
                exclude_filename,
                include_source=include_source,
                exclude_source=exclude_source,
            )
        except OSError as exc:
            logger.error(
                "custom-dangerous-patterns: configuration directory %s could not be read: %s",
                path,
                exc,
            )
            _add_diagnostic(
                diagnostics,
                "error",
                path,
                None,
                None,
                "source-unreadable",
                f"configuration directory could not be read ({exc.strerror or type(exc).__name__})",
            )
            return ConfigInspection(_empty_config(), None, diagnostics, False, ())
        yaml_files = [source for source in sources if source.parent == path]
        if not sources:
            logger.debug(
                "custom-dangerous-patterns: no *.yaml files in directory %s",
                path,
            )
            return ConfigInspection(_empty_config(), None, diagnostics, True, ())
    elif path.is_file():
        directory_mode = False
        sources = _config_source_files(
            path,
            exclude_filename,
            include_source=include_source,
            exclude_source=exclude_source,
        )
    else:
        logger.debug("custom-dangerous-patterns: config not found at %s", path)
        _add_diagnostic(
            diagnostics,
            "error",
            path,
            None,
            None,
            "source-missing",
            "configuration source not found",
        )
        return ConfigInspection(_empty_config(), None, diagnostics, False, ())

    merged: dict[str, Any] = {}
    loaded_any = False
    for source in sources:
        raw, source_diagnostics = _read_yaml_source(source, revision)
        diagnostics.extend(source_diagnostics)
        if raw is None:
            continue
        loaded_any = True
        for key, value in raw.items():
            if key in _KNOWN_SECTIONS:
                if value is None:
                    continue  # null section is accepted as absent
                if not isinstance(value, list):
                    logger.warning(
                        "custom-dangerous-patterns: '%s' in %s must be a list, got %s",
                        key,
                        source,
                        type(value).__name__,
                    )
                    _add_diagnostic(
                        diagnostics,
                        "error",
                        source,
                        key,
                        None,
                        "section-invalid",
                        f"section must be a list, got {type(value).__name__}",
                    )
                    # Never let a malformed later section erase a valid one.
                    continue
                target = merged.setdefault(key, [])
                for index, entry in enumerate(value):
                    if (
                        _validate_pattern(
                            entry,
                            index,
                            key,
                            diagnostics=diagnostics,
                            source=source,
                        )
                        is not None
                    ):
                        target.append(entry)
            elif key in merged and isinstance(merged[key], list) and isinstance(value, list):
                merged[key].extend(value)
            else:
                merged[key] = value

    if directory_mode:
        if not yaml_files and not merged:
            # An empty sibling file has always loaded as "nothing".
            return ConfigInspection(
                _empty_config(),
                None,
                diagnostics,
                _diagnostics_complete(diagnostics),
                tuple(revision),
            )
        # Ensure sections exist even if neither the sibling nor any file had them
        for key in _KNOWN_SECTIONS:
            merged.setdefault(key, [])
        # Deduplicate pattern entries by key (later files win) so that
        # removals written to 99-custom.yaml (enabled: False) correctly
        # override matching entries from user-created files.
        for section in _KNOWN_SECTIONS:
            merged[section] = _dedup_entries(
                merged[section],
                diagnostics=diagnostics,
                source=path,
                section=section,
            )
        raw_out: dict[str, Any] | None = merged
        if merged:
            source_desc = f"{len(yaml_files)} files in {path}"
            for source in sources:
                if source.parent != path:
                    source_desc += f" + {source.name}"
            logger.info(
                "custom-dangerous-patterns: loaded config from %s",
                source_desc,
            )
    else:
        # A successfully read source keeps its (possibly empty) mapping even
        # when every entry in it was rejected; only unreadable sources are None.
        raw_out = merged if loaded_any else None

    config = _validate_config(merged) if raw_out is not None else _empty_config()
    return ConfigInspection(
        config=config,
        raw=raw_out,
        diagnostics=diagnostics,
        complete=_diagnostics_complete(diagnostics),
        revision=tuple(revision),
    )


def _load_yaml(path: Path) -> dict[str, Any] | None:
    """Compatibility wrapper returning :attr:`ConfigInspection.raw`.

    Prefer :func:`inspect_config` when diagnostics or completeness matter.
    """
    return inspect_config(path).raw


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

_MATCH_EVERYTHING_PATTERNS = frozenset({".*", ".+", "^.*$"})

# Optional entry fields, the type runtime expects, and how to describe it in a
# diagnostic. Runtime keeps its documented coercions for all of them; strict
# inspection reports a malformed value as an error while keeping the entry.
_OPTIONAL_FIELD_TYPES: tuple[tuple[str, type, str], ...] = (
    ("description", str, "a string"),
    ("examples", list, "a list"),
    ("enabled", bool, "a boolean"),
    ("group", str, "a string"),
    ("protected", bool, "a boolean"),
    ("glob", str, "a string"),
)


def _report_optional_field_types(
    entry: dict[str, Any],
    field: str,
    index: int,
    diagnostics: list[ConfigDiagnostic],
    source: Path | str | None,
) -> None:
    """Record an error for each malformed typed optional field.

    Absent (or null) optional fields are valid. Unknown metadata is ignored.
    The entry itself is still returned to the runtime, which applies its
    documented coercions; only the strict inspection report is affected.
    """
    for name, expected_type, expected_label in _OPTIONAL_FIELD_TYPES:
        value = entry.get(name)
        if value is None or isinstance(value, expected_type):
            continue
        _add_diagnostic(
            diagnostics,
            "error",
            source,
            field,
            index,
            "field-invalid",
            f"optional field '{name}' must be {expected_label}, got {type(value).__name__}",
        )


def _resolve_pattern_text(
    entry: dict[str, Any],
) -> tuple[str | None, str | None, bool, str | None, BaseException | None]:
    """Resolve one entry's effective regex exactly as validation does.

    Returns ``(effective, glob_str, explicit, error, detail)``. A non-empty
    explicit ``pattern`` wins over ``glob``; otherwise a non-empty ``glob`` is
    converted. ``error`` is None, ``"glob"`` (glob present but unconvertible),
    ``"glob-empty"`` (conversion produced nothing) or ``"missing"`` (no usable
    pattern or glob); ``detail`` carries the conversion exception for logging.
    ``effective`` is unstripped; validation normalizes it before compiling
    and identity callers normalize it through the same helper.

    Shared by :func:`_validate_pattern` and :func:`_entry_identity` so
    precedence and glob conversion cannot drift apart.
    """
    pattern = entry.get("pattern")
    glob_str = entry.get("glob")
    explicit = isinstance(pattern, str) and bool(pattern.strip())

    if not explicit and isinstance(glob_str, str) and glob_str.strip():
        try:
            from .patterns import EXPECTED_REGEX_ERRORS, glob_to_regex
        except ImportError:
            from patterns import EXPECTED_REGEX_ERRORS, glob_to_regex  # type: ignore[import-untyped]

        try:
            generated = glob_to_regex(glob_str.strip())
        except EXPECTED_REGEX_ERRORS as exc:
            return None, glob_str, explicit, "glob", exc
        if not generated:
            return None, glob_str, explicit, "glob-empty", None
        return generated, glob_str, explicit, None, None

    if not isinstance(pattern, str) or not pattern.strip():
        return None, glob_str, explicit, "missing", None

    return pattern, glob_str, explicit, None, None


def _normalize_pattern(pattern: str) -> tuple[str | None, BaseException | None]:
    """Return the expression to compile and store for *pattern*.

    The stripped form is preferred because it is also the dedup identity.
    Surrounding whitespace can be significant in a regex, though: an escaped
    trailing space (``foo\\ ``) or a quantifier over a space (``" *"``) is part
    of the expression, and stripping it changes or invalidates the match. When
    the stripped form does not compile, leading padding is dropped first and
    the resolved text is kept last -- each only when it actually compiles.

    Returns ``(expression, None)`` on success or ``(None, first_error)`` when
    no form compiles, where ``first_error`` is the failure of the preferred
    (stripped) form. Validation, identity and the CLI pre-check all use this
    one function so the stored, compiled and deduplicated text cannot diverge.
    """
    import re

    try:
        from .patterns import EXPECTED_REGEX_ERRORS
    except ImportError:
        from patterns import EXPECTED_REGEX_ERRORS  # type: ignore[import-untyped]

    first_error: BaseException | None = None
    for candidate in dict.fromkeys((pattern.strip(), pattern.lstrip(), pattern)):
        try:
            re.compile(candidate, re.IGNORECASE | re.DOTALL)
        except EXPECTED_REGEX_ERRORS as exc:
            if first_error is None:
                first_error = exc
            continue
        return candidate, None
    return None, first_error


def _validate_pattern(
    entry: Any,
    index: int,
    field: str,
    diagnostics: list[ConfigDiagnostic] | None = None,
    source: Path | str | None = None,
) -> dict[str, str] | None:
    """Validate a single pattern entry. Returns normalized dict or None.

    If ``pattern`` is missing but ``glob`` is provided, the glob is
    automatically converted to a regex pattern via :func:`glob_to_regex`.
    If both ``glob`` and ``pattern`` are present, ``pattern`` is used
    as-is.

    When *diagnostics* is supplied, every rejected entry appends exactly one
    :class:`ConfigDiagnostic` attributed to *source*, *field* and *index*.
    Accepted entries may also append advisory warnings (glob/pattern
    disagreement, match-everything regexes) and errors for malformed typed
    optional fields while still being returned to the runtime.
    """

    def reject(code: str, message: str) -> None:
        _add_diagnostic(diagnostics, "error", source, field, index, code, message)

    if not isinstance(entry, dict):
        logger.warning(
            "custom-dangerous-patterns: %s[%d] must be a mapping, got %s — skipping",
            field,
            index,
            type(entry).__name__,
        )
        reject("entry-invalid", f"entry must be a mapping, got {type(entry).__name__}")
        return None

    pattern, glob_str, explicit_pattern, resolution_error, resolution_detail = (
        _resolve_pattern_text(entry)
    )

    # Use relative import when loaded as part of hermes_plugins package,
    # fall back to direct import for standalone testing. Imported here (not at
    # module scope) so config stays importable without the plugin package.
    try:
        from .patterns import EXPECTED_REGEX_ERRORS, glob_to_regex
    except ImportError:
        from patterns import EXPECTED_REGEX_ERRORS, glob_to_regex  # type: ignore[import-untyped]

    if resolution_error == "glob":
        logger.warning(
            "custom-dangerous-patterns: %s[%d] glob %r could not be converted "
            "to a regex: %s — skipping",
            field,
            index,
            glob_str,
            resolution_detail,
        )
        reject(
            "glob-invalid",
            "glob could not be converted to a regular expression",
        )
        return None

    if resolution_error == "glob-empty":
        logger.warning(
            "custom-dangerous-patterns: %s[%d] glob %r produced empty regex — skipping",
            field,
            index,
            glob_str,
        )
        reject("glob-invalid", "glob produced an empty regular expression")
        return None

    if resolution_error == "missing":
        logger.warning(
            "custom-dangerous-patterns: %s[%d] missing required 'pattern' or 'glob' — skipping",
            field,
            index,
        )
        reject("pattern-missing", "entry has no usable 'pattern' or 'glob'")
        return None

    assert pattern is not None

    # Normalize before compiling: validation must prove the exact expression
    # it stores, and _normalize_pattern is also what identity uses.
    normalized_pattern, compile_error = _normalize_pattern(pattern)
    if normalized_pattern is None:
        logger.warning(
            "custom-dangerous-patterns: %s[%d] invalid regex %r: %s — skipping",
            field,
            index,
            pattern.strip(),
            compile_error,
        )
        reject("regex-invalid", "pattern is not a valid regular expression")
        return None

    # Strict inspection reports advisory findings for an accepted entry.
    # They never change the entry's fate: runtime keeps every survivor.
    if diagnostics is not None:
        _report_optional_field_types(entry, field, index, diagnostics, source)

        stripped_pattern = normalized_pattern
        if stripped_pattern in _MATCH_EVERYTHING_PATTERNS:
            _add_diagnostic(
                diagnostics,
                "warning",
                source,
                field,
                index,
                "regex-match-everything",
                "pattern matches everything",
            )

        if explicit_pattern and isinstance(glob_str, str) and glob_str.strip():
            try:
                generated = glob_to_regex(glob_str.strip())
            except EXPECTED_REGEX_ERRORS:
                # The stored explicit pattern still wins: the comparison could
                # not run, which is a warning and never a rejection.
                _add_diagnostic(
                    diagnostics,
                    "warning",
                    source,
                    field,
                    index,
                    "glob-unconvertible",
                    "could not convert glob for comparison",
                )
            else:
                if generated and generated != stripped_pattern:
                    _add_diagnostic(
                        diagnostics,
                        "warning",
                        source,
                        field,
                        index,
                        "glob-mismatch",
                        "glob and stored pattern disagree",
                    )

    # NOTE: catch-all allow patterns are no longer refused at load time.
    #
    # They used to be dropped here, which made them invisible to list/remove/
    # enable. Allow patterns are now RETIRED (not enforced at all), and retired
    # entries must stay visible so the operator can review and delete them --
    # see allow_pattern_retirement_notice(). The refusal itself is dead weight
    # now: nothing is enforced either way. patterns.catch_all_reason still
    # exists and is still used by the CLI's add path and by tests.

    description = entry.get("description", "")
    if not isinstance(description, str):
        description = str(description)

    examples = entry.get("examples", [])
    if not isinstance(examples, list):
        examples = []

    # Optional fields (v0.2.0)
    enabled = entry.get("enabled", True)
    if not isinstance(enabled, bool):
        enabled = True

    group = entry.get("group", "")
    if not isinstance(group, str):
        group = str(group)

    protected = entry.get("protected", False)
    if not isinstance(protected, bool):
        protected = False

    if glob_str is not None and not isinstance(glob_str, str):
        glob_str = None

    result = {
        "pattern": normalized_pattern,
        "description": description.strip(),
        "examples": examples,
        "enabled": enabled,
        "group": group.strip(),
        "protected": protected,
    }
    if glob_str:
        result["glob"] = glob_str
    return result


def _validate_config(
    raw: dict[str, Any],
    diagnostics: list[ConfigDiagnostic] | None = None,
    source: Path | str | None = None,
) -> dict[str, Any]:
    """Validate and normalize the raw config dict.

    Returns a clean dict with 'patterns', 'allow_patterns' and
    'deny_patterns' lists. Invalid sections and entries are logged and
    skipped — never raises. When *diagnostics* is supplied, each rejected
    section or entry appends one record attributed to *source*.
    """
    result: dict[str, Any] = _empty_config()

    if not isinstance(raw, dict):
        logger.warning(
            "custom-dangerous-patterns: config root must be a mapping, got %s",
            type(raw).__name__,
        )
        _add_diagnostic(
            diagnostics,
            "error",
            source,
            None,
            None,
            "root-not-mapping",
            f"config root must be a mapping, got {type(raw).__name__}",
        )
        return result

    for section in _KNOWN_SECTIONS:
        raw_entries = raw.get(section)
        if raw_entries is None:
            continue  # no entries defined — valid
        if not isinstance(raw_entries, list):
            logger.warning(
                "custom-dangerous-patterns: '%s' must be a list, got %s",
                section,
                type(raw_entries).__name__,
            )
            _add_diagnostic(
                diagnostics,
                "error",
                source,
                section,
                None,
                "section-invalid",
                f"section must be a list, got {type(raw_entries).__name__}",
            )
            continue
        for i, entry in enumerate(raw_entries):
            validated = _validate_pattern(
                entry,
                i,
                section,
                diagnostics=diagnostics,
                source=source,
            )
            if validated:
                result[section].append(validated)

    return result


# ---------------------------------------------------------------------------
# Config write-back
# ---------------------------------------------------------------------------


_CLI_WRITE_FILENAME = "99-custom.yaml"
"""Filename used in directory mode for all CLI write operations.

Enumerated last (see :func:`_config_source_files`) so it has the highest
merge precedence regardless of other filenames. When config is a
directory, CLI commands (add, remove, enable, disable) write only the
delta (changed entries) to this file — user-created files are never
touched and the full merged config is never written here, avoiding
pattern duplication on reload.
"""


def _normalize_cli_source(
    raw: dict[str, Any],
    source: Path,
) -> dict[str, list[dict[str, Any]]]:
    """Validate existing CLI-written entries before re-serializing them.

    The CLI file is plugin-owned, but it may still hold hand-written entries
    (for example a glob-only entry from an older release). Entries run through
    the same validator as every other source so delta overlays compare
    effective regexes and :func:`_clean_for_serialization` always sees a
    ``pattern``. Glob metadata is preserved on the normalized entry.

    Raises:
        OSError: when a section or entry is malformed. Dropping it silently
            would erase operator content on the next write.
    """
    normalized = _empty_config()
    for section in _KNOWN_SECTIONS:
        entries = raw.get(section)
        if entries is None:
            continue
        if not isinstance(entries, list):
            raise OSError(f"refusing to rewrite {source}: section {section!r} is not a list")
        for index, entry in enumerate(entries):
            diagnostics: list[ConfigDiagnostic] = []
            validated = _validate_pattern(
                entry,
                index,
                section,
                diagnostics=diagnostics,
                source=source,
            )
            errors = [d for d in diagnostics if d.severity == "error"]
            if validated is None or errors:
                code = errors[0].code if errors else "entry-invalid"
                raise OSError(
                    f"refusing to rewrite {source}: {section}[{index}] is malformed ({code})"
                )
            normalized[section].append(validated)
    return normalized


def _read_cli_source(
    target: Path,
) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]]]:
    """Read and normalize the reserved CLI override document.

    Returns the raw mapping (unknown metadata keys survive a rewrite) and the
    validated per-section entries used for identity comparisons.

    Raises:
        OSError: when the file cannot be read or is not a usable mapping.
            Dropping malformed content silently would erase operator data on
            the next write.
    """
    existing_cli: dict[str, Any] = {}
    existing_cli_normalized: dict[str, list[dict[str, Any]]] = _empty_config()
    if not target.is_file():
        return existing_cli, existing_cli_normalized

    try:
        existing_text = target.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise OSError(f"cannot read {target}: {exc}") from exc
    if not existing_text.strip():
        return existing_cli, existing_cli_normalized

    from ruamel.yaml import YAML

    yaml = YAML()
    yaml.indent(mapping=2, sequence=4, offset=2)
    yaml.default_flow_style = False
    try:
        loaded = yaml.load(existing_text)
    except Exception as exc:
        raise OSError(f"refusing to rewrite {target}: existing file is not valid YAML") from exc
    if loaded is None:
        # A comment-only or null document carries no entries.
        loaded = {}
    if not isinstance(loaded, dict):
        raise OSError(f"refusing to rewrite {target}: existing file is not a YAML mapping")
    return loaded, _normalize_cli_source(loaded, target)


def _normalize_legacy_glob_entries(document: dict[str, Any]) -> bool:
    """Add the generated pattern to glob-only round-trip entries in place.

    Older releases wrote ``glob`` without its generated ``pattern``. The
    runtime already resolves it, but keeping the pair explicit makes the CLI
    file stable across unrelated saves. Only the missing key is added; the
    existing node (comments, description, glob) is preserved.

    Returns True when at least one entry was completed.
    """
    changed = False
    for section in _KNOWN_SECTIONS:
        raw_section = document.get(section)
        if not isinstance(raw_section, list):
            continue
        for raw_entry in raw_section:
            if not isinstance(raw_entry, dict):
                continue
            if raw_entry.get("pattern") or not raw_entry.get("glob"):
                continue
            identity = _entry_identity(raw_entry)
            if identity is None:
                continue
            raw_entry["pattern"] = identity
            changed = True
    return changed


def _overlay_cli_delta(
    document: dict[str, Any],
    delta: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    """Overlay *delta* onto a round-trip CLI document by identity.

    Unchanged entries stay as ruamel round-trip nodes, so their comments and
    unknown metadata survive. A delta entry replaces the LAST matching
    occurrence, which is the occurrence directory dedup selects.
    """
    output: dict[str, Any] = document if document else {}
    for section in _KNOWN_SECTIONS:
        delta_entries = delta.get(section, [])
        if not delta_entries:
            continue

        raw_section = output.get(section)
        if raw_section is None:
            raw_section = []
            output[section] = raw_section
        if not isinstance(raw_section, list):
            raise OSError(f"refusing to rewrite CLI config: {section!r} is not a list")

        last_index: dict[str, int] = {}
        for index, raw_entry in enumerate(raw_section):
            identity = _entry_identity(raw_entry)
            if identity:
                last_index[identity] = index

        for entry in delta_entries:
            identity = _pattern_key(entry)
            if not identity:
                continue
            cleaned = _clean_for_serialization([entry])[0]
            if identity in last_index:
                raw_section[last_index[identity]] = cleaned
            else:
                raw_section.append(cleaned)
                last_index[identity] = len(raw_section) - 1
    return output


def save_config(
    config_dict: dict[str, Any],
    path: Path | None = None,
    expected_revision: ConfigRevision | None = None,
) -> Path:
    """Serialize the config dict back to YAML and write to disk.

    Uses ruamel.yaml for comment-preserving round-trips. Only a config
    directory is writable: a legacy single file raises OSError until it is
    migrated. Directory writes compute the delta between user files and the
    merged config, writing only the changed entries to a dedicated
    ``99-custom.yaml`` file that sorts last in the merge order — user-created
    files are never touched and pattern duplication on reload is avoided.

    When *expected_revision* is given (CLI mutations pass the revision from
    :func:`load_config_for_write`), all sources are re-enumerated and compared
    immediately before the write. A source changed while the command was
    waiting on input raises OSError instead of being silently overwritten.

    Args:
        config_dict: The validated config dict with 'patterns',
                     'allow_patterns', and 'deny_patterns' keys.
        path: Target path. If None, uses the default resolved config path.
        expected_revision: The source revision the caller loaded
                     *config_dict* from, or None to skip the stale check.

    Returns:
        The path that was written to.

    Raises:
        ImportError: If ruamel.yaml is not installed.
        OSError: If a configuration source cannot be inspected completely,
            if the existing CLI file cannot be read or normalized, if the
            sources changed since *expected_revision*, or if the file cannot
            be written. A malformed source or ``99-custom.yaml`` is refused
            rather than silently discarded.
    """
    if path is None:
        path = _resolve_config_path()

    # Directory mode: compute delta and write only changed entries
    if path.is_dir():
        target = path / _CLI_WRITE_FILENAME

        # Read and normalize the reserved CLI document first: it is the last
        # source of the effective baseline and the document the delta is
        # overlaid on.
        existing_cli, existing_cli_normalized = _read_cli_source(target)

        # The baseline is the effective configuration exactly as loading sees
        # it, with the reserved CLI file already accounted for above. Reusing
        # the loader's pipeline keeps unchanged source winners from being
        # frozen into the CLI file as unnecessary overrides. An incomplete
        # inspection means some source content was rejected: refuse instead of
        # erasing it from the rewritten baseline.
        inspection = _inspect_config(path, exclude_filename=_CLI_WRITE_FILENAME)
        if not inspection.complete:
            raise OSError(f"refusing to rewrite {target}: configuration inspection is incomplete")
        baseline = inspection.config
        for section in _KNOWN_SECTIONS:
            baseline[section].extend(existing_cli_normalized[section])
            baseline[section] = _dedup_entries(baseline[section])
        delta = _compute_delta(baseline, config_dict)

        normalized_legacy = _normalize_legacy_glob_entries(existing_cli)
        if not any(delta.get(section) for section in _KNOWN_SECTIONS) and not normalized_legacy:
            # Nothing changed: leave 99-custom.yaml byte-identical.
            return target

        # Overlay the delta on the round-trip document: unchanged entries keep
        # their comments and unknown metadata instead of being reconstructed
        # from the normalized projection.
        output = _overlay_cli_delta(existing_cli, delta)

        # Last check before the first write: the revision covers every source
        # (sibling, user files and the CLI overlay), so an edit made while the
        # caller was waiting on input is refused rather than overwritten.
        if expected_revision is not None:
            _verify_config_revision(expected_revision, path)

        _write_yaml(output, target)
        logger.info(
            "custom-dangerous-patterns: saved %d changed entries to %s",
            sum(
                len(value)
                for key, value in output.items()
                if key in _KNOWN_SECTIONS and isinstance(value, list)
            ),
            target,
        )
        return target

    if path.is_file():
        raise OSError(
            f"refusing to write {path}: the config is a legacy single file. "
            "Merge it into a config directory first; directory writes go to "
            f"{_CLI_WRITE_FILENAME}."
        )
    raise OSError(
        f"refusing to write {path}: not a config directory. Run "
        "`hermes custom-dangerous-patterns init` first; directory writes go to "
        f"{_CLI_WRITE_FILENAME}."
    )


def _load_yaml_excluding(directory: Path, exclude_filename: str) -> dict[str, Any] | None:
    """Load every config source for *directory* except the excluded one.

    Uses the same source order as loading (:func:`_config_source_files`) and
    the same extend/override merge semantics as :func:`_load_yaml`.
    """
    sources = _config_source_files(directory, exclude_filename)
    if not sources:
        return None

    merged: dict[str, Any] = {}
    for yf in sources:
        single = _load_single_yaml(yf)
        if single:
            for key, val in single.items():
                if key in merged and isinstance(merged[key], list) and isinstance(val, list):
                    merged[key].extend(val)
                else:
                    merged[key] = val
            merged.setdefault("patterns", [])
            merged.setdefault("allow_patterns", [])
            merged.setdefault("deny_patterns", [])

    return merged if merged else None


def _entry_identity(entry: Any) -> str | None:
    """Return the effective-regex identity of a raw entry, or None.

    Mirrors :func:`_validate_pattern`'s precedence: a non-empty explicit
    ``pattern`` wins over ``glob``; otherwise a non-empty ``glob`` is
    converted to its regex. Identity is the exact text validation stores --
    :func:`_normalize_pattern` is shared by both -- so a glob-only entry and
    its regenerated regex compare equal, and whitespace that is significant
    to the regex is never collapsed.

    Entries without a usable, compilable identity return None: invalid
    entries must never enter a lookup map, and a malformed (mapping or
    list-valued) field can never become an unhashable dict key.
    """
    if not isinstance(entry, dict):
        return None

    effective, _glob, _explicit, resolution_error, _detail = _resolve_pattern_text(entry)
    if resolution_error is not None or effective is None:
        return None
    normalized, _error = _normalize_pattern(effective)
    return normalized


def _pattern_key(entry: dict[str, Any]) -> str:
    """Return the effective-regex identity for an entry ("" when invalid).

    Delegates to :func:`_entry_identity`, so glob-only entries are keyed by
    the regex validation would generate for them instead of their raw glob
    text. Callers that require a key (deduplication, delta overlays) skip
    the empty string produced by invalid entries.
    """
    return _entry_identity(entry) or ""


def _dedup_entries(
    entries: list[dict[str, Any]],
    diagnostics: list[ConfigDiagnostic] | None = None,
    source: Path | str | None = None,
    section: str | None = None,
) -> list[dict[str, Any]]:
    """Deduplicate pattern entries by pattern key, keeping the last occurrence.

    When the same regex pattern appears in multiple YAML files, later
    files' version wins. This is critical for directory mode where
    99-custom.yaml (sorted last) needs its enabled=False override to
    correctly suppress patterns removed from user-created files.

    Direct calls are hardened: a non-list container yields an empty list,
    non-mapping entries are skipped, and entries without a string identity
    never reach the ``seen`` dict. Each rejection is logged and, when
    *diagnostics* is supplied, recorded once.
    """
    if not isinstance(entries, list):
        logger.warning(
            "custom-dangerous-patterns: %s entries must be a list, got %s — ignoring",
            section or "pattern",
            type(entries).__name__,
        )
        _add_diagnostic(
            diagnostics,
            "error",
            source,
            section,
            None,
            "entries-invalid",
            f"section entries must be a list, got {type(entries).__name__}",
        )
        return []

    seen: dict[str, int] = {}
    deduped: list[dict[str, Any]] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            logger.warning(
                "custom-dangerous-patterns: %s[%d] must be a mapping, got %s — skipping",
                section or "pattern",
                index,
                type(entry).__name__,
            )
            _add_diagnostic(
                diagnostics,
                "error",
                source,
                section,
                index,
                "entry-invalid",
                f"entry must be a mapping, got {type(entry).__name__}",
            )
            continue
        key = _pattern_key(entry)
        if not key:
            logger.warning(
                "custom-dangerous-patterns: %s[%d] has no string pattern or "
                "glob identity — skipping",
                section or "pattern",
                index,
            )
            _add_diagnostic(
                diagnostics,
                "error",
                source,
                section,
                index,
                "identity-invalid",
                "entry has no string pattern or glob identity",
            )
            continue
        if key in seen:
            deduped[seen[key]] = entry  # replace previous occurrence
        else:
            seen[key] = len(deduped)
            deduped.append(entry)
    return deduped


def _normalized_for_compare(entry: dict[str, Any]) -> dict[str, Any]:
    """Normalize an entry for comparison (same as _clean_for_serialization)."""
    out: dict[str, Any] = {}
    out["description"] = entry.get("description", "")
    if entry.get("enabled") is False:
        out["enabled"] = False
    if entry.get("protected") is True:
        out["protected"] = True
    if entry.get("group"):
        out["group"] = entry["group"]
    if entry.get("glob"):
        out["glob"] = entry["glob"]
    out["pattern"] = entry["pattern"]
    if entry.get("examples"):
        out["examples"] = entry["examples"]
    return out


def _compute_delta(
    user_config: dict[str, Any],
    merged_config: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Compute which entries changed between user files and the merged config.

    Returns a dict with the same keys as config ('patterns',
    'allow_patterns', 'deny_patterns'), each containing only
    the entries that differ from the user baseline.

    Keys are compared by pattern regex string. Entries present in
    merged but not in user files are new. Entries with the same
    pattern but different fields are modified. Entries removed from
    user files (not in merged) are written with enabled=False
    to prevent them from reappearing on reload.
    """
    delta: dict[str, list[dict[str, Any]]] = {}

    for section in ("patterns", "allow_patterns", "deny_patterns"):
        user_entries = user_config.get(section, [])
        merged_entries = merged_config.get(section, [])

        # Invalid entries have no identity and never enter a lookup map.
        user_by_key = {key: entry for entry in user_entries if (key := _pattern_key(entry))}
        merged_by_key = {key: entry for entry in merged_entries if (key := _pattern_key(entry))}

        delta_entries: list[dict[str, Any]] = []

        # New or modified entries in merged config
        for entry in merged_entries:
            key = _pattern_key(entry)
            if not key:
                continue
            if key not in user_by_key:
                delta_entries.append(entry)
            elif _normalized_for_compare(user_by_key[key]) != _normalized_for_compare(entry):
                delta_entries.append(entry)

        # Entries removed from user files — write as disabled to prevent
        # them reappearing on reload (since they're still in the user file)
        for key, entry in user_by_key.items():
            if key not in merged_by_key:
                removed = dict(entry)
                removed["enabled"] = False
                delta_entries.append(removed)

        if delta_entries:
            delta[section] = delta_entries

    return delta


def _serialize_yaml(document: Any) -> str:
    """Serialize a YAML document to text in memory.

    Every writer serializes before touching the destination, so a
    serialization failure can never truncate an existing document.

    Raises:
        OSError: when ruamel cannot represent the document.
    """
    from ruamel.yaml import YAML

    yaml = YAML()
    yaml.indent(mapping=2, sequence=4, offset=2)
    yaml.default_flow_style = False
    buffer = io.StringIO()
    try:
        yaml.dump(document, buffer)
    except Exception as exc:
        raise OSError(f"failed to serialize YAML document: {exc}") from exc
    return buffer.getvalue()


def _atomic_write_text(path: Path, text: str) -> None:
    """Atomically replace *path* with *text*.

    The caller serializes the document in memory first. The new bytes are
    written to a unique ``*.tmp`` file in the destination's parent and then
    renamed over the destination, so a reader sees either the old or the new
    document, never a partial one. Power-loss durability is not claimed.

    Symlink and non-regular destinations are refused. An existing regular
    file keeps its mode; a new file is owner-only.

    Raises:
        OSError: on refusal, encoding, or any filesystem failure.
    """
    path = Path(path)
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)

    if path.is_symlink():
        raise OSError(f"refusing to write through symlink: {path}")

    existing_mode: int | None = None
    try:
        current = path.stat()
    except FileNotFoundError:
        current = None
    if current is not None:
        if not stat.S_ISREG(current.st_mode):
            raise OSError(f"refusing to replace non-regular file: {path}")
        existing_mode = stat.S_IMODE(current.st_mode)

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=parent,
    )
    tmp_path = Path(tmp_name)
    try:
        try:
            handle = os.fdopen(fd, "w", encoding="utf-8", newline="")
        except BaseException:
            os.close(fd)
            raise
        with handle:
            try:
                handle.write(text)
                handle.flush()
            except UnicodeError as exc:
                raise OSError(f"failed to encode YAML for {path}: {exc}") from exc
        os.chmod(tmp_path, existing_mode if existing_mode is not None else 0o600)
        os.replace(tmp_path, path)
    except BaseException:
        # Cleanup must never mask the original failure.
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def _write_yaml(output: dict[str, Any], path: Path) -> None:
    """Write a YAML dict to disk atomically using ruamel.yaml."""
    _atomic_write_text(path, _serialize_yaml(output))


def _clean_for_serialization(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Remove internal-only fields and empty optional fields for clean YAML output."""
    # Field order in YAML output (user-facing readability):
    #   description  — always
    #   enabled      — only if disabled (omitted when true — default)
    #   protected    — only if protected (omitted when false — default)
    #   group        — only if set
    #   glob         — only if regex was generated from a glob
    #   pattern      — always (the actual regex)
    #   examples     — only if provided
    cleaned = []
    for entry in entries:
        out: dict[str, Any] = {}
        out["description"] = entry.get("description", "")
        if entry.get("enabled") is False:
            out["enabled"] = False
        if entry.get("protected") is True:
            out["protected"] = True
        if entry.get("group"):
            out["group"] = entry["group"]
        if entry.get("glob"):
            out["glob"] = entry["glob"]
        out["pattern"] = entry["pattern"]
        if entry.get("examples"):
            out["examples"] = entry["examples"]
        cleaned.append(out)
    return cleaned


def append_to_yaml_file(
    entry: dict[str, Any],
    file_path: Path,
    section_key: str = "patterns",
    expected_revision: ConfigRevision | None = None,
) -> None:
    """Append a single pattern entry to a specific YAML file.

    Loads the file with ruamel.yaml round-trip (preserving comments and
    formatting), appends the entry to the appropriate section (controlled
    by *section_key*), and writes back. If the file does not exist, creates
    it with the required sections.

    Used by ``add --target <filename>`` to write directly to a named file
    in the config directory instead of going through ``save_config``.

    When *expected_revision* is given, the config directory is compared to it
    immediately before the write; a source changed since it was loaded raises
    OSError rather than being overwritten.
    """
    from ruamel.yaml import YAML

    try:
        if file_path.is_file():
            text = file_path.read_text(encoding="utf-8")
            raw = YAML().load(text)
            if raw is None:
                raw = {}
            if not isinstance(raw, dict):
                raise OSError(f"refusing to rewrite {file_path}: root is not a mapping")
        else:
            raw = {}

        # Ensure section exists
        if section_key not in raw or not isinstance(raw[section_key], list):
            raw[section_key] = []

        raw[section_key].append(entry)
        # Mirror save_config's posture: an incomplete inspection means a
        # source was rejected, so a protected rule may be invisible to the
        # caller's guard. Refuse rather than write on a partial view.
        inspection = _inspect_config(file_path.parent)
        if expected_revision is not None:
            _verify_config_revision(expected_revision, file_path.parent)
        if not inspection.complete:
            raise OSError(
                f"refusing to rewrite {file_path}: configuration inspection is incomplete"
            )
        _atomic_write_text(file_path, _serialize_yaml(raw))
    except OSError:
        raise
    except Exception as exc:
        raise OSError(f"Failed to write to {file_path}: {exc}") from exc


def remove_entry_from_file(
    entry: dict[str, Any],
    config_path: Path,
    expected_revision: ConfigRevision | None = None,
) -> bool:
    """Delete exactly one pattern entry from a config directory.

    Scans every YAML source of the directory (including the combined-mode
    sibling the loader also reads), matching by canonical effective-regex
    identity so a glob-only entry matches its regenerated regex. The selected
    document is rewritten atomically with ruamel.yaml round-trip loading,
    preserving comments and formatting. A legacy single-file path is refused:
    directory delta writes own mutation, and an entry found only in a legacy
    source outside the directory raises instead of being rewritten there.

    When *expected_revision* is given, the directory is compared to it
    immediately before the write; a source changed since it was loaded raises
    OSError rather than being overwritten.

    Returns True only after a successful write, and False only when no
    matching entry exists. Ambiguous identity, a protected duplicate that
    was not itself selected, a match in a legacy source outside the
    directory, and any read/parse/serialize/write failure raise OSError
    instead: the caller must never report a removal that did not happen.
    """
    from ruamel.yaml import YAML

    identity = _entry_identity(entry)
    if identity is None:
        raise OSError("refusing to remove an entry without a matchable identity")
    section_key = entry.get("_section", "patterns")
    requested_protected = bool(entry.get("protected"))

    if not config_path.is_dir():
        raise OSError(f"refusing to remove from {config_path}: not a config directory")
    try:
        files_to_scan = _config_source_files(config_path)
    except OSError as exc:
        raise OSError(f"cannot read config directory {config_path}: {exc}") from exc

    yaml = YAML()
    yaml.indent(mapping=2, sequence=4, offset=2)
    yaml.default_flow_style = False

    matches: list[tuple[Path, Any, list[Any], int]] = []

    for yf in files_to_scan:
        try:
            raw = yaml.load(yf.read_text(encoding="utf-8"))
        except (OSError, UnicodeError) as exc:
            raise OSError(f"cannot read {yf}: {exc}") from exc
        except Exception as exc:
            raise OSError(f"cannot parse {yf}: {exc}") from exc
        if raw is None:
            continue
        if not isinstance(raw, dict):
            raise OSError(f"refusing to rewrite {yf}: root is not a mapping")

        section = raw.get(section_key)
        if section is None:
            continue
        if not isinstance(section, list):
            raise OSError(f"refusing to rewrite {yf}: {section_key!r} is not a list")

        for index, item in enumerate(section):
            if isinstance(item, dict) and _entry_identity(item) == identity:
                matches.append((yf, raw, section, index))

    if not matches:
        logger.warning(
            "custom-dangerous-patterns: pattern %r not found in any YAML file",
            identity,
        )
        return False

    if len(matches) > 1:
        locations = ", ".join(f"{yf}:{index}" for yf, _raw, _sec, index in matches)
        raise OSError(
            "refusing to remove an ambiguous entry: "
            f"{len(matches)} occurrences share one identity ({locations})"
        )

    yf, raw, section, index = matches[0]
    if yf.parent != config_path:
        raise OSError(
            f"refusing to remove from legacy source {yf}: "
            "the selected directory owns mutation; migrate it or edit it directly"
        )
    if section[index].get("protected") and not requested_protected:
        raise OSError(
            f"refusing to remove a protected entry from {yf}: "
            "select the protected occurrence explicitly"
        )

    del section[index]
    if expected_revision is not None:
        _verify_config_revision(expected_revision, config_path)
    _atomic_write_text(yf, _serialize_yaml(raw))
    logger.info(
        "custom-dangerous-patterns: deleted pattern %r from %s",
        identity,
        yf,
    )
    return True


# ---------------------------------------------------------------------------
# Hash / integrity (v0.2.0)
# ---------------------------------------------------------------------------


def _resolve_hash_path(config_path: Path) -> Path:
    """Return the path to the integrity hash file.

    Lives alongside the config file in the same directory.
    """
    return config_path.parent / _HASH_FILENAME


def _compute_config_hash(raw_yaml_text: str) -> str:
    """Compute SHA-256 hash of raw config YAML text."""
    return hashlib.sha256(raw_yaml_text.encode("utf-8")).hexdigest()


def _load_hash_data(hash_path: Path) -> dict[str, Any]:
    """Load and validate the previous integrity metadata.

    Returns an empty mapping when the file is missing or its root is not a
    JSON object. Each optional field is validated independently: a malformed
    field is dropped with a sanitized warning while valid fields are kept.
    Digests only have to be strings -- legacy baselines with short hashes stay
    readable -- and unknown keys are ignored.
    """
    if not hash_path.is_file():
        return {}
    try:
        decoded = json.loads(hash_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError, UnicodeError):
        logger.warning(
            "custom-dangerous-patterns: cannot read hash file at %s",
            hash_path,
        )
        return {}

    if not isinstance(decoded, dict):
        logger.warning(
            "custom-dangerous-patterns: hash file at %s is not a JSON object",
            hash_path,
        )
        return {}

    data: dict[str, Any] = {}

    config_hash = decoded.get("config_hash")
    if config_hash is not None:
        if isinstance(config_hash, str):
            data["config_hash"] = config_hash
        else:
            logger.warning(
                "custom-dangerous-patterns: ignoring malformed 'config_hash' in hash file at %s",
                hash_path,
            )

    protected_format = decoded.get("protected_format")
    if protected_format is not None:
        if isinstance(protected_format, int) and not isinstance(protected_format, bool):
            data["protected_format"] = protected_format
        else:
            logger.warning(
                "custom-dangerous-patterns: ignoring malformed "
                "'protected_format' in hash file at %s",
                hash_path,
            )

    pattern_counts = decoded.get("pattern_counts")
    if pattern_counts is not None:
        valid_counts: dict[str, int] = {}
        counts_ok = isinstance(pattern_counts, dict)
        if counts_ok:
            for section, count in pattern_counts.items():
                if (
                    section in _KNOWN_SECTIONS
                    and isinstance(count, int)
                    and not isinstance(count, bool)
                    and count >= 0
                ):
                    valid_counts[section] = count
                else:
                    counts_ok = False
        if counts_ok:
            data["pattern_counts"] = valid_counts
        else:
            logger.warning(
                "custom-dangerous-patterns: ignoring malformed 'pattern_counts' in hash file at %s",
                hash_path,
            )

    protected = decoded.get("protected")
    if protected is not None:
        if isinstance(protected, dict) and all(
            isinstance(key, str) and isinstance(value, str) for key, value in protected.items()
        ):
            data["protected"] = protected
        else:
            logger.warning(
                "custom-dangerous-patterns: ignoring malformed 'protected' in hash file at %s",
                hash_path,
            )

    return data


def _save_hash_data(hash_path: Path, data: dict[str, Any]) -> None:
    """Persist integrity hash data atomically."""
    try:
        _atomic_write_text(hash_path, json.dumps(data, indent=2))
        logger.debug(
            "custom-dangerous-patterns: saved integrity hash to %s",
            hash_path,
        )
    except OSError as exc:
        logger.warning(
            "custom-dangerous-patterns: cannot write hash file at %s: %s",
            hash_path,
            exc,
        )


def _protected_digest(pattern: str) -> str:
    """Return the SHA-256 hex digest of a protected regex."""
    return hashlib.sha256(pattern.encode("utf-8")).hexdigest()


def _protected_snapshot(validated_config: dict[str, Any]) -> dict[str, str]:
    """Return active protected entries keyed by section-aware identity.

    The key is ``json.dumps([section, description, regex_sha256])`` with
    compact separators and ASCII escaping, so colons, quotes and unicode in a
    description cannot collide. The value is the same regex digest. Identical
    duplicate rules within one section collapse (they are one effective
    protection); equal rules in different sections stay distinct.
    """
    snapshot: dict[str, str] = {}
    for section in _KNOWN_SECTIONS:
        entries = validated_config.get(section, [])
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            pattern = entry.get("pattern")
            if not isinstance(pattern, str):
                continue
            if not (entry.get("protected") and entry.get("enabled", True)):
                continue
            digest = _protected_digest(pattern)
            description = entry.get("description", "")
            if not isinstance(description, str):
                description = str(description)
            key = json.dumps(
                [section, description, digest],
                ensure_ascii=True,
                separators=(",", ":"),
            )
            snapshot[key] = digest
    return snapshot


def _legacy_protected_snapshot(validated_config: dict[str, Any]) -> dict[str, str]:
    """Return the pre-v2 index-prefixed protected snapshot.

    Kept only to evaluate legacy metadata once before migrating it. Indices
    restart in every section, which is exactly the collision the old format
    could not detect.
    """
    snapshot: dict[str, str] = {}
    for section in _KNOWN_SECTIONS:
        entries = validated_config.get(section, [])
        if not isinstance(entries, list):
            continue
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue
            pattern = entry.get("pattern")
            if not isinstance(pattern, str):
                continue
            if entry.get("protected") and entry.get("enabled", True):
                snapshot[f"{index}:{entry.get('description', '')}"] = _protected_digest(pattern)
    return snapshot


def _parse_protected_record(key: str) -> tuple[str, str, str] | None:
    """Decode one v2 protected key into ``(section, description, digest)``."""
    import re

    try:
        decoded = json.loads(key)
    except (TypeError, ValueError):
        return None
    if (
        not isinstance(decoded, list)
        or len(decoded) != 3
        or not all(isinstance(part, str) for part in decoded)
    ):
        return None
    section, description, digest = decoded
    if section not in _KNOWN_SECTIONS:
        return None
    if re.fullmatch(r"[0-9a-fA-F]{64}", digest) is None:
        return None
    return section, description, digest


def _protected_label(record: tuple[str, str, str]) -> str:
    section, description, _digest = record
    return f"{section}:{description}"


def _log_protected_results(
    missing: list[str],
    modified: list[str],
    config_path: Path | None = None,
) -> None:
    if missing:
        logger.critical(
            "custom-dangerous-patterns: PROTECTED PATTERN MISSING: %s. "
            "These patterns were previously marked as protected and are no "
            "longer present in the config. This may indicate accidental removal "
            "or tampering.",
            ", ".join(missing),
        )

    if modified:
        logger.critical(
            "custom-dangerous-patterns: PROTECTED PATTERN MODIFIED: %s. "
            "These patterns were previously marked as protected and their regex "
            "has changed. Review the changes in %s.",
            ", ".join(modified),
            config_path if config_path is not None else "the configuration",
        )


def _pair_modified_protected(
    old_records: dict[str, tuple[str, str, str]],
    new_records: dict[str, tuple[str, str, str]],
) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    """Classify unmatched v2 records as missing or modified.

    A pair is MODIFIED only when it is unique one-to-one within its
    ``(section, description)`` group and its regex changed, or within its
    ``(section, regex)`` group and its description changed. Ambiguous
    candidates are never guessed: the old record stays MISSING.
    """

    def index(
        records: dict[str, tuple[str, str, str]], field: int
    ) -> dict[tuple[str, str], list[str]]:
        grouped: dict[tuple[str, str], list[str]] = {}
        for key, record in records.items():
            grouped.setdefault((record[0], record[field]), []).append(key)
        return grouped

    def unique_pairs(
        old_index: dict[tuple[str, str], list[str]],
        new_index: dict[tuple[str, str], list[str]],
        changed,
    ) -> set[tuple[str, str]]:
        pairs: set[tuple[str, str]] = set()
        for coord, old_keys in old_index.items():
            new_keys = new_index.get(coord, [])
            if len(old_keys) != 1 or len(new_keys) != 1:
                continue
            old_key, new_key = old_keys[0], new_keys[0]
            if changed(old_records[old_key], new_records[new_key]):
                pairs.add((old_key, new_key))
        return pairs

    candidates = unique_pairs(
        index(old_records, 1),
        index(new_records, 1),
        lambda old, new: old[2] != new[2],
    ) | unique_pairs(
        index(old_records, 2),
        index(new_records, 2),
        lambda old, new: old[1] != new[1],
    )

    old_uses: dict[str, int] = {}
    new_uses: dict[str, int] = {}
    for old_key, new_key in candidates:
        old_uses[old_key] = old_uses.get(old_key, 0) + 1
        new_uses[new_key] = new_uses.get(new_key, 0) + 1
    pairs = {
        (old_key, new_key)
        for old_key, new_key in candidates
        if old_uses[old_key] == 1 and new_uses[new_key] == 1
    }

    paired_old = {old_key for old_key, _ in pairs}
    missing = [record for key, record in old_records.items() if key not in paired_old]
    modified = [old_records[old_key] for old_key, _ in sorted(pairs)]
    return missing, modified


def _check_protected_patterns(
    validated_config: dict[str, Any],
    previous_hash_data: dict[str, Any],
    config_path: Path | None = None,
) -> bool:
    """Verify protected patterns are present and unmodified.

    Returns False when the stored protection state cannot be verified
    (malformed or unsupported metadata): callers must then keep the existing
    metadata instead of reseeding it. Returns True otherwise, including when
    nothing is stored yet. Never raises: this is a detective check, never a
    load gate.
    """
    stored_protected = previous_hash_data.get("protected", {})
    if not isinstance(stored_protected, dict):
        logger.warning("custom-dangerous-patterns: ignoring malformed protected metadata")
        return False

    protected_format = previous_hash_data.get("protected_format")
    if protected_format is not None and protected_format != 2:
        logger.warning(
            "custom-dangerous-patterns: PROTECTED PATTERN STATE UNVERIFIABLE: "
            "unsupported protected metadata format %r; keeping the existing "
            "baseline.",
            protected_format,
        )
        return False

    if not stored_protected:
        return True  # No previously recorded protected patterns

    if protected_format == 2:
        stored_records: dict[str, tuple[str, str, str]] = {}
        malformed = 0
        for key, expected_digest in stored_protected.items():
            record = _parse_protected_record(key)
            if record is None or record[2] != expected_digest:
                malformed += 1
                continue
            stored_records[key] = record
        if malformed:
            logger.warning(
                "custom-dangerous-patterns: PROTECTED PATTERN STATE "
                "UNVERIFIABLE: %d malformed protected record(s) in the stored "
                "baseline; keeping it.",
                malformed,
            )
            return False

        current_records: dict[str, tuple[str, str, str]] = {}
        for key in _protected_snapshot(validated_config):
            record = _parse_protected_record(key)
            if record is not None:
                current_records[key] = record

        matched = {key for key in stored_records if key in current_records}
        old_rest = {key: record for key, record in stored_records.items() if key not in matched}
        new_rest = {key: record for key, record in current_records.items() if key not in matched}
        missing, modified = _pair_modified_protected(old_rest, new_rest)
        _log_protected_results(
            [_protected_label(record) for record in missing],
            [_protected_label(record) for record in modified],
            config_path,
        )
        return True

    # Legacy metadata: no section identity. Evaluate the old index algorithm
    # once to keep its available signal, then migrate on this complete load.
    legacy_current = _legacy_protected_snapshot(validated_config)
    missing = []
    modified = []
    for desc, expected_hash in stored_protected.items():
        if not isinstance(desc, str) or not isinstance(expected_hash, str):
            logger.warning("custom-dangerous-patterns: ignoring malformed protected record")
            continue
        if desc not in legacy_current:
            missing.append(desc)
        elif legacy_current[desc] != expected_hash:
            modified.append(desc)

    _log_protected_results(missing, modified, config_path)
    logger.warning(
        "custom-dangerous-patterns: migrating legacy protected metadata: "
        "legacy records lack section identity, so collision-free coverage "
        "cannot be proven. Writing a section-aware snapshot after this "
        "complete load."
    )
    return True


def _report_incomplete_integrity(
    config_path: Path,
    inspection: ConfigInspection,
    previous_hash_data: dict[str, Any],
) -> None:
    """Warn honestly when the policy could not be inspected completely.

    An incomplete read is never proof that protected entries were removed:
    it only means their state could not be verified. A confirmed absent path
    is the exception -- every previously protected entry is genuinely gone --
    but even then the previous baseline is kept for a later recovery.
    """
    stored_protected = previous_hash_data.get("protected")
    if not isinstance(stored_protected, dict):
        stored_protected = {}

    if not previous_hash_data:
        # First run: the inspection's own diagnostics already told the story
        # and there is no baseline to keep or verify.
        return

    if not config_path.exists():
        logger.warning(
            "custom-dangerous-patterns: CONFIG UNAVAILABLE at %s: no "
            "configuration source exists. The previous integrity baseline "
            "was kept.",
            config_path,
        )
        if stored_protected:
            _check_protected_patterns(_empty_config(), previous_hash_data, config_path)
        return

    if inspection.raw is None:
        logger.warning(
            "custom-dangerous-patterns: CONFIG UNAVAILABLE at %s: no "
            "configuration source could be read. The previous integrity "
            "baseline was kept.",
            config_path,
        )
    else:
        logger.warning(
            "custom-dangerous-patterns: CONFIG INCOMPLETE at %s: some "
            "configuration sources were rejected. The previous integrity "
            "baseline was kept.",
            config_path,
        )

    if stored_protected:
        logger.critical(
            "custom-dangerous-patterns: PROTECTED PATTERN STATE UNVERIFIABLE: "
            "%d previously protected pattern(s) could not be checked because "
            "the configuration could not be read completely. This is not "
            "proof that they were removed; valid remaining entries still "
            "load at runtime.",
            len(stored_protected),
        )


def _check_config_integrity(
    config_path: Path,
    inspection: ConfigInspection,
    validated_config: dict[str, Any],
    integrity_check: bool,
) -> None:
    """Run integrity checks: hash comparison and protected pattern verification.

    Only a complete inspection may update the stored baseline. Incomplete
    reads keep the previous metadata and report what could not be verified.
    """
    if not integrity_check:
        return

    hash_path = _resolve_hash_path(config_path)
    previous = _load_hash_data(hash_path)

    if not inspection.complete:
        _report_incomplete_integrity(config_path, inspection, previous)
        return

    if inspection.raw is None and not previous:
        # First run with no source at all (for example an empty directory):
        # stay quiet and write no metadata. An existing but empty source is a
        # real policy and loads as {}, so it seeds an empty baseline instead.
        return

    current_hash = _compute_config_hash(_load_raw_config_text(config_path))

    # Check config hash delta
    previous_hash = previous.get("config_hash")
    if previous_hash and previous_hash != current_hash:
        # Build a summary of what changed
        prev_n = previous.get("pattern_counts", {})
        curr_n = {
            "patterns": len(validated_config.get("patterns", [])),
            "allow_patterns": len(validated_config.get("allow_patterns", [])),
            "deny_patterns": len(validated_config.get("deny_patterns", [])),
        }
        logger.warning(
            "custom-dangerous-patterns: CONFIG CHANGED since last session. "
            "Previous pattern counts: %s. Current pattern counts: %s. "
            "Review changes in %s if unexpected.",
            prev_n,
            curr_n,
            config_path,
        )

    # Check protected patterns. Unverifiable state keeps the old metadata:
    # reseeding here would erase the only evidence an operator has.
    if not _check_protected_patterns(validated_config, previous, config_path):
        return

    # Save updated hash data
    new_data = {
        "config_hash": current_hash,
        "pattern_counts": {
            "patterns": len(validated_config.get("patterns", [])),
            "allow_patterns": len(validated_config.get("allow_patterns", [])),
            "deny_patterns": len(validated_config.get("deny_patterns", [])),
        },
        "protected_format": 2,
        "protected": _protected_snapshot(validated_config),
    }
    _save_hash_data(hash_path, new_data)


def _load_raw_config_text(config_path: Path) -> str:
    """Return the raw text of every source in effective precedence order."""
    sources = _config_source_files(config_path)
    if not sources:
        return ""
    return "\n".join(source.read_text(encoding="utf-8") for source in sources)


def allow_pattern_retirement_notice(config: dict[str, Any], config_path: Path) -> str | None:
    """Return the operator-facing retirement notice, or None when no allow patterns exist.

    Allow patterns were removed because no supported Hermes surface can express
    "do not apply a gate":

    - ``pre_tool_call`` can only ADD a gate (``approve`` / ``block`` / ``modify``)
    - ``pre_approval_request`` and ``post_approval_response`` are observer-only;
      their return values are ignored
    - Hermes's ``command_allowlist`` matches exact command text or shell globs,
      not regex

    Any ``allow_patterns`` the user still has on disk are therefore INERT: the
    commands they used to exempt will prompt or block again. Entries are
    deliberately left in the config so the operator can review and delete them --
    see :func:`_validate_pattern`.
    """
    entries = config.get("allow_patterns") or []
    if not entries:
        return None

    active = [e for e in entries if e.get("enabled", True)]
    return "\n".join(
        [
            f"ALLOW PATTERNS ARE NO LONGER ENFORCED "
            f"({len(active)} active of {len(entries)} total).",
            "The agent will now be asked to approve the commands these used to exempt.",
            "Review and delete them:",
            "  hermes custom-dangerous-patterns list --type allow",
            "  hermes custom-dangerous-patterns remove --type allow <index>",
            f"Config: {config_path}",
            "To keep a command ungated, use Hermes's own command_allowlist "
            "(exact command text or a shell glob) instead of a regex exemption.",
        ]
    )


def load_config_for_write(
    path: Path | None = None,
) -> tuple[dict[str, Any], ConfigRevision]:
    """Load the effective config together with the revision it was read from.

    CLI mutations use this instead of :func:`load_config` so the writer can
    prove no source changed while a prompt was open. It always reads from
    disk (no runtime cache) and updates neither the cache nor the integrity
    baseline, matching the CLI's existing ``force=True,
    integrity_check=False`` behavior.
    """
    if path is None:
        path = _resolve_config_path()
    inspection = inspect_config(path)
    return inspection.config, inspection.revision


def load_config(force: bool = False, integrity_check: bool = True) -> dict[str, Any]:
    """Load, validate, and cache the custom patterns config.

    Returns a dict with keys:
      - 'patterns': list of {'pattern': str, 'description': str, ...}
      - 'allow_patterns': list of {'pattern': str, 'description': str, ...}
      - 'deny_patterns': list of {'pattern': str, 'description': str, ...}

    Returns empty lists if config is missing, invalid, or unreadable.
    Pass force=True to bypass the cache (useful for testing).
    Pass integrity_check=False to skip hash tracking (v0.2.0).
    """
    global _config_cache, _last_inspection

    if _config_cache is not None and not force:
        return _config_cache

    path = _resolve_config_path()
    inspection = inspect_config(path)
    _last_inspection = inspection
    result = inspection.config

    # Integrity is detective, not preventive: an incomplete read still keeps
    # its valid survivors, but only a complete inspection may update the
    # stored baseline (see _check_config_integrity).
    if integrity_check:
        try:
            _check_config_integrity(path, inspection, result, integrity_check)
        except OSError:
            logger.warning(
                "custom-dangerous-patterns: unable to read config for integrity check at %s",
                path,
            )

    n_block = len(result["patterns"])
    n_allow = len(result["allow_patterns"])
    n_deny = len(result["deny_patterns"])
    if n_block or n_allow or n_deny:
        logger.info(
            "custom-dangerous-patterns: loaded %d block, %d allow, %d deny patterns from %s",
            n_block,
            n_allow,
            n_deny,
            path,
        )

    _config_cache = result
    return result
