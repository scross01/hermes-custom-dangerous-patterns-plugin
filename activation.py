"""Per-process records of the policy a Hermes process actually loaded.

Issue #8 is process-local: an already-running gateway or worker keeps
enforcing the policy it loaded at startup even after the config on disk
changes.  No host API lets the plugin ask another process what it holds, so
the strongest honest signal is self-reporting: every process that loads the
plugin writes one small record (pid, start token, profile, policy revision and
hashed rule identities) beside the config, and the CLI compares those records
with the policy currently on disk.

Records are evidence, not attestation: the same user can forge them, a process
that never loaded the plugin has no record, and a matching record proves only
what was *loaded*, never what was *enforced*.  All wording built on top of this
module must keep that distinction.

Nothing here imports Hermes.  Records live in ``<config>/activation/`` for the
supported directory model (a JSON subdirectory that
``config._config_source_files`` -- ``*.yaml`` only, non-recursive -- can never
mistake for policy), or in ``<name>.activation/`` beside a legacy single file.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .patterns import (
    compile_block_patterns,
    compile_deny_patterns,
    rule_key_for,
)

logger = logging.getLogger(__name__)

#: Record format version.  Add fields, never repurpose them.
SCHEMA_VERSION = 1

#: A record bigger than this is not ours; refuse it before parsing.
_MAX_RECORD_BYTES = 64 * 1024

#: Best-effort cap on the activation directory (oldest by mtime go first).
_MAX_RECORDS = 200

#: Dead records older than this are pruned on the next write.
_STALE_RECORD_AGE_SECONDS = 7 * 24 * 60 * 60

_ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

#: Canonical grammar of stored identities. A record outside it is malformed,
#: which also keeps control characters out of the terminal warning surface.
_REVISION_RE = re.compile(r"policy:[0-9a-f]{12}")
_RULE_KEY_RE = re.compile(r"cdp:[0-9a-f]{12}")
_MAX_PROFILE_LENGTH = 64


# ---------------------------------------------------------------------------
# Policy identity
# ---------------------------------------------------------------------------


def policy_identities(
    block_rules: list[tuple[Any, str]],
    deny_rules: list[tuple[Any, str]],
) -> dict[str, Any]:
    """Return the stable identity of one effective policy.

    ``block_rules``/``deny_rules`` are the compiled ``(regex, description)``
    pairs.  Identity is the regex-derived rule key (never the description), so
    editing a label does not change the policy revision while editing a regex
    does.  Duplicates are collapsed: they add no enforcement.

    The revision is ``policy:`` plus the first 12 hex characters of SHA-256
    over the canonical lines ``block:<key>`` then ``deny:<key>``, one per
    sorted key.  Section prefixes keep a block rule distinct from an equal
    deny rule.
    """
    block_keys = sorted({rule_key_for(regex.pattern) for regex, _desc in block_rules})
    deny_keys = sorted({rule_key_for(regex.pattern) for regex, _desc in deny_rules})

    canonical = [f"block:{key}" for key in block_keys]
    canonical.extend(f"deny:{key}" for key in deny_keys)
    digest = hashlib.sha256("\n".join(canonical).encode("utf-8")).hexdigest()[:12]

    return {
        "revision": f"policy:{digest}",
        "block_keys": block_keys,
        "deny_keys": deny_keys,
        "block_count": len(block_keys),
        "deny_count": len(deny_keys),
    }


def identities_for_config(policy: dict[str, Any]) -> dict[str, Any]:
    """Policy identities for a raw config mapping, without touching globals."""
    return policy_identities(
        compile_block_patterns(policy.get("patterns") or []),
        compile_deny_patterns(policy.get("deny_patterns") or []),
    )


# ---------------------------------------------------------------------------
# Where records live
# ---------------------------------------------------------------------------


def activation_dir(config_path: Path) -> Path:
    """Return the activation-record directory for *config_path*.

    Directory config: ``<config>/activation``.  Legacy single file:
    ``<parent>/<name>.activation`` where *name* is the FULL file name, e.g.
    ``custom-dangerous-patterns.yaml.activation``.  A path that does not exist
    is treated as the supported directory model, because that is what
    resolution returns.
    """
    config_path = Path(config_path)
    if config_path.is_file():
        return config_path.with_name(config_path.name + ".activation")
    return config_path / "activation"


def short_revision(revision: str) -> str:
    """Return ``<hash>`` from ``policy:<hash>``.

    Display helper for sentences that already contain the word "policy", so
    the operator never reads "policy policy:...".  The stored revision keeps
    its prefix.
    """
    return revision.removeprefix("policy:")


# ---------------------------------------------------------------------------
# Process facts (never raises)
# ---------------------------------------------------------------------------


def process_is_alive(pid: int) -> bool:
    """True when *pid* names a live process.

    ``os.kill(pid, 0)`` is a permission probe, not a signal.  ``PermissionError``
    means the process exists but belongs to another user -- alive.  Any other
    ``OSError`` (typically ``ProcessLookupError``) means it is gone, and
    ``OverflowError`` means the pid cannot exist on this platform.
    """
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except PermissionError:
        return True
    except (OSError, OverflowError):
        return False
    return True


def _linux_start_info(pid: int) -> tuple[str | None, str | None]:
    """``(start_token, started_at)`` from /proc, or ``(None, None)``.

    Field 22 of ``/proc/<pid>/stat`` is the process start time in clock ticks
    after boot; ``/proc/stat``'s ``btime`` turns it into a wall-clock instant.
    The comm field may contain spaces and parentheses, so split after the LAST
    ``)``.
    """
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None, None

    close = stat_text.rfind(")")
    if close == -1:
        return None, None
    fields = stat_text[close + 2 :].split()
    if len(fields) < 20:
        return None, None
    try:
        start_ticks = int(fields[19])
    except ValueError:
        return None, None

    token = f"linux:{start_ticks}"
    started_at: str | None = None
    try:
        clock_ticks = os.sysconf("SC_CLK_TCK")
        if not isinstance(clock_ticks, int) or clock_ticks <= 0:
            clock_ticks = 100
        boot_time = None
        for line in Path("/proc/stat").read_text(encoding="utf-8").splitlines():
            if line.startswith("btime "):
                boot_time = int(line.split()[1])
                break
        if boot_time is not None:
            started = datetime.fromtimestamp(
                boot_time + start_ticks / clock_ticks, tz=UTC
            )
            started_at = started.strftime(_ISO_FORMAT)
    except (OSError, ValueError, IndexError):
        started_at = None

    return token, started_at


def _ps_start_info(pid: int) -> tuple[str | None, str | None]:
    """``(start_token, started_at)`` from ``ps``, or ``(None, None)``.

    No shell, short timeout.  ``ps lstart`` prints local time, so a parsed
    value is converted to UTC before it is stored.
    """
    try:
        completed = subprocess.run(
            ["ps", "-o", "lstart=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None, None

    raw = completed.stdout.strip()
    if completed.returncode != 0 or not raw:
        return None, None

    token = f"ps:{raw}"
    started_at: str | None = None
    try:
        parsed = datetime.strptime(raw, "%a %b %d %H:%M:%S %Y")
        started_at = parsed.astimezone(UTC).strftime(_ISO_FORMAT)
    except ValueError:
        pass
    return token, started_at


def process_start_info(pid: int) -> tuple[str | None, str | None]:
    """Return ``(start_token, started_at)`` for *pid*.

    The token identifies one process incarnation (it changes when a pid is
    reused).  ``(None, None)`` means neither /proc nor ``ps`` could answer; the
    caller must then treat liveness as unverified rather than assume either
    way.
    """
    token, started_at = _linux_start_info(pid)
    if token is None:
        token, started_at = _ps_start_info(pid)
    elif started_at is None:
        # The pid is identifiable but the boot time was unreadable; ps can
        # still supply the wall-clock start while the token stays comparable.
        _ps_token, started_at = _ps_start_info(pid)
    return token, started_at


def process_profile() -> str:
    """Best-effort profile label for this process, never a role guess.

    Follows the same inputs Hermes documents for profile identity -- an
    explicit ``HERMES_PROFILE_NAME``/``HERMES_PROFILE`` pin, then
    ``HERMES_HOME`` (default home, ``profiles/<name>`` or a custom path) --
    without importing Hermes.  It says which profile's policy this is, never
    whether the process is a gateway, worker or TUI.
    """
    for env_name in ("HERMES_PROFILE_NAME", "HERMES_PROFILE"):
        value = (os.environ.get(env_name) or "").strip()
        if value:
            return value

    override = (os.environ.get("HERMES_HOME") or "").strip()
    if not override:
        return "default"

    home = Path(override).expanduser()
    default_root = Path.home() / ".hermes"
    try:
        resolved = home.resolve()
        if resolved == default_root.resolve():
            return "default"
        profiles_root = (default_root / "profiles").resolve()
        parts = resolved.relative_to(profiles_root).parts
        if len(parts) == 1 and parts[0] and not parts[0].startswith("."):
            return parts[0]
    except (OSError, ValueError, RuntimeError):
        pass
    return "custom"


def plugin_version() -> str:
    """Version declared by this plugin's ``plugin.yaml``, or ``unknown``.

    A targeted read of the one field we need: pulling in a YAML parser for it
    would make record writing depend on a library that a degraded install may
    not have.  Fail-soft by design.
    """
    manifest = Path(__file__).resolve().parent / "plugin.yaml"
    try:
        text = manifest.read_text(encoding="utf-8")
    except OSError:
        return "unknown"
    match = re.search(r'^version:\s*["\']?([^"\'\s#]+)', text, re.MULTILINE)
    return match.group(1) if match else "unknown"


# ---------------------------------------------------------------------------
# Reading records
# ---------------------------------------------------------------------------


def _valid_key_list(value: Any) -> bool:
    return isinstance(value, list) and all(
        isinstance(item, str) and _RULE_KEY_RE.fullmatch(item) for item in value
    )


def _valid_profile(value: Any) -> bool:
    """Printable, bounded label -- it is rendered in the info warning surface."""
    return (
        isinstance(value, str)
        and 0 < len(value) <= _MAX_PROFILE_LENGTH
        and all(character.isprintable() for character in value)
    )


def _validated_record(data: Any) -> dict[str, Any] | None:
    """Return a normalized record, or None when it is not schema-1 shaped."""
    if not isinstance(data, dict):
        return None
    schema = data.get("schema")
    if isinstance(schema, bool) or schema != SCHEMA_VERSION:
        return None
    pid = data.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None

    revision = data.get("revision")
    profile = data.get("profile")
    if not isinstance(revision, str) or not _REVISION_RE.fullmatch(revision):
        return None
    if not _valid_profile(profile):
        return None

    block_keys = data.get("block_keys", [])
    deny_keys = data.get("deny_keys", [])
    if not _valid_key_list(block_keys) or not _valid_key_list(deny_keys):
        return None

    start_token = data.get("start_token")
    started_at = data.get("started_at")
    if start_token is not None and (
        not isinstance(start_token, str) or len(start_token) > 200
    ):
        return None
    if started_at is not None and not isinstance(started_at, str):
        return None

    version = data.get("plugin_version", "unknown")
    recorded_at = data.get("recorded_at", "")
    return {
        "schema": SCHEMA_VERSION,
        "pid": pid,
        "profile": profile,
        "plugin_version": version if isinstance(version, str) else "unknown",
        "revision": revision,
        "block_keys": list(block_keys),
        "deny_keys": list(deny_keys),
        "start_token": start_token,
        "started_at": started_at,
        "recorded_at": recorded_at if isinstance(recorded_at, str) else "",
    }


def _read_record(path: Path) -> dict[str, Any] | None:
    """Read one record file; malformed/oversized/unknown-schema is skipped."""
    try:
        if path.stat().st_size > _MAX_RECORD_BYTES:
            logger.debug(
                "custom-dangerous-patterns: ignoring oversized activation record %s",
                path,
            )
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        logger.debug(
            "custom-dangerous-patterns: ignoring unreadable activation record %s",
            path,
            exc_info=True,
        )
        return None

    record = _validated_record(data)
    if record is None:
        logger.debug(
            "custom-dangerous-patterns: ignoring malformed activation record %s",
            path,
        )
    return record


def read_activation_records(config_path: Path) -> list[dict[str, Any]]:
    """All valid records beside *config_path*, newest per pid, sorted by pid.

    Never raises and never mutates the directory.
    """
    directory = activation_dir(config_path)
    try:
        entries = sorted(directory.glob("*.json"))
    except OSError:
        return []

    newest: dict[int, dict[str, Any]] = {}
    for entry in entries:
        record = _read_record(entry)
        if record is None:
            continue
        pid = record["pid"]
        previous = newest.get(pid)
        if previous is None or record["recorded_at"] >= previous["recorded_at"]:
            newest[pid] = record
    return [newest[pid] for pid in sorted(newest)]


def _liveness(record: dict[str, Any]) -> str | None:
    """``verified``/``unverified`` for a live pid, or None when it is gone.

    A dead pid, or a start-token mismatch (the pid was reused by a different
    process), omits the record.  Tokens from different families (``linux:``
    vs ``ps:``) cannot be compared -- e.g. a record written on a host where
    /proc was unavailable and read where it works -- so that stays unverified
    rather than claiming reuse.  Without a token on one side there is nothing
    to compare, so the record is kept but marked unverified -- never current.
    """
    pid = record["pid"]
    if not process_is_alive(pid):
        return None
    token, _started_at = process_start_info(pid)
    stored = record.get("start_token")
    if stored and token:
        if stored.split(":", 1)[0] != token.split(":", 1)[0]:
            return "unverified"
        return "verified" if stored == token else None
    # A token read may race a process that just exited; do not keep a record
    # for a pid that is now gone.
    if not process_is_alive(pid):
        return None
    return "unverified"


def live_activation_records(config_path: Path) -> list[dict[str, Any]]:
    """Valid records whose process is still alive, each with ``liveness``."""
    live: list[dict[str, Any]] = []
    for record in read_activation_records(config_path):
        liveness = _liveness(record)
        if liveness is None:
            continue
        live.append({**record, "liveness": liveness})
    return live


def classify_activation_records(
    config_path: Path,
    disk_identities: dict[str, Any],
) -> list[dict[str, Any]]:
    """Live records labelled ``current``/``stale``/``unverified``.

    ``missing`` counts rules enforced on disk but absent from the record (the
    fail-open direction); ``extra`` counts rules the record still enforces
    after they were removed from disk (informational).  Both are set
    differences over the stored hashed keys, per section.
    """
    disk_block = set(disk_identities.get("block_keys", []))
    disk_deny = set(disk_identities.get("deny_keys", []))
    disk_revision = disk_identities.get("revision")

    classified: list[dict[str, Any]] = []
    for record in live_activation_records(config_path):
        record_block = set(record["block_keys"])
        record_deny = set(record["deny_keys"])
        missing = len(disk_block - record_block) + len(disk_deny - record_deny)
        extra = len(record_block - disk_block) + len(record_deny - disk_deny)

        if record["liveness"] != "verified":
            state = "unverified"
        elif record["revision"] == disk_revision:
            state = "current"
        else:
            state = "stale"

        classified.append({**record, "state": state, "missing": missing, "extra": extra})
    return classified


def activation_exit_code(classified: list[dict[str, Any]]) -> int:
    """Scripting contract for ``info --check``.

    ``0`` only when at least one verified record exists and every live record
    matches disk; ``1`` when any record is stale (stale wins over unknown);
    ``2`` when nothing is known or any record is unverified.
    """
    if any(record["state"] == "stale" for record in classified):
        return 1
    if classified and all(record["state"] == "current" for record in classified):
        return 0
    return 2


# ---------------------------------------------------------------------------
# Writing records
# ---------------------------------------------------------------------------


def _now_iso() -> str:
    return datetime.now(UTC).strftime(_ISO_FORMAT)


def _atomic_write_json(target: Path, record: dict[str, Any]) -> None:
    """Write *record* to *target* via a same-directory temp file + replace."""
    descriptor, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(record, handle, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _prune_records(directory: Path, keep: Path) -> None:
    """Best-effort prune: abandoned temp files, old dead records, then a cap.

    Runs only on write.  Concurrency is expected (several Hermes processes may
    write at once), so every filesystem race is tolerated.
    """
    now = time.time()

    # A crash between mkstemp and os.replace leaves a temp file forever.
    for entry in directory.glob(".*.tmp"):
        try:
            if now - entry.stat().st_mtime > 24 * 60 * 60:
                entry.unlink()
        except OSError:
            pass

    entries: list[tuple[float, Path]] = []
    for entry in directory.glob("*.json"):
        try:
            entries.append((entry.stat().st_mtime, entry))
        except OSError:
            continue

    for mtime, entry in entries:
        if entry == keep or now - mtime <= _STALE_RECORD_AGE_SECONDS:
            continue
        record = _read_record(entry)
        # _liveness is None for a dead pid or a reused one (token mismatch);
        # unverified but alive stays.
        if record is not None and _liveness(record) is not None:
            continue
        try:
            entry.unlink()
        except OSError:
            pass

    remaining: list[tuple[float, Path]] = []
    for entry in directory.glob("*.json"):
        try:
            remaining.append((entry.stat().st_mtime, entry))
        except OSError:
            continue
    excess = len(remaining) - _MAX_RECORDS
    if excess <= 0:
        return

    ordered = sorted(remaining)
    # Evict records whose process is gone first. The oldest files often belong
    # to a long-lived gateway/worker -- exactly the process this feature exists
    # to report -- so deleting those would turn a useful "stale" into "unknown".
    for _mtime, entry in ordered:
        if excess <= 0:
            break
        if entry == keep:
            continue
        record = _read_record(entry)
        if record is not None and _liveness(record) is not None:
            continue
        try:
            entry.unlink()
            excess -= 1
        except OSError:
            pass

    # Still over the cap (e.g. every record is live): fall back to mtime order.
    for _mtime, entry in ordered:
        if excess <= 0:
            break
        if entry == keep:
            continue
        try:
            entry.unlink()
            excess -= 1
        except OSError:
            pass


def write_activation_record(
    config_path: Path,
    identities: dict[str, Any],
    plugin_version: str,
) -> Path | None:
    """Record this process's loaded policy beside *config_path*.

    Fail-soft by contract: it is called from ``register()``, and a raise there
    would fail plugin startup.  Every failure is a warning and a ``None``
    return.  Returns the written path on success.

    Nothing is created when the config path itself does not exist: creating
    ``<config>/activation`` would make a later ``init`` believe a policy
    directory already exists.
    """
    try:
        config_path = Path(config_path)
        if not config_path.exists():
            logger.debug(
                "custom-dangerous-patterns: no config path at %s; not recording activation",
                config_path,
            )
            return None

        directory = activation_dir(config_path)
        directory.mkdir(parents=True, exist_ok=True)

        revision = identities.get("revision", "")
        if not revision:
            logger.warning(
                "custom-dangerous-patterns: not recording activation without a "
                "policy revision"
            )
            return None

        pid = os.getpid()
        start_token, started_at = process_start_info(pid)
        record = {
            "schema": SCHEMA_VERSION,
            "pid": pid,
            "profile": process_profile(),
            "plugin_version": plugin_version or "unknown",
            "revision": revision,
            "block_keys": list(identities.get("block_keys", [])),
            "deny_keys": list(identities.get("deny_keys", [])),
            "start_token": start_token,
            "started_at": started_at,
            "recorded_at": _now_iso(),
        }
        target = directory / f"{pid}.json"
        _atomic_write_json(target, record)
        _prune_records(directory, target)
        return target
    except Exception as exc:  # noqa: BLE001 - must never fail registration
        logger.warning(
            "custom-dangerous-patterns: could not record this process's activation: %s",
            exc,
        )
        return None
