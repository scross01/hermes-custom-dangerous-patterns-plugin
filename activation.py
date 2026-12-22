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
import secrets
import stat
import subprocess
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

#: Compact overflow form: same metadata and revision, no key arrays.  Older
#: plugin versions ignore it, so a process must be restarted after upgrading.
COMPACT_SCHEMA_VERSION = 2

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

#: Canonical name of an owned record: a positive decimal PID plus ``.json``.
_RECORD_NAME_RE = re.compile(r"([1-9][0-9]*)\.json")

#: Writer temporaries. Pruning deletes only this exact grammar; anything else
#: in the directory is not ours and is left untouched.
_TMP_PREFIX = ".cdp-activation-"
_TMP_SUFFIX = ".tmp"
_TMP_NAME_RE = re.compile(r"\.cdp-activation-[0-9a-f]+\.tmp")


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
    over canonical lines. Block keys keep first-occurrence order because the
    first match selects the approval key, and a ``cdp-policy-v2`` domain line
    separates that digest from the pre-071 sorted one. Deny keys stay sorted
    (deny is matched as a set), and a deny-only policy keeps the old digest.
    Section prefixes keep a block rule distinct from an equal deny rule.
    """
    ordered_block_keys = list(
        dict.fromkeys(rule_key_for(regex.pattern) for regex, _desc in block_rules)
    )
    block_keys = sorted(ordered_block_keys)
    deny_keys = sorted({rule_key_for(regex.pattern) for regex, _desc in deny_rules})

    canonical: list[str] = []
    if ordered_block_keys:
        canonical.append("cdp-policy-v2")
        canonical.extend(f"block:{key}" for key in ordered_block_keys)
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


def _signal_zero_supported() -> bool:
    """Whether ``os.kill(pid, 0)`` is a harmless permission probe.

    Only POSIX defines signal zero as a pure existence check. Windows can
    terminate the target for it, so liveness probing is unsupported there.
    """
    return os.name == "posix"


def process_is_alive(pid: int) -> bool | None:
    """True/False when liveness is known, None when probing is unsupported.

    On POSIX ``os.kill(pid, 0)`` is a permission probe, not a signal.
    ``PermissionError`` means the process exists but belongs to another user
    -- alive.  Any other ``OSError`` (typically ``ProcessLookupError``) means
    it is gone, and ``OverflowError`` means the pid cannot exist here.
    Invalid pids are still rejected as False everywhere; a valid pid on a
    platform where signal zero is unsafe returns None (unknown) without
    probing.
    """
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if not _signal_zero_supported():
        return None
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
            started = datetime.fromtimestamp(boot_time + start_ticks / clock_ticks, tz=UTC)
            started_at = started.strftime(_ISO_FORMAT)
    except (OSError, ValueError, IndexError, OverflowError):
        # Fail soft: a corrupt or out-of-range /proc value must not crash the
        # activation report. fromtimestamp raises OverflowError past year 9999.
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
    """Return a normalized record, or None when it is not a supported shape.

    Schema 1 is the full record with both key arrays. Schema 2 is the compact
    overflow form: the same metadata, PID, start token and revision but no key
    arrays. Unsupported schemas and hybrids (a compact record carrying keys)
    are rejected rather than half-read.
    """
    if not isinstance(data, dict):
        return None
    schema = data.get("schema")
    if isinstance(schema, bool) or schema not in (SCHEMA_VERSION, COMPACT_SCHEMA_VERSION):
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

    block_keys: list[str] | None
    deny_keys: list[str] | None
    if schema == COMPACT_SCHEMA_VERSION:
        if "block_keys" in data or "deny_keys" in data:
            return None
        block_keys = deny_keys = None
    else:
        block_keys = data.get("block_keys", [])
        deny_keys = data.get("deny_keys", [])
        if not _valid_key_list(block_keys) or not _valid_key_list(deny_keys):
            return None

    start_token = data.get("start_token")
    started_at = data.get("started_at")
    if start_token is not None and (not isinstance(start_token, str) or len(start_token) > 200):
        return None
    if started_at is not None and not isinstance(started_at, str):
        return None

    version = data.get("plugin_version", "unknown")
    recorded_at = data.get("recorded_at", "")
    return {
        "schema": schema,
        "pid": pid,
        "profile": profile,
        "plugin_version": version if isinstance(version, str) else "unknown",
        "revision": revision,
        "block_keys": list(block_keys) if block_keys is not None else None,
        "deny_keys": list(deny_keys) if deny_keys is not None else None,
        "start_token": start_token,
        "started_at": started_at,
        "recorded_at": recorded_at if isinstance(recorded_at, str) else "",
    }


def _owned_record(name: str, record: dict[str, Any] | None) -> bool:
    """True when *name* is the canonical file of the record it contains.

    Ownership is the conjunction every destructive operation requires: a
    regular entry named ``<positive pid>.json`` whose validated schema-1
    payload names the same PID. A foreign JSON file, a future schema or a
    filename/payload mismatch is never owned, so it is never replaced or
    pruned.
    """
    if record is None:
        return False
    match = _RECORD_NAME_RE.fullmatch(name)
    return match is not None and int(match.group(1)) == record["pid"]


class _ActivationDirectory:
    """A verified activation directory handle.

    Opening refuses a symlinked directory and re-checks the opened inode
    against the path, so a directory swapped after the check cannot redirect
    entry operations. On platforms with ``dir_fd`` support every entry
    operation is anchored to the handle; elsewhere the verified path is used.
    """

    def __init__(self, path: Path, descriptor: int | None) -> None:
        self.path = path
        self.descriptor = descriptor
        self._dir_fd = (
            descriptor if descriptor is not None and os.open in os.supports_dir_fd else None
        )

    @classmethod
    def open(cls, path: Path, create: bool = False) -> _ActivationDirectory | None:
        path = Path(path)
        try:
            if path.is_symlink():
                return None
            if create:
                path.mkdir(parents=True, exist_ok=True)
            if not path.is_dir():
                return None
            flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
            try:
                descriptor = os.open(path, flags)
            except OSError:
                # Platforms without O_DIRECTORY (Windows) cannot open a
                # directory handle; keep operating on the verified path.
                if hasattr(os, "O_DIRECTORY"):
                    return None
                descriptor = None
        except OSError:
            return None
        if descriptor is None:
            return cls(path, None)
        try:
            opened = os.fstat(descriptor)
            current = os.lstat(path)
        except OSError:
            os.close(descriptor)
            return None
        if (
            not stat.S_ISDIR(opened.st_mode)
            or stat.S_ISLNK(current.st_mode)
            or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)
        ):
            os.close(descriptor)
            return None
        return cls(path, descriptor)

    def __enter__(self) -> _ActivationDirectory:
        return self

    def __exit__(self, *exc_info: object) -> None:
        if self.descriptor is not None:
            os.close(self.descriptor)
            self.descriptor = None

    def names(self) -> list[str]:
        try:
            return os.listdir(self._dir_fd if self._dir_fd is not None else self.path)
        except OSError:
            return []

    def lstat(self, name: str) -> os.stat_result | None:
        try:
            if self._dir_fd is not None and os.stat in os.supports_dir_fd:
                return os.stat(name, dir_fd=self._dir_fd, follow_symlinks=False)
            return os.lstat(self.path / name)
        except OSError:
            return None

    def read_bytes(self, name: str, limit: int) -> bytes | None:
        """Bounded read of one regular entry without following a symlink."""
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            if self._dir_fd is not None:
                descriptor = os.open(name, flags, dir_fd=self._dir_fd)
            else:
                descriptor = os.open(self.path / name, flags)
        except OSError:
            return None
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                return None
            chunks: list[bytes] = []
            remaining = limit + 1
            while remaining > 0:
                chunk = os.read(descriptor, min(64 * 1024, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
            # The size check above can race a growing file; enforce the bound.
            return None if len(data) > limit else data
        except OSError:
            return None
        finally:
            os.close(descriptor)

    def unlink(self, name: str) -> bool:
        try:
            if self._dir_fd is not None and os.unlink in os.supports_dir_fd:
                os.unlink(name, dir_fd=self._dir_fd)
            else:
                os.unlink(self.path / name)
            return True
        except OSError:
            return False

    def create_temp(self) -> tuple[int, str] | None:
        """Create an exclusive plugin-prefixed temporary, return ``(fd, name)``."""
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        for _attempt in range(8):
            name = f"{_TMP_PREFIX}{secrets.token_hex(8)}{_TMP_SUFFIX}"
            try:
                if self._dir_fd is not None:
                    descriptor = os.open(name, flags, 0o600, dir_fd=self._dir_fd)
                else:
                    descriptor = os.open(self.path / name, flags, 0o600)
                return descriptor, name
            except FileExistsError:
                continue
            except OSError:
                return None
        return None

    def replace(self, temp_name: str, target_name: str) -> None:
        if self._dir_fd is not None:
            os.replace(
                temp_name,
                target_name,
                src_dir_fd=self._dir_fd,
                dst_dir_fd=self._dir_fd,
            )
        else:
            os.replace(self.path / temp_name, self.path / target_name)


def _read_record(directory: _ActivationDirectory, name: str) -> dict[str, Any] | None:
    """Read one owned record; malformed/oversized/foreign entries are skipped."""
    info = directory.lstat(name)
    if info is None or not stat.S_ISREG(info.st_mode):
        logger.debug(
            "custom-dangerous-patterns: ignoring nonregular activation record %s",
            name,
        )
        return None
    data = directory.read_bytes(name, _MAX_RECORD_BYTES)
    if data is None:
        logger.debug(
            "custom-dangerous-patterns: ignoring unreadable activation record %s",
            name,
        )
        return None
    try:
        parsed = json.loads(data.decode("utf-8"))
    except Exception:
        logger.debug(
            "custom-dangerous-patterns: ignoring malformed activation record %s",
            name,
        )
        return None

    record = _validated_record(parsed)
    if not _owned_record(name, record):
        logger.debug(
            "custom-dangerous-patterns: ignoring non-owned activation record %s",
            name,
        )
        return None
    return record


def read_activation_records(config_path: Path) -> list[dict[str, Any]]:
    """All valid records beside *config_path*, newest per pid, sorted by pid.

    Never raises and never mutates the directory. A symlinked directory,
    nonregular entry or unowned filename is ignored rather than followed.
    """
    directory = _ActivationDirectory.open(activation_dir(config_path))
    if directory is None:
        return []

    newest: dict[int, dict[str, Any]] = {}
    with directory:
        for name in sorted(directory.names()):
            if not _RECORD_NAME_RE.fullmatch(name):
                continue
            record = _read_record(directory, name)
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
    process), omits the record.  When the platform cannot probe liveness
    safely (``process_is_alive`` returns None) the record is kept as
    unverified before any token lookup -- never current, never treated as
    dead.  Tokens from different families (``linux:`` vs ``ps:``) cannot be
    compared -- e.g. a record written on a host where /proc was unavailable
    and read where it works -- so that stays unverified rather than claiming
    reuse.  Without a token on one side there is nothing to compare, so the
    record is kept but marked unverified -- never current.
    """
    pid = record["pid"]
    alive = process_is_alive(pid)
    if alive is None:
        return "unverified"
    if not alive:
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

    A record whose process cannot be probed safely (non-POSIX platforms) is
    always ``unverified``: no policy claim is made from an unverified record.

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
        if record["block_keys"] is None or record["deny_keys"] is None:
            # Compact overflow record: revision evidence is complete, rule
            # lists are not. Never invent zero differences.
            missing = extra = None
        else:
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


def _serialize_record(record: dict[str, Any]) -> bytes:
    """The one UTF-8 serialization used for both sizing and writing."""
    return (json.dumps(record, sort_keys=True) + "\n").encode("utf-8")


def _compact_record(record: dict[str, Any]) -> dict[str, Any]:
    """Schema-2 overflow form: identical metadata and revision, no key arrays."""
    return {
        "schema": COMPACT_SCHEMA_VERSION,
        "pid": record["pid"],
        "profile": record["profile"],
        "plugin_version": record["plugin_version"],
        "revision": record["revision"],
        "start_token": record["start_token"],
        "started_at": record["started_at"],
        "recorded_at": record["recorded_at"],
    }


def _atomic_write_json(directory: _ActivationDirectory, target_name: str, payload: bytes) -> None:
    """Write *payload* to *target_name* via a prefixed temp file + replace."""
    created = directory.create_temp()
    if created is None:
        raise OSError(f"cannot create a temporary record in {directory.path}")
    descriptor, temp_name = created
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        directory.replace(temp_name, target_name)
    except BaseException:
        directory.unlink(temp_name)
        raise


def _owned_entries(
    directory: _ActivationDirectory,
) -> list[tuple[float, str, dict[str, Any]]]:
    """Owned records as ``(mtime, name, payload)``; foreign entries excluded."""
    owned: list[tuple[float, str, dict[str, Any]]] = []
    for name in directory.names():
        if not _RECORD_NAME_RE.fullmatch(name):
            continue
        info = directory.lstat(name)
        if info is None or not stat.S_ISREG(info.st_mode):
            continue
        record = _read_record(directory, name)
        if record is None:
            continue
        owned.append((info.st_mtime, name, record))
    return owned


def _prune_records(directory: _ActivationDirectory, keep: str) -> None:
    """Best-effort prune: our abandoned temporaries, old dead records, then a cap.

    Runs only on write.  Concurrency is expected (several Hermes processes may
    write at once), so every filesystem race is tolerated.  Only entries the
    plugin owns are considered: a plugin-prefixed temporary name, or a regular
    canonical PID file whose validated payload names that PID.  Foreign JSON,
    symlinks and future schemas are never deleted, and only owned records count
    toward the cap.
    """
    now = time.time()

    # A crash between temp creation and replace leaves a file forever. Only the
    # exact grammar this writer creates is ours; older or ambiguous names stay.
    for name in directory.names():
        if not _TMP_NAME_RE.fullmatch(name):
            continue
        info = directory.lstat(name)
        if info is None or not stat.S_ISREG(info.st_mode):
            continue
        if now - info.st_mtime > 24 * 60 * 60:
            directory.unlink(name)

    for mtime, name, record in _owned_entries(directory):
        if name == keep or now - mtime <= _STALE_RECORD_AGE_SECONDS:
            continue
        # _liveness is None for a dead pid or a reused one (token mismatch);
        # unverified -- alive, unprobeable on this platform, or a token
        # mismatch -- stays.
        if _liveness(record) is not None:
            continue
        directory.unlink(name)

    remaining = _owned_entries(directory)
    excess = len(remaining) - _MAX_RECORDS
    if excess <= 0:
        return

    ordered = sorted(remaining)
    # Evict records whose process is gone first. The oldest files often belong
    # to a long-lived gateway/worker -- exactly the process this feature exists
    # to report -- so deleting those would turn a useful "stale" into "unknown".
    for _mtime, name, record in ordered:
        if excess <= 0:
            break
        if name == keep or _liveness(record) is not None:
            continue
        if directory.unlink(name):
            excess -= 1

    # Still over the cap (e.g. every record is live): fall back to mtime order.
    for _mtime, name, _record in ordered:
        if excess <= 0:
            break
        if name == keep:
            continue
        if directory.unlink(name):
            excess -= 1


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
    directory already exists.  A symlinked activation directory, a nonregular
    target or a target this plugin does not own is refused rather than
    followed or overwritten.
    """
    try:
        config_path = Path(config_path)
        if not config_path.exists():
            logger.debug(
                "custom-dangerous-patterns: no config path at %s; not recording activation",
                config_path,
            )
            return None

        revision = identities.get("revision", "")
        if not revision:
            logger.warning(
                "custom-dangerous-patterns: not recording activation without a policy revision"
            )
            return None

        directory_path = activation_dir(config_path)
        directory = _ActivationDirectory.open(directory_path, create=True)
        if directory is None:
            logger.warning(
                "custom-dangerous-patterns: could not record this process's activation: "
                "unsafe activation directory %s",
                directory_path,
            )
            return None

        with directory:
            pid = os.getpid()
            target_name = f"{pid}.json"
            existing = directory.lstat(target_name)
            if existing is not None:
                if (
                    not stat.S_ISREG(existing.st_mode)
                    or _read_record(directory, target_name) is None
                ):
                    logger.warning(
                        "custom-dangerous-patterns: could not record this process's "
                        "activation: refusing to overwrite unowned entry %s",
                        directory_path / target_name,
                    )
                    return None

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
            payload = _serialize_record(record)
            if len(payload) > _MAX_RECORD_BYTES:
                # Keep the revision evidence rather than writing a record the
                # reader must reject. Rule-level differences become unavailable.
                payload = _serialize_record(_compact_record(record))
            if len(payload) > _MAX_RECORD_BYTES:
                logger.warning(
                    "custom-dangerous-patterns: could not record this process's "
                    "activation: compact record for pid %s is %d bytes, over the "
                    "%d-byte cap",
                    pid,
                    len(payload),
                    _MAX_RECORD_BYTES,
                )
                return None
            _atomic_write_json(directory, target_name, payload)
            _prune_records(directory, target_name)
            return directory_path / target_name
    except Exception as exc:  # noqa: BLE001 - must never fail registration
        logger.warning(
            "custom-dangerous-patterns: could not record this process's activation: %s",
            exc,
        )
        return None
