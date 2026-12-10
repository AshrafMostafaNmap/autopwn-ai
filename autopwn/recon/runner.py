"""Run allowlisted recon binaries safely: argv only (no shell), bounded time and
output, vault placeholders injected locally and redacted in what gets logged.

Where a binary runs: the context variable WORKDIR (set with `working_dir`) is
the default working directory, and its tmp/ the binary's TMPDIR. The team
server sets it per student workspace and per worker scan, so files a scanner
writes next to itself or in its temp dir never land in the server's own
directory or another student's. Being a ContextVar, it follows a turn into
worker threads only where the pool copies the context
(contextvars.copy_context().run), as the agent loop does.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from ..govern.vault import Vault

# Curated, non-destructive recon/detection binaries. Nothing else may run.
ALLOWED_BINARIES = frozenset({
    # network / host discovery
    "nmap", "masscan",
    # web recon / fuzzing / templates
    "httpx", "subfinder", "amass", "nuclei", "ffuf", "whatweb", "katana", "gau", "waybackurls", "naabu",
    # dns / tls / transport
    "dig", "host", "dnsx", "openssl", "curl",
    # mobile static
    "aapt", "aapt2", "apktool", "jadx",
})

_MAX_OUTPUT = 1_000_000          # cap captured stdout/stderr (1 MB) to bound memory

# The working directory of the binaries run in this context (None: the process's own).
WORKDIR: ContextVar[Path | None] = ContextVar("autopwn_workdir", default=None)


@contextmanager
def working_dir(path: str | Path | None, *, cleanup: bool = False) -> Iterator[Path | None]:
    """Run the binaries started inside this block in `path` (created if
    missing), with `path`/tmp as their temp dir. None changes nothing.
    `cleanup` removes the folder afterwards (a worker's per-scan dir)."""
    if path is None:
        yield None
        return
    where = Path(path).resolve()
    (where / "tmp").mkdir(parents=True, exist_ok=True)
    token = WORKDIR.set(where)
    try:
        yield where
    finally:
        WORKDIR.reset(token)
        if cleanup:
            shutil.rmtree(where, ignore_errors=True)


def _placement(cwd: str | None) -> tuple[str | None, dict[str, str] | None]:
    """(cwd, env) for one run: an explicit cwd wins, else WORKDIR. Under a
    WORKDIR the temp-dir variables point into it; HOME stays (scanners keep
    their templates and configuration there)."""
    where = WORKDIR.get()
    if where is None:
        return cwd, None
    tmp = where / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "TMPDIR": str(tmp), "TMP": str(tmp), "TEMP": str(tmp)}
    return (cwd if cwd is not None else str(where)), env


@lru_cache(maxsize=128)
def which(binary: str) -> str | None:
    """Absolute path of `binary` if installed (AutoPwn's bin dir, ~/go/bin, then
    PATH), else None. Cached; `which.cache_clear()` after installing."""
    from .installer import resolve
    return resolve(binary)


def available(binary: str) -> bool:
    return which(binary) is not None


@dataclass
class CommandResult:
    ok: bool
    binary: str
    argv_redacted: list[str]         # safe to log/store (secrets → placeholders)
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    duration_ms: float = 0.0
    timed_out: bool = False
    error: str = ""
    skipped: bool = False            # binary not installed

    @classmethod
    def unavailable(cls, binary: str) -> CommandResult:
        return cls(ok=False, binary=binary, argv_redacted=[binary],
                   error=f"'{binary}' is not installed", skipped=True)

    @classmethod
    def refused(cls, binary: str, reason: str) -> CommandResult:
        return cls(ok=False, binary=binary, argv_redacted=[binary], error=reason)


def _text(out: str | bytes | None) -> str:
    """TimeoutExpired carries the partial output as bytes or str depending on the platform."""
    if out is None:
        return ""
    return out.decode("utf-8", "replace") if isinstance(out, bytes) else out


def run(
    binary: str,
    args: list[str],
    *,
    timeout: float = 120.0,
    input_text: str | None = None,
    vault: Vault | None = None,
    cwd: str | None = None,
) -> CommandResult:
    """Run an allowlisted binary safely. `args` may contain vault placeholders;
    their real values are injected locally just before exec and never logged.
    `cwd` defaults to the context's WORKDIR (see `working_dir`)."""
    if binary not in ALLOWED_BINARIES:
        return CommandResult.refused(binary, f"'{binary}' is not in the allowlist")
    path = which(binary)
    if path is None:
        return CommandResult.unavailable(binary)

    # argv for logging = redacted; argv for exec = real values injected locally.
    argv_display = [binary, *args]
    if vault is not None:
        argv_display = [vault.redact(a) for a in argv_display]
        exec_args = [vault.inject(a) for a in args]
    else:
        exec_args = list(args)

    started = time.time()
    try:
        cwd, env = _placement(cwd)
        proc = subprocess.run(
            [path, *exec_args],
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        # keep what the scanner printed before it was stopped (rule B6: a failure loses no results)
        return CommandResult(ok=False, binary=binary, argv_redacted=argv_display,
                             stdout=_text(e.stdout)[:_MAX_OUTPUT], stderr=_text(e.stderr)[:_MAX_OUTPUT],
                             duration_ms=round((time.time() - started) * 1000, 1),
                             timed_out=True, error=f"timed out after {timeout}s")
    except Exception as e:
        return CommandResult(ok=False, binary=binary, argv_redacted=argv_display,
                             error=f"{type(e).__name__}: {e}")

    return CommandResult(
        ok=proc.returncode == 0,
        binary=binary,
        argv_redacted=argv_display,
        returncode=proc.returncode,
        stdout=(proc.stdout or "")[:_MAX_OUTPUT],
        stderr=(proc.stderr or "")[:_MAX_OUTPUT],
        duration_ms=round((time.time() - started) * 1000, 1),
    )
