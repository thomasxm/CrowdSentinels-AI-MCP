"""The Trivy and Grype vulnerability databases.

Both live in the posture home (`cache/trivy`, `cache/grype`), are refreshed only by setup's
`data` step or `crowdsentinel posture data refresh` (scans never download), and must be younger
than `data_sources.<db>.max_age_hours`: scans refuse stale data rather than report against it.
Mirrors (an OCI repository for Trivy, a listing URL for Grype) replace the vendors' defaults for
restricted networks. The binaries are the tool store's verified copies.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src.posture.config.models import DataSourcesConfig, ToolStoreConfig
from src.posture.errors import PostureError
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.toolstore.lockfile import Lockfile
from src.posture.toolstore.store import ToolStore

REFRESH_TIMEOUT = 1800
SCANNER_TOOLS = ("trivy", "grype")


class DataError(PostureError, RuntimeError):
    """Vulnerability data is missing, stale, or could not be refreshed (`refreshed`: what was)."""

    def __init__(self, message: str, refreshed: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.refreshed = refreshed


DATA_REFRESHED = "vulnerability_data_refreshed"
CLOCK_SKEW = timedelta(minutes=10)  # a database built later than now + this is not trusted as fresh
SCANNER_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"


def scanner_env(home: PostureHome, tool: str) -> dict[str, str]:
    """The whole environment a scanner runs with against host data: no proxies, no credentials,
    no TRIVY_*/GRYPE_* overrides from the operator's shell (they could re-enable updates)."""
    base = {"PATH": SCANNER_PATH, "HOME": str(home.root / "cache"), "LANG": "C.UTF-8"}
    if os.environ.get("TMPDIR"):
        base["TMPDIR"] = os.environ["TMPDIR"]
    return {**base, **tool_env(home, tool)}


def cache_dir(home: PostureHome, tool: str) -> Path:
    return home.root / "cache" / tool


def tool_env(home: PostureHome, tool: str) -> dict[str, str]:
    """Environment for running `tool` against posture's own data, never updating it on its own."""
    if tool == "grype":
        return {
            "GRYPE_DB_CACHE_DIR": str(cache_dir(home, "grype")),
            "GRYPE_DB_AUTO_UPDATE": "false",
            "GRYPE_CHECK_FOR_APP_UPDATE": "false",
            "GRYPE_DB_VALIDATE_AGE": "false",  # posture checks the age itself, against its own limit
        }
    return {"TRIVY_CACHE_DIR": str(cache_dir(home, "trivy")), "TRIVY_NO_PROGRESS": "true"}


@dataclass(frozen=True)
class DbStatus:
    tool: str
    built: datetime | None
    max_age: timedelta
    detail: str = ""

    def fresh(self, now: datetime) -> bool:
        return self.built is not None and self.built <= now + CLOCK_SKEW and now - self.built <= self.max_age

    def problem(self, now: datetime) -> str:
        if self.built is not None and self.built > now + CLOCK_SKEW:
            return "built in the future: the controller clock or the data is wrong"
        return self.detail

    def to_dict(self, now: datetime) -> dict[str, Any]:
        age = (now - self.built).total_seconds() / 3600 if self.built else None
        return {
            "db": self.tool,
            "built": self.built.isoformat() if self.built else None,
            "age_hours": round(age, 1) if age is not None else None,
            "max_age_hours": self.max_age.total_seconds() / 3600,
            "fresh": self.fresh(now),
            "detail": self.problem(now),
        }


def _parse_time(value: Any) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else None


Runner = Callable[..., Any]


class VulnDb:
    """Status and refresh of both databases for one posture home."""

    def __init__(
        self, home: PostureHome, sources: DataSourcesConfig, lock: Lockfile, store_settings: ToolStoreConfig,
        store: ToolStore | None = None,
    ) -> None:  # fmt: skip
        """`store`: whose installed scanners run (another home's, to fetch into a scratch home)."""
        self.home, self.sources = home, sources
        self.store = store or ToolStore(home, lock, store_settings)

    def _materialized(self, tool: str, scratch: Path) -> Path:
        return self.store.materialize(tool, scratch)

    def status(self, run: Runner) -> list[DbStatus]:
        limit = timedelta(hours=self.sources.trivy_db.max_age_hours)
        built = self.built_in("trivy", cache_dir(self.home, "trivy"), run)
        trivy = DbStatus("trivy", built, limit) if built else DbStatus("trivy", None, limit, "not downloaded")
        return [trivy, self._grype_status(run)]

    def built_in(self, tool: str, cache: Path, run: Runner) -> datetime | None:
        """When the database in `cache` (a scanner's cache directory, or a staging copy) was built."""
        if tool == "trivy":
            try:
                return _parse_time(json.loads((cache / "db" / "metadata.json").read_text()).get("UpdatedAt"))
            except (OSError, ValueError, AttributeError):
                return None
        with tempfile.TemporaryDirectory(prefix="posture-grype-") as scratch:
            binary = self._materialized("grype", Path(scratch))
            env = {**os.environ, **tool_env(self.home, "grype"), "GRYPE_DB_CACHE_DIR": str(cache)}
            result = run([str(binary), "db", "status", "-o", "json"], env=env)
        try:
            data = json.loads(result.stdout or "{}")
        except ValueError:
            return None
        return _parse_time(data.get("built")) if isinstance(data, dict) and data.get("valid") else None

    def _grype_status(self, run: Runner) -> DbStatus:
        limit = timedelta(hours=self.sources.grype_db.max_age_hours)
        if not cache_dir(self.home, "grype").is_dir():
            return DbStatus("grype", None, limit, "not downloaded")
        try:
            with tempfile.TemporaryDirectory(prefix="posture-grype-") as scratch:
                binary = self._materialized("grype", Path(scratch))
                result = run(
                    [str(binary), "db", "status", "-o", "json"], env={**os.environ, **tool_env(self.home, "grype")}
                )
        except PostureError as exc:
            return DbStatus("grype", None, limit, str(exc))
        try:
            data = json.loads(result.stdout or "{}")
        except ValueError:
            data = {}
        built = _parse_time(data.get("built")) if data.get("valid") else None
        return DbStatus("grype", built, limit, "" if built else "invalid or missing")

    def refresh(self, run: Runner, tools: tuple[str, ...] = SCANNER_TOOLS) -> list[str]:
        """Download the latest databases (from the configured mirrors when set); what was refreshed."""
        done: list[str] = []
        for tool in tools:
            ensure_private_dir(cache_dir(self.home, tool))
            with tempfile.TemporaryDirectory(prefix=f"posture-{tool}-") as scratch:
                binary = self._materialized(tool, Path(scratch))
                env = {**os.environ, **tool_env(self.home, tool)}
                if tool == "trivy":
                    argv = [
                        str(binary),
                        "image",
                        "--download-db-only",
                        "--cache-dir",
                        str(cache_dir(self.home, "trivy")),
                    ]
                    if self.sources.trivy_db.repository:
                        argv += ["--db-repository", self.sources.trivy_db.repository]
                else:
                    argv = [str(binary), "db", "update"]
                    if self.sources.grype_db.url:
                        env["GRYPE_DB_UPDATE_URL"] = self.sources.grype_db.url
                result = run(argv, timeout=REFRESH_TIMEOUT, env=env)
            if result.returncode != 0:
                tail = (result.stderr or result.stdout).strip()[-300:]
                raise DataError(f"{tool} database refresh failed: {tail}", tuple(done))
            done.append(tool)
        return done

    def require_fresh(self, run: Runner, now: datetime, tools: tuple[str, ...]) -> None:
        stale = [s for s in self.status(run) if s.tool in tools and not s.fresh(now)]
        if stale:
            names = ", ".join(f"{s.tool} ({s.problem(now) or 'older than ' + str(s.max_age)})" for s in stale)
            raise DataError(
                f"vulnerability data is stale or missing: {names}; run `crowdsentinel posture data refresh`"
            )


def record_refresh(
    home: PostureHome, actor: str, refreshed: list[str] | tuple[str, ...], detail: dict[str, Any] | None = None
) -> None:
    """Ledger the databases or feeds a refresh replaced (also after a later one failed)."""
    if refreshed:
        from src.posture.ledger import append_entry

        append_entry(
            home.ledger_file, actor=actor, action=DATA_REFRESHED, subject=",".join(refreshed), detail=detail or {}
        )
