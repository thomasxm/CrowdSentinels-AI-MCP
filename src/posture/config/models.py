"""Configuration schemas.

Unknown keys are errors: a typo must never silently widen what posture is allowed to do.
Defaults are behaviour, never organisation-specific values.
"""

from __future__ import annotations

import ipaddress
import os
import re
from datetime import date
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from src.posture.net import canonical_ip, canonical_name, parse_dn

# An include rule broader than this covers more than any single organisation's allocation, so it
# is treated as a mistake, not as rules of engagement.
MIN_INCLUDE_PREFIX = {4: 8, 6: 16}
_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_MULTI_LABEL_SUFFIX = re.compile(rf"^{_LABEL}(?:\.{_LABEL})+$")
_ANY_SUFFIX = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _networks(values: tuple[str, ...], *, enforce_breadth: bool) -> tuple[str, ...]:
    normalised = []
    for raw in values:
        try:
            network = ipaddress.ip_network(str(raw).strip(), strict=True)
        except ValueError as exc:
            raise ValueError(f"invalid CIDR {raw!r} ({exc})") from exc
        minimum = MIN_INCLUDE_PREFIX[network.version]
        if enforce_breadth and network.prefixlen < minimum:
            raise ValueError(f"CIDR {network} is broader than /{minimum}; name the real ranges in scope")
        normalised.append(str(network))
    return tuple(normalised)


def _suffixes(values: tuple[str, ...], *, multi_label: bool) -> tuple[str, ...]:
    pattern = _MULTI_LABEL_SUFFIX if multi_label else _ANY_SUFFIX
    normalised = []
    for raw in values:
        suffix = str(raw).strip().strip(".").lower()
        if not pattern.fullmatch(suffix):
            need = "at least two DNS labels, e.g. ad.corp.example" if multi_label else "a DNS name"
            raise ValueError(f"invalid fqdn suffix {raw!r}: needs {need}")
        normalised.append(suffix)
    return tuple(normalised)


def _hosts(values: tuple[str, ...]) -> tuple[str, ...]:
    normalised = []
    for raw in values:
        value = canonical_ip(raw) or canonical_name(raw)
        if value is None:
            raise ValueError(f"invalid host {raw!r}: use a hostname, FQDN or IP address")
        normalised.append(value)
    return tuple(normalised)


def _organisational_units(values: tuple[str, ...]) -> tuple[str, ...]:
    for raw in values:
        try:
            rdns = parse_dn(raw)
        except ValueError as exc:
            raise ValueError(f"invalid AD OU {raw!r} ({exc})") from exc
        if not any(kind == "ou" for rdn in rdns for kind, _ in rdn):
            raise ValueError(f"AD OU {raw!r} must name an OU=...; whole domains belong in fqdn_suffixes or cidrs")
    return tuple(str(raw).strip() for raw in values)


class CloudSelector(_Strict):
    provider: Literal["aws", "azure", "gcp"]
    account_ids: tuple[str, ...] = ()
    regions: tuple[str, ...] = ()
    tags: dict[str, str] = Field(default_factory=dict)


class IncludeRules(_Strict):
    cidrs: tuple[str, ...] = ()
    fqdn_suffixes: tuple[str, ...] = ()
    ad_ous: tuple[str, ...] = ()
    cloud: tuple[CloudSelector, ...] = ()

    @field_validator("cidrs")
    @classmethod
    def _valid_cidrs(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return _networks(values, enforce_breadth=True)

    @field_validator("fqdn_suffixes")
    @classmethod
    def _valid_suffixes(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return _suffixes(values, multi_label=True)

    @field_validator("ad_ous")
    @classmethod
    def _valid_ous(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return _organisational_units(values)

    @field_validator("cloud")
    @classmethod
    def _cloud_not_enforced_yet(cls, values: tuple[CloudSelector, ...]) -> tuple[CloudSelector, ...]:
        if values:
            raise ValueError("cloud selectors are not enforced yet (needs the cloud inventory adapter); remove them")
        return values

    def has_perimeter(self) -> bool:
        """CIDRs or DNS suffixes: the only rules a connection target can be verified against."""
        return bool(self.cidrs or self.fqdn_suffixes)


class ExcludeRules(_Strict):
    cidrs: tuple[str, ...] = ()
    fqdn_suffixes: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    asset_classes: tuple[str, ...] = ()

    @field_validator("cidrs")
    @classmethod
    def _valid_cidrs(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return _networks(values, enforce_breadth=False)

    @field_validator("fqdn_suffixes")
    @classmethod
    def _valid_suffixes(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return _suffixes(values, multi_label=False)

    @field_validator("hosts")
    @classmethod
    def _valid_hosts(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return _hosts(values)


class ScanWindow(_Strict):
    selector: str
    cron: str
    duration: str


class NetworkScanning(_Strict):
    allowed: bool = False


class ScopeFile(_Strict):
    """`scope.yaml`: the rules of engagement. Mandatory before anything touches a host."""

    version: Literal[1]
    authorised_by: str
    valid_from: AwareDatetime
    valid_until: AwareDatetime
    include: IncludeRules
    exclude: ExcludeRules = Field(default_factory=ExcludeRules)
    windows: tuple[ScanWindow, ...] = ()
    network_scanning: NetworkScanning = Field(default_factory=NetworkScanning)

    @field_validator("authorised_by")
    @classmethod
    def _names_an_authority(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must name the approving authority")
        return cleaned

    @model_validator(mode="after")
    def _coherent(self) -> ScopeFile:
        if self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be after valid_from")
        if not self.include.has_perimeter():
            raise ValueError(
                "include must name at least one cidr or fqdn suffix: every connection target must be "
                "verifiable (ad_ous only narrow that perimeter)"
            )
        return self


def _own_home_only(value: str | None) -> str | None:
    """Relative paths keep their meaning here, but ~name/... is refused: when that user does not
    exist, the later expanduser() raises outside any check."""
    first = Path(value).parts[:1] if value is not None else ()
    if first and first[0].startswith("~") and first[0] != "~":  # ./~name/x too: pathlib drops the ./
        raise ValueError("~name/... is not supported: write the path out, or use ~/...")
    return value


class InventoryConfig(_Strict):
    sources: tuple[str, ...] = ()
    timeout_seconds: int = Field(default=120, ge=5, le=3600)

    @field_validator("sources")
    @classmethod
    def _sources(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_own_home_only(v) or v for v in values)


class EeConfig(_Strict):
    """Run playbooks in the execution environment image (src/posture/ee.py). `auto`: whenever
    rootless podman is installed; `on`: always (setup and runs fail without a runtime); `off`:
    in-process, as before. Docker is used only when `runtime: docker` is named."""

    mode: Literal["auto", "on", "off"] = "auto"
    runtime: Literal["auto", "podman", "docker"] = "auto"
    network: Literal["bridge", "host"] = "bridge"  # host: targets on the controller's loopback (labs)


class AnsibleRunnerConfig(_Strict):
    # hosts worked on at once. 10 from the scale measurements (2026-11-18, 40 hosts, 6-core
    # controller): about 20% faster than Ansible's 5, while 20 added ~10% more at twice the load
    forks: int | None = Field(default=10, ge=1)
    ee: EeConfig = Field(default_factory=EeConfig)
    job_timeout_seconds: int = Field(default=3600, ge=30, le=86400)  # whole run
    idle_timeout_seconds: int = Field(default=600, ge=30, le=86400)  # no output for this long = hung
    # Ansible pipelining: each module runs over one SSH login instead of about six (2026-12-08, 19
    # stat calls: 33 s and 114 logins -> 10 s and 21). Needs sudo without requiretty, as posture
    # already does (executors/settings.py)
    pipelining: bool = True
    # one SSH connection per host for a whole run, through a socket in a private directory posture
    # makes for the run and removes after it (executors/settings.py and runner.py). Off: every
    # connection logs in on its own, as before
    ssh_connection_reuse: bool = False


class SemaphoreConfig(_Strict):
    """A Semaphore UI the organisation runs. Posture still selects, scope-checks, pins
    and ledgers every run; Semaphore only runs the playbooks posture can hand it whole (no files to
    or from the controller), in a project posture's `executor sync` prepares. The API token, from a
    Semaphore user who can run tasks and manage inventories in that project, sits in a 0600 file."""

    url: str | None = None  # https, or http to a loopback address only
    ca_cert: str | None = None  # PEM bundle for the server's CA; null = the system trust store
    token_file: str | None = None
    project_id: int | None = Field(default=None, ge=1)
    ssh_key: str = Field(default="posture-scan", pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")  # in Semaphore's store
    become_key: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
    repository_path: str = "/posture/ansible"  # where Semaphore sees posture's ansible/ directory
    timeout_seconds: int = Field(default=60, ge=1, le=600)  # one API call
    poll_seconds: int = Field(default=2, ge=1, le=60)

    @field_validator("url")
    @classmethod
    def _url(cls, value: str | None) -> str | None:
        return None if value is None else _store_url(value)

    @field_validator("ca_cert", "token_file", "repository_path")
    @classmethod
    def _absolute(cls, value: str | None) -> str | None:
        return _absolute_path(value)


class ExecutorConfig(_Strict):
    # ansible_runner first; Semaphore runs what it can and the rest runs here
    default: Literal["ansible_runner", "semaphore"] = "ansible_runner"
    ansible_runner: AnsibleRunnerConfig = Field(default_factory=AnsibleRunnerConfig)
    semaphore: SemaphoreConfig = Field(default_factory=SemaphoreConfig)

    @model_validator(mode="after")
    def _usable(self) -> ExecutorConfig:
        settings = self.semaphore
        if self.default == "semaphore" and (
            settings.url is None or settings.token_file is None or settings.project_id is None
        ):
            raise ValueError("executor.default semaphore needs executor.semaphore.url, token_file and project_id")
        return self


Weekday = Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
_CLOCK = r"^([01][0-9]|2[0-3]):[0-5][0-9]$"


class MaintenanceWindow(_Strict):
    """When approved plans may be applied (UTC). `end` before `start` crosses midnight."""

    days: tuple[Weekday, ...] = Field(default=("mon", "tue", "wed", "thu", "fri", "sat", "sun"), min_length=1)
    start: Annotated[str, Field(pattern=_CLOCK)]
    end: Annotated[str, Field(pattern=_CLOCK)]


class FreezePeriod(_Strict):
    """No apply between `start` and `end` (UTC dates, inclusive)."""

    start: date
    end: date
    reason: Annotated[str, Field(min_length=1, max_length=200)]

    @model_validator(mode="after")
    def _ordered(self) -> FreezePeriod:
        if self.end < self.start:
            raise ValueError("freeze period ends before it starts")
        return self


class ApproverKey(_Strict):
    """A person allowed to approve plans, and their SSH public key (one line, as in authorized_keys)."""

    identity: Annotated[str, Field(pattern=r"^[A-Za-z0-9._@+-]{1,128}$")]
    key: Annotated[
        str,
        Field(pattern=r"^(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ecdsa-sha2-nistp(256|384|521)|"
              r"sk-ecdsa-sha2-nistp256@openssh\.com|ssh-rsa) [A-Za-z0-9+/=]{16,4096}( [^\n\r]{0,200})?$"),
    ]  # fmt: skip


class RingPolicy(_Strict):
    """A rollout ring: hosts whose inventory `posture_ring` names it, in policy order;
    the next ring starts no sooner than `soak_hours` after this one finished."""

    name: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")]
    soak_hours: int = Field(default=0, ge=0, le=24 * 30)


def _absolute_path(value: str | None) -> str | None:
    """A secret or CA file is named by an absolute path (or ~/...): a relative one would be read
    from wherever posture happens to be started; ~name/... fails later if that user does not exist."""
    if value is not None and not (value.startswith("/") or value == "~" or value.startswith("~/")):
        raise ValueError("must be an absolute path (or start with ~/)")
    return value


class ItsmConfig(_Strict):
    """The organisation's ITSM tool, which approves remediation plans through change tickets
    (src/posture/remediation/itsm.py): its base URL, a bearer token in a private file, and the
    shared secret it signs every reply with (required: an approval changes hosts as root)."""

    url: Annotated[str, AfterValidator(_store_url)]
    token_file: str
    secret_file: str
    ca_cert: str | None = None
    timeout_seconds: int = Field(default=20, ge=1, le=120)

    @field_validator("token_file", "secret_file", "ca_cert")
    @classmethod
    def _absolute(cls, value: str | None) -> str | None:
        return _absolute_path(value)


_POSIX_USER = r"^[a-z_][a-z0-9_.-]{0,31}$"


class OnboardingConfig(_Strict):
    """Preparing targets (src/posture/onboarding.py): the scan and patch accounts posture creates,
    their public keys (files on the controller, one key each), an optional `from=` list for the
    patch key (the controller's addresses), and the organisation's SSH user CA (optional)."""

    scan_user: str = Field(default="posture-scan", pattern=_POSIX_USER)
    scan_public_key_file: str | None = None
    patch_user: str = Field(default="posture-patch", pattern=_POSIX_USER)
    patch_public_key_file: str | None = None
    patch_key_from: tuple[str, ...] = ()  # CIDRs the patch key may log in from; empty: anywhere
    ssh_user_ca_file: str | None = None  # TrustedUserCAKeys, where the host's sshd includes sshd_config.d

    @field_validator("scan_user", "patch_user")
    @classmethod
    def _not_root(cls, value: str) -> str:
        if value == "root":
            raise ValueError("posture never takes over root: name accounts of its own")
        return value

    @field_validator("scan_public_key_file", "patch_public_key_file", "ssh_user_ca_file")
    @classmethod
    def _key_files(cls, value: str | None) -> str | None:
        return _own_home_only(value)

    @field_validator("patch_key_from")
    @classmethod
    def _cidrs(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        import ipaddress

        return tuple(str(ipaddress.ip_network(v, strict=False)) for v in values)


class SnapshotPolicy(_Strict):
    """Snapshots before patching: hosts whose posture_criticality is listed get an
    LVM snapshot of `mount`'s logical volume before any package changes; if it cannot be taken the
    host is not patched. A listed host without a snapshot method is refused. Restore is a person's
    step (`lvconvert --merge`, then a reboot); the result names each snapshot."""

    lvm: bool = False
    size: str = Field(default="10%ORIGIN", pattern=r"^(?:[1-9][0-9]?%ORIGIN|100%ORIGIN|[1-9][0-9]{0,5}[MG])$")
    mount: str = Field(default="/", pattern=r"^/[A-Za-z0-9/_.-]{0,200}$")
    for_criticality: tuple[Literal["low", "medium", "high", "critical"], ...] = ()  # opt in, e.g. [high, critical]


class RemediationConfig(_Strict):
    """Plan -> human approval -> apply. Remediation stays off until the org sets
    `enabled` and `max_fail_percentage`."""

    enabled: bool = False
    approval_backend: Literal["local", "itsm_webhook"] = "local"
    itsm: ItsmConfig | None = None  # with approval_backend: itsm_webhook
    plan_ttl_hours: int = Field(default=72, ge=1, le=720)  # a plan is re-made after this, not applied
    approval_ttl_hours: int = Field(default=24, ge=1, le=720)  # an approval lapses after this
    max_fail_percentage: int | None = Field(default=None, ge=0, le=100)  # must be set to plan or apply
    batch_size: int = Field(default=1, ge=1, le=1000)  # hosts changed together before the halt check
    # ordered rollout rings; hosts without a listed ring go in the last one; empty: one rollout
    rings: tuple[RingPolicy, ...] = ()
    snapshots: SnapshotPolicy = Field(default_factory=SnapshotPolicy)

    @model_validator(mode="after")
    def _itsm_named(self) -> RemediationConfig:
        if self.approval_backend == "itsm_webhook" and self.itsm is None:
            raise ValueError("approval_backend itsm_webhook needs remediation.itsm (url, token_file, secret_file)")
        return self

    @field_validator("rings")
    @classmethod
    def _unique_rings(cls, value: tuple[RingPolicy, ...]) -> tuple[RingPolicy, ...]:
        names = [r.name for r in value]
        if len(names) != len(set(names)):
            raise ValueError("ring names must be unique")
        return value

    windows: tuple[MaintenanceWindow, ...] = ()  # empty: any time
    freeze_periods: tuple[FreezePeriod, ...] = ()
    reboot: Literal["never"] = "never"  # v1 reports reboot-required, never reboots
    # Windows update plans (src/posture/remediation/windows_plan.py): whether an approved plan may
    # restart a host the update asks to restart (off: installed, pending a restart you schedule)
    windows_reboot: bool = False
    refresh_metadata: bool = True  # planning refreshes the package metadata (the only host change it makes)
    # who may approve (src/posture/remediation/approvals.py); empty: an interactive terminal is required
    approver_keys: tuple[ApproverKey, ...] = ()


class ToolStoreConfig(_Strict):
    """Where pinned tool artefacts come from. Integrity never depends on this: every artefact is
    checked against the SHA-256 in the packaged lockfile, whichever server delivered it."""

    mirror: str | None = None  # base URL laid out as <mirror>/<tool>/<version>/<file>; null = upstream
    # a directory laid out the same way (a verified offline bundle's mirror/, a file share); before `mirror`
    local_mirror: str | None = None
    ca_bundle: str | None = None  # extra CA bundle for TLS-intercepting proxies or internal mirrors
    max_download_mb: int = Field(default=512, ge=1, le=4096)
    timeout_seconds: int = Field(default=300, ge=10, le=3600)

    @field_validator("ca_bundle")
    @classmethod
    def _ca_bundle(cls, value: str | None) -> str | None:
        return _own_home_only(value)

    @field_validator("mirror")
    @classmethod
    def _http_mirror(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parts = urlsplit(value)
        if parts.scheme not in {"https", "http"} or not parts.hostname:
            raise ValueError("mirror must be an http(s) URL")
        if parts.username or parts.password:
            raise ValueError("mirror URL must not embed credentials (they would be logged and recorded)")
        if parts.query or parts.fragment:
            raise ValueError("mirror URL must be a plain base URL (no query or fragment)")
        return value.rstrip("/")

    @field_validator("local_mirror")
    @classmethod
    def _local_mirror(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.startswith("/") or "\x00" in value or "/../" in f"{value}/":
            raise ValueError("local_mirror must be an absolute directory path")
        return value.rstrip("/") or "/"


class IrBridgeConfig(_Strict):
    """Where IR records host holds. Posture only reads that file."""

    holds_file: str | None = None  # null: no holds source; doctor warns that held hosts are unprotected
    holds_required: bool = False  # true: a missing holds file is an error, not "no holds"
    holds_owners: tuple[str, ...] = ()  # users besides root and the posture user trusted to own it (IR's account)

    @field_validator("holds_file")
    @classmethod
    def _absolute(cls, value: str | None) -> str | None:
        try:
            return _absolute_path(value)
        except ValueError:
            raise ValueError("holds_file must be an absolute path (or start with ~/)") from None

    @model_validator(mode="after")
    def _required_needs_file(self) -> IrBridgeConfig:
        if self.holds_required and self.holds_file is None:
            raise ValueError("holds_required needs holds_file")
        return self


_ENV_NAME = r"^[A-Z][A-Z0-9_]{0,63}$"


def _store_url(value: str) -> str:
    """https, or http to a loopback address only (a local development cluster); no credentials,
    query or fragment, because URLs end up in logs and reports. Returned rebuilt from its parts."""
    if any(ch.isspace() or not ch.isprintable() for ch in value):
        raise ValueError("store URLs must not contain whitespace or control characters")
    parts = urlsplit(value)
    if parts.scheme not in {"https", "http"} or not parts.hostname:
        raise ValueError(f"{value!r} is not an http(s) URL")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("store URLs must not carry credentials, a query or a fragment")
    if parts.scheme == "http" and not _loopback(parts.hostname):
        raise ValueError(f"{value!r}: plain http is allowed only to a loopback address; use https")
    try:
        _ = parts.port  # raises ValueError for a port that is not a number in range
    except ValueError as exc:
        raise ValueError(f"{value!r}: invalid port") from exc
    return urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/"), "", ""))


# Index prefixes that name other products' data: posture's roles must never cover them.
RESERVED_INDEX_PREFIXES = frozenset(
    {"logs", "metrics", "traces", "synthetics", "profiling", "security", "apm", "kibana", "elastic", "fleet"}
    | {f"{beat}beat" for beat in ("file", "winlog", "audit", "packet", "metric", "heart", "function")}
)


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class TrivyDbConfig(_Strict):
    repository: str | None = Field(
        default=None, pattern=r"^[a-z0-9.-]+(?::[0-9]+)?(?:/[a-z0-9._-]+)+(?::[A-Za-z0-9._-]+)?$"
    )  # OCI mirror
    max_age_hours: int = Field(default=24, ge=1, le=24 * 30)


class GrypeDbConfig(_Strict):
    url: str | None = None  # listing URL of a mirror (GRYPE_DB_UPDATE_URL); null = Anchore's
    max_age_hours: int = Field(default=24, ge=1, le=24 * 30)

    @field_validator("url")
    @classmethod
    def _https(cls, value: str | None) -> str | None:
        return None if value is None else _store_url(value)


class FeedConfig(_Strict):
    """A prioritisation feed: its URL (or a mirror's) and how old it may be before
    doctor warns. Findings show each feed's age; a missing feed leaves its fields empty."""

    url: str
    max_age_hours: int = Field(default=48, ge=1, le=24 * 60)  # 60 days: msrc data is monthly

    @field_validator("url")
    @classmethod
    def _https(cls, value: str) -> str:
        return _store_url(value)


def _feed(url: str, hours: int) -> Any:
    return Field(default_factory=lambda: FeedConfig(url=url, max_age_hours=hours))


class FeedsConfig(_Strict):
    ca_bundle: str | None = None  # PEM bundle for TLS-intercepting proxies; null = the system trust store
    kev: FeedConfig = _feed("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", 48)
    epss: FeedConfig = _feed("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", 72)
    vulnrichment: FeedConfig = _feed(
        "https://codeload.github.com/cisagov/vulnrichment/tar.gz/refs/heads/develop", 24 * 7
    )
    # "built" is the newest release date in the data, which lags the fetch: a month is still current
    endoflife: FeedConfig = _feed("https://endoflife.date/api/", 24 * 30)  # one <product>.json per OS
    # Windows OS vulnerabilities (src/posture/enrich/msrc.py): `updates` + `cvrf/<YYYY-Mon>` under
    # this base. "built" is the newest release's revision date: monthly, so five weeks is current.
    msrc: FeedConfig = _feed("https://api.msrc.microsoft.com/cvrf/v3.0/", 24 * 35)
    msrc_months: int = Field(default=12, ge=3, le=60)  # monthly releases kept (~30 MB each to fetch)
    # FreeBSD vulnerabilities (src/posture/enrich/vuxml.py): the VuXML document `pkg audit` uses.
    # "built" is its newest entry date; entries arrive most days, so a week is still current.
    vuxml: FeedConfig = _feed("https://vuxml.freebsd.org/freebsd/vuln.xml.xz", 24 * 7)

    @field_validator("ca_bundle")
    @classmethod
    def _ca_bundle(cls, value: str | None) -> str | None:
        return _own_home_only(value)


class DataSourcesConfig(_Strict):
    """Vulnerability data posture matches against. Scans refuse stale data."""

    trivy_db: TrivyDbConfig = Field(default_factory=TrivyDbConfig)
    grype_db: GrypeDbConfig = Field(default_factory=GrypeDbConfig)
    # `sbom rematch` uses a host's stored inventory only while it is younger than this; older
    # ones say more about the past than the host: scan it again
    sbom_max_age_days: int = Field(default=30, ge=1, le=365)
    feeds: FeedsConfig = Field(default_factory=FeedsConfig)
    # dpkg hosts: the package files posture reads file modes from (src/posture/package_modes.py),
    # fetched over HTTPS and kept only once verified; `package_archives` adds archive roots (an
    # internal mirror) tried before the host's own and the distribution's
    package_downloads: bool = True
    package_archives: tuple[
        Annotated[str, Field(pattern=r"^https://[A-Za-z0-9.-]{1,253}(:\d{1,5})?(/[A-Za-z0-9._~+/-]{0,400})?$")], ...
    ] = ()


_SCHEDULE = re.compile(r"off|daily|weekly|[A-Za-z0-9*:,./~ -]{1,64}")


def _schedule(value: str) -> str:
    """off | daily | weekly | a systemd OnCalendar expression (letters, digits and *:,./~ - only)."""
    text = " ".join(str(value).split())
    text = text.lower() if text.lower() in {"off", "daily", "weekly"} else text
    if not _SCHEDULE.fullmatch(text):
        raise ValueError(f"{value!r}: use off, daily, weekly or an OnCalendar expression")
    return text


class ScheduleConfig(_Strict):
    """Scheduled jobs (setup/steps/timers.py): refresh the vulnerability data and
    feeds, then re-match stored inventories. Separate from `service`, so changing a schedule never
    restarts the HTTP server."""

    feeds: Annotated[str, AfterValidator(_schedule)] = "daily"
    sbom_rematch: Annotated[str, AfterValidator(_schedule)] = "daily"


class SoftwareInventoryConfig(_Strict):
    """The full software inventory taken with Linux os_packages scans (src/posture/app_inventory.py):
    posture's pinned Syft, run from a temporary directory on each host and removed afterwards."""

    enabled: bool = True
    timeout_seconds: int = Field(default=1800, ge=60, le=4 * 3600)  # per host, enforced on the host


class NetworkConfig(_Strict):
    """nmap for the network layer (src/posture/network.py); scanning also needs the scope's
    `network_scanning: allowed: true`."""

    max_rate: int = Field(default=300, ge=1, le=10_000)  # packets per second
    # every TCP port (nmap -p-), the full-strength default; false: only the `top_ports` most common
    # ones nmap's service list knows (a service on any other port is never seen)
    all_ports: bool = True
    top_ports: int = Field(default=1000, ge=1, le=65_535)
    host_timeout_seconds: int = Field(default=1800, ge=30, le=3600)  # all ports at 300/s: minutes per host
    # Nuclei on the services nmap found (pinned binary and templates; see src/posture/scanners/nuclei.py)
    nuclei: bool = True
    nuclei_severities: tuple[Literal["info", "low", "medium", "high", "critical"], ...] = Field(
        default=("low", "medium", "high", "critical"), min_length=1
    )
    # safe: also skips templates that prove a bug by sending its payload (rce, lfi, sqli, ...)
    nuclei_profile: Literal["safe", "standard"] = "safe"
    nuclei_rate_limit: int = Field(default=50, ge=1, le=1000)  # requests per second
    nuclei_exclude_tags: tuple[
        Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")], ...
    ] = ()  # added to posture's
    nuclei_timeout_seconds: int = Field(default=3600, ge=60, le=4 * 3600)
    # `posture network discover`: networks swept for hosts in no inventory (inside the scope's include CIDRs)
    discovery_cidrs: tuple[str, ...] = ()

    @field_validator("discovery_cidrs")
    @classmethod
    def _cidrs(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for value in values:
            ipaddress.ip_network(value, strict=False)
        return values


_CAC_LOOKUPS = (
    "list_products",
    "list_profiles",
    "get_profile_details",
    "search_rules",
    "get_rule_details",
    "get_rule_product_availability",
    "list_controls",
    "get_control_details",
    "search_control_requirements",
)
_FLEET_TOOLS = (
    "get_total_system_count",
    "get_aggregate_platforms",
    "get_fleets",
    "get_labels",
    "get_policies",
    "get_endpoints",
    "get_host",
    "get_host_policies",
    "get_software",
    "get_policy_compliance",
    "get_policy_hosts",
    "get_vulnerability_impact",
    "get_vulnerability_hosts",
)
_UPSTREAM_TOOLS = {"osv": ("get_vulnerability_details", "scan_vulnerable_dependencies"), "trivy": ("scan_filesystem",),
                   "cac": _CAC_LOOKUPS, "fleet": _FLEET_TOOLS}  # fmt: skip
UpstreamTool = Literal[
    "get_vulnerability_details",
    "scan_vulnerable_dependencies",
    "scan_filesystem",
    "list_products",
    "list_profiles",
    "get_profile_details",
    "search_rules",
    "get_rule_details",
    "get_rule_product_availability",
    "list_controls",
    "get_control_details",
    "search_control_requirements",
    "get_total_system_count",
    "get_aggregate_platforms",
    "get_fleets",
    "get_labels",
    "get_policies",
    "get_endpoints",
    "get_host",
    "get_host_policies",
    "get_software",
    "get_policy_compliance",
    "get_policy_hosts",
    "get_vulnerability_impact",
    "get_vulnerability_hosts",
]


def _sane_url(url: str) -> bool:
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        return False
    host = parts.hostname or ""
    label = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
    try:
        ipaddress.ip_address(host)
        named = True
    except ValueError:
        named = bool(host) and all(label.fullmatch(part) for part in host.split("."))
    return named and (port is None or 0 < port <= 65535)


def _loopback_url(url: str) -> bool:
    from urllib.parse import urlsplit

    host = urlsplit(url).hostname or ""
    try:
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class UpstreamConfig(_Strict):
    """An upstream MCP server behind posture's gateway (src/posture/upstreams.py): a preset only,
    and only the tools listed in `allow` are offered (default: none)."""

    name: Annotated[str, Field(pattern=r"^[a-z][a-z0-9]{0,15}$")]
    preset: Literal["osv", "trivy", "cac", "fleet"]
    allow: tuple[UpstreamTool, ...] = ()
    # `cac` only: the Python package index its environment is installed from (default PyPI);
    # every package is still checked against posture's hash-pinned lock
    python_index: Annotated[str, Field(pattern=r"^https://[^\s]+$")] | None = None
    # `fleet` only: the organisation's Fleet (https; http only to a loopback address), a file
    # holding an API-only observer token (0600, posture's user), optionally its CA, and the
    # operator-built fleet-mcp (Fleet publishes no binary): where setup copies it from, and the
    # SHA-256 every copy must have
    fleet_url: (
        Annotated[str, Field(pattern=r"^https?://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?/?$")] | None
    ) = None
    fleet_api_key_file: Annotated[str, Field(pattern=r"^/[^\x00]{1,1023}$")] | None = None
    fleet_ca_file: Annotated[str, Field(pattern=r"^/[^\x00]{1,1023}$")] | None = None
    binary: Annotated[str, Field(pattern=r"^/[^\x00]{1,1023}$")] | None = None
    binary_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = None

    @model_validator(mode="after")
    def _offered(self) -> UpstreamConfig:
        offered = _UPSTREAM_TOOLS[self.preset]
        if extra := [tool for tool in self.allow if tool not in offered]:
            raise ValueError(f"preset {self.preset} does not offer {', '.join(extra)} (it offers {', '.join(offered)})")
        fleet_fields = ("fleet_url", "fleet_api_key_file", "fleet_ca_file", "binary", "binary_sha256")
        if self.preset == "fleet":
            if missing := [f for f in ("fleet_url", "fleet_api_key_file", "binary_sha256") if getattr(self, f) is None]:
                raise ValueError(f"preset fleet needs {', '.join(missing)}")
            if self.fleet_url and not _sane_url(self.fleet_url):
                raise ValueError("fleet_url: a host name of dot-separated labels (or an IP), a port up to 65535")
            if self.fleet_url and self.fleet_url.startswith("http://") and not _loopback_url(self.fleet_url):
                raise ValueError("fleet_url: https, or http only to a loopback address (a lab Fleet)")
        elif stray := [f for f in fleet_fields if getattr(self, f) is not None]:
            raise ValueError(f"{', '.join(stray)}: only for preset fleet")
        if self.python_index is not None and self.preset != "cac":
            raise ValueError("python_index: only for preset cac")
        return self


class BenchmarkConfig(_Strict):
    """The `config` layer. Linux, OpenSCAP (src/posture/benchmark.py): profiles in order of
    preference, by the SCAP Security Guide's short id (`xccdf_org.ssgproject.content_profile_<id>`);
    the first one the host's content offers is evaluated. Windows: HardeningKitty's lists."""

    # CIS Level 2 Server first, in both of the SSG's spellings (Debian and Ubuntu:
    # cis_level2_server; the Red Hat family, SUSE and Amazon: cis), then Level 1, then the
    # distribution's own baseline where there is no CIS profile
    profiles: tuple[Annotated[str, Field(pattern=r"^[a-z0-9_]{1,50}$")], ...] = Field(
        default=("cis_level2_server", "cis", "cis_level1_server", "cis_server_l1", "standard"), min_length=1
    )
    # Windows (src/posture/windows_config.py): HardeningKitty's Microsoft security baselines (`msft`)
    # or CIS benchmarks (`cis`); `windows_levels` picks the CIS rows (L1, L2, NG next-generation
    # security, BL BitLocker); rows without a level are always checked.
    windows_family: Literal["msft", "cis"] = "msft"
    windows_levels: tuple[Literal["L1", "L2", "NG", "BL"], ...] = Field(default=("L1",), min_length=1)


MissionImpact = Literal["low", "medium", "high"]
SlaSeverity = Literal["critical", "high", "medium", "low", "info", "unknown"]
SlaDays = Annotated[int, Field(ge=0, le=3650)]


class PciSla(_Strict):
    """PCI DSS v4.0.1 Req. 6.3.3 (src/posture/enrich/sla_packs.py): what the organisation's risk
    ranking (Req. 6.3.1) calls critical is due one month after the start; the rest after
    `other_days`, or without a due date when the organisation has not set its time frame."""

    critical_severities: tuple[SlaSeverity, ...] = ("critical",)
    critical_kev: bool = True  # a CISA KEV listing ranks critical
    other_days: SlaDays | None = None


class CustomSla(_Strict):
    """The organisation's days by SSVC decision and by severity; the sooner applies, and a KEV
    catalogue due date when sooner still."""

    by_decision: dict[Literal["act", "attend", "track*", "track"], SlaDays] = Field(default_factory=dict)
    by_severity: dict[SlaSeverity, SlaDays] = Field(default_factory=dict)
    kev_due_date: bool = True


class RiskConfig(_Strict):
    """Prioritisation: CISA SSVC (coordinator tree 2.0.3) for the decision and
    BOD 26-04 remediation timelines for due dates. SSVC's Mission and Well-Being Impact comes from
    the host's `posture_mission_impact`, else its asset class here, else the default. BOD 26-04's
    "publicly exposed" comes from the host's `posture_publicly_exposed`; when that is not set the
    stricter timeline (exposed) applies and the finding says it was assumed."""

    mission_impact_default: MissionImpact = "medium"
    mission_impact_by_asset_class: dict[str, MissionImpact] = Field(default_factory=dict)
    sla_policy: Literal["bod-26-04", "pci-dss-4", "custom", "none"] = "bod-26-04"
    sla_pci: PciSla = Field(default_factory=PciSla)
    sla_custom: CustomSla | None = None

    @model_validator(mode="after")
    def _custom_named(self) -> RiskConfig:
        if self.sla_policy == "custom" and (self.sla_custom is None or not (self.sla_custom.by_decision or
                                                                            self.sla_custom.by_severity)):  # fmt: skip
            raise ValueError("sla_policy custom needs risk.sla_custom with by_decision and/or by_severity (days)")
        return self


class StoreRetention(_Strict):
    findings_days: int = Field(default=365, ge=1, le=3650)
    activity_days: int = Field(default=400, ge=1, le=3650)  # IR looks back over posture's own activity


class ElasticsearchStoreConfig(_Strict):
    """Findings in Elasticsearch data streams, next to the local store, which stays the
    source of truth. Hosts are URLs (not secrets); the API key is read from a file at use."""

    enabled: bool = False
    hosts: tuple[str, ...] = ()
    hosts_env: str | None = Field(default=None, pattern=_ENV_NAME)  # e.g. ELASTICSEARCH_HOSTS, comma-separated
    ca_cert: str | None = None  # PEM bundle for the cluster's CA; null = the system trust store
    api_key_file: str | None = None  # the writer key (encoded API key), 0600, owned by the posture user
    index_prefix: str = Field(default="crowdsentinel-posture", pattern=r"^[a-z][a-z0-9-]{0,40}[a-z0-9]$")
    timeout_seconds: int = Field(default=30, ge=1, le=600)
    retention: StoreRetention = Field(default_factory=StoreRetention)
    # a finding that is only seen again (same state, sources, fix) is re-sent at most this often,
    # so daily re-matching does not add a document per finding per day
    resend_unchanged_days: int = Field(default=7, ge=1, le=90)

    @field_validator("hosts")
    @classmethod
    def _urls(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_store_url(value) for value in values)

    @field_validator("index_prefix")
    @classmethod
    def _own_prefix(cls, value: str) -> str:
        if value.split("-")[0] in RESERVED_INDEX_PREFIXES:
            raise ValueError(f"index_prefix {value!r} would overlap another product's indices")
        return value

    @field_validator("ca_cert", "api_key_file")
    @classmethod
    def _absolute(cls, value: str | None) -> str | None:
        return _absolute_path(value)

    @model_validator(mode="after")
    def _reachable(self) -> ElasticsearchStoreConfig:
        if self.enabled and not (self.hosts or self.hosts_env):
            raise ValueError("an enabled store needs hosts or hosts_env")
        if self.enabled and self.api_key_file is None:
            raise ValueError("an enabled store needs api_key_file (the writer key)")
        return self


class BloodHoundConfig(_Strict):
    """A BloodHound CE instance the organisation runs (posture neither ships nor runs it). Two API
    tokens, each in its own 0600 file as `<token id>:<token key>`, read at use: one whose user has
    BloodHound's Read-Only role (posture's queries) and, optionally, one with the Upload-Only role
    (collections posture ingests). A token whose user holds any other role is refused, so neither
    can change the graph or BloodHound's settings."""

    enabled: bool = False
    url: str | None = None  # https, or http to a loopback address only
    ca_cert: str | None = None  # PEM bundle for the server's CA; null = the system trust store
    read_token_file: str | None = None
    upload_token_file: str | None = None
    timeout_seconds: int = Field(default=60, ge=1, le=600)
    # where on a Windows host the collector runs (a per-run folder below it, removed afterwards):
    # null = the scan identity's temporary folder. A fixed folder lets endpoint protection allow
    # SharpHound there and nowhere else; the scan identity must be able to create folders in it.
    collection_dir: str | None = Field(default=None, pattern=r"^[A-Za-z]:\\[A-Za-z0-9 ._\\-]{1,200}$")

    @field_validator("url")
    @classmethod
    def _url(cls, value: str | None) -> str | None:
        return None if value is None else _store_url(value)

    @field_validator("ca_cert", "read_token_file", "upload_token_file")
    @classmethod
    def _absolute(cls, value: str | None) -> str | None:
        return _absolute_path(value)

    @model_validator(mode="after")
    def _usable(self) -> BloodHoundConfig:
        if self.enabled and (self.url is None or self.read_token_file is None):
            raise ValueError("an enabled bloodhound needs url and read_token_file (a Read-Only user's token)")
        return self


class StoresConfig(_Strict):
    elasticsearch: ElasticsearchStoreConfig = Field(default_factory=ElasticsearchStoreConfig)


_SCOPE = r"^[a-z][a-z0-9:_.-]{0,63}$"


class ServiceAuthConfig(_Strict):
    """JWT bearer tokens for the HTTP transport (RS256 only). Tokens come from the organisation's
    identity provider (`jwks_uri` or `public_key_file`), or, when neither is set, from
    `crowdsentinel posture token create`, signed with a key setup keeps in `<home>/secrets`."""

    issuer: str = Field(default="crowdsentinel-posture", min_length=1, max_length=512)
    audience: str = Field(default="crowdsentinel-posture", min_length=1, max_length=512)
    jwks_uri: str | None = None
    public_key_file: str | None = None  # PEM public key of the token issuer
    required_scopes: tuple[Annotated[str, Field(pattern=_SCOPE)], ...] = Field(default=("posture:read",), min_length=1)
    max_token_lifetime_hours: int = Field(default=24, ge=1, le=720)  # tokens valid for longer are refused

    @field_validator("jwks_uri")
    @classmethod
    def _https_jwks(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parts = urlsplit(_store_url(value))
        if parts.scheme != "https":
            raise ValueError("jwks_uri must be https")
        return value

    @field_validator("public_key_file")
    @classmethod
    def _absolute_key(cls, value: str | None) -> str | None:
        return _absolute_path(value)

    @model_validator(mode="after")
    def _one_source(self) -> ServiceAuthConfig:
        if self.jwks_uri and self.public_key_file:
            raise ValueError("give jwks_uri or public_key_file, not both")
        return self

    @property
    def local_issuer(self) -> bool:
        """Tokens are issued by `posture token create` with setup's signing key."""
        return self.jwks_uri is None and self.public_key_file is None


class ServiceConfig(_Strict):
    """How the posture MCP server is reached. stdio: MCP clients start it, no
    listener. streamable-http: a long-running service; it never starts without token auth, and
    off loopback it never starts without TLS."""

    transport: Literal["stdio", "streamable-http"] = "stdio"
    host: str = "127.0.0.1"
    port: int = Field(default=8001, ge=1, le=65535)  # the IR server defaults to 8000
    path: str = Field(default="/mcp/", pattern=r"^/[a-z0-9/_-]{0,63}$")
    tls_cert_file: str | None = None
    tls_key_file: str | None = None
    allowed_origins: tuple[str, ...] = ()  # browser origins allowed besides loopback (e.g. https://soc.corp.example)
    auth: ServiceAuthConfig = Field(default_factory=ServiceAuthConfig)

    @field_validator("host")
    @classmethod
    def _bind(cls, value: str) -> str:
        normalised = canonical_ip(value) or canonical_name(value)
        if normalised is None:
            raise ValueError(f"invalid bind address {value!r}")
        return normalised

    @field_validator("allowed_origins")
    @classmethod
    def _origins(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for value in values:
            parts = urlsplit(value)
            plain = not (parts.username or parts.password or parts.query or parts.fragment)
            printable = all(ch.isprintable() and not ch.isspace() for ch in value)
            if (
                parts.scheme not in {"https", "http"}
                or not parts.hostname
                or parts.path not in {"", "/"}
                or not (plain and printable)
            ):
                raise ValueError(f"{value!r} is not an origin (scheme://host[:port])")
        return values

    @field_validator("tls_cert_file", "tls_key_file")
    @classmethod
    def _absolute_tls(cls, value: str | None) -> str | None:
        return _absolute_path(value)

    @model_validator(mode="after")
    def _tls_off_loopback(self) -> ServiceConfig:
        if (self.tls_cert_file is None) != (self.tls_key_file is None):
            raise ValueError("give both tls_cert_file and tls_key_file, or neither")
        if self.transport != "stdio" and not _loopback(self.host) and self.tls_cert_file is None:
            raise ValueError("an HTTP listener off loopback needs tls_cert_file and tls_key_file")
        return self

    @property
    def tls(self) -> bool:
        return self.tls_cert_file is not None

    def hidden_from_system_sandbox(self) -> list[str]:
        """Files the system unit must read that its ProtectHome=yes sandbox hides."""
        wanted = (self.tls_cert_file, self.tls_key_file, self.auth.public_key_file)
        hidden = ("/home/", "/root/", "/run/user/")
        return [name for name in wanted if name and os.path.expanduser(name).startswith(hidden)]


def _proxy_url(value: str) -> str:
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.query or parts.fragment:
        raise ValueError(f"{value!r} is not an http(s) proxy URL")
    if parts.username or parts.password:
        raise ValueError("a proxy URL must not carry credentials (posture.yaml is not a secret store)")
    return value


WEBHOOK_EVENTS = ("findings", "approvals", "rollouts", "runs", "scope", "holds", "test")


class WebhookConfig(_Strict):
    """A system posture tells about what happens (src/posture/webhooks.py): each ledger event of
    the groups in `events` is POSTed to `url` as JSON, in ledger order, signed with HMAC-SHA256
    when `secret_file` is set. `min_severity` limits the findings listed in a findings event."""

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,62}$")
    url: Annotated[str, AfterValidator(_store_url)]
    events: tuple[Literal["findings", "approvals", "rollouts", "runs", "scope", "holds", "test"], ...] = Field(
        min_length=1
    )
    secret_file: str | None = None
    ca_cert: str | None = None
    min_severity: Literal["critical", "high", "medium", "low", "info", "unknown"] = "high"
    timeout_seconds: int = Field(default=10, ge=1, le=60)
    # an explicit egress proxy (http or https URL); the environment's http(s)_proxy is never used
    proxy: Annotated[str, AfterValidator(_proxy_url)] | None = None

    @field_validator("secret_file", "ca_cert")
    @classmethod
    def _absolute(cls, value: str | None) -> str | None:
        return _absolute_path(value)


def _unique_webhooks(value: tuple[WebhookConfig, ...]) -> tuple[WebhookConfig, ...]:
    if len({w.name for w in value}) != len(value):
        raise ValueError("webhook names must be unique")
    return value


_DNS_NAME = r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"


class JumpHost(_Strict):
    """The SSH jump host posture goes through to reach a segment's hosts (src/posture/segments.py).
    Its host key must be in posture's known_hosts like any target's; `identity` is a key file in
    posture's ssh directory (<home>/ssh/), which a containerized run also sees."""

    host: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")  # an address or a DNS name
    port: int = Field(default=22, ge=1, le=65_535)
    user: str = Field(pattern=r"^[a-z_][a-z0-9_.-]{0,31}$")
    identity: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class Segment(_Strict):
    """A network zone: the hosts whose connection target lies in `networks` or under
    `fqdn_suffixes`. With `jump`, posture reaches them only through that jump host; network
    scans (nmap, Nuclei, discovery) do not go through jump hosts. `max_parallel` caps how many of
    a run's hosts are worked on at once while the run includes any host of this segment."""

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,62}$")
    networks: tuple[str, ...] = ()
    fqdn_suffixes: tuple[str, ...] = ()
    jump: JumpHost | None = None
    max_parallel: int | None = Field(default=None, ge=1, le=1000)

    @field_validator("networks")
    @classmethod
    def _networks(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(str(ipaddress.ip_network(value, strict=False)) for value in values)

    @field_validator("fqdn_suffixes")
    @classmethod
    def _suffixes(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        cleaned = tuple(value.strip().lower().strip(".") for value in values)
        bad = [value for value in cleaned if not re.fullmatch(_DNS_NAME, value)]
        if bad:
            raise ValueError(f"not a DNS suffix: {bad[0][:80]!r}")
        return cleaned

    @model_validator(mode="after")
    def _has_members(self) -> Segment:
        if not self.networks and not self.fqdn_suffixes:
            raise ValueError(f"segment {self.name!r} names no networks or fqdn_suffixes: it would hold no host")
        return self


def _segments_coherent(segments: tuple[Segment, ...]) -> tuple[Segment, ...]:
    """Each target belongs to one segment at most, and a jump host is reached directly."""
    if len({s.name for s in segments}) != len(segments):
        raise ValueError("segment names must be unique")
    nets = [(s.name, ipaddress.ip_network(n)) for s in segments for n in s.networks]
    for i, (first, a) in enumerate(nets):
        for second, b in nets[i + 1 :]:
            if a.version == b.version and a.overlaps(b):
                raise ValueError(f"segments {first!r} and {second!r} overlap ({a}, {b}): a host must have one route")
    suffixes = [(s.name, x) for s in segments for x in s.fqdn_suffixes]
    if len({x for _, x in suffixes}) != len(suffixes):
        raise ValueError("an fqdn suffix is named by two segments: a host must have one route")
    for segment in segments:
        jump = segment.jump.host if segment.jump else None
        address = canonical_ip(jump) if jump else None
        for other in segments:  # its own zone is fine: the controller may reach only the jump host there
            behind = (
                other is not segment
                and other.jump is not None
                and (
                    (address and any(ipaddress.ip_address(address) in ipaddress.ip_network(n) for n in other.networks))
                    or (jump and any(jump.lower() == x or jump.lower().endswith("." + x) for x in other.fqdn_suffixes))
                )
            )
            if behind:
                raise ValueError(f"segment {segment.name!r}: its jump host {jump} is itself in segment "
                                 f"{other.name!r}, behind a jump host: chained jump hosts are not supported")  # fmt: skip
    return segments


class PostureConfig(_Strict):
    """`posture.yaml`. Later phases extend this model; unknown sections are rejected until then."""

    config_version: Literal[1] = 1
    tenant: str = Field(default="default", pattern=r"^[a-z0-9][a-z0-9_-]{0,62}$")
    inventory: InventoryConfig = Field(default_factory=InventoryConfig)
    executor: ExecutorConfig = Field(default_factory=ExecutorConfig)
    remediation: RemediationConfig = Field(default_factory=RemediationConfig)
    onboarding: OnboardingConfig = Field(default_factory=OnboardingConfig)
    tool_store: ToolStoreConfig = Field(default_factory=ToolStoreConfig)
    ir_bridge: IrBridgeConfig = Field(default_factory=IrBridgeConfig)
    stores: StoresConfig = Field(default_factory=StoresConfig)
    service: ServiceConfig = Field(default_factory=ServiceConfig)
    data_sources: DataSourcesConfig = Field(default_factory=DataSourcesConfig)
    risk: RiskConfig = Field(default_factory=RiskConfig)
    schedule: ScheduleConfig = Field(default_factory=ScheduleConfig)
    benchmarks: BenchmarkConfig = Field(default_factory=BenchmarkConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    software_inventory: SoftwareInventoryConfig = Field(default_factory=SoftwareInventoryConfig)
    upstreams: tuple[UpstreamConfig, ...] = ()
    bloodhound: BloodHoundConfig = Field(default_factory=BloodHoundConfig)
    segments: Annotated[tuple[Segment, ...], AfterValidator(_segments_coherent)] = ()
    webhooks: Annotated[tuple[WebhookConfig, ...], AfterValidator(_unique_webhooks)] = ()

    @field_validator("upstreams")
    @classmethod
    def _unique_upstreams(cls, value: tuple[UpstreamConfig, ...]) -> tuple[UpstreamConfig, ...]:
        if len({u.name for u in value}) != len(value):
            raise ValueError("upstream names must be unique")
        return value
