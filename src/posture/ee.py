"""Execution environment: Ansible runs in a pinned container image.

The image is built locally from parts that are all pinned:
- the base image, by digest (lockfile `ee`);
- ansible-core and the PSRP stack, hash-pinned (`setup/requirements-ee.lock.txt`, the dependency
  closure of EE_ROOTS cut from the release's requirements lock);
- the lockfile's collections, from tarballs checked against their SHA-256;
- openssh-client from the base image's Debian archive (apt verifies its signatures).

It is named `localhost/crowdsentinel-posture-ee:<digest>` and labelled with the digest of
everything that went into it, so an image built from anything else never matches. Runs mount
only what a playbook needs, read-only and at the same paths (the run directory read-write):
posture's ssh directory and ansible.cfg, the inventory sources, the system known_hosts. Secrets,
the ledger and the findings store stay outside.

Runtime: rootless podman when installed. Docker only when chosen explicitly: docker access is
root-equivalent, so posture never grants it, but an operator who already has it may use it.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import os
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from src.posture.config.models import EeConfig
from src.posture.errors import ConfigError
from src.posture.home import PostureHome
from src.posture.toolstore.lockfile import ExecutionEnvironment, Lockfile

REPOSITORY = "localhost/crowdsentinel-posture-ee"
LABEL = "org.crowdsentinel.posture.ee"
REQUIREMENTS_EE = Path(__file__).resolve().parent / "setup" / "requirements-ee.lock.txt"
EE_ROOTS = ("ansible-core", "pypsrp")
COLLECTIONS_IN_IMAGE = "/usr/share/ansible/collections"
SSH_IN_IMAGE = "/usr/bin/ssh"
PACKAGES_FILE = "/usr/share/crowdsentinel-ee-packages"  # the apt versions this build installed
_ENTRY = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==")

ENTRYPOINT = """#!/bin/sh
# Docker runs the container as the controller's uid, which the image does not know; ssh refuses
# to run for a user without a passwd entry. Add one (the image keeps /etc/passwd group-writable,
# and that uid runs in group 0), then hand over.
if ! whoami >/dev/null 2>&1; then
    echo "posture:x:$(id -u):$(id -g):posture:/runner:/bin/sh" >> /etc/passwd
fi
export HOME=/runner
export ANSIBLE_LOCAL_TEMP="${ANSIBLE_LOCAL_TEMP:-/tmp/ansible-local-$(id -u)}"
exec "$@"
"""


def _blocks(lock_text: str) -> dict[str, list[str]]:
    """Requirement blocks (a pin line plus its hash lines) by canonical name, in file order."""
    blocks: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in lock_text.splitlines():
        match = _ENTRY.match(line)
        if match:
            current = blocks.setdefault(canonicalize_name(match.group(1)), [])
            current.append(line)
        elif current is not None and line.startswith(" "):
            current.append(line)
        else:
            current = None
    return blocks


def _closure(roots: Iterable[str], environment: dict[str, str]) -> set[str]:
    """Distributions `roots` need, from the installed metadata (markers evaluated for `environment`)."""
    seen: set[str] = set()
    queue = [canonicalize_name(root) for root in roots]
    while queue:
        name = queue.pop()
        if name in seen:
            continue
        seen.add(name)
        for raw in importlib.metadata.requires(name) or []:
            requirement = Requirement(raw)
            if requirement.marker is None or requirement.marker.evaluate({**environment, "extra": ""}):
                queue.append(canonicalize_name(requirement.name))
    return seen


def ee_requirements(lock_text: str, python: str, roots: Sequence[str] = EE_ROOTS) -> str:
    """The EE's hash-pinned requirements: the closure of `roots`, cut from the release lock."""
    environment = {**{name: str(value) for name, value in default_environment().items()}, "python_version": python}
    wanted = _closure(roots, environment)
    blocks = _blocks(lock_text)
    missing = sorted(wanted - set(blocks))
    if missing:
        raise ValueError(f"not in the requirements lock: {', '.join(missing)}")
    header = f"# The execution environment's requirements: the closure of {', '.join(roots)} (posture.ee).\n"
    return header + "".join("\n".join(blocks[name]) + "\n" for name in sorted(wanted))


def containerfile(ee: ExecutionEnvironment, collections: Sequence[str], digest: str) -> str:
    install = "".join(f" /tmp/collections/{name}" for name in collections)
    lines = [
        f"FROM {ee.reference}",
        "ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \\",
        f"    ANSIBLE_COLLECTIONS_PATH={COLLECTIONS_IN_IMAGE}",
        "RUN apt-get update && apt-get install -y --no-install-recommends openssh-client \\",
        f"    && dpkg-query -W -f '${{Package}} ${{Version}}\\n' openssh-client > {PACKAGES_FILE} \\",
        "    && rm -rf /var/lib/apt/lists/*",
        "COPY requirements-ee.txt /tmp/requirements-ee.txt",
        "RUN pip install --no-deps --require-hashes -r /tmp/requirements-ee.txt && rm /tmp/requirements-ee.txt",
    ]
    if collections:
        lines += [
            "COPY collections/ /tmp/collections/",
            f"RUN ansible-galaxy collection install --offline --no-deps -p {COLLECTIONS_IN_IMAGE}{install} \\",
            "    && rm -rf /tmp/collections /root/.ansible /tmp/ansible-local*",
        ]
    lines += [
        "COPY entrypoint.sh /usr/local/bin/posture-ee-entrypoint",
        "RUN chmod 0755 /usr/local/bin/posture-ee-entrypoint && chmod g=u /etc/passwd \\",
        "    && mkdir -p /runner && chmod 0775 /runner",
        'ENTRYPOINT ["/usr/local/bin/posture-ee-entrypoint"]',
        f'LABEL {LABEL}="{digest}"',
        "",
    ]
    return "\n".join(lines)


@dataclass(frozen=True)
class BuildContext:
    """The files of an image build and the digest of everything in them."""

    files: dict[str, bytes]  # relative path -> content (collections/<file> for the tarballs)
    digest: str

    @property
    def reference(self) -> str:
        return f"{REPOSITORY}:{self.digest[:16]}"


def image_digest(ee: ExecutionEnvironment, requirements: str, collections: dict[str, str]) -> str:
    """Digest of everything an image is built from. `collections`: file name -> pinned SHA-256
    (the tarballs are checked against it before they go into a build)."""
    recipe = containerfile(ee, sorted(collections), "")  # the build steps themselves, label left out
    parts = {
        "base": ee.reference,
        "Containerfile": hashlib.sha256(recipe.encode()).hexdigest(),
        "requirements-ee.txt": hashlib.sha256(requirements.encode()).hexdigest(),
        "entrypoint.sh": hashlib.sha256(ENTRYPOINT.encode()).hexdigest(),
        **{f"collections/{name}": sha for name, sha in collections.items()},
    }
    return hashlib.sha256("".join(f"{k}\0{v}\n" for k, v in sorted(parts.items())).encode()).hexdigest()


def expected(lock: Lockfile) -> BuildContext:
    """What the image for `lock` is: its digest and reference (files are added by `build_files`)."""
    if lock.ee is None:
        raise ConfigError("this release's lockfile pins no execution environment")
    collections = {c.filename: c.sha256 for c in lock.collections.values()}
    return BuildContext({}, image_digest(lock.ee, REQUIREMENTS_EE.read_text(), collections))


def build_files(lock: Lockfile, tarballs: dict[str, bytes]) -> BuildContext:
    """The build context. Every tarball is hashed again here, against the lockfile."""
    target = expected(lock)
    assert lock.ee is not None
    pinned = {c.filename: c.sha256 for c in lock.collections.values()}
    for name, content in tarballs.items():
        if pinned.get(name) != hashlib.sha256(content).hexdigest():
            raise ConfigError(f"{name} does not match the lockfile: refusing to build with it")
    files = {
        "requirements-ee.txt": REQUIREMENTS_EE.read_bytes(),
        "entrypoint.sh": ENTRYPOINT.encode(),
        "Containerfile": containerfile(lock.ee, sorted(tarballs), target.digest).encode(),
        **{f"collections/{name}": content for name, content in tarballs.items()},
    }
    return BuildContext(files, target.digest)


def choose_runtime(wanted: str, which: Callable[[str], str | None]) -> str | None:
    """The container runtime binary: podman for `auto`; docker only when asked for by name."""
    if wanted == "docker":
        return which("docker")
    return which("podman")


@dataclass(frozen=True)
class EeChoice:
    enabled: bool
    runtime: str | None
    reason: str


def resolve(config: EeConfig, which: Callable[[str], str | None]) -> EeChoice:
    """Whether runs use the EE, and with which runtime. `on` without a runtime is enabled with
    runtime None: setup and runs then fail loudly instead of quietly running in-process."""
    if config.mode == "off":
        return EeChoice(False, None, "off: playbooks run in posture's own process")
    runtime = choose_runtime(config.runtime, which)
    if runtime is None and config.mode == "auto":
        return EeChoice(
            False, None, "auto, and rootless podman is not installed: playbooks run in posture's own process"
        )
    return EeChoice(
        True, runtime, f"{Path(runtime).name if runtime else config.runtime} (posture.yaml ee.mode {config.mode})"
    )


Runner = Callable[..., Any]


# Rootless podman under a service account has no systemd user session, so cgroups through D-Bus
# fail ("sd-bus call: Permission denied"): posture's podman calls use cgroupfs and file events
# instead (found when testing rootless podman). Docker is configured by its daemon and needs nothing here.
CONTAINERS_CONF_TEXT = '[engine]\ncgroup_manager = "cgroupfs"\nevents_logger = "file"\n'


def containers_conf(home: PostureHome) -> Path:
    return home.root / "ansible" / "containers.conf"


def runtime_env(runtime: str | None, home: PostureHome, run: Runner | None = None) -> dict[str, str]:
    """Environment for posture's own calls to `runtime` (and for a containerized run's engine).
    podman 4.4 and later layer CONTAINERS_CONF_OVERRIDE on top of the administrator's
    containers.conf; older podman only has CONTAINERS_CONF, which replaces it."""
    if runtime is None or Path(runtime).name != "podman":
        return {}
    name = (
        "CONTAINERS_CONF_OVERRIDE" if run is not None and podman_version(run, runtime) >= (4, 4) else "CONTAINERS_CONF"
    )
    return {name: str(containers_conf(home))}


def podman_version(run: Runner, runtime: str) -> tuple[int, ...]:
    result = run([runtime, "--version"])
    match = re.search(r"(\d+)\.(\d+)", result.stdout or "") if result.returncode == 0 else None
    return (int(match.group(1)), int(match.group(2))) if match else (0, 0)


def image_id(run: Runner, runtime: str, reference: str, env: dict[str, str] | None = None) -> str | None:
    """The immutable id of the image a reference names now (runs use the id, never the tag)."""
    argv = [runtime, "image", "inspect", "--format", "{{.Id}}", reference]
    result = run(argv, env={**os.environ, **env}) if env else run(argv)
    value = result.stdout.strip() if result.returncode == 0 else ""
    if not value:
        return None
    return value if value.startswith("sha256:") else f"sha256:{value}"


_UNSAFE_MOUNT = re.compile(r"[:,\s]")


def mount_path(path: Path) -> str:
    """A path that is safe inside `-v src:dst:ro`: absolute, with no ':' ',' or whitespace."""
    text = str(path)
    if not path.is_absolute() or _UNSAFE_MOUNT.search(text):
        raise ConfigError(
            f"{text!r} cannot be mounted into the execution environment (absolute, no ':', ',' or spaces)"
        )
    return text


def image_label(run: Runner, runtime: str, reference: str, env: dict[str, str] | None = None) -> str | None:
    """The image's posture label, or None when there is no such image."""
    argv = [runtime, "image", "inspect", "--format", '{{ index .Config.Labels "' + LABEL + '" }}', reference]
    result = run(argv, env={**os.environ, **env}) if env else run(argv)
    if result.returncode != 0:
        return None
    return result.stdout.strip() or None


def run_mounts(home: PostureHome) -> list[str]:
    """Read-only bind mounts a containerized run needs, at the same paths as on the controller:
    posture's ssh directory (identities, known_hosts), ansible.cfg, the system known_hosts."""
    wanted = [home.root / "ssh", home.ansible_config, Path("/etc/ssh/ssh_known_hosts")]
    return [f"{mount_path(path)}:{path}:ro" for path in wanted if path.exists()]


INVENTORY_IN_RUN = "/runner/inventory"  # ansible-runner always passes this to a containerized run
_SIBLINGS = ("group_vars", "host_vars")


def inventory_mounts(sources: Sequence[str], inventory_dir: Path) -> list[str]:
    """Bind mounts that put the operator's inventory sources at /runner/inventory, read-only and
    never copied (they can hold secrets). A file source brings its group_vars/host_vars along. The
    mount points are made here, so the container engine never creates root-owned ones."""
    inventory_dir.mkdir(mode=0o700, exist_ok=True)
    mounts = []
    for index, raw in enumerate(sources):
        source = Path(raw).expanduser()
        mount_path(source)
        single = len(sources) == 1
        target = (
            inventory_dir
            if single and source.is_dir()
            else inventory_dir / (source.name if single else f"{index}-{source.name}")
        )
        inside = INVENTORY_IN_RUN + str(target)[len(str(inventory_dir)) :]
        if source.is_dir():
            target.mkdir(mode=0o700, exist_ok=True)
            mounts.append(f"{source}:{inside}:ro")
            continue
        target.touch(mode=0o600, exist_ok=True)
        mounts.append(f"{source}:{inside}:ro")
        holder = target.parent
        for name in _SIBLINGS:
            sibling = source.parent / name
            if sibling.is_dir() and single:
                mount_path(sibling)
                (holder / name).mkdir(mode=0o700, exist_ok=True)
                mounts.append(f"{sibling}:{INVENTORY_IN_RUN}/{name}:ro")
    return mounts


EE_IMAGE_BUILT = "ee_image_built"  # ledger action: setup built an image (digest, image id, apt versions)


@dataclass(frozen=True)
class ImageCheck:
    state: str  # ok | missing | mismatch
    detail: str
    image_id: str | None = None


def builds(entries: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """The details of every ee_image_built ledger entry, oldest first."""
    return [dict(e.get("detail") or {}) for e in entries if e.get("action") == EE_IMAGE_BUILT]


def verify_image(
    run: Runner, runtime: str, reference: str, digest: str, recorded: list[dict[str, Any]], env: dict[str, str]
) -> ImageCheck:
    """Is the image at `reference` the one setup built for `digest`? Its label must carry the
    digest and its id must be the id setup recorded in the ledger for that digest; a retagged or
    rebuilt-by-hand image fails, whatever its label says."""
    label = image_label(run, runtime, reference, env)
    if label is None:
        return ImageCheck("missing", f"{reference} is not built")
    current = image_id(run, runtime, reference, env)
    ids = [b.get("image_id") for b in recorded if b.get("digest") == digest]
    if label != digest or not ids or ids[-1] != current:
        return ImageCheck("mismatch", f"{reference} is not the image setup built and recorded (id {current})", current)
    return ImageCheck("ok", f"{reference} ({current[:19] if current else '?'})", current)
