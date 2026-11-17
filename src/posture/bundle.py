"""Signed offline bundles (plan §17.9, P9): everything posture installs, for a controller with no
internet, built on a connected host from a checkout, signed with the organisation's SSH key, and
checked before anything in it is used.

    <bundle>/
      wheels/                                 every locked requirement, and posture's own wheel
      requirements-posture.lock.txt           the hashes pip installs them by
      mirror/<tool>/<version>/<file>          scanners and content packs, laid out as a tool-store mirror
      mirror/collections/<name>/<version>/<file>
      setup.sh                                installs posture from the bundle, then runs setup --bundle
      manifest.json                           what was built: versions, platform, each file's source
      SHA256SUMS                              every file's SHA-256 (manifest.json and setup.sh included)
      SHA256SUMS.sig                          the organisation's SSH signature over SHA256SUMS

SHA256SUMS is the signed root so that an offline host with no posture yet can check a bundle with
OpenSSH and coreutils alone (`ssh-keygen -Y verify`, `sha256sum -c`) before running anything in
it; `posture bundle verify` then also refuses unlisted files, links and paths outside the bundle.
Signing is a person's step with the organisation's key (`posture bundle sign`), as approving a
remediation plan is; an MCP client may build and verify, never sign.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.posture.errors import PostureError

NAMESPACE = "crowdsentinel-posture-bundle"
MANIFEST, SUMS, SIGNATURE, SETUP = "manifest.json", "SHA256SUMS", "SHA256SUMS.sig", "setup.sh"
UNLISTED = (SUMS, SIGNATURE)  # the signed root and its signature are the only files SHA256SUMS does not list
BUNDLE_VERSION = 1
PIP = "pip==25.2"  # the pip that downloads the wheels (uvx), pinned
MAX_LIST_BYTES = 8 * 1024 * 1024
BUNDLE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")  # an MCP client's bundle, under <home>/bundles
_PATH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}(/[A-Za-z0-9][A-Za-z0-9._+-]{0,127}){0,5}")
_SUM_LINE = re.compile(r"([0-9a-f]{64})  (\S+)")
_PLATFORM = re.compile(r"linux-(x86_64|aarch64)")
_PYTHON = re.compile(r"3\.(1[0-9])")
WHEEL_PLATFORMS = {
    "linux-x86_64": ("manylinux_2_28_x86_64", "manylinux_2_17_x86_64", "manylinux2014_x86_64", "linux_x86_64"),
    "linux-aarch64": ("manylinux_2_28_aarch64", "manylinux_2_17_aarch64", "manylinux2014_aarch64", "linux_aarch64"),
}
SETUP_SCRIPT = """#!/bin/sh
# Install CrowdSentinel posture from this bundle, with no network:
#   sh <bundle>/setup.sh --bundle-pubkey <the signer's public key> [crowdsentinel posture setup options]
# Before anything is installed, it checks with OpenSSH and coreutils only that SHA256SUMS is signed
# by that key, that every file is as SHA256SUMS lists it, and that nothing else is in the bundle.
# Check this script itself first (docs/POSTURE.md, "Offline controllers"): it is listed too.
set -eu
umask 022  # what this creates is writable by its owner only, so a re-run accepts its own environment
# only absolute PATH entries: with "." or an empty entry, a planted sha256sum in the bundle would run
set -f; IFS=:; kept=; for dir in $PATH; do case $dir in /*) kept=${{kept:+$kept:}}$dir ;; esac; done
unset IFS; set +f; PATH=${{kept:-/usr/local/bin:/usr/bin:/bin}}; export PATH  # none absolute: the system's
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
python=${{POSTURE_PYTHON:-python{python}}}
venv=${{POSTURE_VENV:-$HOME/.local/share/crowdsentinel-posture/venv}}
case $venv in /*) ;; *) venv=$(pwd -P)/$venv ;; esac  # absolute: this script works from other directories
while [ "$venv" != / ] && [ "${{venv%/}}" != "$venv" ]; do venv=${{venv%/}}; done  # link/ would follow the link
if [ "${{1:-}}" != "--bundle-pubkey" ] || [ $# -lt 2 ]; then
  echo "usage: sh setup.sh --bundle-pubkey FILE [crowdsentinel posture setup options]" >&2
  exit 2
fi
pubkey=$2
shift 2
work=$(mktemp -d)
refuse() {{ echo "setup.sh: $*: nothing installed" >&2; rm -rf "$work"; exit 3; }}
# Python and pip see only what this script sets: no PYTHON*/PIP_* from the caller, and with -I no
# current directory or user site on the import path (a stray venv.py or pip.py there never runs)
clean() {{ env -i PATH="$PATH" HOME="$HOME" ${{TMPDIR:+"TMPDIR=$TMPDIR"}} PIP_DISABLE_PIP_VERSION_CHECK=1 \\
  PIP_NO_INDEX=1 PIP_CONFIG_FILE=/dev/null "$@"; }}
have=$(cd "$work" && clean "$python" -I -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null) \\
  || refuse "no $python on this host (POSTURE_PYTHON names another)"
[ "$have" = "{python}" ] || refuse "this bundle's wheels are for Python {python}; $python is $have"
# private copies, regular files only: what is checked is what pip reads, whatever happens meanwhile
for name in SHA256SUMS SHA256SUMS.sig requirements-posture.lock.txt; do
  [ -f "$here/$name" ] && [ ! -h "$here/$name" ] || refuse "not a signed bundle (no regular $name)"
  cp "$here/$name" "$work/$name"
done
printf 'bundle namespaces="{namespace}" %s\\n' "$(head -n 1 "$pubkey")" > "$work/allowed_signers"
ssh-keygen -Y verify -f "$work/allowed_signers" -I bundle -n {namespace} -s "$work/SHA256SUMS.sig" \\
  < "$work/SHA256SUMS" > /dev/null 2>&1 || refuse "SHA256SUMS is not signed by $pubkey"
(cd "$here" && sha256sum --strict --quiet -c "$work/SHA256SUMS") || refuse "a file is not what SHA256SUMS lists"
(cd "$work" && grep '  requirements-posture.lock.txt$' SHA256SUMS | sha256sum --strict --quiet -c) \\
  || refuse "requirements-posture.lock.txt changed"
[ -z "$(cd "$here" && find . ! -type f ! -type d | head -n 1)" ] || refuse "the bundle holds a link or a special file"
(cd "$here" && find . -type f | sed 's|^\\./||' | grep -vxF -e SHA256SUMS -e SHA256SUMS.sig | LC_ALL=C sort) \\
  > "$work/found"
cut -c67- "$work/SHA256SUMS" | LC_ALL=C sort > "$work/listed"
cmp -s "$work/found" "$work/listed" || refuse "the bundle holds files SHA256SUMS does not list"
# counted one by one too: a file name with a newline in it could otherwise read as listed names
files=$(cd "$here" && find . -type f -exec printf x \\; | wc -c)
[ "$files" -eq $(($(wc -l < "$work/listed") + 2)) ] || refuse "the bundle holds files SHA256SUMS does not list"
sha=$(grep '  wheels/{wheel}$' "$work/SHA256SUMS" | cut -c1-64)
printf './{wheel} --hash=sha256:%s\\n' "$sha" > "$work/posture.txt"
# a fresh environment each time, in a directory only this user can write: an existing one is emptied
# first (--clear), so nothing planted in it (a .pth file, a package pip would call satisfied) runs or stays
mine() {{ [ -d "$1" ] && [ ! -h "$1" ] && [ -n "$(find "$1" -maxdepth 0 -user "$(id -u)" ! -perm /022)" ]; }}
[ "$venv" != / ] || refuse "POSTURE_VENV is /"
parent=$(dirname -- "$venv")
if [ -d "$parent" ]; then  # compared as resolved paths: no .. or symlinked parent leads back to the bundle
  venv=$(cd -P -- "$parent" && pwd -P)/$(basename -- "$venv")
  parent=$(dirname -- "$venv")
fi
[ -z "$(find "$parent" -maxdepth 0 -perm -0002 ! -perm -1000 2>/dev/null)" ] \\
  || refuse "$parent can be written by anyone (and is not sticky): choose another POSTURE_VENV"
case "$venv/" in "$here"/*) refuse "POSTURE_VENV $venv is inside the bundle" ;; esac
case "$here/" in "$venv"/*) refuse "POSTURE_VENV $venv holds the bundle: it would be emptied" ;; esac
if [ -e "$venv" ] || [ -h "$venv" ]; then
  mine "$venv" || refuse "$venv is not a directory only you can write to"
  # emptied below (--clear): only a Python environment or an empty directory, never $HOME or a share
  entries=$(ls -A "$venv") || refuse "$venv cannot be read: left as it is"
  [ -f "$venv/pyvenv.cfg" ] || [ -z "$entries" ] || refuse "$venv is not a Python environment: left as it is"
fi
(cd "$work" && clean "$python" -I -m venv --clear "$venv")
mine "$venv" || refuse "$venv is not a directory only you can write to (it changed while it was made)"
(cd "$work" && clean "$venv/bin/python" -I -m pip install --isolated --no-index --disable-pip-version-check \\
  --quiet --only-binary=:all: --require-hashes --find-links "$here/wheels" -r "$work/requirements-posture.lock.txt")
(cd "$here/wheels" && clean "$venv/bin/python" -I -m pip install --isolated --no-index --disable-pip-version-check \\
  --quiet --only-binary=:all: --no-deps --require-hashes -r "$work/posture.txt")
rm -rf "$work"
for name in $(env | sed -n -e 's/^\\(PYTHON[A-Za-z0-9_]*\\)=.*/\\1/p' -e 's/^\\(PIP_[A-Za-z0-9_]*\\)=.*/\\1/p' \\
    -e 's/^\\(LD_[A-Za-z0-9_]*\\)=.*/\\1/p'); do unset "$name"; done
unset GCONV_PATH OPENSSL_CONF
exec "$venv/bin/python" -I "$venv/bin/crowdsentinel" posture setup --bundle "$here" --bundle-pubkey "$pubkey" "$@"
"""


class BundleError(PostureError):
    """A bundle could not be built, signed or verified."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _fetch(relative: str, upstream: str, target: Path, sha256: str, settings: Any) -> None:
    """One artefact (`relative` in the mirror layout), from the configured local or HTTP mirror or
    upstream, checked against its lockfile digest."""
    from src.posture.toolstore import sources
    from src.shared.download import DownloadError

    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        source = sources.location(settings.local_mirror, settings.mirror, relative, upstream)
        fetched = sources.fetch(source, target, max_bytes=settings.max_download_mb * 1024 * 1024,
                                timeout=settings.timeout_seconds, ca_bundle=settings.ca_bundle)  # fmt: skip
    except DownloadError as exc:
        raise BundleError(f"{relative}: fetch failed ({exc})") from exc
    if fetched.sha256 != sha256:
        target.unlink(missing_ok=True)
        raise BundleError(f"{relative}: sha256 {fetched.sha256} is not the lockfile's {sha256}")


def _artefacts(lock: Any, platform: str) -> list[tuple[str, str, str]]:
    """(path in the bundle, upstream URL, sha256) for every tool, content pack and collection."""
    found = []
    for tool_id, tool in lock.tools.items():
        artefact = tool.artifacts.get(platform) if tool.distribution == "bundled" else None
        if artefact is not None:  # a bring-your-own tool, or none for this platform: nothing to carry
            found.append((f"mirror/{tool_id}/{tool.version}/{artefact.filename}", artefact.url, artefact.sha256))
    for content_id, pack in lock.content.items():
        found.append((f"mirror/{content_id}/{pack.version}/{pack.filename}", pack.url, pack.sha256))
    for name, collection in lock.collections.items():
        found.append((f"mirror/collections/{name}/{collection.version}/{collection.filename}", collection.url,
                      collection.sha256))  # fmt: skip
    return found


def _target_requirements(text: str, platform: str, python: str) -> str:
    """The lock's requirements that apply on `platform` with `python`, markers evaluated for that
    target (pip download --python-version evaluates them for the build host's own Python)."""
    from packaging.markers import Marker

    machine = platform.removeprefix("linux-")
    target = {"python_version": python, "python_full_version": f"{python}.0", "sys_platform": "linux",
              "platform_system": "Linux", "os_name": "posix", "platform_machine": machine,
              "implementation_name": "cpython", "platform_python_implementation": "CPython"}  # fmt: skip
    kept = []
    for line in text.replace("\\\n", " ").splitlines():
        requirement, _, hashes = line.partition(" --hash")
        spec, _, marker = requirement.partition(";")
        if not spec.strip() or spec.lstrip().startswith(("#", "-")):
            continue
        if not marker.strip() or Marker(marker.strip()).evaluate(environment=target):
            kept = [*kept, f"{spec.strip()} --hash{hashes}".strip() if hashes else spec.strip()]
    return "".join(f"{line}\n" for line in kept)


def _wheels(root: Path, project: Path, requirements: Path, platform: str, python: str) -> str:
    """The locked requirements' wheels for `platform` and `python`, by hash, and posture's own
    (whose file name this returns)."""
    uvx, uv = shutil.which("uvx"), shutil.which("uv")
    if not uvx or not uv:
        raise BundleError("uv is needed to build a bundle (it fetches the wheels and builds posture's own)")
    with tempfile.TemporaryDirectory(prefix="posture-req-") as scratch:
        target = Path(scratch) / "requirements.txt"
        target.write_text(_target_requirements(requirements.read_text(), platform, python))
        argv = [uvx, "--from", PIP, "pip", "download", "--no-deps", "--require-hashes", "--only-binary=:all:",
                "--python-version", python, "--implementation", "cp", "-r", str(target),
                "-d", str(root / "wheels")]  # fmt: skip
        for tag in WHEEL_PLATFORMS[platform]:
            argv += ["--platform", tag]
        done = subprocess.run(argv, capture_output=True, text=True, timeout=3600, check=False)  # noqa: S603
    if done.returncode != 0:
        raise BundleError(f"pip download failed: {(done.stderr or done.stdout).strip()[-400:]}")
    with tempfile.TemporaryDirectory(prefix="posture-wheel-") as out:  # uv build adds files besides the wheel
        built = subprocess.run([uv, "build", "--wheel", "--out-dir", out, str(project)],  # noqa: S603
                               capture_output=True, text=True, timeout=1800, check=False)  # fmt: skip
        wheels = list(Path(out).glob("*.whl"))
        if built.returncode != 0 or len(wheels) != 1:
            raise BundleError(f"building posture's wheel failed: {(built.stderr or built.stdout).strip()[-400:]}")
        shutil.move(str(wheels[0]), root / "wheels" / wheels[0].name)
    stray = [p for p in (root / "wheels").iterdir() if p.suffix != ".whl"]
    if stray:
        raise BundleError(f"pip left {stray[0].name} among the wheels: not a file a bundle carries")
    return wheels[0].name


def _project_root() -> Path:
    """The checkout posture runs from (a bundle includes posture's own wheel, built from it)."""
    root = Path(__file__).resolve().parents[2]
    if not (root / "pyproject.toml").is_file() or not (root / "uv.lock").is_file():
        raise BundleError("build a bundle from a CrowdSentinel checkout (pyproject.toml and uv.lock)")
    return root


def _listing(root: Path, sources: dict[str, str]) -> dict[str, dict[str, Any]]:
    files = {}
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        relative = path.relative_to(root).as_posix()
        if relative in (MANIFEST, *UNLISTED):
            continue
        files[relative] = {"sha256": _sha256(path), "size": path.stat().st_size, "source": sources.get(relative, "")}
    return files


def _sums(root: Path, files: dict[str, dict[str, Any]]) -> str:
    """SHA256SUMS: every listed file and manifest.json, as `sha256sum -c` reads it."""
    lines = {**{relative: entry["sha256"] for relative, entry in files.items()}, MANIFEST: _sha256(root / MANIFEST)}
    return "".join(f"{digest}  {relative}\n" for relative, digest in sorted(lines.items()))


def build(ctx: Any, output: Path, platform: str = "linux-x86_64", python: str | None = None, *,
          data: bool = True, feeds: tuple[str, ...] = (), ee: bool = True) -> dict[str, Any]:  # fmt: skip
    """Build an unsigned bundle into the empty (or new) directory `output`; sign it next. `data`:
    also fresh vulnerability data (bundle_data); `feeds`: the opt-in feeds (msrc, vuxml) too; `ee`:
    the execution-environment image (bundle_ee), built here with podman or docker."""
    from src.posture.config.loader import load_posture_config
    from src.posture.service import active_lock
    from src.version import __version__

    python = python or "3.13"
    if not _PLATFORM.fullmatch(platform) or not _PYTHON.fullmatch(python):
        raise BundleError("platform: linux-x86_64 or linux-aarch64; python: 3.10 to 3.19")
    if output.exists() and (output.is_symlink() or not output.is_dir() or any(output.iterdir())):
        raise BundleError(f"{output}: give an empty or new directory")
    project, settings = _project_root(), load_posture_config(ctx.home).config.tool_store
    requirements = project / "src" / "posture" / "setup" / "requirements-posture.lock.txt"
    output.parent.mkdir(parents=True, exist_ok=True)  # the work directory beside it: one filesystem
    with tempfile.TemporaryDirectory(prefix=".bundle-", dir=output.parent) as work:
        root = Path(work) / "bundle"
        root.mkdir(mode=0o755)
        sources = {}
        for relative, upstream, sha256 in _artefacts(active_lock(ctx), platform):
            _fetch(relative.removeprefix("mirror/"), upstream, root / relative, sha256, settings)
            sources[relative] = upstream
        shutil.copyfile(requirements, root / requirements.name)
        wheel = _wheels(root, project, requirements, platform, python)
        from src.posture import bundle_data

        carried = bundle_data.collect(ctx, root, feeds) if data else None
        from src.posture import bundle_ee

        image = bundle_ee.collect(ctx, root) if ee else None
        (root / SETUP).write_text(SETUP_SCRIPT.format(namespace=NAMESPACE, python=python, wheel=wheel))
        files = _listing(root, sources)
        manifest = {"bundle_version": BUNDLE_VERSION, "posture_version": __version__, "posture_wheel": wheel,
                    "platform": platform, "python": python, "data": carried, "ee": image,
                    "created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "files": files}  # fmt: skip
        (root / MANIFEST).write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
        (root / SUMS).write_text(_sums(root, files))
        if output.exists():
            output.rmdir()
        os.replace(root, output)
    return {"bundle": str(output), "files": len(files) + 1, "bytes": sum(f["size"] for f in files.values()),
            "platform": platform, "python": python, "signed": False}  # fmt: skip


def _keygen(args: list[str], data: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(["ssh-keygen", *args], input=data, capture_output=True, timeout=120, check=False)  # noqa: S603, S607
    except FileNotFoundError as exc:
        raise BundleError("ssh-keygen (OpenSSH) is needed to sign and verify bundles") from exc
    except subprocess.TimeoutExpired as exc:
        raise BundleError("ssh-keygen did not finish (key not touched or agent not answering)") from exc


def _read_regular(path: Path, what: str, limit: int = MAX_LIST_BYTES) -> bytes:
    """A regular file's bytes, never through a link, at most `limit`."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)  # a FIFO never blocks it
    except OSError as exc:
        raise BundleError(f"{path.parent}: no readable {what} ({exc.strerror})") from None
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise BundleError(f"{path.parent}: {what} is not a regular file")
        raw = handle.read(limit + 1)
    if len(raw) > limit:
        raise BundleError(f"{path.parent}: {what} is larger than {limit} bytes")
    return raw


def sign(bundle: Path, key: Path) -> dict[str, Any]:
    """Sign the bundle's SHA256SUMS with the organisation's key (its private key file, or its .pub
    when the key is in ssh-agent or on a hardware token)."""
    if bundle.is_symlink() or not (bundle / SUMS).is_file():
        raise BundleError(f"{bundle}: no SHA256SUMS (build the bundle first)")
    raw = _read_regular(bundle / SUMS, SUMS)
    listed = _parse_sums(raw)
    _check_files(bundle, listed)  # sign only what SHA256SUMS lists, as it lists it
    _manifest(bundle, listed)
    done = _keygen(["-Y", "sign", "-q", "-f", str(key), "-n", NAMESPACE], raw)
    if done.returncode != 0 or not done.stdout.startswith(b"-----BEGIN SSH SIGNATURE-----"):
        reason = done.stderr.decode(errors="replace").strip().splitlines()[-1:] or ["no signature"]
        raise BundleError(f"signing failed: {reason[0][:200]}")
    try:
        fd = os.open(bundle / SIGNATURE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    except OSError as exc:
        raise BundleError(f"{bundle / SIGNATURE}: cannot write it ({exc.strerror})") from None
    with os.fdopen(fd, "wb") as handle:
        handle.write(done.stdout)
    return {"bundle": str(bundle), "signed": True, "signature": SIGNATURE}


_IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}")


def keys_from(pubkey: Path | None, approver_keys: tuple[Any, ...]) -> list[tuple[str, str]]:
    """(identity, public key) the signature may be by: the given key file, else posture.yaml's
    approver keys (the people who approve remediation plans sign bundles too)."""
    if pubkey is not None:
        try:
            key = pubkey.read_text().strip().splitlines()[0]
        except (OSError, IndexError, UnicodeDecodeError):
            raise BundleError(f"{pubkey}: no public key") from None
        return [("bundle-key", key)]
    found = [(k.identity, k.key) for k in approver_keys if _IDENTITY.fullmatch(k.identity)]
    if not found:
        raise BundleError("no key to check the signature with: give --pubkey, or set remediation.approver_keys")
    return found


def _check_signature(bundle: Path, raw: bytes, keys: list[tuple[str, str]]) -> str:
    """The identity whose key signed SHA256SUMS; BundleError when none did."""
    signature = bundle / SIGNATURE
    if signature.is_symlink() or not signature.is_file():
        raise BundleError(f"{bundle}: not signed (no {SIGNATURE})")
    with tempfile.TemporaryDirectory(prefix="posture-bundle-") as scratch:
        allowed = Path(scratch) / "allowed_signers"
        allowed.write_text("".join(f'{identity} namespaces="{NAMESPACE}" {key}\n' for identity, key in keys))
        for identity, _ in keys:
            args = ["-Y", "verify", "-f", str(allowed), "-I", identity, "-n", NAMESPACE, "-s", str(signature)]
            if _keygen(args, raw).returncode == 0:
                return identity
    raise BundleError(f"{bundle}: the signature is no trusted key's, or {SUMS} changed")


def _parse_sums(raw: bytes) -> dict[str, str]:
    """path -> sha256 from SHA256SUMS, each line exactly `<sha256>  <path>`, paths inside the bundle."""
    try:
        lines = raw.decode("ascii").splitlines()
    except UnicodeDecodeError:
        raise BundleError(f"{SUMS}: not ASCII") from None
    listed: dict[str, str] = {}  # built in place: one pass, linear in the lines
    for line in lines:
        match = _SUM_LINE.fullmatch(line)
        relative = match.group(2) if match else ""
        if not match or not _PATH.fullmatch(relative) or ".." in relative.split("/") or relative in UNLISTED:
            raise BundleError(f"{SUMS}: a line posture does not accept: {line[:100]!r}")
        if relative in listed:
            raise BundleError(f"{SUMS}: {relative} listed twice")
        listed[relative] = match.group(1)
    if MANIFEST not in listed:
        raise BundleError(f"{SUMS}: does not list {MANIFEST}")
    return listed


def _manifest(bundle: Path, listed: dict[str, str]) -> dict[str, Any]:
    """manifest.json (its hash already checked), agreeing with SHA256SUMS file for file."""
    raw = _read_regular(bundle / MANIFEST, MANIFEST)
    if hashlib.sha256(raw).hexdigest() != listed[MANIFEST]:  # the bytes parsed are the bytes listed
        raise BundleError(f"{MANIFEST}: its content is not what {SUMS} lists")
    try:
        document = json.loads(raw)
    except ValueError:
        document = None
    if not isinstance(document, dict) or document.get("bundle_version") != BUNDLE_VERSION:
        raise BundleError(f"{bundle}: {MANIFEST} is not a posture bundle manifest")
    files = document.get("files")
    recorded = {k: v.get("sha256") for k, v in files.items() if isinstance(v, dict)} if isinstance(files, dict) else {}
    if recorded != {k: v for k, v in listed.items() if k != MANIFEST}:
        raise BundleError(f"{bundle}: {MANIFEST} and {SUMS} do not list the same files")
    return document


def verify(bundle: Path, keys: list[tuple[str, str]]) -> dict[str, Any]:
    """Check a bundle before anything in it is used: the organisation's signature over SHA256SUMS
    (`keys`: keys_from), every file against it (no file missing, unlisted, linked, or different),
    and manifest.json agreeing with it."""
    if bundle.is_symlink() or not bundle.is_dir():
        raise BundleError(f"{bundle}: not a bundle directory")
    raw = _read_regular(bundle / SUMS, SUMS)
    signer = _check_signature(bundle, raw, keys)
    listed = _parse_sums(raw)
    _check_files(bundle, listed)
    manifest = _manifest(bundle, listed)
    return {"bundle": str(bundle), "verified": True, "signed_by": signer, "files": len(listed), "posture_version":
            manifest.get("posture_version"), "platform": manifest.get("platform"), "python": manifest.get("python"),
            "created": manifest.get("created")}  # fmt: skip


def _check_files(bundle: Path, listed: dict[str, str]) -> None:
    """Every listed file as listed, and nothing else in the bundle: no link, no unlisted file."""
    for relative, digest in listed.items():
        path = bundle / relative
        if path.is_symlink() or not path.is_file():
            raise BundleError(f"{relative}: missing, or not a regular file")
        if _sha256(path) != digest:
            raise BundleError(f"{relative}: its content is not what {SUMS} lists")
    present = set()
    for path in bundle.rglob("*"):
        relative = path.relative_to(bundle).as_posix()
        if path.is_symlink():
            raise BundleError(f"{relative}: a link (a bundle holds regular files only)")
        if path.is_file() and relative not in UNLISTED:
            present.add(relative)
    extra = sorted(present - set(listed))
    if extra:
        raise BundleError(f"{extra[0]}: in the bundle but not in {SUMS}")


def home_bundle(ctx: Any, name: str) -> Path:
    """`<home>/bundles/<name>`: where an MCP client's bundles live (it never names a path)."""
    from src.posture.home import ensure_private_dir

    if not BUNDLE_NAME.fullmatch(name or "") or name in (".", ".."):
        raise BundleError("name: letters, digits, . _ - (a bundle under <posture home>/bundles/)")
    return ensure_private_dir(ctx.home.root / "bundles") / name


def verify_with_approvers(ctx: Any, bundle: Path, pubkey: Path | None = None) -> dict[str, Any]:
    """verify() with the given key, else posture.yaml's approver keys."""
    from src.posture.config.loader import load_posture_config

    approvers = load_posture_config(ctx.home).config.remediation.approver_keys
    return verify(bundle, keys_from(pubkey, approvers))
