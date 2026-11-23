"""The fix for a finding of one of the tools posture runs (package scanners, OpenSCAP, Lynis,
Nuclei, kernel-hardening-checker, checksec, systemd-analyze, nmap, the OS's support dates): the
change, the commands a person runs, and which posture plan makes it for them. Values from the
finding are quoted for the shell (`shlex.quote`); a tool's own advice text stays under `untrusted`.
"""

from __future__ import annotations

import re
import shlex
from typing import Any

from src.posture.remediation.guidance_linux import unit_off

_PACKAGE_NAME = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@+._~:/-]{0,200}")


def _q(value: Any) -> str:
    return shlex.quote(str(value))


def os_package(finding: dict[str, Any]) -> tuple[str, list[str], str | None, str | None]:
    """(change, commands, the plan layer that makes it or None, why not)."""
    package, fix = finding.get("package") or {}, (finding.get("posture") or {}).get("fix") or {}
    name, version, kind = str(package.get("name") or ""), str(fix.get("version") or ""), str(package.get("type") or "")
    if not _PACKAGE_NAME.fullmatch(name):
        return "Upgrade the package.", [], None, "posture cannot name the package safely"
    if not fix.get("available") or not version:
        state = fix.get("state") or "not fixed yet"
        return (f"No fixed version of {name} is published ({state}): mitigate, or accept with an exception "
                "(`posture exceptions request`).", [], None, f"the vendor's state: {state}")  # fmt: skip
    if kind in ("deb", "rpm", "apk", "freebsd-pkg", "freebsd-base", "windows"):
        commands = {
            "deb": [f"apt-get install --only-upgrade {_q(name)}"],
            "rpm": [f"dnf upgrade {_q(name)}"],
            "apk": [f"apk upgrade {_q(name)}"],
            "freebsd-pkg": [f"pkg upgrade {_q(name)}"],
            "freebsd-base": ["freebsd-update fetch install    # pfSense: pfSense-upgrade"],
            "windows": [],
        }[kind]
        layer = {"deb": "os_packages", "rpm": "os_packages", "windows": "os_patches"}.get(kind)
        return (f"Upgrade {name} to {fixed_for(str(package.get('version') or ''), version)} or later.", commands, layer,
                None if layer else "not planned by posture")  # fmt: skip
    return _app_package(
        name, fixed_for(str(package.get("version") or ""), version), kind, str(package.get("path") or "")
    )


def _numbers(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version)[:6])


def fixed_for(installed: str, fixed: str) -> str:
    """The one fixed version that fits the installed one, when the advisory lists one per release
    line ("15.0.5, 15.1.9, 16.0.7"): the lowest above the installed version in its own line (same
    first number), else the lowest above it, else the highest listed."""
    listed = [v.strip() for v in fixed.split(",") if v.strip()]
    if len(listed) < 2:
        return fixed
    have = _numbers(installed)
    above = sorted((v for v in listed if _numbers(v) > have), key=_numbers)
    same_line = [v for v in above if have and _numbers(v)[:1] == have[:1]]
    return (same_line or above or sorted(listed, key=_numbers)[-1:])[0]


def _app_package(name: str, version: str, kind: str, path: str) -> tuple[str, list[str], str | None, str | None]:
    """A library in an application (its lockfile): the project upgrades it, then rebuilds."""
    where = f"cd {_q(path.rsplit('/', 1)[0])} && " if path.startswith("/") and "/" in path[1:] else ""
    by_kind = {
        "npm": f"npm install {_q(f'{name}@{version}')}",
        "yarn": f"yarn upgrade {_q(f'{name}@{version}')}",
        "pnpm": f"pnpm update {_q(f'{name}@{version}')}",
        "pypi": f"pip install --upgrade {_q(f'{name}=={version}')}",
        "python": f"pip install --upgrade {_q(f'{name}=={version}')}",
        "gem": f"bundle update {_q(name)}",
        "golang": f"go get {_q(name + '@' + (version if version.startswith('v') else 'v' + version))} && go mod tidy",
        "cargo": f"cargo update -p {_q(name)} --precise {_q(version)}",
        "composer": f"composer require {_q(f'{name}:{version}')}",
        "nuget": f"dotnet add package {_q(name)} --version {_q(version)}",
        "maven": f"# raise {name} to {version} in pom.xml, then: mvn -q verify",
        "java-archive": f"# raise {name} to {version} in the build, then rebuild",
        "wordpress-plugin": f"wp plugin update {_q(name.split(':')[-1])} --version={_q(version)}",
    }
    command = by_kind.get(kind)
    where = "" if command is None or command.startswith("#") else where
    return (f"Upgrade {name} to {version} or later in the application that bundles it, then rebuild and redeploy.",
            [where + command] if command else [], None,
            "an application's code changes with its own release process, not a host plan")  # fmt: skip


def rule(finding: dict[str, Any], scanner: str) -> tuple[str, list[str], str | None, str | None] | None:
    """(change, commands, plan layer, why not) for a tool's rule finding, or None for none known."""
    rule_id = str((finding.get("rule") or {}).get("id") or "")
    if scanner == "openscap":
        return ("Apply the benchmark's own fix for this rule (the host's OpenSCAP writes it).",
                [f"oscap xccdf generate fix --fix-type bash --profile <profile> --rule "
                 f"{_q('xccdf_org.ssgproject.content_rule_' + rule_id)} <datastream>    # prints the fix; run it as root"],
                "config", None)  # fmt: skip
    if scanner == "lynis":
        test = rule_id.removeprefix("lynis.").split(":")[0]
        return (f"Follow Lynis's advice for {test} (below, untrusted text) and the control's page.",
                [f"lynis show details {_q(test)}"], None,
                "Lynis advises in prose; the benchmark plan (`--layer config`) fixes most of the same settings")  # fmt: skip
    if scanner == "checksec":
        path = rule_id.partition(":")[2]
        return ("Rebuild the program with the missing protection, or upgrade the package that ships it.",
                [f"dpkg-query -S -- {_q(path)} || rpm -qf -- {_q(path)}    # its package, if any"], None,
                "a program's protections come from how it was built")  # fmt: skip
    if scanner == "systemd-analyze":
        unit = rule_id.removeprefix("systemd.exposure.")
        return ("Confine the service with systemd's sandboxing options in a drop-in, then test it.",
                [f"systemd-analyze security {_q(unit)}", f"systemctl edit {_q(unit)}    # add ProtectSystem=strict, "
                 "ProtectHome=yes, NoNewPrivileges=yes ... one at a time, restarting and testing"], None,
                "each option can break the service: a person tries them one by one")  # fmt: skip
    if scanner == "kernel-hardening-checker":
        return _kernel(rule_id)
    if scanner in ("nmap", "nmap-discovery"):
        return _network(rule_id)
    if scanner == "posture-lifecycle":
        return ("Move the host to a supported release of its operating system (rebuild, or upgrade in place).",
                ["do-release-upgrade    # Ubuntu", "dnf system-upgrade download --releasever=<next>    # Fedora, RHEL 9 with leapp"],
                None, "a release upgrade is a project, not a plan step")  # fmt: skip
    if scanner == "nuclei":
        return ("Apply the vendor's fix for the service (the template's advice and reference below).", [], None,
                "a service's own configuration or version")  # fmt: skip
    return None


def _kernel(rule_id: str) -> tuple[str, list[str], str | None, str | None]:
    kind, _, option = rule_id.removeprefix("khc.").partition(".")
    if kind == "sysctl":
        return (f"Set the kernel setting {option} to the recommended value (the finding names it).",
                [f"sysctl -w {_q(option + '=<value>')} && echo {_q(option + ' = <value>')} >> "
                 "/etc/sysctl.d/90-crowdsentinel.conf"], None, "the recommended value is in the finding's text")  # fmt: skip
    if kind == "cmdline":
        return (f"Add {option} to the kernel command line, then restart.",
                ["# /etc/default/grub: GRUB_CMDLINE_LINUX, then update-grub (or grub2-mkconfig) and a restart"], None,
                "takes a restart")  # fmt: skip
    return (f"Use a kernel built with {option} (the distribution's, or a rebuild).", [], None, "a kernel build option")


def _network(rule_id: str) -> tuple[str, list[str], str | None, str | None]:
    if rule_id == "network.inventory_gap":
        return ("Find out what this address is: add it to the inventory (posture then scans it), or remove it.",
                [], None, "a host posture does not manage")  # fmt: skip
    parts = rule_id.split(".")
    port = parts[-1] if parts[-1].isdigit() else "<port>"
    return (f"Stop the service on {port}, or replace it with its encrypted form (ssh, sftp, ftps, imaps ...).",
            [f"ss -Hltnp 'sport = :{port}'    # names the process"] + ([unit_off(int(port))] if port.isdigit() else []),
            "integrity" if rule_id.startswith("network.cleartext.") else None,
            None if rule_id.startswith("network.cleartext.") else "an open port is inventory: stop it only if unwanted")  # fmt: skip
