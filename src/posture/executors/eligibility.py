"""Whether an admitted host can be run safely, decided before any playbook starts.

In order:
1. `--limit` addressability (limits.py): plain names that are not group names.
2. Connection allowlist: ssh (Ansible's default), psrp, winrm, local. Other plugins (paramiko,
   docker, kubectl, network_cli, ...) bypass posture's enforced SSH settings or reach something
   other than the host, so they are not run.
3. `local` only for hosts that are the controller (loopback or `localhost`). Otherwise the results
   would describe the controller while being reported as another host.
4. The controller has the Python library the connection needs (pypsrp for PSRP, pywinrm for WinRM).
"""

from __future__ import annotations

import importlib.util
import ipaddress
from collections.abc import Callable

from src.posture.executors.limits import limit_problem
from src.posture.inventory.models import Host

SUPPORTED_CONNECTIONS = frozenset({"ssh", "smart", "psrp", "winrm", "local"})
CONNECTION_MODULES = {"psrp": "pypsrp", "winrm": "winrm"}


def module_available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except ModuleNotFoundError:  # a dotted name whose parent package is missing
        return False


def _is_controller(host: Host) -> bool:
    if host.addresses:
        return all(ipaddress.ip_address(address).is_loopback for address in host.addresses)
    return host.connect_name == "localhost"


def run_problem(host: Host, groups: frozenset[str], available: Callable[[str], bool] | None = None) -> str | None:
    """Why this admitted host must not be run, or None if it can be."""
    available = available or module_available  # looked up per call so tests and probes can replace it
    problem = limit_problem(host, groups)
    if problem:
        return problem
    connection = host.connection or "ssh"
    if connection not in SUPPORTED_CONNECTIONS:
        return f"connection_not_supported:{connection}"
    if connection == "local" and not _is_controller(host):
        return "local_connection_for_remote_host"
    module = CONNECTION_MODULES.get(connection)
    if module and not available(module):
        return f"python_dependency_missing:{module}"
    return None
