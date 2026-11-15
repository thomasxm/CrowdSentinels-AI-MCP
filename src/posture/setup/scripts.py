"""The files system mode installs for access (see setup/layout.py), rendered from the layout.

Two audiences, two entry points:
- Operators (members of the operators group) reach `posture-cli` and `posture-mcp` through sudo.
  `posture-cli` allows only read and check commands; `setup`, `scope import`, `findings import`
  and `tools install` are administrator actions. The CLI refuses those too when it sees
  OPERATOR_ENV, which the operator entry point sets and sudo's environment reset stops an
  operator from clearing.
- Administrators (root) reach `posture-admin`, the full CLI, through `crowdsentinel-posture-admin`,
  which only root can run (it uses runuser). It is not in sudoers.

Every entry point starts the CLI with an empty environment (`env -i`) plus a fixed list, so
nothing an operator's environment holds (PYTHONPATH, ANSIBLE_*, LD_*, ...) reaches the service
account, whatever the host's sudo defaults are.
"""

from __future__ import annotations

from pathlib import Path

from src.posture.generations import SYSTEM_ENV
from src.posture.home import ENV_HOME
from src.posture.setup.layout import MANAGED_HEADER, SystemLayout

OPERATOR_ENV = "CROWDSENTINEL_POSTURE_OPERATOR"
OPERATOR_COMMANDS = (
    "doctor",
    "scope show",
    "inventory resolve",
    "check-access",
    "scan",
    "sbom list",
    "sbom rematch",
    "jobs list",
    "jobs show",
    "jobs cancel",
    "leads export",
    "data status",
    "holds list",
    "approvals list",  # what MCP clients asked a person to sign (signing: ssh-keygen with their own key)
    "findings list",
    "findings show",
    "tools list",
    "tools verify",
)
SCRIPT_MODE, SUDOERS_MODE = 0o755, 0o440


def _clean_env(layout: SystemLayout, *, operator: bool) -> str:
    """`env -i` arguments: only these variables reach the posture process."""
    names = [
        f"{ENV_HOME}={layout.home}",
        f"HOME={layout.var_dir}",
        f"PATH={layout.venv}/bin:/usr/bin:/bin",
        "LANG=C.UTF-8",
        "PYTHONNOUSERSITE=1",
        "PYTHONSAFEPATH=1",
        f"{SYSTEM_ENV}=1",  # the root-owned package is the trust root: rollback pins in the home are ignored
        *([f"{OPERATOR_ENV}=1"] if operator else []),
    ]
    return " ".join(names) + ' ${SUDO_USER:+SUDO_USER="$SUDO_USER"}'


def _allowlist() -> str:
    patterns = "|".join(f'"{command}"|"{command} "*' for command in OPERATOR_COMMANDS)
    allowed = ", ".join(OPERATOR_COMMANDS)
    return (
        'case "$1 ${2:-}" in\n'
        f"  {patterns}) ;;\n"
        f'  *) echo "crowdsentinel-posture: operators may run: {allowed}. '
        'Administrators use crowdsentinel-posture-admin (as root)." >&2\n'
        "     exit 2 ;;\n"
        "esac\n"
    )


def _job_allowlist() -> str:
    from src.posture.setup.steps.timers import JOB_COMMANDS

    patterns = "|".join(f'"{command}"|"{command} "*' for command in JOB_COMMANDS)
    return (
        'case "$1 ${2:-}" in\n'
        f"  {patterns}) ;;\n"
        '  *) echo "posture-jobs: only the scheduled jobs run here" >&2\n'
        "     exit 2 ;;\n"
        "esac\n"
    )


def _entry(layout: SystemLayout, purpose: str, body: str) -> str:
    return f"#!/bin/sh\n# {MANAGED_HEADER}. {purpose}\numask 077\ncd / || exit 1\n{body}"


def _entries(layout: SystemLayout) -> dict[Path, tuple[str, int]]:
    """The libexec entry points: the only commands ever run as the service account."""
    venv = layout.venv / "bin"
    operator_env, admin_env = _clean_env(layout, operator=True), _clean_env(layout, operator=False)
    return {
        layout.cli_entry: (
            _entry(
                layout,
                f"Operator CLI as {layout.account}, via sudo ({layout.sudoers}).",
                _allowlist() + f'exec env -i {operator_env} {venv}/crowdsentinel posture "$@"\n',
            ),
            SCRIPT_MODE,
        ),
        layout.mcp_entry: (
            _entry(
                layout,
                f"Posture MCP server (stdio) as {layout.account}, via sudo.",
                f"exec env -i {operator_env} {venv}/crowdsentinel-posture-mcp-server --transport stdio\n",
            ),
            SCRIPT_MODE,
        ),
        layout.http_entry: (
            _entry(
                layout,
                f"Posture MCP server over HTTP as {layout.account}, started by systemd ({layout.system_unit}).",
                f"exec env -i {admin_env} {venv}/crowdsentinel-posture-mcp-server --transport streamable-http\n",
            ),
            SCRIPT_MODE,
        ),
        layout.jobs_entry: (
            _entry(
                layout,
                f"Scheduled jobs as {layout.account}, started by systemd timers (data refresh, sbom rematch).",
                _job_allowlist() + f'exec env -i {admin_env} {venv}/crowdsentinel posture "$@"\n',
            ),
            SCRIPT_MODE,
        ),
        layout.admin_entry: (
            _entry(
                layout,
                f"Full posture CLI as {layout.account}, for administrators (not in sudoers).",
                f'exec env -i {admin_env} {venv}/crowdsentinel posture "$@"\n',
            ),
            SCRIPT_MODE,
        ),
    }


def _wrappers(layout: SystemLayout) -> dict[Path, tuple[str, int]]:
    """What people run: operators through sudo, administrators (root) through runuser."""
    return {
        layout.cli_wrapper: (
            f"#!/bin/sh\n# {MANAGED_HEADER}. Members of {layout.operators_group} run posture as {layout.account}.\n"
            f'exec sudo -n -u {layout.account} {layout.cli_entry} "$@"\n',
            SCRIPT_MODE,
        ),
        layout.mcp_wrapper: (
            f"#!/bin/sh\n# {MANAGED_HEADER}. Register this command as an MCP stdio server.\n"
            f"exec sudo -n -u {layout.account} {layout.mcp_entry}\n",
            SCRIPT_MODE,
        ),
        layout.admin_wrapper: (
            f"#!/bin/sh\n# {MANAGED_HEADER}. Administrators: the full posture CLI as {layout.account}.\n"
            'if [ "$(id -u)" -ne 0 ]; then\n'
            '    echo "crowdsentinel-posture-admin: run it as root (sudo)" >&2\n'
            "    exit 2\n"
            "fi\n"
            'SUDO_USER="${SUDO_USER:-root}" exec runuser -u '
            f'{layout.account} -- {layout.admin_entry} "$@"  # the ledger names the administrator\n',
            SCRIPT_MODE,
        ),
    }


def _sudoers(layout: SystemLayout) -> str:
    alias = "CROWDSENTINEL_POSTURE"
    return (
        f"# {MANAGED_HEADER}. {layout.operators_group} may run the operator entry points as "
        f"{layout.account}, nothing else.\n"
        f'Cmnd_Alias {alias} = {layout.cli_entry}, {layout.mcp_entry} ""\n'
        f"Defaults!{alias} env_reset, !setenv\n"
        f"%{layout.operators_group} ALL=({layout.account}) NOPASSWD: {alias}\n"
    )


def managed_files(layout: SystemLayout) -> dict[Path, tuple[str, int]]:
    """{path: (content, mode)} for every file the access step owns."""
    return {**_entries(layout), **_wrappers(layout), layout.sudoers: (_sudoers(layout), SUDOERS_MODE)}
