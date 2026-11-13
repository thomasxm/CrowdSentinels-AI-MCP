"""The setup step catalogue (plan §17.6), in run order.

Not here yet, each with the phase that brings it: service_account and service (system mode and
units), ee_image (spike S16), data (P2), store (with the Elasticsearch findings sink) and
upstreams (P5), and service units (once the MCP server has authentication). UNINSTALL_STEPS undo
what setup created (plan §17.8). System mode has its own catalogues: root prepares the account, the
venv and operator access, then the home's steps run as the service account (setup/layout.py).
"""

from __future__ import annotations

from src.posture.setup.engine import Step
from src.posture.setup.steps.clients import DoctorStep, McpClientsStep
from src.posture.setup.steps.components import IdentitiesStep, SecretsStep, ToolStoreStep
from src.posture.setup.steps.config import AnsibleConfigStep, ConfigStep, ScopeStep
from src.posture.setup.steps.packages import CollectionsStep, PythonEnvStep
from src.posture.setup.steps.removal import PurgeHomeStep, UnregisterClientsStep
from src.posture.setup.steps.system import Dirs, Preflight
from src.posture.setup.steps.system_access import (
    AccessStep,
    RemoveAccessStep,
    RemoveVenvStep,
    ServiceHomeStep,
    SystemClientsStep,
)
from src.posture.setup.steps.system_mode import ServiceAccountStep, SystemPreflight, SystemVenvStep

STEPS: tuple[Step, ...] = (
    Preflight(),
    PythonEnvStep(),
    Dirs(),
    ConfigStep(),
    ScopeStep(),
    AnsibleConfigStep(),
    CollectionsStep(),
    ToolStoreStep(),
    SecretsStep(),
    IdentitiesStep(),
    McpClientsStep(),
    DoctorStep(),
)
STEP_IDS = tuple(step.id for step in STEPS)
UNINSTALL_STEPS: tuple[Step, ...] = (UnregisterClientsStep(), PurgeHomeStep())
SYSTEM_STEPS: tuple[Step, ...] = (
    SystemPreflight(),
    ServiceAccountStep(),
    SystemVenvStep(),
    AccessStep(),
    ServiceHomeStep(),
    SystemClientsStep(),
)
SYSTEM_UNINSTALL_STEPS: tuple[Step, ...] = (
    UnregisterClientsStep(),
    RemoveAccessStep(),
    PurgeHomeStep(),
    RemoveVenvStep(),
)


def catalogue(*, system: bool, uninstall: bool) -> tuple[Step, ...]:
    if system:
        return SYSTEM_UNINSTALL_STEPS if uninstall else SYSTEM_STEPS
    return UNINSTALL_STEPS if uninstall else STEPS
