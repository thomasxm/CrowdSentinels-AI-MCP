"""The setup step catalogue (plan §17.6), in run order.

Not here yet, each with the phase that brings it: ee_image (spike S16), data (P2), upstreams
(P5), and service units (once the MCP server has authentication). `store` installs what the
Elasticsearch findings sink needs (src/posture/store). `generation` records what a run converged to and holds the rollback pin (plan
§17.8). UNINSTALL_STEPS undo what setup created (plan §17.8). System mode has its own catalogues: root prepares the account, the
venv and operator access, then the home's steps run as the service account (setup/layout.py).
"""

from __future__ import annotations

from src.posture.setup.engine import Step
from src.posture.setup.steps.clients import DoctorStep, McpClientsStep
from src.posture.setup.steps.components import IdentitiesStep, SecretsStep, ToolStoreStep
from src.posture.setup.steps.config import AnsibleConfigStep, ConfigStep, ScopeStep
from src.posture.setup.steps.generation import GenerationStep
from src.posture.setup.steps.packages import CollectionsStep, PythonEnvStep
from src.posture.setup.steps.removal import PurgeHomeStep, UnregisterClientsStep
from src.posture.setup.steps.service import RemoveUserUnitStep, ServiceStep
from src.posture.setup.steps.store import StoreStep
from src.posture.setup.steps.system import Dirs, Preflight
from src.posture.setup.steps.system_access import (
    AccessStep,
    RemoveAccessStep,
    RemoveVenvStep,
    ServiceHomeStep,
    SystemClientsStep,
)
from src.posture.setup.steps.system_mode import ServiceAccountStep, SystemPreflight, SystemVenvStep
from src.posture.setup.steps.system_service import RemoveSystemUnitStep, SystemServiceStep

STEPS: tuple[Step, ...] = (
    Preflight(),
    PythonEnvStep(),
    Dirs(),
    ConfigStep(),
    ScopeStep(),
    AnsibleConfigStep(),
    CollectionsStep(),
    ToolStoreStep(),
    StoreStep(),
    SecretsStep(),
    IdentitiesStep(),
    ServiceStep(),
    McpClientsStep(),
    DoctorStep(),
    GenerationStep(),
)
STEP_IDS = tuple(step.id for step in STEPS)
UNINSTALL_STEPS: tuple[Step, ...] = (UnregisterClientsStep(), RemoveUserUnitStep(), PurgeHomeStep())
SYSTEM_STEPS: tuple[Step, ...] = (
    SystemPreflight(),
    ServiceAccountStep(),
    SystemVenvStep(),
    AccessStep(),
    ServiceHomeStep(),
    SystemServiceStep(),
    SystemClientsStep(),
)
SYSTEM_UNINSTALL_STEPS: tuple[Step, ...] = (
    RemoveSystemUnitStep(),
    UnregisterClientsStep(),
    RemoveAccessStep(),
    PurgeHomeStep(),
    RemoveVenvStep(),
)


def catalogue(*, system: bool, uninstall: bool) -> tuple[Step, ...]:
    if system:
        return SYSTEM_UNINSTALL_STEPS if uninstall else SYSTEM_STEPS
    return UNINSTALL_STEPS if uninstall else STEPS
