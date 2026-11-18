"""The setup step catalogue, in run order.

`upstreams` prepares the upstream MCP servers the answers name. `store` installs
what the Elasticsearch findings sink needs (src/posture/store), `ee_image` the execution
environment (src/posture/ee.py), `service` the HTTP unit, and `generation` records what a run
converged to and holds the rollback pin. UNINSTALL_STEPS undo what setup created.
System mode has its own catalogues: root prepares the account, the venv and
operator access, then the home's steps run as the service account (setup/layout.py).
"""

from __future__ import annotations

from src.posture.setup.engine import Step
from src.posture.setup.steps.clients import DoctorStep, McpClientsStep
from src.posture.setup.steps.components import IdentitiesStep, SecretsStep, ToolStoreStep
from src.posture.setup.steps.config import AnsibleConfigStep, ConfigStep, ScopeStep
from src.posture.setup.steps.data import DataStep
from src.posture.setup.steps.ee import EeImageStep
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
from src.posture.setup.steps.timers import RemoveSystemTimersStep, RemoveTimersStep, SystemTimersStep, TimersStep
from src.posture.setup.steps.upstreams import UpstreamsStep

STEPS: tuple[Step, ...] = (
    Preflight(),
    PythonEnvStep(),
    Dirs(),
    ConfigStep(),
    ScopeStep(),
    AnsibleConfigStep(),
    CollectionsStep(),
    EeImageStep(),
    ToolStoreStep(),
    UpstreamsStep(),
    DataStep(),
    StoreStep(),
    SecretsStep(),
    IdentitiesStep(),
    ServiceStep(),
    TimersStep(),
    McpClientsStep(),
    DoctorStep(),
    GenerationStep(),
)
STEP_IDS = tuple(step.id for step in STEPS)
UNINSTALL_STEPS: tuple[Step, ...] = (UnregisterClientsStep(), RemoveUserUnitStep(), RemoveTimersStep(), PurgeHomeStep())
SYSTEM_STEPS: tuple[Step, ...] = (
    SystemPreflight(),
    ServiceAccountStep(),
    SystemVenvStep(),
    AccessStep(),
    ServiceHomeStep(),
    SystemServiceStep(),
    SystemTimersStep(),
    SystemClientsStep(),
)
SYSTEM_UNINSTALL_STEPS: tuple[Step, ...] = (
    RemoveSystemUnitStep(),
    RemoveSystemTimersStep(),
    UnregisterClientsStep(),
    RemoveAccessStep(),
    PurgeHomeStep(),
    RemoveVenvStep(),
)


def catalogue(*, system: bool, uninstall: bool) -> tuple[Step, ...]:
    if system:
        return SYSTEM_UNINSTALL_STEPS if uninstall else SYSTEM_STEPS
    return UNINSTALL_STEPS if uninstall else STEPS
