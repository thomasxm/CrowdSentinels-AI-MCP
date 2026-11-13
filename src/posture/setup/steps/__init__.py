"""The setup step catalogue (plan §17.6), in run order.

Not here yet, each with the phase that brings it: service_account and service (system mode and
units), ee_image (spike S16), data (P2), store (with the Elasticsearch findings sink) and
upstreams (P5). UNINSTALL_STEPS undo what setup created (plan §17.8).
"""

from __future__ import annotations

from src.posture.setup.engine import Step
from src.posture.setup.steps.clients import DoctorStep, McpClientsStep
from src.posture.setup.steps.components import IdentitiesStep, SecretsStep, ToolStoreStep
from src.posture.setup.steps.config import AnsibleConfigStep, ConfigStep, ScopeStep
from src.posture.setup.steps.packages import CollectionsStep, PythonEnvStep
from src.posture.setup.steps.removal import PurgeHomeStep, UnregisterClientsStep
from src.posture.setup.steps.system import Dirs, Preflight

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
