"""The setup step catalogue (plan §17.6), in run order.

Not here yet, each with the phase that brings it: service_account and service (system mode and
units), python_env and collections (driven by setup.sh and the lockfile), ee_image (spike S16),
data (P2), store (with the Elasticsearch findings sink) and upstreams (P5).
"""

from __future__ import annotations

from src.posture.setup.engine import Step
from src.posture.setup.steps.clients import DoctorStep, McpClientsStep
from src.posture.setup.steps.components import IdentitiesStep, SecretsStep, ToolStoreStep
from src.posture.setup.steps.config import AnsibleConfigStep, ConfigStep, ScopeStep
from src.posture.setup.steps.system import Dirs, Preflight

STEPS: tuple[Step, ...] = (
    Preflight(),
    Dirs(),
    ConfigStep(),
    ScopeStep(),
    AnsibleConfigStep(),
    ToolStoreStep(),
    SecretsStep(),
    IdentitiesStep(),
    McpClientsStep(),
    DoctorStep(),
)
STEP_IDS = tuple(step.id for step in STEPS)
