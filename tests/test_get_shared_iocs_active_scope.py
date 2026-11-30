"""get_shared_iocs(active_only=True) must scope to THE current active investigation.

Regression: active_only filtered to InvestigationStatus.ACTIVE — i.e. EVERY case whose
status is "active" (dozens can be open at once) — so it leaked cross-case and historical
IoCs into the current hunt instead of returning only the case you're working in.
"""

import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.storage.config import StorageConfig, set_config


def _fresh_client(tmp: str):
    p = Path(tmp)
    if p.exists():
        shutil.rmtree(p)
    cfg = StorageConfig(base_path=p)
    set_config(cfg)
    cfg.ensure_directories()
    import src.storage.auto_capture as auto_module

    auto_module._client = None  # drop the singleton so it rebuilds on the fresh config
    from src.storage.auto_capture import get_client

    return get_client()


def test_active_only_scopes_to_current_active_investigation():
    from src.storage.models import IoC, IoCType, Severity

    c = _fresh_client("/tmp/crowdsentinel-shared-iocs-test")

    # Case A becomes active -> its IoC is saved while active.
    c.create_investigation(name="A", description="", severity=Severity.LOW)
    c.add_iocs([IoC(type=IoCType.IP, value="1.1.1.1")])

    # Case B is now the active one (both A and B have status ACTIVE / not closed).
    c.create_investigation(name="B", description="", severity=Severity.LOW)
    c.add_iocs([IoC(type=IoCType.IP, value="2.2.2.2")])

    # active_only=True returns ONLY the current active case's IoCs — not case A's,
    # even though A's status is still ACTIVE (this is the bug the fix closes).
    active_vals = {i.value for i in c.get_shared_iocs(active_only=True, min_priority=1)}
    assert active_vals == {"2.2.2.2"}, active_vals

    # active_only=False must never return FEWER than the scoped view, and includes
    # the current case (broad cross-case aggregation is unchanged by this fix).
    all_vals = {i.value for i in c.get_shared_iocs(active_only=False, min_priority=1)}
    assert active_vals <= all_vals
    assert "2.2.2.2" in all_vals


def test_active_only_with_no_active_returns_empty():
    c = _fresh_client("/tmp/crowdsentinel-shared-iocs-test2")
    assert c.get_shared_iocs(active_only=True, min_priority=1) == []
