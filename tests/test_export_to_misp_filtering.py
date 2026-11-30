"""export_to_misp must drop benign IoCs and honour source_filter scoping (OBS19b).

Regression: export dumped every priority>=2 IoC, so a MISP event was flooded with
~95%-benign VR autoruns/shimcache noise. Exclude explicit-benign verdicts and allow
scoping to the capturing tool.
"""

import shutil
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.storage.config import StorageConfig, set_config


def _fresh_client(tmp):
    set_config(StorageConfig(base_path=Path(tmp)))
    import src.storage.auto_capture as am

    am._client = None
    from src.storage.auto_capture import get_client

    return get_client()


def _export_tool():
    from src.tools.threat_intel import ThreatIntelTools

    tools = ThreatIntelTools()
    cap = {}

    def mock_tool(*a, **k):
        def deco(f):
            cap[f.__name__] = f
            return f

        return deco

    mcp = MagicMock()
    mcp.tool = mock_tool
    tools.register_tools(mcp)
    return cap["export_to_misp"]


def test_benign_iocs_excluded_and_source_scoped():
    from src.storage.models import IoC, IoCSource, IoCType, Severity, SourceType

    tmp = tempfile.mkdtemp(prefix="obs19b-")
    try:
        c = _fresh_client(tmp)
        c.create_investigation(name="X", description="", severity=Severity.HIGH)
        # malicious hunt IoC (keep) vs benign VR autoruns IoC (drop)
        mal = IoC(
            type=IoCType.IP,
            value="203.0.113.9",
            is_malicious=True,
            sources=[IoCSource(source_type=SourceType.ELASTICSEARCH, tool="threat_hunt_search")],
        )
        benign = IoC(
            type=IoCType.HASH,
            value="a" * 64,
            is_malicious=False,
            sources=[IoCSource(source_type=SourceType.VELOCIRAPTOR, tool="velociraptor_autoruns")],
        )
        c.add_iocs([mal, benign])

        export = _export_tool()
        # default export: benign hash excluded
        out = export(min_priority=1)
        vals = {a["value"] for a in out["event"]["Attribute"]}
        assert "203.0.113.9" in vals
        assert ("a" * 64) not in vals, "benign (is_malicious=False) IoC must be excluded"
        assert out["excluded_benign_or_out_of_scope"] >= 1

        # source_filter scopes to the hunt tool only
        out2 = export(min_priority=1, source_filter="threat_hunt_search")
        vals2 = {a["value"] for a in out2["event"]["Attribute"]}
        assert vals2 == {"203.0.113.9"}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
