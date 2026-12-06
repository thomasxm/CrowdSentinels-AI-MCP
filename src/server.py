import argparse
import logging
import os
import sys

from starlette.middleware import Middleware

from src.clients import create_search_client
from src.clients.common.esql_client import ESQLClient
from src.clients.common.hunting_rule_loader import HuntingRuleLoader
from src.clients.common.rule_loader import RuleLoader
from src.logging_config import configure_logging, get_log_file_path
from src.paths import get_hunting_rules_dir, get_rules_dir, get_toml_rules_dir
from src.server_instructions import SERVER_INSTRUCTIONS
from src.toolcalls import TracedFastMCP
from src.tools.alias import AliasTools
from src.tools.asset_discovery import AssetDiscoveryTools
from src.tools.chainsaw_hunting import ChainsawHuntingTools
from src.tools.cluster import ClusterTools
from src.tools.data_stream import DataStreamTools
from src.tools.document import DocumentTools
from src.tools.eql_query import EQLQueryTools
from src.tools.esql_hunting import ESQLHuntingTools
from src.tools.general import GeneralTools
from src.tools.index import IndexTools
from src.tools.investigation_prompts import InvestigationPromptsTools
from src.tools.investigation_state_tools import InvestigationStateTools
from src.tools.ioc_analysis import IoCAnalysisTools
from src.tools.register import ToolsRegister
from src.tools.rule_management import RuleManagementTools
from src.tools.schema_resources import SchemaTools
from src.tools.smart_search import SmartSearchTools
from src.tools.status_tools import StatusTools
from src.tools.threat_hunting import ThreatHuntingTools
from src.tools.threat_intel import ThreatIntelTools
from src.tools.wireshark_tools import WiresharkTools
from src.tools.workflow_guidance import WorkflowGuidanceTools
from src.transport_audit import RequestAuditMiddleware
from src.transport_security import (
    OriginValidationMiddleware,
    allowed_origins_from_env,
    describe_policy,
)
from src.version import __version__ as VERSION


def apply_server_version(mcp, version):
    """Report our package version in the MCP handshake.

    FastMCP 2.8.0 takes no version argument, and the mcp SDK's lowlevel Server falls
    back to the mcp package version when none is set, so clients would otherwise
    see the SDK version in serverInfo. The guard keeps a future FastMCP that drops
    the private attribute from breaking startup; the unit test catches the silent
    no-op instead.
    """
    mcp_server = getattr(mcp, "_mcp_server", None)
    if mcp_server is not None:
        mcp_server.version = version


class SearchMCPServer:
    def __init__(self, engine_type, terminal=False):
        # Set engine type
        self.engine_type = engine_type
        self.name = "crowdsentinel-mcp-server"
        self.mcp = TracedFastMCP(self.name, instructions=SERVER_INSTRUCTIONS)
        apply_server_version(self.mcp, VERSION)

        # Configure logging with file output for debugging
        # Logs go to: <tmpdir>/crowdsentinel/mcp-server.log
        # Override with CROWDSENTINEL_LOG_FILE environment variable
        # `terminal` only for HTTP: over stdio the client owns stdout and shares our /dev/tty
        configure_logging("crowdsentinel", terminal=terminal)
        self.logger = logging.getLogger("crowdsentinel.server")
        self.logger.info(f"Initialising {self.name}, Version: {VERSION}")

        # Threat-intel keys the user gave CrowdSentinel (set_threat_intel_key / `crowdsentinel ti
        # set-key`); keys already in the environment win. Names only, never the keys.
        from src.clients.common import ti_providers

        loaded = ti_providers.load_saved_keys()
        if loaded:
            self.logger.info(f"Threat-intel keys loaded for: {', '.join(loaded)}")

        # The Velociraptor server the user connected (`crowdsentinel velociraptor connect`), unless
        # VELOCIRAPTOR_API_CONFIG already names one; and IR's holds file, so posture sees it.
        from src.clients import velociraptor_setup
        from src.storage import ir_holds

        vr_config = velociraptor_setup.load_stored_config()
        if vr_config:
            self.logger.info(f"Velociraptor API client config: {vr_config}")
        try:
            ir_holds.ensure_file()
        except (ir_holds.HoldsWriteError, OSError) as exc:
            self.logger.warning(f"IR holds file not created ({exc}): place_ir_hold will say why")

        # Create the corresponding search client
        self.search_client = create_search_client(self.engine_type)

        # Initialize rule loader
        self.rule_loader = self._initialize_rule_loader()

        # Initialize ES|QL hunting components (Elasticsearch only)
        self.hunting_loader = None
        self.esql_client = None
        if self.engine_type == "elasticsearch":
            self._initialize_esql_components()

        # Initialize tools
        self._register_tools()

    def _initialize_rule_loader(self):
        """Initialise the detection rule loader."""
        rules_dir = get_rules_dir()
        toml_rules_dir = get_toml_rules_dir()

        if rules_dir is None and toml_rules_dir is None:
            self.logger.warning("Rules directory not found in any candidate location")
            self.logger.warning("Detection rules will not be available")
            return None

        self.logger.info(f"Loading detection rules from: {rules_dir}")
        if toml_rules_dir:
            self.logger.info(f"Loading TOML detection rules from: {toml_rules_dir}")

        # Create and load rules
        rule_loader = RuleLoader(
            str(rules_dir) if rules_dir else "",
            toml_rules_directory=str(toml_rules_dir) if toml_rules_dir else None,
        )
        loaded_count = rule_loader.load_all_rules()

        if loaded_count > 0:
            stats = rule_loader.get_statistics()
            self.logger.info(f"Loaded {loaded_count} detection rules")
            self.logger.info(f"  - Platforms: {', '.join(stats['platforms'][:10])}")
            self.logger.info(
                f"  - Types: Lucene={stats['by_type'].get('lucene', 0)}, EQL={stats['by_type'].get('eql', 0)}, ES|QL={stats['by_type'].get('esql', 0)}"
            )
        else:
            self.logger.warning("No detection rules loaded")

        return rule_loader

    def _initialize_esql_components(self):
        """Initialise ES|QL hunting components (Elasticsearch 8.11+ only)."""
        hunting_dir = get_hunting_rules_dir()

        # Initialise hunting rule loader
        if hunting_dir is not None:
            self.logger.info(f"Loading ES|QL hunting rules from: {hunting_dir}")
            self.hunting_loader = HuntingRuleLoader(str(hunting_dir))
            stats = self.hunting_loader.get_statistics()
            self.logger.info(
                f"Loaded {stats['total_rules']} ES|QL hunting rules with {stats['total_esql_queries']} queries"
            )
            if stats.get("platforms"):
                self.logger.info(f"  - Platforms: {', '.join(stats['platforms'].keys())}")
        else:
            self.logger.warning("Hunting rules directory not found in any candidate location")
            self.logger.warning("ES|QL hunting tools will have no curated rules")

        # Initialize ES|QL client - share config from search client
        self.esql_client = ESQLClient(self.search_client.config, engine_type="elasticsearch")
        # Share the same ES connection to avoid duplicate connections
        self.esql_client.client = self.search_client.client

        self.logger.info("ES|QL client initialised (version check will occur on first query)")

    def _register_tools(self):
        """Register all MCP tools."""
        # Create a tools register
        register = ToolsRegister(self.logger, self.search_client, self.mcp)
        from src.clients.exceptions import with_exception_handling

        # Register system status tools early so clients can inspect local
        # readiness before choosing deeper investigation tools.
        self.logger.info("Registering system status tools")
        status_tools = StatusTools(engine_type=self.engine_type)
        status_tools.logger = self.logger
        with_exception_handling(status_tools, self.mcp)

        # Define all tool classes to register
        from src.storage import posture_activity

        posture_activity.configure(self.search_client)  # only with CROWDSENTINEL_POSTURE_BRIDGE=1
        tool_classes = [
            IndexTools,
            DocumentTools,
            ClusterTools,
            AliasTools,
            DataStreamTools,
            GeneralTools,
            # Threat Hunting and IR Tools
            AssetDiscoveryTools,
            EQLQueryTools,
            ThreatHuntingTools,
            IoCAnalysisTools,
            # Smart Search Tools (token-efficient)
            SmartSearchTools,
        ]
        if posture_activity.enabled():  # posture's activity and findings indices
            from src.tools.posture_context_tools import PostureContextTools

            tool_classes.append(PostureContextTools)
        # Register all tools
        register.register_all_tools(tool_classes)

        # Register rule management tools if rules were loaded
        if self.rule_loader:
            self.logger.info("Registering rule management tools")
            rule_tools = RuleManagementTools(self.rule_loader, self.search_client)
            rule_tools.logger = self.logger
            rule_tools.search_client = self.search_client
            rule_tools.rule_loader = self.rule_loader

            # Use the same registration pattern
            with_exception_handling(rule_tools, self.mcp)
        else:
            self.logger.warning("Rule management tools not registered (no rules loaded)")

        # Register investigation prompts tools
        self.logger.info("Registering investigation prompts tools")
        investigation_tools = InvestigationPromptsTools(self.search_client)
        investigation_tools.logger = self.logger
        investigation_tools.search_client = self.search_client

        with_exception_handling(investigation_tools, self.mcp)

        # Register Chainsaw hunting tools
        self.logger.info("Registering Chainsaw hunting tools")
        chainsaw_tools = ChainsawHuntingTools()
        chainsaw_tools.logger = self.logger

        with_exception_handling(chainsaw_tools, self.mcp)

        # Register Investigation State tools
        self.logger.info("Registering Investigation State tools")
        investigation_state_tools = InvestigationStateTools()
        investigation_state_tools.logger = self.logger

        with_exception_handling(investigation_state_tools, self.mcp)

        # IR <-> posture bridge: handoffs to posture, posture's reports back as context
        from src.tools.posture_bridge_tools import PostureBridgeTools

        posture_bridge_tools = PostureBridgeTools()
        posture_bridge_tools.logger = self.logger
        with_exception_handling(posture_bridge_tools, self.mcp)

        # Register Wireshark network analysis tools
        self.logger.info("Registering Wireshark network analysis tools")
        wireshark_tools = WiresharkTools()
        wireshark_tools.logger = self.logger

        with_exception_handling(wireshark_tools, self.mcp)

        # Register Threat Intelligence enrichment tools
        self.logger.info("Registering Threat Intelligence tools")
        threat_intel_tools = ThreatIntelTools()
        threat_intel_tools.logger = self.logger

        with_exception_handling(threat_intel_tools, self.mcp)

        # Register ES|QL hunting tools (Elasticsearch only)
        if self.hunting_loader and self.esql_client:
            self.logger.info("Registering ES|QL hunting tools")
            esql_tools = ESQLHuntingTools(self.hunting_loader, self.esql_client)
            esql_tools.logger = self.logger

            with_exception_handling(esql_tools, self.mcp)
        else:
            self.logger.info("ES|QL hunting tools not registered (not available for this engine)")

        # Register timeline/correlation tools (VR-free). correlate_by_time and
        # build_unified_timeline read investigation.timeline — populated by ES,
        # osquery, Chainsaw and Wireshark — so they must be available even when
        # Velociraptor is not configured (the osquery-only endpoint case).
        self.logger.info("Registering timeline correlation tools")
        from src.tools.cross_correlation import CrossCorrelationTools

        timeline_tools = CrossCorrelationTools(search_client=self.search_client)
        timeline_tools.include_vr_tools = False
        timeline_tools.include_timeline_tools = True
        timeline_tools.logger = self.logger

        with_exception_handling(timeline_tools, self.mcp)

        # Connecting a Velociraptor server is always possible (connect_velociraptor); its forensic
        # tools register when one is configured
        from src.tools.velociraptor_connect_tools import VelociraptorConnectTools

        connect_tools = VelociraptorConnectTools()
        connect_tools.logger = self.logger
        with_exception_handling(connect_tools, self.mcp)

        velociraptor_config = os.environ.get("VELOCIRAPTOR_API_CONFIG")
        if velociraptor_config:
            self.logger.info("Registering Velociraptor forensic tools")
            from src.tools.velociraptor_tools import VelociraptorTools

            velociraptor_tools = VelociraptorTools()
            velociraptor_tools.logger = self.logger

            with_exception_handling(velociraptor_tools, self.mcp)

            # Register VR-bound cross-correlation pivot tools (require both ES and
            # Velociraptor). The timeline tools were already registered above.
            self.logger.info("Registering cross-correlation pivot tools")

            # Pass the SearchClient so endpoint_to_siem_pivot(auto_search=True) can
            # search Elastic for endpoint-origin IoCs (the endpoint->Elastic leg).
            cross_tools = CrossCorrelationTools(search_client=self.search_client)
            cross_tools.include_vr_tools = True
            cross_tools.include_timeline_tools = False
            cross_tools.logger = self.logger

            with_exception_handling(cross_tools, self.mcp)
        else:
            self.logger.info("Velociraptor tools not registered (VELOCIRAPTOR_API_CONFIG not set)")

        # Register osquery side tool (optional). The Fleet live-query path is not
        # implemented yet, so tools are only registered when they can ACTUALLY run —
        # i.e. a local osqueryi binary is present. Advertising Fleet-only osquery would
        # register tools whose every call returns "Fleet live query not implemented".
        from src.clients.common.osquery_client import OsqueryClient

        osquery_probe = OsqueryClient()
        if osquery_probe.can_execute:
            self.logger.info("Registering osquery tools")
            from src.tools.osquery_tools import OsqueryTools

            osquery_tools = OsqueryTools()
            osquery_tools.logger = self.logger
            with_exception_handling(osquery_tools, self.mcp)
        elif osquery_probe.fleet_configured or os.environ.get("OSQUERY_FLEET_CONFIG"):
            self.logger.info(
                "osquery Fleet endpoint configured, but the Fleet live-query path is not "
                "implemented yet — osquery tools not registered. Install a local osqueryi "
                "binary (OSQUERY_BIN) to enable them."
            )
        else:
            self.logger.info("osquery tools not registered (no osqueryi binary)")

        # Register Workflow Guidance (resources, prompts, and tools)
        # This ensures ALL connected AI agents know the investigation workflow
        self.logger.info("Registering Workflow Guidance (resources, prompts, tools)")
        workflow_tools = WorkflowGuidanceTools()
        workflow_tools.register_tools(self.mcp)

        # Register Schema Tools (resources and introspection tools)
        # Provides schema discovery, field mapping lookups, and schema-aware query building
        self.logger.info("Registering Schema Tools (resources, introspection)")
        schema_tools = SchemaTools(self.search_client)
        schema_tools.register_tools(self.mcp)

        # Register DFIR Knowledge Resources
        # Exposes data sources, IoC reference (Pyramid of Pain), and
        # cross-correlation playbooks as MCP resources for connected agents
        self.logger.info("Registering DFIR Knowledge Resources")
        from src.tools.dfir_resources import DFIRResources

        dfir_resources = DFIRResources()
        dfir_resources.register_tools(self.mcp)


def run_search_server(engine_type, transport, host, port, path):
    """Run search server with specified engine type and transport options.

    Args:
        engine_type: Type of search engine to use ("elasticsearch" or "opensearch")
        transport: Transport protocol to use ("stdio", "streamable-http", or "sse")
        host: Host to bind to when using HTTP transports
        port: Port to bind to when using HTTP transports
        path: URL path prefix for HTTP transports
    """

    http = transport in ["streamable-http", "sse"]
    server = SearchMCPServer(engine_type=engine_type, terminal=http)

    if http:
        server.logger.info(f"Starting {server.name} with {transport} transport on {host}:{port}{path}")
        server.logger.info("Logs visible in this terminal - tool calls will appear here")

        allowed_origins = allowed_origins_from_env()
        server.logger.info(f"Origin validation: {describe_policy(allowed_origins)}")
        # Origin check first (reject hostile traffic), then audit-log every
        # admitted exchange — including ones the tool layer never sees.
        middleware = [
            Middleware(OriginValidationMiddleware, allowed_origins=allowed_origins),
            Middleware(RequestAuditMiddleware),
        ]

        server.mcp.run(transport=transport, host=host, port=port, path=path, middleware=middleware)
    else:
        # stdio transport - logs go to stderr and the file: the client reads stdout as JSON-RPC
        # and shares our terminal, so neither is touched
        log_file = get_log_file_path()
        server.logger.info(f"Starting {server.name} with {transport} transport")
        server.logger.info(f"View logs: tail -f {log_file}")
        server.mcp.run(transport=transport)


def parse_server_args():
    """Parse command line arguments for the MCP server.

    Returns:
        Parsed arguments
    """
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--transport",
        "-t",
        default="stdio",
        choices=["stdio", "streamable-http", "sse"],
        help="Transport protocol to use (default: stdio)",
    )
    parser.add_argument(
        "--host", "-H", default="127.0.0.1", help="Host to bind to when using HTTP transports (default: 127.0.0.1)"
    )
    parser.add_argument(
        "--port", "-p", type=int, default=8000, help="Port to bind to when using HTTP transports (default: 8000)"
    )
    parser.add_argument(
        "--path", "-P", help="URL path prefix for HTTP transports (default: /mcp/ for streamable-http, /sse/ for sse)"
    )

    args = parser.parse_args()

    # Set default path based on transport type if not specified
    # Use trailing slash to avoid 307 redirects on every request
    if args.path is None:
        if args.transport == "sse":
            args.path = "/sse/"
        else:
            args.path = "/mcp/"

    return args


def elasticsearch_mcp_server():
    """Entry point for Elasticsearch MCP server."""
    args = parse_server_args()

    # Run the server with the specified options
    run_search_server(
        engine_type="elasticsearch", transport=args.transport, host=args.host, port=args.port, path=args.path
    )


def opensearch_mcp_server():
    """Entry point for OpenSearch MCP server."""
    args = parse_server_args()

    # Run the server with the specified options
    run_search_server(
        engine_type="opensearch", transport=args.transport, host=args.host, port=args.port, path=args.path
    )


if __name__ == "__main__":
    # Require crowdsentinel-mcp-server or crowdsentinel-opensearch-mcp-server as the first argument
    if len(sys.argv) <= 1 or sys.argv[1] not in ["crowdsentinel-mcp-server", "crowdsentinel-opensearch-mcp-server"]:
        print(
            "Error: First argument must be 'crowdsentinel-mcp-server' or 'crowdsentinel-opensearch-mcp-server'",
            file=sys.stderr,
        )
        sys.exit(1)

    # Determine engine type based on the first argument
    engine_type = "elasticsearch"  # Default
    if sys.argv[1] == "crowdsentinel-opensearch-mcp-server":
        engine_type = "opensearch"

    # Remove the first argument so it doesn't interfere with argparse
    sys.argv.pop(1)

    # Parse command line arguments
    args = parse_server_args()

    # Run the server with the specified options
    run_search_server(engine_type=engine_type, transport=args.transport, host=args.host, port=args.port, path=args.path)
