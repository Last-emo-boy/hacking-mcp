"""Integration tests for the MCP server."""

import pytest


class TestServerCreation:
    def test_server_imports(self):
        """Server module should import without errors."""
        from hacking_mcp.server import create_server
        server = create_server()
        assert server is not None

    def test_server_name(self):
        """Server should have correct name."""
        from hacking_mcp.server import create_server
        server = create_server()
        assert server.name == "hacking-mcp"

    def test_registry_global(self):
        """Global registry should have tools."""
        from hacking_mcp.server import registry
        assert len(registry.get_tool_names()) > 100

    def test_safety_global(self):
        """Global safety should have policy loaded."""
        from hacking_mcp.server import safety
        summary = safety.get_policy_summary()
        assert len(summary["disabled_categories"]) > 0

    def test_runner_global(self):
        """Global runner should be initialized."""
        from hacking_mcp.server import runner
        assert runner is not None
        # Should be able to dry-run
        cmd = runner.dry_run("nmap", ["-sV", "localhost"])
        assert "nmap" in cmd

    @pytest.mark.asyncio
    async def test_per_tool_adapters_register_available_toolcalls(self):
        """Server should expose available dedicated toolcalls without lazy WSL scans."""
        from hacking_mcp.server import create_server, registry, safety, install_mgr
        from hacking_mcp.mcp_tools.tool_adapters import build_adapter_specs

        registry.apply_install_state(install_mgr.list_installs())
        server = create_server()
        names = {tool.name for tool in await server.list_tools()}
        adapter_names = {name for name in names if name.startswith("security_tool_")}
        specs = build_adapter_specs(
            registry,
            safety,
            resolve_availability=False,
        )
        registered = {spec.mcp_name for spec in specs if spec.registered}

        assert adapter_names == registered
        assert "security_tool_vegil" not in names
        assert "security_run_recon" in names
        assert "security_list_tool_adapters" in names
        assert "security_get_tool_adapter_info" in names
        assert "security_preview_tool_adapter" in names
        assert "security_audit_tool_adapters" in names
        assert "security_get_adapter_research_status" in names
        assert len(adapter_names) <= len(registry.get_tool_names())

    @pytest.mark.asyncio
    async def test_install_state_controls_startup_toolcall_registration(self):
        from mcp.server.fastmcp import FastMCP
        from unittest.mock import AsyncMock, MagicMock

        from hacking_mcp.mcp_tools.tool_adapters import register as register_tool_adapters
        from hacking_mcp.registry import ToolRegistry
        from hacking_mcp.safety import SafetyPolicy

        registry = ToolRegistry()
        safety = SafetyPolicy(
            disabled_categories=[
                "DDOS Attack",
                "Remote Administration (RAT)",
                "Payload Creation",
                "Phishing Attack",
                "Wireless Attack",
                "Anonymously Hiding",
            ],
        )
        registry.apply_install_state({"host2ip": {"installed": True, "method": "apt"}})
        mcp = FastMCP(name="startup-test")
        orchestrator = MagicMock()
        orchestrator.execute = AsyncMock()

        register_tool_adapters(mcp, orchestrator, registry, safety)
        names = {tool.name for tool in await mcp.list_tools()}

        assert "security_tool_host2ip" in names

    def test_server_startup_does_not_force_lazy_wsl_scan(self, monkeypatch):
        """Creating the server should not run the slow WSL availability scan."""
        import hacking_mcp.registry as registry_mod
        from hacking_mcp.environment import Environment, ExecBackend

        registry_mod._wsl_commands_cache = None
        monkeypatch.setattr(registry_mod.platform, "system", lambda: "Windows")
        monkeypatch.setattr(
            registry_mod,
            "detect_environment",
            lambda: Environment(
                system="windows",
                backend=ExecBackend.WSL2,
                wsl_available=True,
                wsl_distro="Ubuntu",
            ),
        )
        monkeypatch.setattr(registry_mod.shutil, "which", lambda exe: None)
        monkeypatch.setattr(
            registry_mod.ToolRegistry,
            "_batch_wsl_which",
            lambda self: pytest.fail("Server startup should not scan WSL"),
        )

        from hacking_mcp.server import create_server, registry

        registry._wsl_scanned = False

        create_server()

        assert registry._wsl_scanned is False

    @pytest.mark.asyncio
    async def test_tool_adapter_inventory_reports_coverage(self):
        """Adapter inventory should summarize registered and unavailable coverage."""
        from hacking_mcp.server import create_server

        server = create_server()
        content, metadata = await server.call_tool(
            "security_list_tool_adapters",
            {"execution": "blocked", "limit": 3},
        )

        result = metadata["result"]
        assert "Total adapters: 184" in result
        assert "Registered toolcall endpoints:" in result
        assert "Executable library adapters:" in result
        assert "Policy-blocked adapters:" in result
        assert "policy-blocked" in result
        assert "params:" in result
        assert content

    @pytest.mark.asyncio
    async def test_tool_adapter_info_reports_parameters_and_policy_state(self):
        """Single-tool adapter info should expose generated parameter details."""
        from hacking_mcp.server import create_server

        server = create_server()
        _, nmap_metadata = await server.call_tool(
            "security_get_tool_adapter_info",
            {"tool_name": "nmap"},
        )
        _, vegil_metadata = await server.call_tool(
            "security_get_tool_adapter_info",
            {"tool_name": "vegil"},
        )

        assert "**Endpoint:** `security_tool_nmap`" in nmap_metadata["result"]
        assert "`ports`" in nmap_metadata["result"]
        assert "**Execution:**" in nmap_metadata["result"]
        assert "**Toolcall registered:**" in nmap_metadata["result"]
        assert "## Example Arguments" in nmap_metadata["result"]
        assert '"ports": "80,443"' in nmap_metadata["result"]

        assert "**Endpoint:** `security_tool_vegil`" in vegil_metadata["result"]
        assert "`action`" in vegil_metadata["result"]
        assert "`backdoor_path`" in vegil_metadata["result"]
        assert "**Execution:** policy-blocked" in vegil_metadata["result"]
        assert "**Toolcall registered:** False" in vegil_metadata["result"]
        assert "## Research Status" in vegil_metadata["result"]
        assert "Source reviewed: True" in vegil_metadata["result"]
        assert "Source-verified params: 3" in vegil_metadata["result"]
        assert "Unverified params: 0" in vegil_metadata["result"]
        assert "no MCP toolcall endpoint is registered" in vegil_metadata["result"]

    @pytest.mark.asyncio
    async def test_tool_adapter_preview_generates_options_without_execution(self):
        """Adapter preview should show generated options for executable and blocked tools."""
        from hacking_mcp.server import create_server

        server = create_server()
        _, nmap_metadata = await server.call_tool(
            "security_preview_tool_adapter",
            {
                "tool_name": "nmap",
                "arguments_json": (
                    '{"target":"127.0.0.1","ports":"80,443",'
                    '"service_version":true,"timing":4}'
                ),
            },
        )
        _, vegil_metadata = await server.call_tool(
            "security_preview_tool_adapter",
            {
                "tool_name": "vegil",
                "arguments_json": (
                    '{"target":"example.com","action":"inject",'
                    '"backdoor_path":"rootkit.bin"}'
                ),
            },
        )

        assert "**Endpoint:** `security_tool_nmap`" in nmap_metadata["result"]
        assert "**Generated options:** `-p 80,443 -sV -T4`" in nmap_metadata["result"]
        assert "No command was executed." in nmap_metadata["result"]

        assert "**Endpoint:** `security_tool_vegil`" in vegil_metadata["result"]
        assert "**Executable:** False" in vegil_metadata["result"]
        assert "**Toolcall registered:** False" in vegil_metadata["result"]
        assert "**Registration state:** policy-blocked" in vegil_metadata["result"]
        assert "**Generated options:** `--inject rootkit.bin`" in vegil_metadata["result"]
        assert "No command was executed." in vegil_metadata["result"]

    @pytest.mark.asyncio
    async def test_tool_adapter_audit_reports_full_coverage(self):
        """Adapter audit should verify all registry tools have usable adapters."""
        from hacking_mcp.server import create_server

        server = create_server()
        _, metadata = await server.call_tool(
            "security_audit_tool_adapters",
            {"include_details": True},
        )

        result = metadata["result"]
        assert "**Status:** PASS" in result
        assert "Registry tools: 184" in result
        assert "Adapter specs: 184" in result
        assert "Missing adapter specs: 0" in result
        assert "Registered toolcall endpoints:" in result
        assert "Executable library adapters:" in result
        assert "Policy-blocked adapters:" in result
        assert "Missing tool-specific parameters: 0" in result
        assert "Preview generation errors: 0" in result

    @pytest.mark.asyncio
    async def test_adapter_research_status_reports_source_review_gaps(self):
        """Research status should expose current evidence and source-review gaps."""
        from hacking_mcp.server import create_server
        from hacking_mcp.server import registry, safety
        from hacking_mcp.mcp_tools.adapter_research import (
            build_adapter_research_records,
            summarize_adapter_research,
        )

        research_summary = summarize_adapter_research(
            build_adapter_research_records(registry, safety)
        )

        server = create_server()
        _, summary_metadata = await server.call_tool(
            "security_get_adapter_research_status",
            {"status": "source-review-gap", "limit": 3},
        )
        _, nmap_metadata = await server.call_tool(
            "security_get_adapter_research_status",
            {"tool_name": "nmap"},
        )

        result = summary_metadata["result"]
        assert "Total adapters: 184" in result
        assert f"Source-reviewed: {research_summary['source_reviewed']}" in result
        assert (
            f"Fully source-verified: {research_summary['fully_source_verified']}"
            in result
        )
        assert (
            f"Open source-review gaps: {research_summary['source_review_gaps']}"
            in result
        )
        expected_showing = min(3, research_summary["source_review_gaps"])
        assert f"Showing: {expected_showing}/{research_summary['source_review_gaps']}" in result

        nmap = nmap_metadata["result"]
        assert "**Tool:** `nmap`" in nmap
        assert "**Source status:** `source-reviewed`" in nmap
        assert "dedicated split adapter module exists" in nmap
        assert "**Unverified params:** 0" in nmap
        assert "## Unverified Parameters" not in nmap
        assert "source reference: https://nmap.org/book/man.html" in nmap


class TestToolCoherence:
    """Verify that all tools referenced in MCP tool modules exist in the registry."""

    def test_recon_tools_exist(self):
        from hacking_mcp.server import registry
        from hacking_mcp.mcp_tools.recon import RECON_CATEGORY, EXTRA_RECON_TOOLS
        recon_tools = [t.name for t in registry.get_category_tools(RECON_CATEGORY)]
        recon_tools.extend(EXTRA_RECON_TOOLS)
        for name in recon_tools:
            assert registry.get_tool(name) is not None, f"Recon tool '{name}' not in registry"

    def test_scanner_tools_exist(self):
        from hacking_mcp.server import registry
        from hacking_mcp.mcp_tools.scanner import SCANNER_TOOLS
        for name in SCANNER_TOOLS:
            assert registry.get_tool(name) is not None, f"Scanner tool '{name}' not in registry"

    def test_web_tools_exist(self):
        from hacking_mcp.server import registry
        from hacking_mcp.mcp_tools.web import WEB_TOOLS
        for name in WEB_TOOLS:
            assert registry.get_tool(name) is not None, f"Web tool '{name}' not in registry"

    def test_forensics_tools_exist(self):
        from hacking_mcp.server import registry
        from hacking_mcp.mcp_tools.forensics_tools import FORENSICS_TOOLS_LIST
        for name in FORENSICS_TOOLS_LIST:
            assert registry.get_tool(name) is not None, f"Forensics tool '{name}' not in registry"

    def test_expected_tools_are_grouped_under_callable_endpoints(self):
        from hacking_mcp.mcp_tools.cloud_tools import CLOUD_TOOL_NAMES
        from hacking_mcp.mcp_tools.forensics_tools import FORENSICS_TOOLS_LIST
        from hacking_mcp.mcp_tools.web import WEB_TOOLS

        assert "toolsley" in FORENSICS_TOOLS_LIST
        assert "haiti" in FORENSICS_TOOLS_LIST
        assert "prowler" in CLOUD_TOOL_NAMES
        assert "crivo" in WEB_TOOLS

    def test_cloud_tools_exist(self):
        from hacking_mcp.server import registry
        from hacking_mcp.mcp_tools.cloud_tools import CLOUD_TOOL_NAMES
        for name in CLOUD_TOOL_NAMES:
            assert registry.get_tool(name) is not None, f"Cloud tool '{name}' not in registry"

    def test_ad_tools_exist(self):
        from hacking_mcp.server import registry
        from hacking_mcp.mcp_tools.ad_tools import AD_TOOL_NAMES
        for name in AD_TOOL_NAMES:
            assert registry.get_tool(name) is not None, f"AD tool '{name}' not in registry"

    def test_exploit_tools_exist(self):
        from hacking_mcp.server import registry
        from hacking_mcp.mcp_tools.exploit import EXPLOIT_TOOL_NAMES
        for name in EXPLOIT_TOOL_NAMES:
            assert registry.get_tool(name) is not None, f"Exploit tool '{name}' not in registry"


class TestSafetyTiers:
    """Verify safety tier assignments are reasonable."""

    def test_no_dangerous_tools_in_mcp(self):
        """DANGEROUS tier tools should not be in any MCP tool set."""
        from hacking_mcp.server import registry
        dangerous = [
            t.name for t in registry.list_all_tools()
            if t.safety_tier.value == "dangerous"
        ]
        # Only mythic is DANGEROUS; ensure it's not accidentally in MCP tools
        from hacking_mcp.mcp_tools.recon import EXTRA_RECON_TOOLS
        from hacking_mcp.mcp_tools.scanner import SCANNER_TOOLS
        from hacking_mcp.mcp_tools.web import WEB_TOOLS
        from hacking_mcp.mcp_tools.forensics_tools import FORENSICS_TOOLS_LIST
        from hacking_mcp.mcp_tools.cloud_tools import CLOUD_TOOL_NAMES
        from hacking_mcp.mcp_tools.ad_tools import AD_TOOL_NAMES
        from hacking_mcp.mcp_tools.exploit import EXPLOIT_TOOL_NAMES

        all_mcp_tools = (
            set(EXTRA_RECON_TOOLS)
            | SCANNER_TOOLS
            | WEB_TOOLS
            | FORENSICS_TOOLS_LIST
            | CLOUD_TOOL_NAMES
            | AD_TOOL_NAMES
            | EXPLOIT_TOOL_NAMES
        )
        for name in dangerous:
            assert name not in all_mcp_tools, f"DANGEROUS tool '{name}' is exposed via MCP!"
