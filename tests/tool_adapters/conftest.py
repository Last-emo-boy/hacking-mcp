"""Shared fixtures for per-tool adapter tests."""

import pytest

from hacking_mcp.models import ToolAvailability
from hacking_mcp.registry import ToolRegistry
from hacking_mcp.safety import SafetyPolicy


@pytest.fixture
def raw_registry():
    return ToolRegistry()


@pytest.fixture
def safety(tmp_path):
    return SafetyPolicy(
        disabled_categories=[
            "DDOS Attack",
            "Remote Administration (RAT)",
            "Payload Creation",
            "Phishing Attack",
            "Wireless Attack",
            "Anonymously Hiding",
        ],
        disabled_tools=["Chrome Keylogger", "Vegile", "Spycam", "SayCheese"],
        require_confirmation_categories=[
            "SQL Injection",
            "Exploit Framework",
            "Post Exploitation",
            "XSS Attack",
        ],
        _audit_path=tmp_path / "audit" / "audit.jsonl",
    )


@pytest.fixture
def registry(raw_registry, safety):
    for tool in raw_registry.list_all_tools():
        allowed, _ = safety.check_tool(tool)
        if allowed and tool.run_command:
            raw_registry._availability[tool.name] = ToolAvailability(
                tool_name=tool.name,
                available=True,
                path=f"/usr/bin/{tool.executable}",
                platform_supported=True,
            )
    raw_registry._wsl_scanned = True
    return raw_registry
