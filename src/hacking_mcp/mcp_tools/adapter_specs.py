"""Adapter spec construction for dedicated per-tool MCP adapters."""

import re
from dataclasses import dataclass

from hacking_mcp.ai_help import build_ai_help
from hacking_mcp.models import HackingToolDef, SafetyTier
from hacking_mcp.registry import ToolRegistry
from hacking_mcp.safety import SafetyPolicy


MCP_TOOL_PREFIX = "security_tool_"

LOCAL_TARGET_CATEGORIES = {
    "Forensics",
    "Steganography",
    "Wordlist Generator",
    "Reverse Engineering",
    "Mobile Security",
}


@dataclass(frozen=True)
class ToolAdapterSpec:
    """A per-tool MCP adapter registration plan.

    ``registered`` means the FastMCP toolcall endpoint is present. ``available``
    means the underlying CLI can currently be executed.
    """

    tool_name: str
    mcp_name: str
    title: str
    category: str
    description: str
    target_hint: str
    option_hint: str
    safety_tier: str
    target_required: bool
    validate_scope: bool
    requires_confirmation: bool
    exposed: bool
    registered: bool
    available: bool
    registration_state: str
    blocked_reason: str = ""


def build_adapter_specs(
    registry: ToolRegistry,
    safety: SafetyPolicy,
    *,
    resolve_availability: bool = True,
) -> list[ToolAdapterSpec]:
    """Build adapter specs for every known tool.

    DANGEROUS, archived, disabled, and no-command tools are represented as
    non-exposed specs so the inventory remains complete without registering
    risky execution endpoints. Set resolve_availability to false during server
    startup to avoid triggering slow lazy backends such as WSL.
    """
    specs: list[ToolAdapterSpec] = []
    used_names: set[str] = set()

    for tool in registry.list_all_tools():
        ai_help = build_ai_help(tool)
        allowed, reason = safety.check_tool(tool)
        available = registry.is_available(
            tool.name,
            resolve=resolve_availability,
        )
        exposed = allowed and bool(tool.run_command)
        if not tool.run_command and not reason:
            reason = "No run command defined."
        if exposed and not available:
            availability = registry.get_availability(
                tool.name,
                resolve=resolve_availability,
            )
            if not availability.platform_supported:
                reason = "Platform not supported."
                registration_state = "unsupported"
            else:
                reason = "Tool is not installed."
                registration_state = "not-installed"
        elif exposed:
            registration_state = "registered"
        else:
            registration_state = "policy-blocked"
        registered = exposed and available

        spec = ToolAdapterSpec(
            tool_name=tool.name,
            mcp_name=_unique_mcp_name(tool.name, used_names),
            title=tool.title,
            category=tool.category,
            description=tool.description,
            target_hint=ai_help.target_hint,
            option_hint=ai_help.option_hint,
            safety_tier=tool.safety_tier.value,
            target_required="{target}" in tool.run_command,
            validate_scope=_should_validate_scope(tool),
            requires_confirmation=safety.requires_confirmation(tool),
            exposed=exposed,
            registered=registered,
            available=available,
            registration_state=registration_state,
            blocked_reason="" if exposed else reason,
        )
        specs.append(spec)

    return specs


def _unique_mcp_name(tool_name: str, used_names: set[str]) -> str:
    base = MCP_TOOL_PREFIX + re.sub(r"[^a-zA-Z0-9_]+", "_", tool_name).strip("_").lower()
    if not base or base == MCP_TOOL_PREFIX:
        base = MCP_TOOL_PREFIX + "tool"
    candidate = base
    index = 2
    while candidate in used_names:
        candidate = f"{base}_{index}"
        index += 1
    used_names.add(candidate)
    return candidate


def _should_validate_scope(tool: HackingToolDef) -> bool:
    if tool.category in LOCAL_TARGET_CATEGORIES:
        return False
    if tool.category == "Cloud Security":
        return False
    if "{target}" not in tool.run_command:
        return False
    tags = set(tool.tags)
    if tags & {"forensics", "hash", "password", "reverse", "binary", "mobile", "stego"}:
        return False
    if tool.safety_tier == SafetyTier.SAFE and tags & {"git", "secrets"}:
        return False
    return True
