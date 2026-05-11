"""Tests for per-tool MCP adapter generation."""

import pytest

from hacking_mcp.mcp_tools.tool_adapters import (
    MCP_TOOL_PREFIX,
    adapter_request_preview,
    build_adapter_specs,
    register,
)
from hacking_mcp.mcp_tools.adapter_research import (
    SOURCE_REVIEWED_TOOLS,
    build_adapter_research_records,
    summarize_adapter_research,
)
from hacking_mcp.models import SafetyTier
from hacking_mcp.environment import Environment, ExecBackend

def test_adapter_specs_cover_every_registry_tool(registry, safety):
    specs = build_adapter_specs(registry, safety)
    assert len(specs) == len(registry.get_tool_names())
    assert {s.tool_name for s in specs} == set(registry.get_tool_names())


def test_adapter_names_are_unique_and_prefixed(registry, safety):
    specs = build_adapter_specs(registry, safety)
    names = [s.mcp_name for s in specs]
    assert len(names) == len(set(names))
    assert all(name.startswith(MCP_TOOL_PREFIX) for name in names)


def test_dangerous_tools_are_not_executable(registry, safety):
    specs = build_adapter_specs(registry, safety)
    exposed = {s.tool_name for s in specs if s.exposed}
    dangerous = {
        tool.name
        for tool in registry.list_all_tools()
        if tool.safety_tier == SafetyTier.DANGEROUS
    }
    assert dangerous
    assert exposed.isdisjoint(dangerous)


def test_common_safe_and_caution_tools_are_exposed(registry, safety):
    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}

    assert specs["nmap"].exposed is True
    assert specs["nmap"].registered is True
    assert specs["nmap"].registration_state == "registered"
    assert specs["nmap"].mcp_name == "security_tool_nmap"
    assert specs["nmap"].target_required is True

    assert specs["sqlmap"].exposed is True
    assert specs["sqlmap"].registered is True
    assert specs["sqlmap"].requires_confirmation is True
    assert specs["sqlmap"].mcp_name == "security_tool_sqlmap"


def test_uninstalled_safe_tools_keep_specs_without_toolcall(raw_registry, safety):
    specs = {s.tool_name: s for s in build_adapter_specs(raw_registry, safety)}

    assert specs["nmap"].exposed is True
    assert specs["nmap"].available is False
    assert specs["nmap"].registration_state in {"not-installed", "unsupported"}
    assert specs["nmap"].registered is False
    assert specs["nmap"].blocked_reason == ""


def test_install_state_marks_safe_tool_registered(raw_registry, safety):
    from hacking_mcp.models import ToolAvailability

    raw_registry._availability["nmap"] = ToolAvailability(
        tool_name="nmap",
        available=True,
        path="tracked:apt",
        platform_supported=True,
    )
    specs = {s.tool_name: s for s in build_adapter_specs(raw_registry, safety)}

    assert specs["nmap"].available is True
    assert specs["nmap"].registered is True
    assert specs["nmap"].registration_state == "registered"


def test_adapter_specs_can_skip_lazy_wsl_resolution(safety, monkeypatch):
    import hacking_mcp.registry as registry_mod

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

    registry = registry_mod.ToolRegistry()
    monkeypatch.setattr(
        registry,
        "_batch_wsl_which",
        lambda: pytest.fail("Adapter specs should not force WSL scan"),
    )

    specs = {s.tool_name: s for s in build_adapter_specs(
        registry,
        safety,
        resolve_availability=False,
    )}

    assert specs["host2ip"].available is False
    assert specs["host2ip"].registration_state == "not-installed"
    assert specs["host2ip"].registered is False
    assert registry._wsl_scanned is False


def test_adapter_specs_resolve_availability_by_default(safety, monkeypatch):
    import hacking_mcp.registry as registry_mod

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

    registry = registry_mod.ToolRegistry()
    calls = []

    def fake_wsl_scan():
        calls.append(True)
        return {"python3"}, {"python3": "wsl:/usr/bin/python3"}

    monkeypatch.setattr(registry, "_batch_wsl_which", fake_wsl_scan)

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}

    assert calls == [True]
    assert specs["host2ip"].available is True
    assert specs["host2ip"].registration_state == "registered"


def test_disabled_safe_categories_are_not_exposed(registry, safety):
    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    if "howmanypeople" in specs:
        assert specs["howmanypeople"].exposed is False
        assert specs["howmanypeople"].registered is False


def test_every_adapter_has_tool_specific_parameters(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    base_params = {"target", "options", "confirm_authorized"}
    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    missing = []
    for tool in registry.list_all_tools():
        params = set(adapter_parameter_names(tool, specs[tool.name]))
        if not (params - base_params):
            missing.append(tool.name)

    assert missing == []


def test_adapter_research_records_cover_every_registry_tool(registry, safety):
    records = build_adapter_research_records(registry, safety)
    summary = summarize_adapter_research(records)

    assert len(records) == len(registry.get_tool_names())
    assert {record.tool_name for record in records} == set(registry.get_tool_names())
    assert summary["total"] == len(registry.get_tool_names())
    assert (
        summary["registry_derived"]
        + summary["named_override"]
        + summary["source_reviewed"]
        == summary["total"]
    )
    assert summary["source_reviewed"] == len(SOURCE_REVIEWED_TOOLS)
    assert summary["fully_source_verified"] == len(SOURCE_REVIEWED_TOOLS)
    assert summary["source_review_gaps"] == summary["total"] - len(SOURCE_REVIEWED_TOOLS)


def test_split_adapter_registry_includes_migrated_tools():
    from hacking_mcp.registry import ALL_CATEGORIES
    from hacking_mcp.mcp_tools.adapters import (
        PARAMETER_PROVIDERS,
        has_split_adapter,
    )

    registry_tools = {
        tool.name
        for tools in ALL_CATEGORIES.values()
        for tool in tools
    }
    assert registry_tools.issubset(PARAMETER_PROVIDERS)
    assert all(has_split_adapter(tool_name) for tool_name in registry_tools)


def test_adapter_research_distinguishes_named_overrides(registry, safety):
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["nmap"].source_status == "source-reviewed"
    assert records["nmap"].named_override is False
    assert records["nmap"].source_reviewed is True
    assert records["nmap"].unverified_parameters == ()
    assert records["nmap"].gap == ""
    assert "dedicated split adapter module exists" in records["nmap"].evidence
    assert any("nmap.org" in item for item in records["nmap"].evidence)

    assert records["portscan"].source_status == "source-reviewed"
    assert records["portscan"].unverified_parameters == ()
    assert any("nmap.org" in item for item in records["portscan"].evidence)

    assert records["host2ip"].source_status == "source-reviewed"
    assert records["host2ip"].unverified_parameters == ()
    assert any("socket.gethostbyname" in item for item in records["host2ip"].evidence)

    assert records["isitdown"].source_status == "source-reviewed"
    assert records["isitdown"].unverified_parameters == ()
    assert any("urllib.request.urlopen" in item for item in records["isitdown"].evidence)

    assert records["ffuf"].source_status == "source-reviewed"
    assert records["ffuf"].unverified_parameters == ()
    assert records["ffuf"].gap == ""

    assert records["httpx"].source_status == "source-reviewed"
    assert records["httpx"].unverified_parameters == ()
    assert any("projectdiscovery.io" in item for item in records["httpx"].evidence)

    assert records["binwalk"].source_status == "source-reviewed"
    assert records["binwalk"].unverified_parameters == ()
    assert any("ReFirmLabs/binwalk" in item for item in records["binwalk"].evidence)

    assert records["volatility3"].source_status == "source-reviewed"
    assert records["volatility3"].unverified_parameters == ()
    assert any("volatilityfoundation/volatility3" in item for item in records["volatility3"].evidence)

    assert records["pspy"].source_status == "source-reviewed"
    assert records["pspy"].unverified_parameters == ()
    assert any("DominicBreuker/pspy" in item for item in records["pspy"].evidence)

    assert records["haiti"].source_status == "source-reviewed"
    assert records["haiti"].unverified_parameters == ()
    assert any("noraj/haiti" in item for item in records["haiti"].evidence)

    assert records["steghide"].source_status == "source-reviewed"
    assert records["steghide"].unverified_parameters == ()
    assert any("steghide" in item for item in records["steghide"].evidence)

    assert records["stegcracker"].source_status == "source-reviewed"
    assert records["stegcracker"].unverified_parameters == ()
    assert any("Paradoxis/StegCracker" in item for item in records["stegcracker"].evidence)

    assert records["stegocracker"].source_status == "source-reviewed"
    assert records["stegocracker"].unverified_parameters == ()
    assert any("W1LDN16H7/StegoCracker" in item for item in records["stegocracker"].evidence)

    assert records["subfinder"].source_status == "source-reviewed"
    assert records["subfinder"].unverified_parameters == ()
    assert any("subfinder/usage" in item for item in records["subfinder"].evidence)

    assert records["theHarvester"].source_status == "source-reviewed"
    assert records["theHarvester"].unverified_parameters == ()
    assert any("laramies/theHarvester" in item for item in records["theHarvester"].evidence)

    assert records["sherlock"].source_status == "source-reviewed"
    assert records["sherlock"].unverified_parameters == ()
    assert any("sherlock-project/sherlock" in item for item in records["sherlock"].evidence)

    assert records["amass"].source_status == "source-reviewed"
    assert records["amass"].unverified_parameters == ()
    assert any("owasp-amass/amass" in item for item in records["amass"].evidence)

    assert records["masscan"].source_status == "source-reviewed"
    assert records["masscan"].unverified_parameters == ()
    assert any("robertdavidgraham/masscan" in item for item in records["masscan"].evidence)

    assert records["rustscan"].source_status == "source-reviewed"
    assert records["rustscan"].unverified_parameters == ()
    assert any("RustScan/RustScan" in item for item in records["rustscan"].evidence)

    assert records["rang3r"].source_status == "source-reviewed"
    assert records["rang3r"].unverified_parameters == ()
    assert any("floriankunushevci/rang3r" in item for item in records["rang3r"].evidence)

    assert records["striker"].source_status == "source-reviewed"
    assert records["striker"].unverified_parameters == ()
    assert any("s0md3v/Striker" in item for item in records["striker"].evidence)

    assert records["recondog"].source_status == "source-reviewed"
    assert records["recondog"].unverified_parameters == ()
    assert any("s0md3v/ReconDog" in item for item in records["recondog"].evidence)

    assert records["katana"].source_status == "source-reviewed"
    assert records["katana"].unverified_parameters == ()
    assert any("katana/usage" in item for item in records["katana"].evidence)

    assert records["arjun"].source_status == "source-reviewed"
    assert records["arjun"].unverified_parameters == ()
    assert any("Arjun/wiki/Usage" in item for item in records["arjun"].evidence)

    assert records["gobuster"].source_status == "source-reviewed"
    assert records["gobuster"].unverified_parameters == ()
    assert any("OJ/gobuster" in item for item in records["gobuster"].evidence)

    assert records["feroxbuster"].source_status == "source-reviewed"
    assert records["feroxbuster"].unverified_parameters == ()
    assert any("feroxbuster" in item for item in records["feroxbuster"].evidence)

    assert records["dirsearch"].source_status == "source-reviewed"
    assert records["dirsearch"].unverified_parameters == ()
    assert any("maurosoria/dirsearch" in item for item in records["dirsearch"].evidence)

    assert records["dirb"].source_status == "source-reviewed"
    assert records["dirb"].unverified_parameters == ()
    assert any("manpages.debian.org" in item for item in records["dirb"].evidence)

    assert records["takeover"].source_status == "source-reviewed"
    assert records["takeover"].unverified_parameters == ()
    assert any("edoardottt/takeover" in item for item in records["takeover"].evidence)

    assert records["skipfish"].source_status == "source-reviewed"
    assert records["skipfish"].unverified_parameters == ()
    assert any("skipfish" in item for item in records["skipfish"].evidence)

    assert records["caido"].source_status == "source-reviewed"
    assert records["caido"].unverified_parameters == ()
    assert any("caido" in item.lower() for item in records["caido"].evidence)

    assert records["mitmproxy"].source_status == "source-reviewed"
    assert records["mitmproxy"].unverified_parameters == ()
    assert any("mitmproxy" in item.lower() for item in records["mitmproxy"].evidence)

    assert records["nikto"].source_status == "source-reviewed"
    assert records["nikto"].unverified_parameters == ()
    assert any("sullo/nikto" in item for item in records["nikto"].evidence)

    assert records["owasp-zap"].source_status == "source-reviewed"
    assert records["owasp-zap"].unverified_parameters == ()
    assert any("zaproxy.org/docs/desktop/cmdline" in item for item in records["owasp-zap"].evidence)

    assert records["testssl"].source_status == "source-reviewed"
    assert records["testssl"].unverified_parameters == ()
    assert any("drwetter/testssl.sh" in item for item in records["testssl"].evidence)

    assert records["dalfox"].source_status == "source-reviewed"
    assert records["dalfox"].unverified_parameters == ()
    assert any("dalfox.hahwul.com" in item for item in records["dalfox"].evidence)

    assert records["xsstrike"].source_status == "source-reviewed"
    assert records["xsstrike"].unverified_parameters == ()
    assert any("UltimateHackers/XSStrike" in item for item in records["xsstrike"].evidence)

    assert records["xspear"].source_status == "source-reviewed"
    assert records["xspear"].unverified_parameters == ()
    assert any("hahwul/XSpear" in item for item in records["xspear"].evidence)

    assert records["xsscon"].source_status == "source-reviewed"
    assert records["xsscon"].unverified_parameters == ()
    assert any("menkrep1337/XSSCon" in item for item in records["xsscon"].evidence)

    assert records["xanxss"].source_status == "source-reviewed"
    assert records["xanxss"].unverified_parameters == ()
    assert any("Ekultek/XanXSS" in item for item in records["xanxss"].evidence)

    assert records["dsss"].source_status == "source-reviewed"
    assert records["dsss"].unverified_parameters == ()
    assert any("stamparm/DSSS" in item for item in records["dsss"].evidence)

    assert records["sqlscan"].source_status == "source-reviewed"
    assert records["sqlscan"].unverified_parameters == ()
    assert any("Cvar1984/sqlscan" in item for item in records["sqlscan"].evidence)

    assert records["wafw00f"].source_status == "source-reviewed"
    assert records["wafw00f"].unverified_parameters == ()
    assert any("EnableSecurity/wafw00f" in item for item in records["wafw00f"].evidence)

    assert records["gitleaks"].source_status == "source-reviewed"
    assert records["gitleaks"].unverified_parameters == ()
    assert any("gitleaks/gitleaks" in item for item in records["gitleaks"].evidence)

    assert records["trufflehog"].source_status == "source-reviewed"
    assert records["trufflehog"].unverified_parameters == ()
    assert any("trufflesecurity/trufflehog" in item for item in records["trufflehog"].evidence)

    assert records["whatweb"].source_status == "source-reviewed"
    assert records["whatweb"].unverified_parameters == ()
    assert any("urbanadventurer/WhatWeb" in item for item in records["whatweb"].evidence)

    assert records["hatcloud"].source_status == "source-reviewed"
    assert records["hatcloud"].unverified_parameters == ()
    assert any("HatBashBR/HatCloud" in item for item in records["hatcloud"].evidence)

    assert records["gospider"].source_status == "source-reviewed"
    assert records["gospider"].unverified_parameters == ()
    assert any("jaeles-project/gospider" in item for item in records["gospider"].evidence)

    assert records["frida"].source_status == "source-reviewed"
    assert records["frida"].unverified_parameters == ()
    assert any("frida/frida-tools" in item for item in records["frida"].evidence)

    assert records["objection"].source_status == "source-reviewed"
    assert records["objection"].unverified_parameters == ()
    assert any("sensepost/objection" in item for item in records["objection"].evidence)

    assert records["radare2"].source_status == "source-reviewed"
    assert records["radare2"].unverified_parameters == ()
    assert any("radareorg/radare2" in item for item in records["radare2"].evidence)

    assert records["ghidra"].source_status == "source-reviewed"
    assert records["ghidra"].unverified_parameters == ()
    assert any("NationalSecurityAgency/ghidra" in item for item in records["ghidra"].evidence)

    assert records["apk2gold"].source_status == "source-reviewed"
    assert records["apk2gold"].unverified_parameters == ()
    assert any("lxdvs/apk2gold" in item for item in records["apk2gold"].evidence)

    assert records["androguard"].source_status == "source-reviewed"
    assert records["androguard"].unverified_parameters == ()
    assert any("androguard/androguard" in item for item in records["androguard"].evidence)

    assert records["anonsurf"].source_status == "source-reviewed"
    assert records["anonsurf"].unverified_parameters == ()
    assert any("kali-anonsurf" in item for item in records["anonsurf"].evidence)

    assert records["multitor"].source_status == "source-reviewed"
    assert records["multitor"].unverified_parameters == ()
    assert any("trimstray/multitor" in item for item in records["multitor"].evidence)

    assert records["cupp"].source_status == "source-reviewed"
    assert records["cupp"].unverified_parameters == ()
    assert any("Mebus/cupp" in item for item in records["cupp"].evidence)

    assert records["wlcreator"].source_status == "source-reviewed"
    assert records["wlcreator"].unverified_parameters == ()
    assert any("Z4nzu/wlcreator" in item for item in records["wlcreator"].evidence)

    assert records["dracnmap"].source_status == "source-reviewed"
    assert records["dracnmap"].unverified_parameters == ()
    assert any("Screetsec/Dracnmap" in item for item in records["dracnmap"].evidence)


