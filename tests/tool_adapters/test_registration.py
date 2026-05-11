"""Tests for per-tool MCP adapter generation."""

import pytest

from hacking_mcp.mcp_tools.tool_adapters import (
    MCP_TOOL_PREFIX,
    adapter_parameter_names,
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

@pytest.mark.asyncio
async def test_register_adds_every_tool_name(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock()

    specs = register(mcp, orchestrator, registry, safety)
    tool_names = {tool.name for tool in await mcp.list_tools()}
    adapter_names = {spec.mcp_name for spec in specs}

    assert "security_tool_nmap" in tool_names
    assert "security_tool_sqlmap" in tool_names
    assert "security_tool_vegil" not in tool_names
    assert {spec.mcp_name for spec in specs if spec.registered} == tool_names
    assert adapter_names.issuperset(tool_names)


@pytest.mark.asyncio
async def test_uninstalled_tools_are_not_registered_as_toolcalls(raw_registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock()

    specs = register(mcp, orchestrator, raw_registry, safety)
    tool_names = {tool.name for tool in await mcp.list_tools()}

    assert specs
    assert "security_tool_nmap" not in tool_names
    assert any(
        spec.tool_name == "nmap"
        and spec.exposed is True
        and spec.registered is False
        and spec.registration_state in {"not-installed", "unsupported"}
        for spec in specs
    )


@pytest.mark.asyncio
async def test_installed_state_tools_are_registered_as_toolcalls(raw_registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock
    from hacking_mcp.models import ToolAvailability

    raw_registry._availability["nmap"] = ToolAvailability(
        tool_name="nmap",
        available=True,
        path="tracked:apt",
        platform_supported=True,
    )
    mcp = FastMCP(name="adapter-test")
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock()

    specs = register(mcp, orchestrator, raw_registry, safety)
    tool_names = {tool.name for tool in await mcp.list_tools()}
    nmap = next(spec for spec in specs if spec.tool_name == "nmap")

    assert nmap.registered is True
    assert nmap.registration_state == "registered"
    assert "security_tool_nmap" in tool_names


@pytest.mark.asyncio
async def test_register_skips_lazy_wsl_resolution_by_default(safety, monkeypatch):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock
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
        lambda: pytest.fail("Server startup registration should not scan WSL"),
    )
    mcp = FastMCP(name="adapter-test")
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock()

    specs = register(mcp, orchestrator, registry, safety)
    tool_names = {tool.name for tool in await mcp.list_tools()}
    host2ip = next(spec for spec in specs if spec.tool_name == "host2ip")

    assert host2ip.available is False
    assert host2ip.registration_state == "not-installed"
    assert host2ip.registered is False
    assert host2ip.mcp_name not in tool_names
    assert registry._wsl_scanned is False


@pytest.mark.asyncio
async def test_adapter_schema_includes_tool_specific_parameters(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock()

    register(mcp, orchestrator, registry, safety)
    tools = {tool.name: tool for tool in await mcp.list_tools()}
    specs = {spec.tool_name: spec for spec in build_adapter_specs(registry, safety)}
    for spec in specs.values():
        if spec.mcp_name in tools:
            continue
        tools[spec.mcp_name] = SimpleNamespace(
            inputSchema={
                "properties": {
                    name: {}
                    for name in adapter_parameter_names(
                        registry.get_tool(spec.tool_name),
                        spec,
                    )
                }
            }
        )

    def schema_properties(tool_name: str) -> set[str]:
        spec = specs[tool_name]
        registered_tool = tools.get(spec.mcp_name)
        if registered_tool is not None:
            return set(registered_tool.inputSchema["properties"])
        return set(adapter_parameter_names(registry.get_tool(tool_name), spec))

    nmap_schema = tools["security_tool_nmap"].inputSchema["properties"]
    assert {
        "target", "ports", "scan_type", "service_version", "timing", "scripts",
        "script_args", "exclude_hosts",
    }.issubset(nmap_schema)

    sqlmap_schema = tools["security_tool_sqlmap"].inputSchema["properties"]
    assert {
        "target", "data", "dbms", "risk", "level", "enumerate_databases",
        "cookie", "tamper", "technique", "random_agent",
    }.issubset(sqlmap_schema)

    httpx_schema = tools["security_tool_httpx"].inputSchema["properties"]
    assert {"status_code", "title", "tech_detect", "content_length"}.issubset(
        httpx_schema
    )

    subfinder_schema = tools["security_tool_subfinder"].inputSchema["properties"]
    assert {
        "input_file", "sources", "exclude_sources", "all_sources", "recursive",
        "resolver_file", "rate_limit", "output_file", "json_output", "silent",
    }.issubset(subfinder_schema)

    amass_schema = tools["security_tool_amass"].inputSchema["properties"]
    assert {
        "config_file", "output_dir", "active", "passive", "brute",
        "domain_file", "exclude_sources", "include_sources", "resolver_file",
        "dns_qps", "trusted_resolver_file", "wordlist", "wordlist_masks",
    }.issubset(amass_schema)

    nuclei_schema = tools["security_tool_nuclei"].inputSchema["properties"]
    assert {
        "version",
        "help",
        "workflows",
        "exclude_templates",
        "headless",
        "interactsh",
        "allow_update_check",
    }.issubset(nuclei_schema)

    harvester_schema = tools["security_tool_theharvester"].inputSchema["properties"]
    assert {
        "sources", "limit", "start", "proxies", "shodan", "screenshot",
        "dns_server", "takeover", "dns_resolve", "dns_lookup", "dns_brute",
        "filename", "wordlist", "api_scan", "quiet",
    }.issubset(harvester_schema)

    sherlock_schema = tools["security_tool_sherlock"].inputSchema["properties"]
    assert {
        "verbose", "folder_output", "output_file", "csv_output", "xlsx_output",
        "sites", "site_list", "proxy", "dump_response", "json_file", "timeout",
        "print_all", "print_found", "no_color", "browse", "local", "nsfw",
        "txt_output", "ignore_exclusions",
    }.issubset(sherlock_schema)

    trufflehog_schema = tools["security_tool_trufflehog"].inputSchema["properties"]
    assert {
        "json_output", "github_actions", "concurrency", "no_verification",
        "results", "filter_entropy", "config_path", "fail", "log_level",
    }.issubset(trufflehog_schema)

    gitleaks_schema = tools["security_tool_gitleaks"].inputSchema["properties"]
    assert {
        "redact", "log_opts", "config_path", "baseline_path", "ignore_path",
        "report_format", "report_path", "log_level", "no_banner", "no_color",
    }.issubset(gitleaks_schema)

    whatweb_schema = tools["security_tool_whatweb"].inputSchema["properties"]
    assert {
        "input_file", "url_prefix", "url_suffix", "url_pattern", "aggression",
        "user_agent", "header", "follow_redirect", "max_redirects",
        "basic_auth", "cookie", "cookiejar", "no_cookies", "proxy",
        "proxy_user", "list_plugins", "info_plugins", "info_plugin_search",
        "search_plugins", "plugins", "grep", "custom_plugin", "dorks",
        "verbose", "color", "quiet", "no_errors", "log_brief", "log_json",
        "max_threads", "open_timeout", "read_timeout", "wait", "output_sync",
        "output_buffer_size", "short_help", "debug", "version",
    }.issubset(whatweb_schema)

    prowler_schema = tools["security_tool_prowler"].inputSchema["properties"]
    assert {
        "profile", "region", "services", "severity", "checks",
        "excluded_checks", "excluded_services", "output_formats",
        "output_directory", "output_filename", "list_checks", "list_services",
        "no_banner", "no_color", "verbose", "log_level",
    }.issubset(prowler_schema)

    scoutsuite_schema = tools["security_tool_scoutsuite"].inputSchema["properties"]
    assert {
        "profile", "regions", "excluded_regions", "services",
        "skipped_services", "list_services", "result_format", "report_dir",
        "report_name", "timestamp", "fetch_local", "update", "ruleset",
        "exceptions", "force_write", "debug", "quiet", "no_browser",
        "max_workers", "max_rate",
    }.issubset(scoutsuite_schema)

    pacu_schema = tools["security_tool_pacu"].inputSchema["properties"]
    assert {
        "session", "activate_session", "new_session", "set_keys",
        "import_keys", "module_name", "data", "module_args", "list_modules",
        "pacu_help", "module_info", "execute_module", "set_regions", "whoami",
        "version", "quiet",
    }.issubset(pacu_schema)

    trivy_schema = tools["security_tool_trivy"].inputSchema["properties"]
    assert {
        "command", "severity", "output_format", "output_file", "template",
        "ignorefile", "exit_code", "ignore_unfixed", "scanners", "skip_dirs",
        "skip_files", "offline_scan", "parallel", "timeout", "config",
        "cache_dir", "quiet", "debug", "insecure",
    }.issubset(trivy_schema)

    netexec_schema = tools["security_tool_netexec"].inputSchema["properties"]
    assert {
        "username", "password", "hashes", "domain", "local_auth", "kerberos",
        "use_kcache", "aes_key", "kdc_host", "cred_id", "ignore_pw_decoding",
        "no_bruteforce", "continue_on_success", "gfail_limit", "ufail_limit",
        "fail_limit", "threads", "timeout", "jitter", "no_progress",
        "log_file", "verbose", "debug", "force_ipv6", "dns_server",
        "dns_tcp", "dns_timeout", "module", "module_options", "list_modules",
        "show_module_options", "port", "share", "smb_server_port",
        "no_smbv1", "no_admin_check", "gen_relay_list", "smb_timeout",
        "shares", "users", "groups", "pass_pol", "rid_brute", "exec_method",
        "execute_cmd", "execute_ps",
    }.issubset(netexec_schema)

    certipy_schema = tools["security_tool_certipy"].inputSchema["properties"]
    assert {
        "password", "hashes", "kerberos", "aes_key", "no_pass", "dc_ip",
        "dc_host", "target_ip", "target_host", "nameserver", "dns_tcp",
        "timeout", "ldap_scheme", "ldap_port", "no_ldap_channel_binding",
        "no_ldap_signing", "ldap_simple_auth", "ldap_user_dn", "text",
        "stdout", "json_output", "csv", "output_prefix", "enabled",
        "dc_only", "vulnerable", "oids", "hide_admins", "sid", "dn",
    }.issubset(certipy_schema)

    volatility_schema = tools["security_tool_volatility3"].inputSchema["properties"]
    assert {
        "config_file", "parallelism", "extend", "plugin_dirs", "symbol_dirs",
        "symbol_dir", "verbosity", "log_file", "output_dir", "quiet",
        "renderer", "write_config", "save_config", "clear_cache", "cache_path",
        "offline", "remote_isf_url", "filters", "hide_columns",
        "single_location", "stackers", "single_swap_locations", "plugin",
    }.issubset(volatility_schema)

    binwalk_schema = tools["security_tool_binwalk"].inputSchema["properties"]
    assert {
        "list_signatures", "stdin", "quiet", "verbose", "extract", "carve",
        "matryoshka", "search_all", "entropy", "png_output", "log_file",
        "threads", "exclude", "include", "output_dir",
    }.issubset(binwalk_schema)

    pspy_schema = tools["security_tool_pspy"].inputSchema["properties"]
    assert {
        "procevents", "fsevents", "recursive_dirs", "dirs", "interval",
        "color", "debug", "ppid", "truncate",
    }.issubset(pspy_schema)

    haiti_schema = tools["security_tool_haiti"].inputSchema["properties"]
    assert {
        "no_color", "extended", "short", "hashcat_only", "john_only",
        "ascii_art", "debug",
    }.issubset(haiti_schema)

    steghide_schema = tools["security_tool_steghide"].inputSchema["properties"]
    assert {
        "command", "extract", "embed_file", "cover_file", "stego_file",
        "extract_file", "output_file", "encryption", "compression_level",
        "no_compress", "no_checksum", "no_embed_name", "passphrase", "verbose",
        "quiet", "force",
    }.issubset(steghide_schema)

    stegcracker_schema = tools["security_tool_stegcracker"].inputSchema["properties"]
    assert {
        "wordlist", "output_file", "threads", "chunk_size", "quiet",
        "version", "verbose",
    }.issubset(stegcracker_schema)

    whitespace_schema = tools["security_tool_whitespace"].inputSchema["properties"]
    assert {
        "compress", "quiet", "space_report", "password", "line_length",
        "message_file", "message", "input_file", "output_file", "version",
        "help",
    }.issubset(whitespace_schema)

    hashcat_schema = tools["security_tool_hashcat"].inputSchema["properties"]
    assert {
        "hash_type", "attack_mode", "wordlist", "wordlist2", "mask",
        "rules", "rule_left", "rule_right", "generate_rules", "session",
        "restore", "restore_disable", "restore_file_path", "output_file",
        "outfile_format", "outfile_json", "outfile_autohex_disable",
        "separator", "show", "left", "username", "remove", "remove_timer",
        "potfile_disable", "potfile_path", "increment", "increment_inverse",
        "increment_min", "increment_max", "custom_charset1",
        "custom_charset2", "custom_charset3", "custom_charset4",
        "hex_charset", "hex_salt", "hex_wordlist", "workload_profile",
        "optimized_kernel", "backend_devices", "opencl_device_types",
        "backend_info", "status", "status_json", "status_timer", "runtime",
        "skip", "limit", "benchmark", "benchmark_all", "benchmark_min",
        "benchmark_max", "hash_info", "example_hashes", "identify",
        "stdout_candidates", "quiet", "force", "version", "help",
    }.issubset(hashcat_schema)

    john_schema = tools["security_tool_john"].inputSchema["properties"]
    assert {
        "single", "single_rules", "single_seed", "single_wordlist",
        "wordlist", "wordlist_default", "stdin", "pipe", "rules",
        "rules_default", "rules_stack", "rules_skip_nop", "incremental",
        "incremental_default", "mask", "custom_charset1",
        "custom_charset2", "custom_charset3", "custom_charset4", "markov",
        "external", "stdout_candidates", "stdout_length", "restore",
        "restore_session", "session", "status", "status_session", "show",
        "show_mode", "make_charset", "test", "test_time", "stress_test",
        "no_mask", "skip_self_tests", "users", "groups", "shells", "salts",
        "costs", "format", "subformat", "pot", "list_option", "config",
        "field_separator_char", "min_length", "max_length", "length",
        "max_run_time", "max_candidates", "progress_every", "fork", "node",
        "devices", "lws", "gws", "verbosity", "no_log", "log_stderr",
        "crack_status", "keep_guessing", "reject_printable", "force_tty",
        "help",
    }.issubset(john_schema)

    mobsf_schema = tools["security_tool_mobsf"].inputSchema["properties"]
    assert {"bind_host", "bind_port"}.issubset(mobsf_schema)

    frida_schema = tools["security_tool_frida"].inputSchema["properties"]
    assert {
        "device_id", "usb", "remote", "host", "certificate", "origin",
        "token", "keepalive_interval", "device_option", "p2p",
        "stun_server", "relay", "spawn_file", "attach_frontmost",
        "attach_name", "attach_identifier", "attach_pid", "await_spawn",
        "stdio", "aux", "realm", "runtime", "debug", "squelch_crash",
        "options_file", "load_script", "parameters_json", "cmodule",
        "toolchain", "codeshare", "eval_code", "quiet", "timeout", "pause",
        "output_file", "eternalize", "exit_on_error", "kill_on_exit",
        "auto_perform", "auto_reload", "no_auto_reload", "version",
    }.issubset(frida_schema)

    objection_schema = tools["security_tool_objection"].inputSchema["properties"]
    assert {
        "command", "network", "local", "host", "port", "api_host",
        "api_port", "name", "serial", "debug", "spawn", "no_pause",
        "foremost", "debugger", "uid", "plugin_folder", "quiet",
        "startup_command", "file_commands", "startup_script", "enable_api",
        "hook_debug", "runtime_command", "source", "architecture",
        "gadget_version", "codesign_signature", "provision_file",
        "binary_name", "skip_cleanup", "pause", "unzip_unicode",
        "enable_debug", "network_security_config", "skip_resources",
        "skip_signing", "target_class", "use_aapt2", "gadget_config",
        "script_source", "ignore_nativelibs", "manifest", "only_main_classes",
        "fix_concurrency_to", "bundle_id", "sources",
    }.issubset(objection_schema)

    masscan_schema = tools["security_tool_masscan"].inputSchema["properties"]
    assert {
        "ports", "rate", "config_file", "echo", "banners", "source_ip",
        "source_port", "exclude_file", "include_file", "output_xml",
        "output_json", "output_format", "readscan",
    }.issubset(masscan_schema)

    rustscan_schema = tools["security_tool_rustscan"].inputSchema["properties"]
    assert {
        "ports", "port_range", "no_config", "no_banner", "config_path",
        "greppable", "resolver", "batch_size", "timeout", "ulimit",
        "scan_order", "scripts", "exclude_ports", "exclude_addresses", "udp",
    }.issubset(rustscan_schema)

    ffuf_schema = tools["security_tool_ffuf"].inputSchema["properties"]
    assert {"filter_codes", "filter_size", "filter_words", "add_slash"}.issubset(
        ffuf_schema
    )

    gobuster_schema = tools["security_tool_gobuster"].inputSchema["properties"]
    assert {
        "wordlist", "extensions", "headers", "cookies", "show_length",
        "status_codes", "threads", "delay", "user_agent", "timeout",
        "output_file", "quiet", "no_progress", "expanded", "add_slash",
    }.issubset(gobuster_schema)

    feroxbuster_schema = tools["security_tool_feroxbuster"].inputSchema["properties"]
    assert {
        "wordlist", "extensions", "methods", "headers", "cookies", "filter_codes",
        "status_codes", "follow_redirects", "insecure", "no_recursion", "depth",
        "rate_limit", "collect_extensions", "verbosity", "json_output",
    }.issubset(feroxbuster_schema)

    dirsearch_schema = tools["security_tool_dirsearch"].inputSchema["properties"]
    assert {
        "wordlist", "extensions", "include_status", "exclude_status",
        "exclude_sizes", "recursive", "recursion_depth", "method", "headers",
        "follow_redirects", "proxy", "max_rate", "json_report", "no_color",
    }.issubset(dirsearch_schema)

    nikto_schema = tools["security_tool_nikto"].inputSchema["properties"]
    assert {
        "config_file", "display", "dbcheck", "evasion", "output_format", "auth",
        "list_plugins", "mutate", "no_ssl", "output_file", "plugins", "port",
        "ssl", "tuning", "user_agent", "use_proxy", "vhost",
    }.issubset(nikto_schema)

    owasp_zap_schema = tools["security_tool_owasp_zap"].inputSchema["properties"]
    assert {
        "quick_out", "quick_progress", "zapit_url", "config", "config_file",
        "home_dir", "install_dir", "new_session", "session", "low_mem",
        "experimental_db", "no_stdout", "log_level", "silent", "addon_install",
        "addon_install_all", "addon_uninstall", "addon_update", "addon_list",
        "script", "support_info", "sbom_zip",
    }.issubset(owasp_zap_schema)

    testssl_schema = tools["security_tool_testssl"].inputSchema["properties"]
    assert {
        "input_file", "mode", "warnings", "connect_timeout", "openssl_timeout",
        "basic_auth", "req_header", "mtls_file", "starttls", "xmpp_host", "mx",
        "ip", "proxy", "ipv6", "ssl_native", "openssl_path", "bugs",
        "assume_http", "no_dns", "sneaky", "user_agent", "ids_friendly",
        "phone_out", "add_ca", "each_cipher", "cipher_per_proto", "categories",
        "protocols", "server_defaults", "single_cipher", "check_headers",
        "client_simulation", "vulnerabilities", "quiet", "wide", "mapping",
        "show_each", "color", "debug", "log", "json_output", "jsonfile",
        "csv_output", "csvfile", "html_output", "htmlfile", "severity",
    }.issubset(testssl_schema)

    dalfox_schema = tools["security_tool_dalfox"].inputSchema["properties"]
    assert {
        "blind_callback", "config_file", "cookies", "custom_payload", "data",
        "deep_domxss", "follow_redirects", "headers", "ignore_param",
        "ignore_return", "method", "parameter", "proxy", "timeout",
        "user_agent", "waf_evasion", "max_cpu", "workers", "mining_dict",
        "mining_dom", "skip_mining_all", "only_custom_payload",
        "only_discovery", "skip_bav", "skip_discovery", "skip_headless",
        "skip_xss_scanning", "format", "found_action", "grep_file",
        "har_file_path", "no_color", "only_poc", "output_file",
        "output_request", "output_response", "poc_type", "report",
        "report_format", "silence",
    }.issubset(dalfox_schema)

    xsstrike_schema = tools["security_tool_xsstrike"].inputSchema["properties"]
    assert {
        "data", "encode", "fuzzer", "update", "timeout", "use_proxy", "crawl",
        "json_data", "path_injection", "seeds_file", "payload_file", "level",
        "headers", "threads", "delay", "skip", "skip_dom", "blind",
        "console_log_level", "file_log_level", "log_file",
    }.issubset(xsstrike_schema)

    xspear_schema = tools["security_tool_xspear"].inputSchema["properties"]
    assert {
        "data", "test_all_params", "no_xss", "headers", "cookie",
        "custom_payload", "raw_file", "parameter", "blind_callback", "threads",
        "output_format", "config_file", "verbose",
    }.issubset(xspear_schema)

    xsscon_schema = tools["security_tool_xsscon"].inputSchema["properties"]
    assert {
        "depth", "payload_level", "payload", "method", "user_agent",
        "single_url", "proxy", "about", "cookie",
    }.issubset(xsscon_schema)

    xanxss_schema = tools["security_tool_xanxss"].inputSchema["properties"]
    assert {
        "verification_amount", "amount_to_find", "test_time", "payloads",
        "payload_file", "verbose", "proxy", "headers", "throttle", "polyglot",
        "prefix", "suffix",
    }.issubset(xanxss_schema)

    dsss_schema = tools["security_tool_dsss"].inputSchema["properties"]
    assert {"data", "cookie", "user_agent", "referer", "proxy"}.issubset(
        dsss_schema
    )

    sqlscan_schema = tools["security_tool_sqlscan"].inputSchema["properties"]
    assert {"scan"}.issubset(sqlscan_schema)

    wafw00f_schema = tools["security_tool_wafw00f"].inputSchema["properties"]
    assert {
        "verbosity", "find_all", "no_redirect", "test_waf", "output_file",
        "output_format", "input_file", "list_wafs", "proxy", "version",
        "headers_file", "timeout", "no_color",
    }.issubset(wafw00f_schema)

    katana_schema = tools["security_tool_katana"].inputSchema["properties"]
    assert {
        "input_file", "depth", "strategy", "js_crawl", "known_files",
        "automatic_form_fill", "headless", "proxy", "rate_limit", "json_output",
    }.issubset(katana_schema)

    arjun_schema = tools["security_tool_arjun"].inputSchema["properties"]
    assert {
        "input_file", "output_json", "output_burp", "output_text", "method",
        "include_data", "threads", "delay", "timeout", "stable", "rate_limit",
        "wordlist", "chunk_size", "disable_redirects", "passive", "headers",
    }.issubset(arjun_schema)

    evil_winrm_schema = tools["security_tool_evil_winrm"].inputSchema["properties"]
    assert {
        "username", "password", "nt_hash", "port", "ssl", "public_key",
        "private_key", "realm", "ccache", "scripts_path", "spn",
        "executables_path", "url", "user_agent", "version", "no_colors",
        "no_rpath_completion", "log_session",
    }.issubset(evil_winrm_schema)

    commix_schema = tools["security_tool_commix"].inputSchema["properties"]
    assert {"parameter", "method", "delay", "time_sec", "os_cmd", "batch"}.issubset(
        commix_schema
    )

    pacu_schema = tools["security_tool_pacu"].inputSchema["properties"]
    assert {"session", "module_name", "set_regions", "whoami"}.issubset(pacu_schema)

    evilginx_schema = schema_properties("evilginx3")
    assert {"phishlets_dir", "redirectors_dir", "config_dir", "debug"}.issubset(
        evilginx_schema
    )

    msfvenom_schema = schema_properties("msfvenom")
    assert {"shell", "direction", "stager", "method", "batch", "loop"}.issubset(
        msfvenom_schema
    )

    airgeddon_schema = schema_properties("airgeddon")
    assert {"interactive"}.issubset(airgeddon_schema)
    assert not {
        "pmkid", "deauth_count", "capture_file", "target_essid",
    }.intersection(airgeddon_schema)

    anonsurf_schema = tools["security_tool_anonsurf"].inputSchema["properties"]
    assert {"action"}.issubset(anonsurf_schema)

    multitor_schema = tools["security_tool_multitor"].inputSchema["properties"]
    assert {
        "init_instances", "user", "socks_port", "control_port", "proxy",
        "haproxy", "kill", "show_id", "new_id", "debug", "verbose", "help",
    }.issubset(multitor_schema)

    cupp_schema = tools["security_tool_cupp"].inputSchema["properties"]
    assert {
        "interactive", "improve_file", "download_wordlist", "alecto",
        "version", "quiet",
    }.issubset(cupp_schema)

    wlcreator_schema = tools["security_tool_wlcreator"].inputSchema["properties"]
    assert {"length"}.issubset(wlcreator_schema)

    bloodhound_schema = tools["security_tool_bloodhound"].inputSchema["properties"]
    assert {
        "username", "password", "kerberos", "hashes", "no_pass", "aes_key",
        "auth_method", "collection_method", "verbose", "nameserver",
        "dns_tcp", "dns_timeout", "domain_controller", "global_catalog",
        "workers", "exclude_dcs", "disable_pooling", "disable_autogc",
        "zip_output", "computerfile", "cachefile", "ldap_channel_binding",
        "use_ldaps", "output_prefix",
    }.issubset(bloodhound_schema)

    jadx_schema = tools["security_tool_jadx"].inputSchema["properties"]
    assert {
        "output_dir", "output_dir_src", "output_dir_res", "no_resources",
        "no_sources", "threads_count", "single_class", "single_class_output",
        "output_format", "export_gradle", "export_gradle_type",
        "decompilation_mode", "show_bad_code", "no_xml_pretty_print",
        "no_imports", "no_debug_info", "add_debug_lines",
        "no_inline_anonymous", "no_inline_methods", "no_move_inner_classes",
        "no_inline_kotlin_lambda", "no_finally",
        "no_restore_switch_over_string", "no_replace_consts",
        "escape_unicode", "respect_bytecode_access_modifiers",
        "mappings_path", "mappings_mode", "deobf", "deobf_min",
        "deobf_max", "deobf_whitelist", "deobf_cfg_file",
        "deobf_cfg_file_mode", "deobf_res_name_source",
        "use_source_name_as_class_name_alias", "source_name_repeat_limit",
        "use_kotlin_methods_for_var_names",
        "use_headers_for_detect_resource_extensions", "rename_flags",
        "integer_format", "type_update_limit", "fs_case_sensitive", "cfg",
        "raw_cfg", "fallback", "use_dx", "comments_level", "log_level",
        "verbose", "quiet", "disable_plugins", "config", "save_config",
        "print_files", "plugin_options", "version", "help",
    }.issubset(jadx_schema)

    apk2gold_schema = tools["security_tool_apk2gold"].inputSchema["properties"]
    assert {"apk_file"}.issubset(apk2gold_schema)

    androguard_schema = tools["security_tool_androguard"].inputSchema["properties"]
    assert {
        "command", "input_file", "apk_files", "output_file", "output_dir",
        "resource", "package", "locale", "resource_type", "resource_id",
        "list_packages", "list_locales", "list_types", "graph_format",
        "jar", "limit", "decompiler", "hash_algo", "all_hashes", "show",
        "session", "offset", "size", "modules", "enable_ui", "package_name",
        "output_type", "classname", "methodname", "descriptor", "accessflag",
        "no_isolated", "verbose",
    }.issubset(androguard_schema)

    radare2_schema = tools["security_tool_radare2"].inputSchema["properties"]
    assert {
        "arch", "bits", "base_addr", "map_addr", "seek_addr", "command",
        "eval_config", "script", "pre_script", "project", "patch_file",
        "rarun_profile", "rarun_directive", "debug", "debug_backend",
        "analyze", "write", "quiet", "quit_after_commands", "quick_quiet",
        "json", "version", "lib_version", "help", "long_help", "sandbox",
        "no_user_config", "no_scripts_plugins", "no_bin_info",
        "bin_structures_only", "full_file", "force_bin_plugin", "asm_os",
        "raw_names", "no_demangle", "list_io_plugins", "list_core_plugins",
        "no_exec", "no_extr", "no_strings", "load_strings", "connect_mode",
        "zero_sep", "stderr_to_stdout", "no_stderr",
    }.issubset(radare2_schema)

    ghidra_schema = tools["security_tool_ghidra"].inputSchema["properties"]
    assert {
        "project_name", "folder_path", "import_path", "process_path",
        "pre_script", "pre_script_args", "post_script", "post_script_args",
        "script_path", "properties_path", "script_log", "log_file",
        "overwrite", "mirror", "recursive", "recursive_depth", "read_only",
        "delete_project", "no_analysis", "processor", "cspec",
        "analysis_timeout_per_file", "keystore", "connect", "connect_user",
        "password", "commit", "commit_comment", "ok_to_delete", "max_cpu",
        "library_search_paths", "loader", "loader_args",
    }.issubset(ghidra_schema)

    setoolkit_schema = schema_properties("setoolkit")
    assert {"interactive"}.issubset(setoolkit_schema)

    msfvenom_schema = schema_properties("msfvenom")
    assert {"platform", "lhost", "lport", "shell", "direction", "method"}.issubset(
        msfvenom_schema
    )

    wifite_schema = schema_properties("wifite")
    assert {"interface", "bssid", "essid", "channel", "wordlist"}.issubset(
        wifite_schema
    )

    vegil_schema = schema_properties("vegil")
    assert {"action", "backdoor_path", "help"}.issubset(vegil_schema)


@pytest.mark.asyncio
async def test_structured_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_nmap",
        {
            "target": "127.0.0.1",
            "ports": "80,443",
            "service_version": True,
            "timing": 4,
            "options": "--reason",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "nmap"
    assert request.target == "127.0.0.1"
    assert request.options == "-p 80,443 -sV -T4 --reason"


@pytest.mark.asyncio
async def test_tool_specific_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_sqlmap",
        {
            "target": "https://example.test/item?id=1",
            "data": "id=1",
            "risk": 2,
            "level": 3,
            "tamper": "space2comment",
            "technique": "BEUSTQ",
            "random_agent": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "sqlmap"
    assert request.options == (
        "--data id=1 --risk 2 --level 3 --tamper space2comment "
        "--technique BEUSTQ --random-agent"
    )


