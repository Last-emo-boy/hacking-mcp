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

def test_sqlmap_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["sqlmap"].source_status == "source-reviewed"
    assert records["sqlmap"].unverified_parameters == ()
    assert records["sqlmap"].gap == ""
    assert any("sqlmapproject/sqlmap" in item for item in records["sqlmap"].evidence)

    params = adapter_parameter_names(registry.get_tool("sqlmap"), specs["sqlmap"])
    assert "module" not in params
    assert "rhost" not in params
    assert "rport" not in params
    assert "username" not in params
    assert "password" not in params
    assert "payload" not in params
    assert "parameter" in params
    assert "dbms_cred" in params
    assert "os_shell" in params

    preview = adapter_request_preview(
        registry.get_tool("sqlmap"),
        specs["sqlmap"],
        {
            "target": "https://example.test/item?id=1",
            "data": "id=1",
            "method": "POST",
            "cookie": "SID=abc",
            "headers": "X-Test: 1",
            "user_agent": "hacking-mcp",
            "referer": "https://ref.test",
            "auth_type": "Basic",
            "auth_cred": "alice:secret",
            "proxy": "http://127.0.0.1:8080",
            "delay": "0.5",
            "timeout": "15",
            "retries": 2,
            "csrf_token": "csrf",
            "parameter": "id",
            "skip": "token",
            "dbms": "MySQL",
            "dbms_cred": "dbu:dbp",
            "risk": 2,
            "level": 3,
            "tamper": "space2comment",
            "technique": "BEUSTQ",
            "random_agent": True,
            "enumerate_databases": True,
            "tables": True,
            "columns": True,
            "dump": True,
            "os_cmd": "whoami",
            "os_shell": True,
            "threads": 4,
            "forms": True,
            "crawl": 2,
            "flush_session": True,
            "output_dir": "out",
        },
    )
    assert preview["target"] == "https://example.test/item?id=1"
    assert preview["options"] == (
        "--data id=1 --method POST --cookie SID=abc --headers 'X-Test: 1' "
        "--user-agent hacking-mcp --referer https://ref.test "
        "--auth-type Basic --auth-cred alice:secret "
        "--proxy http://127.0.0.1:8080 --delay 0.5 --timeout 15 "
        "--retries 2 --csrf-token csrf -p id --skip token --dbms MySQL "
        "--dbms-cred dbu:dbp --risk 2 --level 3 --tamper space2comment "
        "--technique BEUSTQ --random-agent --dbs --tables --columns --dump "
        "--os-cmd whoami --os-shell --threads 4 --forms --crawl 2 "
        "--flush-session --output-dir out"
    )


def test_nosqlmap_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["nosqlmap"].source_status == "source-reviewed"
    assert records["nosqlmap"].unverified_parameters == ()
    assert records["nosqlmap"].gap == ""
    assert any("codingo/NoSQLMap" in item for item in records["nosqlmap"].evidence)

    params = adapter_parameter_names(registry.get_tool("nosqlmap"), specs["nosqlmap"])
    for removed in (
        "data",
        "dbms",
        "risk",
        "level",
        "enumerate_databases",
        "module",
        "rhost",
        "rport",
        "username",
        "password",
        "payload",
        "parameter",
        "method",
        "delay",
        "os_shell",
        "batch",
    ):
        assert removed not in params

    for verified in (
        "attack",
        "platform",
        "victim",
        "db_port",
        "my_ip",
        "my_port",
        "web_port",
        "uri",
        "http_method",
        "https",
        "verbose",
        "post_data",
        "request_headers",
        "injected_parameter",
        "inject_size",
        "inject_format",
        "params",
        "do_time_attack",
        "save_path",
    ):
        assert verified in params

    preview = adapter_request_preview(
        registry.get_tool("nosqlmap"),
        specs["nosqlmap"],
        {
            "target": "mongo.test",
            "attack": 2,
            "platform": "MongoDB",
            "db_port": 27017,
            "my_ip": "127.0.0.1",
            "my_port": 4444,
            "web_port": 8080,
            "uri": "/acct",
            "http_method": "GET",
            "https": True,
            "verbose": True,
            "post_data": "acctid,test",
            "request_headers": "X-Test,1",
            "injected_parameter": "acctid",
            "inject_size": 4,
            "inject_format": 2,
            "params": "1",
            "do_time_attack": "n",
            "save_path": "nosqlmap.out",
        },
    )
    assert preview["target"] == "mongo.test"
    assert preview["options"] == (
        "--attack 2 --platform MongoDB --victim mongo.test --dbPort 27017 "
        "--myIP 127.0.0.1 --myPort 4444 --webPort 8080 --uri /acct "
        "--httpMethod GET --https ON --verb ON --postData acctid,test "
        "--requestHeaders X-Test,1 --injectedParameter acctid "
        "--injectSize 4 --injectFormat 2 --params 1 --doTimeAttack n "
        "--savePath nosqlmap.out"
    )


def test_blisqy_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("blisqy")

    assert tool.run_command == ""
    assert tool.archived is True
    assert specs["blisqy"].exposed is False
    assert "archived" in specs["blisqy"].blocked_reason
    assert records["blisqy"].source_status == "source-reviewed"
    assert records["blisqy"].unverified_parameters == ()
    assert records["blisqy"].gap == ""
    assert any("JohnTroony/Blisqy" in item for item in records["blisqy"].evidence)

    params = adapter_parameter_names(tool, specs["blisqy"])
    for removed in (
        "batch",
        "data",
        "dbms",
        "delay",
        "enumerate_databases",
        "level",
        "method",
        "module",
        "os_shell",
        "parameter",
        "password",
        "payload",
        "rhost",
        "risk",
        "rport",
        "username",
    ):
        assert removed not in params
    assert "library_usage" in params

    preview = adapter_request_preview(
        tool,
        specs["blisqy"],
        {
            "target": "https://example.test",
            "library_usage": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == "https://example.test"
    assert preview["options"] == ""
    assert preview["executable"] is False
    assert preview["confirm_authorized"] is True


def test_leviathan_source_reviewed_interactive_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("leviathan")

    assert tool.run_command == "cd leviathan && python leviathan.py"
    assert specs["leviathan"].requires_confirmation is True
    assert records["leviathan"].source_status == "source-reviewed"
    assert records["leviathan"].unverified_parameters == ()
    assert records["leviathan"].gap == ""
    assert any("utkusen/leviathan" in item for item in records["leviathan"].evidence)

    params = adapter_parameter_names(tool, specs["leviathan"])
    for removed in (
        "batch",
        "data",
        "dbms",
        "delay",
        "enumerate_databases",
        "extensions",
        "follow_redirects",
        "level",
        "match_codes",
        "method",
        "os_shell",
        "parameter",
        "proxy",
        "recursive",
        "risk",
        "threads",
        "wordlist",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["leviathan"],
        {
            "target": "https://ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is True
    assert preview["confirm_authorized"] is True


def test_routersploit_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("routersploit")

    assert tool.run_command == "cd routersploit && sudo python3 rsf.py"
    assert specs["routersploit"].requires_confirmation is True
    assert records["routersploit"].source_status == "source-reviewed"
    assert records["routersploit"].unverified_parameters == ()
    assert records["routersploit"].gap == ""
    assert any("threat9/routersploit" in item for item in records["routersploit"].evidence)

    params = adapter_parameter_names(tool, specs["routersploit"])
    for removed in (
        "check_only",
        "password",
        "payload",
        "resource_file",
        "rhost",
        "rport",
        "username",
    ):
        assert removed not in params
    for expected in ("module", "set_options", "interactive"):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["routersploit"],
        {
            "target": "192.0.2.10",
            "module": "exploits/routers/example",
            "set_options": "port 80;ssl true",
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "-m exploits/routers/example -s 'target 192.0.2.10' "
        "-s 'port 80' -s 'ssl true'"
    )
    assert preview["confirm_authorized"] is True


def test_websploit_source_reviewed_interactive_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("websploit")

    assert tool.run_command == "sudo websploit"
    assert specs["websploit"].requires_confirmation is True
    assert records["websploit"].source_status == "source-reviewed"
    assert records["websploit"].unverified_parameters == ()
    assert records["websploit"].gap == ""
    assert any("The404Hacking/websploit" in item for item in records["websploit"].evidence)

    params = adapter_parameter_names(tool, specs["websploit"])
    for removed in (
        "check_only",
        "extensions",
        "follow_redirects",
        "match_codes",
        "module",
        "password",
        "payload",
        "proxy",
        "recursive",
        "resource_file",
        "rhost",
        "rport",
        "set_options",
        "threads",
        "username",
        "wordlist",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["websploit"],
        {
            "target": "https://ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is True
    assert preview["confirm_authorized"] is True


def test_pwncat_cs_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("pwncat-cs")

    assert tool.run_command == "pwncat-cs"
    assert specs["pwncat-cs"].requires_confirmation is True
    assert records["pwncat-cs"].source_status == "source-reviewed"
    assert records["pwncat-cs"].unverified_parameters == ()
    assert records["pwncat-cs"].gap == ""
    assert any("calebstewart/pwncat" in item for item in records["pwncat-cs"].evidence)

    params = adapter_parameter_names(tool, specs["pwncat-cs"])
    for removed in (
        "apk_path",
        "cert_file",
        "download",
        "key_file",
        "lhost",
        "listener",
        "lport",
        "output_file",
        "package_name",
        "protocol",
        "session_id",
        "upload",
    ):
        assert removed not in params
    for expected in (
        "listen",
        "port",
        "platform",
        "ssl",
        "ssl_cert",
        "ssl_key",
        "identity_file",
        "list_implants",
        "version",
        "download_plugins",
        "config_file",
        "verbose",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["pwncat-cs"],
        {
            "target": "10.10.10.10",
            "port": 4444,
            "platform": "windows",
            "ssl": True,
            "ssl_cert": "cert.pem",
            "ssl_key": "key.pem",
            "identity_file": "id_rsa",
            "verbose": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == "10.10.10.10"
    assert preview["options"] == (
        "-p 4444 -m windows -S --ssl-cert cert.pem "
        "--ssl-key key.pem -i id_rsa -V"
    )
    assert preview["confirm_authorized"] is True


def test_sliver_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("sliver")

    assert tool.run_command == "sliver"
    assert records["sliver"].source_status == "source-reviewed"
    assert records["sliver"].unverified_parameters == ()
    assert records["sliver"].gap == ""
    assert any("BishopFox/sliver" in item for item in records["sliver"].evidence)

    params = adapter_parameter_names(tool, specs["sliver"])
    for removed in (
        "auth_token",
        "connect_addr",
        "listen_addr",
        "listener",
        "lhost",
        "lport",
        "mode",
        "protocol",
        "session_id",
        "tun_name",
    ):
        assert removed not in params
    for expected in (
        "command",
        "rc_script",
        "enable_wg",
        "config_files",
        "mcp_config",
        "version",
        "help",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["sliver"],
        {
            "target": "ignored-local-host",
            "command": "mcp",
            "enable_wg": True,
            "mcp_config": "root_127.0.0.1.cfg",
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == "--enable-wg mcp --config root_127.0.0.1.cfg"
    assert preview["confirm_authorized"] is True


def test_havoc_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("havoc")

    assert tool.run_command == "cd Havoc && ./havoc"
    assert specs["havoc"].requires_confirmation is True
    assert records["havoc"].source_status == "source-reviewed"
    assert records["havoc"].unverified_parameters == ()
    assert records["havoc"].gap == ""
    assert any("HavocFramework/Havoc" in item for item in records["havoc"].evidence)

    params = adapter_parameter_names(tool, specs["havoc"])
    for removed in (
        "auth_token",
        "connect_addr",
        "listen_addr",
        "listener",
        "lhost",
        "lport",
        "mode",
        "protocol",
        "session_id",
        "tun_name",
    ):
        assert removed not in params
    for expected in (
        "command",
        "profile",
        "default_profile",
        "debug",
        "debug_dev",
        "send_logs",
        "verbose",
        "help",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["havoc"],
        {
            "target": "ignored-local-host",
            "command": "server",
            "profile": "profiles/demo.yaotl",
            "debug": True,
            "debug_dev": True,
            "send_logs": True,
            "verbose": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "server --profile profiles/demo.yaotl --debug --debug-dev "
        "--send-logs --verbose"
    )
    assert preview["confirm_authorized"] is True


def test_mythic_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("mythic")

    assert tool.run_command == "cd Mythic && sudo ./mythic-cli"
    assert specs["mythic"].exposed is False
    assert "classified DANGEROUS" in specs["mythic"].blocked_reason
    assert records["mythic"].source_status == "source-reviewed"
    assert records["mythic"].unverified_parameters == ()
    assert records["mythic"].gap == ""
    assert any("its-a-feature/Mythic" in item for item in records["mythic"].evidence)

    params = adapter_parameter_names(tool, specs["mythic"])
    for removed in (
        "listener",
        "lhost",
        "lport",
        "protocol",
        "session_id",
    ):
        assert removed not in params
    for expected in (
        "command",
        "service_names",
        "keep_volume",
        "verbose",
        "help",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["mythic"],
        {
            "target": "ignored-local-host",
            "command": "start",
            "service_names": "mythic_server,mythic_react",
            "keep_volume": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == "start --keep-volume mythic_server mythic_react"
    assert preview["executable"] is False

    status_preview = adapter_request_preview(
        tool,
        specs["mythic"],
        {"command": "status", "verbose": True},
    )
    assert status_preview["options"] == "status --verbose"


def test_vegil_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("vegil")

    assert tool.run_command == "cd Vegile && sudo bash Vegile"
    assert specs["vegil"].exposed is False
    assert "classified DANGEROUS" in specs["vegil"].blocked_reason
    assert records["vegil"].source_status == "source-reviewed"
    assert records["vegil"].unverified_parameters == ()
    assert records["vegil"].gap == ""
    assert any("Screetsec/Vegile" in item for item in records["vegil"].evidence)

    params = adapter_parameter_names(tool, specs["vegil"])
    for removed in (
        "listener",
        "lhost",
        "lport",
        "protocol",
        "session_id",
    ):
        assert removed not in params
    for expected in ("action", "backdoor_path", "help"):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["vegil"],
        {
            "target": "ignored-local-host",
            "action": "inject",
            "backdoor_path": "rootkit.bin",
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == "--inject rootkit.bin"
    assert preview["executable"] is False

    help_preview = adapter_request_preview(tool, specs["vegil"], {"help": True})
    assert help_preview["options"] == "--help"


def test_chrome_keylogger_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("chrome-keylogger")

    assert tool.run_command == "cd HeraKeylogger && sudo python3 hera.py"
    assert specs["chrome-keylogger"].exposed is False
    assert "classified DANGEROUS" in specs["chrome-keylogger"].blocked_reason
    assert records["chrome-keylogger"].source_status == "source-reviewed"
    assert records["chrome-keylogger"].unverified_parameters == ()
    assert records["chrome-keylogger"].gap == ""
    assert any("UndeadSec/HeraKeylogger" in item for item in records["chrome-keylogger"].evidence)

    params = adapter_parameter_names(tool, specs["chrome-keylogger"])
    for removed in (
        "apk_path",
        "listener",
        "lhost",
        "lport",
        "output_file",
        "package_name",
        "protocol",
        "session_id",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["chrome-keylogger"],
        {"target": "ignored-local-host", "interactive": True},
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_evil_winrm_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("evil-winrm")

    assert tool.run_command == "evil-winrm -i {target}"
    assert specs["evil-winrm"].requires_confirmation is True
    assert records["evil-winrm"].source_status == "source-reviewed"
    assert records["evil-winrm"].unverified_parameters == ()
    assert records["evil-winrm"].gap == ""
    assert any("Hackplayers/evil-winrm" in item for item in records["evil-winrm"].evidence)

    params = adapter_parameter_names(tool, specs["evil-winrm"])
    for removed in (
        "cert_file",
        "download",
        "key_file",
        "lhost",
        "listener",
        "lport",
        "protocol",
        "session_id",
        "upload",
    ):
        assert removed not in params
    for expected in (
        "username",
        "password",
        "nt_hash",
        "port",
        "ssl",
        "public_key",
        "private_key",
        "realm",
        "ccache",
        "scripts_path",
        "spn",
        "executables_path",
        "url",
        "user_agent",
        "version",
        "no_colors",
        "no_rpath_completion",
        "log_session",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["evil-winrm"],
        {
            "target": "192.0.2.10",
            "username": "Administrator",
            "password": "Passw0rd!",
            "port": 5986,
            "ssl": True,
            "scripts_path": "/opt/ps1",
            "executables_path": "/opt/exe",
            "user_agent": "Microsoft WinRM Client",
            "no_colors": True,
            "no_rpath_completion": True,
            "log_session": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == "192.0.2.10"
    assert preview["options"] == (
        "-u Administrator -p 'Passw0rd!' -P 5986 -S -s /opt/ps1 "
        "-e /opt/exe -a 'Microsoft WinRM Client' -n -N -l"
    )
    assert preview["confirm_authorized"] is True


def test_chisel_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("chisel")

    assert tool.run_command == "chisel"
    assert specs["chisel"].requires_confirmation is True
    assert records["chisel"].source_status == "source-reviewed"
    assert records["chisel"].unverified_parameters == ()
    assert records["chisel"].gap == ""
    assert any("jpillora/chisel" in item for item in records["chisel"].evidence)

    params = adapter_parameter_names(tool, specs["chisel"])
    for removed in (
        "auth_token",
        "connect_addr",
        "listen_addr",
        "listener",
        "lhost",
        "lport",
        "mode",
        "protocol",
        "session_id",
        "tun_name",
    ):
        assert removed not in params
    for expected in (
        "command",
        "server",
        "remotes",
        "host",
        "port",
        "key_seed",
        "keygen",
        "keyfile",
        "authfile",
        "auth",
        "keepalive",
        "backend",
        "socks5",
        "reverse",
        "tls_key",
        "tls_cert",
        "tls_domain",
        "tls_ca",
        "fingerprint",
        "max_retry_count",
        "max_retry_interval",
        "proxy",
        "header",
        "hostname",
        "sni",
        "tls_skip_verify",
        "pid",
        "verbose",
        "version",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["chisel"],
        {
            "target": "https://chisel.example:443",
            "command": "client",
            "remotes": "R:2222:127.0.0.1:22;socks",
            "fingerprint": "fp123",
            "auth": "user:pass",
            "proxy": "http://proxy.example:8080",
            "header": "X-Test: 1",
            "hostname": "front.example",
            "sni": "tls.example",
            "tls_skip_verify": True,
            "verbose": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "client --fingerprint fp123 --auth user:pass "
        "--proxy http://proxy.example:8080 --header 'X-Test: 1' "
        "--hostname front.example --sni tls.example --tls-skip-verify "
        "https://chisel.example:443 R:2222:127.0.0.1:22 socks -v"
    )
    assert preview["confirm_authorized"] is True


def test_peass_ng_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("peass-ng")

    assert tool.run_command == "./linpeas.sh"
    assert records["peass-ng"].source_status == "source-reviewed"
    assert records["peass-ng"].unverified_parameters == ()
    assert records["peass-ng"].gap == ""
    assert any("peass-ng/PEASS-ng" in item for item in records["peass-ng"].evidence)

    params = adapter_parameter_names(tool, specs["peass-ng"])
    for removed in (
        "api_key",
        "checks",
        "json_output",
        "listener",
        "lhost",
        "lport",
        "output_file",
        "passive",
        "peas_variant",
        "protocol",
        "resolvers",
        "session_id",
        "sources",
    ):
        assert removed not in params
    for expected in (
        "all_checks",
        "extra_enum",
        "regex_checks",
        "stealth",
        "password",
        "debug",
        "auto_network_scan",
        "discover_net",
        "ports",
        "scan_ip",
        "port_forward",
        "firmware_path",
        "selected_checks",
        "wait",
        "force_linpeas",
        "force_macpeas",
        "quiet",
        "no_color",
        "help",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["peass-ng"],
        {
            "target": "ignored-local-host",
            "all_checks": True,
            "regex_checks": True,
            "password": "Passw0rd!",
            "discover_net": "192.168.1.0/24",
            "ports": "22,80,443",
            "selected_checks": "system_information,interesting_files",
            "quiet": True,
            "no_color": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "-a -r -P 'Passw0rd!' -d 192.168.1.0/24 -p 22,80,443 "
        "-o system_information,interesting_files -q -N"
    )


def test_ligolo_ng_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("ligolo-ng")

    assert tool.run_command == "cd ligolo-ng && ./proxy"
    assert records["ligolo-ng"].source_status == "source-reviewed"
    assert records["ligolo-ng"].unverified_parameters == ()
    assert records["ligolo-ng"].gap == ""
    assert any("nicocha30/ligolo-ng" in item for item in records["ligolo-ng"].evidence)

    params = adapter_parameter_names(tool, specs["ligolo-ng"])
    for removed in (
        "auth_token",
        "connect_addr",
        "listener",
        "lhost",
        "lport",
        "mode",
        "protocol",
        "session_id",
        "tun_name",
    ):
        assert removed not in params
    for expected in (
        "listen_addr",
        "autocert",
        "selfcert",
        "cert_file",
        "key_file",
        "allow_domains",
        "selfcert_domain",
        "config_file",
        "daemon",
        "api_listen_addr",
        "cpu_profile",
        "mem_profile",
        "verbose",
        "no_banner",
        "version",
        "help",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["ligolo-ng"],
        {
            "target": "ignored-local-host",
            "listen_addr": "127.0.0.1:11601",
            "selfcert": True,
            "cert_file": "cert.pem",
            "key_file": "key.pem",
            "allow_domains": "lab.example,alt.example",
            "selfcert_domain": "lab.example",
            "config_file": "ligolo.yaml",
            "daemon": True,
            "api_listen_addr": "127.0.0.1:8080",
            "verbose": True,
            "no_banner": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "-v -laddr 127.0.0.1:11601 -selfcert -certfile cert.pem "
        "-keyfile key.pem -allow-domains lab.example,alt.example "
        "-selfcert-domain lab.example -config ligolo.yaml -daemon "
        "-api-laddr 127.0.0.1:8080 -nobanner"
    )
    assert preview["confirm_authorized"] is True


def test_explo_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert registry.get_tool("explo").run_command == "cd explo && explo {target}"
    assert records["explo"].source_status == "source-reviewed"
    assert records["explo"].unverified_parameters == ()
    assert records["explo"].gap == ""
    assert any("telekom-security/explo" in item for item in records["explo"].evidence)

    params = adapter_parameter_names(registry.get_tool("explo"), specs["explo"])
    for removed in (
        "wordlist",
        "threads",
        "extensions",
        "match_codes",
        "recursive",
        "follow_redirects",
        "proxy",
        "data",
        "dbms",
        "risk",
        "level",
        "enumerate_databases",
        "parameter",
        "method",
        "delay",
        "os_shell",
        "batch",
    ):
        assert removed not in params
    assert "extra_files" in params
    assert "verbose" in params

    preview = adapter_request_preview(
        registry.get_tool("explo"),
        specs["explo"],
        {
            "target": "cases/one.yaml",
            "extra_files": "cases/two.yaml,cases/three.yaml",
            "verbose": True,
        },
    )
    assert preview["target"] == "cases/one.yaml"
    assert preview["options"] == "cases/two.yaml cases/three.yaml --verbose"


def test_holehe_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["holehe"].source_status == "source-reviewed"
    assert records["holehe"].unverified_parameters == ()
    assert records["holehe"].gap == ""
    assert any("megadose/holehe" in item for item in records["holehe"].evidence)

    params = adapter_parameter_names(registry.get_tool("holehe"), specs["holehe"])
    for removed in (
        "api_key",
        "json_output",
        "output_file",
        "passive",
        "resolvers",
        "sources",
    ):
        assert removed not in params

    for verified in (
        "only_used",
        "no_color",
        "no_clear",
        "no_password_recovery",
        "csv",
        "timeout",
    ):
        assert verified in params

    preview = adapter_request_preview(
        registry.get_tool("holehe"),
        specs["holehe"],
        {
            "target": "user@example.com",
            "only_used": True,
            "no_color": True,
            "no_clear": True,
            "no_password_recovery": True,
            "csv": True,
            "timeout": 20,
        },
    )
    assert preview["target"] == "user@example.com"
    assert preview["options"] == (
        "--only-used --no-color --no-clear --no-password-recovery --csv --timeout 20"
    )


def test_maigret_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["maigret"].source_status == "source-reviewed"
    assert records["maigret"].unverified_parameters == ()
    assert records["maigret"].gap == ""
    assert any("soxoj/maigret" in item for item in records["maigret"].evidence)

    params = adapter_parameter_names(registry.get_tool("maigret"), specs["maigret"])
    for removed in ("api_key", "json_output", "output_file", "passive", "resolvers", "sources"):
        assert removed not in params

    for verified in (
        "extra_usernames",
        "timeout",
        "retries",
        "max_connections",
        "no_recursion",
        "no_extracting",
        "id_type",
        "permute",
        "db_file",
        "no_autoupdate",
        "force_update",
        "cookies_jar_file",
        "ignore_ids",
        "folder_output",
        "proxy",
        "tor_proxy",
        "i2p_proxy",
        "with_domains",
        "all_sites",
        "top_sites",
        "tags",
        "exclude_tags",
        "sites",
        "use_disabled_sites",
        "parse_url",
        "self_check",
        "stats",
        "print_not_found",
        "print_errors",
        "verbose",
        "info",
        "debug",
        "no_color",
        "no_progressbar",
        "txt",
        "csv",
        "html",
        "pdf",
        "md",
        "graph",
        "json_report",
        "reports_sorting",
    ):
        assert verified in params

    preview = adapter_request_preview(
        registry.get_tool("maigret"),
        specs["maigret"],
        {
            "target": "alice",
            "extra_usernames": "bob,charlie",
            "timeout": 8,
            "retries": 2,
            "max_connections": 20,
            "no_recursion": True,
            "no_extracting": True,
            "id_type": "username",
            "permute": True,
            "db_file": "sites.json",
            "ignore_ids": "ignored1,ignored2",
            "folder_output": "reports",
            "proxy": "socks5://127.0.0.1:1080",
            "all_sites": True,
            "top_sites": 100,
            "tags": "photo",
            "sites": "github,twitter",
            "print_errors": True,
            "verbose": True,
            "no_color": True,
            "csv": True,
            "json_report": "simple",
            "reports_sorting": "data",
        },
    )
    assert preview["target"] == "alice"
    assert preview["options"] == (
        "bob charlie --timeout 8 --retries 2 --max-connections 20 "
        "--no-recursion --no-extracting --id-type username --permute "
        "--db sites.json --ignore-ids ignored1 --ignore-ids ignored2 "
        "--folderoutput reports --proxy socks5://127.0.0.1:1080 "
        "--all-sites --top-sites 100 --tags photo --site github "
        "--site twitter --print-errors --verbose --no-color --csv "
        "--json simple --reports-sorting data"
    )


def test_sublist3r_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["sublist3r"].source_status == "source-reviewed"
    assert records["sublist3r"].unverified_parameters == ()
    assert records["sublist3r"].gap == ""
    assert any("aboul3la/Sublist3r" in item for item in records["sublist3r"].evidence)

    params = adapter_parameter_names(registry.get_tool("sublist3r"), specs["sublist3r"])
    for removed in ("api_key", "json_output", "passive", "resolvers", "sources"):
        assert removed not in params
    for verified in (
        "bruteforce",
        "ports",
        "verbose",
        "threads",
        "engines",
        "output_file",
        "no_color",
    ):
        assert verified in params

    preview = adapter_request_preview(
        registry.get_tool("sublist3r"),
        specs["sublist3r"],
        {
            "target": "example.com",
            "bruteforce": True,
            "ports": "80,443",
            "verbose": True,
            "threads": 20,
            "engines": "google,bing",
            "output_file": "subs.txt",
            "no_color": True,
        },
    )
    assert preview["target"] == "example.com"
    assert preview["options"] == (
        "--bruteforce --ports 80,443 --verbose --threads 20 "
        "--engines google,bing --output subs.txt --no-color"
    )


def test_breacher_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["breacher"].source_status == "source-reviewed"
    assert records["breacher"].unverified_parameters == ()
    assert records["breacher"].gap == ""
    assert any("s0md3v/Breacher" in item for item in records["breacher"].evidence)

    params = adapter_parameter_names(registry.get_tool("breacher"), specs["breacher"])
    for removed in (
        "extensions",
        "follow_redirects",
        "match_codes",
        "proxy",
        "recursive",
        "threads",
        "wordlist",
    ):
        assert removed not in params
    assert "path" in params
    assert "panel_type" in params
    assert "fast" in params

    preview = adapter_request_preview(
        registry.get_tool("breacher"),
        specs["breacher"],
        {
            "target": "https://example.com",
            "path": "/admin",
            "panel_type": "php",
            "fast": True,
        },
    )
    assert preview["target"] == "https://example.com"
    assert preview["options"] == "--path /admin --type php --fast"


def test_secretfinder_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert registry.get_tool("secretfinder").run_command == (
        "cd secretfinder && python3 SecretFinder.py -i {target}"
    )
    assert records["secretfinder"].source_status == "source-reviewed"
    assert records["secretfinder"].unverified_parameters == ()
    assert records["secretfinder"].gap == ""
    assert any("m4ll0k/SecretFinder" in item for item in records["secretfinder"].evidence)

    params = adapter_parameter_names(registry.get_tool("secretfinder"), specs["secretfinder"])
    for removed in (
        "api_key",
        "extensions",
        "follow_redirects",
        "json_output",
        "match_codes",
        "passive",
        "recursive",
        "redact",
        "resolvers",
        "since_commit",
        "sources",
        "threads",
        "wordlist",
    ):
        assert removed not in params
    for verified in (
        "extract",
        "output_file",
        "regex",
        "burp",
        "cookie",
        "ignore",
        "only",
        "headers",
        "proxy",
    ):
        assert verified in params

    preview = adapter_request_preview(
        registry.get_tool("secretfinder"),
        specs["secretfinder"],
        {
            "target": "https://example.com/app.js",
            "extract": True,
            "output_file": "cli",
            "regex": "api",
            "burp": True,
            "cookie": "SID=abc",
            "ignore": "vendor",
            "only": "api",
            "headers": "X-Test:1",
            "proxy": "127.0.0.1:8080",
        },
    )
    assert preview["target"] == "https://example.com/app.js"
    assert preview["options"] == (
        "--extract --output cli --regex api --burp --cookie SID=abc "
        "--ignore vendor --only api --headers X-Test:1 --proxy 127.0.0.1:8080"
    )


def test_infoga_source_reviewed_archived_reference(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("infoga")

    assert tool.run_command == ""
    assert tool.archived is True
    assert "upstream repository returns 404" in tool.archived_reason
    assert specs["infoga"].exposed is False
    assert "archived" in specs["infoga"].blocked_reason
    assert records["infoga"].source_status == "source-reviewed"
    assert records["infoga"].unverified_parameters == ()
    assert records["infoga"].gap == ""
    assert any("m4ll0k/Infoga" in item for item in records["infoga"].evidence)

    params = adapter_parameter_names(tool, specs["infoga"])
    for removed in (
        "api_key",
        "json_output",
        "output_file",
        "passive",
        "resolvers",
        "scan_depth",
        "sources",
        "timeout",
        "user_agent",
    ):
        assert removed not in params
    assert "archived_reference" in params

    preview = adapter_request_preview(
        tool,
        specs["infoga"],
        {"target": "ignored@example.com", "archived_reference": True},
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_shodanfy_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("shodanfy")

    assert tool.project_url == "https://github.com/owlonex/Shodanfy.py"
    assert tool.install_commands == ["git clone https://github.com/owlonex/Shodanfy.py.git"]
    assert tool.run_command == "cd Shodanfy.py && python3 shodanfy.py {target}"
    assert records["shodanfy"].source_status == "source-reviewed"
    assert records["shodanfy"].unverified_parameters == ()
    assert records["shodanfy"].gap == ""
    assert any("owlonex/Shodanfy.py" in item for item in records["shodanfy"].evidence)

    params = adapter_parameter_names(tool, specs["shodanfy"])
    for removed in (
        "api_key",
        "json_output",
        "output_file",
        "passive",
        "resolvers",
        "scan_depth",
        "sources",
        "timeout",
        "user_agent",
    ):
        assert removed not in params
    for expected in (
        "get_ports",
        "get_vuln",
        "get_info",
        "get_more_info",
        "get_banner",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["shodanfy"],
        {
            "target": "203.0.113.10",
            "get_ports": True,
            "get_vuln": True,
            "get_info": True,
            "get_more_info": True,
            "get_banner": True,
        },
    )
    assert preview["target"] == "203.0.113.10"
    assert preview["options"] == (
        "--getports --getvuln --getinfo --getmoreinfo --getbanner"
    )


def test_spiderfoot_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["spiderfoot"].source_status == "source-reviewed"
    assert records["spiderfoot"].unverified_parameters == ()
    assert records["spiderfoot"].gap == ""
    assert any("smicallef/spiderfoot" in item for item in records["spiderfoot"].evidence)

    params = adapter_parameter_names(registry.get_tool("spiderfoot"), specs["spiderfoot"])
    for removed in ("api_key", "json_output", "output_file", "passive", "resolvers", "sources", "timeout", "user_agent"):
        assert removed not in params
    for verified in (
        "debug",
        "listen",
        "modules",
        "list_modules",
        "correlate",
        "event_types",
        "use_case",
        "list_types",
        "output_format",
        "no_headers",
        "strip_newlines",
        "include_source",
        "max_data_length",
        "delimiter",
        "filter",
        "show_event_types",
        "strict_mode",
        "quiet",
        "version",
        "max_threads",
    ):
        assert verified in params

    preview = adapter_request_preview(
        registry.get_tool("spiderfoot"),
        specs["spiderfoot"],
        {
            "target": "example.com",
            "debug": True,
            "modules": "sfp_dnsresolve,sfp_whois",
            "event_types": "DOMAIN_NAME,IP_ADDRESS",
            "use_case": "passive",
            "output_format": "json",
            "no_headers": True,
            "strip_newlines": True,
            "include_source": True,
            "max_data_length": 120,
            "delimiter": ";",
            "filter": True,
            "show_event_types": "DOMAIN_NAME",
            "strict_mode": True,
            "quiet": True,
            "max_threads": 4,
        },
    )
    assert preview["target"] == "example.com"
    assert preview["options"] == (
        "--debug -m sfp_dnsresolve,sfp_whois -t DOMAIN_NAME,IP_ADDRESS "
        "-u passive -o json -H -n -r -S 120 -D ';' -f -F DOMAIN_NAME "
        "-x -q -max-threads 4"
    )


def test_commix_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["commix"].source_status == "source-reviewed"
    assert records["commix"].unverified_parameters == ()
    assert records["commix"].gap == ""
    assert any("commixproject/commix" in item for item in records["commix"].evidence)

    params = adapter_parameter_names(registry.get_tool("commix"), specs["commix"])
    for removed in (
        "wordlist",
        "extensions",
        "match_codes",
        "recursive",
        "follow_redirects",
        "module",
        "rhost",
        "rport",
        "username",
        "password",
        "payload",
        "os_shell",
    ):
        assert removed not in params
    for verified in (
        "batch",
        "data",
        "method",
        "cookie",
        "headers",
        "proxy",
        "timeout",
        "retries",
        "parameter",
        "skip",
        "technique",
        "delay",
        "time_sec",
        "os_cmd",
        "level",
        "skip_waf",
        "disable_coloring",
    ):
        assert verified in params

    preview = adapter_request_preview(
        registry.get_tool("commix"),
        specs["commix"],
        {
            "target": "https://example.test/vuln?x=1",
            "data": "x=1",
            "method": "POST",
            "cookie": "SID=abc",
            "headers": "X-Test: 1",
            "proxy": "http://127.0.0.1:8080",
            "timeout": 10,
            "retries": 2,
            "parameter": "x",
            "skip": "csrf",
            "technique": "f",
            "delay": 1,
            "time_sec": "5.0",
            "os_cmd": "whoami",
            "level": 2,
            "skip_waf": True,
            "disable_coloring": True,
        },
    )
    assert preview["target"] == "https://example.test/vuln?x=1"
    assert preview["options"] == (
        "--batch --method POST --data x=1 --cookie SID=abc "
        "--headers 'X-Test: 1' --proxy http://127.0.0.1:8080 "
        "--timeout 10 --retries 2 -p x --skip csrf --technique f "
        "--delay 1 --time-sec 5.0 --os-cmd whoami --level 2 "
        "--skip-waf --disable-coloring"
    )


def test_stegocracker_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["stegocracker"].source_status == "source-reviewed"
    assert records["stegocracker"].unverified_parameters == ()
    assert records["stegocracker"].gap == ""
    assert any("W1LDN16H7/StegoCracker" in item for item in records["stegocracker"].evidence)

    params = adapter_parameter_names(registry.get_tool("stegocracker"), specs["stegocracker"])
    for removed in ("extract", "output_file", "passphrase", "wordlist"):
        assert removed not in params
    for verified in (
        "input_image",
        "output_image",
        "message",
        "read_from",
        "encode",
        "decode",
        "music_file",
        "output_music",
        "convert",
        "version",
        "update",
    ):
        assert verified in params

    preview = adapter_request_preview(
        registry.get_tool("stegocracker"),
        specs["stegocracker"],
        {
            "target": "cover.png",
            "encode": True,
            "message": "secret",
            "output_image": "out.png",
        },
    )
    assert preview["target"] == "cover.png"
    assert preview["options"] == "--input cover.png --output out.png --message secret --encode"


def test_whitespace_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("whitespace")

    assert tool.run_command == "snow"
    assert tool.project_url == "https://github.com/mattkwan-zz/snow"
    assert records["whitespace"].source_status == "source-reviewed"
    assert records["whitespace"].unverified_parameters == ()
    assert records["whitespace"].gap == ""
    assert any("mattkwan-zz/snow" in item for item in records["whitespace"].evidence)

    params = adapter_parameter_names(tool, specs["whitespace"])
    for removed in ("extract", "passphrase", "wordlist"):
        assert removed not in params
    for expected in (
        "compress",
        "quiet",
        "space_report",
        "password",
        "line_length",
        "message_file",
        "message",
        "input_file",
        "output_file",
        "version",
        "help",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["whitespace"],
        {
            "compress": True,
            "message": "I am lying",
            "password": "hello world",
            "line_length": 72,
            "input_file": "infile.txt",
            "output_file": "outfile.txt",
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "-C -p 'hello world' -l 72 -m 'I am lying' infile.txt outfile.txt"
    )


def test_host2ip_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["host2ip"].source_status == "source-reviewed"
    assert records["host2ip"].unverified_parameters == ()
    assert records["host2ip"].gap == ""
    assert any("socket.gethostbyname" in item for item in records["host2ip"].evidence)

    params = adapter_parameter_names(registry.get_tool("host2ip"), specs["host2ip"])
    for removed in (
        "api_key",
        "default_scripts",
        "json_output",
        "os_detection",
        "ports",
        "rate",
        "resolvers",
        "scan_depth",
        "scan_type",
        "service_version",
        "sources",
        "timeout",
        "timing",
        "top_ports",
        "user_agent",
    ):
        assert removed not in params
    assert "hostname" in params

    preview = adapter_request_preview(
        registry.get_tool("host2ip"),
        specs["host2ip"],
        {
            "hostname": "example.com",
        },
    )
    assert preview["target"] == "example.com"
    assert preview["options"] == ""


def test_portscan_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["portscan"].source_status == "source-reviewed"
    assert records["portscan"].unverified_parameters == ()
    assert records["portscan"].gap == ""
    assert any("nmap.org" in item for item in records["portscan"].evidence)

    params = adapter_parameter_names(registry.get_tool("portscan"), specs["portscan"])
    for removed in (
        "default_scripts",
        "json_output",
        "os_detection",
        "output_file",
        "ports",
        "rate",
        "scan_depth",
        "scan_type",
        "service_version",
        "timeout",
        "timing",
        "top_ports",
        "user_agent",
    ):
        assert removed not in params
    assert "host" in params

    preview = adapter_request_preview(
        registry.get_tool("portscan"),
        specs["portscan"],
        {
            "host": "192.0.2.10",
        },
    )
    assert preview["target"] == "192.0.2.10"
    assert preview["options"] == ""


def test_rang3r_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["rang3r"].source_status == "source-reviewed"
    assert records["rang3r"].unverified_parameters == ()
    assert records["rang3r"].gap == ""
    assert any("floriankunushevci/rang3r" in item for item in records["rang3r"].evidence)

    params = adapter_parameter_names(registry.get_tool("rang3r"), specs["rang3r"])
    for removed in (
        "default_scripts",
        "json_output",
        "os_detection",
        "output_file",
        "ports",
        "rate",
        "scan_depth",
        "scan_type",
        "service_version",
        "timeout",
        "timing",
        "top_ports",
        "user_agent",
    ):
        assert removed not in params
    assert "ip" in params

    preview = adapter_request_preview(
        registry.get_tool("rang3r"),
        specs["rang3r"],
        {
            "ip": "192.0.2.0/24",
        },
    )
    assert preview["target"] == "192.0.2.0/24"
    assert preview["options"] == ""


def test_striker_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["striker"].source_status == "source-reviewed"
    assert records["striker"].unverified_parameters == ()
    assert records["striker"].gap == ""
    assert any("s0md3v/Striker" in item for item in records["striker"].evidence)

    params = adapter_parameter_names(registry.get_tool("striker"), specs["striker"])
    for removed in (
        "json_output",
        "output_file",
        "scan_depth",
        "timeout",
        "user_agent",
    ):
        assert removed not in params
    assert "domain" in params

    preview = adapter_request_preview(
        registry.get_tool("striker"),
        specs["striker"],
        {
            "domain": "example.com",
        },
    )
    assert preview["target"] == "example.com"
    assert preview["options"] == ""


def test_recondog_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["recondog"].source_status == "source-reviewed"
    assert records["recondog"].unverified_parameters == ()
    assert records["recondog"].gap == ""
    assert any("s0md3v/ReconDog" in item for item in records["recondog"].evidence)

    params = adapter_parameter_names(registry.get_tool("recondog"), specs["recondog"])
    for removed in (
        "api_key",
        "json_output",
        "output_file",
        "passive",
        "resolvers",
        "scan_depth",
        "sources",
        "timeout",
        "user_agent",
    ):
        assert removed not in params
    assert "choice" in params

    preview = adapter_request_preview(
        registry.get_tool("recondog"),
        specs["recondog"],
        {
            "target": "example.com",
            "choice": "0",
        },
    )
    assert preview["target"] == "example.com"
    assert preview["options"] == "-c 0"


def test_isitdown_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["isitdown"].source_status == "source-reviewed"
    assert records["isitdown"].unverified_parameters == ()
    assert records["isitdown"].gap == ""
    assert any("urllib.request.urlopen" in item for item in records["isitdown"].evidence)

    params = adapter_parameter_names(registry.get_tool("isitdown"), specs["isitdown"])
    for removed in (
        "extensions",
        "follow_redirects",
        "json_output",
        "match_codes",
        "output_file",
        "proxy",
        "recursive",
        "scan_depth",
        "threads",
        "timeout",
        "user_agent",
        "wordlist",
    ):
        assert removed not in params
    assert "url" in params

    preview = adapter_request_preview(
        registry.get_tool("isitdown"),
        specs["isitdown"],
        {
            "url": "example.com",
        },
    )
    assert preview["target"] == "example.com"
    assert preview["options"] == ""


def test_hatcloud_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["hatcloud"].source_status == "source-reviewed"
    assert records["hatcloud"].unverified_parameters == ()
    assert records["hatcloud"].gap == ""
    assert any("HatBashBR/HatCloud" in item for item in records["hatcloud"].evidence)

    params = adapter_parameter_names(registry.get_tool("hatcloud"), specs["hatcloud"])
    for removed in (
        "extensions",
        "follow_redirects",
        "json_output",
        "match_codes",
        "output_file",
        "proxy",
        "recursive",
        "scan_depth",
        "threads",
        "timeout",
        "user_agent",
        "wordlist",
    ):
        assert removed not in params
    assert "domain" in params

    preview = adapter_request_preview(
        registry.get_tool("hatcloud"),
        specs["hatcloud"],
        {
            "domain": "example.com",
        },
    )
    assert preview["target"] == "example.com"
    assert preview["options"] == ""


def test_gospider_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["gospider"].source_status == "source-reviewed"
    assert records["gospider"].unverified_parameters == ()
    assert records["gospider"].gap == ""
    assert any("jaeles-project/gospider" in item for item in records["gospider"].evidence)

    params = adapter_parameter_names(registry.get_tool("gospider"), specs["gospider"])
    for removed in ("extensions", "follow_redirects", "match_codes", "recursive", "wordlist"):
        assert removed not in params
    for verified in (
        "site",
        "output_dir",
        "proxy",
        "user_agent",
        "cookie",
        "header",
        "burp_request",
        "blacklist",
        "whitelist",
        "whitelist_domain",
        "threads",
        "concurrent",
        "depth",
        "delay",
        "random_delay",
        "timeout",
        "base",
        "js",
        "subs",
        "sitemap",
        "robots",
        "other_source",
        "include_subs",
        "include_other_source",
        "debug",
        "json_output",
        "verbose",
        "length",
        "filter_length",
        "raw",
        "quiet",
        "no_redirect",
        "version",
    ):
        assert verified in params

    preview = adapter_request_preview(
        registry.get_tool("gospider"),
        specs["gospider"],
        {
            "site": "https://example.test",
            "output_dir": "out",
            "concurrent": 10,
            "depth": 2,
            "other_source": True,
            "include_subs": True,
            "cookie": "a=b",
            "header": "Accept: */*",
            "blacklist": ".(jpg|png)",
            "json_output": True,
            "quiet": True,
        },
    )
    assert preview["target"] == "https://example.test"
    assert preview["options"] == (
        "-o out --cookie a=b -H 'Accept: */*' --blacklist '.(jpg|png)' "
        "-c 10 -d 2 -a -w --json -q"
    )


def test_dirb_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["dirb"].source_status == "source-reviewed"
    assert records["dirb"].unverified_parameters == ()
    assert records["dirb"].gap == ""
    assert any("manpages.debian.org" in item for item in records["dirb"].evidence)

    params = adapter_parameter_names(registry.get_tool("dirb"), specs["dirb"])
    for removed in ("follow_redirects", "match_codes", "recursive", "threads"):
        assert removed not in params
    for verified in (
        "wordlist",
        "user_agent",
        "preserve_url_path",
        "cookie",
        "client_cert",
        "fine_tune_404",
        "header",
        "case_insensitive",
        "show_location",
        "ignore_code",
        "output_file",
        "proxy",
        "proxy_auth",
        "no_recursive",
        "interactive_recursion",
        "silent",
        "no_force_slash",
        "auth",
        "show_not_found",
        "ignore_warnings",
        "extensions_file",
        "extensions",
        "delay_ms",
    ):
        assert verified in params

    preview = adapter_request_preview(
        registry.get_tool("dirb"),
        specs["dirb"],
        {
            "target": "https://example.test",
            "wordlist": "words.txt",
            "user_agent": "Agent/1.0",
            "cookie": "a=b",
            "header": "X-Test: 1",
            "ignore_code": 404,
            "output_file": "dirb.txt",
            "proxy": "127.0.0.1:8080",
            "no_recursive": True,
            "silent": True,
            "extensions": "php,txt",
            "delay_ms": 100,
        },
    )
    assert preview["target"] == "https://example.test"
    assert preview["options"] == (
        "words.txt -a Agent/1.0 -c a=b -H 'X-Test: 1' -N 404 "
        "-o dirb.txt -p 127.0.0.1:8080 -r -S -X php,txt -z 100"
    )


def test_takeover_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["takeover"].source_status == "source-reviewed"
    assert records["takeover"].unverified_parameters == ()
    assert records["takeover"].gap == ""
    assert any("edoardottt/takeover" in item for item in records["takeover"].evidence)

    params = adapter_parameter_names(registry.get_tool("takeover"), specs["takeover"])
    for removed in (
        "api_key",
        "json_output",
        "passive",
        "resolvers",
        "scan_depth",
        "sources",
    ):
        assert removed not in params
    for verified in (
        "list_file",
        "proxy",
        "output_file",
        "threads",
        "timeout",
        "user_agent",
        "process_200",
        "verbose",
    ):
        assert verified in params

    preview = adapter_request_preview(
        registry.get_tool("takeover"),
        specs["takeover"],
        {
            "target": "example.com",
            "proxy": "http://127.0.0.1:8080",
            "output_file": "takeover.json",
            "threads": 8,
            "timeout": 20,
            "user_agent": "takeover-bot",
            "process_200": True,
            "verbose": True,
        },
    )
    assert preview["target"] == "example.com"
    assert preview["options"] == (
        "-p http://127.0.0.1:8080 -o takeover.json -t 8 -T 20 "
        "-u takeover-bot -k -v"
    )


def test_skipfish_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["skipfish"].source_status == "source-reviewed"
    assert records["skipfish"].unverified_parameters == ()
    assert records["skipfish"].gap == ""
    assert any("skipfish" in item for item in records["skipfish"].evidence)

    params = adapter_parameter_names(registry.get_tool("skipfish"), specs["skipfish"])
    for removed in ("extensions", "follow_redirects", "json_output", "match_codes", "recursive", "threads", "wordlist"):
        assert removed not in params
    for verified in (
        "output_dir",
        "write_wordlist",
        "read_wordlist",
        "auth",
        "host_ip",
        "cookie",
        "header",
        "browser",
        "no_new_cookies",
        "max_depth",
        "max_children",
        "max_descendants",
        "request_limit",
        "crawl_probability",
        "seed",
        "include_url",
        "exclude_url",
        "skip_param",
        "crawl_domain",
        "trust_domain",
        "skip_5xx",
        "no_forms",
        "no_html_parse",
        "log_mixed_content",
        "log_cache_mismatches",
        "log_external_urls",
        "suppress_duplicates",
        "quiet",
        "verbose",
        "no_autolearn",
        "no_extension_fuzzing",
        "purge_age",
        "form_autofill",
        "max_guesses",
        "signatures",
        "max_connections",
        "host_connections",
        "max_failures",
        "request_timeout",
        "io_timeout",
        "idle_timeout",
        "response_size_limit",
        "drop_binary_responses",
        "max_requests_per_second",
        "stop_after",
        "config_file",
    ):
        assert verified in params

    preview = adapter_request_preview(
        registry.get_tool("skipfish"),
        specs["skipfish"],
        {
            "target": "https://example.test",
            "output_dir": "out",
            "write_wordlist": "words.wl",
            "auth": "user:pass",
            "cookie": "a=b",
            "header": "X-Test: 1",
            "max_depth": 3,
            "max_children": 20,
            "include_url": "/admin",
            "exclude_url": "logout",
            "skip_param": "token",
            "crawl_domain": "example.org",
            "skip_5xx": True,
            "no_forms": True,
            "log_mixed_content": True,
            "suppress_duplicates": True,
            "quiet": True,
            "verbose": True,
            "max_connections": 20,
            "host_connections": 5,
            "request_timeout": 10,
            "max_requests_per_second": 30,
            "config_file": "skipfish.conf",
        },
    )
    assert preview["target"] == "https://example.test"
    assert preview["options"] == (
        "-o out -W words.wl -A user:pass -C a=b -H 'X-Test: 1' "
        "-d 3 -c 20 -I /admin -X logout -K token -D example.org "
        "-Z -O -M -Q -u -v -g 20 -m 5 -t 10 -l 30 --config skipfish.conf"
    )


def test_caido_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["caido"].source_status == "source-reviewed"
    assert records["caido"].unverified_parameters == ()
    assert records["caido"].gap == ""
    assert any("caido" in item.lower() for item in records["caido"].evidence)

    params = adapter_parameter_names(registry.get_tool("caido"), specs["caido"])
    for removed in ("extensions", "follow_redirects", "match_codes", "proxy", "recursive", "threads", "wordlist"):
        assert removed not in params
    assert "help" in params

    preview = adapter_request_preview(
        registry.get_tool("caido"),
        specs["caido"],
        {
            "help": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["confirm_authorized"] is True


def test_mitmproxy_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["mitmproxy"].source_status == "source-reviewed"
    assert records["mitmproxy"].unverified_parameters == ()
    assert records["mitmproxy"].gap == ""
    assert any("mitmproxy" in item.lower() for item in records["mitmproxy"].evidence)

    params = adapter_parameter_names(registry.get_tool("mitmproxy"), specs["mitmproxy"])
    for removed in ("extensions", "follow_redirects", "match_codes", "proxy", "recursive", "threads", "wordlist"):
        assert removed not in params
    assert "version" in params

    preview = adapter_request_preview(
        registry.get_tool("mitmproxy"),
        specs["mitmproxy"],
        {
            "version": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["confirm_authorized"] is True


def test_terminal_multiplexer_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["terminal-multiplexer"].source_status == "source-reviewed"
    assert records["terminal-multiplexer"].unverified_parameters == ()
    assert records["terminal-multiplexer"].gap == ""
    assert any("tilix" in item.lower() for item in records["terminal-multiplexer"].evidence)

    params = adapter_parameter_names(registry.get_tool("terminal-multiplexer"), specs["terminal-multiplexer"])
    for removed in ("command", "layout", "session_name"):
        assert removed not in params
    assert "version" in params

    preview = adapter_request_preview(
        registry.get_tool("terminal-multiplexer"),
        specs["terminal-multiplexer"],
        {
            "version": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["confirm_authorized"] is True


def test_instabrute_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert specs["instabrute"].exposed is False
    assert records["instabrute"].source_status == "source-reviewed"
    assert records["instabrute"].unverified_parameters == ()
    assert records["instabrute"].gap == ""
    assert any("instabrute" in item.lower() for item in records["instabrute"].evidence)

    params = adapter_parameter_names(registry.get_tool("instabrute"), specs["instabrute"])
    assert "timeout" not in params
    for expected in ("user_file", "dictionary", "username", "delay", "proxy"):
        assert expected in params

    preview = adapter_request_preview(
        registry.get_tool("instabrute"),
        specs["instabrute"],
        {
            "username": "alice",
            "dictionary": "passwords.txt",
            "delay": 2,
            "proxy": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == "-d passwords.txt -u alice -t 2 -p"
    assert preview["executable"] is False


def test_allinone_socialmedia_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert specs["allinone-socialmedia"].exposed is True
    assert specs["allinone-socialmedia"].requires_confirmation is True
    assert records["allinone-socialmedia"].source_status == "source-reviewed"
    assert records["allinone-socialmedia"].unverified_parameters == ()
    assert records["allinone-socialmedia"].gap == ""
    assert any("Brute_Force" in item for item in records["allinone-socialmedia"].evidence)

    params = adapter_parameter_names(
        registry.get_tool("allinone-socialmedia"),
        specs["allinone-socialmedia"],
    )
    assert "timeout" not in params
    assert "help" in params

    preview = adapter_request_preview(
        registry.get_tool("allinone-socialmedia"),
        specs["allinone-socialmedia"],
        {
            "help": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["confirm_authorized"] is True


def test_faceshell_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("faceshell")

    assert specs["faceshell"].exposed is True
    assert specs["faceshell"].requires_confirmation is True
    assert tool.run_command == "cd Brute_Force && python3 Brute_Force.py -f {target}"
    assert records["faceshell"].source_status == "source-reviewed"
    assert records["faceshell"].unverified_parameters == ()
    assert records["faceshell"].gap == ""
    assert any("Brute_Force" in item for item in records["faceshell"].evidence)

    params = adapter_parameter_names(tool, specs["faceshell"])
    assert "timeout" not in params
    for expected in ("wordlist", "password", "proxy_file"):
        assert expected in params

    default_preview = adapter_request_preview(
        tool,
        specs["faceshell"],
        {
            "target": "alice",
            "confirm_authorized": True,
        },
    )
    assert default_preview["target"] == "alice"
    assert default_preview["options"] == "-l wordlist.txt"

    password_preview = adapter_request_preview(
        tool,
        specs["faceshell"],
        {
            "target": "alice",
            "password": "secret",
            "proxy_file": "proxies.txt",
            "confirm_authorized": True,
        },
    )
    assert password_preview["target"] == "alice"
    assert password_preview["options"] == "-p secret -X proxies.txt"
    assert password_preview["confirm_authorized"] is True


def test_hashbuster_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("hashbuster")

    assert tool.run_command == "buster {target}"
    assert records["hashbuster"].source_status == "source-reviewed"
    assert records["hashbuster"].unverified_parameters == ()
    assert records["hashbuster"].gap == ""
    assert any("Hash-Buster" in item for item in records["hashbuster"].evidence)

    params = adapter_parameter_names(tool, specs["hashbuster"])
    for removed in ("attack_mode", "hash_file", "hash_type", "max_length", "min_length", "output_file", "wordlist"):
        assert removed not in params
    for expected in ("input_type", "threads"):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["hashbuster"],
        {
            "target": "hashes.txt",
            "input_type": "file",
            "threads": 8,
        },
    )
    assert preview["target"] == "hashes.txt"
    assert preview["options"] == "-t 8 -f"


def test_evilurl_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("evilurl")

    assert tool.run_command == "cd EvilURL && python3 evilurl.py -d {target}"
    assert specs["evilurl"].requires_confirmation is True
    assert records["evilurl"].source_status == "source-reviewed"
    assert records["evilurl"].unverified_parameters == ()
    assert records["evilurl"].gap == ""
    assert any("EvilURL" in item for item in records["evilurl"].evidence)

    params = adapter_parameter_names(tool, specs["evilurl"])
    for removed in ("domain", "extensions", "match_codes", "output_dir", "proxy", "recursive", "template", "threads", "tunnel", "wordlist"):
        assert removed not in params
    for expected in ("generate", "check_connection", "output_file", "check_availability"):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["evilurl"],
        {
            "target": "example.com",
            "generate": True,
            "check_connection": True,
            "output_file": "evil.txt",
            "check_availability": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == "example.com"
    assert preview["options"] == "-g -c -o evil.txt -a"
    assert preview["confirm_authorized"] is True


def test_knockmail_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("knockmail")

    assert tool.run_command == "cd KnockMail && python3 knockmail.py"
    assert records["knockmail"].source_status == "source-reviewed"
    assert records["knockmail"].unverified_parameters == ()
    assert records["knockmail"].gap == ""
    assert any("KnockMail" in item for item in records["knockmail"].evidence)

    params = adapter_parameter_names(tool, specs["knockmail"])
    for removed in ("api_key", "json_output", "output_file", "passive", "resolvers", "scan_depth", "sources", "timeout", "user_agent"):
        assert removed not in params
    for expected in ("email", "input_file"):
        assert expected in params

    single_preview = adapter_request_preview(
        tool,
        specs["knockmail"],
        {
            "target": "user@example.com",
        },
    )
    assert single_preview["target"] == ""
    assert single_preview["options"] == "--email user@example.com"

    file_preview = adapter_request_preview(
        tool,
        specs["knockmail"],
        {
            "input_file": "emails.txt",
        },
    )
    assert file_preview["target"] == ""
    assert file_preview["options"] == "-f emails.txt"


def test_socialscan_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("socialscan")

    assert records["socialscan"].source_status == "source-reviewed"
    assert records["socialscan"].unverified_parameters == ()
    assert records["socialscan"].gap == ""
    assert any("socialscan" in item for item in records["socialscan"].evidence)

    params = adapter_parameter_names(tool, specs["socialscan"])
    for removed in ("api_key", "json_output", "output_file", "passive", "resolvers", "scan_depth", "sources", "timeout", "user_agent"):
        assert removed not in params
    for expected in ("platforms", "view_by", "available_only", "cache_tokens", "proxy_list", "verbose", "show_urls", "json_file", "debug"):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["socialscan"],
        {
            "target": "alice",
            "platforms": "github,instagram",
            "view_by": "platform",
            "available_only": True,
            "cache_tokens": True,
            "proxy_list": "proxies.txt",
            "verbose": True,
            "show_urls": True,
            "json_file": "social.json",
            "debug": True,
        },
    )
    assert preview["target"] == "alice"
    assert preview["options"] == (
        "-p github instagram --view-by platform -a -c --proxy-list proxies.txt "
        "-v --show-urls --json social.json --debug"
    )


def test_socialmapper_source_reviewed_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("socialmapper")

    assert tool.run_command == "cd social_mapper/setup && python3 social_mapper.py -h"
    assert records["socialmapper"].source_status == "source-reviewed"
    assert records["socialmapper"].unverified_parameters == ()
    assert records["socialmapper"].gap == ""
    assert any("Greenwolf/social_mapper" in item for item in records["socialmapper"].evidence)

    params = adapter_parameter_names(tool, specs["socialmapper"])
    for removed in ("timeout", "sources", "passive", "resolvers", "api_key", "output_file", "json_output"):
        assert removed not in params
    for expected in (
        "input_format",
        "input_value",
        "mode",
        "threshold",
        "email_format",
        "company_id",
        "show_browser",
        "wait_after_login",
        "all_sites",
        "facebook",
        "pinterest",
        "twitter",
        "instagram",
        "linkedin",
        "vkontakte",
        "weibo",
        "douban",
        "verbose",
        "debug",
        "version",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["socialmapper"],
        {
            "target": "ignored.example",
            "input_format": "csv",
            "input_value": "targets.csv",
            "mode": "fast",
            "threshold": "strict",
            "email_format": "<first>.<last>@example.com",
            "company_id": "12345",
            "show_browser": True,
            "wait_after_login": True,
            "all_sites": True,
            "facebook": True,
            "pinterest": True,
            "twitter": True,
            "instagram": True,
            "linkedin": True,
            "vkontakte": True,
            "weibo": True,
            "douban": True,
            "verbose": True,
            "debug": True,
            "version": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "-f csv -i targets.csv -m fast -t strict "
        "-e '<first>.<last>@example.com' -cid 12345 -s -w -a "
        "-fb -pn -tw -ig -li -vk -wb -db -vv -d -v"
    )


def test_finduser_source_reviewed_archived_reference(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("finduser")

    assert tool.run_command == "cd finduser && sudo bash finduser.sh"
    assert records["finduser"].source_status == "source-reviewed"
    assert records["finduser"].unverified_parameters == ()
    assert records["finduser"].gap == ""
    assert any("xHak9x/finduser" in item for item in records["finduser"].evidence)

    params = adapter_parameter_names(tool, specs["finduser"])
    for removed in (
        "api_key",
        "json_output",
        "output_file",
        "passive",
        "resolvers",
        "scan_depth",
        "sources",
        "timeout",
        "user_agent",
        "username",
    ):
        assert removed not in params
    assert "archived_reference" in params

    preview = adapter_request_preview(
        tool,
        specs["finduser"],
        {"target": "ignored-user", "archived_reference": True},
    )
    assert preview["target"] == ""
    assert preview["options"] == ""


def test_appcheck_source_reviewed_interactive_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("appcheck")

    assert records["appcheck"].source_status == "source-reviewed"
    assert records["appcheck"].unverified_parameters == ()
    assert records["appcheck"].gap == ""
    assert any("underhanded" in item.lower() for item in records["appcheck"].evidence)

    params = adapter_parameter_names(tool, specs["appcheck"])
    for removed in ("json_output", "output_file", "scan_depth", "timeout", "user_agent"):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["appcheck"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""


def test_showme_source_reviewed_interactive_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("showme")

    assert specs["showme"].requires_confirmation is True
    assert records["showme"].source_status == "source-reviewed"
    assert records["showme"].unverified_parameters == ()
    assert records["showme"].gap == ""
    assert any("SMWYG" in item for item in records["showme"].evidence)

    params = adapter_parameter_names(tool, specs["showme"])
    for removed in ("api_key", "attack_mode", "hash_file", "hash_type", "json_output", "max_length", "min_length", "output_file", "passive", "redact", "resolvers", "since_commit", "sources", "wordlist"):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["showme"],
        {
            "target": "ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["confirm_authorized"] is True


def test_goblin_wordgenerator_source_reviewed_interactive_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("goblin-wordgenerator")

    assert records["goblin-wordgenerator"].source_status == "source-reviewed"
    assert records["goblin-wordgenerator"].unverified_parameters == ()
    assert records["goblin-wordgenerator"].gap == ""
    assert any("GoblinWordGenerator" in item for item in records["goblin-wordgenerator"].evidence)

    params = adapter_parameter_names(tool, specs["goblin-wordgenerator"])
    for removed in ("attack_mode", "hash_file", "hash_type", "max_length", "min_length", "output_file", "wordlist"):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["goblin-wordgenerator"],
        {
            "target": "ignored",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""


def test_redhawk_source_reviewed_interactive_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("redhawk")

    assert records["redhawk"].source_status == "source-reviewed"
    assert records["redhawk"].unverified_parameters == ()
    assert records["redhawk"].gap == ""
    assert any("RED_HAWK" in item for item in records["redhawk"].evidence)

    params = adapter_parameter_names(tool, specs["redhawk"])
    for removed in ("json_output", "output_file", "scan_depth", "timeout", "user_agent"):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["redhawk"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""


def test_xerosploit_source_reviewed_interactive_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("xerosploit")

    assert specs["xerosploit"].requires_confirmation is True
    assert records["xerosploit"].source_status == "source-reviewed"
    assert records["xerosploit"].unverified_parameters == ()
    assert records["xerosploit"].gap == ""
    assert any("xerosploit" in item.lower() for item in records["xerosploit"].evidence)

    params = adapter_parameter_names(tool, specs["xerosploit"])
    for removed in ("default_scripts", "os_detection", "ports", "rate", "scan_type", "service_version", "timing", "top_ports"):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["xerosploit"],
        {
            "target": "ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["confirm_authorized"] is True


def test_dracnmap_source_reviewed_interactive_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("dracnmap")

    assert records["dracnmap"].source_status == "source-reviewed"
    assert records["dracnmap"].unverified_parameters == ()
    assert records["dracnmap"].gap == ""
    assert any("Screetsec/Dracnmap" in item for item in records["dracnmap"].evidence)

    params = adapter_parameter_names(tool, specs["dracnmap"])
    for removed in ("default_scripts", "json_output", "os_detection", "output_file", "ports", "rate", "scan_depth", "scan_type", "service_version", "timeout", "timing", "top_ports", "user_agent"):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["dracnmap"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""


def test_reconspider_source_reviewed_interactive_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("reconspider")

    assert records["reconspider"].source_status == "source-reviewed"
    assert records["reconspider"].unverified_parameters == ()
    assert records["reconspider"].gap == ""
    assert any("bhavsec/reconspider" in item for item in records["reconspider"].evidence)

    params = adapter_parameter_names(tool, specs["reconspider"])
    for removed in ("api_key", "json_output", "output_file", "passive", "resolvers", "scan_depth", "sources", "timeout", "user_agent"):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["reconspider"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""


def test_checkurl_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("checkurl")

    assert tool.run_command == "cd checkURL && python3 checkURL.py --url {target}"
    assert records["checkurl"].source_status == "source-reviewed"
    assert records["checkurl"].unverified_parameters == ()
    assert records["checkurl"].gap == ""
    assert any("checkURL" in item for item in records["checkurl"].evidence)

    params = adapter_parameter_names(tool, specs["checkurl"])
    for removed in (
        "domain",
        "extensions",
        "follow_redirects",
        "landing_url",
        "listener_host",
        "listener_port",
        "match_codes",
        "output_dir",
        "proxy",
        "recursive",
        "template",
        "threads",
        "tunnel",
        "wordlist",
    ):
        assert removed not in params
    assert "check_url" in params

    preview = adapter_request_preview(
        tool,
        specs["checkurl"],
        {
            "target": "example.com",
            "check_url": True,
        },
    )
    assert preview["target"] == "example.com"
    assert preview["options"] == "--check-url"


def test_blazy_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("blazy")

    assert specs["blazy"].exposed is False
    assert tool.run_command == "cd Blazy && python3 main.py -i {target}"
    assert records["blazy"].source_status == "source-reviewed"
    assert records["blazy"].unverified_parameters == ()
    assert records["blazy"].gap == ""
    assert any("s0md3v/Blazy" in item for item in records["blazy"].evidence)

    params = adapter_parameter_names(tool, specs["blazy"])
    for removed in (
        "extensions",
        "follow_redirects",
        "match_codes",
        "proxy",
        "recursive",
        "threads",
        "wordlist",
    ):
        assert removed not in params
    for expected in ("json_output", "timeout"):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["blazy"],
        {
            "target": "https://example.test/login",
            "json_output": "blazy.json",
            "timeout": 15,
        },
    )
    assert preview["target"] == "https://example.test/login"
    assert preview["options"] == "-oJ blazy.json -t 15"
    assert preview["executable"] is False


def test_web2attack_source_reviewed_interactive_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("web2attack")

    assert specs["web2attack"].requires_confirmation is True
    assert records["web2attack"].source_status == "source-reviewed"
    assert records["web2attack"].unverified_parameters == ()
    assert records["web2attack"].gap == ""
    assert any("santatic/web2attack" in item for item in records["web2attack"].evidence)

    params = adapter_parameter_names(tool, specs["web2attack"])
    for removed in (
        "extensions",
        "follow_redirects",
        "match_codes",
        "module",
        "password",
        "payload",
        "proxy",
        "recursive",
        "rhost",
        "rport",
        "threads",
        "username",
        "wordlist",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["web2attack"],
        {
            "target": "ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["confirm_authorized"] is True


def test_xssfinder_source_reviewed_config_driven(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("xssfinder")

    assert tool.run_command == "cd extended-xss-search && python3 extended-xss-search.py"
    assert records["xssfinder"].source_status == "source-reviewed"
    assert records["xssfinder"].unverified_parameters == ()
    assert records["xssfinder"].gap == ""
    assert any("extended-xss-search" in item for item in records["xssfinder"].evidence)

    params = adapter_parameter_names(tool, specs["xssfinder"])
    for removed in (
        "blind_callback",
        "cookies",
        "json_output",
        "output_file",
        "parameter",
        "scan_depth",
        "timeout",
        "user_agent",
    ):
        assert removed not in params
    assert "config_driven" in params

    preview = adapter_request_preview(
        tool,
        specs["xssfinder"],
        {
            "target": "https://ignored.example",
            "config_driven": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is True


def test_xss_payload_generator_source_reviewed_interactive_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("xss-payload-generator")

    assert tool.run_command == "cd XSS-LOADER && sudo python3 payloader.py"
    assert specs["xss-payload-generator"].requires_confirmation is True
    assert records["xss-payload-generator"].source_status == "source-reviewed"
    assert records["xss-payload-generator"].unverified_parameters == ()
    assert records["xss-payload-generator"].gap == ""
    assert any("capture0x/XSS-LOADER" in item for item in records["xss-payload-generator"].evidence)

    params = adapter_parameter_names(tool, specs["xss-payload-generator"])
    for removed in (
        "architecture",
        "blind_callback",
        "cookies",
        "encoder",
        "format",
        "json_output",
        "lhost",
        "lport",
        "output_file",
        "parameter",
        "payload_type",
        "platform",
        "scan_depth",
        "timeout",
        "user_agent",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["xss-payload-generator"],
        {
            "target": "https://ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is True
    assert preview["confirm_authorized"] is True


def test_xss_freak_source_reviewed_interactive_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("xss-freak")

    assert tool.run_command == "cd XSS-Freak && sudo python3 XSS-Freak.py"
    assert specs["xss-freak"].requires_confirmation is True
    assert records["xss-freak"].source_status == "source-reviewed"
    assert records["xss-freak"].unverified_parameters == ()
    assert records["xss-freak"].gap == ""
    assert any("XSS-Freak" in item for item in records["xss-freak"].evidence)

    params = adapter_parameter_names(tool, specs["xss-freak"])
    for removed in (
        "blind_callback",
        "cookies",
        "json_output",
        "output_file",
        "parameter",
        "scan_depth",
        "timeout",
        "user_agent",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["xss-freak"],
        {
            "target": "https://ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is True
    assert preview["confirm_authorized"] is True


def test_slowloris_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("slowloris")

    assert tool.run_command == "slowloris {target}"
    assert specs["slowloris"].exposed is False
    assert "DDOS Attack" in specs["slowloris"].blocked_reason
    assert records["slowloris"].source_status == "source-reviewed"
    assert records["slowloris"].unverified_parameters == ()
    assert records["slowloris"].gap == ""
    assert any("gkbrk/slowloris" in item for item in records["slowloris"].evidence)

    params = adapter_parameter_names(tool, specs["slowloris"])
    for removed in (
        "connections",
        "duration",
        "extensions",
        "follow_redirects",
        "match_codes",
        "method",
        "proxy",
        "recursive",
        "threads",
        "user_agent",
        "wordlist",
    ):
        assert removed not in params
    for expected in (
        "port",
        "sockets",
        "verbose",
        "randuseragents",
        "useproxy",
        "proxy_host",
        "proxy_port",
        "https",
        "sleeptime",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["slowloris"],
        {
            "target": "example.com",
            "port": 443,
            "sockets": 25,
            "verbose": True,
            "randuseragents": True,
            "useproxy": True,
            "proxy_host": "127.0.0.1",
            "proxy_port": 9050,
            "https": True,
            "sleeptime": 10,
        },
    )
    assert preview["target"] == "example.com"
    assert preview["options"] == (
        "--port 443 --sockets 25 --verbose --randuseragents --useproxy "
        "--proxy-host 127.0.0.1 --proxy-port 9050 --https --sleeptime 10"
    )
    assert preview["executable"] is False


def test_ddos_script_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("ddos-script")

    assert tool.run_command == "cd ddos && sudo python3 ddos {target}"
    assert specs["ddos-script"].exposed is False
    assert "DDOS Attack" in specs["ddos-script"].blocked_reason
    assert records["ddos-script"].source_status == "source-reviewed"
    assert records["ddos-script"].unverified_parameters == ()
    assert records["ddos-script"].gap == ""
    assert any("the-deepnet/ddos" in item for item in records["ddos-script"].evidence)

    params = adapter_parameter_names(tool, specs["ddos-script"])
    for removed in (
        "connections",
        "duration",
        "port",
        "ports",
        "rate",
        "scan_type",
        "user_agent",
    ):
        assert removed not in params
    for expected in (
        "method",
        "socks_type",
        "threads",
        "proxylist",
        "multiple",
        "timer",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["ddos-script"],
        {
            "target": "https://example.com",
            "method": "bypass",
            "socks_type": "5",
            "threads": 10,
            "proxylist": "socks5.txt",
            "multiple": 2,
            "timer": 30,
        },
    )
    assert preview["target"] == "bypass https://example.com"
    assert preview["options"] == "5 10 socks5.txt 2 30"
    assert preview["executable"] is False


def test_goldeneye_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("goldeneye")

    assert tool.run_command == "cd GoldenEye && sudo ./goldeneye.py {target}"
    assert specs["goldeneye"].exposed is False
    assert "DDOS Attack" in specs["goldeneye"].blocked_reason
    assert records["goldeneye"].source_status == "source-reviewed"
    assert records["goldeneye"].unverified_parameters == ()
    assert records["goldeneye"].gap == ""
    assert any("jseidl/GoldenEye" in item for item in records["goldeneye"].evidence)

    params = adapter_parameter_names(tool, specs["goldeneye"])
    for removed in (
        "connections",
        "duration",
        "extensions",
        "follow_redirects",
        "match_codes",
        "port",
        "proxy",
        "recursive",
        "threads",
        "user_agent",
        "wordlist",
    ):
        assert removed not in params
    for expected in (
        "useragents_file",
        "workers",
        "sockets",
        "method",
        "debug",
        "no_ssl_check",
        "help",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["goldeneye"],
        {
            "target": "https://example.com",
            "useragents_file": "uas.txt",
            "workers": 4,
            "sockets": 10,
            "method": "random",
            "debug": True,
            "no_ssl_check": True,
        },
    )
    assert preview["target"] == "https://example.com"
    assert preview["options"] == (
        "--useragents uas.txt --workers 4 --sockets 10 --method random "
        "--debug --nosslcheck"
    )
    assert preview["executable"] is False


def test_ufonet_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("ufonet")

    assert tool.run_command == "cd ufonet && python3 ufonet --gui"
    assert specs["ufonet"].exposed is False
    assert "DDOS Attack" in specs["ufonet"].blocked_reason
    assert records["ufonet"].source_status == "source-reviewed"
    assert records["ufonet"].unverified_parameters == ()
    assert records["ufonet"].gap == ""
    assert any("epsylon/ufonet" in item for item in records["ufonet"].evidence)

    params = adapter_parameter_names(tool, specs["ufonet"])
    for removed in (
        "connections",
        "duration",
        "method",
        "port",
        "target",
        "wordlist",
    ):
        if removed != "target":
            assert removed not in params
    for expected in (
        "gui",
        "verbose",
        "examples",
        "timeline",
        "update",
        "check_tor",
        "force_ssl",
        "proxy",
        "user_agent",
        "referer",
        "host_header",
        "x_forwarded_for",
        "x_client_ip",
        "timeout",
        "retries",
        "threads",
        "delay",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["ufonet"],
        {
            "target": "ignored.example",
            "gui": True,
            "verbose": True,
            "force_ssl": True,
            "proxy": "http://127.0.0.1:8118",
            "user_agent": "UA",
            "referer": "https://ref.example",
            "host_header": "host.example",
            "x_forwarded_for": True,
            "x_client_ip": True,
            "timeout": 10,
            "retries": 2,
            "threads": 5,
            "delay": 1,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "--gui --verbose --force-ssl --proxy http://127.0.0.1:8118 "
        "--user-agent UA --referer https://ref.example --host host.example "
        "--xforw --xclient --timeout 10 --retries 2 --threads 5 --delay 1"
    )
    assert preview["executable"] is False


def test_saphyra_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("saphyra")

    assert tool.run_command == "cd Saphyra-DDoS && python saphyra.py {target}"
    assert specs["saphyra"].exposed is False
    assert "DDOS Attack" in specs["saphyra"].blocked_reason
    assert records["saphyra"].source_status == "source-reviewed"
    assert records["saphyra"].unverified_parameters == ()
    assert records["saphyra"].gap == ""
    assert any("anonymous24x7/Saphyra-DDoS" in item for item in records["saphyra"].evidence)

    params = adapter_parameter_names(tool, specs["saphyra"])
    for removed in (
        "connections",
        "duration",
        "method",
        "port",
        "threads",
        "user_agent",
    ):
        assert removed not in params
    assert "safe" in params

    preview = adapter_request_preview(
        tool,
        specs["saphyra"],
        {
            "target": "https://example.com",
            "safe": True,
        },
    )
    assert preview["target"] == "https://example.com"
    assert preview["options"] == "safe"
    assert preview["executable"] is False


def test_asyncrone_source_reviewed_archived_reference(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("asyncrone")

    assert tool.run_command == ""
    assert tool.archived is True
    assert "repositories return 404" in tool.archived_reason
    assert specs["asyncrone"].exposed is False
    assert "DDOS Attack" in specs["asyncrone"].blocked_reason
    assert records["asyncrone"].source_status == "source-reviewed"
    assert records["asyncrone"].unverified_parameters == ()
    assert records["asyncrone"].gap == ""
    assert any("fatihsnsy/aSYNcrone" in item for item in records["asyncrone"].evidence)

    params = adapter_parameter_names(tool, specs["asyncrone"])
    for removed in (
        "connections",
        "duration",
        "method",
        "port",
        "ports",
        "rate",
        "scan_type",
        "threads",
        "user_agent",
    ):
        assert removed not in params
    assert "archived_reference" in params

    preview = adapter_request_preview(
        tool,
        specs["asyncrone"],
        {"target": "ignored.example", "archived_reference": True},
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_crivo_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("crivo")

    assert tool.run_command == "crivo"
    assert specs["crivo"].exposed is True
    assert records["crivo"].source_status == "source-reviewed"
    assert records["crivo"].unverified_parameters == ()
    assert records["crivo"].gap == ""
    assert any("GMDSantana/crivo" in item for item in records["crivo"].evidence)

    params = adapter_parameter_names(tool, specs["crivo"])
    for removed in (
        "extensions",
        "follow_redirects",
        "match_codes",
        "proxy",
        "recursive",
        "threads",
        "wordlist",
    ):
        assert removed not in params
    for expected in (
        "input_mode",
        "input_file",
        "webpage",
        "webpage_list",
        "output_file",
        "scope",
        "ip",
        "ipv4",
        "ipv6",
        "domain",
        "url",
        "verbose",
        "version",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["crivo"],
        {
            "target": "https://example.com",
            "input_mode": "webpage",
            "output_file": "out.txt",
            "scope": "urls,domains",
            "ipv4": True,
            "domain": True,
            "verbose": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "-w https://example.com -o out.txt -s urls,domains --ipv4 --domain -v"
    )
    assert preview["executable"] is True


def test_dnstwist_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("dnstwist")

    assert tool.run_command == "dnstwist {target}"
    assert specs["dnstwist"].exposed is False
    assert "Phishing Attack" in specs["dnstwist"].blocked_reason
    assert records["dnstwist"].source_status == "source-reviewed"
    assert records["dnstwist"].unverified_parameters == ()
    assert records["dnstwist"].gap == ""
    assert any("elceef/dnstwist" in item for item in records["dnstwist"].evidence)

    params = adapter_parameter_names(tool, specs["dnstwist"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "sources",
        "passive",
        "resolvers",
        "api_key",
        "json_output",
        "scan_depth",
        "timeout",
    ):
        assert removed not in params
    for expected in (
        "all_records",
        "banners",
        "dictionary",
        "output_format",
        "fuzzers",
        "geoip",
        "lsh",
        "lsh_url",
        "mxcheck",
        "output_file",
        "registered",
        "unregistered",
        "phash",
        "phash_url",
        "screenshots",
        "threads",
        "whois",
        "tld",
        "nameservers",
        "user_agent",
        "version",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["dnstwist"],
        {
            "target": "example.com",
            "registered": True,
            "output_format": "json",
            "output_file": "dnstwist.json",
            "fuzzers": "homoglyph,hyphenation",
            "threads": 8,
            "nameservers": "1.1.1.1,8.8.8.8",
            "user_agent": "UA",
        },
    )
    assert preview["target"] == "example.com"
    assert preview["options"] == (
        "--format json --fuzzers homoglyph,hyphenation --output dnstwist.json "
        "--registered --threads 8 --nameservers 1.1.1.1,8.8.8.8 "
        "--useragent UA"
    )
    assert preview["executable"] is False


def test_autophisher_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("autophisher")

    assert tool.run_command == "cd autophisher && sudo bash autophisher.sh"
    assert specs["autophisher"].exposed is False
    assert "Phishing Attack" in specs["autophisher"].blocked_reason
    assert records["autophisher"].source_status == "source-reviewed"
    assert records["autophisher"].unverified_parameters == ()
    assert records["autophisher"].gap == ""
    assert any("CodingRanjith/autophisher" in item for item in records["autophisher"].evidence)

    params = adapter_parameter_names(tool, specs["autophisher"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "sources",
        "passive",
        "resolvers",
        "api_key",
        "output_file",
        "json_output",
        "scan_depth",
        "timeout",
        "user_agent",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["autophisher"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == "ignored.example"
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_pyphisher_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("pyphisher")

    assert tool.run_command == "cd PyPhisher && sudo python3 pyphisher.py"
    assert specs["pyphisher"].exposed is False
    assert "Phishing Attack" in specs["pyphisher"].blocked_reason
    assert records["pyphisher"].source_status == "source-reviewed"
    assert records["pyphisher"].unverified_parameters == ()
    assert records["pyphisher"].gap == ""
    assert any("KasRoudra/PyPhisher" in item for item in records["pyphisher"].evidence)

    params = adapter_parameter_names(tool, specs["pyphisher"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "output_dir",
        "site",
        "custom_domain",
        "phishlet",
        "capture_path",
    ):
        assert removed not in params
    for expected in (
        "port",
        "template_option",
        "tunneler",
        "region",
        "folder",
        "domain",
        "subdomain",
        "redirect_url",
        "mode",
        "troubleshoot",
        "nokey",
        "kshrt",
        "noupdate",
        "nokill",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["pyphisher"],
        {
            "target": "ignored.example",
            "port": 8081,
            "template_option": "12",
            "tunneler": "cloudflared",
            "region": "eu",
            "folder": "custom-site",
            "domain": "example.com",
            "subdomain": "training",
            "redirect_url": "https://example.com/after",
            "mode": "test",
            "troubleshoot": "cloudflared",
            "nokey": True,
            "kshrt": True,
            "noupdate": True,
            "nokill": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "--port 8081 --option 12 --tunneler cloudflared --region eu "
        "--folder custom-site --domain example.com --subdomain training "
        "--url https://example.com/after --mode test --troubleshoot "
        "cloudflared --nokey --kshrt --noupdate --nokill"
    )
    assert preview["executable"] is False


def test_advphishing_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("advphishing")

    assert tool.run_command == "cd AdvPhishing && sudo bash AdvPhishing.sh"
    assert specs["advphishing"].exposed is False
    assert "Phishing Attack" in specs["advphishing"].blocked_reason
    assert records["advphishing"].source_status == "source-reviewed"
    assert records["advphishing"].unverified_parameters == ()
    assert records["advphishing"].gap == ""
    assert any("Ignitetch/AdvPhishing" in item for item in records["advphishing"].evidence)

    params = adapter_parameter_names(tool, specs["advphishing"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "sources",
        "passive",
        "resolvers",
        "api_key",
        "output_file",
        "json_output",
        "scan_depth",
        "timeout",
        "user_agent",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["advphishing"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_setoolkit_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("setoolkit")

    assert tool.run_command == "sudo setoolkit"
    assert specs["setoolkit"].exposed is False
    assert "Phishing Attack" in specs["setoolkit"].blocked_reason
    assert records["setoolkit"].source_status == "source-reviewed"
    assert records["setoolkit"].unverified_parameters == ()
    assert records["setoolkit"].gap == ""
    assert any("trustedsec/social-engineer-toolkit" in item for item in records["setoolkit"].evidence)

    params = adapter_parameter_names(tool, specs["setoolkit"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "site",
        "redirect_url",
        "custom_domain",
        "phishlet",
        "capture_path",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["setoolkit"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_socialfish_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("socialfish")

    assert tool.run_command == "cd SocialFish && sudo python3 SocialFish.py"
    assert specs["socialfish"].exposed is False
    assert "Phishing Attack" in specs["socialfish"].blocked_reason
    assert records["socialfish"].source_status == "source-reviewed"
    assert records["socialfish"].unverified_parameters == ()
    assert records["socialfish"].gap == ""
    assert any("UndeadSec/SocialFish" in item for item in records["socialfish"].evidence)

    params = adapter_parameter_names(tool, specs["socialfish"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "sources",
        "passive",
        "resolvers",
        "api_key",
        "output_file",
        "json_output",
        "scan_depth",
        "timeout",
        "user_agent",
    ):
        assert removed not in params
    assert "username" in params
    assert "password" in params

    preview = adapter_request_preview(
        tool,
        specs["socialfish"],
        {
            "target": "ignored.example",
            "username": "admin",
            "password": "pass",
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == "admin pass"
    assert preview["executable"] is False


def test_hiddeneye_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("hiddeneye")

    assert tool.run_command == "cd HiddenEye && sudo python3 HiddenEye.py"
    assert specs["hiddeneye"].exposed is False
    assert "Phishing Attack" in specs["hiddeneye"].blocked_reason
    assert records["hiddeneye"].source_status == "source-reviewed"
    assert records["hiddeneye"].unverified_parameters == ()
    assert records["hiddeneye"].gap == ""
    assert any("Morsmalleo/HiddenEye" in item for item in records["hiddeneye"].evidence)
    assert any("HITVICKY/HIDDEN-eye-" in item for item in records["hiddeneye"].evidence)

    params = adapter_parameter_names(tool, specs["hiddeneye"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "site",
        "redirect_url",
        "custom_domain",
        "phishlet",
        "capture_path",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["hiddeneye"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_evilginx3_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("evilginx3")

    assert tool.run_command == "evilginx"
    assert specs["evilginx3"].exposed is False
    assert "Phishing Attack" in specs["evilginx3"].blocked_reason
    assert records["evilginx3"].source_status == "source-reviewed"
    assert records["evilginx3"].unverified_parameters == ()
    assert records["evilginx3"].gap == ""
    assert any("kgretzky/evilginx2" in item for item in records["evilginx3"].evidence)

    params = adapter_parameter_names(tool, specs["evilginx3"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "site",
        "redirect_url",
        "custom_domain",
        "phishlet",
        "capture_path",
    ):
        assert removed not in params
    for expected in (
        "phishlets_dir",
        "redirectors_dir",
        "config_dir",
        "debug",
        "developer",
        "version",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["evilginx3"],
        {
            "target": "ignored.example",
            "phishlets_dir": "phishlets",
            "redirectors_dir": "redirectors",
            "config_dir": "cfg",
            "debug": True,
            "developer": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == "-p phishlets -t redirectors -c cfg -debug -developer"
    assert preview["executable"] is False


def test_iseeyou_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("iseeyou")

    assert tool.run_command == "cd I-See-You && sudo bash ISeeYou.sh"
    assert specs["iseeyou"].exposed is False
    assert "Phishing Attack" in specs["iseeyou"].blocked_reason
    assert records["iseeyou"].source_status == "source-reviewed"
    assert records["iseeyou"].unverified_parameters == ()
    assert records["iseeyou"].gap == ""
    assert any("Viralmaniar/I-See-You" in item for item in records["iseeyou"].evidence)

    params = adapter_parameter_names(tool, specs["iseeyou"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "site",
        "redirect_url",
        "custom_domain",
        "phishlet",
        "capture_path",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["iseeyou"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_saycheese_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("saycheese")

    assert tool.run_command == "cd saycheese && sudo bash saycheese.sh"
    assert specs["saycheese"].exposed is False
    assert "Phishing Attack" in specs["saycheese"].blocked_reason
    assert records["saycheese"].source_status == "source-reviewed"
    assert records["saycheese"].unverified_parameters == ()
    assert records["saycheese"].gap == ""
    assert any("hangetzzu/saycheese" in item for item in records["saycheese"].evidence)

    params = adapter_parameter_names(tool, specs["saycheese"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "site",
        "redirect_url",
        "custom_domain",
        "phishlet",
        "capture_path",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["saycheese"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_qrjacking_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("qrjacking")

    assert tool.run_command == "cd ohmyqr && sudo bash ohmyqr.sh"
    assert specs["qrjacking"].exposed is False
    assert "Phishing Attack" in specs["qrjacking"].blocked_reason
    assert records["qrjacking"].source_status == "source-reviewed"
    assert records["qrjacking"].unverified_parameters == ()
    assert records["qrjacking"].gap == ""
    assert any("cryptedwolf/ohmyqr" in item for item in records["qrjacking"].evidence)

    params = adapter_parameter_names(tool, specs["qrjacking"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "site",
        "redirect_url",
        "custom_domain",
        "phishlet",
        "capture_path",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["qrjacking"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_blackeye_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("blackeye")

    assert tool.run_command == "cd blackeye && sudo bash blackeye.sh"
    assert specs["blackeye"].exposed is False
    assert "Phishing Attack" in specs["blackeye"].blocked_reason
    assert records["blackeye"].source_status == "source-reviewed"
    assert records["blackeye"].unverified_parameters == ()
    assert records["blackeye"].gap == ""
    assert any("An0nUD4Y/blackeye" in item for item in records["blackeye"].evidence)
    assert any("thewickedkarma/blackeye-im" in item for item in records["blackeye"].evidence)

    params = adapter_parameter_names(tool, specs["blackeye"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "site",
        "redirect_url",
        "custom_domain",
        "phishlet",
        "capture_path",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["blackeye"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_shellphish_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("shellphish")

    assert tool.run_command == "cd shellphish && sudo bash shellphish.sh"
    assert specs["shellphish"].exposed is False
    assert "Phishing Attack" in specs["shellphish"].blocked_reason
    assert records["shellphish"].source_status == "source-reviewed"
    assert records["shellphish"].unverified_parameters == ()
    assert records["shellphish"].gap == ""
    assert any("An0nUD4Y/shellphish" in item for item in records["shellphish"].evidence)
    assert any(
        "Kecatoca/thelinuxchoice-shellphish" in item
        for item in records["shellphish"].evidence
    )

    params = adapter_parameter_names(tool, specs["shellphish"])
    for removed in (
        "timeout",
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "site",
        "redirect_url",
        "custom_domain",
        "phishlet",
        "capture_path",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["shellphish"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_thanos_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("thanos")

    assert tool.run_command == "cd Thanos && sudo bash Thanos.sh"
    assert specs["thanos"].exposed is False
    assert "Phishing Attack" in specs["thanos"].blocked_reason
    assert records["thanos"].source_status == "source-reviewed"
    assert records["thanos"].unverified_parameters == ()
    assert records["thanos"].gap == ""
    assert any("TridevReddy/Thanos" in item for item in records["thanos"].evidence)

    params = adapter_parameter_names(tool, specs["thanos"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "site",
        "redirect_url",
        "custom_domain",
        "phishlet",
        "capture_path",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["thanos"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_qrljacking_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("qrljacking")

    assert tool.run_command == "cd QRLJacking/QRLJacker && python3 QrlJacker.py"
    assert specs["qrljacking"].exposed is False
    assert "Phishing Attack" in specs["qrljacking"].blocked_reason
    assert records["qrljacking"].source_status == "source-reviewed"
    assert records["qrljacking"].unverified_parameters == ()
    assert records["qrljacking"].gap == ""
    assert any("OWASP/QRLJacking" in item for item in records["qrljacking"].evidence)

    params = adapter_parameter_names(tool, specs["qrljacking"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "site",
        "redirect_url",
        "custom_domain",
        "phishlet",
        "capture_path",
    ):
        assert removed not in params
    for expected in (
        "resource_file",
        "execute_command",
        "debug",
        "dev",
        "verbose",
        "quiet",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["qrljacking"],
        {
            "target": "ignored.example",
            "resource_file": "history.rc",
            "execute_command": "help;exit",
            "debug": True,
            "dev": True,
            "verbose": True,
            "quiet": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == "-r history.rc -x 'help;exit' --debug --dev --verbose -q"
    assert preview["executable"] is False


def test_maskphish_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("maskphish")

    assert tool.run_command == "cd maskphish && sudo bash maskphish.sh"
    assert specs["maskphish"].exposed is False
    assert "Phishing Attack" in specs["maskphish"].blocked_reason
    assert records["maskphish"].source_status == "source-reviewed"
    assert records["maskphish"].unverified_parameters == ()
    assert records["maskphish"].gap == ""
    assert any("jaykali/maskphish" in item for item in records["maskphish"].evidence)

    params = adapter_parameter_names(tool, specs["maskphish"])
    for removed in (
        "wordlist",
        "threads",
        "extensions",
        "match_codes",
        "recursive",
        "follow_redirects",
        "proxy",
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "site",
        "redirect_url",
        "custom_domain",
        "phishlet",
        "capture_path",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["maskphish"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_blackphish_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("blackphish")

    assert tool.run_command == "cd BlackPhish && sudo python3 blackphish.py"
    assert specs["blackphish"].exposed is False
    assert "Phishing Attack" in specs["blackphish"].blocked_reason
    assert records["blackphish"].source_status == "source-reviewed"
    assert records["blackphish"].unverified_parameters == ()
    assert records["blackphish"].gap == ""
    assert any("iinc0gnit0/BlackPhish" in item for item in records["blackphish"].evidence)
    assert any("yangr0/BlackPhish" in item for item in records["blackphish"].evidence)

    params = adapter_parameter_names(tool, specs["blackphish"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "site",
        "redirect_url",
        "custom_domain",
        "phishlet",
        "capture_path",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["blackphish"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_thefatrat_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("thefatrat")

    assert tool.run_command == "cd TheFatRat && sudo bash setup.sh"
    assert specs["thefatrat"].exposed is False
    assert "Payload Creation" in specs["thefatrat"].blocked_reason
    assert records["thefatrat"].source_status == "source-reviewed"
    assert records["thefatrat"].unverified_parameters == ()
    assert records["thefatrat"].gap == ""
    assert any("Screetsec/TheFatRat" in item for item in records["thefatrat"].evidence)

    params = adapter_parameter_names(tool, specs["thefatrat"])
    for removed in (
        "payload_type",
        "platform",
        "architecture",
        "lhost",
        "lport",
        "format",
        "encoder",
        "output_file",
        "stager",
        "listener_name",
        "apk_name",
        "bundle_id",
        "sign_apk",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["thefatrat"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_brutal_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("brutal")

    assert tool.run_command == "cd Brutal && sudo bash Brutal.sh"
    assert specs["brutal"].exposed is False
    assert "Payload Creation" in specs["brutal"].blocked_reason
    assert records["brutal"].source_status == "source-reviewed"
    assert records["brutal"].unverified_parameters == ()
    assert records["brutal"].gap == ""
    assert any("Screetsec/Brutal" in item for item in records["brutal"].evidence)

    params = adapter_parameter_names(tool, specs["brutal"])
    for removed in (
        "payload_type",
        "platform",
        "architecture",
        "lhost",
        "lport",
        "format",
        "encoder",
        "output_file",
        "stager",
        "listener_name",
        "apk_name",
        "bundle_id",
        "sign_apk",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["brutal"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_stitch_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("stitch")

    assert tool.run_command == "cd Stitch && sudo python3 main.py"
    assert specs["stitch"].exposed is False
    assert "Payload Creation" in specs["stitch"].blocked_reason
    assert records["stitch"].source_status == "source-reviewed"
    assert records["stitch"].unverified_parameters == ()
    assert records["stitch"].gap == ""
    assert any("nathanlopez/Stitch" in item for item in records["stitch"].evidence)

    params = adapter_parameter_names(tool, specs["stitch"])
    for removed in (
        "payload_type",
        "platform",
        "architecture",
        "lhost",
        "lport",
        "format",
        "encoder",
        "output_file",
        "stager",
        "listener_name",
        "apk_name",
        "bundle_id",
        "sign_apk",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["stitch"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_msfvenom_source_reviewed_msfpc_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("msfvenom")

    assert tool.run_command == "cd msfpc && sudo bash msfpc.sh -h -v"
    assert specs["msfvenom"].exposed is False
    assert "Payload Creation" in specs["msfvenom"].blocked_reason
    assert records["msfvenom"].source_status == "source-reviewed"
    assert records["msfvenom"].unverified_parameters == ()
    assert records["msfvenom"].gap == ""
    assert any("g0tmi1k/msfpc" in item for item in records["msfvenom"].evidence)

    params = adapter_parameter_names(tool, specs["msfvenom"])
    for expected in (
        "platform",
        "lhost",
        "lport",
        "shell",
        "direction",
        "stager",
        "method",
        "batch",
        "loop",
        "verbose",
        "help",
    ):
        assert expected in params
    for removed in (
        "payload_type",
        "architecture",
        "format",
        "encoder",
        "output_file",
        "listener_name",
        "apk_name",
        "bundle_id",
        "sign_apk",
    ):
        assert removed not in params

    preview = adapter_request_preview(
        tool,
        specs["msfvenom"],
        {
            "platform": "windows",
            "lhost": "127.0.0.1",
            "lport": 4444,
            "shell": "msf",
            "direction": "reverse",
            "stager": "stageless",
            "method": "https",
            "batch": True,
            "verbose": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "--platform windows --ip 127.0.0.1 --port 4444 --shell msf "
        "--direction reverse --stage stageless --method https --batch --verbose"
    )
    assert preview["executable"] is False


def test_venom_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("venom")

    assert tool.run_command == "cd venom && sudo ./venom.sh"
    assert specs["venom"].exposed is False
    assert "Payload Creation" in specs["venom"].blocked_reason
    assert records["venom"].source_status == "source-reviewed"
    assert records["venom"].unverified_parameters == ()
    assert records["venom"].gap == ""
    assert any("r00t-3xp10it/venom" in item for item in records["venom"].evidence)

    params = adapter_parameter_names(tool, specs["venom"])
    for removed in (
        "payload_type",
        "platform",
        "architecture",
        "lhost",
        "lport",
        "format",
        "encoder",
        "output_file",
        "stager",
        "listener_name",
        "apk_name",
        "bundle_id",
        "sign_apk",
        "shell",
        "direction",
        "method",
        "batch",
        "loop",
        "verbose",
        "help",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["venom"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_spycam_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("spycam")

    assert tool.run_command == "cd spycam && ./spycam"
    assert specs["spycam"].exposed is False
    assert (
        "Payload Creation" in specs["spycam"].blocked_reason
        or "Spycam" in specs["spycam"].blocked_reason
    )
    assert records["spycam"].source_status == "source-reviewed"
    assert records["spycam"].unverified_parameters == ()
    assert records["spycam"].gap == ""
    assert any("indexnotfound404/spycam" in item for item in records["spycam"].evidence)

    params = adapter_parameter_names(tool, specs["spycam"])
    for removed in (
        "payload_type",
        "platform",
        "architecture",
        "lhost",
        "lport",
        "format",
        "encoder",
        "output_file",
        "stager",
        "listener_name",
        "apk_name",
        "bundle_id",
        "sign_apk",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["spycam"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_mobdroid_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("mobdroid")

    assert tool.run_command == "cd mob-droid && sudo python3 mob-droid.py"
    assert specs["mobdroid"].exposed is False
    assert "Payload Creation" in specs["mobdroid"].blocked_reason
    assert records["mobdroid"].source_status == "source-reviewed"
    assert records["mobdroid"].unverified_parameters == ()
    assert records["mobdroid"].gap == ""
    assert any("kinghacker0/Mob-Droid" in item for item in records["mobdroid"].evidence)

    params = adapter_parameter_names(tool, specs["mobdroid"])
    for removed in (
        "payload_type",
        "platform",
        "architecture",
        "lhost",
        "lport",
        "format",
        "encoder",
        "output_file",
        "apk_path",
        "package_name",
        "stager",
        "listener_name",
        "apk_name",
        "bundle_id",
        "sign_apk",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["mobdroid"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_enigma_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("enigma")

    assert tool.run_command == "cd Enigma && sudo python3 enigma.py"
    assert specs["enigma"].exposed is False
    assert "Payload Creation" in specs["enigma"].blocked_reason
    assert records["enigma"].source_status == "source-reviewed"
    assert records["enigma"].unverified_parameters == ()
    assert records["enigma"].gap == ""
    assert any("UndeadSec/Enigma" in item for item in records["enigma"].evidence)

    params = adapter_parameter_names(tool, specs["enigma"])
    for removed in (
        "payload_type",
        "platform",
        "architecture",
        "lhost",
        "lport",
        "format",
        "encoder",
        "output_file",
        "stager",
        "listener_name",
        "apk_name",
        "bundle_id",
        "sign_apk",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["enigma"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_wifipumpkin_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("wifipumpkin")

    assert tool.run_command == "sudo wifipumpkin3"
    assert specs["wifipumpkin"].exposed is False
    assert "Wireless Attack" in specs["wifipumpkin"].blocked_reason
    assert records["wifipumpkin"].source_status == "source-reviewed"
    assert records["wifipumpkin"].unverified_parameters == ()
    assert records["wifipumpkin"].gap == ""
    assert any("P0cL4bs/wifipumpkin3" in item for item in records["wifipumpkin"].evidence)

    params = adapter_parameter_names(tool, specs["wifipumpkin"])
    for expected in (
        "interface",
        "interface_net",
        "session",
        "pulp_file",
        "xpulp_commands",
        "wireless_mode",
        "no_colors",
        "rest",
        "restport",
        "username",
        "password",
        "ignore_networkmanager",
        "remove_networkmanager",
        "version",
    ):
        assert expected in params
    for removed in (
        "bssid",
        "essid",
        "channel",
        "wordlist",
        "handshake_file",
        "monitor_mode",
    ):
        assert removed not in params

    preview = adapter_request_preview(
        tool,
        specs["wifipumpkin"],
        {
            "target": "ignored.example",
            "interface": "wlan0",
            "interface_net": "eth0",
            "session": "lab",
            "pulp_file": "setup.pulp",
            "xpulp_commands": "show;exit",
            "wireless_mode": "ap",
            "no_colors": True,
            "rest": True,
            "restport": 8080,
            "username": "api",
            "password": "secret",
            "ignore_networkmanager": "wlan0",
            "remove_networkmanager": "wlan1",
            "version": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "-i wlan0 -iNet eth0 -s lab -p setup.pulp -x 'show;exit' -m ap "
        "--no-colors --rest --restport 8080 --username api --password secret "
        "-iNM wlan0 -rNM wlan1 --version"
    )
    assert preview["executable"] is False


def test_pixiewps_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("pixiewps")

    assert tool.run_command == "pixiewps --help"
    assert specs["pixiewps"].exposed is False
    assert "Wireless Attack" in specs["pixiewps"].blocked_reason
    assert records["pixiewps"].source_status == "source-reviewed"
    assert records["pixiewps"].unverified_parameters == ()
    assert records["pixiewps"].gap == ""
    assert any("wiire/pixiewps" in item for item in records["pixiewps"].evidence)

    params = adapter_parameter_names(tool, specs["pixiewps"])
    for expected in (
        "pke",
        "pkr",
        "e_hash1",
        "e_hash2",
        "authkey",
        "e_nonce",
        "r_nonce",
        "e_bssid",
        "verbosity",
        "output_file",
        "jobs",
        "mode",
        "start",
        "end",
        "force",
        "m7_enc",
        "m5_enc",
        "help",
        "version",
    ):
        assert expected in params
    for removed in (
        "interface",
        "bssid",
        "essid",
        "channel",
        "wordlist",
        "handshake_file",
        "monitor_mode",
    ):
        assert removed not in params

    preview = adapter_request_preview(
        tool,
        specs["pixiewps"],
        {
            "target": "ignored.example",
            "pke": "aa",
            "pkr": "bb",
            "e_hash1": "cc",
            "e_hash2": "dd",
            "authkey": "ee",
            "e_nonce": "ff",
            "r_nonce": "11",
            "e_bssid": "00:11:22:33:44:55",
            "verbosity": 3,
            "output_file": "pixie.log",
            "jobs": 4,
            "mode": "1,3",
            "start": "01/2015",
            "end": "12/2016",
            "force": True,
            "m7_enc": "abcd",
            "m5_enc": "ef01",
            "version": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "--pke aa --pkr bb --e-hash1 cc --e-hash2 dd --authkey ee "
        "--e-nonce ff --r-nonce 11 --e-bssid 00:11:22:33:44:55 "
        "--verbosity 3 --output pixie.log --jobs 4 --mode 1,3 "
        "--start 01/2015 --end 12/2016 --force --m7-enc abcd "
        "--m5-enc ef01 --version"
    )
    assert preview["executable"] is False


def test_bluepot_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("bluepot")

    assert tool.run_command == "cd bluepot && sudo java -jar bluepot.jar"
    assert specs["bluepot"].exposed is False
    assert "Wireless Attack" in specs["bluepot"].blocked_reason
    assert records["bluepot"].source_status == "source-reviewed"
    assert records["bluepot"].unverified_parameters == ()
    assert records["bluepot"].gap == ""
    assert any("andrewmichaelsmith/bluepot" in item for item in records["bluepot"].evidence)

    params = adapter_parameter_names(tool, specs["bluepot"])
    for removed in (
        "interface",
        "bssid",
        "essid",
        "channel",
        "wordlist",
        "handshake_file",
        "monitor_mode",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["bluepot"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_fluxion_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("fluxion")

    assert tool.run_command == "cd fluxion && sudo bash fluxion.sh -i"
    assert specs["fluxion"].exposed is False
    assert "Wireless Attack" in specs["fluxion"].blocked_reason
    assert records["fluxion"].source_status == "source-reviewed"
    assert records["fluxion"].unverified_parameters == ()
    assert records["fluxion"].gap == ""
    assert any("FluxionNetwork/fluxion" in item for item in records["fluxion"].evidence)

    params = adapter_parameter_names(tool, specs["fluxion"])
    for expected in (
        "bssid",
        "essid",
        "channel",
        "language",
        "attack",
        "interface",
        "jammer_interface",
        "ap_interface",
        "tracker_interface",
        "ap_service",
        "debug",
        "debug_log",
        "killer",
        "reloader",
        "airmon_ng",
        "multiplexer",
        "install",
        "ratio",
        "auto",
        "scan_time",
        "scan_only",
        "list_interfaces",
        "skip_dependencies",
        "timeout",
        "reg_domain",
        "band",
        "version",
        "help",
    ):
        assert expected in params
    for removed in ("wordlist", "handshake_file", "monitor_mode", "pmkid", "deauth_count"):
        assert removed not in params

    preview = adapter_request_preview(
        tool,
        specs["fluxion"],
        {
            "target": "ignored.example",
            "bssid": "00:11:22:33:44:55",
            "essid": "LabNet",
            "channel": 6,
            "language": "en",
            "attack": "Handshake Snooper",
            "interface": "wlan0",
            "jammer_interface": "wlan1",
            "ap_interface": "wlan2",
            "tracker_interface": "wlan3",
            "ap_service": "hostapd",
            "debug": True,
            "debug_log": "fluxion.log",
            "killer": True,
            "reloader": True,
            "airmon_ng": True,
            "multiplexer": True,
            "install": True,
            "ratio": "16:9",
            "auto": True,
            "scan_time": 30,
            "scan_only": True,
            "list_interfaces": True,
            "skip_dependencies": True,
            "timeout": 120,
            "reg_domain": "US",
            "band": "2.4",
            "version": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "--version --debug --debug-log fluxion.log --killer --reloader "
        "--airmon-ng --multiplexer --bssid 00:11:22:33:44:55 --essid LabNet "
        "--channel 6 --language en --attack 'Handshake Snooper' --install "
        "--ratio 16:9 --auto --scan-time 30 --scan-only --list-interfaces "
        "--interface wlan0 --skip-dependencies --jammer-interface wlan1 "
        "--ap-interface wlan2 --tracker-interface wlan3 --ap-service hostapd "
        "--timeout 120 --reg-domain US --band 2.4"
    )
    assert preview["executable"] is False


def test_wifiphisher_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("wifiphisher")

    assert tool.run_command == "cd wifiphisher && sudo wifiphisher"
    assert specs["wifiphisher"].exposed is False
    assert "Wireless Attack" in specs["wifiphisher"].blocked_reason
    assert records["wifiphisher"].source_status == "source-reviewed"
    assert records["wifiphisher"].unverified_parameters == ()
    assert records["wifiphisher"].gap == ""
    assert any("wifiphisher/wifiphisher" in item for item in records["wifiphisher"].evidence)

    params = adapter_parameter_names(tool, specs["wifiphisher"])
    for expected in (
        "interface",
        "internet_interface",
        "protect_interfaces",
        "mitm_interface",
        "essid",
        "deauth_essid",
        "deauth_channels",
        "ap_interface",
        "extensions_interface",
        "no_mac_randomization",
        "keep_networkmanager",
        "no_extensions",
        "no_deauth",
        "phishing_scenario",
        "preshared_key",
        "credential_log",
        "payload_path",
        "handshake_capture",
        "quitonsuccess",
        "lure10_capture",
        "lure10_exploit",
        "logging",
        "disable_karma",
        "log_path",
        "channel_monitor",
        "wps_pbc",
        "wpspbc_assoc_interface",
        "known_beacons",
        "force_hostapd",
        "phishing_pages_directory",
        "dnsmasq_conf",
        "phishing_essid",
        "mac_ap_interface",
        "mac_extensions_interface",
        "help",
    ):
        assert expected in params
    for removed in (
        "bssid",
        "channel",
        "wordlist",
        "pmkid",
        "deauth_count",
        "capture_file",
        "target_essid",
        "ble",
    ):
        assert removed not in params

    preview = adapter_request_preview(
        tool,
        specs["wifiphisher"],
        {
            "target": "ignored.example",
            "interface": "wlan0",
            "internet_interface": "eth0",
            "protect_interfaces": "wlan1 wlan2",
            "mitm_interface": "wlan3",
            "essid": "Free WiFi",
            "deauth_essid": "TargetNet",
            "deauth_channels": "1 6 11",
            "ap_interface": "wlan4",
            "extensions_interface": "wlan5",
            "no_mac_randomization": True,
            "keep_networkmanager": True,
            "no_extensions": True,
            "no_deauth": True,
            "phishing_scenario": "firmware_upgrade",
            "preshared_key": "secretpass",
            "credential_log": "creds.log",
            "payload_path": "payload.bin",
            "handshake_capture": "capture.pcap",
            "quitonsuccess": True,
            "lure10_capture": True,
            "lure10_exploit": "lure.db",
            "logging": True,
            "disable_karma": True,
            "log_path": "wf.log",
            "channel_monitor": True,
            "wps_pbc": True,
            "wpspbc_assoc_interface": "wlan6",
            "known_beacons": True,
            "force_hostapd": True,
            "phishing_pages_directory": "pages",
            "dnsmasq_conf": "dnsmasq.conf",
            "phishing_essid": "Portal",
            "mac_ap_interface": "02:00:00:00:00:01",
            "mac_extensions_interface": "02:00:00:00:00:02",
            "help": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "-i wlan0 -iI eth0 -pI 'wlan1 wlan2' -mI wlan3 -e 'Free WiFi' "
        "-dE TargetNet -dC '1 6 11' -aI wlan4 -eI wlan5 -iNM -kN -nE "
        "-nD -p firmware_upgrade -pK secretpass -cP creds.log "
        "--payload-path payload.bin -hC capture.pcap -qS -lC -lE lure.db "
        "--logging -dK -lP wf.log -cM -wP -wAI wlan6 -kB -fH -pPD pages "
        "--dnsmasq-conf dnsmasq.conf -pE Portal -iAM 02:00:00:00:00:01 "
        "-iEM 02:00:00:00:00:02 --help"
    )
    assert preview["executable"] is False


def test_wifite_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("wifite")

    assert tool.run_command == "sudo wifite"
    assert specs["wifite"].exposed is False
    assert "Wireless Attack" in specs["wifite"].blocked_reason
    assert records["wifite"].source_status == "source-reviewed"
    assert records["wifite"].unverified_parameters == ()
    assert records["wifite"].gap == ""
    assert any("derv82/wifite2" in item for item in records["wifite"].evidence)

    params = adapter_parameter_names(tool, specs["wifite"])
    for expected in (
        "interface",
        "bssid",
        "essid",
        "channel",
        "wordlist",
        "handshake_file",
        "pmkid",
        "deauth_count",
    ):
        assert expected in params
    for removed in ("monitor_mode", "capture_file", "target_essid", "ble"):
        assert removed not in params

    preview = adapter_request_preview(
        tool,
        specs["wifite"],
        {
            "target": "ignored.example",
            "interface": "wlan0",
            "bssid": "00:11:22:33:44:55",
            "essid": "LabNet",
            "channel": 6,
            "wordlist": "wordlist.txt",
            "handshake_file": "capture.cap",
            "pmkid": True,
            "deauth_count": 5,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "-i wlan0 -b 00:11:22:33:44:55 -e LabNet -c 6 --dict wordlist.txt "
        "--check capture.cap --pmkid --num-deauths 5"
    )
    assert preview["executable"] is False


def test_wifijammer_ng_source_reviewed_archived_reference(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("wifijammer-ng")

    assert tool.run_command == "cd wifijammer-ng && sudo python3 wifijammer.py --help"
    assert specs["wifijammer-ng"].exposed is False
    assert "DANGEROUS" in specs["wifijammer-ng"].blocked_reason
    assert records["wifijammer-ng"].source_status == "source-reviewed"
    assert records["wifijammer-ng"].unverified_parameters == ()
    assert records["wifijammer-ng"].gap == ""
    assert any("MisterBianco/wifijammer-ng" in item for item in records["wifijammer-ng"].evidence)

    params = adapter_parameter_names(tool, specs["wifijammer-ng"])
    for removed in (
        "interface",
        "bssid",
        "essid",
        "channel",
        "wordlist",
        "handshake_file",
        "monitor_mode",
        "pmkid",
        "deauth_count",
    ):
        assert removed not in params
    assert "archived_reference" in params

    preview = adapter_request_preview(
        tool,
        specs["wifijammer-ng"],
        {"target": "ignored.example", "archived_reference": True},
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_kawaiideauther_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("kawaiideauther")

    assert tool.run_command == "cd KawaiiDeauther && sudo bash KawaiiDeauther.sh"
    assert specs["kawaiideauther"].exposed is False
    assert "DANGEROUS" in specs["kawaiideauther"].blocked_reason
    assert records["kawaiideauther"].source_status == "source-reviewed"
    assert records["kawaiideauther"].unverified_parameters == ()
    assert records["kawaiideauther"].gap == ""
    assert any("aryanrtm/KawaiiDeauther" in item for item in records["kawaiideauther"].evidence)

    params = adapter_parameter_names(tool, specs["kawaiideauther"])
    for removed in (
        "interface",
        "bssid",
        "essid",
        "channel",
        "wordlist",
        "handshake_file",
        "monitor_mode",
        "pmkid",
        "deauth_count",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["kawaiideauther"],
        {"target": "ignored.example", "interactive": True},
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_airgeddon_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("airgeddon")

    assert tool.run_command == "cd airgeddon && sudo bash airgeddon.sh"
    assert specs["airgeddon"].exposed is False
    assert "Wireless Attack" in specs["airgeddon"].blocked_reason
    assert records["airgeddon"].source_status == "source-reviewed"
    assert records["airgeddon"].unverified_parameters == ()
    assert records["airgeddon"].gap == ""
    assert any("v1s1t0r1sh3r3/airgeddon" in item for item in records["airgeddon"].evidence)

    params = adapter_parameter_names(tool, specs["airgeddon"])
    for removed in (
        "interface",
        "bssid",
        "essid",
        "channel",
        "wordlist",
        "handshake_file",
        "monitor_mode",
        "pmkid",
        "deauth_count",
        "capture_file",
        "target_essid",
        "ble",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["airgeddon"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_hcxdumptool_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("hcxdumptool")

    assert tool.run_command == "hcxdumptool --help"
    assert specs["hcxdumptool"].exposed is False
    assert "Wireless Attack" in specs["hcxdumptool"].blocked_reason
    assert records["hcxdumptool"].source_status == "source-reviewed"
    assert records["hcxdumptool"].unverified_parameters == ()
    assert records["hcxdumptool"].gap == ""
    assert any("ZerBea/hcxdumptool" in item for item in records["hcxdumptool"].evidence)

    params = adapter_parameter_names(tool, specs["hcxdumptool"])
    for expected in (
        "interface",
        "output_file",
        "channel",
        "frequency",
        "use_all_frequencies",
        "stay_time",
        "ack_frames",
        "list_interfaces",
        "list_interfaces_short",
        "interface_info",
        "bpf_file",
        "fake_time_clock",
        "real_time_display",
        "disable_terminal_size",
        "rcascan",
        "monitor_interface",
        "m2max",
        "associationmax",
        "disable_disassociation",
        "proberesponsetx",
        "essidlist",
        "error_max",
        "watchdog_max",
        "timeout_minutes",
        "exit_on_eapol",
        "daemonize",
        "help",
        "extended_help",
        "version",
    ):
        assert expected in params
    for removed in (
        "bssid",
        "essid",
        "wordlist",
        "handshake_file",
        "monitor_mode",
        "pmkid",
        "deauth_count",
        "capture_file",
        "target_essid",
        "ble",
    ):
        assert removed not in params

    preview = adapter_request_preview(
        tool,
        specs["hcxdumptool"],
        {
            "target": "ignored.example",
            "interface": "wlan0",
            "output_file": "capture.pcapng",
            "channel": "6a",
            "frequency": "2437",
            "use_all_frequencies": True,
            "stay_time": 5,
            "ack_frames": True,
            "list_interfaces": True,
            "list_interfaces_short": True,
            "interface_info": "wlan1",
            "bpf_file": "filter.bpf",
            "fake_time_clock": True,
            "real_time_display": 2,
            "disable_terminal_size": True,
            "rcascan": "active",
            "monitor_interface": "wlan2",
            "m2max": 3,
            "associationmax": 4,
            "disable_disassociation": True,
            "proberesponsetx": 2,
            "essidlist": "essids.txt",
            "error_max": 9,
            "watchdog_max": 60,
            "timeout_minutes": 15,
            "exit_on_eapol": 1,
            "daemonize": True,
            "help": True,
            "extended_help": True,
            "version": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "-i wlan0 -w capture.pcapng -c 6a -f 2437 -F -t 5 -A -L -l "
        "-I wlan1 --bpf filter.bpf --ftc --rds 2 --rdt --rcascan active "
        "-m wlan2 --m2max 3 --associationmax 4 --disable_disassociation "
        "--proberesponsetx 2 --essidlist essids.txt --errormax 9 "
        "--watchdogmax 60 --tot 15 --exitoneapol 1 --daemonize -h --help -v"
    )
    assert preview["executable"] is False


def test_hcxtools_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("hcxtools")

    assert tool.run_command == "hcxpcapngtool --help"
    assert specs["hcxtools"].exposed is False
    assert "Wireless Attack" in specs["hcxtools"].blocked_reason
    assert records["hcxtools"].source_status == "source-reviewed"
    assert records["hcxtools"].unverified_parameters == ()
    assert records["hcxtools"].gap == ""
    assert any("ZerBea/hcxtools" in item for item in records["hcxtools"].evidence)

    params = adapter_parameter_names(tool, specs["hcxtools"])
    for expected in (
        "input_file",
        "output_hash",
        "output_hash_ftpsk",
        "essid_wordlist",
        "proberequest_wordlist",
        "identity_file",
        "username_file",
        "device_info_file",
        "convert_all",
        "eapol_timeout",
        "nonce_error_corrections",
        "ignore_ie",
        "max_essids",
        "eapmd5_file",
        "eapmd5_john_file",
        "eapleap_file",
        "tacacs_plus_file",
        "nmea_in",
        "nmea_out",
        "csv_file",
        "log_file",
        "raw_out",
        "raw_in",
        "lts_file",
        "pmkid_client_file",
        "deprecated_pmkid_file",
        "deprecated_hccapx_file",
        "deprecated_hccap_file",
        "deprecated_john_file",
        "prefix",
        "add_timestamp",
        "help",
        "version",
    ):
        assert expected in params
    for removed in (
        "interface",
        "bssid",
        "essid",
        "channel",
        "wordlist",
        "handshake_file",
        "monitor_mode",
        "pmkid",
        "deauth_count",
        "capture_file",
        "target_essid",
        "ble",
    ):
        assert removed not in params

    preview = adapter_request_preview(
        tool,
        specs["hcxtools"],
        {
            "target": "ignored.example",
            "input_file": "capture.pcapng",
            "output_hash": "hashes.22000",
            "output_hash_ftpsk": "hashes.37100",
            "essid_wordlist": "essids.txt",
            "proberequest_wordlist": "proberequests.txt",
            "identity_file": "identities.txt",
            "username_file": "users.txt",
            "device_info_file": "devices.txt",
            "convert_all": True,
            "eapol_timeout": 5000,
            "nonce_error_corrections": 8,
            "ignore_ie": True,
            "max_essids": 3,
            "eapmd5_file": "eapmd5.4800",
            "eapmd5_john_file": "eapmd5.john",
            "eapleap_file": "leap.5500",
            "tacacs_plus_file": "tacacs.16100",
            "nmea_in": "in.nmea",
            "nmea_out": "out.nmea",
            "csv_file": "aps.csv",
            "log_file": "convert.log",
            "raw_out": "frames.raw",
            "raw_in": "frames-in.raw",
            "lts_file": "sync.lts",
            "pmkid_client_file": "client.22000",
            "deprecated_pmkid_file": "old.pmkid",
            "deprecated_hccapx_file": "old.hccapx",
            "deprecated_hccap_file": "old.hccap",
            "deprecated_john_file": "old.john",
            "prefix": "out/prefix",
            "add_timestamp": True,
            "help": True,
            "version": True,
        },
    )
    assert preview["target"] == "capture.pcapng"
    assert preview["options"] == (
        "-o hashes.22000 -f hashes.37100 -E essids.txt -R proberequests.txt "
        "-I identities.txt -U users.txt -D devices.txt --all --eapoltimeout 5000 "
        "--nonce-error-corrections 8 --ignore-ie --max-essids 3 "
        "--eapmd5 eapmd5.4800 --eapmd5-john eapmd5.john --eapleap leap.5500 "
        "--tacacs-plus tacacs.16100 --nmea-in in.nmea --nmea-out out.nmea "
        "--csv aps.csv --log convert.log --raw-out frames.raw "
        "--raw-in frames-in.raw --lts sync.lts --pmkid-client client.22000 "
        "--pmkid old.pmkid --hccapx old.hccapx --hccap old.hccap "
        "--john old.john --prefix out/prefix --add-timestamp -h -v"
    )
    assert preview["executable"] is False


def test_bettercap_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("bettercap")

    assert tool.run_command == "sudo bettercap --help"
    assert specs["bettercap"].exposed is False
    assert "Wireless Attack" in specs["bettercap"].blocked_reason
    assert records["bettercap"].source_status == "source-reviewed"
    assert records["bettercap"].unverified_parameters == ()
    assert records["bettercap"].gap == ""
    assert any("bettercap/bettercap" in item for item in records["bettercap"].evidence)

    params = adapter_parameter_names(tool, specs["bettercap"])
    for expected in (
        "iface",
        "gateway_override",
        "autostart",
        "caplet",
        "eval_commands",
        "debug",
        "silent",
        "no_colors",
        "no_history",
        "env_file",
        "cpu_profile",
        "mem_profile",
        "caplets_path",
        "script",
        "pcap_buf_size",
        "version",
    ):
        assert expected in params
    for removed in (
        "ports",
        "scan_type",
        "service_version",
        "os_detection",
        "default_scripts",
        "timing",
        "top_ports",
        "rate",
        "interface",
        "bssid",
        "essid",
        "channel",
        "wordlist",
        "handshake_file",
        "monitor_mode",
        "pmkid",
        "deauth_count",
        "capture_file",
        "target_essid",
        "ble",
        "scan_depth",
        "timeout",
        "user_agent",
        "output_file",
        "json_output",
    ):
        assert removed not in params

    preview = adapter_request_preview(
        tool,
        specs["bettercap"],
        {
            "target": "ignored.example",
            "iface": "wlan0",
            "gateway_override": "192.168.1.1",
            "autostart": "events.stream,net.probe",
            "caplet": "wifi.cap",
            "eval_commands": "set wifi.interface wlan0; wifi.recon on",
            "debug": True,
            "silent": True,
            "no_colors": True,
            "no_history": True,
            "env_file": "env.json",
            "cpu_profile": "cpu.prof",
            "mem_profile": "mem.prof",
            "caplets_path": "caplets",
            "script": "session.js",
            "pcap_buf_size": 4096,
            "version": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "-iface wlan0 -gateway-override 192.168.1.1 "
        "-autostart events.stream,net.probe -caplet wifi.cap "
        "-eval 'set wifi.interface wlan0; wifi.recon on' -debug -silent "
        "-no-colors -no-history -env-file env.json -cpu-profile cpu.prof "
        "-mem-profile mem.prof -caplets-path caplets -script session.js "
        "-pcap-buf-size 4096 -version"
    )
    assert preview["executable"] is False


def test_pyshell_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("pyshell")

    assert tool.run_command == "cd Pyshell && ./Pyshell"
    assert specs["pyshell"].exposed is False
    assert "Remote Administration (RAT)" in specs["pyshell"].blocked_reason
    assert records["pyshell"].source_status == "source-reviewed"
    assert records["pyshell"].unverified_parameters == ()
    assert records["pyshell"].gap == ""
    assert any("knassar702/Pyshell" in item for item in records["pyshell"].evidence)

    params = adapter_parameter_names(tool, specs["pyshell"])
    for removed in (
        "lhost",
        "lport",
        "session_id",
        "listener",
        "protocol",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["pyshell"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_debinject_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("debinject")

    assert tool.run_command == "cd Debinject && python debinject.py"
    assert specs["debinject"].exposed is False
    assert "DANGEROUS" in specs["debinject"].blocked_reason
    assert records["debinject"].source_status == "source-reviewed"
    assert records["debinject"].unverified_parameters == ()
    assert records["debinject"].gap == ""
    assert any("UndeadSec/Debinject" in item for item in records["debinject"].evidence)

    params = adapter_parameter_names(tool, specs["debinject"])
    for removed in (
        "payload_type",
        "platform",
        "architecture",
        "lhost",
        "lport",
        "format",
        "encoder",
        "output_file",
        "stager",
        "listener_name",
        "apk_name",
        "bundle_id",
        "sign_apk",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["debinject"],
        {"target": "ignored.deb", "interactive": True},
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_pixload_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("pixload")

    assert tool.run_command == "cd pixload && ls"
    assert specs["pixload"].exposed is False
    assert "DANGEROUS" in specs["pixload"].blocked_reason
    assert records["pixload"].source_status == "source-reviewed"
    assert records["pixload"].unverified_parameters == ()
    assert records["pixload"].gap == ""
    assert any("sighook/pixload" in item or "chinarulezzz/pixload" in item for item in records["pixload"].evidence)

    params = adapter_parameter_names(tool, specs["pixload"])
    for expected in ("tool", "payload", "pixel_width", "pixel_height", "section", "help", "version"):
        assert expected in params
    for removed in (
        "payload_type",
        "platform",
        "architecture",
        "lhost",
        "lport",
        "format",
        "encoder",
        "output_file",
        "stager",
        "listener_name",
        "apk_name",
        "bundle_id",
        "sign_apk",
    ):
        assert removed not in params

    preview = adapter_request_preview(
        tool,
        specs["pixload"],
        {
            "target": "payload.jpg",
            "tool": "jpg",
            "section": "com",
            "payload": "<script src=//example.com></script>",
            "pixel_width": 64,
            "pixel_height": 32,
            "version": True,
            "help": True,
        },
    )
    assert preview["target"] == "payload.jpg"
    assert preview["options"] == (
        "pixload-jpg -S com -W 64 -H 32 "
        "-P '<script src=//example.com></script>' -v -h"
    )
    assert preview["executable"] is False


def test_keydroid_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("keydroid")

    assert tool.run_command == "cd keydroid && bash keydroid.sh"
    assert specs["keydroid"].exposed is False
    assert "classified DANGEROUS" in specs["keydroid"].blocked_reason
    assert records["keydroid"].source_status == "source-reviewed"
    assert records["keydroid"].unverified_parameters == ()
    assert records["keydroid"].gap == ""
    assert any("F4dl0/keydroid" in item for item in records["keydroid"].evidence)

    params = adapter_parameter_names(tool, specs["keydroid"])
    for removed in (
        "apk_path",
        "package_name",
        "device_id",
        "spawn",
        "lhost",
        "lport",
        "payload_type",
        "platform",
        "architecture",
        "format",
        "encoder",
        "output_file",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["keydroid"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_mysms_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("mysms")

    assert tool.run_command == "cd mysms && bash mysms.sh"
    assert specs["mysms"].exposed is False
    assert "classified DANGEROUS" in specs["mysms"].blocked_reason
    assert records["mysms"].source_status == "source-reviewed"
    assert records["mysms"].unverified_parameters == ()
    assert records["mysms"].gap == ""
    assert any("papusingh2sms/mysms" in item for item in records["mysms"].evidence)

    params = adapter_parameter_names(tool, specs["mysms"])
    for removed in (
        "apk_path",
        "package_name",
        "device_id",
        "spawn",
        "lhost",
        "lport",
        "payload_type",
        "platform",
        "architecture",
        "format",
        "encoder",
        "output_file",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["mysms"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_lockphish_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("lockphish")

    assert tool.run_command == "cd lockphish && bash lockphish.sh"
    assert specs["lockphish"].exposed is False
    assert "classified DANGEROUS" in specs["lockphish"].blocked_reason
    assert records["lockphish"].source_status == "source-reviewed"
    assert records["lockphish"].unverified_parameters == ()
    assert records["lockphish"].gap == ""
    assert any("JasonJerry/lockphish" in item for item in records["lockphish"].evidence)

    params = adapter_parameter_names(tool, specs["lockphish"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "apk_path",
        "package_name",
        "device_id",
        "spawn",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["lockphish"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_droidcam_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("droidcam")

    assert tool.run_command == "cd WishFish && sudo bash wishfish.sh"
    assert specs["droidcam"].exposed is False
    assert "classified DANGEROUS" in specs["droidcam"].blocked_reason
    assert records["droidcam"].source_status == "source-reviewed"
    assert records["droidcam"].unverified_parameters == ()
    assert records["droidcam"].gap == ""
    assert any("kinghacker0/WishFish" in item for item in records["droidcam"].evidence)

    params = adapter_parameter_names(tool, specs["droidcam"])
    for removed in (
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
        "output_dir",
        "apk_path",
        "package_name",
        "device_id",
        "spawn",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["droidcam"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_evilapp_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("evilapp")

    assert tool.run_command == "cd EvilApp && bash evilapp.sh"
    assert specs["evilapp"].exposed is False
    assert "classified DANGEROUS" in specs["evilapp"].blocked_reason
    assert records["evilapp"].source_status == "source-reviewed"
    assert records["evilapp"].unverified_parameters == ()
    assert records["evilapp"].gap == ""
    assert any("crypticterminal/EvilApp" in item for item in records["evilapp"].evidence)

    params = adapter_parameter_names(tool, specs["evilapp"])
    for removed in (
        "apk_path",
        "package_name",
        "device_id",
        "spawn",
        "payload_type",
        "platform",
        "architecture",
        "lhost",
        "lport",
        "format",
        "encoder",
        "output_file",
        "template",
        "landing_url",
        "listener_host",
        "listener_port",
        "tunnel",
        "domain",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["evilapp"],
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is False


def test_eviltwin_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("eviltwin")

    assert tool.run_command == "cd fakeap && sudo bash fakeap.sh"
    assert specs["eviltwin"].exposed is False
    assert "Wireless Attack" in specs["eviltwin"].blocked_reason
    assert records["eviltwin"].source_status == "source-reviewed"
    assert records["eviltwin"].unverified_parameters == ()
    assert records["eviltwin"].gap == ""
    assert any("Z4nzu/fakeap" in item for item in records["eviltwin"].evidence)

    params = adapter_parameter_names(tool, specs["eviltwin"])
    for removed in (
        "redact",
        "since_commit",
        "interface",
        "bssid",
        "essid",
        "channel",
        "wordlist",
        "handshake_file",
        "monitor_mode",
    ):
        assert removed not in params
    assert "action" in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["eviltwin"],
        {
            "target": "ignored.example",
            "action": "stop",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == "--stop"
    assert preview["executable"] is False


def test_fastssh_source_reviewed_interactive_policy_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("fastssh")

    assert tool.run_command == "cd fastssh && sudo bash fastssh.sh --scan"
    assert specs["fastssh"].exposed is False
    assert "Wireless Attack" in specs["fastssh"].blocked_reason
    assert records["fastssh"].source_status == "source-reviewed"
    assert records["fastssh"].unverified_parameters == ()
    assert records["fastssh"].gap == ""
    assert any("Z4nzu/fastssh" in item for item in records["fastssh"].evidence)

    params = adapter_parameter_names(tool, specs["fastssh"])
    for removed in (
        "ports",
        "scan_type",
        "service_version",
        "os_detection",
        "default_scripts",
        "timing",
        "top_ports",
        "rate",
        "interface",
        "bssid",
        "essid",
        "channel",
        "wordlist",
        "handshake_file",
        "monitor_mode",
    ):
        assert removed not in params
    assert "mode" in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["fastssh"],
        {
            "target": "ignored.example",
            "mode": "bruteforcer",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == "--bruteforcer"
    assert preview["executable"] is False


def test_howmanypeople_source_reviewed_policy_only_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("howmanypeople")

    assert tool.run_command == "howmanypeoplearearound"
    assert specs["howmanypeople"].exposed is False
    assert "Wireless Attack" in specs["howmanypeople"].blocked_reason
    assert records["howmanypeople"].source_status == "source-reviewed"
    assert records["howmanypeople"].unverified_parameters == ()
    assert records["howmanypeople"].gap == ""
    assert any("howmanypeoplearearound" in item for item in records["howmanypeople"].evidence)

    params = adapter_parameter_names(tool, specs["howmanypeople"])
    for expected in (
        "adapter",
        "analyze",
        "scantime",
        "output_file",
        "verbose",
        "number",
        "json_output",
        "nearby",
        "nocorrection",
        "loop",
        "sort",
    ):
        assert expected in params
    for removed in (
        "interface",
        "bssid",
        "essid",
        "channel",
        "wordlist",
        "handshake_file",
        "monitor_mode",
        "timeout",
        "user_agent",
    ):
        assert removed not in params

    preview = adapter_request_preview(
        tool,
        specs["howmanypeople"],
        {
            "target": "ignored.example",
            "adapter": "wlan0",
            "analyze": "scan.json",
            "scantime": 20,
            "output_file": "people.json",
            "verbose": True,
            "number": True,
            "json_output": True,
            "nearby": True,
            "nocorrection": True,
            "loop": True,
            "sort": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == (
        "--adapter wlan0 --analyze scan.json --scantime 20 --out people.json "
        "--verbose --number --jsonprint --nearby --nocorrection --loop --sort"
    )
    assert preview["executable"] is False


def test_rvuln_source_reviewed_interactive_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("rvuln")

    assert tool.run_command == "cd RVuln && ./target/release/RVuln"
    assert specs["rvuln"].requires_confirmation is True
    assert records["rvuln"].source_status == "source-reviewed"
    assert records["rvuln"].unverified_parameters == ()
    assert records["rvuln"].gap == ""
    assert any("yangr0/RVuln" in item for item in records["rvuln"].evidence)

    params = adapter_parameter_names(tool, specs["rvuln"])
    for removed in (
        "extensions",
        "follow_redirects",
        "json_output",
        "match_codes",
        "output_file",
        "proxy",
        "recursive",
        "scan_depth",
        "threads",
        "timeout",
        "user_agent",
        "wordlist",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["rvuln"],
        {
            "target": "https://ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""
    assert preview["executable"] is True
    assert preview["confirm_authorized"] is True

def test_wireshark_source_reviewed_interactive_only(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("wireshark")

    assert tool.run_command == "sudo wireshark"
    assert records["wireshark"].source_status == "source-reviewed"
    assert records["wireshark"].unverified_parameters == ()
    assert records["wireshark"].gap == ""
    assert any("wireshark.org" in item for item in records["wireshark"].evidence)

    params = adapter_parameter_names(tool, specs["wireshark"])
    for removed in (
        "default_scripts",
        "extract",
        "os_detection",
        "output_dir",
        "plugin",
        "ports",
        "profile",
        "rate",
        "scan_type",
        "service_version",
        "timing",
        "top_ports",
    ):
        assert removed not in params
    assert "interactive" in params

    preview = adapter_request_preview(
        tool,
        specs["wireshark"],
        {
            "target": "ignored.pcapng",
            "interactive": True,
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == ""


def test_bulk_extractor_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("bulk-extractor")

    assert tool.run_command == "bulk_extractor {target}"
    assert records["bulk-extractor"].source_status == "source-reviewed"
    assert records["bulk-extractor"].unverified_parameters == ()
    assert records["bulk-extractor"].gap == ""
    assert any("bulk_extractor.cpp" in item for item in records["bulk-extractor"].evidence)

    params = adapter_parameter_names(tool, specs["bulk-extractor"])
    for removed in ("extract", "plugin", "profile"):
        assert removed not in params
    for expected in (
        "output_dir",
        "banner_file",
        "alert_list",
        "stop_list",
        "sampling",
        "find_patterns",
        "find_files",
        "context_window",
        "page_size",
        "margin_size",
        "threads",
        "max_depth",
        "scanner_dirs",
        "recursive",
        "settings",
        "scan_range",
        "page_start",
        "exclusive_scanner",
        "enabled_scanners",
        "disabled_scanners",
        "quiet",
        "no_notify",
        "legacy_notification",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["bulk-extractor"],
        {
            "target": "evidence.E01",
            "output_dir": "case-out",
            "banner_file": "banner.txt",
            "alert_list": "alerts.txt",
            "stop_list": "stops.txt",
            "sampling": "0.1:2",
            "find_patterns": "secret api-key",
            "find_files": "regex.txt",
            "context_window": 64,
            "page_size": "16M",
            "margin_size": "4096",
            "threads": 4,
            "max_depth": 3,
            "scanner_dirs": "plugins extra",
            "recursive": True,
            "settings": "hash_alg=sha1",
            "scan_range": "1024-4096",
            "page_start": 2,
            "exclusive_scanner": "email",
            "enabled_scanners": "email url",
            "disabled_scanners": "gps",
            "quiet": True,
            "no_notify": True,
            "legacy_notification": True,
        },
    )
    assert preview["target"] == "evidence.E01"
    assert preview["options"] == (
        "-o case-out -b banner.txt -r alerts.txt -w stops.txt -s 0.1:2 "
        "-f secret -f api-key -F regex.txt -C 64 -G 16M -g 4096 -j 4 "
        "-M 3 -P plugins -P extra -R -S hash_alg=sha1 -Y 1024-4096 "
        "-z 2 -E email -e email -e url -x gps -q -0 -1"
    )


def test_autopsy_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("autopsy")

    assert tool.run_command == "sudo autopsy"
    assert records["autopsy"].source_status == "source-reviewed"
    assert records["autopsy"].unverified_parameters == ()
    assert records["autopsy"].gap == ""
    assert any("autopsy" in item.lower() for item in records["autopsy"].evidence)

    params = adapter_parameter_names(tool, specs["autopsy"])
    for removed in ("extract", "output_dir", "plugin", "profile"):
        assert removed not in params
    for expected in (
        "use_cookies",
        "no_cookies",
        "evidence_locker",
        "live_device",
        "live_filesystem",
        "live_mount",
        "port",
        "remote_addr",
    ):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["autopsy"],
        {
            "use_cookies": True,
            "evidence_locker": "/cases",
            "live_device": "/dev/sda1",
            "live_filesystem": "ext4",
            "live_mount": "/mnt/root",
            "port": 8888,
            "remote_addr": "10.1.34.19",
        },
    )
    assert preview["target"] == "10.1.34.19"
    assert preview["options"] == "-c -d /cases -i /dev/sda1 ext4 /mnt/root -p 8888"


def test_guymager_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("guymager")

    assert tool.run_command == "sudo guymager"
    assert records["guymager"].source_status == "source-reviewed"
    assert records["guymager"].unverified_parameters == ()
    assert records["guymager"].gap == ""
    assert any("guymager" in item.lower() for item in records["guymager"].evidence)

    params = adapter_parameter_names(tool, specs["guymager"])
    for removed in ("extract", "output_dir", "plugin", "profile"):
        assert removed not in params
    for expected in ("log_file", "config_file"):
        assert expected in params

    preview = adapter_request_preview(
        tool,
        specs["guymager"],
        {
            "target": "ignored.raw",
            "log_file": "guymager.log",
            "config_file": "guymager.cfg",
        },
    )
    assert preview["target"] == ""
    assert preview["options"] == "log=guymager.log cfg=guymager.cfg"


def test_toolsley_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }
    tool = registry.get_tool("toolsley")

    assert "hashlib.sha256(sys.argv[1].encode())" in tool.run_command
    assert records["toolsley"].source_status == "source-reviewed"
    assert records["toolsley"].unverified_parameters == ()
    assert records["toolsley"].gap == ""
    assert any("hashlib.sha256" in item for item in records["toolsley"].evidence)

    params = adapter_parameter_names(tool, specs["toolsley"])
    for removed in (
        "attack_mode",
        "extensions",
        "extract",
        "follow_redirects",
        "hash_file",
        "hash_type",
        "match_codes",
        "max_length",
        "min_length",
        "output_dir",
        "output_file",
        "plugin",
        "profile",
        "proxy",
        "recursive",
        "threads",
        "wordlist",
    ):
        assert removed not in params
    assert "text" in params

    preview = adapter_request_preview(
        tool,
        specs["toolsley"],
        {
            "text": "hello",
        },
    )
    assert preview["target"] == "hello"
    assert preview["options"] == ""


