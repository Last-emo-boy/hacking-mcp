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

def test_anonymity_and_wordlist_source_reviewed_previews(registry, safety):
    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}

    anonsurf = adapter_request_preview(
        registry.get_tool("anonsurf"),
        specs["anonsurf"],
        {"action": "change"},
    )
    assert anonsurf["target"] == ""
    assert anonsurf["options"] == "change"

    multitor = adapter_request_preview(
        registry.get_tool("multitor"),
        specs["multitor"],
        {
            "init_instances": 2,
            "user": "debian-tor",
            "socks_port": "9000",
            "control_port": 9900,
            "proxy": "privoxy",
            "haproxy": True,
        },
    )
    assert multitor["options"] == (
        "--init 2 --user debian-tor --socks-port 9000 "
        "--control-port 9900 --proxy privoxy --haproxy"
    )

    cupp = adapter_request_preview(
        registry.get_tool("cupp"),
        specs["cupp"],
        {"quiet": True, "improve_file": "base.txt"},
    )
    assert cupp["options"] == "-q -w base.txt"

    wlcreator = adapter_request_preview(
        registry.get_tool("wlcreator"),
        specs["wlcreator"],
        {"length": 8},
    )
    assert wlcreator["options"] == "8"


def test_cloud_security_adapters_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    for tool_name in {"prowler", "scoutsuite", "pacu", "trivy"}:
        assert records[tool_name].source_status == "source-reviewed"
        assert records[tool_name].unverified_parameters == ()
        assert records[tool_name].gap == ""

    assert any("prowler-cloud/prowler" in item for item in records["prowler"].evidence)
    assert any("nccgroup/ScoutSuite" in item for item in records["scoutsuite"].evidence)
    assert any("RhinoSecurityLabs/pacu" in item for item in records["pacu"].evidence)
    assert any("aquasecurity/trivy" in item for item in records["trivy"].evidence)

    assert "provider" not in adapter_parameter_names(
        registry.get_tool("prowler"),
        specs["prowler"],
    )
    assert "region" not in adapter_parameter_names(
        registry.get_tool("scoutsuite"),
        specs["scoutsuite"],
    )
    assert "profile" not in adapter_parameter_names(
        registry.get_tool("trivy"),
        specs["trivy"],
    )
    assert "rhost" not in adapter_parameter_names(
        registry.get_tool("pacu"),
        specs["pacu"],
    )


def test_cloud_security_source_reviewed_previews(registry, safety):
    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}

    prowler = adapter_request_preview(
        registry.get_tool("prowler"),
        specs["prowler"],
        {
            "target": "aws",
            "profile": "prod",
            "region": "us-east-1",
            "services": "s3,ec2",
            "severity": "high critical",
            "checks": "iam_user_no_policies",
            "excluded_checks": "s3_bucket_public_access",
            "excluded_services": "cloudtrail",
            "output_formats": "json,csv",
            "output_directory": "out",
            "output_filename": "report",
            "list_services": True,
            "no_banner": True,
            "log_level": "INFO",
        },
    )
    assert prowler["target"] == "aws"
    assert prowler["options"] == (
        "--profile prod --region us-east-1 --service s3 ec2 "
        "--severity high critical --check iam_user_no_policies "
        "--excluded-check s3_bucket_public_access "
        "--excluded-service cloudtrail --output-formats json csv "
        "--output-directory out --output-filename report --list-services "
        "--no-banner --log-level INFO"
    )

    scoutsuite = adapter_request_preview(
        registry.get_tool("scoutsuite"),
        specs["scoutsuite"],
        {
            "target": "aws",
            "profile": "prod",
            "regions": "us-east-1,us-west-2",
            "excluded_regions": "eu-west-1",
            "services": "s3 iam",
            "skipped_services": "cloudtrail",
            "result_format": "json",
            "report_dir": "reports",
            "report_name": "aws-audit",
            "fetch_local": True,
            "force_write": True,
            "no_browser": True,
            "max_workers": 8,
            "max_rate": 10,
        },
    )
    assert scoutsuite["target"] == "aws"
    assert scoutsuite["options"] == (
        "--profile prod --regions us-east-1 us-west-2 "
        "--exclude-regions eu-west-1 --services s3 iam --skip cloudtrail "
        "--result-format json --report-dir reports --report-name aws-audit "
        "--local --force --no-browser --max-workers 8 --max-rate 10"
    )

    pacu = adapter_request_preview(
        registry.get_tool("pacu"),
        specs["pacu"],
        {
            "session": "lab",
            "module_name": "iam__enum_users_roles_policies_groups",
            "module_args": "--regions us-east-1",
            "execute_module": True,
            "set_regions": "us-east-1 us-west-2",
            "whoami": True,
            "quiet": True,
        },
    )
    assert pacu["target"] == ""
    assert pacu["options"] == (
        "--session lab --module-name iam__enum_users_roles_policies_groups "
        "--module-args '--regions us-east-1' --exec "
        "--set-regions us-east-1 us-west-2 --whoami --quiet"
    )

    trivy = adapter_request_preview(
        registry.get_tool("trivy"),
        specs["trivy"],
        {
            "target": "alpine:3.19",
            "severity": "HIGH,CRITICAL",
            "output_format": "json",
            "output_file": "trivy.json",
            "ignore_unfixed": True,
            "scanners": "vuln,secret",
            "skip_dirs": "vendor",
            "offline_scan": True,
            "timeout": "5m",
            "quiet": True,
        },
    )
    assert trivy["target"] == "alpine:3.19"
    assert trivy["options"] == (
        "image --severity HIGH,CRITICAL --format json --output trivy.json "
        "--ignore-unfixed --scanners vuln,secret --skip-dirs vendor "
        "--offline-scan --timeout 5m --quiet"
    )


def test_responder_kerbrute_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    for tool_name in {"responder", "kerbrute"}:
        assert records[tool_name].source_status == "source-reviewed"
        assert records[tool_name].unverified_parameters == ()
        assert records[tool_name].gap == ""

    assert any("lgandx/Responder" in item for item in records["responder"].evidence)
    assert any("ropnop/kerbrute" in item for item in records["kerbrute"].evidence)

    responder_params = adapter_parameter_names(
        registry.get_tool("responder"),
        specs["responder"],
    )
    assert "domain" not in responder_params
    assert "analyze" in responder_params
    assert "dhcpv6" in responder_params

    kerbrute_params = adapter_parameter_names(
        registry.get_tool("kerbrute"),
        specs["kerbrute"],
    )
    assert "passwords_file" not in kerbrute_params
    assert "dc" in kerbrute_params
    assert "users_file" in kerbrute_params

    responder = adapter_request_preview(
        registry.get_tool("responder"),
        specs["responder"],
        {
            "target": "eth0",
            "analyze": True,
            "external_ip": "10.0.0.5",
            "external_ipv6": "fe80::1",
            "rdnss": True,
            "dnssl_domain": "corp.local",
            "ttl": "1e",
            "answer_name": "wpad",
            "dhcp": True,
            "dhcp_dns": True,
            "dhcpv6": True,
            "wpad": True,
            "force_wpad_auth": True,
            "proxy_auth": True,
            "upstream_proxy": "127.0.0.1:8080",
            "basic": True,
            "lm": True,
            "disable_ess": True,
            "error_code": True,
            "verbose": True,
            "quiet": True,
            "local_ip": "10.0.0.20",
        },
    )
    assert responder["target"] == "eth0"
    assert responder["options"] == (
        "-A -e 10.0.0.5 -6 fe80::1 --rdnss --dnssl corp.local "
        "-t 1e -N wpad -d -D --dhcpv6 -w -F -P -u 127.0.0.1:8080 "
        "-b --lm --disable-ess -E -v -Q -i 10.0.0.20"
    )

    kerbrute = adapter_request_preview(
        registry.get_tool("kerbrute"),
        specs["kerbrute"],
        {
            "target": "corp.local",
            "dc": "dc.corp.local",
            "output_file": "kerbrute.log",
            "verbose": True,
            "safe": True,
            "threads": 20,
            "delay": 100,
            "downgrade": True,
            "hash_file": "asrep.txt",
            "users_file": "users.txt",
        },
    )
    assert kerbrute["target"] == "corp.local"
    assert kerbrute["options"] == (
        "--dc dc.corp.local -o kerbrute.log -v --safe -t 20 --delay 100 "
        "--downgrade --hash-file asrep.txt users.txt"
    )


def test_impacket_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["impacket"].source_status == "source-reviewed"
    assert records["impacket"].unverified_parameters == ()
    assert records["impacket"].gap == ""
    assert any("fortra/impacket" in item for item in records["impacket"].evidence)

    params = adapter_parameter_names(registry.get_tool("impacket"), specs["impacket"])
    assert "domain" not in params
    assert "collection_method" not in params
    assert "input_file" in params
    assert "aes_key" in params

    preview = adapter_request_preview(
        registry.get_tool("impacket"),
        specs["impacket"],
        {
            "target": "CORP/alice:Passw0rd@fileserver",
            "input_file": "commands.txt",
            "output_file": "smb.log",
            "debug": True,
            "timestamp": True,
            "hashes": "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
            "no_pass": True,
            "kerberos": True,
            "aes_key": "001122",
            "dc_ip": "10.0.0.10",
            "target_ip": "10.0.0.20",
            "port": "445",
        },
    )
    assert preview["target"] == "CORP/alice:Passw0rd@fileserver"
    assert preview["options"] == (
        "-inputfile commands.txt -outputfile smb.log -debug -ts "
        "-hashes aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c "
        "-no-pass -k -aesKey 001122 -dc-ip 10.0.0.10 -target-ip 10.0.0.20 "
        "-port 445"
    )


def test_certipy_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["certipy"].source_status == "source-reviewed"
    assert records["certipy"].unverified_parameters == ()
    assert records["certipy"].gap == ""
    assert any("ly4k/Certipy" in item for item in records["certipy"].evidence)

    params = adapter_parameter_names(registry.get_tool("certipy"), specs["certipy"])
    assert "domain" not in params
    assert "username" not in params
    assert "interface" not in params
    assert "collection_method" not in params
    assert "sources" not in params
    assert "passive" not in params
    assert "resolvers" not in params
    assert "api_key" not in params
    assert "output_file" not in params
    assert "users_file" not in params
    assert "passwords_file" not in params
    assert "local_auth" not in params
    assert "dc_host" in params
    assert "target_host" in params
    assert "ldap_simple_auth" in params
    assert "output_prefix" in params

    preview = adapter_request_preview(
        registry.get_tool("certipy"),
        specs["certipy"],
        {
            "target": "alice@corp.local",
            "password": "Passw0rd!",
            "hashes": "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
            "kerberos": True,
            "aes_key": "001122",
            "no_pass": True,
            "dc_ip": "10.0.0.10",
            "dc_host": "dc.corp.local",
            "target_ip": "10.0.0.20",
            "target_host": "ca.corp.local",
            "nameserver": "10.0.0.53",
            "dns_tcp": True,
            "timeout": 15,
            "ldap_scheme": "ldap",
            "ldap_port": 389,
            "no_ldap_channel_binding": True,
            "no_ldap_signing": True,
            "ldap_simple_auth": True,
            "ldap_user_dn": "CN=Alice,CN=Users,DC=corp,DC=local",
            "text": True,
            "stdout": True,
            "json_output": True,
            "csv": True,
            "output_prefix": "certipy-find",
            "enabled": True,
            "dc_only": True,
            "vulnerable": True,
            "oids": True,
            "hide_admins": True,
            "sid": "S-1-5-21-1-2-3-1100",
            "dn": "CN=Alice,CN=Users,DC=corp,DC=local",
        },
    )
    assert preview["target"] == "alice@corp.local"
    assert preview["options"] == (
        "-p 'Passw0rd!' -hashes "
        "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c "
        "-k -aes 001122 -no-pass -dc-ip 10.0.0.10 -dc-host dc.corp.local "
        "-target-ip 10.0.0.20 -target ca.corp.local -ns 10.0.0.53 "
        "-dns-tcp -timeout 15 -ldap-scheme ldap -ldap-port 389 "
        "-no-ldap-channel-binding -no-ldap-signing -ldap-simple-auth "
        "-ldap-user-dn CN=Alice,CN=Users,DC=corp,DC=local -text -stdout "
        "-json -csv -output certipy-find -enabled -dc-only -vulnerable "
        "-oids -hide-admins -sid S-1-5-21-1-2-3-1100 "
        "-dn CN=Alice,CN=Users,DC=corp,DC=local"
    )


def test_bloodhound_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["bloodhound"].source_status == "source-reviewed"
    assert records["bloodhound"].unverified_parameters == ()
    assert records["bloodhound"].gap == ""
    assert any("dirkjanm/BloodHound.py" in item for item in records["bloodhound"].evidence)

    params = adapter_parameter_names(registry.get_tool("bloodhound"), specs["bloodhound"])
    assert "domain" not in params
    assert "dc_ip" not in params
    assert "interface" not in params
    assert "sources" not in params
    assert "passive" not in params
    assert "resolvers" not in params
    assert "api_key" not in params
    assert "output_file" not in params
    assert "json_output" not in params
    assert "ldap" not in params
    assert "smb" not in params
    assert "disable_llmnr" not in params
    assert "domain_controller" in params
    assert "auth_method" in params
    assert "zip_output" in params

    preview = adapter_request_preview(
        registry.get_tool("bloodhound"),
        specs["bloodhound"],
        {
            "target": "corp.local",
            "username": "alice",
            "password": "Passw0rd!",
            "kerberos": True,
            "hashes": "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
            "no_pass": True,
            "aes_key": "001122",
            "auth_method": "kerberos",
            "collection_method": "Default",
            "verbose": True,
            "nameserver": "10.0.0.53",
            "dns_tcp": True,
            "dns_timeout": 5,
            "domain_controller": "dc.corp.local",
            "global_catalog": "gc.corp.local",
            "workers": 20,
            "exclude_dcs": True,
            "disable_pooling": True,
            "disable_autogc": True,
            "zip_output": True,
            "computerfile": "computers.txt",
            "cachefile": "cache.json",
            "ldap_channel_binding": True,
            "use_ldaps": True,
            "output_prefix": "bloodhound",
        },
    )
    assert preview["target"] == "corp.local"
    assert preview["options"] == (
        "-u alice -p 'Passw0rd!' -k --hashes "
        "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c "
        "-no-pass -aesKey 001122 --auth-method kerberos -c Default -v "
        "-ns 10.0.0.53 --dns-tcp --dns-timeout 5 -dc dc.corp.local "
        "-gc gc.corp.local -w 20 --exclude-dcs --disable-pooling "
        "--disable-autogc --zip --computerfile computers.txt --cachefile "
        "cache.json --ldap-channel-binding --use-ldaps -op bloodhound"
    )


def test_netexec_source_reviewed_and_previewable(registry, safety):
    from hacking_mcp.mcp_tools.tool_adapters import adapter_parameter_names

    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    records = {
        record.tool_name: record
        for record in build_adapter_research_records(registry, safety)
    }

    assert records["netexec"].source_status == "source-reviewed"
    assert records["netexec"].unverified_parameters == ()
    assert records["netexec"].gap == ""
    assert any("Pennyw0rth/NetExec" in item for item in records["netexec"].evidence)

    params = adapter_parameter_names(registry.get_tool("netexec"), specs["netexec"])
    assert "ports" not in params
    assert "scan_type" not in params
    assert "service_version" not in params
    assert "os_detection" not in params
    assert "default_scripts" not in params
    assert "timing" not in params
    assert "top_ports" not in params
    assert "rate" not in params
    assert "dc_ip" not in params
    assert "nameserver" not in params
    assert "interface" not in params
    assert "collection_method" not in params
    assert "lhost" not in params
    assert "lport" not in params
    assert "session_id" not in params
    assert "listener" not in params
    assert "protocol" not in params
    assert "users_file" not in params
    assert "passwords_file" not in params
    assert "target_ip" not in params
    assert "dns_server" in params
    assert "module_options" in params
    assert "execute_cmd" in params

    preview = adapter_request_preview(
        registry.get_tool("netexec"),
        specs["netexec"],
        {
            "target": "10.0.0.0/24",
            "username": "alice",
            "password": "Passw0rd!",
            "hashes": "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
            "domain": "CORP",
            "local_auth": True,
            "kerberos": True,
            "use_kcache": True,
            "aes_key": "001122",
            "kdc_host": "dc.corp.local",
            "cred_id": "3",
            "ignore_pw_decoding": True,
            "no_bruteforce": True,
            "continue_on_success": True,
            "gfail_limit": 10,
            "ufail_limit": 3,
            "fail_limit": 2,
            "threads": 32,
            "timeout": 15,
            "jitter": "1s",
            "no_progress": True,
            "log_file": "nxc.log",
            "verbose": True,
            "force_ipv6": True,
            "dns_server": "10.0.0.53",
            "dns_tcp": True,
            "dns_timeout": 5,
            "module": "spooler",
            "module_options": "LISTENER=foo CMD=whoami",
            "list_modules": "smb",
            "show_module_options": True,
            "port": 445,
            "share": "C$",
            "smb_server_port": 445,
            "no_smbv1": True,
            "no_admin_check": True,
            "gen_relay_list": "relay.txt",
            "smb_timeout": 4,
            "shares": "read",
            "users": "alice",
            "groups": "Domain Admins",
            "pass_pol": True,
            "rid_brute": 500,
            "exec_method": "wmiexec",
            "execute_cmd": "whoami",
            "execute_ps": "Get-Process",
        },
    )
    assert preview["target"] == "10.0.0.0/24"
    assert preview["options"] == (
        "-u alice -p 'Passw0rd!' -H "
        "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c "
        "-d CORP --local-auth -k --use-kcache --aesKey 001122 "
        "--kdcHost dc.corp.local -id 3 --ignore-pw-decoding "
        "--no-bruteforce --continue-on-success --gfail-limit 10 "
        "--ufail-limit 3 --fail-limit 2 -t 32 --timeout 15 --jitter 1s "
        "--no-progress --log nxc.log --verbose -6 --dns-server 10.0.0.53 "
        "--dns-tcp --dns-timeout 5 -M spooler -o LISTENER=foo CMD=whoami "
        "-L smb --options --port 445 --share 'C$' --smb-server-port 445 "
        "--no-smbv1 --no-admin-check --gen-relay-list relay.txt "
        "--smb-timeout 4 --shares read --users alice --groups 'Domain Admins' "
        "--pass-pol --rid-brute 500 --exec-method wmiexec -x whoami "
        "-X Get-Process"
    )


@pytest.mark.asyncio
async def test_trivy_adapter_places_command_and_flags_before_target(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_trivy",
        {
            "target": "alpine:3.19",
            "command": "image",
            "severity": "HIGH,CRITICAL",
            "output_format": "json",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "trivy"
    assert request.target == "alpine:3.19"
    assert request.options == "image --severity HIGH,CRITICAL --format json"
    assert request.options_before_target is True


@pytest.mark.asyncio
async def test_ad_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_bloodhound",
        {
            "target": "corp.local",
            "username": "alice",
            "nameserver": "10.0.0.53",
            "domain_controller": "dc.corp.local",
            "collection_method": "Default",
            "zip_output": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "bloodhound"
    assert request.target == "corp.local"
    assert request.options == "-u alice -c Default -ns 10.0.0.53 -dc dc.corp.local --zip"


def test_blocked_adapter_stays_discoverable_without_toolcall(registry, safety):
    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    preview = adapter_request_preview(
        registry.get_tool("vegil"),
        specs["vegil"],
        {"target": "example.com", "action": "inject", "backdoor_path": "rootkit.bin"},
    )

    assert specs["vegil"].registered is False
    assert specs["vegil"].registration_state == "policy-blocked"
    assert "classified DANGEROUS" in specs["vegil"].blocked_reason
    assert preview["registered"] is False
    assert preview["options"] == "--inject rootkit.bin"
