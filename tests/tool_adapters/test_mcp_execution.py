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

@pytest.mark.asyncio
async def test_second_wave_named_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_nuclei",
        {
            "target": "https://example.test",
            "severity": "critical,high",
            "tags": "exposure",
            "headless": True,
            "workflows": "workflows/",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "nuclei"
    assert request.options == (
        "-disable-update-check -severity critical,high -tags exposure -w workflows/ -headless"
    )


@pytest.mark.asyncio
async def test_nuclei_version_invocation_does_not_require_target(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_nuclei",
        {
            "version": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "nuclei"
    assert request.target == ""
    assert request.options == "-version"
    assert request.target_required is False


@pytest.mark.asyncio
async def test_httpx_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_httpx",
        {
            "target": "https://example.test",
            "status_code": True,
            "title": True,
            "tech_detect": True,
            "content_length": True,
            "match_codes": "200,302",
            "filter_codes": "404",
            "threads": 25,
            "rate_limit": 100,
            "path": "/login",
            "follow_redirects": True,
            "proxy": "http://127.0.0.1:8080",
            "headers": "X-Test: 1",
            "method": "GET",
            "timeout": 5,
            "output_file": "httpx.jsonl",
            "json_output": True,
            "silent": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "httpx"
    assert request.options == (
        "-sc -title -td -cl -mc 200,302 -fc 404 -t 25 -rl 100 "
        "-path /login -fr -proxy http://127.0.0.1:8080 -H 'X-Test: 1' "
        "-x GET -timeout 5 -o httpx.jsonl -json -silent"
    )


@pytest.mark.asyncio
async def test_subfinder_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_subfinder",
        {
            "target": "example.test",
            "input_file": "domains.txt",
            "sources": "crtsh,github",
            "exclude_sources": "shodan",
            "all_sources": True,
            "recursive": True,
            "active": True,
            "resolvers": "1.1.1.1,8.8.8.8",
            "resolver_file": "resolvers.txt",
            "rate_limit": 50,
            "threads": 20,
            "timeout": 30,
            "max_time": 10,
            "output_file": "subdomains.txt",
            "json_output": True,
            "output_dir": "subfinder-out",
            "collect_sources": True,
            "include_ip": True,
            "config_file": "config.yaml",
            "provider_config": "providers.yaml",
            "proxy": "http://127.0.0.1:8080",
            "silent": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "subfinder"
    assert request.options == (
        "-dL domains.txt -s crtsh,github -es shodan -all -recursive "
        "-active -r 1.1.1.1,8.8.8.8 -rL resolvers.txt -rl 50 -t 20 "
        "-timeout 30 -max-time 10 -o subdomains.txt -oJ -oD subfinder-out "
        "-cs -oI -config config.yaml -pc providers.yaml "
        "-proxy http://127.0.0.1:8080 -silent"
    )


@pytest.mark.asyncio
async def test_theharvester_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_theharvester",
        {
            "target": "example.test",
            "sources": "bing,crtsh",
            "limit": 100,
            "start": 10,
            "proxies": True,
            "shodan": True,
            "screenshot": "shots",
            "dns_server": "1.1.1.1",
            "takeover": True,
            "dns_resolve": "resolvers.txt",
            "dns_lookup": True,
            "dns_brute": True,
            "filename": "harvester",
            "wordlist": "apis.txt",
            "api_scan": True,
            "quiet": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "theHarvester"
    assert request.options == (
        "-b bing,crtsh -l 100 -S 10 -p -s --screenshot shots -e 1.1.1.1 "
        "-t -r resolvers.txt -n -c -f harvester -w apis.txt -a -q"
    )


@pytest.mark.asyncio
async def test_sherlock_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_sherlock",
        {
            "target": "user123",
            "verbose": True,
            "folder_output": "sherlock-out",
            "output_file": "user123.txt",
            "csv_output": True,
            "xlsx_output": True,
            "sites": "GitHub,Reddit",
            "site_list": "Twitter",
            "proxy": "socks5://127.0.0.1:9050",
            "dump_response": True,
            "json_file": "user123.json",
            "timeout": 15,
            "print_all": True,
            "print_found": True,
            "no_color": True,
            "browse": True,
            "local": True,
            "nsfw": True,
            "txt_output": True,
            "ignore_exclusions": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "sherlock"
    assert request.target == "user123"
    assert request.options == (
        "--verbose --folderoutput sherlock-out --output user123.txt --csv "
        "--xlsx --site GitHub --site Reddit --site Twitter "
        "--proxy socks5://127.0.0.1:9050 --dump-response --json user123.json "
        "--timeout 15 --print-all --print-found --no-color --browse --local "
        "--nsfw --txt --ignore-exclusions"
    )


@pytest.mark.asyncio
async def test_amass_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_amass",
        {
            "target": "example.test",
            "config_file": "amass.yaml",
            "output_dir": "amass-out",
            "active": True,
            "brute": True,
            "domain_file": "domains.txt",
            "exclude_sources": "shodan",
            "include_sources": "crtsh",
            "interface": "eth0",
            "include_ip": True,
            "log_file": "amass.log",
            "max_depth": 3,
            "output_file": "names.txt",
            "ports": "80,443",
            "resolvers": "1.1.1.1",
            "resolver_file": "resolvers.txt",
            "dns_qps": 200,
            "resolver_qps": 20,
            "scripts_dir": "scripts",
            "timeout": 30,
            "trusted_resolvers": "8.8.8.8",
            "trusted_resolver_file": "trusted.txt",
            "trusted_qps": 50,
            "verbose": True,
            "wordlist": "words.txt",
            "wordlist_masks": "?l?l?l",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "amass"
    assert request.options == (
        "-config amass.yaml -dir amass-out -active -brute -df domains.txt "
        "-exclude shodan -include crtsh -iface eth0 -ip -log amass.log "
        "-max-depth 3 -o names.txt -p 80,443 -r 1.1.1.1 -rf resolvers.txt "
        "-dns-qps 200 -rqps 20 -scripts scripts -timeout 30 -tr 8.8.8.8 "
        "-trf trusted.txt -trqps 50 -v -w words.txt -wm '?l?l?l'"
    )


@pytest.mark.asyncio
async def test_masscan_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_masscan",
        {
            "target": "192.0.2.0/24",
            "ports": "80,443",
            "rate": 1000,
            "config_file": "masscan.conf",
            "banners": True,
            "source_ip": "192.0.2.10",
            "source_port": 61000,
            "exclude_file": "exclude.txt",
            "include_file": "include.txt",
            "output_xml": "scan.xml",
            "output_json": "scan.json",
            "output_format": "list",
            "output_filename": "scan.lst",
            "readscan": "scan.bin",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "masscan"
    assert request.options == (
        "-p 80,443 --rate 1000 -c masscan.conf --banners "
        "--source-ip 192.0.2.10 --source-port 61000 --excludefile exclude.txt "
        "--includefile include.txt -oX scan.xml -oJ scan.json "
        "--output-format list --output-filename scan.lst --readscan scan.bin"
    )


@pytest.mark.asyncio
async def test_rustscan_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_rustscan",
        {
            "target": "192.0.2.10",
            "ports": "80,443",
            "port_range": "1-1000",
            "no_banner": True,
            "config_path": "rustscan.toml",
            "greppable": True,
            "resolver": "1.1.1.1",
            "batch_size": 500,
            "timeout": 1500,
            "tries": 2,
            "ulimit": 5000,
            "scan_order": "serial",
            "scripts": "none",
            "exclude_ports": "25,110",
            "exclude_addresses": "192.0.2.1",
            "udp": True,
            "nmap_args": "-sV -sC",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "rustscan"
    assert request.options == (
        "-p 80,443 -r 1-1000 --no-banner --config-path rustscan.toml "
        "-g --resolver 1.1.1.1 -b 500 -t 1500 --tries 2 -u 5000 "
        "--scan-order serial --scripts none --exclude-ports 25,110 "
        "--exclude-addresses 192.0.2.1 --udp -- -sV -sC"
    )


@pytest.mark.asyncio
async def test_katana_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_katana",
        {
            "target": "https://example.test",
            "input_file": "urls.txt",
            "depth": 3,
            "strategy": "depth-first",
            "js_crawl": True,
            "known_files": "robots.txt,sitemap.xml",
            "automatic_form_fill": True,
            "form_extraction": True,
            "headless": True,
            "no_sandbox": True,
            "system_chrome": True,
            "proxy": "http://127.0.0.1:8080",
            "headers": "X-Test: 1",
            "timeout": 10,
            "retry": 2,
            "rate_limit": 50,
            "concurrency": 10,
            "parallelism": 2,
            "delay": "1s",
            "crawl_duration": "5m",
            "output_file": "katana.jsonl",
            "json_output": True,
            "field": "url",
            "silent": True,
            "no_color": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "katana"
    assert request.options == (
        "-list urls.txt -d 3 -strategy depth-first -jc -kf robots.txt,sitemap.xml "
        "-aff -fx -headless -nos -system-chrome -proxy http://127.0.0.1:8080 "
        "-H 'X-Test: 1' -timeout 10 -retry 2 -rl 50 -c 10 -p 2 "
        "-delay 1s -ct 5m -o katana.jsonl -jsonl -field url -silent -no-color"
    )


@pytest.mark.asyncio
async def test_arjun_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_arjun",
        {
            "target": "https://example.test",
            "input_file": "targets.txt",
            "output_json": "arjun.json",
            "output_burp": "burp.xml",
            "output_text": "arjun.txt",
            "method": "POST",
            "include_data": "api_key=test",
            "threads": 20,
            "delay": 1,
            "timeout": 10,
            "stable": True,
            "rate_limit": 5,
            "wordlist": "large",
            "chunk_size": 250,
            "disable_redirects": True,
            "passive": "-",
            "casing": "foo_bar",
            "headers": "X-Test: 1",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "arjun"
    assert request.options == (
        "-i targets.txt -oJ arjun.json -oB burp.xml -oT arjun.txt "
        "-m POST --include api_key=test -t 20 -d 1 -T 10 --stable "
        "--ratelimit 5 -w large -c 250 --disable-redirects --passive - "
        "--casing foo_bar --headers 'X-Test: 1'"
    )


@pytest.mark.asyncio
async def test_gobuster_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_gobuster",
        {
            "target": "https://example.test",
            "wordlist": "words.txt",
            "extensions": "php,txt",
            "headers": "X-Test: 1",
            "cookies": "session=value",
            "show_length": True,
            "status_codes": "200,301,302",
            "threads": 20,
            "delay": "1s",
            "user_agent": "hacking-mcp",
            "timeout": "10s",
            "output_file": "gobuster.txt",
            "quiet": True,
            "no_progress": True,
            "expanded": True,
            "add_slash": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "gobuster"
    assert request.options == (
        "-w words.txt -x php,txt -H 'X-Test: 1' -c session=value -l "
        "-s 200,301,302 -t 20 --delay 1s -a hacking-mcp --timeout 10s "
        "-o gobuster.txt -q --no-progress -e -f"
    )


@pytest.mark.asyncio
async def test_feroxbuster_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_feroxbuster",
        {
            "target": "https://example.test",
            "wordlist": "words.txt",
            "extensions": "php,txt",
            "methods": "GET,POST",
            "headers": "X-Test: 1",
            "cookies": "session=value",
            "query": "token=value",
            "add_slash": True,
            "filter_size": "1234",
            "filter_regex": "^ignore",
            "filter_words": "20",
            "filter_lines": "5",
            "filter_codes": "404,403",
            "status_codes": "200,301,302",
            "unique": True,
            "timeout": 10,
            "follow_redirects": True,
            "insecure": True,
            "threads": 20,
            "no_recursion": True,
            "depth": 3,
            "scan_limit": 4,
            "parallelism": 2,
            "rate_limit": 50,
            "time_limit": "10m",
            "collect_extensions": True,
            "collect_backups": "bak,old",
            "collect_words": True,
            "verbosity": 2,
            "json_output": True,
            "output_file": "ferox.json",
            "no_state": True,
            "limit_bars": 5,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "feroxbuster"
    assert request.options == (
        "-w words.txt -x php,txt -m GET,POST -H 'X-Test: 1' "
        "-b session=value -Q token=value -f -S 1234 -X '^ignore' "
        "-W 20 -N 5 -C 404,403 -s 200,301,302 --unique -T 10 -r -k "
        "-t 20 -n -d 3 -L 4 --parallel 2 --rate-limit 50 --time-limit 10m "
        "-E -B bak,old -g -vv --json -o ferox.json --no-state --limit-bars 5"
    )


@pytest.mark.asyncio
async def test_dirsearch_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_dirsearch",
        {
            "target": "https://example.test",
            "wordlist": "words.txt",
            "extensions": "php,txt",
            "include_status": "200,301,302",
            "exclude_status": "404,403",
            "exclude_sizes": "0B",
            "exclude_text": "not found",
            "prefixes": "admin",
            "suffixes": "backup",
            "threads": 20,
            "recursive": True,
            "recursion_depth": 3,
            "subdirs": "api,admin",
            "method": "POST",
            "data": "a=b",
            "headers": "X-Test: 1",
            "follow_redirects": True,
            "random_agent": True,
            "user_agent": "hacking-mcp",
            "cookies": "session=value",
            "proxy": "http://127.0.0.1:8080",
            "timeout": 10,
            "delay": "1s",
            "max_rate": 50,
            "retries": 2,
            "format": "json",
            "output_file": "dirsearch.out",
            "json_report": "dirsearch.json",
            "quiet": True,
            "full_url": True,
            "no_color": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "dirsearch"
    assert request.options == (
        "-w words.txt -e php,txt -i 200,301,302 -x 404,403 -X 0B "
        "--exclude-text 'not found' --prefixes admin --suffixes backup "
        "-t 20 -r -R 3 --subdirs api,admin -m POST -d a=b -H 'X-Test: 1' "
        "-F --random-agent --user-agent hacking-mcp --cookie session=value "
        "--proxy http://127.0.0.1:8080 --timeout 10 --delay 1s --max-rate 50 "
        "--retries 2 --format json -o dirsearch.out --json-report dirsearch.json "
        "--quiet --full-url --no-color"
    )


@pytest.mark.asyncio
async def test_nikto_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_nikto",
        {
            "target": "https://example.test",
            "cgi_dirs": "all",
            "config_file": "nikto.conf",
            "display": "V",
            "dbcheck": True,
            "evasion": "1",
            "output_format": "json",
            "auth": "user:pass",
            "max_time": "1h",
            "mutate": "2",
            "mutate_options": "admin",
            "no_interactive": True,
            "no_lookup": True,
            "output_file": "nikto.json",
            "pause": 1,
            "plugins": "tests",
            "port": "443",
            "root": "/app",
            "ssl": True,
            "tuning": "x",
            "timeout": 10,
            "user_agent": "hacking-mcp",
            "use_proxy": True,
            "vhost": "example.test",
            "notfound_code": "404",
            "notfound_string": "not found",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "nikto"
    assert request.options == (
        "-Cgidirs all -config nikto.conf -Display V -dbcheck -evasion 1 "
        "-Format json -id user:pass -maxtime 1h -mutate 2 "
        "-mutate-options admin -nointeractive -nolookup -output nikto.json "
        "-Pause 1 -Plugins tests -port 443 -root /app -ssl -Tuning x "
        "-timeout 10 -useragent hacking-mcp -useproxy -vhost example.test "
        "-404code 404 -404string 'not found'"
    )


@pytest.mark.asyncio
async def test_sqlscan_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_sqlscan",
        {
            "target": "https://example.test/?id=1",
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "sqlscan"
    assert request.require_confirmation is True
    assert request.confirm_authorized is True
    assert request.options == "--scan"


@pytest.mark.asyncio
async def test_xspear_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_xspear",
        {
            "target": "https://example.test/?q=1",
            "confirm_authorized": True,
            "data": "q=1",
            "test_all_params": True,
            "no_xss": True,
            "headers": "X-Test: 1",
            "cookie": "a=b",
            "custom_payload": "payloads.json",
            "raw_file": "request.txt",
            "parameter": "q",
            "blind_callback": "https://callback.test",
            "threads": 8,
            "output_format": "json",
            "config_file": "xspear.json",
            "verbose": 2,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "xspear"
    assert request.require_confirmation is True
    assert request.confirm_authorized is True
    assert request.options == (
        "-d q=1 -a --no-xss --headers 'X-Test: 1' --cookie a=b "
        "--custom-payload payloads.json --raw request.txt -p q "
        "-b https://callback.test -t 8 -o json -c xspear.json -vv"
    )


@pytest.mark.asyncio
async def test_xanxss_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_xanxss",
        {
            "target": "https://example.test/?q=1",
            "confirm_authorized": True,
            "verification_amount": 3,
            "amount_to_find": 2,
            "test_time": 5,
            "payloads": "<script>alert(1)</script>",
            "payload_file": "payloads.txt",
            "verbose": True,
            "proxy": "http://127.0.0.1:8080",
            "headers": "X-Test=1",
            "throttle": 1,
            "polyglot": True,
            "prefix": "pre",
            "suffix": "suf",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "xanxss"
    assert request.require_confirmation is True
    assert request.confirm_authorized is True
    assert request.options == (
        "-a 3 -f 2 -t 5 -p '<script>alert(1)</script>' -F payloads.txt "
        "-v --proxy http://127.0.0.1:8080 --headers X-Test=1 --throttle 1 "
        "--polyglot --prefix pre --suffix suf"
    )


@pytest.mark.asyncio
async def test_xsscon_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_xsscon",
        {
            "target": "https://example.test",
            "confirm_authorized": True,
            "depth": 2,
            "payload_level": 5,
            "payload": "<script>alert(1)</script>",
            "method": 2,
            "user_agent": "hacking-mcp",
            "single_url": "https://example.test/?q=1",
            "proxy": '{"http":"http://127.0.0.1:8080"}',
            "about": True,
            "cookie": '{"sid":"abc"}',
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "xsscon"
    assert request.require_confirmation is True
    assert request.confirm_authorized is True
    assert request.options == (
        "--depth 2 --payload-level 5 --payload '<script>alert(1)</script>' "
        "--method 2 --user-agent hacking-mcp "
        "--single 'https://example.test/?q=1' "
        "--proxy '{\"http\":\"http://127.0.0.1:8080\"}' --about "
        "--cookie '{\"sid\":\"abc\"}'"
    )


@pytest.mark.asyncio
async def test_dsss_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_dsss",
        {
            "target": "https://example.test/?id=1",
            "confirm_authorized": True,
            "data": "q=1",
            "cookie": "a=b",
            "user_agent": "hacking-mcp",
            "referer": "https://ref.example",
            "proxy": "http://127.0.0.1:8080",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "dsss"
    assert request.require_confirmation is True
    assert request.confirm_authorized is True
    assert request.options == (
        "--data q=1 --cookie a=b --user-agent hacking-mcp "
        "--referer https://ref.example --proxy http://127.0.0.1:8080"
    )


@pytest.mark.asyncio
async def test_owasp_zap_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_owasp_zap",
        {
            "target": "https://example.test",
            "quick_out": "zap.html",
            "quick_progress": True,
            "zapit_url": "https://zapit.example",
            "config": "api.disablekey=true",
            "config_file": "zap.properties",
            "home_dir": "zap-home",
            "install_dir": "/opt/zap",
            "new_session": "zap.session",
            "low_mem": True,
            "experimental_db": True,
            "no_stdout": True,
            "log_level": "DEBUG",
            "silent": True,
            "addon_install": "pscanrulesAlpha",
            "addon_install_all": True,
            "addon_uninstall": "hud",
            "addon_update": True,
            "addon_list": True,
            "script": "script.js",
            "support_info": True,
            "sbom_zip": "sbom.zip",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "owasp-zap"
    assert request.require_confirmation is False
    assert request.options == (
        "-quickout zap.html -quickprogress -zapit https://zapit.example "
        "-config api.disablekey=true -configfile zap.properties -dir zap-home "
        "-installdir /opt/zap -newsession zap.session -lowmem "
        "-experimentaldb -nostdout -loglevel DEBUG -silent "
        "-addoninstall pscanrulesAlpha -addoninstallall -addonuninstall hud "
        "-addonupdate -addonlist -script script.js -suppinfo -sbomzip sbom.zip"
    )


@pytest.mark.asyncio
async def test_xsstrike_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_xsstrike",
        {
            "target": "https://example.test/?q=1",
            "confirm_authorized": True,
            "data": "q=1",
            "encode": "base64",
            "fuzzer": True,
            "update": True,
            "timeout": 10,
            "use_proxy": True,
            "crawl": True,
            "json_data": True,
            "path_injection": True,
            "seeds_file": "seeds.txt",
            "payload_file": "payloads.txt",
            "level": 3,
            "headers": "X-Test: 1",
            "threads": 8,
            "delay": 2,
            "skip": True,
            "skip_dom": True,
            "blind": True,
            "console_log_level": "DEBUG",
            "file_log_level": "INFO",
            "log_file": "xsstrike.log",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "xsstrike"
    assert request.require_confirmation is True
    assert request.confirm_authorized is True
    assert request.options == (
        "--data q=1 -e base64 --fuzzer --update --timeout 10 --proxy "
        "--crawl --json --path --seeds seeds.txt -f payloads.txt -l 3 "
        "--headers 'X-Test: 1' -t 8 -d 2 --skip --skip-dom --blind "
        "--console-log-level DEBUG --file-log-level INFO --log-file xsstrike.log"
    )


@pytest.mark.asyncio
async def test_dalfox_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_dalfox",
        {
            "target": "https://example.test/?q=1",
            "confirm_authorized": True,
            "blind_callback": "https://callback.test",
            "config_file": "dalfox.toml",
            "cookies": "a=b",
            "custom_alert_type": "str",
            "custom_alert_value": "alert",
            "custom_payload": "payloads.txt",
            "data": "q=1",
            "deep_domxss": True,
            "delay": 100,
            "follow_redirects": True,
            "force_headless_verification": True,
            "headers": "X-Test: 1",
            "ignore_param": "token",
            "ignore_return": "302",
            "method": "POST",
            "parameter": "q",
            "proxy": "http://127.0.0.1:8080",
            "remote_payloads": "portswigger",
            "timeout": 10,
            "user_agent": "hacking-mcp",
            "waf_evasion": True,
            "max_cpu": 80,
            "workers": 20,
            "mining_dict": True,
            "mining_dict_word": "extra",
            "mining_dom": True,
            "remote_wordlists": "burp",
            "skip_mining_all": True,
            "skip_mining_dict": True,
            "skip_mining_dom": True,
            "only_custom_payload": True,
            "only_discovery": True,
            "skip_bav": True,
            "skip_discovery": True,
            "skip_grepping": True,
            "skip_headless": True,
            "skip_xss_scanning": True,
            "use_bav": True,
            "debug": True,
            "format": "json",
            "found_action": "notify.sh",
            "found_action_shell": "bash",
            "grep_file": "gf.json",
            "har_file_path": "dalfox.har",
            "no_color": True,
            "no_spinner": True,
            "only_poc": "g",
            "output_file": "dalfox.json",
            "output_all": True,
            "output_request": True,
            "output_response": True,
            "poc_type": "curl",
            "report": True,
            "report_format": "json",
            "silence": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "dalfox"
    assert request.confirm_authorized is True
    assert request.options == (
        "-b https://callback.test --config dalfox.toml -C a=b "
        "--custom-alert-type str --custom-alert-value alert "
        "--custom-payload payloads.txt -d q=1 --deep-domxss --delay 100 "
        "--follow-redirects --force-headless-verification -H 'X-Test: 1' "
        "--ignore-param token --ignore-return 302 -X POST -p q "
        "--proxy http://127.0.0.1:8080 --remote-payloads portswigger "
        "--timeout 10 --user-agent hacking-mcp --waf-evasion --max-cpu 80 "
        "-w 20 --mining-dict --mining-dict-word extra --mining-dom "
        "--remote-wordlists burp --skip-mining-all --skip-mining-dict "
        "--skip-mining-dom --only-custom-payload --only-discovery --skip-bav "
        "--skip-discovery --skip-grepping --skip-headless --skip-xss-scanning "
        "--use-bav --debug --format json --found-action notify.sh "
        "--found-action-shell bash --grep gf.json --har-file-path dalfox.har "
        "--no-color --no-spinner --only-poc g -o dalfox.json --output-all "
        "--output-request --output-response --poc-type curl --report "
        "--report-format json --silence"
    )


@pytest.mark.asyncio
async def test_testssl_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_testssl",
        {
            "target": "example.test",
            "input_file": "targets.txt",
            "mode": "parallel",
            "warnings": "batch",
            "connect_timeout": 5,
            "openssl_timeout": 6,
            "basic_auth": "user:pass",
            "req_header": "X-Test: 1",
            "mtls_file": "client.pem",
            "starttls": "smtp",
            "xmpp_host": "jabber.example",
            "mx": "example.test",
            "ip": "one",
            "proxy": "proxy.example:8080",
            "ipv6": True,
            "ssl_native": True,
            "openssl_path": "/usr/bin/openssl",
            "bugs": True,
            "assume_http": True,
            "no_dns": "min",
            "sneaky": True,
            "user_agent": "hacking-mcp",
            "ids_friendly": True,
            "phone_out": True,
            "add_ca": "ca.pem",
            "each_cipher": True,
            "cipher_per_proto": True,
            "categories": True,
            "forward_secrecy": True,
            "protocols": True,
            "server_preference": True,
            "server_defaults": True,
            "single_cipher": "AES",
            "check_headers": True,
            "client_simulation": True,
            "grease": True,
            "vulnerabilities": True,
            "quiet": True,
            "wide": True,
            "mapping": "iana",
            "show_each": True,
            "color": 1,
            "colorblind": True,
            "debug": 2,
            "disable_rating": True,
            "log": True,
            "logfile": "testssl.log",
            "json_output": True,
            "jsonfile": "out.json",
            "json_pretty": True,
            "jsonfile_pretty": "out.pretty.json",
            "csv_output": True,
            "csvfile": "out.csv",
            "html_output": True,
            "htmlfile": "out.html",
            "out_file": "all",
            "outfile": "flat",
            "severity": "HIGH",
            "append": True,
            "overwrite": True,
            "outprefix": "scan",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "testssl"
    assert request.options_before_target is True
    assert request.options == (
        "--file targets.txt --mode parallel --warnings batch "
        "--connect-timeout 5 --openssl-timeout 6 --basicauth user:pass "
        "--reqheader 'X-Test: 1' --mtls client.pem -t smtp "
        "--xmpphost jabber.example --mx example.test --ip one "
        "--proxy proxy.example:8080 -6 --ssl-native --openssl /usr/bin/openssl "
        "--bugs --assuming-http --nodns min --sneaky --user-agent hacking-mcp "
        "--ids-friendly --phone-out --add-ca ca.pem -e -E -s -f -p -P -S "
        "-x AES -h -c -g -U -q --wide --mapping iana --show-each "
        "--color 1 --colorblind --debug 2 --disable-rating --log "
        "--logfile testssl.log --json --jsonfile out.json --json-pretty "
        "--jsonfile-pretty out.pretty.json --csv --csvfile out.csv --html "
        "--htmlfile out.html --outFile all --outfile flat --severity HIGH "
        "--append --overwrite --outprefix scan"
    )


@pytest.mark.asyncio
async def test_wafw00f_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_wafw00f",
        {
            "target": "https://example.test",
            "verbosity": 2,
            "find_all": True,
            "no_redirect": True,
            "test_waf": "Cloudflare",
            "output_file": "-",
            "output_format": "json",
            "input_file": "targets.txt",
            "list_wafs": True,
            "proxy": "http://127.0.0.1:8080",
            "version": True,
            "headers_file": "headers.txt",
            "timeout": 12,
            "no_color": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "wafw00f"
    assert request.options == (
        "-v -v -a -r -t Cloudflare -o - -f json -i targets.txt -l "
        "-p http://127.0.0.1:8080 -V -H headers.txt -T 12 --no-colors"
    )


@pytest.mark.asyncio
async def test_gitleaks_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_gitleaks",
        {
            "target": "repo",
            "redact": True,
            "log_opts": "since=2026-01-01",
            "config_path": "gitleaks.toml",
            "baseline_path": "baseline.json",
            "ignore_path": ".gitleaksignore",
            "enable_rule": "generic-api-key",
            "exit_code": 2,
            "follow_symlinks": True,
            "ignore_allow": True,
            "max_decode_depth": 2,
            "max_archive_depth": 1,
            "max_target_mb": 5,
            "report_format": "json",
            "report_path": "gitleaks.json",
            "report_template": "template.tmpl",
            "log_level": "debug",
            "no_banner": True,
            "no_color": True,
            "verbose": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "gitleaks"
    assert request.options == (
        "--redact --log-opts since=2026-01-01 --config gitleaks.toml "
        "--baseline-path baseline.json --gitleaks-ignore-path .gitleaksignore "
        "--enable-rule generic-api-key --exit-code 2 --follow-symlinks "
        "--ignore-gitleaks-allow --max-decode-depth 2 --max-archive-depth 1 "
        "--max-target-megabytes 5 --report-format json --report-path gitleaks.json "
        "--report-template template.tmpl --log-level debug --no-banner --no-color "
        "--verbose"
    )


@pytest.mark.asyncio
async def test_trufflehog_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_trufflehog",
        {
            "target": "repo",
            "json_output": True,
            "github_actions": True,
            "concurrency": 12,
            "no_verification": True,
            "results": "verified,unknown",
            "no_color": True,
            "allow_verification_overlap": True,
            "filter_unverified": True,
            "filter_entropy": 3.0,
            "config_path": "trufflehog.yaml",
            "print_avg_detector_time": True,
            "fail": True,
            "log_level": "info",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "trufflehog"
    assert request.options == (
        "--json --github-actions --concurrency 12 --no-verification "
        "--results verified,unknown --no-color --allow-verification-overlap "
        "--filter-unverified --filter-entropy 3.0 --config trufflehog.yaml "
        "--print-avg-detector-time --fail --log-level info"
    )


@pytest.mark.asyncio
async def test_whatweb_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_whatweb",
        {
            "target": "https://example.test",
            "input_file": "targets.txt",
            "url_prefix": "https://",
            "url_suffix": "/robots.txt",
            "url_pattern": "https://example.test/%insert%",
            "aggression": 3,
            "user_agent": "hacking-mcp",
            "header": "X-Test:1",
            "follow_redirect": "same-site",
            "max_redirects": 5,
            "basic_auth": "user:pass",
            "cookie": "sid=abc",
            "cookiejar": "cookies.txt",
            "no_cookies": True,
            "proxy": "127.0.0.1:8080",
            "proxy_user": "proxy:pass",
            "list_plugins": True,
            "info_plugin_search": "phpBB",
            "search_plugins": "wordpress",
            "plugins": "title,md5",
            "grep": "/hello/",
            "custom_plugin": "title",
            "dorks": "wordpress",
            "verbose": 2,
            "color": "never",
            "quiet": True,
            "no_errors": True,
            "log_brief": "brief.log",
            "log_verbose": "verbose.log",
            "log_errors": "errors.log",
            "log_xml": "out.xml",
            "log_json": "out.json",
            "log_sql": "out.sql",
            "log_sql_create": "schema.sql",
            "log_json_verbose": "out.verbose.json",
            "log_magictree": "out.magictree.xml",
            "log_object": "out.object",
            "log_mongo_database": "whatweb",
            "log_mongo_collection": "scans",
            "log_mongo_host": "127.0.0.1",
            "log_mongo_username": "mongo",
            "log_mongo_password": "secret",
            "log_elastic_index": "whatweb",
            "log_elastic_host": "127.0.0.1:9200",
            "max_threads": 50,
            "open_timeout": 10,
            "read_timeout": 20,
            "wait": 1,
            "output_sync": True,
            "output_buffer_size": 0,
            "short_help": True,
            "debug": True,
            "version": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "whatweb"
    assert request.options == (
        "--input-file targets.txt --url-prefix https:// "
        "--url-suffix /robots.txt --url-pattern https://example.test/%insert% "
        "--aggression 3 --user-agent hacking-mcp --header X-Test:1 "
        "--follow-redirect same-site --max-redirects 5 --user user:pass "
        "--cookie sid=abc --cookiejar cookies.txt --no-cookies "
        "--proxy 127.0.0.1:8080 --proxy-user proxy:pass --list-plugins "
        "--info-plugins phpBB --search-plugins wordpress --plugins title,md5 "
        "--grep /hello/ --custom-plugin title --dorks wordpress -v -v "
        "--color never --quiet --no-errors --log-brief brief.log "
        "--log-verbose verbose.log --log-errors errors.log --log-xml out.xml "
        "--log-json out.json --log-sql out.sql --log-sql-create schema.sql "
        "--log-json-verbose out.verbose.json --log-magictree out.magictree.xml "
        "--log-object out.object --log-mongo-database whatweb "
        "--log-mongo-collection scans --log-mongo-host 127.0.0.1 "
        "--log-mongo-username mongo --log-mongo-password secret "
        "--log-elastic-index whatweb --log-elastic-host 127.0.0.1:9200 "
        "--max-threads 50 --open-timeout 10 --read-timeout 20 --wait 1 "
        "--output-sync --output-buffer-size 0 --short-help --debug --version"
    )


@pytest.mark.asyncio
async def test_binwalk_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_binwalk",
        {
            "target": "firmware.bin",
            "quiet": True,
            "verbose": True,
            "extract": True,
            "carve": True,
            "matryoshka": True,
            "search_all": True,
            "log_file": "binwalk.json",
            "threads": 4,
            "exclude": "gzip,zlib",
            "output_dir": "out",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "binwalk"
    assert request.options == (
        "--quiet --verbose --extract --carve --matryoshka --search-all "
        "--log binwalk.json --threads 4 --exclude gzip,zlib --directory out"
    )


@pytest.mark.asyncio
async def test_volatility3_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_volatility3",
        {
            "target": "memory.dmp",
            "config_file": "vol.json",
            "parallelism": "threads",
            "extend": "plugins.Test.option=value",
            "plugin_dirs": "plugins",
            "symbol_dirs": "symbols",
            "verbosity": 3,
            "log_file": "vol.log",
            "output_dir": "vol-out",
            "quiet": True,
            "renderer": "json",
            "write_config": True,
            "save_config": "saved.json",
            "clear_cache": True,
            "cache_path": "cache",
            "offline": True,
            "filters": "+Pid,4",
            "hide_columns": "Offset Hex",
            "single_location": "file:///memory.dmp",
            "stackers": "windows.WindowsIntel32e",
            "single_swap_locations": "swap.sys,pagefile.sys",
            "plugin": "windows.info",
            "options": "--dump",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "volatility3"
    assert request.target == "memory.dmp"
    assert request.options == (
        "--config vol.json --parallelism threads --extend "
        "plugins.Test.option=value --plugin-dirs plugins --symbol-dirs symbols "
        "-v -v -v --log vol.log --output-dir vol-out --quiet --renderer json "
        "--write-config --save-config saved.json --clear-cache "
        "--cache-path cache --offline --filters +Pid,4 "
        "--hide-columns 'Offset Hex' --single-location file:///memory.dmp "
        "--stackers windows.WindowsIntel32e --single-swap-locations "
        "swap.sys,pagefile.sys windows.info --dump"
    )


@pytest.mark.asyncio
async def test_pspy_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_pspy",
        {
            "procevents": False,
            "fsevents": True,
            "recursive_dirs": "/usr,/tmp",
            "dirs": "/opt/app",
            "interval": 1000,
            "color": False,
            "debug": True,
            "ppid": True,
            "truncate": 4096,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "pspy"
    assert request.target == ""
    assert request.options == (
        "--procevents=false --fsevents --recursive_dirs /usr "
        "--recursive_dirs /tmp --dirs /opt/app --interval 1000 "
        "--color=false --debug --ppid --truncate 4096"
    )


@pytest.mark.asyncio
async def test_haiti_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_haiti",
        {
            "target": "d41d8cd98f00b204e9800998ecf8427e",
            "no_color": True,
            "extended": True,
            "short": True,
            "hashcat_only": True,
            "john_only": True,
            "debug": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "haiti"
    assert request.target == "d41d8cd98f00b204e9800998ecf8427e"
    assert request.options == (
        "--no-color --extended --short --hashcat-only --john-only --debug"
    )


@pytest.mark.asyncio
async def test_hashcat_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_hashcat",
        {
            "target": "hashes.txt",
            "hash_type": "0",
            "attack_mode": "3",
            "wordlist": "rockyou.txt",
            "mask": "?a?a?a?a",
            "rules": "rules/best64.rule",
            "rule_left": "c",
            "session": "audit",
            "output_file": "cracked.txt",
            "outfile_format": "1,2",
            "separator": ":",
            "show": True,
            "username": True,
            "potfile_path": "audit.pot",
            "increment": True,
            "increment_min": 4,
            "increment_max": 8,
            "custom_charset1": "?l?d",
            "workload_profile": 3,
            "optimized_kernel": True,
            "backend_devices": "1",
            "opencl_device_types": "2",
            "status": True,
            "status_json": True,
            "status_timer": 10,
            "runtime": 60,
            "skip": 100,
            "limit": 1000,
            "identify": True,
            "quiet": True,
            "force": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "hashcat"
    assert request.target == "hashes.txt"
    assert request.options == (
        "-m 0 -a 3 -r rules/best64.rule -j c --session audit "
        "-o cracked.txt --outfile-format 1,2 -p : --show --username "
        "--potfile-path audit.pot -i --increment-min 4 --increment-max 8 "
        "-1 '?l?d' -w 3 -O -d 1 -D 2 --status --status-json "
        "--status-timer 10 --runtime 60 -s 100 -l 1000 --identify "
        "--quiet --force rockyou.txt '?a?a?a?a'"
    )


@pytest.mark.asyncio
async def test_john_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_john",
        {
            "target": "hashes.txt",
            "wordlist": "rockyou.txt",
            "rules": "Wordlist",
            "rules_stack": "best64",
            "rules_skip_nop": True,
            "incremental": "ASCII",
            "mask": "?l?l?d?d",
            "custom_charset1": "?l?d",
            "stdout_length": 8,
            "session": "audit",
            "show_mode": "left",
            "test_time": "0",
            "no_mask": True,
            "users": "alice",
            "format": "raw-md5",
            "pot": "john.pot",
            "min_length": 4,
            "max_length": 12,
            "max_run_time": "-60",
            "fork": 2,
            "node": "1-2/4",
            "devices": "1,2",
            "verbosity": 4,
            "no_log": True,
            "log_stderr": True,
            "keep_guessing": True,
            "force_tty": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "john"
    assert request.target == "hashes.txt"
    assert request.options == (
        "--wordlist=rockyou.txt --rules=Wordlist --rules-stack best64 "
        "--rules-skip-nop --incremental=ASCII --mask '?l?l?d?d' "
        "--1 '?l?d' --stdout=8 --session audit --show=left --test=0 "
        "--no-mask --users alice --format raw-md5 --pot john.pot "
        "--min-length 4 --max-length 12 --max-run-time -60 --fork 2 "
        "--node 1-2/4 --devices 1,2 --verbosity 4 --no-log --log-stderr "
        "--keep-guessing --force-tty"
    )


@pytest.mark.asyncio
async def test_jadx_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_jadx",
        {
            "target": "app.apk",
            "output_dir": "out",
            "output_dir_src": "src-out",
            "output_dir_res": "res-out",
            "no_resources": True,
            "threads_count": 4,
            "single_class": "com.example.Main",
            "single_class_output": "Main.java",
            "output_format": "json",
            "export_gradle": True,
            "export_gradle_type": "simple-java",
            "decompilation_mode": "simple",
            "show_bad_code": True,
            "no_imports": True,
            "no_debug_info": True,
            "add_debug_lines": True,
            "escape_unicode": True,
            "respect_bytecode_access_modifiers": True,
            "deobf": True,
            "deobf_min": 2,
            "deobf_max": 32,
            "deobf_whitelist": "com.keep.*",
            "rename_flags": "case,valid",
            "integer_format": "hexadecimal",
            "cfg": True,
            "raw_cfg": True,
            "use_dx": True,
            "comments_level": "debug",
            "log_level": "info",
            "verbose": True,
            "disable_plugins": "plugin.one,plugin.two",
            "config": "none",
            "plugin_options": "foo=bar;baz=qux",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "jadx"
    assert request.target == "app.apk"
    assert request.options_before_target is True
    assert request.options == (
        "-d out -ds src-out -dr res-out -r -j 4 "
        "--single-class com.example.Main --single-class-output Main.java "
        "--output-format json -e --export-gradle-type simple-java -m simple "
        "--show-bad-code --no-imports --no-debug-info --add-debug-lines "
        "--escape-unicode --respect-bytecode-access-modifiers --deobf "
        "--deobf-min 2 --deobf-max 32 --deobf-whitelist 'com.keep.*' "
        "--rename-flags case,valid --integer-format hexadecimal --cfg "
        "--raw-cfg --use-dx --comments-level debug --log-level info -v "
        "--disable-plugins plugin.one,plugin.two --config none "
        "-Pfoo=bar -Pbaz=qux"
    )


@pytest.mark.asyncio
async def test_apk2gold_source_reviewed_parameters_build_target(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_apk2gold",
        {
            "apk_file": "sample.apk",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "apk2gold"
    assert request.target == "sample.apk"
    assert request.options == ""


@pytest.mark.asyncio
async def test_androguard_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_androguard",
        {
            "command": "decompile",
            "input_file": "sample.apk",
            "output_dir": "out",
            "graph_format": "png",
            "jar": True,
            "limit": "Lcom/example/.*",
            "decompiler": "dex2fernflower",
            "verbose": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "androguard"
    assert request.target == "sample.apk"
    assert request.options == (
        "--verbose decompile --output out --format png --jar "
        "--limit 'Lcom/example/.*' --decompiler dex2fernflower sample.apk"
    )

    await mcp.call_tool(
        "security_tool_androguard",
        {
            "command": "cg",
            "input_file": "classes.dex",
            "output_file": "callgraph.gml",
            "output_type": "gml",
            "classname": "Lcom/example/.*",
            "methodname": "onCreate",
            "descriptor": ".*",
            "accessflag": "public",
            "no_isolated": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "androguard"
    assert request.target == "classes.dex"
    assert request.options == (
        "cg --output callgraph.gml --output-type gml --classname 'Lcom/example/.*' "
        "--methodname onCreate --descriptor '.*' --accessflag public "
        "--no-isolated classes.dex"
    )


@pytest.mark.asyncio
async def test_radare2_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_radare2",
        {
            "target": "firmware.bin",
            "arch": "x86",
            "bits": "64",
            "base_addr": "0x400000",
            "analyze": True,
            "command": "afl",
            "debug": True,
            "eval_config": "scr.color=false",
            "script": "init.r2",
            "pre_script": "pre.r2",
            "json": True,
            "list_core_plugins": True,
            "no_scripts_plugins": True,
            "bin_structures_only": True,
            "project": "audit",
            "quit_after_commands": True,
            "write": True,
            "load_strings": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "radare2"
    assert request.target == "firmware.bin"
    assert request.options_before_target is True
    assert request.options == (
        "-a x86 -A -b 64 -B 0x400000 -c afl -d -e scr.color=false "
        "-i init.r2 -I pre.r2 -j -LL -NN -nn -p audit -qq -w -zz"
    )


@pytest.mark.asyncio
async def test_ghidra_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_ghidra",
        {
            "target": "/tmp/ghidra-projects",
            "project_name": "firmware",
            "folder_path": "imports",
            "import_path": "firmware.bin",
            "pre_script": "Setup.java",
            "pre_script_args": "--mode fast",
            "post_script": "Report.java",
            "post_script_args": "out.json",
            "script_path": "scripts",
            "properties_path": "props",
            "script_log": "script.log",
            "log_file": "ghidra.log",
            "overwrite": True,
            "recursive": True,
            "recursive_depth": 2,
            "read_only": True,
            "processor": "x86:LE:64:default",
            "cspec": "gcc",
            "analysis_timeout_per_file": 300,
            "connect_user": "analyst",
            "commit_comment": "import firmware",
            "max_cpu": 4,
            "library_search_paths": "libs",
            "loader": "ElfLoader",
            "loader_args": "imagebase=0x400000,applyLabels=true",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "ghidra"
    assert request.target == "/tmp/ghidra-projects"
    assert request.options_before_target is False
    assert request.options == (
        "firmware/imports -import firmware.bin -preScript Setup.java "
        "--mode fast -postScript Report.java out.json -scriptPath scripts "
        "-propertiesPath props -scriptlog script.log -log ghidra.log "
        "-overwrite -recursive 2 -readOnly -processor x86:LE:64:default "
        "-cspec gcc -analysisTimeoutPerFile 300 -connect analyst "
        "-commit 'import firmware' -max-cpu 4 -librarySearchPaths libs "
        "-loader ElfLoader -loader-imagebase 0x400000 -loader-applyLabels true"
    )


@pytest.mark.asyncio
async def test_mobsf_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_mobsf",
        {
            "bind_host": "127.0.0.1",
            "bind_port": 8080,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "mobsf"
    assert request.target == ""
    assert request.options == "127.0.0.1:8080"


@pytest.mark.asyncio
async def test_frida_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_frida",
        {
            "target": "com.example.app",
            "usb": True,
            "spawn_file": "com.example.app",
            "load_script": "hook.js",
            "parameters_json": '{"mode":"test"}',
            "eval_code": "console.log(1)",
            "quiet": True,
            "timeout": 10,
            "pause": True,
            "output_file": "frida.log",
            "runtime": "v8",
            "debug": True,
            "exit_on_error": True,
            "no_auto_reload": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "frida"
    assert request.target == "com.example.app"
    assert request.options_before_target is True
    assert request.options == (
        "-U -f com.example.app --runtime v8 --debug -l hook.js "
        "-P '{\"mode\":\"test\"}' -e 'console.log(1)' -q -t 10 --pause "
        "-o frida.log --exit-on-error --no-auto-reload"
    )


@pytest.mark.asyncio
async def test_objection_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_objection",
        {
            "target": "com.example.app",
            "network": True,
            "host": "127.0.0.1",
            "port": 27042,
            "api_host": "0.0.0.0",
            "api_port": 9999,
            "spawn": True,
            "no_pause": True,
            "quiet": True,
            "startup_command": "android sslpinning disable",
            "file_commands": "commands.txt",
            "startup_script": "startup.js",
            "enable_api": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "objection"
    assert request.target == "com.example.app"
    assert request.options == (
        "--network --host 127.0.0.1 --port 27042 --api-host 0.0.0.0 "
        "--api-port 9999 --name com.example.app --spawn --no-pause start "
        "--quiet --startup-command 'android sslpinning disable' "
        "--file-commands commands.txt --startup-script startup.js --enable-api"
    )

    await mcp.call_tool(
        "security_tool_objection",
        {
            "command": "patchapk",
            "source": "app.apk",
            "architecture": "arm64-v8a",
            "gadget_version": "16.2.1",
            "enable_debug": True,
            "network_security_config": True,
            "target_class": "com.example.MainActivity",
            "gadget_config": "gadget.config",
            "script_source": "script.js",
            "ignore_nativelibs": True,
            "manifest": "AndroidManifest.xml",
            "only_main_classes": True,
            "fix_concurrency_to": 1,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "objection"
    assert request.target == "app.apk"
    assert request.options == (
        "patchapk --source app.apk --architecture arm64-v8a "
        "--gadget-version 16.2.1 --enable-debug --network-security-config "
        "--target-class com.example.MainActivity --gadget-config gadget.config "
        "--script-source script.js --ignore-nativelibs "
        "--manifest AndroidManifest.xml --only-main-classes --fix-concurrency-to 1"
    )


@pytest.mark.asyncio
async def test_steghide_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_steghide",
        {
            "target": "picture.jpg",
            "command": "embed",
            "embed_file": "secret.txt",
            "stego_file": "out.jpg",
            "encryption": "rijndael-128",
            "compression_level": 9,
            "no_checksum": True,
            "no_embed_name": True,
            "passphrase": "pass word",
            "verbose": True,
            "force": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "steghide"
    assert request.target == "picture.jpg"
    assert request.options == (
        "embed --embedfile secret.txt --coverfile picture.jpg --stegofile "
        "out.jpg --encryption rijndael-128 --compress 9 --nochecksum "
        "--dontembedname --passphrase 'pass word' --verbose --force"
    )


@pytest.mark.asyncio
async def test_stegcracker_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_stegcracker",
        {
            "target": "picture.jpg",
            "wordlist": "words.txt",
            "output_file": "secret.out",
            "threads": 8,
            "chunk_size": 128,
            "quiet": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "stegcracker"
    assert request.target == "picture.jpg"
    assert request.options == (
        "words.txt --output secret.out --threads 8 --chunk-size 128 --quiet"
    )


@pytest.mark.asyncio
async def test_stegocracker_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_stegocracker",
        {
            "target": "cover.png",
            "encode": True,
            "message": "secret",
            "output_image": "out.png",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "stegocracker"
    assert request.target == "cover.png"
    assert request.options == "--input cover.png --output out.png --message secret --encode"


@pytest.mark.asyncio
async def test_whitespace_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_whitespace",
        {
            "compress": True,
            "message": "I am lying",
            "password": "hello world",
            "line_length": 72,
            "input_file": "infile.txt",
            "output_file": "outfile.txt",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "whitespace"
    assert request.target == ""
    assert request.options == (
        "-C -p 'hello world' -l 72 -m 'I am lying' infile.txt outfile.txt"
    )


@pytest.mark.asyncio
async def test_host2ip_source_reviewed_parameters_build_target(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_host2ip",
        {
            "hostname": "example.com",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "host2ip"
    assert request.target == "example.com"
    assert request.options == ""


@pytest.mark.asyncio
async def test_portscan_source_reviewed_parameters_build_target(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_portscan",
        {
            "host": "192.0.2.10",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "portscan"
    assert request.target == "192.0.2.10"
    assert request.options == ""


@pytest.mark.asyncio
async def test_rang3r_source_reviewed_parameters_build_target(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_rang3r",
        {
            "ip": "192.0.2.0/24",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "rang3r"
    assert request.target == "192.0.2.0/24"
    assert request.options == ""


@pytest.mark.asyncio
async def test_striker_source_reviewed_parameters_build_target(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_striker",
        {
            "domain": "example.com",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "striker"
    assert request.target == "example.com"
    assert request.options == ""


@pytest.mark.asyncio
async def test_recondog_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_recondog",
        {
            "target": "example.com",
            "choice": "0",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "recondog"
    assert request.target == "example.com"
    assert request.options == "-c 0"


@pytest.mark.asyncio
async def test_isitdown_source_reviewed_parameters_build_target(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_isitdown",
        {
            "url": "example.com",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "isitdown"
    assert request.target == "example.com"
    assert request.options == ""


@pytest.mark.asyncio
async def test_hatcloud_source_reviewed_parameters_build_target(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_hatcloud",
        {
            "domain": "example.com",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "hatcloud"
    assert request.target == "example.com"
    assert request.options == ""


@pytest.mark.asyncio
async def test_gospider_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_gospider",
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

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "gospider"
    assert request.target == "https://example.test"
    assert request.options == (
        "-o out --cookie a=b -H 'Accept: */*' --blacklist '.(jpg|png)' "
        "-c 10 -d 2 -a -w --json -q"
    )


@pytest.mark.asyncio
async def test_dirb_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_dirb",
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

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "dirb"
    assert request.target == "https://example.test"
    assert request.options == (
        "words.txt -a Agent/1.0 -c a=b -H 'X-Test: 1' -N 404 "
        "-o dirb.txt -p 127.0.0.1:8080 -r -S -X php,txt -z 100"
    )


@pytest.mark.asyncio
async def test_takeover_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_takeover",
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

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "takeover"
    assert request.target == "example.com"
    assert request.options == (
        "-p http://127.0.0.1:8080 -o takeover.json -t 8 -T 20 "
        "-u takeover-bot -k -v"
    )


@pytest.mark.asyncio
async def test_skipfish_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_skipfish",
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

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "skipfish"
    assert request.target == "https://example.test"
    assert request.options_before_target is True
    assert request.options == (
        "-o out -W words.wl -A user:pass -C a=b -H 'X-Test: 1' "
        "-d 3 -c 20 -I /admin -X logout -K token -D example.org "
        "-Z -O -M -Q -u -v -g 20 -m 5 -t 10 -l 30 --config skipfish.conf"
    )


@pytest.mark.asyncio
async def test_caido_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_caido",
        {
            "help": True,
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "caido"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_mitmproxy_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_mitmproxy",
        {
            "version": True,
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "mitmproxy"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_terminal_multiplexer_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_terminal_multiplexer",
        {
            "version": True,
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "terminal-multiplexer"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is False
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_allinone_socialmedia_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_allinone_socialmedia",
        {
            "help": True,
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "allinone-socialmedia"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_faceshell_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_faceshell",
        {
            "target": "alice",
            "wordlist": "passwords.txt",
            "proxy_file": "proxies.txt",
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "faceshell"
    assert request.target == "alice"
    assert request.options == "-l passwords.txt -X proxies.txt"
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_hashbuster_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_hashbuster",
        {
            "target": "hashes.txt",
            "input_type": "file",
            "threads": 8,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "hashbuster"
    assert request.target == "hashes.txt"
    assert request.options == "-t 8 -f"
    assert request.options_before_target is True
    assert request.require_confirmation is False


@pytest.mark.asyncio
async def test_evilurl_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_evilurl",
        {
            "target": "example.com",
            "generate": True,
            "check_connection": True,
            "output_file": "evil.txt",
            "check_availability": True,
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "evilurl"
    assert request.target == "example.com"
    assert request.options == "-g -c -o evil.txt -a"
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_knockmail_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_knockmail",
        {
            "target": "user@example.com",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "knockmail"
    assert request.target == ""
    assert request.options == "--email user@example.com"
    assert request.require_confirmation is False


@pytest.mark.asyncio
async def test_socialscan_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_socialscan",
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

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "socialscan"
    assert request.target == "alice"
    assert request.options == (
        "-p github instagram --view-by platform -a -c --proxy-list proxies.txt "
        "-v --show-urls --json social.json --debug"
    )
    assert request.require_confirmation is False


@pytest.mark.asyncio
async def test_appcheck_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_appcheck",
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "appcheck"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is False


@pytest.mark.asyncio
async def test_showme_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_showme",
        {
            "target": "ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "showme"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_goblin_wordgenerator_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_goblin_wordgenerator",
        {
            "target": "ignored",
            "interactive": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "goblin-wordgenerator"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is False


@pytest.mark.asyncio
async def test_redhawk_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_redhawk",
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "redhawk"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is False


@pytest.mark.asyncio
async def test_xerosploit_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_xerosploit",
        {
            "target": "ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "xerosploit"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_xssfinder_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_xssfinder",
        {
            "target": "https://ignored.example",
            "config_driven": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "xssfinder"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is True


@pytest.mark.asyncio
async def test_xss_payload_generator_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_xss_payload_generator",
        {
            "target": "https://ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "xss-payload-generator"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_xss_freak_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_xss_freak",
        {
            "target": "https://ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "xss-freak"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_rvuln_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_rvuln",
        {
            "target": "https://ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "rvuln"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_dracnmap_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_dracnmap",
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "dracnmap"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is False


@pytest.mark.asyncio
async def test_reconspider_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_reconspider",
        {
            "target": "ignored.example",
            "interactive": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "reconspider"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is False


@pytest.mark.asyncio
async def test_checkurl_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_checkurl",
        {
            "target": "example.com",
            "check_url": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "checkurl"
    assert request.target == "example.com"
    assert request.options == "--check-url"
    assert request.require_confirmation is False


def test_blazy_source_reviewed_policy_only_adapter_is_discoverable(registry, safety):
    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    preview = adapter_request_preview(
        registry.get_tool("blazy"),
        specs["blazy"],
        {
            "target": "https://example.test/login",
            "json_output": "blazy.json",
            "timeout": 15,
        },
    )

    assert specs["blazy"].registered is False
    assert preview["registered"] is False
    assert preview["registration_state"] == "policy-blocked"
    assert preview["executable"] is False


@pytest.mark.asyncio
async def test_web2attack_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_web2attack",
        {
            "target": "ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "web2attack"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_wireshark_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_wireshark",
        {
            "target": "ignored.pcapng",
            "interactive": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "wireshark"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is False


@pytest.mark.asyncio
async def test_autopsy_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_autopsy",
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

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "autopsy"
    assert request.target == "10.1.34.19"
    assert request.options == "-c -d /cases -i /dev/sda1 ext4 /mnt/root -p 8888"
    assert request.require_confirmation is False


@pytest.mark.asyncio
async def test_guymager_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_guymager",
        {
            "target": "ignored.raw",
            "log_file": "guymager.log",
            "config_file": "guymager.cfg",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "guymager"
    assert request.target == ""
    assert request.options == "log=guymager.log cfg=guymager.cfg"
    assert request.require_confirmation is False


@pytest.mark.asyncio
async def test_bulk_extractor_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_bulk_extractor",
        {
            "target": "evidence.E01",
            "output_dir": "case-out",
            "enabled_scanners": "email url",
            "disabled_scanners": "gps",
            "threads": 4,
            "recursive": True,
            "settings": "hash_alg=sha1",
            "quiet": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "bulk-extractor"
    assert request.target == "evidence.E01"
    assert request.options == (
        "-o case-out -j 4 -R -S hash_alg=sha1 -e email -e url -x gps -q"
    )
    assert request.options_before_target is True
    assert request.require_confirmation is False


@pytest.mark.asyncio
async def test_toolsley_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_toolsley",
        {
            "text": "hello",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "toolsley"
    assert request.target == "hello"
    assert request.options == ""
    assert request.require_confirmation is False


@pytest.mark.asyncio
async def test_leviathan_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_leviathan",
        {
            "target": "https://ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "leviathan"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_routersploit_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_routersploit",
        {
            "target": "192.0.2.10",
            "module": "exploits/routers/example",
            "set_options": "port 80;ssl true",
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "routersploit"
    assert request.target == ""
    assert request.options == (
        "-m exploits/routers/example -s 'target 192.0.2.10' "
        "-s 'port 80' -s 'ssl true'"
    )
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_websploit_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_websploit",
        {
            "target": "https://ignored.example",
            "interactive": True,
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "websploit"
    assert request.target == ""
    assert request.options == ""
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_pwncat_cs_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_pwncat_cs",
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

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "pwncat-cs"
    assert request.target == "10.10.10.10"
    assert request.options == (
        "-p 4444 -m windows -S --ssl-cert cert.pem "
        "--ssl-key key.pem -i id_rsa -V"
    )
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_sliver_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_sliver",
        {
            "target": "ignored-local-host",
            "command": "mcp",
            "enable_wg": True,
            "mcp_config": "root_127.0.0.1.cfg",
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "sliver"
    assert request.target == ""
    assert request.options == "--enable-wg mcp --config root_127.0.0.1.cfg"
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_havoc_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_havoc",
        {
            "target": "ignored-local-host",
            "command": "server",
            "default_profile": True,
            "debug": True,
            "send_logs": True,
            "verbose": True,
            "confirm_authorized": True,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "havoc"
    assert request.target == ""
    assert request.options == "server --default --debug --send-logs --verbose"
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_evil_winrm_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_evil_winrm",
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

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "evil-winrm"
    assert request.target == "192.0.2.10"
    assert request.options == (
        "-u Administrator -p 'Passw0rd!' -P 5986 -S -s /opt/ps1 "
        "-e /opt/exe -a 'Microsoft WinRM Client' -n -N -l"
    )
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_chisel_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_chisel",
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

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "chisel"
    assert request.target == ""
    assert request.options == (
        "client --fingerprint fp123 --auth user:pass "
        "--proxy http://proxy.example:8080 --header 'X-Test: 1' "
        "--hostname front.example --sni tls.example --tls-skip-verify "
        "https://chisel.example:443 R:2222:127.0.0.1:22 socks -v"
    )
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_peass_ng_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_peass_ng",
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

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "peass-ng"
    assert request.target == ""
    assert request.options == (
        "-a -r -P 'Passw0rd!' -d 192.168.1.0/24 -p 22,80,443 "
        "-o system_information,interesting_files -q -N"
    )
    assert request.require_confirmation is True


@pytest.mark.asyncio
async def test_ligolo_ng_source_reviewed_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_ligolo_ng",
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

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "ligolo-ng"
    assert request.target == ""
    assert request.options == (
        "-v -laddr 127.0.0.1:11601 -selfcert -certfile cert.pem "
        "-keyfile key.pem -allow-domains lab.example,alt.example "
        "-selfcert-domain lab.example -config ligolo.yaml -daemon "
        "-api-laddr 127.0.0.1:8080 -nobanner"
    )
    assert request.require_confirmation is True
    assert request.confirm_authorized is True


@pytest.mark.asyncio
async def test_web_discovery_named_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_ffuf",
        {
            "target": "https://example.test/FUZZ",
            "wordlist": "words.txt",
            "filter_codes": "404,403",
            "filter_size": "1234",
            "threads": 20,
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "ffuf"
    assert request.options == "-w words.txt -t 20 -fc 404,403 -fs 1234"


@pytest.mark.asyncio
async def test_offensive_named_parameters_build_cli_options(registry, safety):
    from mcp.server.fastmcp import FastMCP
    from unittest.mock import AsyncMock, MagicMock

    mcp = FastMCP(name="adapter-test")
    response = MagicMock()
    response.format.return_value = "ok"
    orchestrator = MagicMock()
    orchestrator.execute = AsyncMock(return_value=response)

    register(mcp, orchestrator, registry, safety)
    await mcp.call_tool(
        "security_tool_commix",
        {
            "target": "https://example.test/vuln?x=1",
            "parameter": "x",
            "method": "POST",
            "delay": 5,
            "os_cmd": "whoami",
        },
    )

    request = orchestrator.execute.await_args.args[0]
    assert request.tool_name == "commix"
    assert request.options == "--batch --method POST -p x --delay 5 --os-cmd whoami"


def test_policy_only_named_parameters_preview_without_toolcall(registry, safety):
    specs = {s.tool_name: s for s in build_adapter_specs(registry, safety)}
    preview = adapter_request_preview(
        registry.get_tool("msfvenom"),
        specs["msfvenom"],
        {
            "target": "lab",
            "payload_type": "generic/shell_reverse_tcp",
            "lhost": "127.0.0.1",
            "lport": 4444,
            "format": "raw",
            "sign_apk": True,
        },
    )

    assert specs["msfvenom"].registered is False
    assert preview["registered"] is False
    assert preview["registration_state"] == "policy-blocked"
    assert preview["executable"] is False


