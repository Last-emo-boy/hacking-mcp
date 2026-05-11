"""Tests for ToolRunner."""

import asyncio
import pytest
from unittest.mock import AsyncMock, patch, MagicMock

from hacking_mcp.runner import ToolRunner
from hacking_mcp.registry import ToolRegistry
from hacking_mcp.safety import SafetyPolicy
from hacking_mcp.models import HackingToolDef, SafetyTier, RunResult
from hacking_mcp.environment import Environment, ExecBackend


@pytest.fixture
def registry():
    return ToolRegistry()


@pytest.fixture
def safety(tmp_path):
    return SafetyPolicy(
        disabled_categories=["DDOS Attack", "Phishing Attack"],
        _audit_path=tmp_path / "audit" / "audit.jsonl",
    )


@pytest.fixture
def runner(registry, safety):
    return ToolRunner(registry, safety)


class TestToolRunner:
    def test_dry_run_returns_command(self, runner):
        cmd = runner.dry_run("nmap", ["-sV", "10.0.0.1"])
        assert "nmap" in cmd
        assert "-sV" in cmd

    def test_dry_run_can_place_options_before_target(self, runner):
        cmd = runner.dry_run(
            "testssl",
            ["example.test", "--json", "--wide"],
            options_before_target=True,
        )
        assert "--json" in cmd
        assert "--wide" in cmd
        assert "example.test" in cmd
        assert cmd.index("--wide") < cmd.index("example.test")

    def test_dry_run_keeps_first_arg_without_target_placeholder(self, runner):
        cmd = runner.dry_run("chisel", ["client", "https://pivot.example:443", "socks"])
        assert "chisel" in cmd
        assert "client" in cmd
        assert "https://pivot.example:443" in cmd
        assert "socks" in cmd

    def test_parse_empty_target_with_option_only_args(self, runner):
        tool = runner.registry.get_tool("nuclei")
        parsed = runner._parse_tool_command(tool, "", ["-version"])

        assert parsed.executable == "nuclei"
        assert "-u" not in parsed.args
        assert parsed.args == ["-disable-update-check", "-version"]

    def test_dry_run_unknown_tool(self, runner):
        cmd = runner.dry_run("nonexistent")
        assert "Unknown" in cmd

    def test_get_install_instructions(self, runner):
        cmds = runner.get_install_instructions("nmap")
        assert len(cmds) > 0

    @pytest.mark.asyncio
    async def test_run_unknown_tool(self, runner):
        result = await runner.run("nonexistent_tool")
        assert result.was_blocked
        assert result.return_code == -1

    @pytest.mark.asyncio
    async def test_run_blocked_tool(self, runner):
        """Running a DANGEROUS-tier tool should be blocked."""
        result = await runner.run("mythic")
        assert result.was_blocked

    @pytest.mark.asyncio
    async def test_run_caution_tool_requires_confirmation(self, runner):
        result = await runner.run("sqlmap", ["http://127.0.0.1:8000"])
        assert result.was_blocked
        assert "requires explicit authorization confirmation" in result.stderr
        audit = runner.safety.read_audit_log()
        assert audit[-1]["action"] == "confirmation_required"

    @pytest.mark.asyncio
    async def test_run_tool_not_installed(self, runner):
        """Running a tool not on PATH should return an informative error."""
        result = await runner.run("rustscan", ["127.0.0.1"])
        # rustscan is unlikely to be installed; the runner should diagnose this
        assert result.return_code == -1
        assert (
            "not installed" in result.stderr.lower()
            or "not found" in result.stderr.lower()
            or "cannot run" in result.stderr.lower()
        )

    @pytest.mark.asyncio
    async def test_run_result_structure(self, runner):
        """RunResult should have all expected fields."""
        result = await runner.run("host2ip", ["localhost"])
        assert isinstance(result, RunResult)
        assert result.tool_name == "host2ip"
        assert isinstance(result.command, list)
        assert isinstance(result.return_code, int)
        assert isinstance(result.duration_ms, int)

    @pytest.mark.asyncio
    async def test_run_with_timeout(self, runner):
        """Run with a short timeout should not hang."""
        import time
        start = time.monotonic()
        result = await runner.run("host2ip", ["localhost"], timeout=10)
        elapsed = time.monotonic() - start
        assert elapsed < 15  # Should complete quickly

    @pytest.mark.asyncio
    async def test_run_cancellation_kills_current_process(self, runner):
        """Cancelling runner.run should kill the subprocess before clearing state."""
        runner.registry.is_available = MagicMock(return_value=True)
        started = asyncio.Event()

        class FakeProcess:
            returncode = None

            def __init__(self):
                self.killed = False

            async def communicate(self):
                started.set()
                await asyncio.Event().wait()

            def kill(self):
                self.killed = True
                self.returncode = -9

            async def wait(self):
                return self.returncode

        proc = FakeProcess()

        async def create_proc(*args, **kwargs):
            return proc

        with patch("asyncio.create_subprocess_exec", side_effect=create_proc):
            task = asyncio.create_task(runner.run("nmap", ["127.0.0.1"]))
            await asyncio.wait_for(started.wait(), timeout=1)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

        assert proc.killed is True

    @pytest.mark.asyncio
    async def test_run_raw_wsl_injects_user_install_paths(self, runner, monkeypatch):
        runner.env = Environment(
            system="windows",
            backend=ExecBackend.WSL2,
            wsl_available=True,
            wsl_distro="Ubuntu",
        )

        captured = {}

        def fake_run(shell_cmd, **kwargs):
            captured["shell_cmd"] = shell_cmd
            return MagicMock(returncode=0, stdout=b"ok", stderr=b"")

        monkeypatch.setattr("hacking_mcp.runner.shutil.which", lambda exe: exe)
        monkeypatch.setattr("hacking_mcp.runner.subprocess.run", fake_run)

        result = await runner.run_raw(["prowler", "aws"], timeout=5)

        assert result.return_code == 0
        assert "$HOME/.local/bin" in captured["shell_cmd"]
        assert "$HOME/go/bin" in captured["shell_cmd"]
        assert "Gem.user_dir" in captured["shell_cmd"]

    def test_known_failure_hints(self):
        assert "Python 3.10-3.12" in ToolRunner._append_known_failure_hint(
            "prowler",
            "pydantic.errors.ConfigError: unable to infer type",
            1,
        )
        assert "nuclei -update-templates" in ToolRunner._append_known_failure_hint(
            "nuclei",
            "",
            -1,
            timed_out=True,
        )
        assert "apt-get install --reinstall whatweb" in ToolRunner._append_known_failure_hint(
            "whatweb",
            "cannot load such file -- /usr/bin/lib/messages (LoadError)",
            1,
        )
