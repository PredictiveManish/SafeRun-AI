"""
Tests for multi-backend SandboxExecutor, upgraded CodeScanner, and MCP server.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient

from backend.main import app
from backend.sandbox import SandboxExecutor
from backend.scanner import CodeScanner


def test_isolated_process_safe_execution():
    sandbox = SandboxExecutor(
        image_name="saferun-sandbox:latest", mode="isolated_process"
    )
    res = sandbox.execute("import math\nprint(int(math.sqrt(144)))", timeout_seconds=5)
    assert res.status == "success"
    assert res.exit_code == 0
    assert res.stdout.strip() == "12"
    assert res.backend == "isolated_process"


def test_isolated_process_runtime_guard_blocks_dynamic_bypass():
    sandbox = SandboxExecutor(
        image_name="saferun-sandbox:latest", mode="isolated_process"
    )
    code = 'fn = __builtins__["ev" + "al"]\nprint(fn("1 + 1"))'
    res = sandbox.execute(code, timeout_seconds=5)
    assert res.status == "error"
    assert "blocked by SafeRun runtime guard" in res.stderr


def test_isolated_process_runtime_guard_blocks_os_import():
    sandbox = SandboxExecutor(
        image_name="saferun-sandbox:latest", mode="isolated_process"
    )
    res = sandbox.execute("import os\nprint(os.getcwd())", timeout_seconds=5)
    assert res.status == "error"
    assert "blocked by SafeRun runtime policy" in res.stderr


def test_isolated_process_timeout():
    sandbox = SandboxExecutor(
        image_name="saferun-sandbox:latest", mode="isolated_process"
    )
    res = sandbox.execute("while True:\n    pass", timeout_seconds=1)
    assert res.status == "timeout"
    assert "timed out" in res.stderr.lower()


def test_scanner_detects_dunder_jailbreak_with_line():
    scanner = CodeScanner()
    res = scanner.scan("x = ().__class__.__bases__[0].__subclasses__()")
    assert res.risk_level == "BLOCKED"
    assert res.blocked is True
    assert len(res.findings) >= 1
    assert res.findings[0].line == 1
    assert res.findings[0].category == "Sandbox Escape"


def test_api_health_policy_scan_and_execute():
    headers = {"X-API-Key": "test-key", "X-Admin-Key": "test-admin-key"}
    with TestClient(app) as client:
        h = client.get("/health")
        assert h.status_code == 200
        assert h.json()["sandbox_backend"] in ("docker", "isolated_process")

        p = client.get("/policy")
        assert p.status_code == 200
        assert "policy" in p.json()

        scan = client.post(
            "/scan", json={"code": "import math\nprint(math.pi)"}, headers=headers
        )
        assert scan.status_code == 200
        assert scan.json()["risk_level"] == "LOW"

        exe = client.post("/execute", json={"code": "print(6 * 7)"}, headers=headers)
        assert exe.status_code == 200
        assert exe.json()["status"] == "success"
        assert exe.json()["stdout"].strip() == "42"


def test_mcp_http_endpoints():
    with TestClient(app) as client:
        disc = client.get("/mcp")
        assert disc.status_code == 200
        assert "scan_python_code" in disc.json()["tools"]

        init = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        assert init.status_code == 200
        assert init.json()["result"]["serverInfo"]["name"] == "saferun-ai"

        tools = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        assert tools.status_code == 200
        names = [t["name"] for t in tools.json()["result"]["tools"]]
        assert "scan_python_code" in names
        assert "execute_python_sandbox" in names

        call_scan = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "scan_python_code",
                    "arguments": {"code": "import subprocess"},
                },
            },
        )
        assert call_scan.status_code == 200
        assert '"blocked": true' in call_scan.json()["result"]["content"][0]["text"]

        call_exec = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "execute_python_sandbox",
                    "arguments": {"code": "print('hello mcp')"},
                },
            },
        )
        assert call_exec.status_code == 200
        assert "hello mcp" in call_exec.json()["result"]["content"][0]["text"]
