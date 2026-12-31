"""
Model Context Protocol (MCP) Server for SafeRun AI.
Implements JSON-RPC 2.0 over Streamable HTTP (/mcp) and local stdio (saferun mcp).
Allows AI agents (Claude, Cursor, Windsurf, Antigravity) to scan and safely
execute untrusted Python code in SafeRun's isolated sandbox.
"""

import json
import logging
from typing import Any, Dict, List, Optional

from backend.audit import AuditStore
from backend.explanations import ExplanationGenerator
from backend.policy_engine import PolicyEngine
from backend.sandbox import SandboxExecutor
from backend.scanner import CodeScanner

logger = logging.getLogger(__name__)

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {
    "name": "saferun-ai",
    "version": "2.1.0",
}

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "scan_python_code",
        "description": (
            "Perform a static AST security audit and policy check on Python code "
            "without executing it. Detects dangerous imports, code injection, "
            "sandbox escape chains (__subclasses__, __globals__), network exfiltration, "
            "sensitive path access, and infinite loops with line numbers."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Python source code to audit.",
                }
            },
            "required": ["code"],
        },
    },
    {
        "name": "execute_python_sandbox",
        "description": (
            "Safely execute Python code inside SafeRun's isolated sandbox "
            "(Docker container or OS-isolated subprocess with resource limits "
            "and runtime import/builtin guards). Refuses blocked code unless allow_override=true."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Python source code to execute.",
                },
                "timeout_seconds": {
                    "type": "integer",
                    "description": "Optional execution timeout in seconds (1-30).",
                    "default": 10,
                },
                "allow_override": {
                    "type": "boolean",
                    "description": "Force execution even if static scan flags risks (use with caution).",
                    "default": False,
                },
                "allow_weak_sandbox": {
                    "type": "boolean",
                    "description": (
                        "Explicitly opt into the weaker host-process sandbox when Docker "
                        "is unavailable (no container isolation)."
                    ),
                    "default": False,
                },
            },
            "required": ["code"],
        },
    },
    {
        "name": "get_execution_history",
        "description": "Retrieve recent SafeRun sandbox execution audit records.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Number of recent records to return (1-50).",
                    "default": 10,
                }
            },
        },
    },
    {
        "name": "get_security_policy",
        "description": "Get the active SafeRun security policy, resource limits, and sandbox backend capabilities.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]

MCP_RESOURCES: List[Dict[str, Any]] = [
    {
        "uri": "saferun://policy/default",
        "name": "Active Security Policy",
        "description": "Current SafeRun YAML/JSON policy rules and resource limits.",
        "mimeType": "application/json",
    },
    {
        "uri": "saferun://sandbox/capabilities",
        "name": "Sandbox Backend Capabilities",
        "description": "Active isolation backend (Docker or isolated_process) and active security layers.",
        "mimeType": "application/json",
    },
]


class SafeRunMCPServer:
    """Stateless JSON-RPC 2.0 MCP dispatcher backed by SafeRun core services."""

    def __init__(
        self,
        scanner: CodeScanner,
        policy_engine: PolicyEngine,
        sandbox: SandboxExecutor,
        audit_store: AuditStore,
        explanation_gen: ExplanationGenerator,
    ):
        self.scanner = scanner
        self.policy_engine = policy_engine
        self.sandbox = sandbox
        self.audit_store = audit_store
        self.explanation_gen = explanation_gen

    def handle_payload(self, payload: Any) -> Optional[Any]:
        """Handle a single JSON-RPC 2.0 request or a batch list."""
        if isinstance(payload, list):
            responses = []
            for item in payload:
                resp = self._handle_single(item)
                if resp is not None:
                    responses.append(resp)
            return responses if responses else None
        if isinstance(payload, dict):
            return self._handle_single(payload)
        return self._error_response(None, -32600, "Invalid JSON-RPC request")

    def _handle_single(self, req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params") or {}

        if req.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return self._error_response(req_id, -32600, "Invalid JSON-RPC 2.0 request")

        # Notifications have no id and expect no response
        if method.startswith("notifications/"):
            return None

        try:
            if method == "initialize":
                return self._ok_response(
                    req_id,
                    {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {
                            "tools": {"listChanged": False},
                            "resources": {"subscribe": False, "listChanged": False},
                        },
                        "serverInfo": SERVER_INFO,
                    },
                )
            if method == "ping":
                return self._ok_response(req_id, {})
            if method == "tools/list":
                return self._ok_response(req_id, {"tools": MCP_TOOLS})
            if method == "tools/call":
                name = params.get("name")
                arguments = params.get("arguments") or {}
                result = self._call_tool(name, arguments)
                return self._ok_response(req_id, result)
            if method == "resources/list":
                return self._ok_response(req_id, {"resources": MCP_RESOURCES})
            if method == "resources/read":
                uri = params.get("uri", "")
                result = self._read_resource(uri)
                return self._ok_response(req_id, result)

            return self._error_response(req_id, -32601, f"Method not found: {method}")
        except ValueError as e:
            return self._error_response(req_id, -32602, str(e))
        except Exception as e:
            logger.exception("MCP tool error")
            return self._error_response(req_id, -32603, f"Internal error: {str(e)}")

    def _call_tool(self, name: Optional[str], args: Dict[str, Any]) -> Dict[str, Any]:
        if name == "scan_python_code":
            code = args.get("code")
            if not isinstance(code, str):
                raise ValueError("Missing required string argument: 'code'")
            scan_result = self.scanner.scan(code)
            violations = self.policy_engine.check_code(code, scan_result)
            blocked = scan_result.blocked or bool(violations)
            explanation = self.explanation_gen.generate_scan_explanation(
                code=code,
                scan_result=scan_result,
                policy_violations=violations,
            )
            data = {
                "risk_level": scan_result.risk_level,
                "blocked": blocked,
                "warnings": scan_result.warnings,
                "policy_violations": violations,
                "findings": [f.to_dict() for f in scan_result.findings],
                "explanation": explanation,
            }
            return {
                "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
                "isError": False,
            }

        if name == "execute_python_sandbox":
            code = args.get("code")
            if not isinstance(code, str):
                raise ValueError("Missing required string argument: 'code'")
            timeout = min(max(int(args.get("timeout_seconds", 10)), 1), 30)
            allow_override = bool(args.get("allow_override", False))
            allow_weak_sandbox = bool(args.get("allow_weak_sandbox", False))

            scan_result = self.scanner.scan(code)
            violations = self.policy_engine.check_code(code, scan_result)
            blocked = scan_result.blocked or bool(violations)

            if blocked and not allow_override:
                data = {
                    "status": "blocked",
                    "risk_level": scan_result.risk_level,
                    "blocked": True,
                    "warnings": scan_result.warnings,
                    "policy_violations": violations,
                    "findings": [f.to_dict() for f in scan_result.findings],
                    "message": "Execution blocked by SafeRun security policy. Set allow_override=true to force.",
                }
                return {
                    "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
                    "isError": True,
                }

            effective_timeout = min(
                timeout, self.policy_engine.get_max_execution_time()
            )
            exec_result = self.sandbox.execute(
                code=code,
                timeout_seconds=effective_timeout,
                memory_mb=self.policy_engine.get_max_memory_mb(),
                cpu_cores=self.policy_engine.get_max_cpu_cores(),
                network_enabled=self.policy_engine.get_network_enabled(),
                filesystem_write_enabled=self.policy_engine.get_filesystem_write_enabled(),
                blocked_imports=self.policy_engine.policy.get("blocked_imports"),
                allow_weak_sandbox=allow_weak_sandbox,
            )
            if exec_result.container_status == "docker_unavailable":
                data = {
                    "status": "refused",
                    "backend": "docker_unavailable",
                    "message": exec_result.stderr,
                }
                return {
                    "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
                    "isError": True,
                }
            record = self.audit_store.create_record(
                code=code,
                scan_risk_level=scan_result.risk_level,
                blocked=blocked,
                warnings=scan_result.warnings,
                stdout=exec_result.stdout,
                stderr=exec_result.stderr,
                exit_code=exec_result.exit_code,
                execution_time=exec_result.execution_time,
                status=exec_result.status,
            )
            data = {
                "audit_id": record.id,
                "status": exec_result.status,
                "backend": exec_result.backend,
                "risk_level": scan_result.risk_level,
                "blocked": blocked,
                "stdout": exec_result.stdout,
                "stderr": exec_result.stderr,
                "exit_code": exec_result.exit_code,
                "execution_time": round(exec_result.execution_time, 4),
                "warnings": scan_result.warnings,
            }
            return {
                "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
                "isError": exec_result.status in ("error", "timeout", "killed"),
            }

        if name == "get_execution_history":
            limit = min(max(int(args.get("limit", 10)), 1), 50)
            records = self.audit_store.get_recent(limit=limit)
            return {
                "content": [{"type": "text", "text": json.dumps(records, indent=2)}],
                "isError": False,
            }

        if name == "get_security_policy":
            data = {
                "policy": self.policy_engine.policy,
                "sandbox": self.sandbox.get_backend_info(),
            }
            return {
                "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
                "isError": False,
            }

        raise ValueError(f"Unknown tool: {name}")

    def _read_resource(self, uri: str) -> Dict[str, Any]:
        if uri == "saferun://policy/default":
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(self.policy_engine.policy, indent=2),
                    }
                ]
            }
        if uri == "saferun://sandbox/capabilities":
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(self.sandbox.get_backend_info(), indent=2),
                    }
                ]
            }
        raise ValueError(f"Resource not found: {uri}")

    @staticmethod
    def _ok_response(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error_response(req_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }
