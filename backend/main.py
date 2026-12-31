"""
FastAPI application for SafeRun AI.
Provides endpoints for code scanning, execution, history, policy inspection,
and a Streamable HTTP Model Context Protocol (MCP) server at /mcp.
Serves static frontend at root.
"""

import logging
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.audit import AuditStore
from backend.auth import require_admin_key, require_api_key
from backend.config import settings
from backend.database import init_db
from backend.explanations import ExplanationGenerator
from backend.mcp_server import MCP_TOOLS, SERVER_INFO, SafeRunMCPServer
from backend.policy_engine import PolicyEngine
from backend.sandbox import SandboxExecutor
from backend.scanner import CodeScanner
from backend.schemas import (
    ExecuteRequest,
    ExecuteResponse,
    HealthResponse,
    HistoryEntry,
    ScanRequest,
    ScanResponse,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Global components
scanner = CodeScanner()
policy_engine = PolicyEngine(policy_path=settings.policy_file)
sandbox = SandboxExecutor(
    image_name=settings.sandbox_image,
    mode=settings.sandbox_mode,
)
audit_store = AuditStore(db_url=settings.database_url)
explanation_gen = ExplanationGenerator(api_key=settings.sarvam_api_key)
mcp_server = SafeRunMCPServer(
    scanner=scanner,
    policy_engine=policy_engine,
    sandbox=sandbox,
    audit_store=audit_store,
    explanation_gen=explanation_gen,
)
_exec_slots = threading.BoundedSemaphore(max(1, settings.max_concurrent_executions))


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown events."""
    logger.info("Starting SafeRun AI Backend...")
    init_db(settings.database_url)
    info = sandbox.get_backend_info()
    logger.info(
        f"Database initialized. Active sandbox backend: {info['active_backend']}"
    )
    if not settings.api_key_list and not settings.allow_anonymous:
        logger.warning(
            "No SAFERUN_API_KEYS configured: /scan, /execute and /history will "
            "return 503 until a key is set or SAFERUN_ALLOW_ANONYMOUS=1."
        )
    yield
    logger.info("Shutting down...")


app = FastAPI(
    title="SafeRun AI Backend",
    description="Secure sandbox execution and MCP security server for AI-generated Python code",
    version="2.1.0",
    lifespan=lifespan,
)

_allowed_origins = settings.allowed_origin_list
if _allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-API-Key", "X-Admin-Key"],
    )


@app.get("/health", response_model=HealthResponse)
async def health():
    """Health check endpoint with active sandbox backend info."""
    info = sandbox.get_backend_info()
    return HealthResponse(
        status="ok",
        service="SafeRun AI Backend",
        sandbox_backend=str(info["active_backend"]),
        weak_mode=bool(info.get("weak_mode", False)),
        isolation_layers=list(info["isolation_layers"]),
    )


@app.get("/policy")
async def get_policy():
    """Return active security policy and sandbox capabilities."""
    return {
        "policy": policy_engine.policy,
        "sandbox": sandbox.get_backend_info(),
    }


@app.post("/scan", response_model=ScanResponse)
async def scan_code(request: ScanRequest, _api_key: str = Depends(require_api_key)):
    """
    Perform static security scan on provided code without execution.
    Returns risk level, warnings, line-level findings, and explanation.
    """
    try:
        scan_result = scanner.scan(request.code)
        policy_violations = policy_engine.check_code(request.code, scan_result)
        blocked = scan_result.blocked or bool(policy_violations)
        explanation = explanation_gen.generate_scan_explanation(
            code=request.code,
            scan_result=scan_result,
            policy_violations=policy_violations,
        )
        return ScanResponse(
            risk_level=scan_result.risk_level,
            blocked=blocked,
            warnings=scan_result.warnings,
            detected_patterns=scan_result.detected_patterns,
            policy_violations=policy_violations,
            explanation=explanation,
            findings=[f.to_dict() for f in scan_result.findings],
        )
    except HTTPException:
        raise
    except Exception:
        logger.exception("Scan failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal error while scanning",
        )


@app.post("/execute", response_model=ExecuteResponse)
async def execute_code(
    request: ExecuteRequest,
    x_admin_key: Optional[str] = Header(default=None),
    _api_key: str = Depends(require_api_key),
):
    """
    Execute code in sandbox after scanning and policy enforcement.
    If blocked and override=False, refuses execution.
    """
    scan_result = scanner.scan(request.code)
    policy_violations = policy_engine.check_code(request.code, scan_result)
    blocked = scan_result.blocked or bool(policy_violations)

    if blocked and not request.override:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Execution blocked by security policy. Use override=true at your own risk.",
        )

    if blocked and request.override and not settings.allow_anonymous:
        require_admin_key(x_admin_key)

    acquired = _exec_slots.acquire(timeout=2)
    if not acquired:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Sandbox is busy. Please retry shortly.",
        )

    try:
        exec_result = sandbox.execute(
            code=request.code,
            timeout_seconds=policy_engine.get_max_execution_time(),
            memory_mb=policy_engine.get_max_memory_mb(),
            cpu_cores=policy_engine.get_max_cpu_cores(),
            network_enabled=policy_engine.get_network_enabled(),
            filesystem_write_enabled=policy_engine.get_filesystem_write_enabled(),
            blocked_imports=policy_engine.policy.get("blocked_imports"),
            max_output_bytes=settings.max_output_bytes,
            allow_weak_sandbox=request.allow_weak_sandbox,
        )
    except Exception as e:
        logger.exception("Sandbox execution failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Sandbox error: {str(e)}",
        )
    finally:
        _exec_slots.release()

    if exec_result.container_status == "docker_unavailable":
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=exec_result.stderr,
        )

    audit_store.create_record(
        code=request.code,
        scan_risk_level=scan_result.risk_level,
        blocked=blocked,
        warnings=scan_result.warnings,
        stdout=exec_result.stdout,
        stderr=exec_result.stderr,
        exit_code=exec_result.exit_code,
        execution_time=exec_result.execution_time,
        status=exec_result.status,
    )

    explanation = explanation_gen.generate_execution_explanation(
        code=request.code,
        scan_result=scan_result,
        exec_result=exec_result,
        policy_violations=policy_violations,
    )

    return ExecuteResponse(
        status=exec_result.status,
        risk_level=scan_result.risk_level,
        blocked=blocked,
        stdout=exec_result.stdout,
        stderr=exec_result.stderr,
        warnings=scan_result.warnings,
        execution_time=exec_result.execution_time,
        exit_code=exec_result.exit_code,
        container_status=exec_result.container_status,
        explanation=explanation,
        backend=exec_result.backend,
        stdout_truncated=exec_result.stdout_truncated,
        stderr_truncated=exec_result.stderr_truncated,
    )


@app.get("/history", response_model=list[HistoryEntry])
async def get_history(
    limit: int = Query(default=20, ge=1, le=100),
    _api_key: str = Depends(require_api_key),
):
    """Return last N execution records."""
    records = audit_store.get_recent(limit=limit)
    return records


@app.get("/mcp")
async def mcp_discovery(request: Request):
    """Discovery endpoint describing the hosted MCP server and client setup."""
    base_url = str(request.base_url).rstrip("/")
    return {
        "server": SERVER_INFO,
        "transport": "streamable-http",
        "endpoint": f"{base_url}/mcp",
        "tools": [t["name"] for t in MCP_TOOLS],
        "client_configs": {
            "remote_http": {
                "mcpServers": {
                    "saferun-ai": {
                        "url": f"{base_url}/mcp",
                    }
                }
            },
            "local_stdio": {
                "mcpServers": {
                    "saferun-ai": {
                        "command": "saferun",
                        "args": ["mcp"],
                        "env": {"SAFERUN_API_URL": base_url},
                    }
                }
            },
        },
    }


@app.post("/mcp")
async def mcp_rpc(request: Request):
    """JSON-RPC 2.0 MCP endpoint for AI agents and IDEs."""
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Invalid JSON payload"},
            },
        )

    response = mcp_server.handle_payload(payload)
    if response is None:
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    return JSONResponse(content=response)


# Serve static frontend files (must be after all API routes)
static_dir = Path(__file__).parent.parent / "frontend" / "static"
static_dir.mkdir(parents=True, exist_ok=True)
app.mount("/", StaticFiles(directory=static_dir, html=True), name="static")
