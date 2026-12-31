"""
Multi-backend sandbox executor.
Supports Docker container isolation when Docker daemon is available,
and automatically falls back to an OS-isolated Python subprocess with
resource limits (rlimits on Linux) and runtime import/builtin guards
so SafeRun works reliably on PaaS hosts like Render Free Tier.
"""

import json
import logging
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

try:
    import docker
    from docker.errors import APIError, DockerException, ImageNotFound

    DOCKER_SDK_AVAILABLE = True
except ImportError:
    docker = None  # type: ignore
    DockerException = Exception  # type: ignore
    ImageNotFound = Exception  # type: ignore
    APIError = Exception  # type: ignore
    DOCKER_SDK_AVAILABLE = False

logger = logging.getLogger(__name__)

DEFAULT_BLOCKED_IMPORTS = [
    "os",
    "subprocess",
    "shutil",
    "ctypes",
    "pty",
    "fcntl",
    "winreg",
    "msvcrt",
    "multiprocessing",
    "importlib",
    "pickle",
    "shelve",
    "marshal",
]

NETWORK_MODULES = [
    "socket",
    "requests",
    "urllib",
    "urllib3",
    "http",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "telnetlib",
    "webbrowser",
]


@dataclass
class ExecutionResult:
    """Result of sandbox execution."""

    status: str  # success, timeout, error, killed
    stdout: str
    stderr: str
    exit_code: Optional[int]
    execution_time: float
    container_status: str
    backend: str = "isolated_process"
    stdout_truncated: bool = False
    stderr_truncated: bool = False


def cap_output(text: str, max_bytes: int = 65536) -> tuple[str, bool]:
    """UTF-8 safe truncation of captured stdout/stderr to `max_bytes`."""
    if not text:
        return "", False
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text, False
    truncated = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return f"{truncated}\n... [output truncated]", True


_RUNNER_TEMPLATE = """
import builtins
import json
import os
import sys

_CONFIG = json.loads(sys.argv[1])
_SCRIPT_PATH = _CONFIG["script_path"]
_SANDBOX_DIR = os.path.realpath(_CONFIG["sandbox_dir"])
_BLOCKED_MODULES = set(_CONFIG["blocked_modules"])
_FS_WRITE = bool(_CONFIG["fs_write"])

# 1. Install import blocker in sys.meta_path
class _SafeRunImportBlocker:
    def find_spec(self, fullname, path=None, target=None):
        root = fullname.split(".")[0]
        if root in _BLOCKED_MODULES or fullname in _BLOCKED_MODULES:
            raise ImportError(
                f"Module '{fullname}' is blocked by SafeRun runtime policy."
            )
        return None

sys.meta_path.insert(0, _SafeRunImportBlocker())

# Remove already-imported sensitive modules from sys.modules where safe
for _mod in list(sys.modules.keys()):
    if _mod.split(".")[0] in _BLOCKED_MODULES:
        sys.modules.pop(_mod, None)

# 2. Guard open() to sandbox dir & read-only policy
_orig_open = builtins.open
_WRITE_MODES = {"w", "a", "x", "+"}

def _guarded_open(file, mode="r", *args, **kwargs):
    if not _FS_WRITE and any(m in str(mode) for m in _WRITE_MODES):
        raise PermissionError(
            "Filesystem write access is disabled by SafeRun policy."
        )
    if isinstance(file, (str, bytes, os.PathLike)):
        resolved = os.path.realpath(os.fspath(file))
        if not (resolved == _SANDBOX_DIR or resolved.startswith(_SANDBOX_DIR + os.sep)):
            raise PermissionError(
                f"Access outside sandbox workspace is blocked: {file}"
            )
    return _orig_open(file, mode, *args, **kwargs)

# 3. Compile user script BEFORE locking down compile/exec/eval
with _orig_open(_SCRIPT_PATH, "r", encoding="utf-8") as _f:
    _source = _f.read()

_compiled = compile(_source, "script.py", "exec")

# 4. Build restricted builtins
def _blocked_builtin(name):
    def _raiser(*args, **kwargs):
        raise PermissionError(
            f"Built-in '{name}()' is blocked by SafeRun runtime guard."
        )
    return _raiser

_safe_builtins = dict(vars(builtins))
for _name in ("eval", "exec", "compile", "breakpoint"):
    _safe_builtins[_name] = _blocked_builtin(_name)
_safe_builtins["open"] = _guarded_open

# Clear argv so script doesn't see runner config
sys.argv = ["script.py"]

_sandbox_globals = {
    "__name__": "__main__",
    "__file__": "script.py",
    "__builtins__": _safe_builtins,
}

exec(_compiled, _sandbox_globals)
"""


class SandboxExecutor:
    """
    Executes Python code in an isolated sandbox.
    - Default ("docker"): Fails closed if Docker daemon/image is unavailable.
      Never silently falls back to host execution.
    - Weak mode ("isolated_process" or allow_weak_sandbox=True):
      Runs in an isolated Python subprocess (python -I, OS rlimits, runtime guard).
    """

    def __init__(self, image_name: str, mode: str = "docker"):
        self.image_name = image_name
        self.mode = mode.lower()
        self.docker_client = None
        self._init_docker_client()

    def _init_docker_client(self):
        """Initialize Docker client if SDK is installed and mode allows Docker."""
        if not DOCKER_SDK_AVAILABLE or self.mode == "isolated_process":
            return
        try:
            client = docker.from_env()
            client.ping()
            self.docker_client = client
            logger.info("Docker client connected.")
        except DockerException as e:
            logger.warning(
                f"Docker daemon unavailable ({e}). Execution will be refused unless weak mode is explicitly selected."
            )
            self.docker_client = None

    @property
    def active_backend(self) -> str:
        """Return currently active execution backend name."""
        if self.mode == "isolated_process":
            return "isolated_process"
        if self.docker_client and self._ensure_image():
            return "docker"
        return "docker_unavailable"

    def get_backend_info(self) -> Dict[str, object]:
        """Return metadata about sandbox capabilities for health/UI/MCP."""
        backend = self.active_backend
        if backend == "docker":
            layers = [
                "Docker container isolation",
                "Read-only root filesystem",
                "Network disabled (--network=none)",
                "Non-root user (UID 1000)",
                "All Linux capabilities dropped",
                "Memory, CPU & PIDs limits",
            ]
        elif backend == "isolated_process":
            layers = [
                "WEAKER MODE: Host subprocess (no container isolation)",
                "Isolated Python subprocess (python -I)",
                "Sanitized environment & temporary workspace",
                "Runtime sys.meta_path import guard",
                "Restricted builtins & sandboxed open()",
                "Wall-clock timeout termination",
            ]
            if os.name == "posix":
                layers.append("POSIX OS rlimits (CPU, RAM, FSIZE, NOFILE)")
        else:
            layers = [
                "Docker sandbox unavailable — host execution refused by default",
                "Explicit opt-in required for weaker isolated_process mode",
            ]
        return {
            "active_backend": backend,
            "mode": self.mode,
            "docker_available": self.docker_client is not None,
            "weak_mode": backend == "isolated_process",
            "isolation_layers": layers,
        }

    def execute(
        self,
        code: str,
        timeout_seconds: int = 10,
        memory_mb: int = 256,
        cpu_cores: float = 1.0,
        network_enabled: bool = False,
        filesystem_write_enabled: bool = False,
        blocked_imports: Optional[List[str]] = None,
        max_output_bytes: int = 65536,
        allow_weak_sandbox: bool = False,
    ) -> ExecutionResult:
        """
        Execute code using Docker by default.
        Refuses to run on the host when Docker is unavailable unless
        mode='isolated_process' or allow_weak_sandbox=True is explicitly set.
        """
        backend = self.active_backend
        if backend == "docker":
            return self._execute_docker(
                code=code,
                timeout_seconds=timeout_seconds,
                memory_mb=memory_mb,
                cpu_cores=cpu_cores,
                network_enabled=network_enabled,
                filesystem_write_enabled=filesystem_write_enabled,
                max_output_bytes=max_output_bytes,
            )
        if backend == "isolated_process" or allow_weak_sandbox:
            return self._execute_isolated_process(
                code=code,
                timeout_seconds=timeout_seconds,
                memory_mb=memory_mb,
                network_enabled=network_enabled,
                filesystem_write_enabled=filesystem_write_enabled,
                blocked_imports=blocked_imports,
                max_output_bytes=max_output_bytes,
            )
        return ExecutionResult(
            status="error",
            stdout="",
            stderr=(
                "Execution refused: Docker sandbox is unavailable. SafeRun refuses to run "
                "untrusted code on the host by default. To opt into the weaker "
                "process-level sandbox, explicitly set SANDBOX_MODE=isolated_process "
                "or pass allow_weak_sandbox=true."
            ),
            exit_code=-1,
            execution_time=0.0,
            container_status="docker_unavailable",
            backend="docker_unavailable",
        )

    def _execute_isolated_process(
        self,
        code: str,
        timeout_seconds: int = 10,
        memory_mb: int = 256,
        network_enabled: bool = False,
        filesystem_write_enabled: bool = False,
        blocked_imports: Optional[List[str]] = None,
        max_output_bytes: int = 65536,
    ) -> ExecutionResult:
        """Execute code in an isolated Python subprocess with rlimits and runtime guard."""
        effective_blocked = set(blocked_imports or DEFAULT_BLOCKED_IMPORTS)
        if not network_enabled:
            effective_blocked.update(NETWORK_MODULES)

        with tempfile.TemporaryDirectory(prefix="saferun_") as tmpdir:
            tmp_path = Path(tmpdir)
            script_file = tmp_path / "script.py"
            runner_file = tmp_path / "_saferun_runner.py"
            script_file.write_text(code, encoding="utf-8")
            runner_file.write_text(_RUNNER_TEMPLATE, encoding="utf-8")

            config_json = json.dumps(
                {
                    "script_path": str(script_file),
                    "sandbox_dir": str(tmp_path),
                    "blocked_modules": sorted(effective_blocked),
                    "fs_write": filesystem_write_enabled,
                }
            )

            env = {
                "PYTHONIOENCODING": "utf-8",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            if os.name == "nt" and "SYSTEMROOT" in os.environ:
                env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]

            preexec_fn = None
            if os.name == "posix":
                preexec_fn = self._make_posix_rlimit_fn(
                    timeout_seconds=timeout_seconds,
                    memory_mb=memory_mb,
                    filesystem_write_enabled=filesystem_write_enabled,
                )

            start_time = time.time()
            proc = None
            try:
                proc = subprocess.Popen(
                    [sys.executable, "-I", str(runner_file), config_json],
                    cwd=str(tmp_path),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    preexec_fn=preexec_fn,
                )
                stdout, stderr = proc.communicate(timeout=timeout_seconds)
                execution_time = time.time() - start_time
                exit_code = proc.returncode
                status = "success" if exit_code == 0 else "error"
                out_capped, out_trunc = cap_output(stdout, max_output_bytes)
                err_capped, err_trunc = cap_output(stderr, max_output_bytes)
                return ExecutionResult(
                    status=status,
                    stdout=out_capped,
                    stderr=err_capped,
                    exit_code=exit_code,
                    execution_time=execution_time,
                    container_status="completed_isolated_process",
                    backend="isolated_process",
                    stdout_truncated=out_trunc,
                    stderr_truncated=err_trunc,
                )
            except subprocess.TimeoutExpired:
                if proc is not None:
                    proc.kill()
                    stdout, stderr = proc.communicate()
                else:
                    stdout, stderr = "", ""
                execution_time = time.time() - start_time
                timeout_msg = f"Execution timed out after {timeout_seconds}s."
                combined_err = (
                    f"{stderr}\n{timeout_msg}".strip() if stderr else timeout_msg
                )
                return ExecutionResult(
                    status="timeout",
                    stdout=(stdout or "")[:65536],
                    stderr=combined_err[:65536],
                    exit_code=-1,
                    execution_time=execution_time,
                    container_status="timeout_isolated_process",
                    backend="isolated_process",
                )
            except Exception as e:
                logger.exception("Isolated process sandbox error")
                return ExecutionResult(
                    status="error",
                    stdout="",
                    stderr=f"Sandbox error: {str(e)}",
                    exit_code=-1,
                    execution_time=time.time() - start_time,
                    container_status="exception",
                    backend="isolated_process",
                )

    @staticmethod
    def _make_posix_rlimit_fn(
        timeout_seconds: int,
        memory_mb: int,
        filesystem_write_enabled: bool,
    ):
        """Build preexec_fn to apply POSIX resource limits to child process."""
        import resource

        def _apply_limits():
            limits = [
                (resource.RLIMIT_CPU, (timeout_seconds + 1, timeout_seconds + 1)),
                (
                    resource.RLIMIT_AS,
                    (memory_mb * 1024 * 1024, memory_mb * 1024 * 1024),
                ),
                (
                    resource.RLIMIT_FSIZE,
                    (1024 * 1024, 1024 * 1024),
                ),
                (resource.RLIMIT_NOFILE, (32, 32)),
            ]
            for res_type, (soft, hard) in limits:
                try:
                    cur_soft, cur_hard = resource.getrlimit(res_type)
                    if cur_hard != resource.RLIM_INFINITY:
                        hard = min(hard, cur_hard)
                        soft = min(soft, hard)
                    resource.setrlimit(res_type, (soft, hard))
                except (ValueError, OSError):
                    pass

        return _apply_limits

    def _execute_docker(
        self,
        code: str,
        timeout_seconds: int = 10,
        memory_mb: int = 256,
        cpu_cores: float = 1.0,
        network_enabled: bool = False,
        filesystem_write_enabled: bool = False,
        max_output_bytes: int = 65536,
    ) -> ExecutionResult:
        """Execute code inside a hardened Docker container."""
        if not self.docker_client:
            return ExecutionResult(
                status="error",
                stdout="",
                stderr="Docker daemon not available.",
                exit_code=-1,
                execution_time=0.0,
                container_status="docker_unavailable",
                backend="docker",
            )

        if not self._ensure_image():
            return ExecutionResult(
                status="error",
                stdout="",
                stderr=f"Sandbox image '{self.image_name}' not found.",
                exit_code=-1,
                execution_time=0.0,
                container_status="image_missing",
                backend="docker",
            )

        with tempfile.TemporaryDirectory(prefix="saferun_") as tmpdir:
            tmp_path = Path(tmpdir)
            code_file = tmp_path / "script.py"
            code_file.write_text(code, encoding="utf-8")
            code_file.chmod(0o644)
            tmp_path.chmod(0o755)

            mem_limit = f"{memory_mb}m"
            nano_cpus = int(cpu_cores * 1e9) if cpu_cores else None
            network_mode = "none" if not network_enabled else "bridge"

            start_time = time.time()
            container = None
            try:
                container = self.docker_client.containers.run(
                    image=self.image_name,
                    command=["python", "-u", "/sandbox/script.py"],
                    mem_limit=mem_limit,
                    nano_cpus=nano_cpus,
                    pids_limit=64,
                    read_only=True,
                    user="sandbox",
                    network_disabled=not network_enabled,
                    network=network_mode,
                    auto_remove=False,
                    detach=True,
                    volumes={
                        tmpdir: {
                            "bind": "/sandbox",
                            "mode": "rw" if filesystem_write_enabled else "ro",
                        }
                    },
                    cap_drop=["ALL"],
                    security_opt=["no-new-privileges:true"],
                    hostname="sandbox",
                    domainname="local",
                    privileged=False,
                )

                try:
                    result = container.wait(timeout=timeout_seconds)
                    exit_code = result["StatusCode"]
                except Exception as wait_err:
                    if (
                        "timed out" in str(wait_err).lower()
                        or "timeout" in type(wait_err).__name__.lower()
                    ):
                        try:
                            container.kill()
                        except Exception:
                            pass
                        return ExecutionResult(
                            status="timeout",
                            stdout="",
                            stderr=f"Container execution timed out after {timeout_seconds}s.",
                            exit_code=-1,
                            execution_time=time.time() - start_time,
                            container_status="timeout_docker",
                            backend="docker",
                        )
                    raise

                stdout_logs = container.logs(stdout=True, stderr=False).decode(
                    "utf-8", errors="replace"
                )
                stderr_logs = container.logs(stdout=False, stderr=True).decode(
                    "utf-8", errors="replace"
                )
                execution_time = time.time() - start_time
                status = "success" if exit_code == 0 else "error"

                return ExecutionResult(
                    status=status,
                    stdout=stdout_logs[:65536],
                    stderr=stderr_logs[:65536],
                    exit_code=exit_code,
                    execution_time=execution_time,
                    container_status="completed_docker",
                    backend="docker",
                )
            except APIError as e:
                logger.exception("Docker API error")
                return ExecutionResult(
                    status="error",
                    stdout="",
                    stderr=f"Docker API error: {str(e)}",
                    exit_code=-1,
                    execution_time=time.time() - start_time,
                    container_status="api_error",
                    backend="docker",
                )
            except Exception as e:
                logger.exception("Unexpected Docker sandbox error")
                return ExecutionResult(
                    status="error",
                    stdout="",
                    stderr=f"Unexpected error: {str(e)}",
                    exit_code=-1,
                    execution_time=time.time() - start_time,
                    container_status="exception",
                    backend="docker",
                )
            finally:
                if container:
                    try:
                        container.remove(force=True)
                    except Exception:
                        pass

    def _ensure_image(self) -> bool:
        """Check if sandbox image exists locally."""
        if not self.docker_client:
            return False
        try:
            self.docker_client.images.get(self.image_name)
            return True
        except ImageNotFound:
            return False
        except Exception:
            return False
