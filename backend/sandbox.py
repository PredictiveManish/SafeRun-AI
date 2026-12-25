<<<<<<< HEAD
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


_RUNNER_TEMPLATE = '''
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
'''


class SandboxExecutor:
    """
    Executes Python code in the strongest available sandbox backend:
    - Docker container (read-only rootfs, network=none, cap-drop=ALL, pids-limit=64)
    - Isolated Python subprocess (python -I, OS rlimits on POSIX, runtime import/builtin guard)
    """

    def __init__(self, image_name: str, mode: str = "auto"):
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
            logger.info(f"Docker daemon unavailable ({e}); using isolated_process backend.")
            self.docker_client = None

    @property
    def active_backend(self) -> str:
        """Return currently active execution backend name."""
        if self.mode == "docker":
            return "docker"
        if self.mode == "isolated_process":
            return "isolated_process"
        if self.docker_client and self._ensure_image():
            return "docker"
        return "isolated_process"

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
        else:
            layers = [
                "Isolated Python subprocess (python -I)",
                "Sanitized environment & temporary workspace",
                "Runtime sys.meta_path import guard",
                "Restricted builtins & sandboxed open()",
                "Wall-clock timeout termination",
            ]
            if os.name == "posix":
                layers.append("POSIX OS rlimits (CPU, RAM, FSIZE, NOFILE)")
        return {
            "active_backend": backend,
            "docker_available": self.docker_client is not None,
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
    ) -> ExecutionResult:
        """Execute code using the active sandbox backend."""
        backend = self.active_backend
        if backend == "docker":
            return self._execute_docker(
                code=code,
                timeout_seconds=timeout_seconds,
                memory_mb=memory_mb,
                cpu_cores=cpu_cores,
                network_enabled=network_enabled,
                filesystem_write_enabled=filesystem_write_enabled,
            )
        return self._execute_isolated_process(
            code=code,
            timeout_seconds=timeout_seconds,
            memory_mb=memory_mb,
            network_enabled=network_enabled,
            filesystem_write_enabled=filesystem_write_enabled,
            blocked_imports=blocked_imports,
        )

    def _execute_isolated_process(
        self,
        code: str,
        timeout_seconds: int = 10,
        memory_mb: int = 256,
        network_enabled: bool = False,
        filesystem_write_enabled: bool = False,
        blocked_imports: Optional[List[str]] = None,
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
                return ExecutionResult(
                    status=status,
                    stdout=stdout[:65536],
                    stderr=stderr[:65536],
                    exit_code=exit_code,
                    execution_time=execution_time,
                    container_status="completed_isolated_process",
                    backend="isolated_process",
                )
            except subprocess.TimeoutExpired:
                if proc is not None:
                    proc.kill()
                    stdout, stderr = proc.communicate()
                else:
                    stdout, stderr = "", ""
                execution_time = time.time() - start_time
                timeout_msg = f"Execution timed out after {timeout_seconds}s."
                combined_err = f"{stderr}\n{timeout_msg}".strip() if stderr else timeout_msg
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
                    (1024 * 1024, 1024 * 1024)
                    if filesystem_write_enabled
                    else (0, 0),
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
                    if "timed out" in str(wait_err).lower() or "timeout" in type(wait_err).__name__.lower():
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
=======
"""
Docker-based sandbox executor.
Manages container lifecycle, resource limits, and output capture.
"""

import time
import tempfile
import logging
from pathlib import Path
from typing import Optional
from dataclasses import dataclass

import docker
import requests
from docker.errors import DockerException, ImageNotFound

logger = logging.getLogger(__name__)


@dataclass
class ExecutionResult:
    """Result of sandbox execution."""

    status: str  # success, timeout, error, killed
    stdout: str
    stderr: str
    exit_code: Optional[int]
    execution_time: float
    container_status: str
    stdout_truncated: bool = False
    stderr_truncated: bool = False


def cap_output(text: str, limit: int) -> tuple[str, bool]:
    """Truncate captured output to `limit` bytes.

    A program that prints in a loop can otherwise exhaust the API's memory
    and the audit table. Truncation is reported back to the caller instead of
    being silent.
    """
    if limit <= 0:
        return text, False
    raw = text.encode("utf-8", "ignore")
    if len(raw) <= limit:
        return text, False
    kept = raw[:limit].decode("utf-8", "ignore")
    return kept + f"\n...[output truncated at {limit} bytes]", True


class SandboxExecutor:
    """Executes Python code inside a Docker container with security restrictions."""

    def __init__(self, image_name: str):
        self.image_name = image_name
        self._init_docker_client()

    def _init_docker_client(self):
        """Initialize Docker client, handle errors gracefully."""
        try:
            self.docker_client = docker.from_env()
            # Test connection
            self.docker_client.ping()
            logger.info("Docker client connected.")
        except DockerException as e:
            logger.error(f"Docker not available: {e}")
            self.docker_client = None

    def execute(
        self,
        code: str,
        timeout_seconds: int = 10,
        memory_mb: int = 256,
        cpu_cores: float = 1.0,
        network_enabled: bool = False,
        filesystem_write_enabled: bool = False,
        max_output_bytes: int = 65536,
    ) -> ExecutionResult:
        """
        Execute code in sandbox container
        Args:
            code: Python code string
            timeout_seconds: Maximum execution time
            memory_mb: Memory limit in MB
            cpu_cores: CPU cores limit (e.g., 0.5, 1.0)
            network_enabled: Allow network access (default False for security)
            filesystem_write_enabled: Allow write to container filesystem (default False)
        """
        if not self.docker_client:
            return ExecutionResult(
                status="error",
                stdout="",
                stderr="Docker daemon not available. Please install Docker and ensure it is running.",
                exit_code=-1,
                execution_time=0.0,
                container_status="docker_unavailable",
            )

        if not self._ensure_image():
            return ExecutionResult(
                status="error",
                stdout="",
                stderr=f"Sandbox image '{self.image_name}' not found. Build it first.",
                exit_code=-1,
                execution_time=0.0,
                container_status="image_missing",
            )

        # Create temporary directory for code file
        with tempfile.TemporaryDirectory(prefix="saferun_") as tmpdir:
            tmp_path = Path(tmpdir)
            code_file = tmp_path / "script.py"
            code_file.write_text(code, encoding="utf-8")
            # Make script readable and directory traversable for the container user
            code_file.chmod(0o644)  # rw-r--r--
            tmp_path.chmod(0o755)  # drwxr-xr-x

            # Container configuration
            mem_limit = f"{memory_mb}m"
            nano_cpus = int(cpu_cores * 1e9) if cpu_cores else None
            pids_limit = 64
            read_only_rootfs = True
            user = "sandbox"  # non-root user (exists in the sandbox image)
            network_mode = "none" if not network_enabled else "bridge"
            # IMPORTANT: auto_remove=False so we can fetch logs before removal
            auto_remove = False
            mount_rw = filesystem_write_enabled
            mount_path = "/sandbox"

            cap_drop = ["ALL"]
            security_opt = ["no-new-privileges:true"]

            start_time = time.time()
            container = None
            try:
                # Run container (detached)
                container = self.docker_client.containers.run(
                    image=self.image_name,
                    command=["python", "-u", "/sandbox/script.py"],
                    mem_limit=mem_limit,
                    nano_cpus=nano_cpus,
                    pids_limit=pids_limit,
                    read_only=read_only_rootfs,
                    user=user,
                    network_disabled=not network_enabled,
                    network=network_mode,
                    auto_remove=auto_remove,
                    detach=True,
                    volumes={
                        tmpdir: {"bind": mount_path, "mode": "rw" if mount_rw else "ro"}
                    },
                    cap_drop=cap_drop,
                    security_opt=security_opt,
                    hostname="sandbox",
                    domainname="local",
                    privileged=False,
                )

                # Wait for completion with timeout
                result = container.wait(timeout=timeout_seconds)
                exit_code = result["StatusCode"]

                # Fetch logs (container still exists)
                stdout_logs = container.logs(stdout=True, stderr=False).decode(
                    "utf-8", errors="replace"
                )
                stderr_logs = container.logs(stdout=False, stderr=True).decode(
                    "utf-8", errors="replace"
                )
                stdout_logs, out_cut = cap_output(stdout_logs, max_output_bytes)
                stderr_logs, err_cut = cap_output(stderr_logs, max_output_bytes)

                execution_time = time.time() - start_time
                status = "success" if exit_code == 0 else "error"

                return ExecutionResult(
                    status=status,
                    stdout=stdout_logs,
                    stderr=stderr_logs,
                    exit_code=exit_code,
                    execution_time=execution_time,
                    container_status="completed",
                    stdout_truncated=out_cut,
                    stderr_truncated=err_cut,
                )

            except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as e:
                # container.wait(timeout=...) raises a requests timeout when
                # the container exceeds the limit (the wait is a long-poll
                # HTTP request). The finally-block force-removes the still
                # running container, so the code is killed at the limit.
                message = str(e).lower()
                is_timeout = isinstance(e, requests.exceptions.Timeout) or (
                    "timed out" in message or "read timed out" in message
                )
                execution_time = time.time() - start_time
                # Best-effort capture of partial stdout before removal
                partial_stdout = ""
                if container:
                    try:
                        partial_stdout = container.logs(
                            stdout=True, stderr=False
                        ).decode("utf-8", errors="replace")
                        partial_stdout, _ = cap_output(
                            partial_stdout, max_output_bytes
                        )
                    except Exception:
                        pass
                if is_timeout:
                    return ExecutionResult(
                        status="timeout",
                        stdout=partial_stdout,
                        stderr=(
                            f"Execution timed out after {timeout_seconds}s "
                            "and was terminated."
                        ),
                        exit_code=-1,
                        execution_time=execution_time,
                        container_status="timeout_killed",
                    )
                return ExecutionResult(
                    status="error",
                    stdout=partial_stdout,
                    stderr=f"Docker connection error: {str(e)}",
                    exit_code=-1,
                    execution_time=execution_time,
                    container_status="connection_error",
                )
            except docker.errors.ContainerError as e:
                execution_time = time.time() - start_time
                return ExecutionResult(
                    status="error",
                    stdout=e.stdout.decode() if e.stdout else "",
                    stderr=e.stderr.decode() if e.stderr else str(e),
                    exit_code=e.exit_code,
                    execution_time=execution_time,
                    container_status="container_error",
                )
            except docker.errors.APIError as e:
                logger.exception("Docker API error")
                return ExecutionResult(
                    status="error",
                    stdout="",
                    stderr=f"Docker API error: {str(e)}",
                    exit_code=-1,
                    execution_time=time.time() - start_time,
                    container_status="api_error",
                )
            except Exception as e:
                logger.exception("Unexpected sandbox error")
                return ExecutionResult(
                    status="error",
                    stdout="",
                    stderr=f"Unexpected error: {str(e)}",
                    exit_code=-1,
                    execution_time=time.time() - start_time,
                    container_status="exception",
                )
            finally:
                if container:
                    try:
                        container.remove(force=True)
                    except Exception:
                        pass

    def _ensure_image(self) -> bool:
        """Check if sandbox image exists, build if needed."""
        if self.docker_client is None:
            return False
        try:
            self.docker_client.images.get(self.image_name)
            return True
        except ImageNotFound:
            logger.info("Building sandbox image...")
            try:
                # Build from included Dockerfile
                sandbox_dir = Path(__file__).resolve().parents[1] / "sandbox_image"
                self.docker_client.images.build(
                    path=str(sandbox_dir), tag=self.image_name, rm=True
                )
                return True
            except Exception as e:
                logger.error(f"Failed to build: {e}")
                return False
>>>>>>> 67b49f012210b5ecd0c8daec8a127bebb7c6b071
