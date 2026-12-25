"""
AST-based static security scanner for Python code.
Detects dangerous imports, calls, aliasing bypasses, folded getattr bypasses,
sandbox escape chains, suspicious paths, and resource-exhaustion patterns.
"""

import ast
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

DANGEROUS_IMPORTS = {
    "os",
    "subprocess",
    "socket",
    "requests",
    "urllib",
    "urllib3",
    "http",
    "httpx",
    "aiohttp",
    "shutil",
    "importlib",
    "pickle",
    "shelve",
    "marshal",
    "pty",
    "fcntl",
    "ctypes",
    "winreg",
    "msvcrt",
    "multiprocessing",
    "ftplib",
    "smtplib",
    "telnetlib",
    "webbrowser",
    "builtins",
}

DANGEROUS_CALLS = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "breakpoint",
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_output",
    "subprocess.check_call",
    "os.system",
    "os.popen",
    "os.remove",
    "os.unlink",
    "os.rmdir",
    "os.removedirs",
    "os.execl",
    "os.execv",
    "os.spawnl",
    "shutil.rmtree",
    "shutil.move",
    "pickle.loads",
    "pickle.load",
    "marshal.loads",
    "yaml.load",
    "importlib.import_module",
    "open",
}

REFLECTION_CALLS = {"getattr", "setattr", "delattr", "globals", "locals", "vars"}

SANDBOX_ESCAPE_DUNDERS = {
    "__subclasses__",
    "__bases__",
    "__mro__",
    "__globals__",
    "__builtins__",
    "__code__",
    "__closure__",
    "__loader__",
    "__spec__",
    "__import__",
}

SUSPICIOUS_PATHS = {
    "/etc",
    "/root",
    "/home",
    "/var",
    "~/.ssh",
    ".env",
    "id_rsa",
    "C:\\Windows",
    "C:\\System32",
    "\\System",
    "\\Library",
}

WRITE_MODE_NAMES = {"w", "wb", "a", "ab", "w+", "a+", "x"}

NETWORK_IMPORT_NAMES = {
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
}
NETWORK_MODULES = NETWORK_IMPORT_NAMES


@dataclass
class ScanFinding:
    """Line-level security finding from AST analysis."""

    line: int
    col: int
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    category: str
    rule_id: str
    message: str
    snippet: str = ""

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class ScanResult:
    """Result of static code scan."""

    risk_level: str  # LOW, MEDIUM, HIGH, BLOCKED
    blocked: bool
    warnings: List[str] = field(default_factory=list)
    detected_patterns: List[str] = field(default_factory=list)
    detected_imports: List[str] = field(default_factory=list)
    detected_calls: List[str] = field(default_factory=list)
    findings: List[ScanFinding] = field(default_factory=list)


class CodeScanner:
    """AST Scanner for Python security analysis."""

    def scan(self, code: str) -> ScanResult:
        """Scan Python code and return structured risk assessment."""
        if not code or not code.strip():
            return ScanResult(
                risk_level="LOW",
                blocked=False,
                warnings=["Empty code provided"],
                detected_patterns=["empty"],
            )

        if len(code) > 100 * 1024:
            return ScanResult(
                risk_level="HIGH",
                blocked=True,
                warnings=["Code exceeds maximum size limit"],
                detected_patterns=["size_exceeded"],
                findings=[
                    ScanFinding(
                        line=1,
                        col=0,
                        severity="HIGH",
                        category="Resource Exhaustion",
                        rule_id="SR-DOS-001",
                        message="Code exceeds 100KB maximum size limit.",
                    )
                ],
            )

        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            return ScanResult(
                risk_level="HIGH",
                blocked=True,
                warnings=[f"Syntax error: {str(e)}"],
                detected_patterns=["syntax_error"],
                findings=[
                    ScanFinding(
                        line=e.lineno or 1,
                        col=e.offset or 0,
                        severity="HIGH",
                        category="Syntax",
                        rule_id="SR-SYN-001",
                        message=f"Syntax error: {str(e)}",
                    )
                ],
            )

        lines = code.splitlines()
        warnings: List[str] = []
        patterns: List[str] = []
        detected_imports: List[str] = []
        detected_calls: List[str] = []
        findings: List[ScanFinding] = []
        aliases: Dict[str, str] = {}
        risk_score = 0
        blocked = False

        def add_finding(
            node: ast.AST,
            severity: str,
            category: str,
            rule_id: str,
            message: str,
        ):
            lineno = getattr(node, "lineno", 1)
            col = getattr(node, "col_offset", 0)
            snippet = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ""
            findings.append(
                ScanFinding(
                    line=lineno,
                    col=col,
                    severity=severity,
                    category=category,
                    rule_id=rule_id,
                    message=message,
                    snippet=snippet[:120],
                )
            )

        for node in ast.walk(tree):
            # Track simple alias assignments: f = eval, d = os.system, w = open
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Name):
                    rhs_name = self._get_func_name(node.value)
                    if rhs_name != "unknown":
                        aliases[target.id] = aliases.get(rhs_name, rhs_name)

            # 1. Dangerous imports
            if isinstance(node, ast.Import):
                for alias in node.names:
                    name = alias.name.split(".")[0]
                    detected_imports.append(name)
                    if name in DANGEROUS_IMPORTS:
                        msg = f"Dangerous import: {name}"
                        warnings.append(msg)
                        patterns.append(f"import_{name}")
                        risk_score += 2
                        blocked = True
                        category = (
                            "Network Exfiltration"
                            if name in NETWORK_IMPORT_NAMES
                            else "System Access"
                        )
                        add_finding(
                            node, "CRITICAL", category, f"SR-IMP-{name.upper()}", msg
                        )

            elif isinstance(node, ast.ImportFrom):
                module = node.module.split(".")[0] if node.module else ""
                if module:
                    detected_imports.append(module)
                if module in DANGEROUS_IMPORTS:
                    msg = f"Dangerous import from: {module}"
                    warnings.append(msg)
                    patterns.append(f"import_from_{module}")
                    risk_score += 2
                    blocked = True
                    category = (
                        "Network Exfiltration"
                        if module in NETWORK_IMPORT_NAMES
                        else "System Access"
                    )
                    add_finding(
                        node, "CRITICAL", category, f"SR-IMP-{module.upper()}", msg
                    )

            # 2. Dangerous function calls (with alias + getattr resolution)
            elif isinstance(node, ast.Call):
                raw_name = self._get_func_name(node.func)
                resolved_name = aliases.get(raw_name, raw_name)
                is_aliased = resolved_name != raw_name

                # Handle getattr(__builtins__, "ev" + "al")(...)
                if raw_name == "getattr" and len(node.args) >= 2:
                    attr_name = self._fold_string(node.args[1])
                    target_name = self._get_func_name(node.args[0])
                    if attr_name and (
                        attr_name in DANGEROUS_CALLS
                        or target_name in ("__builtins__", "builtins")
                    ):
                        detected_calls.append(attr_name)
                        msg = (
                            f"Dynamic getattr access to '{attr_name}' on {target_name}"
                        )
                        warnings.append(msg)
                        patterns.append(f"getattr_{attr_name}")
                        risk_score += 4
                        blocked = True
                        add_finding(
                            node, "CRITICAL", "Sandbox Escape", "SR-ESC-GETATTR", msg
                        )
                        continue

                if resolved_name in DANGEROUS_CALLS:
                    detected_calls.append(resolved_name)
                    if resolved_name == "open":
                        if self._is_write_mode(node):
                            msg = "File write operation detected."
                            warnings.append(msg)
                            patterns.append("file_write")
                            risk_score += 2
                            add_finding(
                                node, "HIGH", "Filesystem Access", "SR-FS-WRITE", msg
                            )
                    else:
                        msg = (
                            f"Dangerous call (aliased from {raw_name}): {resolved_name}"
                            if is_aliased
                            else f"Dangerous call: {resolved_name}"
                        )
                        warnings.append(msg)
                        patterns.append(f"call_{resolved_name.replace('.', '_')}")
                        risk_score += 3
                        blocked = True
                        category = (
                            "Deserialization"
                            if any(
                                k in resolved_name
                                for k in ("pickle", "marshal", "yaml")
                            )
                            else "Code Injection"
                        )
                        add_finding(node, "CRITICAL", category, "SR-CALL-001", msg)
                elif resolved_name in REFLECTION_CALLS:
                    msg = f"Dynamic reflection call: {resolved_name}()"
                    warnings.append(msg)
                    patterns.append(f"reflection_{resolved_name}")
                    risk_score += 2
                    add_finding(node, "MEDIUM", "Sandbox Escape", "SR-REF-001", msg)

            # 3. Sandbox escape dunder attribute access
            elif isinstance(node, ast.Attribute):
                if node.attr in SANDBOX_ESCAPE_DUNDERS:
                    msg = f"Sandbox escape dunder access: {node.attr}"
                    warnings.append(msg)
                    patterns.append(f"dunder_{node.attr}")
                    risk_score += 4
                    blocked = True
                    add_finding(node, "CRITICAL", "Sandbox Escape", "SR-ESC-001", msg)

            # 4. Suspicious string literals (paths & dunder strings)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                val = node.value
                for susp in SUSPICIOUS_PATHS:
                    if susp in val and len(val) > 3:
                        msg = f"Suspicious path reference: {val[:50]}"
                        warnings.append(msg)
                        patterns.append("suspicious_path")
                        risk_score += 1
                        add_finding(
                            node, "MEDIUM", "Sensitive Path", "SR-PATH-001", msg
                        )
                        break
                if val in SANDBOX_ESCAPE_DUNDERS:
                    msg = f"Suspicious dunder string literal: {val}"
                    warnings.append(msg)
                    patterns.append(f"dunder_str_{val}")
                    risk_score += 3
                    blocked = True
                    add_finding(node, "HIGH", "Sandbox Escape", "SR-ESC-002", msg)

            # 5. Infinite loop detection
            elif isinstance(node, ast.While):
                if isinstance(node.test, ast.Constant) and node.test.value is True:
                    has_exit = any(
                        isinstance(sub, (ast.Break, ast.Return, ast.Raise))
                        for sub in ast.walk(node)
                    )
                    if not has_exit:
                        msg = "Potential infinite loop: 'while True' without break"
                        warnings.append(msg)
                        patterns.append("infinite_loop")
                        risk_score += 2
                        add_finding(
                            node, "MEDIUM", "Resource Exhaustion", "SR-DOS-LOOP", msg
                        )

            # 6. Memory / CPU bomb heuristics
            elif isinstance(node, ast.BinOp):
                if (
                    isinstance(node.op, ast.Pow)
                    and isinstance(node.right, ast.Constant)
                    and isinstance(node.right.value, (int, float))
                    and node.right.value > 100000
                ):
                    msg = f"Potential CPU/memory bomb: exponentiation by {node.right.value}"
                    warnings.append(msg)
                    patterns.append("resource_bomb_pow")
                    risk_score += 3
                    add_finding(node, "HIGH", "Resource Exhaustion", "SR-DOS-POW", msg)

        if blocked:
            risk_level = "BLOCKED"
        elif risk_score >= 5:
            risk_level = "HIGH"
        elif risk_score >= 2:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return ScanResult(
            risk_level=risk_level,
            blocked=blocked,
            warnings=list(dict.fromkeys(warnings)),
            detected_patterns=list(dict.fromkeys(patterns)),
            detected_imports=list(dict.fromkeys(detected_imports)),
            detected_calls=list(dict.fromkeys(detected_calls)),
            findings=findings,
        )

    def _fold_string(self, node: ast.AST) -> Optional[str]:
        """Fold simple string constant or `'a' + 'b'` concatenation."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._fold_string(node.left)
            right = self._fold_string(node.right)
            if left is not None and right is not None:
                return left + right
        return None

    def _get_func_name(self, node) -> str:
        """Extract fully qualified function name from AST node."""
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            parts = []
            current = node
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
            return ".".join(reversed(parts))
        return "unknown"

    def _is_write_mode(self, call_node: ast.Call) -> bool:
        """Check if open() call has write mode."""
        if len(call_node.args) >= 2:
            mode_arg = call_node.args[1]
            if isinstance(mode_arg, ast.Constant) and isinstance(mode_arg.value, str):
                return any(mode in mode_arg.value for mode in WRITE_MODE_NAMES)

        for kw in call_node.keywords:
            if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
                if isinstance(kw.value.value, str):
                    return any(mode in kw.value.value for mode in WRITE_MODE_NAMES)
        return False
