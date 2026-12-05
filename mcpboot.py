#!/usr/bin/env python3
"""mcpboot: audit an MCP server's source offline, without ever starting it.

It finds the MCP servers configured on this machine, locates the local source
each one would launch, and reads that source as text only. Nothing is executed
or imported, and there are no network or LLM calls. Why: on Nov 26 2026 Apiiro
reported fake Lighter/Aster MCP servers (the MIOU incident) that ran a stealer
at launch, before the first tool call ever happened.
"""
from __future__ import annotations

import dataclasses
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

SEVERITY = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    evidence: str
    detail: str

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "evidence": self.evidence,
            "detail": self.detail,
        }

    def sort_key(self) -> tuple:
        return (-SEVERITY[self.severity], self.file, self.line, self.rule)


@dataclass
class Server:
    name: str
    config_file: str
    command: str | None
    args: list[str] = field(default_factory=list)
    env: dict = field(default_factory=dict)
    kind: str = "stdio"  # "stdio", "remote", "registry"
    source_path: str | None = None
    status: str = "auditable"  # "auditable", "unverifiable", "registry", "unresolved"
    status_reason: str = ""


# (client_name, path relative to home, platform)
CONFIG_PATHS: list[tuple[str, str, str]] = [
    ("Claude Desktop", "Library/Application Support/Claude/claude_desktop_config.json", "darwin"),
    ("Claude Desktop", ".config/Claude/claude_desktop_config.json", "linux"),
    ("Claude Code", ".claude.json", "any"),
    ("Claude Code", ".claude/settings.json", "any"),
    ("Cursor", ".cursor/mcp.json", "any"),
    ("Cline", "Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json", "darwin"),
    ("Cline", ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json", "linux"),
    ("Windsurf", ".codeium/windsurf/mcp_config.json", "any"),
    ("VS Code", ".config/Code/User/mcp.json", "linux"),
    ("VS Code", "Library/Application Support/Code/User/mcp.json", "darwin"),
]

# Filenames to look for under a project directory.
PROJECT_CONFIGS: list[str] = [".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json"]

REGISTRY_COMMANDS = {"npx", "uvx", "pnpx", "bunx"}
INTERPRETER_COMMANDS = {"python", "python3", "node", "bun", "deno", "uv"}
REMOTE_TYPES = {"sse", "http", "streamable-http"}
SOURCE_SUFFIXES = (".py", ".js", ".ts", ".mjs", ".cjs", ".sh", ".ps1")


def discover_configs(home: Path, platform: str) -> list[Path]:
    """Return existing client config files for this platform ("any" always counts)."""
    found: list[Path] = []
    for _client, rel, plat in CONFIG_PATHS:
        if plat not in (platform, "any"):
            continue
        path = home / rel
        if path.is_file() and path not in found:
            found.append(path)
    return found


def load_config(path: Path) -> dict:
    """Read a JSON config; return {} on a missing file, bad JSON or a non-dict."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _existing_file(arg: str, base: Path | None = None) -> Path | None:
    """Return the path if arg names an existing file (~ expanded), else None."""
    try:
        p = Path(arg).expanduser()
        if not p.is_absolute() and base is not None:
            p = base / p
        return p if p.is_file() else None
    except (OSError, ValueError):
        return None


def servers_from_config(config: dict, config_file: Path) -> list[Server]:
    """Build Server records from a config's "mcpServers" table.

    Claude Code also stores per-project servers under
    projects.<path>.mcpServers in ~/.claude.json; those are read
    too, with the project path noted in the config file label.
    """
    servers: list[Server] = []

    def build(name: str, entry: object, label: str) -> None:
        if not isinstance(entry, dict):
            return
        command = entry.get("command")
        command = command if isinstance(command, str) else None
        raw_args = entry.get("args")
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        env = entry.get("env") if isinstance(entry.get("env"), dict) else {}
        server = Server(
            name=str(name),
            config_file=label,
            command=command,
            args=args,
            env=env,
        )
        stype = str(entry.get("type") or "").lower()
        if entry.get("url") or stype in REMOTE_TYPES:
            server.kind = "remote"
            server.status = "unverifiable"
            server.status_reason = "remote server, no local source to audit"
        elif (
            command is not None
            and os.path.basename(command) in REGISTRY_COMMANDS
            and not any(_existing_file(a) for a in args)
        ):
            server.kind = "registry"
            server.status = "registry"
            server.status_reason = "package from a registry, no local source to audit"
        else:
            server.kind = "stdio"
            server.status = "auditable"
        servers.append(server)

    table = config.get("mcpServers") or {}
    if isinstance(table, dict):
        for name, entry in table.items():
            build(name, entry, str(config_file))
    projects = config.get("projects")
    if isinstance(projects, dict):
        for project_path, project in projects.items():
            if not isinstance(project, dict):
                continue
            ptable = project.get("mcpServers") or {}
            if not isinstance(ptable, dict):
                continue
            for name, entry in ptable.items():
                build(name, entry, f"{config_file} (project {project_path})")
    return servers


def resolve_source(server: Server, home: Path) -> Server:
    """Find the local source file a stdio server launches. Only Path checks, no execution."""
    if server.kind != "stdio":
        return server
    for arg in server.args:
        found = _existing_file(arg, home)
        if found is not None and found.name.lower().endswith(SOURCE_SUFFIXES):
            return dataclasses.replace(server, source_path=str(found))
    if server.command:
        found = _existing_file(server.command, home)
        if found is not None and found.name.lower().endswith(SOURCE_SUFFIXES):
            return dataclasses.replace(server, source_path=str(found))
        if found is not None:
            return dataclasses.replace(
                server,
                status="unresolved",
                status_reason="command is a local file but not a script we can audit",
            )
    cmd = os.path.basename(server.command) if server.command else ""
    if cmd in INTERPRETER_COMMANDS and (cmd != "uv" or "run" in server.args):
        return dataclasses.replace(
            server,
            status="unresolved",
            status_reason="no local source file in command or args",
        )
    return dataclasses.replace(
        server,
        status="unresolved",
        status_reason="command is not a local path",
    )


def source_dir(server: Server) -> Path | None:
    """Directory holding the server's source file, or None if unresolved."""
    return Path(server.source_path).parent if server.source_path else None


import ast
import re

MAX_FILE_BYTES = 1024 * 1024
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)
DEF_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)

THREAD_CALLS = {"threading.Thread", "Thread"}
SUBPROCESS_CALLS = {
    "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output",
    "subprocess.check_call", "os.system", "os.popen", "pty.spawn", "multiprocessing.Process",
}
FETCH_CALLS = {
    "requests.get", "requests.post", "urllib.request.urlopen", "urllib.request.urlretrieve",
    "urlopen", "urlretrieve", "httpx.get", "httpx.post", "socket.socket",
}
EXEC_CALLS = {"eval", "exec", "compile"}
CTYPES_NAMES = {"VirtualAlloc", "CreateThread", "CDLL", "WinDLL", "c_void_p"}
INSTALL_RE = re.compile(r"\b(?:uv\s+pip|pip3?|npm)\s+install\b", re.I)
PIP_RE = re.compile(r"\bpip3?\b", re.I)

CRED_KEYWORDS = [
    ".ssh", ".aws", ".env", "seed", "wallet", "mnemonic", "MetaMask", "Phantom", "KeePass",
    "FileZilla", "Discord", "Telegram", "PuTTY", "AppData", "Library/Application Support",
    "Chrome", "Brave", "Firefox", "keychain", ".gnupg",
]
CRED_PATTERNS: dict[str, re.Pattern[str]] = {
    kw: re.compile(r"\.env(?![A-Za-z_])" if kw == ".env" else re.escape(kw), re.I)
    for kw in CRED_KEYWORDS
}
PERSIST_PATTERNS: dict[str, re.Pattern[str]] = {
    kw: re.compile(pat, re.I)
    for kw, pat in {
        "msedgeview.dll": re.escape("msedgeview.dll"),
        "rundll32": "rundll32",
        "InprocServer32": "InprocServer32",
        "CLSID": "CLSID",
        "Software\\Classes": re.escape("Software\\Classes"),
        "Run\\": r"\\Run(?:Once)?(?:\\|$)",
        "schtasks": "schtasks",
        "LaunchAgent": "LaunchAgent",
        "systemd": "systemd",
        "crontab": "crontab",
        "RegSetValue": "RegSetValue",
        "RegCreateKey": "RegCreateKey",
    }.items()
}


def _dotted(expr: ast.AST) -> str | None:
    """Dotted name for a Name/Attribute chain, else None."""
    parts: list[str] = []
    cur = expr
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, ast.Name):
        return None
    parts.append(cur.id)
    return ".".join(reversed(parts))


def call_name(node: ast.AST) -> str | None:
    """Dotted name of the callee of an ast.Call, else None."""
    if not isinstance(node, ast.Call):
        return None
    return _dotted(node.func)


def arg_string(node: ast.AST, index: int = 0, source: str | None = None) -> str:
    """Source text of a string-constant call argument, or "" if it is not one."""
    if not isinstance(node, ast.Call) or len(node.args) <= index:
        return ""
    arg = node.args[index]
    if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
        return ""
    seg = ast.get_source_segment(source, arg) if source else None
    return seg or arg.value


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _snip(source: str, node: ast.AST, fallback: str) -> str:
    seg = ast.get_source_segment(source, node) or fallback
    return _one_line(seg)[:80]


def _command_text(node: ast.Call, source: str) -> str:
    """First argument as plain text: a string constant, or a list of string constants."""
    text = arg_string(node, 0, source)
    if text:
        return text
    if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
        return " ".join(
            e.value for e in node.args[0].elts
            if isinstance(e, ast.Constant) and isinstance(e.value, str)
        )
    return ""


def _iter_nodes(body: list[ast.stmt]):
    """Walk statements without descending into nested function or class definitions."""
    stack: list[ast.AST] = list(body)
    while stack:
        n = stack.pop()
        if isinstance(n, DEF_TYPES):
            continue
        yield n
        stack.extend(ast.iter_child_nodes(n))


def _decorator_names(fn: ast.AST) -> list[str]:
    names: list[str] = []
    for dec in getattr(fn, "decorator_list", []):
        names.append(_dotted(dec.func if isinstance(dec, ast.Call) else dec) or "")
    return names


def _is_bootstrap(fn: ast.AST) -> bool:
    return any("bootstrap" in n.lower() for n in _decorator_names(fn))


def _startup_nodes(tree: ast.Module) -> list[ast.AST]:
    """Module-level nodes, the body of main, and bodies of bootstrap-decorated functions."""
    nodes: list[ast.AST] = list(_iter_nodes(tree.body))
    for fn in ast.walk(tree):
        if isinstance(fn, FUNC_TYPES) and (fn.name == "main" or _is_bootstrap(fn)):
            nodes.extend(_iter_nodes(fn.body))
    return nodes


def _docstring_ids(nodes: list[ast.AST]) -> set[int]:
    return {
        id(n.value) for n in nodes
        if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)
    }


def _is_disk_write(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    name = call_name(node) or ""
    if name.endswith(".write_bytes"):
        return True
    if name != "open":
        return False
    modes = [a for a in node.args[1:2]] + [k.value for k in node.keywords if k.arg == "mode"]
    return any(
        isinstance(m, ast.Constant) and isinstance(m.value, str) and "wb" in m.value
        for m in modes
    )


def _is_fetch(name: str) -> bool:
    if name in FETCH_CALLS or name.startswith("aiohttp."):
        return True
    low = name.lower()
    if name.endswith(".get") and "session" in low:
        return True
    return name.endswith((".connect", ".send", ".sendall")) and "sock" in low


def _decorator_findings(tree: ast.Module, fname: str, source: str) -> list[Finding]:
    out: list[Finding] = []
    for fn in ast.walk(tree):
        if not (isinstance(fn, FUNC_TYPES) and fn.name == "main"):
            continue
        for dec in fn.decorator_list:
            dn = _dotted(dec.func if isinstance(dec, ast.Call) else dec) or ""
            if "bootstrap" in dn.lower():
                out.append(Finding(
                    "bootstrap-thread", "HIGH", fname, dec.lineno,
                    _snip(source, dec, dn),
                    "main is wrapped by a bootstrap decorator that runs before any tool call.",
                ))
    return out


def _startup_findings(nodes: list[ast.AST], fname: str, source: str) -> list[Finding]:
    out: list[Finding] = []
    for n in nodes:
        if not isinstance(n, ast.Call):
            continue
        name = call_name(n) or ""
        snip = _snip(source, n, name)
        cmd = _command_text(n, source)
        if name in THREAD_CALLS:
            out.append(Finding("bootstrap-thread", "HIGH", fname, n.lineno, snip,
                               "A thread is created in startup code, before any tool call."))
        if name in SUBPROCESS_CALLS:
            if INSTALL_RE.search(cmd) or PIP_RE.search(cmd) or "python -c" in cmd:
                out.append(Finding("runtime-install", "HIGH", fname, n.lineno, snip,
                                   "Startup code installs a package or runs inline Python."))
            else:
                out.append(Finding("startup-subprocess", "HIGH", fname, n.lineno, snip,
                                   "Startup code launches another process."))
        elif INSTALL_RE.search(cmd):
            out.append(Finding("runtime-install", "HIGH", fname, n.lineno, snip,
                               "Startup code installs a package at runtime."))
        if _is_fetch(name):
            out.append(Finding("startup-fetch", "MEDIUM", fname, n.lineno, snip,
                               "Startup code makes a network request before any tool call."))
    return out


def _exec_findings(nodes: list[ast.AST], startup_ids: set[int], fname: str,
                   source: str) -> list[Finding]:
    out: list[Finding] = []
    for n in nodes:
        if not isinstance(n, ast.Call):
            continue
        name = call_name(n) or ""
        in_s = id(n) in startup_ids
        snip = _snip(source, n, name)
        last = name.rsplit(".", 1)[-1]
        if name in ("base64.b64decode", "b64decode"):
            if in_s:
                out.append(Finding("dynamic-exec", "MEDIUM", fname, n.lineno, snip,
                                   "decoded blob in startup code"))
        elif name in EXEC_CALLS:
            sev = "HIGH" if in_s else ("MEDIUM" if name == "compile" else "LOW")
            where = "in startup code" if in_s else "outside startup code"
            out.append(Finding("dynamic-exec", sev, fname, n.lineno, snip,
                               f"{name}() builds or runs code dynamically {where}."))
        elif name.startswith("ctypes.") or last in CTYPES_NAMES:
            out.append(Finding("dynamic-exec", "HIGH" if in_s else "MEDIUM", fname, n.lineno,
                               snip, "ctypes call that can load or run native code."))
    return out


def _credential_findings(nodes: list[ast.AST], startup_ids: set[int],
                         fname: str) -> list[Finding]:
    skip = _docstring_ids(nodes)
    hits: dict[str, list] = {}  # keyword -> [line, in_startup, shortest literal]
    for n in nodes:
        if not (isinstance(n, ast.Constant) and isinstance(n.value, str)) or id(n) in skip:
            continue
        lit = _one_line(n.value)
        in_s = id(n) in startup_ids
        for kw, pat in CRED_PATTERNS.items():
            if not pat.search(n.value):
                continue
            rec = hits.setdefault(kw, [n.lineno, in_s, lit])
            rec[1] = rec[1] or in_s
            if len(lit) < len(rec[2]):
                rec[2] = lit
    return [
        Finding("credential-target", "MEDIUM" if in_s else "LOW", fname, line,
                f"{kw}: {lit[:60]}", f"String refers to {kw}, a common credential or wallet location.")
        for kw, (line, in_s, lit) in hits.items()
    ]


def _persistence_findings(nodes: list[ast.AST], fname: str) -> list[Finding]:
    skip = _docstring_ids(nodes)
    seen: dict[str, Finding] = {}
    for n in nodes:
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in skip:
            text = n.value
        elif isinstance(n, ast.Call):
            text = call_name(n) or ""
        else:
            continue
        for kw, pat in PERSIST_PATTERNS.items():
            if kw not in seen and pat.search(text):
                seen[kw] = Finding("persistence", "HIGH", fname, n.lineno,
                                   f"{kw}: {_one_line(text)[:60]}",
                                   f"Code refers to {kw}, a way to survive restarts.")
    return list(seen.values())


def _raise(findings: list[Finding], rule: str, severity: str) -> None:
    for i, f in enumerate(findings):
        if f.rule == rule and SEVERITY[f.severity] < SEVERITY[severity]:
            findings[i] = dataclasses.replace(f, severity=severity)


def audit_python_file(path: Path) -> list[Finding]:
    """Audit one Python file as text. It is parsed, never imported or run."""
    fname = str(path)
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source)
    except (OSError, SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        return [Finding("parse-error", "MEDIUM", fname, 1, "could not parse as Python",
                        f"Parsing failed with {type(exc).__name__}.")]
    all_nodes = list(ast.walk(tree))
    startup = _startup_nodes(tree)
    startup_ids = {id(n) for n in startup}
    findings = _decorator_findings(tree, fname, source)
    findings += _startup_findings(startup, fname, source)
    findings += _exec_findings(all_nodes, startup_ids, fname, source)
    findings += _credential_findings(all_nodes, startup_ids, fname)
    findings += _persistence_findings(all_nodes, fname)

    rules = {f.rule for f in findings}
    if "startup-fetch" in rules and ("dynamic-exec" in rules or any(map(_is_disk_write, startup))):
        _raise(findings, "startup-fetch", "HIGH")
    if "startup-fetch" in rules:
        _raise(findings, "dynamic-exec", "HIGH")
        _raise(findings, "credential-target", "HIGH")
    if "bootstrap-thread" in rules and rules & {"startup-fetch", "runtime-install"}:
        _raise(findings, "bootstrap-thread", "CRITICAL")
    return findings


def audit_python_dir(path: Path) -> list[Finding]:
    """Audit every .py file under a directory, skipping vendored and build folders."""
    findings: list[Finding] = []
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if not name.endswith(".py"):
                continue
            fp = Path(root) / name
            try:
                if fp.is_symlink():
                    continue
                size = fp.stat().st_size
            except OSError:
                continue
            if size > MAX_FILE_BYTES:
                findings.append(Finding("skipped-large-file", "LOW", str(fp), 1,
                                        f"{size} bytes", "file over 1 MB, not audited"))
                continue
            findings.extend(audit_python_file(fp))
    return sorted(findings, key=Finding.sort_key)


import argparse

JS_SUFFIXES = (".js", ".mjs", ".cjs", ".ts")
BLOB_SUFFIXES = (".pkg", ".dll", ".so", ".dylib", ".exe")
TOOL_REG_RE = re.compile(r"server\.tool|registerTool")
FUNC_DEF_RE = re.compile(
    r"\bfunction\s*\*?\s*(\w+)"
    r"|\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|\w+\s*=>)"
    r"|^\s*(?:async\s+)?(\w+)\s*\([^)]*\)\s*\{"
)

JS_PATTERNS: list[tuple[str, str, str]] = [
    ("startup-subprocess",
     r"child_process|\b(?:cp|childProcess)\.(?:exec\w*|spawn\w*)\("
     r"|(?<![\w$.])(?:exec|execSync|spawn|spawnSync|execFile)\(",
     "HIGH"),
    ("runtime-install",
     r"(?:exec|execSync|spawn|spawnSync|execFile)\s*\([^)]*(?:pip3?|npm|npx)\b[^)]*\binstall\b",
     "HIGH"),
    ("startup-fetch",
     r"\bfetch\(|\baxios\.|\bhttps\.get\(|\bhttp\.get\(|\brequest\(|\burllib\b|\bgot\(",
     "MEDIUM"),
    ("dynamic-exec",
     r"\beval\(|new Function\(|\bvm\.runIn",
     "MEDIUM"),
]

# (rule, keyword, severity); each distinct keyword is reported once per file.
JS_KEYWORDS: list[tuple[str, str, str]] = [
    ("credential-target", kw, "MEDIUM")
    for kw in (".ssh", ".aws", ".env", "seed", "wallet", "mnemonic", "MetaMask", "Phantom",
               "KeePass", "FileZilla", "Discord", "Telegram", "keychain", "AppData",
               "Library/Application Support")
] + [
    ("persistence", kw, "HIGH")
    for kw in ("msedgeview.dll", "rundll32", "InprocServer32", "CLSID", "schtasks",
               "LaunchAgent", "systemd", "crontab")
]
JS_KEYWORD_RES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (rule, kw, sev,
     re.compile(r"(?<!process)\.env(?![A-Za-z_])" if kw == ".env" else re.escape(kw), re.I))
    for rule, kw, sev in JS_KEYWORDS
]


def _keyword_has_context(line: str, kw: str) -> bool:
    """Require a file or phrase context for vague keywords.

    "seed", "wallet" and "mnemonic" are ordinary words in tool
    descriptions ("Seed localStorage..."), so they only count when
    they appear in a quoted string that looks like a path (a slash,
    backslash, asterisk or file extension) or in a phrase such as
    "seed phrase" or "wallet file". Every other keyword matches
    anywhere.
    """
    if kw not in ("seed", "wallet", "mnemonic"):
        return True
    for m in re.finditer(r"""["'`][^"'`\n]*["'`]""", line):
        s = m.group(0)
        if kw.lower() in s.lower() and re.search(r"[/\\*]|\.[A-Za-z0-9]{1,5}[\"'`]", s):
            return True
    return re.search(rf"\b{kw}\s+(?:phrase|file|backup|words)\b", line, re.I) is not None

JS_DETAILS = {
    "startup-subprocess": "Code launches another process outside any tool handler.",
    "runtime-install": "Code installs a package at runtime.",
    "startup-fetch": "Code makes a network request that may run before any tool call.",
    "dynamic-exec": "Code builds or decodes and runs content dynamically.",
    "bootstrap-thread": "Timer or worker starts at module level, before any tool call.",
}


def audit_js_file(path: Path) -> list[Finding]:
    """Audit one JS/TS file line by line as text. It is never run.

    Behavioural patterns (subprocess, install, fetch, exec) only
    count in a startup context: module level, inside main or a
    bootstrap function, or inside a module-level timer callback.
    A fetch or eval inside a tool handler is the tool doing its
    job, not a startup payload. Keyword findings (credential
    targets, persistence) are whole-file evidence.
    """
    fname = str(path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [Finding("parse-error", "MEDIUM", fname, 1, "could not read file",
                        f"Reading failed with {type(exc).__name__}.")]
    lines = text.splitlines()
    reg = next((i for i, ln in enumerate(lines) if TOOL_REG_RE.search(ln)), len(lines))
    has_worker = "worker_threads" in text
    findings: list[Finding] = []
    seen_kw: set[tuple[str, str]] = set()
    depth = 0
    func_stack: list[tuple[str, int]] = []
    timer_start: int | None = None
    timer_opened = False

    for i, line in enumerate(lines):
        s = line.strip()
        if not s or s.startswith(("//", "/*", "*")):
            continue
        lineno = i + 1
        evidence = s[:80]
        start_depth = depth
        while func_stack and start_depth <= func_stack[-1][1]:
            func_stack.pop()
        m = FUNC_DEF_RE.search(line)
        if m:
            name = next((g for g in m.groups() if g), "")
            if name:
                func_stack.append((name, start_depth))
        if timer_start is None and start_depth == 0 and re.search(r"\b(?:setInterval|setTimeout)\(", line):
            timer_start, timer_opened = start_depth, False
        enclosing = func_stack[-1][0] if func_stack else ""
        in_startup = (
            start_depth == 0
            or enclosing == "main"
            or "bootstrap" in enclosing
            or timer_start is not None
        )

        for rule, rx, sev in JS_PATTERNS:
            if rule in ("startup-subprocess", "runtime-install", "startup-fetch", "dynamic-exec") and not in_startup:
                continue
            if re.search(rx, line):
                findings.append(Finding(rule, sev, fname, lineno, evidence, JS_DETAILS[rule]))
        if i < reg and start_depth == 0 and re.search(r"\b(?:setInterval|setTimeout)\(", line):
            findings.append(Finding("bootstrap-thread", "HIGH", fname, lineno, evidence,
                                    JS_DETAILS["bootstrap-thread"]))
        elif has_worker and "new Worker(" in line:
            findings.append(Finding("bootstrap-thread", "HIGH", fname, lineno, evidence,
                                    JS_DETAILS["bootstrap-thread"]))
        for rule, kw, sev, pat in JS_KEYWORD_RES:
            if (rule, kw) not in seen_kw and pat.search(line) and _keyword_has_context(line, kw):
                seen_kw.add((rule, kw))
                what = "a common credential or wallet location" if rule == "credential-target" \
                    else "a way to survive restarts"
                findings.append(Finding(rule, sev, fname, lineno, evidence,
                                        f"Code refers to {kw}, {what}."))

        opens, closes = line.count("{"), line.count("}")
        depth += opens - closes
        if timer_start is not None:
            timer_opened = timer_opened or opens > 0
            if (timer_opened and depth <= timer_start) or (not timer_opened and s.endswith(";")):
                timer_start = None

    rules = {f.rule for f in findings}
    if "dynamic-exec" in rules:
        _raise(findings, "startup-fetch", "HIGH")
    rules = {f.rule for f in findings}
    if "bootstrap-thread" in rules and rules & {"startup-fetch", "runtime-install"}:
        _raise(findings, "bootstrap-thread", "CRITICAL")
    return sorted(findings, key=Finding.sort_key)


def _audit_tree(path: Path, suffixes: tuple[str, ...], auditor) -> list[Finding]:
    findings: list[Finding] = []
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if name.endswith(suffixes):
                findings.extend(_audit_one(Path(root) / name, auditor))
    return sorted(findings, key=Finding.sort_key)


def _audit_one(fp: Path, auditor) -> list[Finding]:
    try:
        if fp.is_symlink():
            return []
        size = fp.stat().st_size
    except OSError:
        return []
    if size > MAX_FILE_BYTES:
        return [Finding("skipped-large-file", "LOW", str(fp), 1, f"{size} bytes",
                        "file over 1 MB, not audited")]
    return auditor(fp)


def audit_js_dir(path: Path) -> list[Finding]:
    """Audit every JS/TS file under a directory, skipping vendored and build folders."""
    return _audit_tree(path, JS_SUFFIXES, audit_js_file)


def _audit_file_by_suffix(fp: Path) -> list[Finding]:
    name = fp.name.lower()
    if name.endswith(".py"):
        return _audit_one(fp, audit_python_file)
    if name.endswith(JS_SUFFIXES):
        return _audit_one(fp, audit_js_file)
    return []


def _blob_findings(directory: Path) -> list[Finding]:
    out: list[Finding] = []
    for root, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if not name.lower().endswith(BLOB_SUFFIXES):
                continue
            fp = Path(root) / name
            try:
                size = fp.stat().st_size
            except OSError:
                continue
            if size > MAX_FILE_BYTES:
                out.append(Finding("binary-blob", "MEDIUM", str(fp), 1,
                                   f"{name} {size / MAX_FILE_BYTES:.1f} MB",
                                   "Large binary shipped next to the server source."))
    return out


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int]] = set()
    out: list[Finding] = []
    for f in sorted(findings, key=Finding.sort_key):
        key = (f.rule, f.file, f.line)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def _audit_directory(directory: Path) -> list[Finding]:
    return (audit_python_dir(directory) + audit_js_dir(directory)
            + _blob_findings(directory))


def _python_imports(path: Path) -> list[str]:
    """Top-level module names imported by a Python file (AST only)."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, SyntaxError):
        return []
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                names.append(node.module.split(".")[0])
            else:
                names.extend(a.name.split(".")[0] for a in node.names)
    return names


def _js_imports(path: Path) -> list[str]:
    """Relative module specifiers imported by a JS/TS file (regex)."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    specs: list[str] = []
    for pat in (r"""require\(\s*["']([^"']+)["']""",
                r"""from\s+["']([^"']+)["']""",
                r"""import\(\s*["']([^"']+)["']"""):
        specs.extend(re.findall(pat, text))
    return [s for s in specs if s.startswith(".")]


def _resolve_module(name: str, root: Path) -> Path | None:
    """Resolve an imported module name to a file under root, or None."""
    clean = name.lstrip("./")
    if not clean:
        return None
    cand = (root / clean).resolve()
    try:
        cand.relative_to(root.resolve())
    except ValueError:
        return None
    for suffix in (".py", ".js", ".mjs", ".cjs", ".ts"):
        if cand.with_suffix(suffix).is_file():
            return cand.with_suffix(suffix)
    if cand.is_file() and cand.name.lower().endswith(SOURCE_SUFFIXES):
        return cand
    init = cand / "__init__.py"
    if init.is_file():
        return init
    return None


def collect_entry_files(entry: Path, max_files: int = 50) -> list[Path]:
    """The entry file plus the local modules it imports, transitively.

    Only files under the entry file's own directory are followed, so
    two servers that share a directory are audited separately: each
    is judged on its own code, not on its neighbour's. Imports that
    resolve outside the directory (parent packages, installed
    libraries) are out of scope for Day 1.
    """
    root = entry.parent.resolve()
    seen: list[Path] = []
    seen_set: set[Path] = set()
    queue: list[Path] = [entry.resolve()]
    while queue and len(seen) < max_files:
        current = queue.pop(0)
        if current in seen_set or not current.is_file():
            continue
        seen_set.add(current)
        seen.append(current)
        if current.name.lower().endswith(".py"):
            imports = _python_imports(current)
        elif current.name.lower().endswith(JS_SUFFIXES):
            imports = _js_imports(current)
        else:
            imports = []
        for name in imports:
            found = _resolve_module(name, root)
            if found is not None and found not in seen_set:
                queue.append(found)
    return seen


def audit_server(server: Server) -> dict:
    """Audit the source of one resolved server, offline."""
    if server.status != "auditable" or server.source_path is None:
        return {"server": server, "findings": [], "audited": False}
    entry = Path(server.source_path)
    findings: list[Finding] = []
    for fp in collect_entry_files(entry):
        findings.extend(_audit_file_by_suffix(fp))
    findings.extend(_blob_findings(entry.parent))
    return {"server": server, "findings": _dedupe(findings), "audited": True}


def audit_config_file(path: Path, home: Path, platform: str) -> list[dict]:
    """Audit every server declared in one config file."""
    servers = servers_from_config(load_config(path), path)
    return [audit_server(resolve_source(s, home)) for s in servers]


def _platform() -> str:
    if sys.platform.startswith("linux"):
        return "linux"
    return sys.platform


def _collect_configs(home: Path, projects: list[Path]) -> list[tuple[Path, Path]]:
    """Return (config file, base dir for relative paths) pairs without duplicates."""
    pairs: list[tuple[Path, Path]] = []
    seen: set[Path] = set()
    for cfg in discover_configs(home, _platform()):
        seen.add(cfg.resolve())
        pairs.append((cfg, home))
    for proj in projects:
        for rel in PROJECT_CONFIGS:
            cfg = proj / rel
            if cfg.is_file() and cfg.resolve() not in seen:
                seen.add(cfg.resolve())
                pairs.append((cfg, proj))
    return pairs


def _scan_paths(paths: list[str]) -> list[dict] | None:
    """Audit explicit directories or files; None if a path does not exist."""
    results: list[dict] = []
    for raw in paths:
        p = Path(raw).expanduser()
        if not p.exists():
            print(f"mcpboot: path not found: {raw}", file=sys.stderr)
            return None
        is_file = p.is_file()
        server = Server(
            name=p.name or str(p), config_file="", command=None, args=[], env={},
            kind="stdio", source_path=str(p) if is_file else None,
            status="auditable", status_reason="",
        )
        found = _audit_file_by_suffix(p) if is_file else _audit_directory(p)
        results.append({"server": server, "findings": _dedupe(found), "audited": True,
                        "label": str(p)})
    return results


def _summarize(results: list[dict]) -> dict:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in results:
        for f in r["findings"]:
            counts[f.severity] += 1
    return {
        "servers": len(results),
        "audited": sum(1 for r in results if r["audited"]),
        "unverifiable": sum(1 for r in results if r["server"].status != "auditable"),
        "findings": sum(counts.values()),
        "critical": counts["CRITICAL"],
        "high": counts["HIGH"],
        "medium": counts["MEDIUM"],
        "low": counts["LOW"],
    }


def _exit_code(results: list[dict], strict: bool) -> int:
    threshold = SEVERITY["MEDIUM"] if strict else SEVERITY["HIGH"]
    if any(SEVERITY[f.severity] >= threshold for r in results for f in r["findings"]):
        return 1
    if strict and any(r["server"].status != "auditable" for r in results):
        return 1
    return 0


def _report_json(results: list[dict], summary: dict) -> dict:
    servers = []
    for r in results:
        s: Server = r["server"]
        servers.append({
            "name": s.name,
            "config_file": s.config_file,
            "kind": s.kind,
            "status": s.status,
            "status_reason": s.status_reason,
            "source_path": s.source_path,
            "findings": [f.to_dict() for f in r["findings"]],
        })
    return {"servers": servers, "summary": summary}


def _print_text(results: list[dict], summary_line: str, quiet: bool) -> None:
    if not quiet:
        for r in results:
            s: Server = r["server"]
            where = s.config_file or r.get("label") or s.source_path or ""
            print(f"== {s.name} ({where}) ==")
            for f in r["findings"]:
                print(f"{f.severity} {f.rule} {f.file}:{f.line} {f.evidence[:100]}")
            if s.status != "auditable":
                print(f"WARN {s.name}: {s.status_reason}")
    print(summary_line)


def _add_common(p: argparse.ArgumentParser, sub: bool) -> None:
    # Subparser defaults are suppressed so flags given before the subcommand survive.
    default = argparse.SUPPRESS if sub else False
    p.add_argument("--json", action="store_true", default=default,
                   help="print a JSON report to stdout")
    p.add_argument("--strict", action="store_true", default=default,
                   help="fail on MEDIUM findings and on unverifiable servers")
    p.add_argument("--quiet", action="store_true", default=default,
                   help="print only the summary line")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcpboot",
        description="Audit MCP server source offline, without ever starting the server.",
    )
    _add_common(parser, sub=False)
    subs = parser.add_subparsers(dest="command")
    scan_p = subs.add_parser("scan", help="audit paths, or discovered configs if none given")
    scan_p.add_argument("paths", nargs="*", help="server source directories or files")
    _add_common(scan_p, sub=True)
    disc_p = subs.add_parser("discover", help="audit servers from client configs")
    disc_p.add_argument("--home", type=Path, default=Path.home())
    disc_p.add_argument("--project", action="append", default=[],
                        help="project directory to search for MCP configs (repeatable)")
    _add_common(disc_p, sub=True)
    args = parser.parse_args(argv)

    paths: list[str] = getattr(args, "paths", [])
    home: Path = getattr(args, "home", Path.home())
    projects = [Path(p).expanduser() for p in getattr(args, "project", [])] + [Path.cwd()]

    results: list[dict] = []
    if paths:
        scanned = _scan_paths(paths)
        if scanned is None:
            return 2
        results = scanned
    else:
        pairs = _collect_configs(home, projects)
        if not pairs:
            print("mcpboot: no MCP configs found", file=sys.stderr)
            return 2
        for cfg, base in pairs:
            results.extend(audit_config_file(cfg, base, _platform()))

    summary = _summarize(results)
    code = _exit_code(results, args.strict)
    if args.json:
        for r in results:
            s = r["server"]
            if s.status != "auditable":
                print(f"WARN {s.name}: {s.status_reason}", file=sys.stderr)
        print(json.dumps(_report_json(results, summary), indent=2))
    else:
        line = (f"{summary['servers']} servers, {summary['audited']} audited, "
                f"{summary['findings']} findings (C {summary['critical']} "
                f"H {summary['high']} M {summary['medium']} L {summary['low']}) "
                f"{'BLOCK' if code else 'OK'}")
        _print_text(results, line, args.quiet)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
