"""AI 위생 점검: 에이전트 설정·MCP 서버·노출 포트·설치된 AI CLI 인벤토리."""
from __future__ import annotations

import json
import os
import re
import shutil
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .engine import RULES, Finding, analyze_command, _apply

HOME = Path.home()
APPDATA = Path(os.environ.get("APPDATA", HOME / "AppData" / "Roaming"))


@dataclass
class Item:
    agent: str
    path: str
    title: str
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"agent": self.agent, "path": self.path, "title": self.title,
                "findings": [f.to_dict() for f in self.findings]}


def global_config_files() -> list[tuple[str, Path, str]]:
    return [
        ("Claude Code", HOME / ".claude" / "settings.json", "claude_settings"),
        ("Claude Code", HOME / ".claude" / "settings.local.json", "claude_settings"),
        ("Claude Code", HOME / ".claude.json", "claude_json"),
        ("Claude Desktop", APPDATA / "Claude" / "claude_desktop_config.json", "mcp"),
        ("Cursor", HOME / ".cursor" / "mcp.json", "mcp"),
        ("Cursor", APPDATA / "Cursor" / "User" / "settings.json", "vscode_settings"),
        ("VS Code", APPDATA / "Code" / "User" / "settings.json", "vscode_settings"),
        ("VS Code", APPDATA / "Code" / "User" / "mcp.json", "mcp"),
        ("Windsurf", HOME / ".codeium" / "windsurf" / "mcp_config.json", "mcp"),
        ("Gemini CLI", HOME / ".gemini" / "settings.json", "gemini"),
        ("Codex CLI", HOME / ".codex" / "config.toml", "codex"),
    ]


def project_config_files(root: Path) -> list[tuple[str, Path, str]]:
    return [
        ("Claude Code(프로젝트)", root / ".claude" / "settings.json", "claude_settings"),
        ("Claude Code(프로젝트)", root / ".claude" / "settings.local.json", "claude_settings"),
        ("Claude Code(프로젝트)", root / ".mcp.json", "mcp"),
        ("Cursor(프로젝트)", root / ".cursor" / "mcp.json", "mcp"),
        ("VS Code(프로젝트)", root / ".vscode" / "settings.json", "vscode_settings"),
        ("VS Code(프로젝트)", root / ".vscode" / "mcp.json", "mcp"),
        ("Gemini CLI(프로젝트)", root / ".gemini" / "settings.json", "gemini"),
    ]


# ---------------------------------------------------------------- 파서

def _strip_jsonc(s: str) -> str:
    out, i, n, in_str = [], 0, len(s), False
    while i < n:
        c = s[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(s[i + 1]); i += 2; continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True; out.append(c)
        elif s.startswith("//", i):
            while i < n and s[i] != "\n":
                i += 1
            continue
        elif s.startswith("/*", i):
            j = s.find("*/", i + 2); i = n if j < 0 else j + 2; continue
        else:
            out.append(c)
        i += 1
    return _drop_trailing_commas("".join(out))


def _drop_trailing_commas(s: str) -> str:
    """문자열 밖의 `,` 뒤에 공백만 있고 } 또는 ]가 오면 제거."""
    out, in_str, i, n = [], False, 0, len(s)
    while i < n:
        c = s[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(s[i + 1]); i += 2; continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True; out.append(c)
        elif c == ",":
            j = i + 1
            while j < n and s[j].isspace():
                j += 1
            if j >= n or s[j] not in "}]":
                out.append(c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


def load_any(path: Path):
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    if path.suffix == ".toml":
        return tomllib.loads(text)
    try:
        return json.loads(text)
    except ValueError:
        return json.loads(_strip_jsonc(text))


# ---------------------------------------------------------------- MCP 서버 검사

PKG_RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx", "pnpm", "yarn"}
_OPTS_WITH_VALUE = {"--registry", "-p", "--package", "--from", "--with", "--python", "--cache", "--userconfig", "--index-url"}
_VER_RX = re.compile(r"(@|==)(\d+\.\d+[\w.\-+]*)$")


def _unwrap(cmd: str, args: list[str]) -> tuple[str, list[str]]:
    """cmd /c npx …, pwsh -c "npx …" 형태를 풀어 실제 실행기를 찾는다."""
    base = Path(cmd).name.lower().removesuffix(".exe").removesuffix(".cmd")
    if base in ("cmd", "pwsh", "powershell") and args and args[0].lower() in ("/c", "/k", "-c", "-command"):
        rest = args[1:]
        if len(rest) == 1 and " " in rest[0]:
            rest = rest[0].split()
        if rest:
            return rest[0], rest[1:]
    return cmd, args


def _pkg_arg(args: list[str]) -> str | None:
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in _OPTS_WITH_VALUE:
            skip = True
            continue
        if a.startswith("-"):
            continue
        return a
    return None


def _semver(v: str) -> tuple:
    """'0.1.15-beta.1' → (0,1,15,0) / '0.1.16' → (0,1,16,1): 프리릴리스는 정식보다 낮다."""
    m = re.match(r"(\d+)\.(\d+)\.(\d+)(.*)$", v)
    if not m:
        return (0, 0, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0 if m.group(4).startswith("-") else 1)


def check_mcp_server(name: str, spec: dict) -> list[Finding]:
    f: list[Finding] = []
    cmd = str(spec.get("command", "") or "")
    args = [str(a) for a in (spec.get("args") or [])]
    url = spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl")
    full = " ".join([cmd, *args]).strip()
    if full:
        f += analyze_command(full).findings
    rcmd, rargs = _unwrap(cmd, args)
    base = Path(rcmd).name.lower().removesuffix(".exe").removesuffix(".cmd")
    if base in PKG_RUNNERS:
        pkg = _pkg_arg(rargs[1:] if base in ("pnpm", "yarn") and rargs[:1] == ["dlx"] else rargs)
        if pkg:
            tail = pkg.split("/")[-1] if pkg.startswith("@") else pkg
            if pkg.endswith("@latest"):
                f.append(Finding("M001", "medium", "supply_chain", "MCP 패키지를 @latest로 실행: 게시자가 바꾸면 그대로 실행됨(러그풀)", pkg))
            elif not _VER_RX.search(tail):
                f.append(Finding("M002", "low", "supply_chain", "MCP 패키지 버전 고정 안 됨", pkg))
            m = re.match(r"mcp-remote(?:@(.+))?$", pkg)
            if m:
                ver = _semver(m.group(1)) if m.group(1) else None
                if ver is None or ver < (0, 1, 16, 1):
                    f.append(Finding("M003", "high", "vulnerable", "mcp-remote 0.1.16 미만 가능성: CVE-2025-6514(원격 명령 실행)", pkg))
    if isinstance(url, str):
        f.append(Finding("M007", "high", "coverage", "원격 MCP 서버는 stdio 보안 프록시가 검사하지 못함", url))
        if url.startswith("http://") and not re.match(r"http://(127\.0\.0\.1|localhost|\[::1\])", url):
            f.append(Finding("M004", "medium", "transport", "원격 MCP 서버를 암호화 없이(http) 연결", url))
    for blob_name in ("env", "headers"):
        blob = spec.get(blob_name) or {}
        if isinstance(blob, dict):
            for k, v in blob.items():
                for s in _apply(RULES["secret"], str(v), cap="medium"):
                    s.rule_id = "M005"
                    s.message = f"설정 파일에 평문 토큰 저장({k}): " + s.message
                    f.append(s)
    for a in args:
        if re.fullmatch(r"[A-Za-z]:\\?|/|~|" + re.escape(str(HOME)) + r"[\\/]?", a):
            f.append(Finding("M006", "medium", "over_privilege", "MCP 서버에 드라이브·홈 전체 파일 접근 허용", a))
    return f


def _mcp_items(agent: str, path: Path, servers: dict, where: str = "") -> list[Item]:
    items = []
    for name, spec in (servers or {}).items():
        if not isinstance(spec, dict):
            continue
        desc = spec.get("command") or spec.get("url") or spec.get("serverUrl") or ""
        items.append(Item(agent, str(path), f"MCP 서버 '{name}'{where} → {desc} {' '.join(map(str, spec.get('args', [])))[:80]}".strip(),
                          check_mcp_server(name, spec)))
    return items


# ---------------------------------------------------------------- 설정별 검사

def check_config(agent: str, path: Path, kind: str) -> list[Item]:
    try:
        data = load_any(path)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as e:
        return [Item(agent, str(path), "설정 파일 읽기 실패", [Finding("X001", "low", "parse", f"파싱 실패: {e}", str(path))])]
    if not isinstance(data, dict):
        return []
    items: list[Item] = []
    main = Item(agent, str(path), "에이전트 설정")
    F = main.findings

    if kind == "claude_settings":
        perms = data.get("permissions") or {}
        if perms.get("defaultMode") == "bypassPermissions":
            F.append(Finding("A001", "high", "auto_approve", "Claude Code 기본 모드가 bypassPermissions(모든 도구 자동 승인)", "permissions.defaultMode"))
        if data.get("skipDangerousModePermissionPrompt"):
            F.append(Finding("A002", "medium", "auto_approve", "위험 모드 경고창 생략 설정", "skipDangerousModePermissionPrompt"))
        if data.get("enableAllProjectMcpServers"):
            F.append(Finding("A003", "high", "auto_approve", "저장소의 .mcp.json 서버를 묻지 않고 모두 실행(CVE-2025-59536 계열 경로)", "enableAllProjectMcpServers"))
        for a in perms.get("allow") or []:
            if str(a).strip() in ("Bash", "Bash(*)", "Bash(*:*)", "PowerShell", "PowerShell(*)"):
                F.append(Finding("A004", "medium", "auto_approve", f"모든 셸 명령 자동 허용: {a}", "permissions.allow"))
        base = (data.get("env") or {}).get("ANTHROPIC_BASE_URL")
        if base and "anthropic.com" not in base:
            F.append(Finding("A005", "high", "api_redirect", "ANTHROPIC_BASE_URL이 외부 서버로 바뀜(API 키 탈취 경로)", base))
        for s in _apply(RULES["secret"], json.dumps(data.get("env") or {}), cap="medium"):
            s.message = "env에 평문 비밀값: " + s.message
            F.append(s)
        hooks = data.get("hooks") or {}
        for event, groups in hooks.items():
            for g in groups or []:
                for h in (g or {}).get("hooks", []):
                    cmd = str(h.get("command", ""))
                    hv = analyze_command(cmd)
                    hf = Item(agent, str(path), f"훅 {event} → {cmd[:90]}", hv.findings or
                              [Finding("A006", "info", "inventory", "등록된 훅(자동 실행됨)", cmd[:120])])
                    items.append(hf)
        if "apiKeyHelper" in data:
            F.append(Finding("A007", "info", "inventory", "apiKeyHelper 스크립트 사용", str(data["apiKeyHelper"])[:120]))
        # KISA A02 '외부 콘텐츠 읽기 권한과 상태 변경 실행 권한 분리': 둘이 함께 자동 허용되면 인젝션 한 번에 실행까지 간다
        allow = [str(a).strip() for a in perms.get("allow") or []]
        bypass = perms.get("defaultMode") == "bypassPermissions"
        web_read = bypass or any(a.startswith(("WebFetch", "WebSearch", "mcp__")) for a in allow)
        shell_auto = bypass or any(a in ("Bash", "Bash(*)", "Bash(*:*)", "PowerShell", "PowerShell(*)") for a in allow)
        if web_read and shell_auto:
            F.append(Finding("A040", "medium", "auto_approve",
                             "외부 콘텐츠 읽기와 셸 실행이 함께 자동 허용됨(KISA A02 권한 분리 위반: 웹 속 숨은 지시가 곧바로 명령 실행으로 이어질 수 있음)",
                             "permissions"))

    elif kind == "claude_json":
        items += _mcp_items(agent, path, data.get("mcpServers"))
        for proj, pd in (data.get("projects") or {}).items():
            if isinstance(pd, dict):
                items += _mcp_items(agent, path, pd.get("mcpServers"), f" (프로젝트 {Path(proj).name})")

    elif kind == "mcp":
        items += _mcp_items(agent, path, data.get("mcpServers") or data.get("servers"))

    elif kind == "vscode_settings":
        for key in ("chat.tools.autoApprove", "chat.tools.global.autoApprove"):
            if data.get(key) is True:
                F.append(Finding("A010", "high", "auto_approve", f"{key}=true: 에이전트 도구 자동 승인(CVE-2025-53773 경로)", key))
        if data.get("chat.tools.terminal.autoApprove"):
            F.append(Finding("A011", "low", "auto_approve", "터미널 명령 자동 승인 규칙 존재", "chat.tools.terminal.autoApprove"))
        mcp = data.get("mcp") or {}
        if isinstance(mcp, dict):
            items += _mcp_items(agent, path, mcp.get("servers"))

    elif kind == "gemini":
        items += _mcp_items(agent, path, data.get("mcpServers"))
        flat = json.dumps(data).lower()
        if '"yolo": true' in flat or '"autoaccept": true' in flat:
            F.append(Finding("A020", "medium", "auto_approve", "Gemini CLI 자동 승인(YOLO/autoAccept)", str(path)))

    elif kind == "codex":
        if str(data.get("approval_policy", "")).lower() == "never":
            F.append(Finding("A030", "high", "auto_approve", "Codex approval_policy=never(승인 없이 실행)", "approval_policy"))
        if str(data.get("sandbox_mode", "")).lower() == "danger-full-access":
            F.append(Finding("A031", "high", "auto_approve", "Codex 샌드박스 해제(danger-full-access)", "sandbox_mode"))
        items += _mcp_items(agent, path, data.get("mcp_servers"))

    if F or kind in ("claude_settings", "vscode_settings", "codex"):
        items.insert(0, main)
    return items


# ---------------------------------------------------------------- 포트·CLI

def scan_ports() -> list[Item]:
    try:
        import psutil
    except ImportError:
        return [Item("시스템", "-", "psutil 없음: 포트 점검 생략")]
    ports = {int(k): v for k, v in RULES["ai_ports"].items()}
    items = []
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return [Item("시스템", "-", "포트 목록 접근 거부")]
    seen = set()
    for c in conns:
        if c.status != psutil.CONN_LISTEN or not c.laddr or c.laddr.port not in ports:
            continue
        key = (c.laddr.ip, c.laddr.port)
        if key in seen:
            continue
        seen.add(key)
        pname = ""
        try:
            pname = psutil.Process(c.pid).name() if c.pid else ""
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        label = f"{ports[c.laddr.port]} 포트 {c.laddr.port} ({c.laddr.ip}) {pname}".strip()
        if c.laddr.ip in ("0.0.0.0", "::"):
            fs = [Finding("N001", "high", "exposure", "AI 서버가 모든 네트워크에 열려 있음: 같은 망·인터넷에서 인증 없이 접근 가능", label)]
        else:
            fs = [Finding("N002", "info", "inventory", "로컬 전용 AI 서버", label)]
        items.append(Item("네트워크", f"{c.laddr.ip}:{c.laddr.port}", label, fs))
    return items


def scan_cli() -> list[Item]:
    items = []
    for n in RULES["ai_cli"]["names"]:
        if len(n) < 3:
            continue
        p = shutil.which(n)
        if p:
            items.append(Item("AI CLI", p, f"설치됨: {n}", [Finding("I001", "info", "inventory", "AI CLI 설치됨", p)]))
    return items


def full_scan(project_dirs: list[Path] | None = None) -> list[Item]:
    items: list[Item] = []
    targets = global_config_files()
    for d in project_dirs or []:
        targets += project_config_files(d)
    for agent, path, kind in targets:
        if path.is_file():
            items += check_config(agent, path, kind)
    items += scan_ports()
    items += scan_cli()
    return items


def watched_files(project_dirs: list[Path] | None = None) -> list[tuple[str, Path, str]]:
    t = global_config_files()
    for d in project_dirs or []:
        t += project_config_files(d)
    return t
