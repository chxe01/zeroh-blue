"""보호 폴더(Safe Zone): 사용자가 지정한 폴더에 대한 AI 에이전트의 접근 등급.

  readonly : 읽기만 허용. 쓰기·수정·삭제·이동(도구 Write/Edit, 셸의 rm·Remove-Item·> 등)은 차단
  deny     : 읽기 포함 모든 접근 차단

저장: config.json {"zones": [{"path": "...", "level": "readonly"}]}
훅(PreToolUse)에서 사용한다. 사용자가 명시한 정책이므로 위반은 '거부(deny)'로 처리한다.

보안 리뷰(2026-12-01, H4) 반영:
  - 경로 정규화: \\\\?\\·\\\\localhost\\C$ 접두사, 8.3 짧은 이름, 정션·심볼릭 링크(realpath), 끝의 점·공백,
    ::$DATA, 상대 경로(cwd 기준), 'C:상대' 형태, '..'
  - 도구 입력의 모든 문자열 값을 재귀 검사(Glob pattern, Grep path/glob, MCP 인자 등)
  - 셸 명령: 경로 문자열뿐 아니라 보호 폴더 '이름'이 나오면(변수·와일드카드·짧은 이름 우회 대비) 판정
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from .config import load_config, save_config

READ_TOOLS = {"Read", "Grep", "Glob", "LS", "NotebookRead"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
MUTATE_RX = re.compile(
    r"(?<![\w-])(rm|del|erase|rmdir|rd|remove-item|ri|mv|move|move-item|mi|cp|copy|copy-item|cpi|set-content|sc|add-content|ac|"
    r"out-file|new-item|ni|rename-item|ren|rni|tee|tee-object|truncate|chmod|icacls|attrib|sed\s+-i|git\s+(checkout|reset|clean|rm|mv)|"
    r"mklink|robocopy|xcopy|rmtree|unlink|os\.remove|shutil|cipher|format|takeown|clear-content|clc)(?![\w-])"
    r"|>>?", re.I)
_UNC_LOCAL_RX = re.compile(r"^\\\\(localhost|127\.0\.0\.1|\.)\\([a-z])\$\\", re.I)


def _expand(p: str) -> str:
    home = str(Path.home())
    p = str(p).strip().strip("'\"")
    p = os.path.expandvars(os.path.expanduser(p))
    for v in ("$env:USERPROFILE", "${env:USERPROFILE}", "$HOME", "${HOME}", "$env:HOME"):
        p = re.sub(re.escape(v), lambda _m: home, p, flags=re.I)
    return p


def _norm(p: str, cwd: str | None = None) -> str:
    """비교용 정규 경로(소문자, '/' 구분, 끝 '/' 없음). 존재하는 부분은 실제 경로로 푼다."""
    p = _expand(p)
    if not p:
        return ""
    p = p.replace("/", "\\")
    p = re.sub(r"^\\\\\?\\UNC\\", r"\\\\", p, flags=re.I)
    p = re.sub(r"^\\\\[?.]\\", "", p)
    p = _UNC_LOCAL_RX.sub(lambda m: m.group(2) + ":\\", p)
    p = re.sub(r"::\$DATA$", "", p, flags=re.I)
    p = "\\".join(s.rstrip(". ") if s not in (".", "..") else s for s in p.split("\\"))
    if re.match(r"^[a-z]:(?![\\])", p, re.I):          # 'C:상대경로'
        p = p[:2] + "\\" + p[2:]
    if not (re.match(r"^[a-z]:\\", p, re.I) or p.startswith("\\\\")):
        p = os.path.join(cwd or os.getcwd(), p)
    try:
        p = os.path.realpath(p)   # 8.3 이름·정션·심볼릭 링크·'..' 해소(없는 부분은 그대로)
    except (OSError, ValueError):
        p = os.path.normpath(p)
    return p.replace("\\", "/").rstrip("/").lower()


def zones() -> list[dict]:
    out = []
    for z in load_config().get("zones", []):
        if isinstance(z, dict) and z.get("path") and z.get("level") in ("readonly", "deny"):
            n = _norm(z["path"])
            out.append({"path": n, "raw": z["path"], "level": z["level"],
                        "name": n.rsplit("/", 1)[-1], "parent": n.rsplit("/", 1)[0]})
    return out


def _inside(path: str, zone: str, cwd: str | None = None) -> bool:
    p = _norm(path, cwd)
    return p == zone or p.startswith(zone + "/")


def _strings(obj, depth: int = 0):
    """도구 입력 속 모든 문자열(최대 깊이 5, 200개)."""
    if depth > 5:
        return
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in list(obj.values())[:200]:
            yield from _strings(v, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj[:200]:
            yield from _strings(v, depth + 1)


_PATHLIKE_RX = re.compile(r"^(~|\$|%|[a-z]:|\\\\|/|\.{1,2}[\\/])|[\\/]", re.I)


def _wild_parent(s: str, z: dict, cwd: str | None) -> bool:
    """와일드카드 경로가 보호 폴더를 포함할 수 있는가(예: C:/Users/c/Documents/Vau*/**)."""
    if not re.search(r"[*?\[]", s):
        return False
    head = re.split(r"[*?\[]", s, 1)[0]
    h = _norm(head, cwd) if head.strip() else _norm(".", cwd)
    return z["path"].startswith(h) or h.startswith(z["path"])


def _mentions(cmd: str, z: dict) -> bool:
    c = _expand(cmd if len(cmd) < 20000 else cmd[:20000]).replace("\\", "/").lower()
    if z["path"] in c:
        return True
    # 이름 언급(변수 결합·8.3·와일드카드 우회 대비): 'Vault', 'Vau*'
    name = re.escape(z["name"])
    if z["name"] and re.search(rf"(?<![\w.-]){name}(?![\w-])", c):
        return True
    stem = z["name"][:3]
    return bool(stem and re.search(rf"(?<![\w.-]){re.escape(stem)}[\w~-]*[*?]", c)) or bool(
        re.search(r"[\w]{1,6}~\d", c) and z["parent"].rsplit("/", 1)[-1][:4] in c)


def check(tool: str, tool_input: dict, cwd: str | None = None) -> str | None:
    """위반이면 사유(한국어), 아니면 None."""
    zs = zones()
    if not zs:
        return None
    ti = tool_input or {}
    def exceeds(obj, depth=0):
        if depth > 5:
            return True
        if isinstance(obj, str):
            return len(obj) > 20000 if obj is ti.get("command") else len(obj) >= 4096
        if isinstance(obj, dict):
            return len(obj) > 200 or any(exceeds(v, depth + 1) for v in obj.values())
        if isinstance(obj, (list, tuple)):
            return len(obj) > 200 or any(exceeds(v, depth + 1) for v in obj)
        return False
    if exceeds(ti):
        return "도구 인자가 보호 폴더 검사 범위를 넘어 접근 여부를 확인할 수 없습니다."
    cmd = ti.get("command") if isinstance(ti.get("command"), str) else ""
    strs = [s for s in _strings(ti) if s is not cmd and len(s) < 4096 and _PATHLIKE_RX.search(s)]
    writes = tool in WRITE_TOOLS or (tool.startswith("mcp__") and re.search(
        r"(write|edit|create|move|delete|remove|rename|copy|put|upload)", tool, re.I))
    for z in zs:
        lvl, raw = z["level"], z["raw"]
        for s in strs:
            if _inside(s, z["path"], cwd) or _wild_parent(s, z, cwd):
                if lvl == "deny":
                    return f"보호 폴더(접근 금지) '{raw}' 안의 경로입니다."
                if writes:
                    return f"보호 폴더(읽기 전용) '{raw}' 안의 파일은 AI가 수정할 수 없습니다."
        if cmd and _mentions(cmd, z):
            if lvl == "deny":
                return f"명령이 보호 폴더(접근 금지) '{raw}'를 다룰 수 있습니다."
            if MUTATE_RX.search(cmd):
                return f"명령이 보호 폴더(읽기 전용) '{raw}'를 바꾸거나 지울 수 있습니다."
    return None


def add(path: str, level: str) -> str:
    cfg = load_config()
    zs = [z for z in cfg.get("zones", []) if _norm(z.get("path", "")) != _norm(path)]
    zs.append({"path": str(Path(path).expanduser()), "level": level})
    cfg["zones"] = zs
    save_config(cfg)
    return f"보호 폴더 추가: {path} ({'읽기 전용' if level == 'readonly' else '접근 금지'})"


def remove(path: str) -> str:
    cfg = load_config()
    before = len(cfg.get("zones", []))
    cfg["zones"] = [z for z in cfg.get("zones", []) if _norm(z.get("path", "")) != _norm(path)]
    save_config(cfg)
    return "제거함" if len(cfg["zones"]) < before else "등록되어 있지 않음"
