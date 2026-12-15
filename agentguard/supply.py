"""공급망 '패키지 설치 가드'.

AI 코딩 에이전트가 실행하려는 설치 명령(npm/pnpm/yarn/bun/npx, pip/uv/pipx/poetry)에서 패키지 이름을 뽑아
  - registry에 없는 이름(AI가 지어낸 이름 → 공격자가 선점하는 slopsquatting)
  - 인기 패키지와 이름이 비슷한 이름(typosquat)
  - 막 만들어진 패키지, 주간 다운로드가 매우 적은 패키지
  - 설치 스크립트(preinstall/install/postinstall)가 있는 npm 패키지
  - git+/URL 직접 설치
  - OSV(osv.dev)에 악성(MAL-)으로 등록된 패키지, 고정된 버전의 알려진 취약점
를 찾는다. registry 조회는 공개 메타데이터만 쓰고(패키지 이름 외 아무것도 보내지 않음), 실패하면 info 하나만 남기고
통과시킨다(fail-open). 결과 메타데이터는 HOME/pkg_cache.json 에 24시간 캐시한다.

사용:
  python -m agentguard.supply check <npm|pypi> <name>
  python -m agentguard.supply cmd "<install command>"
  python -m agentguard.supply mcp [config.json ...]   (기본: 알려진 전역 MCP 설정, 읽기 전용)
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from . import config
from .engine import Finding, Verdict, _base, _decide, _strip_prefix, split_pipeline, split_statements, tokenize

TIMEOUT = 3.0
USER_AGENT = "agentguard-pkgcheck"
CACHE_TTL = 24 * 3600
CACHE_MAX = 2000
MAX_PKGS = 8            # 한 명령에서 registry 조회할 최대 패키지 수(훅 시간 제한)
MAX_BODY = 32 * 1024 * 1024
NEW_HIGH_DAYS = 7
NEW_MED_DAYS = 30
LOW_DOWNLOADS = 100
TRUSTED_DOWNLOADS = 100_000  # 이 이상이면 이름이 비슷해도 typosquat 경고를 낮춘다
OSV_TIMEOUT = 4.0
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_BATCH_MAX = 50      # querybatch 한 번에 보낼 최대 질의 수
MCP_MAX_PKGS = 200      # mcp 검사에서 조회할 최대 패키지 수

_DATA = Path(__file__).with_name("data") / "popular_packages.json"
NPM_NAME_RX = re.compile(r"^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9_~][a-z0-9._~-]*$", re.I)
PYPI_NAME_RX = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
PYPI_REQ_RX = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


# ---------------------------------------------------------------- 인기 목록·이름 정규화

def _load_popular() -> dict[str, set[str]]:
    try:
        raw = json.loads(_DATA.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"npm": set(), "pypi": set()}
    return {"npm": {n.lower() for n in raw.get("npm", [])},
            "pypi": {_pep503(n) for n in raw.get("pypi", [])}}


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def norm_name(eco: str, name: str) -> str:
    return _pep503(name) if eco == "pypi" else name.lower()


POPULAR = _load_popular()

_HOMO = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("i", "l"), ("|", "l"),
         ("3", "e"), ("4", "a"), ("5", "s"), ("7", "t"), ("$", "s")]


def _skeleton(name: str) -> str:
    s = re.sub(r"[-_./@]", "", name.lower())
    for a, b in _HOMO:
        s = s.replace(a, b)
    return s


def damerau(a: str, b: str, cap: int = 3) -> int:
    """제한형 Damerau-Levenshtein(인접 전치 포함). cap 이상이면 일찍 끝낸다."""
    if abs(len(a) - len(b)) >= cap:
        return cap
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) >= cap:
            return cap
        prev2, prev = prev, cur
    return min(prev[-1], cap)


def typosquat_target(eco: str, name: str) -> str | None:
    """인기 패키지와 '같지는 않지만 비슷한' 이름이면 그 인기 패키지 이름을 돌려준다."""
    n = norm_name(eco, name)
    pop = POPULAR.get(eco, set())
    if n in pop:
        return None
    sk = _skeleton(n)
    limit = 0 if len(n) <= 3 else 1 if len(n) <= 6 else 2  # 짧은 이름은 거리 2가 너무 흔함
    best, best_d = None, 99
    for p in pop:
        if sk == _skeleton(p):
            return p
        if limit:
            d = damerau(n, p, cap=limit + 1)
            if d <= limit and d < best_d:
                best, best_d = p, d
    return best


# ---------------------------------------------------------------- 설치 명령 파싱

# 값을 받는 플래그(값은 패키지가 아님)
_NPM_VAL = {"--registry", "--prefix", "-w", "--workspace", "--tag", "--cache", "-C", "--dir", "--filter", "-F",
            "--userconfig", "--globalconfig", "--loglevel", "--network-concurrency", "--modules-folder", "--cwd",
            "--otp", "--scope", "--call", "-c", "--shell", "--omit", "--include", "--install-strategy"}
_PIP_VAL = {"-i", "--index-url", "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root",
            "--python", "-p", "--trusted-host", "--platform", "--python-version", "--implementation", "--abi",
            "--only-binary", "--no-binary", "--src", "--upgrade-strategy", "--cache-dir", "--log", "--proxy",
            "--timeout", "--retries", "--progress-bar", "--index", "--default-index", "--group", "--optional",
            "--extra", "-G", "--source", "-E", "--extras", "--pip-args", "--suffix", "--spec", "--with",
            "--package", "--from", "--config-settings", "-C", "--global-option", "--report", "--exists-action",
            "--python-platform", "--index-strategy", "--keyring-provider", "--resolution", "--prerelease",
            "--allow-python-downloads", "--rev", "--tag", "--branch", "--path", "--directory", "--project"}
_FILE_FLAGS = {"-r", "--requirement", "-c", "--constraint", "--constraints", "--requirements"}
_URL_PREFIX = ("http://", "https://", "git+", "git://", "ssh://", "svn+", "hg+", "bzr+", "github:", "gitlab:",
               "bitbucket:", "gist:", "ftp://")
_LOCAL_SUFFIX = (".tgz", ".tar.gz", ".tar", ".zip", ".whl", ".tar.bz2", ".egg")


def _is_url(t: str) -> bool:
    return t.lower().startswith(_URL_PREFIX) or "://" in t


def _is_local(t: str) -> bool:
    tl = t.lower()
    return (tl in (".", "..") or tl.startswith(("./", "../", ".\\", "..\\", "/", "\\", "~", "file:", "link:", "workspace:"))
            or re.match(r"^[a-z]:[\\/]", tl) is not None or tl.endswith(_LOCAL_SUFFIX))


def _npm_spec(tok: str, out: list) -> None:
    t = tok.strip()
    if not t:
        return
    if _is_url(t):
        out.append(("url", t, None)); return
    if _is_local(t):
        return
    if "@npm:" in t:  # 별칭: alias@npm:real@1.0
        t = t.split("@npm:", 1)[1]
    at = t.rfind("@")
    name, ver = (t[:at], t[at + 1:] or None) if at > 0 else (t, None)
    if not name.startswith("@") and "/" in name:  # user/repo → GitHub 단축형
        out.append(("url", t, None)); return
    if NPM_NAME_RX.match(name):
        out.append(("npm", name, ver))


def _pypi_spec(tok: str, out: list) -> None:
    t = tok.strip()
    if not t:
        return
    m = re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*\s*(\[[^\]]*\])?\s*@\s*(\S+)", t)
    if m and _is_url(m.group(2)):  # name @ https://... (PEP 508 직접 참조)
        out.append(("url", m.group(2), None)); return
    if _is_url(t):
        out.append(("url", t, None)); return
    if _is_local(t) or "/" in t or "\\" in t:
        return
    t = t.split(";", 1)[0].strip()  # 환경 마커
    m = PYPI_REQ_RX.match(t)
    if not m:
        return
    name, spec = m.group(1), m.group(3).strip()
    if spec.startswith("@"):  # name @ https://... (PEP 508 직접 참조)
        out.append(("url", spec[1:].strip() or name, None)); return
    ver = spec[2:].strip() if spec.startswith("==") and not spec.startswith("===") else (spec or None)
    if PYPI_NAME_RX.match(name):
        out.append(("pypi", name, ver))


def _collect(args: list[str], eco: str, val_flags: set[str], out: list, first_only: bool = False) -> None:
    """플래그와 그 값을 건너뛰고 패키지 토큰만 모은다. first_only: npx처럼 첫 위치 인자만 패키지."""
    spec = _npm_spec if eco == "npm" else _pypi_spec
    i = 0
    via_p = False  # npx -p pkg <bin>: 위치 인자는 실행할 bin 이름
    while i < len(args):
        a = args[i]
        if a == "--":
            if first_only:
                rest = [x for x in args[i + 1:] if x]
                if rest:
                    spec(rest[0], out)
                return
            i += 1; continue
        if a.startswith("-") and len(a) > 1:
            key, has_eq, val = a.partition("=")
            if eco == "pypi" and key in _FILE_FLAGS:
                v = val if has_eq else (args[i + 1] if i + 1 < len(args) else "")
                if v:
                    out.append(("file", v, None))
                i += 1 if has_eq else 2; continue
            if key in ("-e", "--editable"):
                v = val if has_eq else (args[i + 1] if i + 1 < len(args) else "")
                if v and _is_url(v):
                    out.append(("url", v, None))
                i += 1 if has_eq else 2; continue
            if key in ("-p", "--package") and first_only:  # npx -p pkg cmd
                v = val if has_eq else (args[i + 1] if i + 1 < len(args) else "")
                if v:
                    spec(v, out); via_p = True
                i += 1 if has_eq else 2; continue
            if eco == "pypi" and re.match(r"^-[rc]\S", a):  # -rrequirements.txt
                if a[1] == "r" or a[1] == "c":
                    out.append(("file", a[2:], None))
                i += 1; continue
            i += 1 if has_eq or key not in val_flags else 2
            continue
        if eco == "pypi" and a == "@" and out and i + 1 < len(args):  # name @ url
            out.pop()
            out.append(("url", args[i + 1], None)); i += 2; continue
        if first_only and via_p:
            return
        spec(a, out)
        if first_only:
            return
        i += 1


def _parse_stage(toks: list[str]) -> list:
    out: list = []
    toks = _strip_prefix(toks)
    while toks and toks[0].startswith("-"):  # sudo -H pip … 처럼 접두 명령의 플래그
        toks = _strip_prefix(toks[2:] if toks[0] in ("-u", "-g", "-C") else toks[1:])
    if not toks:
        return out
    cmd = _base(toks[0])
    a = toks[1:]
    low = [x.lower() for x in a]

    def sub(*names: str) -> int:
        """첫 위치 인자(플래그 제외)가 names 중 하나면 그 인덱스."""
        skip = False
        for i, x in enumerate(low):
            if skip:
                skip = False; continue
            if x.startswith("-"):
                skip = "=" not in x and a[i] in (_NPM_VAL | _PIP_VAL) and a[i] not in ("-c", "-C", "-p", "-g")
                continue
            return i if x in names else -1
        return -1

    if cmd == "npm":
        k = sub("install", "i", "add", "isntall", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal")
        if k >= 0:
            _collect(a[k + 1:], "npm", _NPM_VAL, out)
        elif (k := sub("exec", "x")) >= 0:
            _collect(a[k + 1:], "npm", _NPM_VAL, out, first_only=True)
    elif cmd in ("pnpm", "yarn", "bun"):
        vals = _NPM_VAL - {"-w", "-D", "-g"}  # pnpm/yarn/bun 의 -w 는 값 없는 플래그
        k = sub("install", "i", "add", "global", "dlx", "x")
        if k >= 0 and low[k] == "global" and k + 1 < len(low) and low[k + 1] == "add":
            _collect(a[k + 2:], "npm", vals, out)
        elif k >= 0 and low[k] in ("dlx", "x"):
            _collect(a[k + 1:], "npm", vals, out, first_only=True)
        elif k >= 0 and low[k] != "global":
            _collect(a[k + 1:], "npm", vals, out)
    elif cmd in ("npx", "bunx", "pnpx"):
        _collect(a, "npm", _NPM_VAL, out, first_only=True)
    elif re.fullmatch(r"pip(3(\.\d+)?)?", cmd):
        k = sub("install", "download", "wheel")
        if k >= 0:
            _collect(a[k + 1:], "pypi", _PIP_VAL, out)
    elif re.fullmatch(r"python(3(\.\d+)?)?w?|py", cmd):
        for i in range(len(a) - 1):
            if a[i] == "-m" and a[i + 1].lower() in ("pip", "pip3"):
                out += _parse_stage(["pip"] + a[i + 2:])
                break
            if a[i] == "-m" and a[i + 1].lower() == "uv":
                out += _parse_stage(["uv"] + a[i + 2:])
                break
    elif cmd == "uv":
        if len(low) >= 2 and low[0] == "pip" and low[1] == "install":
            _collect(a[2:], "pypi", _PIP_VAL, out)
        elif len(low) >= 2 and low[0] == "tool" and low[1] in ("install", "run"):
            _collect(a[2:], "pypi", _PIP_VAL, out, first_only=low[1] == "run")
        elif (k := sub("add")) >= 0:
            _collect(a[k + 1:], "pypi", _PIP_VAL, out)
    elif cmd == "uvx":
        _collect(a, "pypi", _PIP_VAL, out, first_only=True)
    elif cmd == "pipx":
        k = sub("install", "run", "inject")
        if k >= 0:
            rest = a[k + 1:]
            if low[k] == "inject":  # pipx inject <venv> pkg...
                pos = [i for i, x in enumerate(rest) if not x.startswith("-")]
                rest = rest[pos[0] + 1:] if pos else []
            _collect(rest, "pypi", _PIP_VAL, out, first_only=low[k] == "run")
    elif cmd in ("poetry", "pdm"):
        if sub("add") >= 0:
            _collect(a[sub("add") + 1:], "pypi", _PIP_VAL, out)
    return out


def parse_install(cmd: str) -> list[tuple[str, str, str | None]]:
    """설치 명령에서 (ecosystem, name, version|None) 목록을 뽑는다.

    ecosystem: "npm" | "pypi" | "url"(git+/http 직접 설치) | "file"(-r requirements.txt 등).
    로컬 경로(-e ., ./pkg, *.whl)는 무시한다.
    """
    out: list = []
    for stmt in split_statements(cmd[:8192]):
        for stage in split_pipeline(stmt):
            try:
                out += _parse_stage(tokenize(stage))
            except (IndexError, ValueError):
                continue
    seen, uniq = set(), []
    for t in out:
        if t not in seen:
            seen.add(t); uniq.append(t)
    return uniq


# ---------------------------------------------------------------- registry 조회(+캐시)

class FetchError(Exception):
    pass


def _fetch_json(url: str) -> dict | None:
    """GET → JSON. 404면 None, 그 밖의 실패는 FetchError. (테스트에서 바꿔 끼운다)"""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return json.loads(r.read(MAX_BODY).decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise FetchError(f"HTTP {e.code}") from None
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise FetchError(type(e).__name__ + ": " + str(e)[:80]) from None


def _post_json(url: str, body: dict) -> dict:
    """POST JSON → JSON. 실패는 FetchError. (테스트에서 바꿔 끼운다)"""
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"User-Agent": USER_AGENT, "Accept": "application/json",
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=OSV_TIMEOUT) as r:
            doc = json.loads(r.read(MAX_BODY).decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise FetchError(f"HTTP {e.code}") from None
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise FetchError(type(e).__name__ + ": " + str(e)[:80]) from None
    if not isinstance(doc, dict):
        raise FetchError("unexpected response")
    return doc


def _home() -> Path:
    return Path(os.environ.get("AGENTGUARD_HOME") or config.HOME)


def _cache_path() -> Path:
    return _home() / "pkg_cache.json"


def _cache_load() -> dict:
    try:
        d = json.loads(_cache_path().read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _cache_save(d: dict) -> None:
    if len(d) > CACHE_MAX:
        keep = sorted(d.items(), key=lambda kv: kv[1].get("t", 0), reverse=True)[:CACHE_MAX]
        d = dict(keep)
    p = _cache_path()
    tmp = None
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".pkg_cache.", suffix=".tmp", dir=str(p.parent))
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
        os.replace(tmp, p)
    except OSError:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _iso(s) -> float | None:
    if not isinstance(s, str) or not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _npm_meta(name: str) -> dict:
    q = urllib.parse.quote(name, safe="@")
    doc = _fetch_json(f"https://registry.npmjs.org/{q}")
    if doc is None or not doc.get("versions"):  # 없음, 또는 unpublish되어 이름만 남음(재등록 가능)
        return {"exists": False, "unpublished": bool(doc and (doc.get("time") or {}).get("unpublished"))}
    tm = doc.get("time") or {}
    latest = (doc.get("dist-tags") or {}).get("latest")
    man = (doc.get("versions") or {}).get(latest) or {}
    scripts = sorted(k for k in (man.get("scripts") or {}) if k in ("preinstall", "install", "postinstall"))
    if not scripts and man.get("hasInstallScript"):
        scripts = ["install"]
    meta = {"exists": True, "created": _iso(tm.get("created")), "latest": latest,
            "latest_time": _iso(tm.get(latest)) if latest else None,
            "maintainers": len(doc.get("maintainers") or []), "scripts": scripts, "weekly": None}
    try:
        dl = _fetch_json(f"https://api.npmjs.org/downloads/point/last-week/{urllib.parse.quote(name, safe='@/')}")
        if dl and isinstance(dl.get("downloads"), int):
            meta["weekly"] = dl["downloads"]
    except FetchError:
        pass
    return meta


def _pypi_meta(name: str) -> dict:
    doc = _fetch_json(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
    if doc is None:
        return {"exists": False}
    times = [_iso(f.get("upload_time_iso_8601") or f.get("upload_time"))
             for files in (doc.get("releases") or {}).values() for f in (files or [])]
    times = [t for t in times if t]
    info = doc.get("info") or {}
    return {"exists": True, "created": min(times) if times else None,
            "latest": info.get("version"), "latest_time": max(times) if times else None}


def get_meta(eco: str, name: str, use_cache: bool = True) -> dict:
    """registry 메타데이터(캐시 24h). 네트워크 실패는 FetchError."""
    key = f"{eco}:{norm_name(eco, name)}"
    now = time.time()
    cache = _cache_load() if use_cache else {}
    ent = cache.get(key)
    if ent and now - ent.get("t", 0) < CACHE_TTL and isinstance(ent.get("m"), dict):
        return dict(ent["m"], cached=True)
    meta = _npm_meta(name) if eco == "npm" else _pypi_meta(name)
    if use_cache:
        cache = _cache_load()  # 조회하는 동안 다른 프로세스가 쓴 내용 보존
        cache[key] = {"t": now, "m": meta}
        _cache_save(cache)
    return meta


# ---------------------------------------------------------------- OSV 조회(+캐시)

OSV_ECO = {"npm": "npm", "pypi": "PyPI"}
_NPM_EXACT_RX = re.compile(r"^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.\-+]*)?$")
_PYPI_EXACT_RX = re.compile(r"^\d+(\.\d+)*((a|b|rc|\.post|\.dev|post|dev)\d*)*(\+[0-9A-Za-z.]+)?$", re.I)


def _eco(eco: str) -> str:
    e = eco.lower()
    return "pypi" if e in ("pypi", "pip", "python") else "npm" if e in ("npm", "node", "js") else e


def exact_version(eco: str, ver: str | None) -> str | None:
    """설치 명령의 버전 지정이 '정확한 한 버전'이면 그 버전(범위·태그·latest는 None)."""
    if not ver:
        return None
    v = ver.strip()
    if _eco(eco) == "npm":
        return v.lstrip("v=") if _NPM_EXACT_RX.match(v.lstrip("=")) else None
    return v if _PYPI_EXACT_RX.match(v) else None


def _osv_key(eco: str, name: str, version: str | None) -> str:
    return f"osv:{eco}:{norm_name(eco, name)}@{version or ''}"


def _compact(vulns) -> list[dict]:
    out = []
    for v in vulns or []:
        if isinstance(v, dict) and isinstance(v.get("id"), str):
            out.append({"id": v["id"], "aliases": [a for a in (v.get("aliases") or []) if isinstance(a, str)][:10]})
    return out


def _osv_body(eco: str, name: str, version: str | None) -> dict:
    body: dict = {"package": {"name": name, "ecosystem": OSV_ECO[eco]}}  # 이름·버전 외에는 보내지 않음
    if version:
        body["version"] = version
    return body


def osv_query(ecosystem: str, name: str, version: str | None = None, use_cache: bool = True) -> list[dict]:
    """OSV에서 이 패키지(버전 지정 시 그 버전)에 해당하는 취약점·악성 권고 [{id, aliases}].

    캐시 24h(pkg_cache.json 공유). 네트워크 실패는 FetchError(호출 쪽에서 fail-open 처리).
    """
    eco = _eco(ecosystem)
    if eco not in OSV_ECO:
        raise ValueError(f"unsupported ecosystem: {ecosystem}")
    key = _osv_key(eco, name, version)
    now = time.time()
    if use_cache:
        ent = _cache_load().get(key)
        if ent and now - ent.get("t", 0) < CACHE_TTL and isinstance(ent.get("v"), list):
            return ent["v"]
    doc = _post_json(OSV_QUERY_URL, _osv_body(eco, name, version))
    vulns = _compact(doc.get("vulns"))
    if use_cache:
        cache = _cache_load()
        cache[key] = {"t": now, "v": vulns}
        _cache_save(cache)
    return vulns


def osv_querybatch(queries: list[tuple[str, str, str | None]], use_cache: bool = True) -> list[list[dict]]:
    """여러 (ecosystem, name, version|None)을 한꺼번에 조회(querybatch, 한 번에 최대 OSV_BATCH_MAX개).

    결과는 입력 순서대로 [{id, aliases}] 목록(querybatch는 aliases를 주지 않으므로 aliases는 빈 목록).
    네트워크 실패는 FetchError.
    """
    norm = [(_eco(e), n, v) for e, n, v in queries]
    results: list[list[dict] | None] = [None] * len(norm)
    now = time.time()
    cache = _cache_load() if use_cache else {}
    todo: list[int] = []
    for i, (eco, name, ver) in enumerate(norm):
        if eco not in OSV_ECO:
            results[i] = []
            continue
        ent = cache.get(_osv_key(eco, name, ver))
        if ent and now - ent.get("t", 0) < CACHE_TTL and isinstance(ent.get("v"), list):
            results[i] = ent["v"]
        else:
            todo.append(i)
    fresh: dict[str, dict] = {}
    for s in range(0, len(todo), OSV_BATCH_MAX):
        chunk = todo[s:s + OSV_BATCH_MAX]
        doc = _post_json(OSV_BATCH_URL, {"queries": [_osv_body(*norm[i]) for i in chunk]})
        res = doc.get("results")
        if not isinstance(res, list) or len(res) != len(chunk):
            raise FetchError("unexpected querybatch response")
        for i, r in zip(chunk, res):
            vulns = _compact((r or {}).get("vulns") if isinstance(r, dict) else None)
            results[i] = vulns
            fresh[_osv_key(*norm[i])] = {"t": now, "v": vulns}
    if use_cache and fresh:
        cache = _cache_load()
        cache.update(fresh)
        _cache_save(cache)
    return [r or [] for r in results]


def _pref_ids(vulns: list[dict], k: int = 3) -> list[str]:
    """표시용 ID: GHSA/CVE 별칭을 우선."""
    out: list[str] = []
    for v in vulns:
        cands = [v["id"], *v.get("aliases", [])]
        pick = next((c for c in cands if c.startswith("GHSA-")), None) or \
            next((c for c in cands if c.startswith("CVE-")), None) or v["id"]
        if pick not in out:
            out.append(pick)
    return out[:k]


def osv_findings(eco: str, name: str, version: str | None, vulns: list[dict]) -> list[Finding]:
    label = f"{ECO_LABEL[eco]}:{name}" + (f"@{version}" if version else "")
    mal = [v["id"] for v in vulns if v["id"].startswith("MAL-")]
    if mal:
        return [Finding("SC010", "critical", "supply_chain", "알려진 악성 패키지(OSV " + ", ".join(mal[:3]) + ")",
                        f"{label}: " + ", ".join(mal[:5]), "L0")]
    if version and vulns:
        ids = _pref_ids(vulns)
        more = f" 외 {len(vulns) - len(ids)}건" if len(vulns) > len(ids) else ""
        return [Finding("SC011", "medium", "supply_chain", f"알려진 취약 버전({len(vulns)}건)",
                        f"{label}: " + ", ".join(ids) + more, "L0")]
    return []  # 버전 미지정이면 일반 취약점은 보고하지 않음(최신 버전이 설치될 가능성이 큼)


def _osv_check(eco: str, name: str, version: str | None, vulns: list[dict] | None) -> list[Finding]:
    """vulns가 주어지면(배치로 미리 조회) 그대로, 아니면 osv_query. 실패는 info SC012(fail-open)."""
    if vulns is None:
        try:
            vulns = osv_query(eco, name, version)
        except FetchError as e:
            return [Finding("SC012", "info", "supply_chain", "OSV 조회 실패(취약점·악성 여부 확인 못 하고 통과)",
                            f"{ECO_LABEL[eco]}:{name} ({e})"[:160], "L0")]
        except Exception as e:  # noqa: BLE001 - fail-open
            return [Finding("SC012", "info", "supply_chain", "OSV 조회 오류(확인 못 하고 통과)",
                            f"{ECO_LABEL[eco]}:{name} ({type(e).__name__})", "L0")]
    return osv_findings(eco, name, version, vulns)


# ---------------------------------------------------------------- 판정

ECO_LABEL = {"npm": "npm", "pypi": "PyPI"}


def _valid(eco: str, name: str) -> bool:
    return bool((NPM_NAME_RX if eco == "npm" else PYPI_NAME_RX).match(name)) and len(name) <= 214


def check_package(eco: str, name: str, *, version: str | None = None, trust_popular: bool = True,
                  network: bool = True, osv: bool = True, osv_vulns: list[dict] | None = None,
                  now: float | None = None) -> list[Finding]:
    """registry·typosquat·OSV 검사. version: 설치 명령에 지정된 버전(정확한 버전일 때만 OSV 버전 조회).

    osv_vulns: 이미 조회한 OSV 결과(배치). osv=False면 OSV 조회 생략.
    """
    eco = _eco(eco)
    if eco not in ("npm", "pypi") or not _valid(eco, name):
        return [Finding("SC000", "info", "supply_chain", f"검사할 수 없는 패키지 이름: {eco}:{name[:60]}", name[:80], "L0")]
    label = f"{ECO_LABEL[eco]}:{name}"
    n = norm_name(eco, name)
    ver = exact_version(eco, version)
    use_osv = network and osv
    if trust_popular and n in POPULAR[eco]:
        # 인기 패키지는 이름 검사를 생략하되, 버전이 고정돼 있으면 취약 버전만 확인
        return _osv_check(eco, name, ver, osv_vulns) if use_osv and ver else []
    findings: list[Finding] = []
    if use_osv:
        findings += _osv_check(eco, name, ver, osv_vulns)
    squat = typosquat_target(eco, name)
    meta: dict | None = None
    if network:
        try:
            meta = get_meta(eco, name)
        except FetchError as e:
            findings.append(Finding("SC009", "info", "supply_chain",
                                    "registry 조회 실패(확인 못 하고 통과)", f"{label} ({e})"[:160], "L0"))
        except Exception as e:  # noqa: BLE001 - fail-open
            findings.append(Finding("SC009", "info", "supply_chain",
                                    "registry 조회 오류(확인 못 하고 통과)", f"{label} ({type(e).__name__})", "L0"))
    if squat:
        sev = "high"
        if meta and (meta.get("weekly") or 0) >= TRUSTED_DOWNLOADS:
            sev = "low"  # 이미 널리 쓰이는 별개 패키지일 가능성이 큼
        findings.append(Finding("SC006", sev, "supply_chain",
                                f"인기 패키지와 이름이 비슷함(typosquat 의심): '{squat}'의 오타?", f"{label} ~ {squat}", "L0"))
    if meta is None:
        return findings
    if not meta.get("exists"):
        findings.append(Finding("SC001", "high", "supply_chain",
                                "registry에 없는 패키지(AI가 지어낸 이름일 수 있음, slopsquatting)", label, "L0"))
        return findings
    now = time.time() if now is None else now
    created = meta.get("created")
    if isinstance(created, (int, float)):
        days = (now - created) / 86400
        if days < NEW_HIGH_DAYS:
            findings.append(Finding("SC002", "high", "supply_chain",
                                    f"생성된 지 {max(0, int(days))}일 된 신규 패키지", label, "L0"))
        elif days < NEW_MED_DAYS:
            findings.append(Finding("SC003", "medium", "supply_chain",
                                    f"생성된 지 {int(days)}일 된 신규 패키지(30일 미만)", label, "L0"))
    weekly = meta.get("weekly")
    if isinstance(weekly, int) and weekly < LOW_DOWNLOADS:
        findings.append(Finding("SC004", "low", "supply_chain", f"주간 다운로드 {weekly}회(거의 안 쓰임)", label, "L0"))
    if meta.get("scripts"):
        findings.append(Finding("SC005", "medium", "supply_chain",
                                "설치 시 실행되는 스크립트 있음: " + ", ".join(meta["scripts"]),
                                f"{label}@{meta.get('latest') or '?'}", "L0"))
    return findings


def check_command(cmd: str, *, network: bool = True) -> Verdict:
    """설치 명령 전체를 판정. 같은 규칙이라도 패키지별로 따로 점수에 넣는다(rule_id에 이름을 붙임)."""
    findings: list[Finding] = []
    if len(cmd) > 8192:
        findings.append(Finding("SC014", "high", "coverage", "설치 명령이 파싱 상한을 넘어 일부 패키지를 확인하지 못함", "", "L0"))
    pkgs = parse_install(cmd)
    if sum(eco in ("npm", "pypi") and norm_name(eco, name) not in POPULAR.get(eco, set()) for eco, name, _ in pkgs) > MAX_PKGS:
        findings.append(Finding("SC015", "high", "coverage", "설치 패키지가 온라인 조회 상한을 넘어 일부를 확인하지 못함", "", "L0"))
    offline = not network
    osv_offline = not network
    checked = 0
    for eco, name, ver in pkgs:
        if eco == "url":
            findings.append(Finding(f"SC007:{name[:60]}", "medium", "supply_chain",
                                    "direct URL install(registry 검증을 우회하는 직접 설치)", name[:160], "L0"))
            continue
        if eco == "file":
            findings.append(Finding(f"SC008:{name[:60]}", "info", "supply_chain",
                                    "요구사항 파일 설치(파일 안의 패키지는 따로 검사하지 않음)", name[:160], "L0"))
            continue
        net = not offline and checked < MAX_PKGS
        fs = check_package(eco, name, version=ver, network=net, osv=not osv_offline)
        if net and (norm_name(eco, name) not in POPULAR.get(eco, set()) or exact_version(eco, ver)):
            checked += 1
        if any(f.rule_id == "SC009" for f in fs):
            offline = True  # 한 번 실패하면 나머지는 조회하지 않음(시간 제한)
        if any(f.rule_id == "SC012" for f in fs):
            osv_offline = True
        for f in fs:
            if f.rule_id not in ("SC009", "SC012"):
                f.rule_id = f"{f.rule_id}:{eco}:{name}"
            findings.append(f)
    return _decide(findings, cmd, "install")


# ---------------------------------------------------------------- MCP 설정 검사

def _iter_servers(data) -> list[tuple[str, dict]]:
    """MCP 설정(JSON/JSONC/TOML)에서 (서버 이름, spec) 목록. 여러 에이전트 형식을 모두 본다."""
    out: list[tuple[str, dict]] = []
    if not isinstance(data, dict):
        return out

    def add(servers, where: str = "") -> None:
        if isinstance(servers, dict):
            for nm, spec in servers.items():
                if isinstance(spec, dict):
                    out.append((f"{nm}{where}", spec))

    add(data.get("mcpServers"))
    add(data.get("servers"))
    add(data.get("mcp_servers"))
    mcp = data.get("mcp")
    if isinstance(mcp, dict):
        add(mcp.get("servers"))
    for proj, pd in (data.get("projects") or {}).items() if isinstance(data.get("projects"), dict) else []:
        if isinstance(pd, dict):
            add(pd.get("mcpServers"), f" (프로젝트 {Path(str(proj)).name})")
    return out


def mcp_packages(spec: dict) -> list[tuple[str, str, str | None]]:
    """MCP 서버 spec(command+args)이 실행하는 npm/PyPI 패키지 (eco, name, version|None)."""
    from .scanners import _unwrap  # 읽기 전용 재사용(cmd /c, pwsh -c 래퍼 풀기)
    cmd = str(spec.get("command", "") or "").strip()
    args = [str(a) for a in (spec.get("args") or []) if a is not None]
    if not cmd:
        return []
    if not args and " " in cmd and not Path(cmd).exists():  # "command": "npx -y pkg" 한 줄 형태
        try:
            toks = tokenize(cmd)
        except (IndexError, ValueError):
            toks = cmd.split()
        cmd, args = toks[0], toks[1:]
    rcmd, rargs = _unwrap(cmd, args)
    base = _base(rcmd)
    if base == "uvx":  # uvx --from <pkg> <bin>: 실제 패키지는 --from 값
        for i, a in enumerate(rargs):
            if a == "--from" and i + 1 < len(rargs):
                out: list = []
                _pypi_spec(rargs[i + 1], out)
                return [t for t in out if t[0] == "pypi"]
            if a.startswith("--from="):
                out = []
                _pypi_spec(a.split("=", 1)[1], out)
                return [t for t in out if t[0] == "pypi"]
    try:
        pkgs = _parse_stage([rcmd, *rargs])
    except (IndexError, ValueError):
        return []
    return [t for t in pkgs if t[0] in ("npm", "pypi")]


def check_mcp_configs(paths: list[Path], *, network: bool = True) -> list[tuple[str, list[Finding]]]:
    """MCP 설정 파일들(읽기 전용)에서 서버가 실행하는 패키지를 뽑아 존재·typosquat·OSV 검사.

    결과: [(서버 이름, findings)]. 서버 이름 앞에 설정 파일 이름을 붙이지 않는다(호출 쪽에서 묶음).
    OSV는 querybatch로 한꺼번에 조회하고, 실패하면 info(SC012) 하나로 fail-open.
    """
    from .scanners import load_any
    servers: list[tuple[str, list[tuple[str, str, str | None]], list[Finding]]] = []
    for p in paths:
        p = Path(p)
        try:
            data = load_any(p)
        except Exception as e:  # noqa: BLE001 - 파싱 실패는 보고만
            servers.append((f"{p.name}", [], [Finding("SC013", "info", "parse",
                                                       f"MCP 설정 읽기 실패: {type(e).__name__}", str(p)[:160], "L0")]))
            continue
        for nm, spec in _iter_servers(data):
            servers.append((nm, mcp_packages(spec), []))

    # OSV 배치 조회(중복 제거, 상한)
    uniq: list[tuple[str, str, str | None]] = []
    seen = set()
    for _nm, pkgs, _f in servers:
        for eco, name, ver in pkgs:
            if not _valid(eco, name):
                continue
            q = (eco, norm_name(eco, name), exact_version(eco, ver))
            if q not in seen and len(uniq) < MCP_MAX_PKGS:
                seen.add(q); uniq.append((eco, name, q[2]))
    osv_map: dict | None = {}
    osv_err: Finding | None = None
    if network and uniq:
        try:
            res = osv_querybatch(uniq)
            osv_map = {(e, norm_name(e, n), v): r for (e, n, v), r in zip(uniq, res)}
        except Exception as e:  # noqa: BLE001 - fail-open
            osv_map = None
            osv_err = Finding("SC012", "info", "supply_chain", "OSV 조회 실패(취약점·악성 여부 확인 못 하고 통과)",
                              f"querybatch ({e if isinstance(e, FetchError) else type(e).__name__})"[:160], "L0")

    out: list[tuple[str, list[Finding]]] = []
    registry_down = False
    for nm, pkgs, pre in servers:
        fs = list(pre)
        for eco, name, ver in pkgs:
            xv = exact_version(eco, ver)
            vulns = osv_map.get((eco, norm_name(eco, name), xv)) if osv_map is not None else None
            pf = check_package(eco, name, version=xv, network=network and not registry_down,
                               osv=osv_map is not None and vulns is not None, osv_vulns=vulns)
            if any(f.rule_id == "SC009" for f in pf):
                registry_down = True
            for f in pf:
                if f.rule_id not in ("SC009", "SC012", "SC000"):
                    f.rule_id = f"{f.rule_id}:{eco}:{name}"
            fs += pf
        if osv_err and pkgs:
            fs.append(Finding(osv_err.rule_id, osv_err.severity, osv_err.category, osv_err.message,
                              osv_err.evidence, osv_err.layer))
        out.append((nm, fs))
    return out


def default_mcp_paths() -> list[Path]:
    from .scanners import global_config_files
    return [p for _agent, p, kind in global_config_files()
            if kind in ("mcp", "claude_json", "vscode_settings", "gemini", "codex") and p.is_file()]


# ---------------------------------------------------------------- CLI

_ACT_KO = {"ALLOW": "허용", "WARN": "경고", "BLOCK": "차단"}
_SEV_KO = {"critical": "치명", "high": "높음", "medium": "중간", "low": "낮음", "info": "정보"}


def _print_findings(fs: list[Finding]) -> None:
    if not fs:
        print("  이상 없음")
    for f in fs:
        print(f"  [{_SEV_KO.get(f.severity, f.severity)}] {f.message}  ({f.evidence})")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass
    if argv and argv[0] == "mcp":
        paths = [Path(a) for a in argv[1:]] or default_mcp_paths()
        print("MCP 설정 패키지 검사(읽기 전용)")
        if not paths:
            print("  MCP 설정 파일 없음")
            return 0
        worst = "ALLOW"
        for p in paths:
            print(f"\n{p}")
            res = check_mcp_configs([p])
            if not res:
                print("  (MCP 서버 없음)")
            for nm, fs in res:
                print(f" - 서버 '{nm}'")
                _print_findings(fs)
                a = _decide(fs, nm, "package").action
                if ["ALLOW", "WARN", "BLOCK"].index(a) > ["ALLOW", "WARN", "BLOCK"].index(worst):
                    worst = a
        print(f"\n판정: {_ACT_KO[worst]} ({worst})")
        return {"ALLOW": 0, "WARN": 1, "BLOCK": 2}[worst]
    if len(argv) >= 3 and argv[0] == "check":
        eco, name = argv[1], argv[2]
        ver = argv[3] if len(argv) >= 4 else None
        if ver is None and "@" in name[1:]:
            name, ver = name[:name.rfind("@")], name[name.rfind("@") + 1:] or None
        print(f"패키지 검사: {eco} {name}" + (f"@{ver}" if ver else ""))
        fs = check_package(eco, name, version=ver, trust_popular=False)
        _print_findings(fs)
        v = _decide(fs, name, "package")
    elif len(argv) >= 2 and argv[0] == "cmd":
        cmd = " ".join(argv[1:])
        pkgs = parse_install(cmd)
        print("설치 명령 검사: " + cmd[:200])
        print("  대상: " + (", ".join(f"{e}:{n}" + (f"@{v}" if v else "") for e, n, v in pkgs) or "(설치 대상 없음)"))
        v = check_command(cmd)
        _print_findings(v.findings)
    else:
        print('사용법: python -m agentguard.supply check <npm|pypi> <name>[@version] [version]\n'
              '        python -m agentguard.supply cmd "<install command>"\n'
              '        python -m agentguard.supply mcp [config.json ...]')
        return 64
    print(f"판정: {_ACT_KO[v.action]} ({v.action}, 점수 {v.score})")
    return {"ALLOW": 0, "WARN": 1, "BLOCK": 2}[v.action]


if __name__ == "__main__":
    raise SystemExit(main())
