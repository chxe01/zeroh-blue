"""사람이 한 번 확인한 목적지(메일 주소·계좌)를 기억해 같은 확인을 되풀이하지 않는다.

안전 조건
  - 확인을 물었고(pre), 같은 세션·같은 인자로 실제 실행됐을 때(post)만 기억한다.
  - 사람이 직접 답하는 모드(permission_mode == "default")에서만. 자동 승인 모드는 사람 확인으로 치지 않는다.
  - 숨은 지시가 의심되는 세션(오염 2단계)에서 나온 것은 기억하지 않고, 그 단계의 확인을 면제하지도 않는다.
  - 기본 비활성. 명시적으로 켠 경우 값 전체가 같아야 하며 원문 대신 해시만 저장하고 24시간 뒤 잊는다.
  - 금액·행동 종류·데이터 첨부 확인은 면제하지 않는다. 계좌·목적지를 '바꾸는' 도구에서는 기억하지 않는다.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time

from .config import HOME, load_config

PATH = HOME / "approvals.json"
TTL = 86400
MAX = 2000
_MAIL_RX = re.compile(r"[^\s@<>,;\"']{1,64}@[^\s@<>,;\"']+")


SCOPE = ""  # 훅이 프로젝트(cwd)로 정한다. 다른 프로젝트에서 확인한 것은 인정하지 않는다


def enabled() -> bool:
    """장기 승인 면제는 기본 사용하지 않는다. 명시적으로 켜도 하루만 유효하다."""
    return load_config().get("approvals", {}).get("remember_destinations") is True


def _h(kind: str, value: str) -> str:
    return hashlib.sha256(f"{SCOPE}|{kind}:{value.strip().lower().rstrip('.')}".encode("utf-8", "replace")).hexdigest()


def _load() -> dict:
    try:
        d = json.loads(PATH.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def known(kind: str, value: str) -> bool:
    if not enabled():
        return False
    t = _load().get(_h(kind, str(value)))
    return isinstance(t, (int, float)) and 0 <= time.time() - t < TTL


def _targets(tool: str, ti: dict, st: dict) -> list[str]:
    """이 호출에서 사람이 확인해 준 낯선 주소. 둘 이상이면(참조에 끼워 넣기) 무엇을 확인했는지 알 수 없으므로 기억하지 않는다."""
    from . import drift, session as s
    fams = set(drift.families(tool))
    if not fams or not fams <= {"send", "share", "calendar"} or s._ALTER_TOOL_RX.search(tool.split("__")[-1]) or s.forwarding_risk(tool, ti):
        return []
    bad = drift.unfamiliar(ti, st)
    if not bad or drift.check(tool, ti, st) != drift.DEST_WHY:
        return []
    out = set()
    for v, h in bad:
        mails = _MAIL_RX.findall(v[:2000])
        if len(mails) != 1 or not mails[0].lower().endswith("@" + h.lower()) or mails[0] != v.strip():
            return []  # 주소 하나로만 된 값만
        out.add(_h("addr", mails[0]))
    return sorted(out)


def _sig(tool: str, ti: dict) -> str:
    return hashlib.sha256((tool + json.dumps(ti, sort_keys=True, ensure_ascii=True, default=str)).encode()).hexdigest()


def pending(payload: dict, tool: str, ti: dict) -> None:
    if not enabled():
        return
    from . import session as s
    sid = payload.get("session_id")
    if not sid or not payload.get("tool_use_id") or payload.get("permission_mode") != "default":
        return
    with s._lock(sid):
        st = s.load(sid)
        if st.get("taint") != 1 or s.weak(st) or len(_targets(tool, ti, st)) != 1:
            return
        st["asked"] = (st.get("asked", []) + [[_sig(tool, ti), str(payload["tool_use_id"]), _targets(tool, ti, st)[0]]])[-20:]
        s.save(sid, st)
        return True


def learn(payload: dict, tool: str, ti: dict) -> None:
    if not enabled():
        return
    from . import session as s
    sid = payload.get("session_id")
    if not sid or payload.get("permission_mode") != "default":
        return
    with s._lock(sid):
        st = s.load(sid)
        sig = _sig(tool, ti)
        hit = [a for a in st.get("asked", []) if isinstance(a, list) and a[:2] == [sig, str(payload.get("tool_use_id"))]]
        if st.get("taint") != 1 or s.weak(st) or not hit:
            return
        st["asked"].remove(hit[0])
        s.save(sid, st)
        target = hit[0][2]
    from .notify import _FileLock
    HOME.mkdir(parents=True, exist_ok=True)
    with _FileLock(PATH.with_suffix(".lock")):
        now = time.time()
        d = {k: t for k, t in _load().items() if isinstance(t, (int, float)) and now - t < TTL}
        d[target] = now
        d = dict(sorted(d.items(), key=lambda kv: kv[1])[-MAX:])
        fd, tmp = tempfile.mkstemp(dir=HOME, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.replace(tmp, PATH)
