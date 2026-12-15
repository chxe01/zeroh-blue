"""Antigravity App/CLI/IDE hook adapter (documented camelCase hook schema)."""
from __future__ import annotations

import json
import sys

from . import audit_mode, emit, error_reason, evaluate_post, evaluate_pre, hook_command, main as _main, read_stdin

AGENT = "antigravity"
EVENTS = ("PreToolUse", "PostToolUse")


def map_tool(name: str, args: dict) -> tuple[str, dict]:
    if name == "run_command":
        return "Bash", {"command": str(args.get("CommandLine", ""))}
    if name in ("read_file", "write_file", "edit_file"):
        tool = {"read_file": "Read", "write_file": "Write", "edit_file": "Edit"}[name]
        ti = {"file_path": str(args.get("Path", ""))}
        if name == "write_file":
            ti["content"] = str(args.get("Content", ""))
        if name == "edit_file":
            ti["new_string"] = str(args.get("Replacement", ""))
        return tool, ti
    if name == "search_web":
        return "WebSearch", {"query": str(args.get("query", ""))}
    if name == "call_mcp_tool":
        server, tool = str(args.get("ServerName", "unknown")), str(args.get("ToolName", "unknown"))
        inner = args.get("Arguments")
        return f"mcp__{server}__{tool}", inner if isinstance(inner, dict) else {"value": inner}
    if name.startswith("mcp_"):
        return "mcp__antigravity__" + name[4:], args
    if name == "read_resource":
        return "mcp__" + str(args.get("ServerName", "unknown")) + "__read_resource", args
    return name, args


def run(event: str) -> int:
    try:
        _raw, payload = read_stdin()
        call = payload.get("toolCall")
        if not isinstance(call, dict) or not isinstance(call.get("args"), dict):
            raise ValueError("missing toolCall.args")
        tool, ti = map_tool(str(call.get("name", "")), call["args"])
        sid = payload.get("rootConversationId") or payload.get("conversationId")
        cwd = payload.get("cwd")
        if event == "PreToolUse":
            d = evaluate_pre(tool, ti, sid, cwd)
            emit({"decision": "deny" if d.decision == "deny" else "force_ask", "reason": d.reason} if d else {})
        elif event == "PostToolUse":
            result = payload.get("result", "")
            r = evaluate_post(tool, ti, result, sid, cwd)
            if r and not audit_mode():
                emit({"overwriteResult": r.message if r.block else str(result) + "\n\n" + r.message})
            else:
                emit({})
    except Exception as e:  # noqa: BLE001
        if event == "PreToolUse" and not audit_mode():
            emit({"decision": "deny", "reason": error_reason(e)})
        elif event == "PostToolUse":
            emit({} if audit_mode() else {"overwriteResult": "AgentGuard could not inspect this tool result."})
    return 0


def install_preview() -> str:
    def entry(event: str) -> list[dict]:
        return [{"matcher": "*", "hooks": [{"type": "command", "command": hook_command(AGENT, event), "timeout": 15}]}]
    return ("// Merge into .agents/hooks.json or ~/.gemini/config/hooks.json; inspect with /hooks.\n"
            + json.dumps({"agentguard": {"PreToolUse": entry("PreToolUse"), "PostToolUse": entry("PostToolUse")}}, indent=2))


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:], run, install_preview, EVENTS))
