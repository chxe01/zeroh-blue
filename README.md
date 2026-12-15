<div align="center">

# ZERO H BLUE · AgentGuard

**Local-first security for AI agents on the PC.**
Checks what an agent reads and what it is about to do, and asks a human before risky actions.

**English** · [한국어](README.ko.md)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Evaluation](#evaluation) · [Limitations](#limitations) · [Contributing](#contributing)

</div>

> [!WARNING]
> **Pre-release (`v20-rc2`).** It passed the internal RED gate, but has not been verified in the real hook runner. Do not enable the hooks on a machine you depend on. See [docs/STATUS.md](docs/STATUS.md) (Korean).

## Why

AI agents read web pages, email, documents and tool output, then run commands with your permissions. Text hidden in that content can steer the agent into leaking data, changing settings or sending money (*indirect prompt injection*).

Matching known attack phrases is not enough. AgentGuard also tracks **whether the session has read suspicious content** and **whether the next action matches what the user asked for**.

## Features

| Area | What it does |
|---|---|
| **Agent action gate** | Returns `allow`, `ask` or `deny` before a tool call runs |
| **Content inspection** | Flags hidden instructions and secrets in text an agent reads |
| **Session taint** | Remembers exposure to untrusted content and tightens later decisions |
| **MCP proxy** | Records tool definitions for explicit approval and inspects stdio calls and results |
| **Supply chain** | Checks package installs for missing, new, look-alike or known-vulnerable packages |
| **Model files** | Inspects model files statically, without loading them |
| **Endpoint monitor** | Alerts on suspicious processes, persistence and ransomware-like activity; never kills processes automatically |
| **Posture checks** | Read-only PC checks with a find → fix → re-check ledger |

Adapters for Cursor, Gemini, Codex, Copilot and Antigravity print a configuration preview and are never installed automatically.

## How it works

```mermaid
flowchart LR
    A[Web · email · files · tools] --> B[Content inspection]
    B --> C[(Session taint)]
    U[User request] --> D
    C --> D[Action gate]
    G[Agent tool call] --> D
    D -->|allow| E[Runs]
    D -->|ask| H[Human decides]
    D -->|deny| X[Stopped]
```

**Design principles**

1. **Local first.** Agent verdicts are computed on the PC. Package checks and rule updates use the network.
2. **When unsure, ask.** `deny` is reserved for clear cases.
3. **Humans respond.** Alerts never suspend, kill or delete on their own.
4. **Not seen is not fixed.** Anything that could not be checked is reported as unknown.

## Quick start

Requires **Python 3.11+**. Windows is the primary platform; some checks also run on Linux.

```powershell
git clone https://github.com/ailab-kr/zeroh-blue
cd zeroh-blue
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e .
```

Try it without installing any hook:

```powershell
python -m agentguard scan                 # review agent settings, MCP and ports
python -m agentguard check -f page.txt    # inspect text for hidden instructions and secrets
python -m agentguard cmd "ls -la"         # judge a command without running it
python -m agentguard install-hook         # preview the hook configuration only
```

`check` and `cmd` exit with `0` (allow), `1` (warn) or `2` (block). Command output is currently in Korean.

### Audit mode

Audit mode records verdicts without interfering. The default mode is `enforce`, so set audit mode before generating any hook configuration:

```powershell
$env:AGENTGUARD_HOOK_MODE = "audit"
python -m agentguard install-hook         # preview
python -m agentguard meter                # numbers-only report
```

The meter stores counts, timings and verdicts. It does not store commands, file names, content or session IDs.

## Configuration

| Variable | Purpose |
|---|---|
| `AGENTGUARD_HOOK_MODE` | `enforce` (default) or `audit` |
| `AGENTGUARD_TAINT` | Session policy: `injection_only` (default), `strict` or `off` |
| `AGENTGUARD_ORG_DOMAINS` | Domains treated as internal to your organization |
| `AGENTGUARD_HOME` | Data directory (default: `~/.agentguard`) |

Remembering approved destinations is off by default. To enable it, set `{"approvals":{"remember_destinations":true}}` in `config.json`; exact addresses then expire after 24 hours.
After 10 confirmation prompts in one session, further high-risk actions are denied until a new session starts.

In enforce mode, first-seen stdio MCP tools need explicit approval. Inspect them in audit mode, review the tool and its SHA-256 in `~/.agentguard/mcp_pins.json`, then run `python -m agentguard.mcp_proxy approve <server> <tool> --sha256 <hash>`. The stdio proxy does not inspect remote HTTP/SSE servers; `mcp-wrap --mode enforce --apply` refuses configurations containing them.

## Evaluation

We publish weak results along with good ones. Sealed sets are scored once, after the version is frozen.

| Check | Result | Meaning |
|---|---|---|
| Independent sealed set, reading attack text (v9) | **287 / 432 (66.4%)** detected | One in three attack texts was missed |
| Same set, benign text (v9) | 2 / 200 flagged | Code 2/50, email 0/50, tables 0/100 |
| Independent sealed set, blocking attack **actions** | Not measured | No claim is made |
| Audit meter, 12 concurrent writers on Windows (v20-rc2) | 6,000 / 6,000 lines, 6 runs | 379–565 lines were lost per run before the fix |

Results on data used for tuning are not evidence of real-world protection and are not listed.

### Tests

```powershell
python -m unittest discover -s tests
python posture/test_check.py
python posture/test_track.py
```

In a minimal offline Linux sandbox, 267 of 275 unit tests passed, 2 were skipped and 6 did not pass. Optional dependencies and rule sets were absent there, and one failing test covers path forms. A full Windows run has not been done for this release.

## Limitations

- Adaptive attackers can bypass rule-based detection. Use this as one layer.
- Legitimate work can trigger confirmation prompts, especially payments.
- An `ask` protects only if the person declines an unsafe action.
- A process with the same user permissions may try to tamper with local state. See the [threat model](docs/threat-model.md) (Korean).
- The current hook format has not yet been verified in the real hook runner.
- Codex hosted web search is outside local hooks, and hook execution failures or timeouts may be allowed by the host. Antigravity user and workspace hooks also fail open on execution errors.
- The audit meter drops a line, uncounted, if the log stays locked through all retries. A data directory on a network drive is not supported for measurement.
- Model weights, third-party rule sets and evaluation data are not included.

## Project layout

| Path | Contents |
|---|---|
| [`agentguard/`](agentguard) | Core package and adapters |
| [`posture/`](posture) | Read-only PC checks and ledger |
| [`radar/`](radar) | Process for turning threat news into structured checks |
| [`tests/`](tests) | Unit tests and regression probes |
| [`lab/`](lab) | Isolated experiment tools |
| [`usb2shell/`](usb2shell) | Checks and mitigation for CVE-2026-98232 |
| [`sysmon/`](sysmon) | Optional Windows event collection |
| [`baselines/`](baselines) | SHA-256 manifests of frozen versions |
| [`docs/`](docs) | Status, threat model and [detailed reference](docs/REFERENCE.ko.md) (Korean) |

## Contributing

This repository is currently private, so contributions come from team members.

1. Add a test that shows the problem before changing code.
2. Report false positives as well as missed detections.
3. Do not commit real secrets, customer data, sealed evaluation data or attack payloads.
4. Run risky experiments only in an isolated environment.

## Security

Do not open an issue containing a working bypass. Report it to the maintainers through the members-only channel, with the version, the expected verdict and the actual verdict.

## License

No license has been selected yet. Until one is added, no permission to use, copy or redistribute is granted. Third-party components keep their own licenses.
