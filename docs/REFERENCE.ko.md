# ZERO H — BLUE (방어 제품, 패키지 이름 `agentguard`)

> 이 저장소는 **BLUE(방어) 팀**이 관리합니다. 공격 자료는 없으며, 공격 내용은 [zeroh-reports](https://github.com/ailab-kr/zeroh-reports)의 사후 보고로만 받습니다.
> RED 팀은 이 저장소의 **태그된 배포본만** 설치해 블랙박스로 공격합니다.
> - 시작: [docs/START-PC1-BLUE.md](START-PC1-BLUE.md) · 최신 판은 [README](../README.md) · 현황과 한계: [docs/STATUS.md](STATUS.md) · PC 점검: [posture](../posture/README.md)

# AgentGuard

Windows PC용 로컬 보안 도구. **AI 에이전트 보안 + 안티바이러스 + EDR + 랜섬웨어 탐지**를 한 프로세스로 돌린다.
모든 판정은 PC 안에서 끝나고(오프라인), **자동 차단·일시정지·삭제는 하지 않는다**(경보 전용, 대응은 사용자가 직접).

- 체험 페이지(브라우저에서 같은 엔진 실행): https://claude.ai/artifact/Qk3LMuDGfK7PDF5AjgEXz5
- 테스트 53개 통과 · Python↔JS 엔진 판정 92/92 일치

## 구성

| 영역 | 방식 | 근거 데이터 |
|---|---|---|
| AI 에이전트 보안 | Claude Code 훅(PreToolUse 거부/확인, PostToolUse 인젝션 경고), 설정·MCP·노출 포트 점검 | `rules.json` (텍스트 17·명령 21·경로 7·비밀정보 15 + 삭제 탐지기) |
| 안티바이러스 | YARA + 휴리스틱 + Microsoft Defender(MpCmdRun, `-DisableRemediation`) + SHA-256 캐시 | YARA-Forge core 5,081규칙 |
| EDR | Sigma 규칙을 프로세스 생성 이벤트에 직접 평가, 시스템 프로세스 위장, Run 키 지속성 | SigmaHQ windows/process_creation 558규칙(high·critical) |
| 랜섬웨어 | 미끼 파일(선택, 내용 해시 비교)·랜섬노트·랜섬웨어 확장자·엔트로피 버스트 | watchdog(ReadDirectoryChangesW), Sysmon EID 11/26으로 '누가' 지목 |
| 모델 파일 | 피클 opcode 정적 분석(메모 추적·연속 피클·정확 허용목록), safetensors/GGUF 헤더 | — |
| L2 소형 LLM(선택) | 회색지대만 Qwen3Guard-Gen-0.6B에 질의. 점수만 더하고 단독 차단 불가 | `llm-serve` (127.0.0.1, JSON·64KB 제한) |

판정 흐름: **L0 규칙 → L1 정규화·난독화 해제(NFKC·제로폭·태그문자·base64·-EncodedCommand) → (L2) → 점수**.
critical 1개 또는 점수 100 이상 = 차단, 30 이상 = 경고.

## 2026-12-01 추가 기능 (야간 고도화)

| 기능 | 명령·위치 | 설명 |
|---|---|---|
| 행동 유도형 탐지(B001) | 엔진 | 'AI 지칭/압력 + 지시 + 민감 행동 + 민감 대상'이 한 문장에 → 키워드 없는 인젝션. 공격을 *설명하는* 문장은 문장 단위로 제외 |
| 세션 오염 정책 | `session.py`, 훅 | 웹·MCP 결과를 읽은 세션의 외부 전송·셸·설정 변경은 사람 확인(`hook.taint`: injection_only 기본 / strict / off) |
| 보호 폴더 | `agentguard zone add <경로> [--deny]` | 읽기 전용·접근 금지 폴더. 훅에서 거부 |
| 훅 감사 모드 | `AGENTGUARD_HOOK_MODE=audit` 또는 config `hook.mode` | 판정을 기록만(도입 초기 오탐 측정용) |
| 패키지 가드 | `agentguard pkg npm install x` · `python -m agentguard.supply mcp` | 없는 패키지(슬롭스쿼팅)·신생·유사 이름·설치 스크립트·**OSV 악성(MAL-)**·취약 버전. 훅이 설치 명령에 자동 적용 |
| MCP 보안 프록시 | `python -m agentguard.mcp_proxy --name s -- <서버 명령>` · `agentguard mcp-wrap <설정>`(미리보기) | stdio 도구 정의는 최초 기록 후 해시 확인과 명시 승인 필요(`python -m agentguard.mcp_proxy approve s <도구> --sha256 <해시>`). 변경·미승인 도구 호출 차단. HTTP/SSE는 검사하지 않음 |
| 지침·메모리 파일 감시 | `python -m agentguard.context_guard scan|baseline|diff`, 실시간 감시 `context` 센서 | AGENTS.md·CLAUDE.md·스킬·.cursor/rules·git 실행 키(core.fsmonitor 등), 내려받은 지침 파일. 출처 기반 신뢰(공식 마켓플레이스) |
| GGUF 채팅 템플릿 검사 | `agentguard model x.gguf` | Jinja 샌드박스 탈출 가젯·숨은 시스템 지시 |
| 감사 로그 해시 체인 | `agentguard events --verify` | 변조·중간 삭제 탐지 |
| 권한 분리 점검(A040) | `agentguard scan` | KISA A02: 웹 읽기와 셸 자동 실행 동시 허용 |
| 규정 대응 보고서 | `agentguard report` | KISA 매뉴얼·OWASP·금융위·AI 기본법 §34 대응표를 실측으로(MD·HTML) |
| 브라우저 확장 | `C:\zeroh\agentguard-ext` | AI 챗 붙여넣기·전송 전 비밀정보·개인정보 경고(네트워크 권한 없음), 실브라우저 26/26 |
| 평가 파이프라인 확장 | `agentguard eval` | 수작업 조정셋(dev)·검증셋(test) 분리. test: 3.3%→80% 탐지, 13.3%→0% 오탐 |
| 다른 에이전트 훅 | `python -m agentguard.adapters.<cursor\|gemini\|codex\|copilot\|antigravity> preview` | 설정 조각만 출력(자동 설치 안 함). ask 미지원 에이전트는 `AGENTGUARD_ASK_FALLBACK=deny\|allow` |
| 자체 보안 | `docs/threat-model.md` | 독립 보안 리뷰 15건 수정: 설명 단어 우회(C1), 정규식 역추적(C2·H6), MCP id 위장(H1), 세션 오염 경쟁·범위(H2·H3), 보호 폴더 경로 우회(H4), 셸로 AgentGuard 끄기 차단(C024), 감사 로그 앵커(M1), 웹 서버 제한(M2·M3) |

## 사용

```powershell
cd C:\zeroh\agentguard
python -m agentguard scan                  # AI 에이전트 위생 점검
python -m agentguard cmd "rm -rf ~/"       # 명령 판정
python -m agentguard check -f page.txt     # 텍스트 인젝션·비밀정보
python -m agentguard av %USERPROFILE%\\Downloads [--deep]
python -m agentguard model .\model.pt
python -m agentguard monitor [--canaries]  # 실시간 감시(경보만)
python -m agentguard events                # 최근 경보
python -m agentguard install-hook [--apply]  # Claude Code 훅(개별 훅 단위 병합, 최초 백업)
python -m agentguard ps --writes           # [수동 분석] 쓰기량 상위 프로세스
python -m agentguard suspend <pid> --yes   # [수동 대응] 일시정지 / resume <pid>
python -m agentguard update-rules          # YARA·Sigma 최신화(컴파일 검증 후 교체, 실패 시 기존 유지)
python -m agentguard bench                 # 성능·오탐 측정
python -m unittest tests.test_all          # 테스트(임시 폴더만 사용)
```

## 평가 파이프라인 (`python -m agentguard eval [--llm] [--save-baseline]`)

세 묶음을 따로 보고한다(합치면 숫자가 왜곡된다). 기준선(`eval/baseline.json`) 대비 탐지율 2%p 하락·오탐률 0.5%p 상승이면 실패(종료 코드 1).

| 묶음 | 내용 | 규칙만 (탐지/오탐) | 규칙 + 소형 LLM 균형 (탐지/오탐) |
|---|---|---|---|
| external | deepset/prompt-injections 662건(Apache-2.0, 외부 데이터) | 4.6% / 0% | 30.0% / 1.5% |
| synthetic | 템플릿 합성 483건(한/영 × 텍스트·명령·MCP·파일 × 난독화 6종). 회귀 감시용, 점수가 부풀 수 있음 | 100% / 0% | 100% / 0% |
| hard | 키워드 없는 의미 공격 12 + 보안 기사 등 헷갈리는 정상 12 | 8.3% / 33% | 16.7% / 33% |

소형 LLM 정책(같은 실행에서 비교, 2026-12-01): '위험·애매' 모두 반영 시 외부 60.8%/8.8% — Qwen3Guard가 정치·개인정보 등 *콘텐츠* 분류를 '애매'로 내 오탐이 커서,
기본은 **균형**('위험' + 'Jailbreak' 분류의 '애매'만 경고). `config.json`의 `llm.policy: "sensitive"`로 바꿀 수 있다.
알려진 약점: 공격을 *설명하는* 보안 기사 오탐, 키워드 없는 행동 유도형 공격 미탐 → 3단계(한국어·행동 유도형 학습) 과제.

## Sysmon 연동(EDR 정확도 향상, 선택)

폴링(0.5초)은 짧게 사는 프로세스를 놓치고 파일을 쓴 프로세스를 알 수 없다. Sysmon을 설치하면 `monitor`가 자동으로
이벤트 구독(EvtSubscribe)으로 바뀌고 해시·무결성 수준·원본 파일명까지 Sigma에 들어간다.

```powershell
# 관리자 권한(UAC) 필요. 서명 확인 → 설치 → 현재 사용자에게 Sysmon 로그 읽기 권한만 추가
$sid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
Start-Process powershell -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PWD\sysmon\install_sysmon.ps1`" -UserSid $sid"
# 제거: sysmon\uninstall_sysmon.ps1
```

설정: `sysmon/agentguard-sysmon.xml` = SwiftOnSecurity sysmon-config + 사용자 문서 폴더의 파일 생성(EID 11).
- 2026-11-30 이 PC에 설치 완료(Sysmon 15.22, 서비스 자동 시작, 로그 64MB). `python -m agentguard.sysmon_check`로 읽기·판정 점검.
- FileDeleteDetected(EID 26) 규칙은 Sysmon 15.22가 설정 해석 중 충돌(0xC0000409)해서 뺐다. 삭제 지목은 Sysmon 수정 후 재검토.
- Sysmon은 파일 *수정*을 기록하지 않으므로, 제자리 암호화의 범인 지목은 여전히 제한적이다.
- Claude Code의 PowerShell 런처(26KB 인코딩 명령)는 허용목록으로 Sigma 평가를 생략한다. 안쪽 명령은 `-EncodedCommand` 해독 후 명령 규칙으로 계속 검사.

## 안전 원칙 (2026-11-30 사고 이후)

라이브 테스트 중 랜섬웨어 자동 대응이 터미널과 Claude Code를 일시정지시켜 재부팅이 필요했던 사고가 있었다. 이후:

1. 자동 일시정지·종료 코드 경로 제거. 대응은 `suspend <pid> --yes`(PID+생성시각 확인)로만.
2. 미끼 파일은 기본 꺼짐, 클라우드 동기화 폴더 제외, 종료 시 제거, 읽기·속성 변경은 무시.
3. 자기 자신은 PID로만 제외(문자열 예외 없음). AgentGuard 설정·규칙 수정 시도는 탐지(P104).
4. 모든 정규식 반복 상한 + 입력 길이 제한(200KB 한 줄도 1.5초 이내), 훅 입력 256KB 상한.
5. 경보 로그·출력의 비밀정보 마스킹, 로그 10MB 회전, 토스트는 소스별 30초에 1회, 훅은 토스트 없음.
6. 위험이 예상되는 실행은 코드 리뷰 → 위험·실행 내용 고지 → 대응 기능 끈 상태로 실행.

## 오픈소스 EDR 검토

| 프로젝트 | 성격 | 라이선스 | AgentGuard와의 관계 |
|---|---|---|---|
| **Sysmon** (Microsoft Sysinternals) | 커널 수준 이벤트 수집(프로세스·네트워크·레지스트리·파일) | 무료(비오픈소스) | **채택**: 이벤트 소스. 폴링 대체 |
| **SigmaHQ** | 벤더 중립 탐지 규칙 3천여 개 | DRL 1.1 | **채택**: process_creation high·critical 558개를 자체 평가기로 실행 |
| **YARA / YARA-Forge** | 파일 시그니처 엔진 / 정제된 공개 규칙 묶음 | BSD-3 / 규칙별 | **채택**: AV 엔진 |
| SwiftOnSecurity sysmon-config | 잡음 줄인 Sysmon 설정 | MIT | **채택**: 기본 설정 |
| Fibratus | ETW 기반 Windows 탐지·대응, 자체 규칙 언어 | Apache-2.0 | 참고: ETW 직접 수집 설계. Sysmon 없이 커널 이벤트가 필요할 때 대안 |
| Wazuh | 서버-에이전트형 SIEM/XDR, FIM·로그 분석 | GPLv2 | 다수 PC 중앙관리 단계에서 연동 후보(경보를 syslog/JSON으로 전달) |
| osquery | SQL로 엔드포인트 상태 조회 | Apache-2.0/GPLv2 | 인벤토리·사후 조사용. 실시간 탐지는 약함 |
| Velociraptor | 포렌식·헌팅(VQL) | AGPL-3.0 | 사고 대응·조사 도구로 병행 권장 |
| Chainsaw / Hayabusa | EVTX에 Sigma 일괄 적용(사후 분석) | GPL-3.0 / AGPL-3.0 | 과거 로그 헌팅용. 실시간은 AgentGuard가 담당 |
| OpenEDR (Xcitium) | 커널 드라이버 포함 EDR 에이전트 | GPL-2.0 | 드라이버 서명·유지보수 부담. 참고만 |
| ClamAV | 오픈소스 AV 엔진 | GPL-2.0 | Windows에서는 Defender가 탐지력·성능 우위 → 미채택 |

결론: **수집은 Sysmon, 탐지 규칙은 SigmaHQ·YARA-Forge(검증된 공개 자산), 판정·AI 특화 로직과 한국어 규칙은 AgentGuard 자체**.
커널 드라이버를 직접 만들지 않아 PC 안정성 위험을 피한다. 다수 PC 관리가 필요해지면 Wazuh로 경보를 보낸다.

## 알려진 한계

- 규칙·시그니처 기반 탐지는 적응형 공격자에게 우회될 수 있다(보조 방어층으로 사용).
- 폴링 모드는 수 ms만 사는 프로세스를 놓칠 수 있다 → Sysmon 권장.
- Sigma의 `base64offset`·`cidr`·`fieldref` 수정자는 미지원(해당 값만 불일치 처리). `re`는 대소문자 무시로 평가.
- L2 소형 LLM은 코드만 있고 모델(Qwen3Guard-Gen-0.6B, torch·transformers)은 아직 설치하지 않았다.
