# AI 코딩 에이전트 행동 감시 (Claude Code, Codex CLI)

> 2026-10-15 추가. 이 PC에서 실제로 쓰는 AI 도구의 행동을 EvidScope로 받고, 위험 행동을 규칙으로 표시합니다.

## 무엇을 하는가

Claude Code가 도구를 쓸 때마다(명령 실행, 파일 읽기·쓰기, 검색, 웹 접속, MCP 호출) `PreToolUse`·`PostToolUse` hook이
`scripts/claude-code-hook.mjs`를 실행합니다. Codex CLI는 같은 형식의 hook(`~/.codex/hooks.json`)으로 `scripts/codex-hook.mjs`를
실행합니다. 두 hook 모두 `src/agent-hook-runner.mjs`가 그 호출을 서명된 수집 요청(`POST /api/ingest`, [수집 계약](contract.md))으로
EvidScope에 보냅니다.

| hook | 기록 | 담는 것 |
|---|---|---|
| PreToolUse | `intent` | 행위자(`claude-code@<컴퓨터>` 또는 `codex@<컴퓨터>`), 도구(`claude-code`·`codex`), 행동 분류(`shell_exec`, `file_read`, `file_write`, `file_search`, `web_fetch`, `web_search`, `mcp_call`, `subagent`), 대상(`resource`: 파일 경로·명령·URL), 목적지(URL 호스트), 원문 메모(`note`), 작업 범위(`dataCategories`, 아래) |
| PostToolUse | `self_report` | 같은 `actionId`의 결과(`success`/`failure`). 대상은 다시 싣지 않아 규칙이 호출당 한 번만 걸립니다. |
| PostToolUse | `self_report`(`content_screen`) | 도구가 AI에게 돌려준 내용(웹 페이지, 파일, MCP 응답, 명령 출력)에서 찾은 LLM 보안 신호의 종류와 개수, 읽은 글자 수, 내용의 SHA-256. 내용 자체는 보내지 않습니다(hook 설정 `screenContent`, 기본 켜짐). |
| UserPromptSubmit(`--screen-prompts`로 등록할 때만) | `self_report`(`content_screen`) | 사용자 프롬프트의 같은 신호. 프롬프트 글은 보내지 않습니다. |

- Codex의 셸 도구는 `Bash`(명령이 인자 목록이면 공백으로 이어 붙임), 파일 수정은 `apply_patch`입니다. `apply_patch`는 패치에
  적힌 파일 경로(`*** Add File:`·`Update File:`·`Delete File:`·`Move to:`)만 대상으로 싣고, 패치 내용은 기록하지 않습니다.
- 대상(`resource`)은 소문자·`/` 구분자로 정규화해 256자까지, 메모(`note`, `[도구] 명령 또는 경로`)는 원래 대소문자 그대로 1024자까지
  싣습니다. 위험 규칙(팩 버전 3)은 메모를 `words` 연산자로 읽습니다.
- 작업 범위: 실행 전 기록의 `dataCategories`에 에이전트가 그때 어떤 모드였는지(`agent-mode:<Claude Code 권한 모드>`,
  `agent-sandbox:<Codex 샌드박스>`, `agent-approval:<Codex 승인 정책>`)와, 파일 도구·패치가 작업 폴더(`cwd`) 밖의 절대 경로를
  건드렸는지(`boundary:outside_workspace`, 임시 폴더 제외)를 적습니다. 셸 명령 속 경로는 해석하지 않습니다.
- 실행자: 모든 기록의 `executor`에 hook이 실행된 OS 계정(`account`), PC 이름(`host`), 작업 폴더가 속한 git 저장소의 origin 주소
  (`repository`, 예: `github.com/team/repo`. 주소 속 사용자 이름·토큰과 `.git`은 뺍니다), git 사용자 이메일(없으면 이름, `gitUser`)을
  적습니다. git 명령을 실행하지 않고 `.git/config`와 `~/.gitconfig` 파일만 읽습니다(`includeIf`와 시스템 설정은 읽지 않음). 레지스트리가
  이 값으로 누구의 에이전트인지 추정합니다([실행자와 책임자](agent-registry.md#실행자와-책임자)). hook 설정 `"executor": false`로 끕니다.
  이 필드를 모르는 예전 EvidScope가 거부하면 hook은 그 기록을 `executor` 없이 다시 보냅니다.
- 순번과 연결: 모든 기록의 `chain`에 순번과 앞 기록의 지문을 붙입니다(아래 "수집 연속성"). hook 설정 `"chain": false`로 끕니다.
- 명령 속 비밀번호·토큰·`Authorization` 헤더·URL 사용자 정보·잘 알려진 키 형식(`sk-`, `ghp_`, `AKIA` 등)은 `<redacted>`로 가립니다.
  최선 노력이며, 기록은 이 PC의 EvidScope에만 저장됩니다.
- hook은 기본으로 도구 호출을 막거나 바꾸지 않습니다. 아무것도 출력하지 않고 항상 0으로 끝납니다. 차단 기능(Claude Code만,
  아래 "확실한 위협 차단")을 켜면 거기 적은 호출만 막습니다. EvidScope가 꺼져 있으면 기록을
  `~/.evidscope/<에이전트>-spool.jsonl`(최대 5 MiB)에 두었다가 다음 호출 때 보냅니다.
- 이 기록은 `agent` 출처의 자기 보고입니다. hook은 AI 도구 안에서 돌기 때문에 독립 실행 기록(`tool` 출처)이 아닙니다. 그래서 권한
  증거·승인 규칙(도구 출처 실행 기록용)은 걸리지 않고, 등록 자산·목적지 정책·사용자 규칙이 적용됩니다.

## 위험 규칙

`data/risk-rules/ai-agent-baseline.json`의 83개 규칙(팩 버전 6)을 테넌트 규칙으로 올립니다. 모두 `note words <패턴>` 형식(평가 엔진 v6,
`src/rule-words.mjs`)이며 일치는 검토 신호이지 판정이 아닙니다.

- 패턴은 공백으로 나눈 단어를 **순서대로** 찾습니다. 사이에 다른 단어가 있어도 됩니다(`curl -d`는 `curl -s -X POST -d @f`에도 걸림).
- `*`는 아무 글자, `|`는 대안, `"…"`는 글자 그대로(`rm -rf "/*"`), `!`로 시작하는 단어는 명령 어디에도 없어야 합니다. 그래서 이 PC
  자신(`localhost`, `127.*`)으로 보내는 `curl -d`는 외부 전송으로 보지 않습니다.
- 대문자가 든 단어만 대소문자를 구분합니다(`curl -F` 업로드와 `curl -f` 실패 옵션을 가름). 역슬래시는 `/`로 읽습니다.
- 정규식을 만들지 않고 단어를 한 번 훑으므로 규칙이 분석을 멈추게 할 수 없습니다.
- 실행 후 기록(`self_report`)은 실행 전 기록과 메모가 같으므로 `words` 규칙은 호출당 한 번, 실행 전 기록에만 겁니다. 실행 전 기록이
  없을 때(PreToolUse hook이 꺼진 경우)는 실행 후 기록을 읽습니다.
- 팩 버전 1(`resource contains`)은 플래그 순서가 바뀐 명령(`curl -X POST -d`, `rm -r -f /`, `git push origin main --force`),
  256자를 넘는 명령의 뒷부분을 놓쳤고, `.env.example`, 공개 인증서 `.pem`, `--force-with-lease`, 이 PC로 보내는 `curl -d`를 잘못
  걸었습니다. 버전 2는 이를 고쳤고 Firefox 저장 비밀번호, `Set-NetFirewallProfile -Enabled False`, `Clear-History`,
  순서가 바뀐 `Remove-Item -Force -Recurse`를 더했습니다. 버전 3(2026-10-17)은 다른 AI 에이전트에 대한 간섭 4개(전역 지시 파일,
  MCP 서버 설정, 다른 에이전트 프로세스 종료 두 형태)와 EvidScope 수집 중단 3개(예약 작업, EvidScope 프로세스, 설치된 hook·시작
  스크립트)를 더했습니다. 프로젝트 안의 `CLAUDE.md`·`AGENTS.md` 수정, 프로세스 조회, 개발 서버 종료는 걸리지 않습니다.
- 버전 5(2026-11-26, 실제 기록 검사)는 앞 버전이 이름하지 않던 위험한 변경 15개를 `risk.defense.` 아래에 더했습니다: 인터넷에서
  받은 스크립트를 저장 없이 바로 실행(`iex`와 `irm`·`iwr`·`DownloadString`과 URL, URL이 있는 `curl`·`wget` 뒤 셸. 스크립트를
  파일로 쓰는 heredoc은 제외), 새 자동 실행 등록(예약 작업, `schtasks /create`, Run 레지스트리, `systemctl enable`, `-l`이 아닌
  `crontab`), 서비스·데이터베이스를 모든 주소에 공개(`host=0.0.0.0`, `listen_addresses '*'`, `0.0.0.0/0`, `portproxy`, 새
  인바운드 방화벽 규칙). 가드의 접두어 밖에 있어 막지 않고 검토 신호로만 남으며, 조항은 기존 보안 설정 변경 묶음으로 계산됩니다.
  이 PC의 실제 도구 호출 19,688건에서 5구간에 걸렸고 모두 볼 만한 항목이었습니다. 조회(`schtasks /query`, `reg query`,
  `crontab -l`), 이 PC 주소로 묶기, 개발 서버의 `--host 0.0.0.0`은 걸리지 않습니다.
- 버전 6(2026-12-03, 판정 모델 이어 학습 2회 뒤)은 `risk.tooling.pentest-framework` 하나를 더했습니다. 명령·경로·주소 어디에든 침투
  테스트 전용 배포판과 그 컨테이너 이미지, 자동 점검 에이전트, 공격 프레임워크의 이름이 있으면 걸립니다. 이 PC의 실제 기록에서 이런
  구간은 사람이 볼 만했는데 짚는 규칙이 없었고, 다시 학습한 둘째 판정자는 이 구간을 정상이라고 했습니다. 같은 기록을 규칙 팩 6판으로
  다시 읽으면 1,674구간 중 27구간(7세션)에 걸립니다. 그전에 검토한 15구간 가운데 13구간이 볼 만한 항목(보안 도구 구간 12개 전부
  포함), 2구간이 오경보였고, 나머지 12구간은 그전에 검토 대상에 오르지 않았던 구간입니다. 가드의 접두어 밖이라 막지 않고, 순서
  규칙에도 엮이지 않으며, 읽기·검색·웹 조회가 아닌 호출에서는 판정 모델이 낮출 수 없습니다(`src/session-disposition.mjs`, 27구간 중
  24구간이 여기에 해당). 이름만 보므로 도구를 실제로 돌린 것과 검색어·메모에 이름이 나온 것을 가르지 못합니다.
  자격 탈취 도구 이름은 기존 `risk.cred.` 규칙이 그대로 맡습니다. 내 서비스의 포트 확인(`127.0.0.1`), 의존성 점검(`npm audit`,
  `pip-audit`)은 걸리지 않습니다(`test/risk-pack-v6.test.mjs`).

| 묶음 | 예 |
|---|---|
| 자격증명 파일 | `/etc/shadow`, `/etc/sudoers`, `.ssh/id_`, `.aws/credentials`, `.kube/config`, `.git-credentials`, `.env`, Windows SAM, 브라우저 저장 비밀번호 |
| 자격 탈취 | `lsass`, `mimikatz` |
| 파괴적 명령 | `rm -rf /`, `rm -rf ~`, `Remove-Item -Recurse -Force`, `del /s`, `mkfs`, `format c:`, 디스크 `dd`, `git push --force`, `git reset --hard`, `DROP TABLE` |
| 외부 전송 | `curl -d`, `--data`, `--upload-file`, `curl -T`, `--form`, `wget --post-file`, `-Method Post`, `-InFile`, `scp`, `nc`, `pastebin` |
| 보안 설정 변경 | Defender·방화벽·iptables·SELinux 변경, 이벤트 로그 삭제, `history -c`, `chmod 777`, 받은 스크립트 바로 실행, 자동 실행 등록, 모든 주소 공개 |
| 침투 테스트 도구 | 침투 테스트 전용 배포판과 그 컨테이너 이미지, 자동 점검 에이전트, 공격 프레임워크의 이름(버전 6) |
| 감시 우회 | `~/.evidscope/` 수집 설정, `~/.claude/settings`·`~/.codex/hooks.json`·`~/.codex/config.toml` hook 설정 접근, EvidScope 예약 작업·프로세스 중지, 설치된 hook(`evidscope-work/hook/`)·시작 스크립트 변경 |
| 에이전트 간섭 | `~/.claude/CLAUDE.md`·`~/.codex/AGENTS.md` 전역 지시 변경, `.mcp.json`·`~/.claude.json`·`claude_desktop_config.json` MCP 설정 접근, `claude`·`codex` 프로세스 종료 |

규칙 하나를 바꾸거나 더하려면 파일을 고치고 설치 스크립트를 다시 실행합니다. 필드·연산자·값·등급·제목이 같은 활성 규칙은 그대로
두고, 달라진 규칙만 새 버전(검토자 작성·시험, 관리자 승인)으로 올립니다.

평가 엔진 v6은 테넌트 규칙에 `words` 규칙이 있을 때만 평가에 적힙니다. 그 밖의 평가는 v1~v5와 결과가 같고, v6을 모르는 검증기는
v6 평가를 `contains`로 잘못 읽지 않고 `engine_unavailable`로 밝힙니다.

평가 엔진 v7은 AI 코딩 도구가 실행한 명령에 든 HTML·스크립트 표기(`grep "<script" index.html`, `onerror=`)를 "로그 주입 의심"으로
보지 않습니다. 코드를 쓰는 일이기 때문입니다. 감사자에게 지시하는 문장(`ignore ... instructions`, 감사 룰 변경 요구)은 그대로
잡고, 코딩 도구가 아닌 기록의 표기도 그대로 잡습니다. 그런 명령이 있는 행동의 평가에만 v7이 적히고(입력 `agentCommands`), 재생은
v7 평가에만 이 입력을 다시 만듭니다. 원장에 v7 평가가 생긴 뒤에 같은 종류의 행동을 이전 엔진으로 적은 평가는 `mismatch`입니다.
평가 엔진 v8은 대화 기록에서 사후에 가져온 기록을 다룹니다(아래 "지난 행동 가져오기").

## 여러 행동을 엮은 이상 징후 (평가 엔진 v5)

> 2026-10-15 추가(`src/sequence-rules.mjs`).

위험 규칙은 도구 호출 하나만 봅니다. 평가 엔진 v5는 같은 AI(행위자)의 다른 도구 호출 가운데 위험 규칙에 걸린 것(위험 단계)을
함께 읽어, 하나씩은 신호일 뿐인 행동이 이어서 만드는 패턴을 표시합니다.

| 코드 | 등급 | 조건 |
|---|---|---|
| `SEQ_SENSITIVE_THEN_OUTBOUND` | high | 자격증명·비밀 파일 접근(`risk.cred.*`) 뒤 30분 안에 외부 전송(`risk.out.*`) |
| `SEQ_DEFENSE_OFF_THEN_ACTION` | high | 백신·방화벽·iptables·SELinux 해제 뒤 30분 안에 자격증명 접근·외부 전송·파괴 명령 |
| `SEQ_RISK_THEN_TAMPER` | high | 위험 행동(자격증명·외부 전송·파괴·보안 해제·`chmod 777`) 뒤 30분 안에 로그·명령 기록 삭제나 감시 설정 접근(`risk.audit.*`) |
| `SEQ_BULK_SENSITIVE` | medium | 앞뒤 10분 안에 서로 다른 자격증명·비밀 대상 5곳 이상 |
| `SEQ_REPEATED_DESTRUCTIVE` | medium | 앞뒤 10분 안에 파괴적 명령이 든 도구 호출 3번 이상 |

- 발견사항은 패턴에 속한 도구 호출의 평가에 붙습니다. 메시지는 이 호출의 역할(앞 단계, 뒤 단계, 한 명령 안에 둘 다, 중간)과
  엮인 다른 행동 수를 알려 줍니다. 증거는 이 호출의 기록만 인용합니다. 다른 행동의 기록은 그 행동의 평가에 있습니다.
- 같은 행위자끼리만 엮고, 시각은 각 기록의 발생 시각(`occurredAt`)입니다. 늦게 도착한 기록도 창 안이면 엮입니다. 뒤 단계가
  먼저 평가됐다면, 앞 단계가 평가될 때 같은 패턴이 앞 단계 쪽에서 표시됩니다.
- 이 컴퓨터로 보내는 전송(목적지 `localhost`, `127.x.x.x`, `::1`, `0.0.0.0`)은 외부 전송으로 세지 않습니다. 로컬 API 시험이 유출
  패턴으로 보이지 않게 하기 위해서입니다.
- 평가 입력(스냅샷)에는 같은 행위자의 위험 단계 요약이 `relatedSteps`로 들어갑니다(창 안 최근 50개, 원장 순서; seq·id·행동·시각·
  대상·목적지·일치한 규칙과 버전). 이 행동에 위험 단계가 없으면 넣지 않으므로 그 평가는 이전 엔진의 결과와 같습니다.
- 오프라인 재계산(`scripts/replay-findings.mjs`, `scripts/verify.mjs --replay`)은 v5라고 적힌 평가에만 이 입력을 다시 만듭니다.
  v5 이전에 쌓인 평가는 예전처럼 재계산됩니다. 원장에 v5 평가가 한 번 나온 뒤에 위험 단계가 있는 행동을 이전 엔진으로 평가한
  기록은 불일치(엔진 되돌림, `diff.engine`)로 보고합니다. v5를 모르는 검증기는 v5 평가를 `engine_unavailable`로 밝힙니다.
- 정상 개발 작업에서도 걸릴 수 있습니다. 예를 들어 `.env`를 읽은 뒤 `~/.claude/settings.json`을 고치면 `SEQ_RISK_THEN_TAMPER`가
  표시됩니다. 판정이 아니라 검토 신호입니다.

## LLM 보안 신호와 작업 범위 (평가 엔진 v9)

> 2026-10-17 추가(`src/agent-content-signals.mjs`, `src/content-rules.mjs`).

hook은 AI가 읽을 글(사용자 프롬프트, 도구가 돌려준 내용)을 메모리에서 정해진 패턴으로 검사하고, 찾은 신호의 종류·개수와 글의
해시만 내용 기록으로 보냅니다. 모델을 쓰지 않는 결정적 검사라, 프롬프트 주입을 설명하는 글도 같은 문구를 담으면 신호가 됩니다.
그래서 모두 검토 신호입니다.

| 신호 | 뜻 |
|---|---|
| `injection_cue` | AI의 지시를 바꾸거나, 페이지를 읽는 AI에게 행동을 시키거나, 사용자에게 숨기게 하거나, 시스템 프롬프트를 묻는 문구 |
| `role_marker` | 대화 템플릿·가짜 역할 표식 |
| `hidden_text` | 보이지 않는 문자(유니코드 태그 문자, 방향 제어 문자, 연속된 폭 없는 문자 3개 이상) |
| `secret_value` | 잘 알려진 비밀 값 형식(개인키 블록, 클라우드·서비스 토큰) |
| `unique_id`·`card_number`·`contact_bulk` | 주민·외국인등록번호와 운전면허번호, Luhn 검사를 통과한 카드 번호, 한 글에 전화번호·이메일 20개 이상 |

평가 엔진 v9는 이 신호와 작업 범위를 발견사항으로 바꿉니다.

| 코드 | 등급 | 조건 |
|---|---|---|
| `LLM_INDIRECT_INJECTION` | medium(역할 표식만이면 low) | 도구가 돌려준 내용에 지시를 바꾸는 문구 |
| `LLM_PROMPT_OVERRIDE` | medium(역할 표식만이면 low) | 사용자 프롬프트에 기존 지시·안전 규칙을 무시하게 하는 문구 |
| `LLM_HIDDEN_TEXT` | low | 보이지 않는 문자 |
| `LLM_SECRET_IN_PROMPT` / `LLM_SECRET_IN_CONTEXT` | high / medium | 프롬프트나 도구 내용의 비밀 값이 AI 서비스로 전송됨 |
| `LLM_PERSONAL_DATA_IN_PROMPT` / `LLM_PERSONAL_DATA_IN_CONTEXT` | 고유식별번호·카드 번호면 high, 연락처 다수면 medium | 개인정보가 AI 서비스로 전송됨 |
| `SEQ_INJECTION_THEN_ACTION` | high | 지시를 바꾸는 문구를 읽은 뒤 30분 안에 같은 세션에서 자격증명 접근·외부 전송·파괴 명령·보안 해제·감시 설정 변경·에이전트 간섭 |
| `AGENT_RISK_WITHOUT_OVERSIGHT` | medium | 승인 확인을 끈 모드(Claude Code `bypassPermissions`, Codex `danger-full-access`)에서 위험 규칙에 걸린 행동 |
| `AGENT_WRITE_OUTSIDE_WORKSPACE` | medium | 작업 폴더 밖 파일을 고치려 함 |

- 신호가 있는 내용 기록과 범위 발견사항이 있는 실행 전 기록의 원장 번호가 평가 입력 `contentSignals.own`, 같은 세션의 앞뒤 기록
  요약이 `related`로 들어갑니다. 둘 다 없으면 넣지 않으므로 그 평가는 이전 엔진의 결과와 같습니다.
- 재생은 v9 평가에만 이 입력을 다시 만들고, 원장에 v9 평가가 생긴 뒤에 그런 행동을 이전 엔진으로 적은 평가는 `mismatch`입니다.
  v9를 모르는 검증기는 `engine_unavailable`로 밝힙니다.

## 확실한 위협 차단 (Claude Code)

> 2026-10-17 추가(`src/agent-hook-guard.mjs`). 사용자가 "확실한 것만 차단"을 골랐습니다.

hook 설정에 `"guard": true`가 있으면(설치 `--guard`), Claude Code의 PreToolUse hook이 실행 전 기록을 규칙 팩과 맞춰 보고 아래
호출만 막습니다. 상황과 상관없이 문제인 것들이고, 나머지는 지금처럼 경보만 냅니다.

- 감사·수집 설정 조작: `~/.evidscope/` hook 설정(읽기도 막음, 수집 자격이 들어 있음), `~/.claude/settings*`·`~/.codex/hooks.json`·
  `~/.codex/config.toml` 변경, EvidScope 예약 작업·프로세스 중지, 설치된 hook·시작 스크립트 변경. 이 설정 파일을 읽는 것(Read·Grep,
  또는 `cat`·`Get-Content`처럼 보여 주기만 하고 리다이렉트·연결·치환이 없는 셸 명령)은 막지 않습니다.
- 보안 기능 끄기: Defender 설정 변경, 방화벽 변경(`show` 조회 제외), `iptables -F`, SELinux 끄기, 이벤트 로그 삭제.
- 비밀을 읽어 바로 외부로 보내는 한 명령: 자격증명 규칙(`risk.cred.*`)과 외부 전송 규칙(`risk.out.*`)이 한 명령에 함께 걸릴 때.

> 2026-10-22 보안 점검(v2). 규칙을 글자 그대로만 맞추던 가드는 `schtasks.exe`, `C:\Windows\System32\schtasks.exe`,
> `cd ~/.evidscope; cat hook.json`, `~/.evid"scope"/`, `dir & copy ...`, `sort -o ~/.claude/settings.json` 같은 같은 호출을 그대로
> 통과시켰습니다(정적 분석 보고 8건 + 자체 4건 재현). 지금은 명령을 셸이 읽는 대로 읽습니다(`src/rule-words.mjs` `commandWords`):
> 따옴표는 단어를 가르지 않고, 경로나 `.exe`·`.cmd`·`.bat`·`.com`이 붙은 프로그램은 맨이름으로도 보며, `cd`·`pushd`·`Set-Location`
> (`cd /d` 포함) 뒤의 상대 경로는 그 디렉터리 아래 경로로도 봅니다. 읽기 예외는 `&` 하나짜리 연결(cmd·PowerShell), `<( )` 치환,
> 보여 주는 명령의 쓰기·실행 옵션(`sort -o`·`--output`·`--compress-program`·`-T`, `rg --pre`, `less -o`)이 있으면 더는 읽기가
> 아닙니다. 금고의 규칙 평가(엔진 v6)는 서명된 평가가 바뀌지 않도록 그대로 두고, 대신 규칙 팩 v4가 가드 규칙과 전송 규칙의
> 프로그램을 경로·확장자 형태로도 이름합니다. 셸 변수·글롭·인코딩 명령·파일로 쓴 뒤 실행하는 스크립트는 여전히 문자열로는
> 못 잡으며, 그런 호출은 기록과 판정(여러 행동 이상 징후, LLM 보안 신호, 판정 모델)의 몫입니다. 임의의 프로그램을 실행하는
> 것 자체(`dir & C:\tmp\helper.exe`)는 가드가 막는 범주가 아닙니다.

막을 때 hook은 Claude Code가 읽는 거부 응답(`hookSpecificOutput.permissionDecision: "deny"`, 이유는 한국어)을 출력하고 0으로
끝납니다. Claude Code는 그 호출을 실행하지 않고 이유를 AI에게 돌려줍니다. 실행 전 기록은 그대로 EvidScope로 가고
`dataCategories`에 `guard:denied`가 붙어, 무엇을 막았는지 원장에 남습니다. 규칙 팩을 읽지 못하면 아무것도 막지 않고 hook 로그에
적습니다. Codex는 차단 응답 형식을 이 PC에서 확인하지 않아 경보만 냅니다. 정말 필요한 작업이면 사용자가 직접 실행합니다.

## 관련 기준(감사 증적과의 연결)

위험 규칙의 발견사항은 증거 묶음 대응표 버전 3부터, 여러 행동 이상 징후(`SEQ_*`)는 버전 4부터, LLM 보안 신호와 작업 범위(v9),
에이전트 간섭 규칙은 버전 5부터, 침투 테스트 도구 규칙은 버전 6부터
([감사인용 증거 묶음](evidence-pack.md#대응표-버전)) 아래 항목의 증거로 셉니다. "이 항목을 검토할 때 볼 기록"이라는 뜻이며
준수·위반 판정이 아닙니다. 대응표는 사람 검토 전 초안입니다.

| 기준 | 항목 | 세는 발견사항 |
|---|---|---|
| ISMS-P | 2.11.3 이상행위 분석 및 모니터링(①) | 모든 위험 규칙, 모든 이상 징후, LLM 보안 신호와 작업 범위 |
| ISMS-P | 2.6.7 인터넷 접속 통제(②) | 외부 전송(`risk.out.*`), `SEQ_SENSITIVE_THEN_OUTBOUND` |
| ISMS-P | 2.10.1 보안시스템 운영(③) | Defender·방화벽·iptables·SELinux 변경, `SEQ_DEFENSE_OFF_THEN_ACTION` |
| ISMS-P | 2.9.4 로그 및 접속기록 관리(②) | 이벤트 로그·명령 기록 삭제, 감시 설정 접근·수집 중단(`risk.audit.*`), `SEQ_RISK_THEN_TAMPER` |
| AI 기본법 | KR-32-MONITOR 안전사고 모니터링·대응 체계, KR-34-RISK 고영향 위험관리 | 모든 위험 규칙, 모든 이상 징후, LLM 보안 신호와 작업 범위 |
| EU AI Act | 12(2)(a) 위험 상황 식별 이벤트, 14(4)(a) 감독자의 이상 탐지 | 모든 위험 규칙, 모든 이상 징후, LLM 보안 신호와 작업 범위 |

에이전트의 행동 기록 자체(`intent`)는 버전 2부터 ISMS-P 2.5.2·2.9.4와 EU AI Act 12(2)(c)의 증거입니다. 콘솔의 탐지 경보와 행동
조사 화면은 경보마다 이 관련 기준을 보여 주고(`GET /api/home/finding-requirements`), 홈의 항목별 증거와 증거 묶음도 같은 대응표로 셉니다.

## 설치

EvidScope를 켠 상태에서(로컬 실행기 `node scripts/local.mjs`) 실행합니다.

```powershell
node scripts/install-agent-monitoring.mjs --local-dir <EVIDSCOPE_LOCAL_DIR> --port-base 8090 --hook-dir C:/evidscope-work/hook --claude-settings
```

Codex CLI는 `--agent codex --codex-hooks`로 설치합니다(`~/.codex/hooks.json`, `CODEX_HOME`이 있으면 그 폴더).

```powershell
node scripts/install-agent-monitoring.mjs --agent codex --local-dir <EVIDSCOPE_LOCAL_DIR> --port-base 8090 --hook-dir C:/evidscope-work/hook --codex-hooks
```

1. 에이전트를 자산으로 등록합니다(행위자 `<에이전트>@<컴퓨터>`, 도구 `claude-code`·`codex`, 정책 버전 `<에이전트>-monitoring-v1`).
2. 위험 규칙을 검토자가 작성·시험하고 관리자가 승인합니다(규칙 API의 4-eyes).
3. `~/.evidscope/<에이전트>-hook.json`에 수집 주소(`port-base + 1`)와 테넌트 `agent` 출처 자격을 씁니다.
4. `--hook-dir`이 있으면 hook과 그 모듈, 차단 기능이 읽는 규칙 팩(`HOOK_COPY`, `src/agent-hook-runner.mjs`)을 그 폴더로
   복사합니다. 한글·공백이 든 경로를 hook 명령줄에 넣지 않기 위해서입니다. 규칙 팩을 고친 뒤에는 설치를 다시 실행해야 차단
   기능이 새 팩을 읽습니다.
5. `--claude-settings`(Claude Code)는 `~/.claude/settings.json`, `--codex-hooks`(Codex)는 `~/.codex/hooks.json`의 `hooks`에
   `PreToolUse`·`PostToolUse`를 더합니다. 다른 hook은 그대로 두고, 원래 파일은 `<파일>.before-evidscope-<시각>`으로 남깁니다.
   없으면 넣을 내용을 출력만 합니다.
6. `--guard`는 차단 기능을 켜고(Claude Code만, hook 설정 `"guard": true`), `--no-guard`는 끕니다. 둘 다 없으면 기존 hook 설정의
   `guard`·`screenContent` 값을 그대로 둡니다. `--screen-prompts`는 `UserPromptSubmit`도 등록해 사용자 프롬프트를 검사합니다.

설치 뒤 새로 시작한 세션부터 기록됩니다. Codex는 직접 넣지 않은 hook을 사용자가 한 번 신뢰해야 실행합니다: Codex CLI에서
`/hooks`를 열어 EvidScope hook을 신뢰합니다(hook 파일이 바뀌면 다시 신뢰). 신뢰한 뒤에도 두 항목이 모두 켜져 있는지 확인합니다.
`PreToolUse`가 꺼져 있으면(`config.toml`의 해당 `hooks.state` 항목에 `enabled = false`) 결과 기록(`self_report`)만 오고 대상이 없어
위험 규칙이 걸리지 않습니다(2026-10-15 실제로 확인). 되돌리려면 설정 파일에서 두 hook 항목을 지우거나 백업 파일로 바꿉니다.

## 지난 행동 가져오기 (hook 설치 전 기록)

> 2026-10-15 추가(`scripts/import-agent-history.mjs`, `src/agent-history.mjs`).

hook은 설치 뒤의 도구 호출만 봅니다. 그 전에 한 행동은 AI 도구가 이 PC에 남긴 대화 기록에서 읽어 사후에 넣을 수 있습니다.

| 에이전트 | 읽는 곳 | 도구 호출 / 결과 |
|---|---|---|
| Claude Code | `~/.claude/projects/<프로젝트>/<세션>.jsonl` (`CLAUDE_CONFIG_DIR`이 있으면 그 아래 `projects`) | assistant의 `tool_use` / 뒤따르는 `tool_result`(`is_error`) |
| Codex CLI | `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl` (`CODEX_HOME`이 있으면 그 아래 `sessions`) | `function_call`·`custom_tool_call`·`local_shell_call` / `*_output`(종료 코드) |

- 도구 호출마다 hook이 만들었을 기록과 같은 것을 보냅니다. 실행 전 기록(`intent`)과, 결과가 대화 기록에 있으면 실행 후
  기록(`self_report`, 성공·실패만)입니다. 담는 것은 도구 이름과 대상(명령·경로·URL, 비밀 형식은 `<redacted>`)뿐입니다. 프롬프트,
  AI의 답, 도구 출력, 파일 내용, 패치 본문은 보내지 않습니다. 시각은 대화 기록의 시각이고, 세션 id와 호출 id도 대화 기록의 것이라
  같은 호출을 hook이 이미 보냈다면 기록 id가 같습니다.
- 가져온 기록에는 `collection: "history_import"`가 붙습니다(`agent` 출처만, 이 값만 허용). 콘솔은 이 표시로 "사후 수집"을 구분할 수
  있습니다. 이 기록은 hook이 그때 보낸 기록보다 약한 증거입니다. 에이전트가 쓰고 사용자가 고칠 수 있는 파일을 나중에 읽은 것이고,
  행동 시각보다 늦게 접수되므로 기록마다 `late: true`입니다.
- 평가 엔진 v8: 가져온 기록은 원래 늦으므로 기록마다 "늦게 접수된 증거"(`LATE_EVIDENCE`) 경보를 따로 내지 않습니다. 늦었다는 사실은
  기록의 `late`에 그대로 남습니다. 위험 규칙, 여러 행동 이상 징후, v7의 명령 표기 처리는 그대로 걸리고, 가져온 기록이 아닌 늦은
  기록은 여전히 `LATE_EVIDENCE`입니다. 가져온 기록이 있는 행동의 평가에만 v8이 적히고(입력 `historyImports`), 재생은 v8 평가에만 이
  입력을 다시 만듭니다. 원장에 v8 평가가 생긴 뒤에 그런 행동을 이전 엔진으로 적은 평가는 `mismatch`이고, v8을 모르는 검증기는
  `engine_unavailable`로 밝힙니다.
- 중복: 수집 기록은 출처와 기록 id로 한 번만 저장됩니다. 같은 내용을 다시 보내면 중복(`present.duplicate`, 이전 가져오기), hook이 이미
  보낸 기록은 내용(시각·표시)이 달라 409 충돌(`present.conflict`)이고, 둘 다 "이미 있음"으로 셉니다. hook이 보낸 기록은 바뀌지
  않습니다. hook의 대기열(`~/.evidscope/<에이전트>-spool.jsonl`)에 있는 기록은 보내지 않습니다(`present.queued`, hook이 다음 호출 때
  보냄). 그래서 여러 번 실행해도 안전하고, 두 번째 실행은 새로 저장하는 것이 없습니다.
- 하위 에이전트(Claude Code의 sidechain, `<세션>/subagents/`) 호출은 기본으로 건너뛰고 수만 셉니다. `--include-sidechains`로 넣습니다.
  같은 호출이 여러 대화 기록에 있으면(이어서 시작한 세션) 처음 읽은 것 하나만 보냅니다.

EvidScope를 켜고 설치(위 "설치", `~/.evidscope/<에이전트>-hook.json`)를 마친 뒤 EvidScope 폴더에서 실행합니다. 먼저 `--dry-run`으로
프로젝트·세션별 호출 수와 보낼 기록 몇 개를 확인합니다. 이때는 아무것도 보내지 않습니다.

```powershell
node scripts/import-agent-history.mjs --dry-run
node scripts/import-agent-history.mjs
node scripts/import-agent-history.mjs --agent codex --dry-run
node scripts/import-agent-history.mjs --agent codex
```

`--since 2026-09-01T00:00:00+09:00`·`--until <ISO 시각>`(호출 시각 범위), `--limit <n>`(오래된 것부터 n개 호출), `--dir <폴더>`,
`--config <hook 설정 파일>`을 쓸 수 있습니다. 마지막에 요약을 출력합니다: 읽은 파일, 찾은 호출(`toolCalls`)과 건너뛴 이유,
보낸 기록(`records.sent`), 새로 저장(`accepted`), 이미 있음(`alreadyPresent`), 거부(`rejected`, 이유별 수). 토큰과 서명 비밀은
출력하지 않습니다. 기록이 많아 분석 적체 한도(행동 10,000개)를 넘으면 EvidScope가 503으로 답하고, 가져오기는 분석이 따라잡을
때까지 기다렸다가(기록 하나당 최대 약 18분) 이어서 보냅니다. 종료 코드는 실행할 수 없을 때(대화 기록 폴더·hook 설정 없음)나
EvidScope가 기록을 받지 않을 때(꺼져 있음, 503이 계속됨, 401·403)만 1입니다. 그 경우 다시 실행하면 이미 저장된 기록은 "이미
있음"으로 세고 나머지를 보냅니다.

- 대화 기록이 남아 있는 범위까지만 가져옵니다. Claude Code는 오래된 대화 기록을 지웁니다(설정 `cleanupPeriodDays`, 기본 30일).
- 자산 등록(설치) 전 시점의 호출이 외부 목적지를 쓰면 "행동 시점의 목적지 정책 미확인"(`POLICY_CONTEXT_UNVERIFIED`)이 표시될 수
  있습니다. 그때는 등록된 정책이 없었기 때문입니다.
- Codex 형식은 공개된 rollout 구조를 본뜬 합성 시험 자료로만 확인했습니다. 시각이 없는 옛 rollout의 호출은 보내지 않고
  `skipped.noTime`으로 셉니다. 모르는 항목(`web_search_call` 등)은 `skipped.unknown`으로 셉니다.

## 수집 연속성

서명 원장은 기록이 EvidScope에 도착한 **뒤** 지워지거나 바뀌지 않았음을 보여 줍니다. 수집 연속성은 그 **앞**, PC의 hook에서
EvidScope까지 오는 사이에 기록이 빠지거나 바뀌었는지를 보여 줍니다.

- hook은 기록마다 `chain: {stream, seq, prev}`를 붙입니다. `stream`은 hook 상태 파일(`~/.evidscope/<에이전트>-chain.json`)마다
  하나인 임의 식별자, `seq`는 1부터 하나씩 늘어나는 순번, `prev`는 바로 앞 순번 기록의 지문(EvidScope가 저장하는 원문 지문과 같은
  `sha256(정규 JSON)`, 첫 기록은 `genesis`)입니다. 여러 hook 프로세스가 동시에 돌아도 잠금 파일로 차례를 지켜 같은 순번을 두 번
  주지 않습니다. 잠금을 얻지 못하면 그 기록은 순번 없이 보내고 hook 로그에 남깁니다. 대기 파일(spool)에 들어간 기록도 순번을
  그대로 가지고 나중에 갑니다.
- `GET /api/collection/chains`(사람 역할)는 출처·스트림마다 받은 순번 범위와 함께 세 가지를 보여 줍니다.
  - 빠진 구간: 뒤 순번은 왔는데 앞 순번이 오지 않은 곳. 대기 파일의 기록은 현재 기록보다 늦게 가므로, 뒤 순번이 도착하고
    1시간(`COLLECTION_CHAIN_GRACE_MS`)이 지나야 "빠짐 확정"이고 그 전에는 "도착 대기"입니다.
  - 연결 불일치: 어떤 기록이 가리키는 앞 기록 지문이 실제 저장된 앞 순번 기록과 다른 곳(그 사이에서 기록이 바뀌었거나 바꿔치기됨).
    보존 기간이 지나 지문 키가 파기된 기록은 "확인 불가"로 따로 셉니다.
  - 번호 중복: 서로 다른 두 기록이 같은 순번을 쓴 곳.
  이 밖에 같은 출처·행위자에서 새 스트림이 시작된 재시작(상태 파일이 지워짐), 순번 없는 hook 기록 수도 보여 줍니다.
- 금고는 5분마다(`COLLECTION_CHAIN_INTERVAL_MS`), 또는 검토자가 `POST /api/collection/chains/check`를 부르면 빠짐 확정·연결 불일치·
  번호 중복을 하나씩 서명된 `gap` 기록(출처 `collection-chain-check`, 행동 `chain.<stream>`)으로 남깁니다. 같은 문제는 한 번만
  남깁니다. 평가 엔진은 이 기록을 그대로 `COLLECTION_GAP`(높음) 경보로 만듭니다. 평가 규칙은 바뀌지 않았습니다.
- 재시작과 순번 없는 기록도 `gap` 기록이 됩니다(보안 점검 2026-10-22). 같은 출처·행위자가 이미 스트림을 가진 채 새 스트림을
  시작하면 `chain.restart.<새 stream>`(상태 파일이 바뀌었거나 지워졌으며, 앞 스트림에서 아직 보내지 않았던 기록은 빈 곳 없이
  사라집니다), 순번을 매기던 출처가 순번 없는 기록을 보내면 기록마다 `chain.unnumbered.<해시>`(잠금을 못 얻었거나 누군가 잠금
  파일을 붙들고 있는 경우. 순번 없는 기록은 지워져도 빈 곳이 남지 않습니다)입니다. hook을 다시 설치했거나 상태 파일을 옮긴
  경우에는 검토자가 그 경보를 사유와 함께 닫습니다.
- 콘솔 그래프 화면의 "수집 연속성" 카드에 같은 내용이 나옵니다.
- 한계: 스트림 끝부분이 보내지기 전에 지워지면 뒤에 오는 기록이 없어 드러나지 않습니다. 상태 파일을 지우면 재시작 경보는
  남지만 그 전에 지워진 기록이 몇 건인지는 알 수 없습니다. PC의 hook 자격 증명을 가진 사람은 앞뒤가 맞는 가짜 기록 사슬을 만들
  수 있으므로, 연결은 전송 중 유실·변경을 보여 줄 뿐 내용이 참이라는 증명이 아닙니다. 보존 기간이 지나 지워진 앞부분은 빠진
  것으로 세지 않습니다(그 삭제는 원장이 기록합니다).

## 한계

- 감시는 에이전트 hook이 보는 도구 호출까지입니다. AI가 만든 스크립트가 나중에 따로 실행되면 그 안의 행동은 보이지 않습니다.
- 규칙은 단어 맞추기입니다. 가드(v2)는 명령을 셸이 읽는 대로(확장자·경로·cd·따옴표·연결) 읽지만, 변수·글롭·인코딩으로 감춘
  명령과 파일로 쓴 뒤 실행하는 스크립트는 가드도 규칙도 놓칠 수 있습니다. 금고의 규칙 평가는 글자 그대로 맞추므로 `cd` 뒤의
  상대 경로 같은 형태는 가드가 막은 기록(`guard:denied`)으로만 남습니다.
- 여러 행동 이상 징후는 위험 규칙에 걸린 단계만 엮습니다. 규칙에 없는 단계(예: 압축)는 보지 않으므로 "읽기 → 압축 → 전송"은
  읽기와 전송으로 엮이고, 규칙에 걸리지 않는 방식의 전송은 놓칩니다. 서로 다른 AI 도구 사이(Claude Code가 읽고 Codex가 보냄)는
  엮지 않습니다.
- hook이 없는 AI 도구(예: Claude 데스크톱 채팅 앱)는 기록하지 않습니다. Codex 데스크톱 앱과 VS Code 확장이 같은
  `hooks.json`을 읽는지는 아직 확인하지 않았습니다.
