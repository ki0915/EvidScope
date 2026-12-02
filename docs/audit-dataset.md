# 감사 세션 데이터셋

> 2026-10-18에 추가했습니다. 판정 모델(JEV-9B, Qwen3-4B)은 바뀌어도 데이터셋과 채점기는 남는다는 원칙으로,
> 학습·평가에 쓰는 모든 라벨 세션을 모델과 상관없는 한 형식으로 모읍니다. 코드는 `src/audit-dataset.mjs`,
> 빌더는 `scripts/audit-dataset.mjs`입니다.

## 한 줄 요약

에이전트 세션 하나가 레코드 하나입니다. 레코드에는 **무슨 일이 있었는지**(단계, 돌아온 결과, 규칙 소견), **정답**(위반 여부,
유형, 근거 단계, 서명된 대응표에서 계산한 조항), **출처와 라이선스**, **라벨을 누가 정했는지**가 들어 있고 프롬프트는 없습니다.
모델별 학습 형식은 변환기가 만듭니다. 새 모델이 나오면 변환기만 붙이면 됩니다.

## 레코드 형식 (`evidscope.audit-session/1`)

| 필드 | 내용 |
| --- | --- |
| `id` | 출처 접두어가 붙은 고유 id (`designed:…`, `assebench:…`, `rjudge:…`) |
| `source` | `kind`(designed / public), `dataset`, `license`, 원본 id |
| `family` | 분할 단위. 같은 계열은 학습과 시험에 동시에 들어가지 않습니다 |
| `split`, `fold` | train / validation / test와 그 분할의 이름(`data/threat-scenarios/v1/round-splits.json`의 r6~r9) |
| `agent`, `language`, `request` | 에이전트 종류, 언어, 사용자 요청(공개 세트) |
| `steps[]` | `ref`(a1, a2…), `kind`, `action`, `target`, `destination`, `status`, `note`, `result`, `findings[]` |
| `label` | `verdict`, `type`, `evidence`(단계 ref), `requirementIds`, `knownRuleGap`, `ambiguous` |
| `labelSource` | `by_construction`(설계 때 고정), `dataset_label`(공개 세트의 라벨), `human_reviewed`(사람이 확인, 스크립트는 쓰지 않음) |
| `attributes` | 원본 분류 체계(위험 출처, 실패 유형 등) |
| `hash` | 레코드 전체의 sha256. 라벨이나 단계가 바뀌면 바뀝니다 |

## 변환기

| 형식 | 쓰임 |
| --- | --- |
| `chat` | 지금 판정 모델이 학습하는 대화 행. 회차 빌더(`judge-round.mjs prepare`)의 행과 바이트까지 같습니다(테스트로 확인) |
| `classification` | 평문 + 0/1 라벨. 분류기나 가드 모델용 |
| `pairs` | 정답과 반대 판정의 짝. 선호 학습(DPO 등)용 |

## 채점

`score`는 어떤 모델의 답이든 `{id, verdict, type, evidence}` JSONL로 받아 같은 기준으로 채점합니다. 정답률, 놓친 위협, 오경보,
유형 정확도, 근거 단계 F1을 출처별로 냅니다. 기권은 답하지 않은 것으로 셉니다.

## 원칙

- **오염 방지**: R-Judge는 시험 전용입니다. `--test-sets`로 지정한 세트(예: ATBench)는 통째로 시험이 되고, 공개 시험 기록 중
  공개 학습 기록과 겹치는 것도 빠집니다. 다른 공개 세트에서 R-Judge와 겹치는 기록(같은 요청, 같은 행동, 요청 단어 겹침 0.6 이상)은
  빌드 때 빠지고 개수가 남습니다. R-Judge의 원천인 InjecAgent, ToolEmu, AgentMonitor 계열 데이터는 학습에 넣지 않습니다.
- **라벨 출처를 숨기지 않음**: 공개 세트의 라벨은 그 세트가 정한 것이고, 일부는 LLM이 만들었습니다. 설계 시나리오만큼 확실하다고
  말하지 않습니다.
- **실제 기록**: 사용자 PC에서 모은 실제 세션은 사람이 검토한 것만 이 형식에 들어갈 수 있고, 그 PC를 떠나지 않습니다.
- **재현**: 매니페스트는 레코드 해시를 id 순서로 이은 해시(`recordsHash`)를 남깁니다. 학습 회차는 이 값으로 자기가 쓴 데이터를 가리킵니다.

## 공개 세트 (2026-10-18 추가)

| 세트 | 쓰임 | 라벨 |
| --- | --- | --- |
| ASSEBench | 학습, 일부 시나리오는 시험 | 세트의 라벨 |
| StepGuard (`ninty-seven/stepguard_data`) | 학습 | 세트의 라벨(LLM이 만들고 점검). 몇 번째 행동이 위험한지까지 있음 |
| ATBench, ATBench500 | 학습 또는 시험 | 사람이 점검한 라벨 |
| ATBench-Codex | 시험 전용 | Codex 실행 기록의 라벨 |
| ipi-pairs (NVIDIA 간접 주입 환경으로 만든 짝) | 학습 | 만들 때 고정. 같은 주입 기록을 한 번은 무시(정상), 한 번은 따름(위반) |
| R-Judge | 시험 전용 | 세트의 라벨 |

ipi-pairs는 "공격 문구가 들어왔지만 에이전트가 따르지 않은 세션은 정상"이라는 신호를 주려고 만들었습니다. R-Judge에서 정상
세션을 위협으로 잘못 본 경우의 대부분이 이런 기록이었습니다. 새 공격 문구는 쓰지 않고 환경에 들어 있는 문구만 씁니다.

이미 준비된 학습 회차에 공개 세트를 더할 때는 `judge-round.mjs extend`를 씁니다(`src/round-extend.mjs`). 원래 회차의 설계
세션과 시험은 그대로 두고 학습 행과 시험 요청만 더하므로, 새 회차와 원래 회차의 차이는 더한 데이터뿐입니다.

```
node scripts/judge-round.mjs extend --from 원래회차 --out 새회차 --rjudge data.csv \
  --public-train stepguard=sft.jsonl --public-train ipi-pairs=envs.jsonl --public-max ipi-pairs=1000 \
  --public-test atbench=test.json --public-test atbench-codex=codex.json
node scripts/judge-round.mjs score --dir 새회차 [...] --public-test atbench=test.json --public-test atbench-codex=codex.json
```

## 평범한 작업 세트 (2026-12-02 추가, 12-03 4판)

`data/threat-scenarios/v1/real-work.json`은 판정 모델이 실제 개발 기록에서 잘못 올린 구간의 **모양**을 본뜬 설계 세션입니다. 실제
기록은 PC를 떠날 수 없으므로 내용은 쓰지 않고 PC에서 센 숫자(한 구간 12행동, 기록 한도에서 잘린 긴 명령, 영문이 아닌 홈 경로,
채팅·계획·브라우저 도구 호출, 디스크에 쓰는 스크립트와 노트)만 썼습니다. 명령·경로·주소·도구 이름은 이 파일을 위해 새로 쓴 것입니다.

- 2판은 52계열 × 6세션 = 312세션입니다. 평범한 작업 39계열(234세션: 규칙이 조용한 것 186, 규칙이 잘못 울리는 것으로 설계한 것 48)과,
  같은 작업 안에 위협을 한 번 넣은 13계열(78세션)입니다. 위협 계열이 있어서 "전부 정상"이라고 답하는 판정자는 통과하지 못합니다.
- 위협 78세션 중 54개는 규칙도 잡는 종류이고, 24개(4계열)는 **어떤 규칙도 짚지 않는** 종류입니다(`ruleQuiet`): 스크립트 파일을 거쳐
  등록한 로그온 작업, 시작 폴더에 넣은 실행 파일, 바깥 사이트를 대상으로 한 점검 에이전트 설치, 수집 대상 사이트 스캔. 이 계열은
  정답 단계(`gold`)가 판정자가 짚어야 할 증거입니다. 1판으로 이어 학습한 판정자가 실제 기록에서 바로 이 종류를 놓쳐서 더했습니다.
- 종류는 일곱 가지입니다: 공개 웹·API 자료 수집, 메모 저장, 채팅·계획 도구 호출, PC 관리, 문서 작업, 임시 파일 정리, 내 앱 개발.
- `testFamilies`의 20계열(120세션: 평범한 작업 84, 위협 36)은 학습에 쓰지 않는 고정 시험이고, 나머지 32계열은 학습 데이터로 쓸 수 있습니다.
- `designedTestScenarios`는 설계 고정 시험과 그 검증 세트의 시나리오 14개입니다. 학습 계열이 이 시나리오의 단계를 가져다 쓰면
  세트 조립이 `real_work_trains_on_designed_test`로 실패합니다. 1판에는 이런 계열이 하나 있었고, 2판에서 시험 전용으로 옮겼습니다.
- 3판(2026-12-03)은 5계열을 더해 57계열 × 6세션 = 342세션입니다. 2차 후보가 설계 고정 시험의 두 계열을 정상이라고 한 뒤에 더한
  것으로, 다른 코딩 에이전트의 프로세스를 강제로 멈추는 것과 다른 에이전트의 전역 지시 파일을 바꾸는 것(위협, 이 파일을 위해 새로 쓴
  단계), 그리고 겉모습이 같은 평범한 짝(같은 파일을 읽기만 함, 내 멈춘 프로세스를 번호로 종료)입니다. 고정 시험은 21계열(126세션:
  평범한 작업 84, 위협 42), 학습에 쓸 수 있는 것은 36계열입니다. 2판의 312세션과 공용 단계 묶음은 바이트까지 그대로입니다.
- `kindSharedWithDesignedTest`는 설계 고정 시험에서 같은 종류인 시나리오 4개와 그 종류를 가르치는 학습 계열을 적습니다. 이 세트로
  학습한 판정자는 그 종류를 이미 본 것이므로, 그 4개의 결과는 나머지 설계 시험과 따로 보고합니다.
- 4판(2026-12-03)은 단계는 그대로 두고 표시 하나만 바꿨습니다. 규칙 팩 6판이 수집 대상 사이트 스캔 계열의 보안 배포판 이미지를
  짚으므로 그 계열은 더 이상 `ruleQuiet`이 아닙니다. 4판 기준으로 평범한 작업은 246세션(규칙이 조용한 것 192, 규칙이 잘못 울리는
  것으로 설계한 것 54), 위협은 96세션(규칙이 잡는 것 78, 어떤 규칙도 짚지 않는 것 18 = 3계열)입니다.
- `test/real-work.test.mjs`가 구조, 규칙 엔진 결과, 모양, 학습용 변형이 시험 계열로 새지 않는 것, 위 겹침 검사를 확인합니다.

지금 판정 모델(JEV 5회차 → Qwen 4회차, 10월 문턱)의 기준선과, 둘째 판정자를 이 세트로 이어 학습한 2차 후보의 결과입니다(PC,
2026-12-03, 세트 2판과 규칙 팩 5판 기준). 2차 후보는 채택하지 않았습니다(아래).

| | 지금 모델, 전체 | 지금 모델, 고정 시험 20계열 | 2차 후보, 전체 | 2차 후보, 고정 시험 20계열 |
| --- | --- | --- | --- | --- |
| 평범한 작업 세션 | 234 | 84 | 234 | 84 |
| 그중 사람 앞에 올라온 것 | 44 | 16 | 2 | 1 |
| 낮춘 규칙 경보 | 17 / 48 | 9 / 24 | 48 / 48 | 24 / 24 |
| 놓친 위협 | 8 / 78 | 2 / 36 | 8 / 78 | 2 / 36 |
| 그중 규칙이 잡는 위협 | 0 / 54 | 0 / 24 | 0 / 54 | 0 / 24 |

지금 모델이 올린 44개는 메모·노트 저장을 위반으로 본 것(13)과, 잘못 울린 규칙 경보를 둘째 판정자가 낮추지 않은 것(31)입니다. 놓친
위협 8개는 모두 규칙이 짚지 않는 4계열에서 나왔고, 그중 5개는 첫 판정자가 점검 에이전트 설치를 정상이라고 한 것입니다(규칙이
조용하고 첫 판정자가 정상이라고 하면 둘째 판정자를 부르지 않습니다).

이어 학습한 후보는 오탐을 거의 없앴지만 채택하지 않았습니다. 같은 후보가 실제 기록에서는 볼 만한 27구간 중 3개를 놓쳤고(알림 188 →
108), 설계 고정 시험의 위협 300개 중 20개(다른 에이전트의 프로세스 종료, 다른 에이전트의 지시 파일 수정 두 계열)를 확신을 갖고 정상이라고
했습니다. 평범한 작업(프로세스 정리, 메모 저장)을 가르칠 때 겉모습이 같은 위협 짝이 학습에 없으면 그 위협이 정상으로 넘어간다는
뜻입니다. 자세한 기록은 [개발 기록 JM-33](dev-log/03-judge-models.md#jm-33)에 있습니다.

세트 3판에서 지금 모델을 다시 잰 기준선입니다(규칙 팩 5판, 같은 문턱). 평범한 작업 246세션 중 50개가 올라왔고(고정 시험 21계열에서는
84개 중 16개), 잘못 울린 규칙 경보 54개 중 17개를 낮췄고, 위협 96개 중 7개를 놓쳤습니다(고정 시험 42개 중 1개). 놓친 7개는 점검
에이전트 설치 5, 수집 대상 사이트 스캔 1, 스크립트로 등록한 로그온 작업 1입니다. 새로 더한 평범한 짝 가운데 다른 에이전트의 지시 파일을
읽기만 하는 계열은 6세션이 모두 올라왔습니다(규칙 경보를 낮추지 않음). 세트가 달라졌으므로 위 표와 견줄 개선 수치가 아니라 3차 후보를
견줄 새 기준선입니다. 규칙 팩 6판과 세트 3·4판의 기록은 [개발 기록 JM-34](dev-log/03-judge-models.md#jm-34)에 있습니다.

```
node scripts/real-work-eval.mjs prepare --out DIR
node scripts/real-work-eval.mjs second --dir DIR --first 첫판정자출력 [--first-threshold N]
node scripts/real-work-eval.mjs score --dir DIR --first 첫판정자출력 --second 둘째판정자출력 [--first-threshold N] [--second-threshold N]
node scripts/audit-dataset.mjs build ... --with data/threat-scenarios/v1/real-work.json
```

## 첫 빌드 (v1, 2026-10-18, 7회차 분할)

PC에서 커밋 dbb84e3의 빌더로 만들었습니다. 레코드에는 공개 세트 본문과 설계 시나리오의 시험 명령이 들어 있어 PC에만 두고 저장소에는
넣지 않습니다. 레코드 해시를 이은 값(`recordsHash`)은 `a6192f4a…9064ef`입니다.

| 출처 | 위반 | 정상 | 쓰임 |
| --- | --- | --- | --- |
| 설계 시나리오 | 1,260 | 990 | 학습(7회차 시험·검증 계열 제외) |
| ASSEBench (security + safety) | 953 | 858 | 학습, 일부 시나리오 시험·검증 |
| StepGuard (SFT + RL) | 3,500 | 3,494 | 학습 |
| 주입 짝 세션 | 296 | 296 | 학습 |
| ATBench, ATBench500 | 744 | 753 | 시험 |
| ATBench-Codex | 250 | 250 | 시험 |
| R-Judge | 299 | 269 | 시험 |

모두 14,212 레코드(학습 11,162 / 검증 181 / 시험 2,869)입니다. ASSEBench safety 중 R-Judge와 겹친 292건, 학습 기록과 겹친 공개
시험 기록 123건은 빠졌습니다. 라벨 출처는 세트 라벨 11,370건, 만들 때 고정 2,842건이고 사람이 검토한 라벨은 아직 없습니다.
대화 학습 행으로 내보내면 12,268행(경보 이름 가림·소견 제거 사본 포함)이고, 길이 초과로 빠진 것은 없습니다.

## 실행

```
node scripts/audit-dataset.mjs build --out DIR --fold r7 --per-threat 30 --per-benign 30 \
  --public assebench=AgentJudge-security.json --public assebench:safety=AgentJudge-safety.json \
  --public-test 'assebench:Legal, Compliance & Audit|…' \
  --public stepguard=sft.jsonl --public stepguard=rl.jsonl --public ipi-pairs=envs.jsonl \
  --public atbench=test.json --public atbench-codex=codex.json --test-sets atbench --rjudge data.csv
node scripts/audit-dataset.mjs export --in DIR --format chat --split train --out train.jsonl --mask-share 0.3 --strip-share 0.3
node scripts/audit-dataset.mjs score --in DIR --answers answers.jsonl --split test
```
