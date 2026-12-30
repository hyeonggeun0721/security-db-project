# security_db

**보안 이벤트와 취약점을 부서별로 나눠 배정·조치·확인·종료하는 사내 보안 관제(SOC) 시스템입니다.** 권한과 처리 규칙을 앱이 아니라 PostgreSQL 이 강제합니다.

> - 노트북 한 대(macOS + Docker Desktop)에서 돌고, **외부에 공개한 적이 없습니다.** 웹 화면과 DB 는 모두 127.0.0.1 에만 열려 있습니다.
> - **실제로 수집한 보안 이벤트는 아직 0건입니다.** 이벤트 3,923건은 손으로 적어 넣은 **예시 42건**과 생성 스크립트로 만든 **합성 3,881건**입니다. 화면은 기본으로 수집한 것(실제)만 보여 주고, 예시·합성은 거르기에서 고릅니다.
> - **첫 실제 취약점 데이터는 이 노트북에서 돌리는 이 프로젝트의 Docker 이미지 3개(api·postgres·worker)를 Trivy 로 검사한 결과입니다**(2026-12-29, 높음·긴급만). 고친 버전이 나온 38건이 처리 건이 됐고, 이미지를 고쳐 다시 검사한 뒤 38건 모두 닫았습니다([`docs/CASE_IMAGE_VULNS.md`](docs/CASE_IMAGE_VULNS.md)). 고친 버전이 아직 없는 109건은 '수정본 없음'으로만 보여 줍니다. 그 밖의 실제 점검 결과는 노트북의 시험용 Ubuntu 컨테이너를 KISA 기준으로 한 번 점검한 14건이고, 자산 18개 중 14개와 자산×취약점 79행 중 27행은 예시입니다(2026-12-29 운영 DB 기준).
> - 대학 데이터베이스 강의 기말 프로젝트에서 시작해 운영·보안 기능을 단계별로 늘려 온 학습·포트폴리오용 프로젝트입니다.

## 화면

| 할 일(관리자) | 이벤트 상세 — 확인 대기(어둡게) |
|---|---|
| ![할 일](screenshots/2-5_todo_admin_light.png) | ![이벤트 상세](screenshots/2-5_event_detail_review_dark.png) |
| **처리 현황(매니저)** | **휴대폰 너비(부서 담당자)** |
| ![현황](screenshots/2-5_stats_manager_dark.png) | ![좁은 화면](screenshots/2-5_todo_narrow_light.png) |

스크린숏은 시험 DB 에서 찍었습니다(`screenshots/`, 밝게·어둡게 각각).

## 해결한 문제

| 문제 | 이 프로젝트에서 한 것 |
|---|---|
| 이벤트·취약점이 "누가, 언제까지, 무엇을 했는지" 없이 쌓인다 | 배정 → 조치 시작 → 조치 등록 → 완료 요청 → 확인 → 종료 흐름과 처리 기한을 둡니다. 기한은 등급과 악용 확률(EPSS)로 정하고, 위험 수용에는 만료일을 둡니다 |
| 부서 담당자가 다른 부서 자산을 보거나 고칠 수 있다 | DB 행 수준 보안(RLS)과 SECURITY DEFINER 함수가 세션 사용자의 부서를 확인합니다. 주소의 번호를 바꿔도 404 입니다 |
| 높음·긴급 건을 조치한 사람이 스스로 닫는다 | 이번 회차에 조치하거나 제안한 사람은 종료할 수 없습니다. DB 함수가 확인하고 화면에 이유를 보여 줍니다 |
| 감사 기록을 고치거나 지워도 모른다 | `audit_log` 해시 체인과 매일 검증 잡을 둡니다. 인증 기록은 추가만 되고, 정리 함수도 보존 기간 하한(1년)이 있습니다 |
| 백업이 실제로 복구되는지 모른다 | pgBackRest(암호화)와 WAL 보관, **매주 시점 복구 드릴**(2026-12-28 RTO 2.2초)을 돌립니다 |
| 잡이 멈추거나 로그인 공격이 몰려도 모른다 | 30분 헬스체크 8개 항목, Docker 바깥 감시, 로그인 실패 몰림·관리자 잠김·**관리자 로그인마다**(V066) Discord 로 알립니다 |
| 로그인 서비스 계정 비밀번호가 새면 아무 계정으로나 들어간다 | **DB 가 비밀번호와 2단계 코드를 직접 확인합니다**(V065). DB 에는 비밀번호 계산 결과의 sha256 만 있고, 로그인 계정(`svc_auth`)은 사용자 표를 읽을 수 없습니다. 비밀번호·2단계·복구 코드는 바꾸지 않고 그대로 옮겼습니다 |

## 구조

```mermaid
flowchart LR
    subgraph Mac["맥 한 대 (127.0.0.1 만 열림)"]
        B["브라우저<br/>(HTTPS, 개발용 CA)"]
        W["launchd 바깥 감시<br/>(5분)"]
        subgraph Docker["Docker Compose"]
            API["api — FastAPI<br/>웹 화면 + JSON<br/>uid 10001 · 읽기 전용 · cap_drop ALL"]
            SCH["scheduler — supercronic<br/>잡 16개, 잡마다 다른 DB role"]
            BAK["backup — pgBackRest<br/>네트워크 없음"]
            DASH["dashboard — Streamlit<br/>평소 꺼 둠"]
            subgraph DBC["db — PostgreSQL 15 + pgvector (TLS verify-full, scram)"]
                FN["SECURITY DEFINER 함수<br/>처리 규칙 · 로그인 · 관리"]
                RLS["RLS<br/>세션 사용자의 역할·부서"]
                T[("표: 자산·취약점·이벤트·처리 건<br/>audit_log 해시 체인 · auth_events 추가만")]
            end
        end
    end
    EXT["NVD · EPSS<br/>(바깥 데이터)"]
    DIS["Discord 알림"]

    B -- "세션 쿠키 + CSRF" --> API
    API -- "svc_auth: 로그인 함수만<br/>(DB 가 비밀번호·2단계 확인)" --> FN
    API -- "svc_api: 바꾸는 일은 함수로만" --> FN
    API -- "svc_api: 필요한 열만 SELECT<br/>(세션 토큰이 없으면 0행)" --> RLS
    RLS --> T
    FN -- "세션 사용자·역할·상태·버전 확인" --> T
    SCH -- "잡마다 필요한 표·함수만<br/>(svc_nvd · svc_epss · svc_deadline …)" --> FN
    SCH -. "일부 잡은 표를 직접 읽기·추가" .-> T
    SCH -- "가져오기" --> EXT
    SCH -- "알림" --> DIS
    BAK -- "WAL · 전체/차등 백업(암호화)" --> T
    DASH -- "svc_dashboard: 읽기만(표·뷰 일부)" --> T
    W -. "컨테이너·디스크 확인" .-> Docker
```

**권한 경계는 세 겹입니다.**
1. API 는 CSRF·Origin 을 확인하고, 비밀번호 계산 결과와 2단계 코드를 DB 에 넘깁니다. **맞는지는 DB 함수가 직접 판단합니다**(V065). 시도와 결과를 다른 트랜잭션으로 나눠, 결과를 본 뒤 되돌려 실패 기록을 지우는 길도 막았습니다.
2. API 의 DB 계정(`svc_api`)은 화면에 필요한 표의 **필요한 열만** 읽을 수 있습니다(V046·V050·V054·V055). 그 표에는 모두 RLS 가 걸려 있어, 요청에 유효한 세션 토큰이 없으면 업무 데이터는 0행이고, 있으면 그 사용자의 역할·부서에 맞는 행만 보입니다. 예외는 부서 목록(`departments` 의 이름·설명)으로, RLS 없이 읽힙니다. 표를 직접 바꿀 권한(INSERT·UPDATE·DELETE)은 없고, 바꾸는 일은 DB 함수로만 합니다. 함수가 세션 사용자·역할·상태·버전을 다시 확인합니다.
3. 잡 계정은 하는 일에 필요한 표·열·함수에만 권한이 있습니다. 정리·기한·로그인 감시 계정처럼 함수만 실행할 수 있는 계정도 있습니다.

API 에 버그가 있어도 DB 가 막도록 하려는 구조입니다.

## 핵심 설계 결정과 이유

| 결정 | 이유 |
|---|---|
| **권한·처리 규칙을 DB 함수와 RLS 에 둔다** | 화면·JSON·잡 어느 길로 와도 같은 규칙이 적용됩니다. API 의 DB 계정은 슈퍼유저·표 소유자·RLS 우회가 아니고, 읽기는 열 단위 권한 + RLS, 쓰기는 함수로만 합니다 |
| **상태 전이마다 버전 번호를 받는다** | 두 사람이 같은 건을 동시에 바꾸면 한 명만 성공하고 나머지는 409 입니다. 같은 버전으로 8번 동시에 종료해도 종료 이력은 1건입니다(보안 점검에서 확인) |
| **잡마다 다른 최소 권한 DB role** | 한 잡의 비밀번호가 새도 그 잡이 할 수 있는 일만 됩니다. 2-6 점검에서 정리 role 이 기록을 바로 지울 수 있던 구멍을 찾아 막았습니다(V060) |
| **화면은 서버 렌더링, JavaScript 없음** | CSP 로 스크립트를 전부 막을 수 있어 XSS 를 줄입니다. 할 수 있는 동작만 버튼으로 보이고, 막힌 동작은 이유를 글로 보여 줍니다 |
| **관리 동작은 현재 비밀번호를 다시 확인** | 화면을 잠깐 빌린 사람이 사용자를 만들거나 권한을 바꾸지 못하게 합니다. 확인은 DB 가 기록하고 5분 안에 1번만 쓸 수 있습니다 |
| **마이그레이션은 앞으로만**(V001~V066), CI 가 빈 DB 에 전부 다시 적용 | 운영 DB 와 저장소의 스키마가 어긋나지 않게 합니다. 적용한 파일은 고치지 않고, 바꿀 것은 새 번호로 만듭니다 |
| **운영 적용 전에 db-test 시험 → 백업 → 운영 덤프로 예행연습** | 운영 데이터에서 뷰·주요 표의 해시가 적용 전후로 같은지 확인한 뒤에 적용합니다 |
| **데이터 출처를 칸으로 구분 — 수집(실제)·예시·합성**(V061) | 출처 칸은 비워 둘 수 없고 넣은 뒤 바꿀 수 없으며, 넣는 계정은 자기 출처로만 넣습니다(합성 생성 계정은 합성으로만). 처리 기한은 수집한 이벤트에만 붙습니다. 화면·JSON 은 기본으로 실제만 세고, 나에게 배정된 건과 내가 종료할 확인 대기는 종류와 관계없이 '예시'·'합성' 표시를 붙여 보여 줍니다. 3-1 부터 합성 생성은 멈췄습니다 |
| **이미지 취약점은 맥에서 매주 Trivy 로 검사해 가져온다**(V063) | Trivy 는 digest 로 고정하고 cosign 서명을 확인한 이미지만 씁니다. 컨테이너에 Docker 소켓을 주지 않고, 취약점 DB 받기(인터넷)와 검사(네트워크 없음)를 나눕니다. 가져오기는 전용 계정이 함수 하나로만 하고, 전부 들어가거나 전혀 안 들어갑니다. 고친 버전이 있는 것만 처리 건과 기한을 만들고, 사라진 항목은 자동으로 닫지 않습니다 |

## 실행 방법

필요한 것: Docker Desktop(compose v2), Python 3.11, `psql`·`pg_dump` 15.

```bash
python3.11 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt -c requirements.lock
bash scripts/gen_dev_certs.sh && bash scripts/gen_api_keys.sh   # 개발용 TLS·API 키(커밋 안 됨)
cp .env.example .env                                             # 비밀번호는 난수로
docker compose build && docker compose up -d db
C="PGHOST=localhost PGPORT=5434 PGUSER=postgres PGSSLMODE=verify-full PGSSLROOTCERT=deploy/certs/ca.crt"
env $C python scripts/migrate.py up                              # V001~최신
# role 비밀번호·pgpass·첫 관리자: sql/RUN_ORDER.md 「컨테이너 DB」「API 서버」
docker compose up -d backup scheduler api                        # https://localhost:8443
```

자세한 순서(role 비밀번호, 백업 초기화, 첫 관리자, 대시보드 켜기)는 [`sql/RUN_ORDER.md`](sql/RUN_ORDER.md) 에 있습니다. 5분 시연 순서는 [`docs/DEMO.md`](docs/DEMO.md) 입니다.

## 시험과 보안 점검

- **자동 시험** 804개(`bash scripts/run_tests.sh`). 시험 전용 일회용 DB 컨테이너에서만 돌고, 운영 클러스터를 가리키면 멈춥니다. 내용은 아래와 같습니다.
  - 시험 스크립트는 두 개입니다. 맥은 `scripts/run_tests.sh`(운영과 같은 PG 15.20 이미지로 띄운 일회용 db-test 컨테이너, 전체), Claude Code 클라우드 세션은 `scripts/cloud_test.sh`(Docker 없이 PG 16 일회용 클러스터, 브라우저 시험 2파일과 Docker 가 필요한 잠금 시험 3개를 뺀 빠른 확인)입니다. 최종 판정은 CI 입니다.
  - 역할 4종 × 동작 10개 × 상태 5개 표
  - 다른 부서 접근(IDOR), CSRF·Host·크기 제한, SQL·HTML 주입
  - 세션·잠금·2단계 우회, 동시 요청
  - 실제 브라우저(Chromium) 시험
- **CI**(GitHub Actions, push 마다): 이미지 빌드 → pip-audit → 빈 DB 에 전체 마이그레이션 → drift 0 → API 컨테이너 스모크 → 전체 시험.
- **보안 점검(2-6)**
  - 방법: 일회용 환경 직접 공격 시험 20가지, OWASP ZAP, Trivy, bandit, gitleaks, KISA 웹 21개 항목·OWASP Top 10 대조.
  - 찾은 문제 8건(중간 위험 3건 포함)을 고쳤습니다. 느린 연결로 전체가 503 이 되던 것, 로그인 대량 시도가 다른 사용자를 막던 것, 정리 role 이 기록을 지울 수 있던 것 등입니다.
  - 남은 위험과 이유는 [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md) 에 적었습니다.

## 한계

- **노트북 한 대, 외부 공개 없음.** 이중화·장애 조치가 없습니다. 밖에 공개하려면 앞단 프록시(주소별 요청 제한·HSTS), 정식 인증서, 별도 서버가 필요합니다.
- **실제로 수집한 이벤트가 없습니다.** 이벤트는 손으로 쓴 예시와 합성뿐이고, 실습용 Linux VM 의 로그인 로그 수집기는 코드와 시험까지만 만들었고 운영에서는 아직 돌리지 않았습니다(3-4, 그다음 edr-agent). 실제 데이터는 이 프로젝트 자신의 이미지 3개에 대한 Trivy 결과와 KISA 점검 1회뿐입니다.
- **고친 버전이 없는 이미지 취약점 109건이 남아 있습니다.** 모두 Debian 12 패키지이고, 고친 버전이 나오면 매주 검사에서 처리 건이 됩니다. 고친 버전이 있던 38건은 이미지를 고쳐 닫았습니다([`docs/CASE_IMAGE_VULNS.md`](docs/CASE_IMAGE_VULNS.md)). 구체적인 목록은 공개 저장소에 올리지 않습니다.
- **예시 취약점 12건은 번호를 `EXAMPLE-01`~`12` 로 바꿨습니다**(V062). 처음에는 설명·점수를 지어내고 번호만 관계없는 실제 CVE 를 썼기 때문입니다. 처리 기록은 그대로 두었습니다. 46·47번은 실제 CVE 를 예시 자산에 붙여 둔 것입니다. 자산×취약점은 실제 점검 결과(`scan_run_id` 있음)가 아니면 화면에 '예시'로 표시합니다.
- **API 컨테이너 전체가 뚫리면 막지 못합니다.** 그때 로그인하는 사람의 비밀번호를 볼 수 있고 2단계 비밀키도 풀 수 있습니다. 로그인 계정(`svc_auth`) 비밀번호만 샌 경우는 3-3(V065, 2026-12-30 운영 적용)부터 막힙니다. 다만 일부러 틀려 계정을 잠그는 것(서비스 방해)은 막지 못합니다. 적용 전 백업에는 옛 형식 비밀번호 해시가 남아 있습니다([`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md)).
- 역할은 4개(관리자·분석가·매니저·부서 담당자)입니다. 여러 사람이 실제 업무에 써 본 적은 없고, 역할별 시험 계정으로 써 보며 확인했습니다.

## 문서

| 문서 | 내용 |
|---|---|
| [`docs/DEMO.md`](docs/DEMO.md) | 5분 시연 순서와 예상 질문 |
| [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md) | 보안 점검 결과 요약 |
| [`docs/CASE_IMAGE_VULNS.md`](docs/CASE_IMAGE_VULNS.md) | 사례: 이미지 취약점 38건을 찾아 고치고 닫기까지 |
| [`sql/RUN_ORDER.md`](sql/RUN_ORDER.md) | 마이그레이션 순서, 운영 절차(백업·복구·키 교체·잡) |
| [`reports/PROJECT_LOG.md`](reports/PROJECT_LOG.md) | 단계별 작업 기록과 현재 상태 |
| [`reports/prompts/`](reports/prompts/) | 단계별 작업 지시서 |

## 만든 방법

이 프로젝트는 AI 도구(Claude, Claude Code)와 함께 만들었습니다. 저는 무엇을 만들지 정하고, 단계마다 제시된 선택지에서 설계와 운영 규칙(처리 상태, 종료 확인, 처리 기한, 계정 잠금 등)을 결정했으며, 운영 적용을 승인하고 직접 써 보며 문제를 찾았습니다. 단계별 지시서, 코드, 시험, 문서 초안은 AI가 작성했고, 자동 시험과 CI, 보안 점검으로 검증했습니다. 결정과 작업 과정은 reports/prompts/와 reports/PROJECT_LOG.md에 있습니다.
