# security_db

보안 이벤트·취약점 관리 시스템 — **PostgreSQL 15 + pgvector** 기반 SOC(보안 관제) 플랫폼.
자산/취약점/보안이벤트/대응 이력을 한 스키마에 담고, RBAC·행 수준 보안(RLS)·감사 로그
해시체인으로 보호하며, NVD/EPSS/KISA 데이터를 연동해 위험도를 스코어링하고, 벡터 임베딩으로
"이 사건, 예전에 본 패턴과 비슷한가?" 를 자동 매칭한다. Streamlit SOC 대시보드로 조회한다.

> 대학 데이터베이스 강의 기말 프로젝트를 "현직자가 인수인계 받아 바로 운영할 수 있는" 수준으로
> 끌어올린 결과물. 학습·포트폴리오 목적.

---

## 아키텍처 개요

스키마는 아래 계층으로 쌓여 있다. 각 계층은 번호가 매겨진 마이그레이션(`sql/V###__*.sql`)으로
적용되며, **적용 순서와 계층 간 의존 관계는 [`sql/RUN_ORDER.md`](sql/RUN_ORDER.md) 가 정본이다.**

| 계층 | 내용 | 대표 마이그레이션 |
|---|---|---|
| 핵심 스키마 | `assets` / `vulnerabilities` / `security_events` / `responses` / `staff` / `threat_reports` | V001 |
| 벡터검색 | `pgvector` 확장 + `threat_reports.embedding`(HNSW) | V002 |
| RBAC / RLS / 감사 | 역할 6종, 부서 스코프 RLS, `audit_log` 해시체인(`fn_verify_audit_chain()`) | V003·V004·V006·V023 |
| 데이터 품질 | 타입 강화, CVSS↔severity 정합성, FK 참조동작, CHECK 제약, 시간 무결성 트리거 | V012·V013·V018·V020·V028 |
| 외부 연동 | NVD REST API, EPSS 악용확률(`priority = cvss × epss`), KISA 설정취약점 스캐너 | V017·V030·V031 |
| 실시간 알림 | `alert_log` dedup + 폴링 기반 다채널 알림(macOS/Slack/이메일) | V032 |
| 운영 헬스체크 | `healthcheck.py` 30분 주기 — 백업·잡·`vector`·신선도·해시체인 7개 점검, 실패 하루 1회·복구 1회 알림 | V038 |
| 유사 사례 매칭 | `security_events.embedding` + `event_threat_matches`(THREAT_REPORT / PAST_EVENT) | V033·V035 |
| SOC 대시보드 | Streamlit — 요약 카드, 자산 위험도, ATT&CK 분포, EPSS 우선순위, 유사 사례 매칭 | `scripts/soc_dashboard.py` |
| 사용자·로그인 | 앱 사용자 4역할, 세션(30분/8시간)·잠금·2단계(TOTP)를 DB 가 강제, `svc_api` 는 RLS 로 사용자 기준 조회 | V045~V053 |
| API 서버 | FastAPI — 로그인·2단계·사용자 관리·자산/이벤트/취약점 조회, `https://localhost:8443`(127.0.0.1 만). 첫 관리자: `scripts/api_admin.py` | `api/` · RUN_ORDER 「API 서버」 |
| 처리 흐름·기한 | 이벤트·취약점 배정 → 조치 → 확인 → 종료, 처리 기한·위험 수용 만료, 처리 현황 | V054~V056 |
| 웹 화면 | 할 일·이벤트·취약점·현황·사용자 관리·내 정보(서버 렌더링, JS 없음), 관리 동작은 현재 비밀번호 재확인 | V057 · RUN_ORDER 「웹 화면」 |

작업 히스토리(무엇을 왜 바꿨는지)는 [`reports/PROJECT_LOG.md`](reports/PROJECT_LOG.md) 에 라운드별로 남아 있다.

### ERD (핵심 스키마)

![ERD — 보안 이벤트 및 취약점 관리 시스템](erd.png)

V001 의 핵심 6개 테이블과 관계다: `assets`(자산) · `vulnerabilities`(취약점) ·
`asset_vulnerabilities`(자산–취약점 N:M 매핑, `detected_date`/`status` 포함) ·
`security_events`(자산에서 발생, `vuln_id` 로 원인 취약점을 선택적으로 연결) ·
`responses`(이벤트 대응 조치, `staff` 담당자 연결) · `staff`(담당자).

고도화 단계에서 추가된 마스터 테이블(`departments` — V019, `event_types` — V027)과
감사·매칭·외부연동 테이블(`audit_log`, `threat_reports`, `event_threat_matches`,
`nvd_cve_details`, `scan_runs`, `alert_log` 등)은 지면상 이 그림에서 생략했다 —
현재 전체 구조는 [`sql/schema_dump.sql`](sql/schema_dump.sql) 을 참고한다.

---

## 사전 요구사항

- **Docker Desktop**(compose v2). 운영 DB·잡·백업·대시보드가 모두 컨테이너로 돈다(1-5B, 2026-12-25 전환).
  DB 이미지는 자체 빌드 `security-db/postgres:15.20-pgvector0.8.0-pgbackrest2.60.2`(공식 postgres 15.20 digest 고정 + pgvector 0.8.0 + pgBackRest 2.60.2).
- **Python 3.11** — 호스트 쪽 도구(`migrate.py`, 비밀번호 설정, 테스트 실행)는 프로젝트 전용 `.venv` 에서만 쓴다(로컬은 Homebrew `python@3.11`, pin).
  정확한 버전은 `requirements.lock` 으로 고정하고 워커 이미지·CI 도 같은 lock 으로 설치한다.
- 호스트에 `psql`·`pg_dump` 15 가 `PATH` 에 있어야 한다(`scripts/migrate.py` 가 psql 래퍼다). 이 맥은 Homebrew `postgresql@15`.
  Homebrew 서버(5432)는 다른 DB 때문에 계속 돌지만, 이 프로젝트의 `security_db` 는 **읽기 전용으로 잠긴 전환 전 사본**이다.

---

## 5분 퀵스타트 (`docker compose`)

> 포트: 운영 DB **127.0.0.1:5434**(scram + TLS verify-full). 셸에 `PGPORT`/`PGHOST` 를 전역 export 하지 말고 명령마다 앞에 붙인다.
> 설정 없이 스크립트를 돌리면 libpq 기본값으로 5432(Homebrew, 읽기 전용)에 붙는다 — [`sql/RUN_ORDER.md`](sql/RUN_ORDER.md) 맨 앞.

```bash
# 0) 호스트 도구용 가상환경 (이후 명령은 venv 활성화 상태 기준)
python3.11 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt -c requirements.lock

# 1) 비밀값 준비 — 전부 커밋 안 됨(.gitignore), 화면에 띄우지 않는다
bash scripts/gen_dev_certs.sh                    # deploy/certs/ (개발용 자체 서명 TLS)
cp .env.example .env                              # POSTGRES_PASSWORD 를 난수로 채움, PG_CONTAINER_PORT=5434

# 2) DB 기동 + 스키마 (V001~최신)
docker compose build
docker compose up -d db && docker compose ps      # (healthy), 127.0.0.1:5434->5432
C="PGHOST=localhost PGPORT=5434 PGUSER=postgres PGSSLMODE=verify-full PGSSLROOTCERT=deploy/certs/ca.crt"
env $C python scripts/migrate.py up && env $C python scripts/migrate.py status   # "미적용 0 · drift 0"

# 3) role 비밀번호 — 마이그레이션의 공개 예시값을 반드시 교체 (사람용 6개 + 서비스 role)
env $C python scripts/bootstrap_role_passwords.py --save-to-file secrets/roles_$(date +%Y%m%d).txt --no-print
env $C python scripts/bootstrap_role_passwords.py --database security_db --service-roles \
    --pgpass-file secrets/pgpass --pgpass-host localhost --pgpass-port 5434 --no-print
python scripts/bootstrap_role_passwords.py --derive-pgpass localhost:5434 db:5432 \
    --pgpass-file secrets/pgpass --derive-out secrets/pgpass_container            # 컨테이너용 주소
#    대시보드 전용 한 줄 pgpass(secrets/pgpass_dashboard), pgBackRest 암호 키(secrets/pgbackrest_cipher)는
#    RUN_ORDER 「대시보드 컨테이너」·「백업과 시점 복구」 참고

# 4) 잡·백업·대시보드
docker compose up -d backup scheduler api        # 대시보드는 평소 꺼 둠(2-6) — 켜기: docker compose --profile dashboard up -d dashboard
docker compose exec -u postgres backup pgbackrest --stanza=security_db stanza-create   # 처음 한 번
docker compose exec -u postgres backup /deploy/scripts/run_job.sh pgbackrest_full
docker compose exec -u app scheduler /app/scripts/run_job.sh healthcheck              # 8개 점검 OK 확인

# 5) SOC 대시보드 로그인 비밀번호 (해시만 secrets/ 에 저장, 셸 기록에 안 남음)
python scripts/set_dashboard_password.py
echo 'DASHBOARD_AUTH_HASH_SECRET_FILE=./secrets/dashboard_auth_hash' >> .env
docker compose --profile dashboard up -d --force-recreate dashboard   # http://127.0.0.1:8501 (8시간 뒤 스스로 멈춤)
```

환경변수 전체 목록과 용도는 [`.env.example`](.env.example) 참고.

---

## 웹 화면 (2-5)

`https://localhost:8443` 에서 로그인하면 **할 일** 화면이 먼저 나온다. 역할마다 보이는 것이 다르다:
관리자·분석가는 내 담당·종료할 확인 대기·기한 초과·담당자 없음, 매니저는 요약(조회만), 부서 담당자는 자기 부서 건.

| 할 일(관리자, 밝게) | 이벤트 상세(어둡게) |
|---|---|
| ![할 일](screenshots/2-5_todo_admin_light.png) | ![이벤트 상세](screenshots/2-5_event_detail_review_dark.png) |
| **처리 현황(매니저, 어둡게)** | **휴대폰 너비(부서 담당자)** |
| ![현황](screenshots/2-5_stats_manager_dark.png) | ![좁은 화면](screenshots/2-5_todo_narrow_light.png) |

간단한 사용법
1. 관리자: **사용자 관리 → 새 사용자** — 임시 비밀번호와 **내 현재 비밀번호**를 넣어 만든다. 받은 사람은 첫 로그인 때 비밀번호를 바꾼다(관리자·분석가는 2단계 등록도).
2. 분석가: 할 일의 **담당자 없음**에서 건을 열어 **배정**(또는 스스로 맡기).
3. 담당자: **조치 시작 → 조치 등록 → 완료 요청**.
4. 다른 관리자·분석가: **확인 대기**에서 열어 **종료 → 확인 화면 → 확정**. 높음·긴급 건은 이번 회차에 조치·제안한 사람이 종료할 수 없다(화면에 이유가 나온다).
5. 취약점 위험 수용: 분석가가 **종료 제안(위험 수용)**, 관리자가 **끝나는 날(내일 ~ 90일)**을 정해 종료. 그날이 지나면 자동으로 다시 열린다.

화면 구조·재확인 규칙은 [`sql/RUN_ORDER.md`](sql/RUN_ORDER.md) 「웹 화면 (2-5B)」. 스크린숏은 시험 데이터로만 찍었다(`screenshots/2-5_*.png`, 밝게·어둡게).

## 주요 스크립트 / 자동화

상시 도는 것은 compose 서비스 4개와 맥 launchd 감시 1개다(1-5B 전환 뒤. 그 전의 launchd 7종은 `~/Library/LaunchAgents/disabled_security_db/` 로 옮겨 둠).

| 서비스 / job | 무엇 | 사용법 |
|---|---|---|
| `db` (`security-db-postgres`) | 운영 DB — PostgreSQL 15.20 + pgvector, scram + TLS, `127.0.0.1:5434`, WAL 보관(pgBackRest) | `RUN_ORDER.md` 「컨테이너 DB」 |
| `scheduler` | supercronic 으로 잡 12개 — alertpoll(2분)·threatlink(10분)·synth(25분)·healthcheck(30분)·refresh_risk(매시)·archive_audit·purge_job_runs·backup(pg_dump → `db_backups/container/`)·auditverify·nvd_sync·epss·nvd_watch(매일 03:00~05:15). 잡마다 최소권한 서비스 role, 결과는 `job_runs` | `RUN_ORDER.md` 「스케줄러 컨테이너」 |
| `backup` | pgBackRest — full(일 02:00)·diff(월~토 02:00)·check(매시)·PITR 드릴(일 01:20) | `RUN_ORDER.md` 「백업과 시점 복구」 |
| `dashboard` | Streamlit SOC 대시보드, 읽기 전용 `svc_dashboard`, `127.0.0.1:8501` | `RUN_ORDER.md` 「대시보드 컨테이너」 |
| launchd `com.security-db.dockerwatch` | Docker 바깥 감시(5분) — Docker 응답·컨테이너 상태·alertpoll 신선도·디스크. 알리기만 함 | `RUN_ORDER.md` 「바깥 감시」 |

그 외 수동 실행 스크립트: `nvd_sync.py`(NVD CVE 적재), `kisa_scanner.py` + `import_kisa_results.py`
(KISA U-01~U-72 설정 점검), `generate_embeddings.py`(threat_reports 임베딩),
`search_similar_reports.py`(자유 텍스트로 유사 리포트 검색).

---

## 테스트 실행

`tests/` 는 pytest 회귀 스위트다(189개, 2026-12-25). 마이그레이션 검증절(`-- @migrate:verify`) 중 보안·무결성상
중요한 것(V018 FK RESTRICT / V023 감사 해시체인 / V028 시간 무결성 / V029·V015 RLS /
V033 제약 / V036 SIM 정리 / V037 비밀번호 로테이션 기록 / V038 alert_log / V039 서비스 role 최소권한)과
`healthcheck.py` 판정 로직을 자동 pass/fail 로 확인한다.

```bash
bash scripts/run_tests.sh                # 테스트 전용 컨테이너(db-test)를 띄우고 pytest 후 내린다 (Docker 필요)
```

- **운영 클러스터(컨테이너 `db`, Homebrew 5432)에서 pytest 를 직접 돌리지 않는다.** role 은 클러스터 전체
  객체라 스크래치 DB 마이그레이션이 운영 role 비밀번호를 공개된 값으로 바꾼다(1-1 에서 발견). `conftest.py` 가
  `SHOW cluster_name` 이 `security_db_test` 가 아니면 아무것도 바꾸지 않고 멈춘다.
- 테스트 클러스터 안에서 세션마다 스크래치 DB `security_db_pytest` 를 새로 만들어(`migrate.py up --skip-verify`)
  거기서만 돌고, 끝나면 DROP 한다.
- `psql` 이 `PATH` 에 있어야 한다(스크래치 DB 프로비저닝에 씀). 디버깅 시
  `PYTEST_KEEP_DB=1 pytest ...` 로 스크래치 DB 를 남길 수 있다.
- CI(`migrate-check.yml`)가 매 push/PR 마다 이 스위트도 함께 돌린다.

---

## 문서 지도

| 문서 | 내용 |
|---|---|
| [`sql/RUN_ORDER.md`](sql/RUN_ORDER.md) | **마이그레이션 적용 순서·의존관계의 정본.** forward-only 정책, 숨은 의존성, 재실행 주의, pytest 로 옮긴 검증절 목록, 「CI 에서 빠지는 검증」, 「PostgreSQL 업그레이드 절차」 |
| [`reports/PROJECT_LOG.md`](reports/PROJECT_LOG.md) | 라운드별 작업 히스토리 + "현재 상태" 스냅샷 |
| [`PERFORMANCE_NOTES.md`](PERFORMANCE_NOTES.md) | 인덱스 전략, RLS 함수 호출 비용, 병목 후보 |
| [`sql/TLS_SSL_GUIDE.md`](sql/TLS_SSL_GUIDE.md) | 운영 전환 시 TLS/SSL + pg_hba scram 적용 절차 (현재 미적용) |
| [`sql/SYSTEMD_DEPLOYMENT_GUIDE.md`](sql/SYSTEMD_DEPLOYMENT_GUIDE.md) | launchd → systemd timer / cron 이식 가이드 (현재 미적용) |
| `tests/` | pytest 회귀 스위트 (33개: 검증절 이관 + 헬스체크 판정 로직, DB 테스트는 스크래치 DB 전용) |
| `.github/workflows/migrate-check.yml` | `requirements.lock` 설치 + 빈 DB 전체 마이그레이션 재현(`--skip-verify`) + drift 0 + pytest 자동 검증 (CI) |
| `reports/prompts/` | 단계별 작업 지시서 보관 (0-1 장애복구 ~ 0-4 현재상태정리 …) |
| `compose.yaml` | 운영 구성 전체(`db`·`scheduler`·`backup`·`dashboard`, 테스트용 `db-test`) — 1-5B(2026-12-25)부터 운영. 사용법: `RUN_ORDER.md` 맨 앞 「운영 DB 는 컨테이너」 |
| `deploy/` | 컨테이너 설정: `postgres/`(Dockerfile — postgres 15.20 + pgvector 0.8.0 자체 이미지, postgresql.conf·pg_hba.conf), `certs/`(개발용 TLS 인증서 — `scripts/gen_dev_certs.sh` 로 생성, 커밋 안 함) |
| `deploy/worker/` · `scripts/run_job.sh` | 워커/스케줄러 컨테이너(supercronic, 1-5B 부터 유일한 잡 실행기) — 잡 표·Discord 설정: `RUN_ORDER.md` 「스케줄러 컨테이너」 |
| `deploy/backup/` · `scripts/pitr_drill.sh` | 백업 컨테이너(pgBackRest 2.60.2, WAL 보관, 주간 PITR 드릴, 1-4) — 사용법·장애 복구 절차·키 보관: `RUN_ORDER.md` 「백업과 시점 복구」 |
| `scripts/soc_dashboard.py` · `scripts/set_dashboard_password.py` | SOC 대시보드 컨테이너 `dashboard`(1-5, 127.0.0.1:8501, 읽기 전용 `svc_dashboard` V043) — 비밀번호 설정: `RUN_ORDER.md` 「대시보드 컨테이너」 |
| `scripts/docker_watch.py` · `scripts/com.security-db.dockerwatch.plist` | Docker 바깥 감시(맥 launchd 5분, 알림만) — `RUN_ORDER.md` 「바깥 감시」 |
| `scripts/cutover_fingerprint.sql` · `scripts/ci_worker_smoke.sh` | 전환 비교 지문(1-5) · CI 워커 이미지 점검 |
| `scripts/run_tests.sh` | 테스트 전용 일회용 클러스터(`db-test`)에서 pytest — 운영 클러스터 pytest 금지. 사용법: `RUN_ORDER.md` 「컨테이너 DB」 |
| `secrets/` | 비밀번호 파일(600, 커밋 안 함): role 비밀번호, 잡별 서비스 role 의 libpq `pgpass`. 권한 표: `RUN_ORDER.md` 「서비스 role (V039)」 |

> 프로젝트 초기 단계의 스냅샷/스크래치 출력은 [`reports/archive/`](reports/archive/) 에 있다(활성 문서 아님, 낡았을 수 있음).

---

## 보안 주의사항

- **운영 DB(컨테이너 `db`)는 scram-sha-256 + TLS(`verify-full`)만 받는다.** 비SSL 접속·trust 는 `pg_hba.conf` 에서 거부.
  role 비밀번호는 `scripts/bootstrap_role_passwords.py` 로 랜덤값을 넣는다(`sql/V016` 등 마이그레이션에 적힌 예시 비밀번호는
  **노출된 것으로 간주** — `sql/V037` 이 각 role 코멘트에 기록). 인증서는 개발용 자체 서명이다(장비를 옮기면 정식 CA 로 교체).
- 전환 전 Homebrew 5432 는 로컬 `trust` 인증이다. 그 `security_db` 는 읽기 전용 잠금(`default_transaction_read_only`)뿐이라
  **세션에서 풀 수 있다** — 실수 방지용이지 권한 경계가 아니다.
- SOC 대시보드는 **fail-closed** 다. `SOC_DASHBOARD_AUTH_HASH`(bcrypt 해시) 환경변수가 없으면
  대시보드를 열지 않는다. 해시는 코드/저장소에 두지 말고 환경변수/시크릿 매니저로만 주입한다.
- `.env`, `secrets/`, `db_backups/`, `*.dump`, `*.pem`/`*.key` 는 `.gitignore` 로 제외돼 있다.
