# security_db — 마이그레이션 순서 (canonical run order)

> **프로젝트 경로**: `~/security_db_project/` (2026-09-07 `~/Desktop/security_db_project` 에서 이동).
> macOS TCC 가 `~/Desktop`/`~/Documents`/`~/Downloads` 하위를 백그라운드 에이전트(launchd)로부터
> 차단하기 때문. 이동 후 launchd 자동 스케줄 2종이 정상 등록·실행됨(아래 "자동 스케줄" 참고).
>
> **Git 워크플로**: 2026-09-08 Git 저장소 초기화 + GitHub 비공개 저장소 연결. 이전 라운드들은
> 단계별로 커밋 히스토리를 재구성함(각 커밋 날짜를 실제 작업 시점에 맞춤). **이제부터 매 작업
> 라운드가 끝날 때마다 `git add -A && git commit`(origin 연결 시 `git push`)까지 하는 것을 기본으로 한다.**

## ⚠️ 운영 DB 는 컨테이너 `db`(127.0.0.1:5434)다 — 1-5B 전환, 2026-12-25 00:07

| 포트 | 무엇 | 지금 역할 |
|---|---|---|
| **5434** | `compose.yaml` 의 `db` (`security-db-postgres`, scram + TLS verify-full) | **운영** — `scheduler`·`backup`·`dashboard` 컨테이너가 여기에 붙는다 |
| 5432 | Homebrew `postgresql@15` | `security_db` 는 **읽기 전용으로 잠김**(되돌리기용 보관). 같은 서버의 `secdb_course` 등 다른 DB 는 그대로 돈다 |
| 5435 | `db-test` | pytest 전용(`scripts/run_tests.sh`) |
| 8443 | `api` (`security-db-api`, HTTPS) | API 서버·로그인 화면(2-2B) — 아래 「API 서버」 |
| 5433 | 다른 프로젝트 `aegis-postgres` | 접속 금지 |

- **설정 없이 스크립트를 직접 실행하면 libpq 기본값으로 아직 5432(Homebrew)에 붙는다.** 쓰기는 `cannot execute … in a read-only transaction` 으로
  거부되고, 읽기는 2026-12-25 00:06 에 멈춘 옛 데이터를 보여 준다. 운영 작업은 항상 아래처럼 5434 를 명령 앞에 붙인다(셸에 전역 export 하지 않는다).
```
# 사람이 psql 로 (관리자 비밀번호는 프롬프트 또는 .env 의 POSTGRES_PASSWORD — 화면에 띄우지 말 것)
PGHOST=localhost PGPORT=5434 PGUSER=postgres PGSSLMODE=verify-full PGSSLROOTCERT=deploy/certs/ca.crt psql -d security_db
# 서비스 role 로 스크립트 (비밀번호는 secrets/pgpass)
PGHOST=localhost PGPORT=5434 PGSSLMODE=verify-full PGSSLROOTCERT=deploy/certs/ca.crt PGPASSFILE=secrets/pgpass \
  HEALTHCHECK_DB_USER=svc_healthcheck python scripts/healthcheck.py --dry-run
# 잡은 스케줄러 컨테이너 안에서 (결과는 job_runs)
docker compose exec -u app scheduler /app/scripts/run_job.sh <잡>
```
- `healthcheck.py`·`docker_watch.py` 는 PGHOST·PGPORT 가 둘 다 없거나 붙은 DB 가 `default_transaction_read_only=on`(잠가 둔 옛 DB)이면
  **점검·알림 없이 거부**(종료코드 2)한다 — `scripts/db_target_guard.py`, 2-3. launchd plist·컨테이너는 늘 설정을 넣으므로 영향 없음.
- **새 마이그레이션(V045~)은 컨테이너에만 적용한다.** Homebrew `security_db` 에는 적용하지 않는다(잠겨 있고, 되돌리기용 시점 사본이다).
```
PGHOST=localhost PGPORT=5434 PGUSER=postgres PGSSLMODE=verify-full PGSSLROOTCERT=deploy/certs/ca.crt python scripts/migrate.py up
```
- `sql/schema_dump.sql` 도 컨테이너 기준으로 만든다: 같은 접속 앞부분 + `pg_dump --schema-only --no-owner -d security_db -f sql/schema_dump.sql`.
- 아래 「자동 스케줄 (launchd)」·「컨테이너 DB (병행 운영)」의 5432 예시는 **전환 전 기록**이다. launchd 7종은 내려서
  `~/Library/LaunchAgents/disabled_security_db/` 로 옮겼다(되돌릴 때만 쓴다 — 「되돌리기 절차」).
- Homebrew `security_db` 잠금(`ALTER DATABASE security_db SET default_transaction_read_only = on`)은 **실수 방지용**이다.
  세션에서 `SET default_transaction_read_only = off` 하면 풀리므로 권한 경계가 아니다(5432 는 trust 인증).

## 관련 문서

| 문서 | 내용 |
|---|---|
| [`../README.md`](../README.md) | 프로젝트 진입점 — 5분 퀵스타트, 아키텍처 개요, 스크립트/자동화 표 |
| **이 문서 (`RUN_ORDER.md`)** | 마이그레이션 적용 순서·의존관계의 **정본**, forward-only 정책, 숨은 의존성 |
| [`../reports/PROJECT_LOG.md`](../reports/PROJECT_LOG.md) | 라운드별 작업 히스토리 + "현재 상태" 스냅샷 |
| [`../PERFORMANCE_NOTES.md`](../PERFORMANCE_NOTES.md) | 인덱스 전략, RLS 함수 호출 비용, 병목 후보 |
| [`TLS_SSL_GUIDE.md`](TLS_SSL_GUIDE.md) | 운영 전환 시 TLS/SSL + pg_hba scram 절차 (현재 미적용) |
| [`SYSTEMD_DEPLOYMENT_GUIDE.md`](SYSTEMD_DEPLOYMENT_GUIDE.md) | launchd → systemd timer / cron 이식 가이드 (현재 미적용) |
| [`../tests/`](../tests/) | pytest 회귀 스위트 — 검증절 8가지를 자동 pass/fail 로 (스크래치 DB 전용). 아래 「검증절의 pytest 이관」 참고 |
| [`../.github/workflows/migrate-check.yml`](../.github/workflows/migrate-check.yml) | 빈 DB 전체 마이그레이션 재현 + drift 0 + pytest 자동 검증 (CI) |
| [`../.env.example`](../.env.example) | 코드가 읽는 환경변수 전체 목록·용도 |

## 적용 방법: `scripts/migrate.py`

> 이 문서의 `python3 scripts/...` 예시는 **프로젝트 `.venv` 활성화 상태(`source .venv/bin/activate`) 기준**이다.
> launchd job 은 `.venv/bin/python` 절대경로로 실행한다(2026-12-22 anaconda 에서 교체).

sql/ 의 마이그레이션은 `V<번호>__<이름>.sql` 로 번호가 매겨져 있고, **`migrate.py`** 로 적용한다.

```
python3 scripts/migrate.py status            # 적용/미적용/drift 현황
python3 scripts/migrate.py up                # 미적용분을 번호순으로 적용 (드리프트면 중단)
python3 scripts/migrate.py up --dry-run      # 적용 대상만 표시
python3 scripts/migrate.py baseline --up-to NNN   # 기존 DB 채택: V001~VNNN 을 '적용됨'으로 기록(실행 안 함)
```

- 이력 테이블 `schema_migrations(version, filename, checksum, applied_at, applied_by, exec_seconds)`.
- 적용된 마이그레이션 파일을 수정하면 sha256 불일치 → **drift 로 `up` 이 중단**된다.
  스키마를 바꾸려면 기존 파일을 고치지 말고 **새 `V###` 파일을 추가**한다.
- 파일에 `-- @migrate:verify` 마커가 있으면 그 위=본문(`ON_ERROR_STOP=1`),
  아래=검증절(`ON_ERROR_STOP=0`, 실패해도 마이그레이션은 성공). 의도적 ERROR·`\!` 서브셸은 검증절에 둔다.
  `up --skip-verify` 를 주면 검증절을 건너뛰고 본문(스키마)만 적용한다 — pytest 스크래치 DB
  프로비저닝처럼 검증절 `\!` 서브셸이 다른 DB 로 접속하는 부작용을 피해야 할 때 쓴다.
- 빈 DB 에 `up` 하면 V001→최신(V037) 전체가 한 흐름으로 적용된다. QA 재현성 테스트
  (2026-09-07, 당시 32개)에서 확인했고, 2026-09-08부터 `.github/workflows/migrate-check.yml`
  이 매 push/PR 마다 이걸 자동으로 재현·검증한다(drift 0 / 미적용 0 이 아니면 CI 실패).
- Flyway(13.5.0, brew 설치 가능)는 SQL 을 JDBC 로 실행해 `\echo`/`\!`/`\d` psql 메타명령을
  못 읽는다(V003 에서 `syntax error at or near "\"`). 24/26 파일이 메타명령에 의존하므로 자체 러너를 쓴다.

## 검증절의 pytest 이관 (부분)

`-- @migrate:verify` 섹션은 원래 "사람이 눈으로 읽고 판단"하는 방식이다. 2026-09-08부터
그중 **보안·무결성상 가장 중요한 8가지**를 자동 pass/fail 하는 pytest(`tests/`)로 옮겼다.
스위트는 **전용 스크래치 DB `security_db_pytest` 에서만** 돌고(라이브 `security_db` 는 접속
대상이 아님, 코드로 강제), CI 가 매 push/PR 마다 함께 실행한다.

| # | 마이그레이션 | pytest 가 검증하는 것 | 파일 |
|---|---|---|---|
| 1 | V018 | `security_events.asset_id`→assets / `responses.staff_id`→staff 의 `ON DELETE RESTRICT` 가 실제로 DELETE 를 거부(`23503`) | `tests/test_data_integrity.py` |
| 2 | V023 | `fn_verify_audit_chain()` 이 무결 시 0, `audit_log` 한 행 UPDATE 조작 시 ≥1, 롤백 후 다시 0 | 〃 |
| 3 | V028 | `responses.action_date < 이벤트 detected_at` 인 INSERT·UPDATE 가 트리거에 거부(`23514`), 정상 시각은 통과 | 〃 |
| 6 | V033 | `chk_etm_target` CHECK 위반(THREAT_REPORT 인데 `matched_event_id` 도 채움) 거부, `uq_etm_dedup` 중복 INSERT 가 `ON CONFLICT DO NOTHING` 으로 무시 | 〃 |
| 7 | V036 | `[SIM]` 이벤트 발 `THREAT_REPORT` 매칭을 정리 쿼리가 지우고(실제 이벤트 발은 보존), 정리 후 SIM 발 카운트 0 | 〃 |
| 4 | V029 | `svc_event_ingest` role 로 `[SIM]` 접두사 없는 description INSERT 가 RLS `WITH CHECK` 에 거부(`42501`), `[SIM]` 이면 통과 | `tests/test_rls_rbac.py` |
| 5 | V015/V019 | `dept_infra` role 조회 시 '인프라팀' 자산의 `security_events` 만 보임(다른 부서 이벤트는 안 보임) | 〃 |
| 8 | V037 | 6개 운영 role 전부 `COMMENT ON ROLE` 에 "로테이션" 문구 + `pg_authid.rolpassword` 가 `SCRAM-SHA-256%` | `tests/test_security_rotation.py` |

**나머지 마이그레이션의 `-- @migrate:verify` 는 여전히 수동 확인용으로 남아 있다** —
전부 옮긴 게 아니다. `migrate.py up`(검증절 포함) 출력이나 파일을 직접 봐야 하는 항목이
대부분이다(예: V018 의 CASCADE 전파 테스트, V023 의 backfill 통계, V024/V025 의 권한·매트뷰
출력 등).

2026-12-22 추가: V032/V038 `alert_log` — `alert_type` CHECK 가 `HEALTH` 를 받고 같은 `ref_key` 는 dedup,
목록 밖 값(`BOGUS`)은 거부(`23514`) → `tests/test_healthcheck.py` (스크래치 DB).
2026-12-22(1-2) 추가: V039 서비스 role — 각 role 이 자기 잡의 SQL 은 성공하고 다른 테이블 쓰기·DELETE·DDL·
감사로그 수정·role 생성은 `42501` 로 거부, superuser 는 `postgres` 하나 → `tests/test_service_roles.py`(70건).
테스트는 `scripts/run_tests.sh` 로 테스트 전용 클러스터(`db-test`)에서만 돈다.
(클라우드 세션 전용 `scripts/cloud_test.sh` 는 Docker 없이 PG 16 일회용 클러스터로 브라우저·Docker 시험을 뺀 빠른 확인만 한다 — 맥에서는 종료 코드 2 로 아무것도 하지 않고 끝난다. 최종 판정은 CI.)

### CI 에서 빠지는 검증 (2026-12-22, CI `migrate.py up --skip-verify`)

CI 는 2026-12-22부터 `migrate.py up --skip-verify` 로 본문(스키마)만 적용한다. 이유:
V014·V015·V024 검증절의 `\! psql -d security_db -U <role>` 서브셸이 CI 컨테이너(scram 인증)에서
비밀번호 없이 role 로 접속하다 `password authentication failed` 42줄을 남겼다 — 즉 CI 에서 이
검증은 **원래도 실제로 확인되지 않고 있었다.** 또 검증절은 `ON_ERROR_STOP=0` 이라 어떤 결과든 CI 를
실패시킨 적이 없으므로, 이 변경으로 없어지는 CI 판정 기준은 없다. CI 의 판정은 그대로
① 빈 DB 전체 적용 성공 ② `미적용 0 · drift 0` ③ pytest 전체 통과다.

아래는 pytest 가 대신하지 **않는** 검증절 — 마이그레이션을 새로 적용하거나 권한/제약을 바꿨을 때
로컬에서 직접 확인한다. 로컬은 trust 인증이라 `\!` 서브셸이 동작한다.

**공통 방법**: 해당 파일의 검증절만 뽑아 psql 로 실행하고 출력의 "거부 기대 / 0 이어야 정상" 문구와 대조.

```
awk '/^-- @migrate:verify/{f=1} f' sql/V014__audit_log_hardening.sql | psql -X -d security_db -v ON_ERROR_STOP=0
```

| 마이그레이션 | CI 에서 빠지는 검증 (pytest 미대체) | 수동 확인 방법 / 주의 |
|---|---|---|
| V010 | 트랜잭션 COMMIT/ROLLBACK 데모 (이벤트 22/27 상태 변화) | 확인 불필요 — 스키마 검증이 아닌 학습용 데모. 라이브 데이터 건수를 고정값(responses 18/events 30)으로 비교하므로 **라이브에서 실행 금지** |
| V014 | `audit_log` 권한이 INSERT/SELECT 만, security_admin UPDATE·security_analyst DELETE·security_manager TRUNCATE 거부, 소유자 UPDATE 도 트리거가 차단, 보존정책 함수 무해 실행 | 공통 방법. 4개 시도가 전부 `permission denied`/트리거 ERROR 여야 정상. 주의: 시드 단계가 responses 1건을 UPDATE 후 원복해 `audit_log` 에 2행이 실제로 남는다(해시체인은 정상 연장) |
| V015 | dept_dev·dept_sales 부서 격리, 세션변수 override, security_manager 전체 접근 (dept_infra 만 pytest) | 공통 방법(읽기 전용). 부서별 건수가 "부서별 분포" 표의 기대값과 같아야 정상 |
| V018 | vulnerabilities 삭제 시 av CASCADE + `security_events.vuln_id` SET NULL, 이벤트 삭제 시 responses CASCADE + `threat_reports.related_event_id` SET NULL, `ON UPDATE CASCADE` 전파 (RESTRICT 2건만 pytest) | 공통 방법. 전부 `BEGIN..ROLLBACK` 안이라 데이터 안 남음 |
| V019 | 없는 부서명 INSERT FK 거부, 부서 개명 ON UPDATE CASCADE, 사용 중 부서 DELETE RESTRICT | 공통 방법(`BEGIN..ROLLBACK`) |
| V024 | dept_infra 의 `assets.ip_address` 컬럼 거부·`SELECT *` 거부·`vw_assets_dept` 정상, security_manager 는 ip_address 조회 가능 | 공통 방법(읽기 전용). ip_address 2건이 `permission denied` 여야 정상 |
| V026 | role 별 연결 제한·세션 파라미터, dept_infra `statement_timeout` 15초 취소 | 공통 방법. 16초 sleep 이 15초에 `canceling statement` 로 끝나야 정상(약 16초 걸림) |
| V027 | 새 event_type 등록·사용, 목록 밖 유형 FK 거부, security_analyst 의 event_types INSERT 거부 | 공통 방법(`BEGIN..ROLLBACK`) |
| V028 | 기존 responses 전체가 타이밍 규칙 만족(위반 0) — 트리거 동작 자체는 pytest | `SELECT count(*) FROM responses r JOIN security_events e USING (event_id) WHERE r.action_date < e.detected_at;` → 0 |
| V029 | svc_event_ingest 의 event_types INSERT 거부, security_events SELECT 거부, 참조 테이블만 읽기 (INSERT 허용/거부는 pytest) | 공통 방법(`BEGIN..ROLLBACK`) |
| V030 | SCAN 행은 cve_id 없이 `finding_ref` 필수 CHECK, `vw_asset_risk_score` 조회 | 공통 방법(`BEGIN..ROLLBACK`) |
| V031 | `epss_score` 범위 CHECK, `vw_priority_vulnerabilities` 조회 | 공통 방법(`BEGIN..ROLLBACK`) |
| V033 | PAST_EVENT 자기 자신 참조 CHECK 거부, embedding 컬럼 + HNSW 인덱스 존재 (dedup·target CHECK 는 pytest) | 공통 방법. HNSW 는 `healthcheck.py` 의 `extension` 점검과 별개 — `\d security_events` 로 `idx_security_events_embedding_hnsw` 확인 |
| V034 | 캠페인 이벤트 12건·responses 12건·`threat_reports.related_event_id` 8건 연결 | 데이터 확인용. 대시보드 i-0 표에 정답 8쌍이 보이면 정상 |
| V035 | embedding 컬럼 `vector(768)`, HNSW 재생성, COMMENT | `\d security_events`, `\d threat_reports`. 주의: "[3] 임베딩 전부 비워짐" 은 적용 직후에만 참 — 지금 라이브에서는 거짓이 정상 |
| V036 | THREAT_REPORT 매칭이 전부 실제 이벤트, PAST_EVENT 는 보존 (SIM 발 0건은 pytest) | 공통 방법(읽기 전용) |
| V037 | 옛 V016 비밀번호로 로그인 실패 (코멘트·scram 은 pytest) | 로컬 trust 에서는 비밀번호를 안 봐서 확인 불가 — scram 인증 서버(TLS_SSL_GUIDE 적용 후)에서 공통 방법 |
| V014·V023·V034~V036 | 해시체인 무결성 (0행) | `healthcheck.py` 의 `audit_chain` 점검이 30분마다 라이브에서 대신함 |

## forward-only 마이그레이션 정책

**이 프로젝트에 다운(롤백) 마이그레이션 파일이 없는 것은 실수가 아니라 의도된 설계다.**

- **적용된 마이그레이션 파일은 불변**이다(`migrate.py` 가 sha256 로 강제 — 수정하면 drift 로
  `up` 이 막힌다). 잘못된 걸 되돌릴 때는 파일을 고치거나 지우지 않고, **역작업을 하는 새
  `V###` 파일을 추가**한다. 실제 사례: `V036` 이 `V033` 이 잘못 저장한 매칭 데이터를 정리했고,
  `V037` 이 `V016` 의 노출 비밀번호를 무력화했다 — 둘 다 앞 파일은 그대로 두고 뒤에 붙였다.
- **왜 forward-only 가 더 안전한가**: (1) 이 시스템의 핵심 가치가 감사 추적(`audit_log`
  해시체인)인데, 다운 스크립트로 스키마를 되감으면 "언제 무엇이 어떻게 바뀌었나"의 선형
  기록이 끊긴다. (2) 다운 스크립트는 업만큼 자주 테스트되지 않아 정작 사고 시점에 못 믿는다.
  (3) 롤백 대신 "역방향 change 를 새로 적용"하면 그 되돌림 자체도 이력에 남아 재현 가능하다.
- 운영에서 배포 직후 문제가 발견되면: 즉시 대응은 **마지막 정상 백업으로 복구**
  (`db_backups/`, `backup_scheduled.sh`), 항구적 수정은 **새 `V###`** 로.

## 마이그레이션 작성 방법 — 새 테이블 권한 규칙 (V044 부터)

- **새 테이블·시퀀스에는 자동으로 붙는 사람용 권한이 없다.** V004 의 `ALTER DEFAULT PRIVILEGES`(security_admin ALL, security_manager·security_analyst SELECT)는
  V044 에서 없앴다. 기본 권한은 그 문장을 실행한 role 에 묶여, 적용한 role(Homebrew `summer` / 컨테이너 `postgres`)에 따라 같은 마이그레이션이 다른 권한을 만들었기 때문이다(1-5A 예행연습에서 `job_runs` 로 발견).
- 그래서 새 객체를 만드는 마이그레이션은 **필요한 role 에만 직접 GRANT** 한다:
  - 서비스 role: 쓰는 컬럼·작업만(V039·V041·V043 방식). 시퀀스를 쓰면 `USAGE` 도.
  - 사람용 role(security_admin·security_manager·security_analyst·dept_*): 그 테이블을 볼 이유가 있을 때만, 정한 수준으로. 정하지 않았으면 주지 않는다.
  - RLS 테이블이면 BYPASSRLS 대신 role 별 정책.
- 검증절에 허용·거부를 SET ROLE + ROLLBACK 으로 넣고, `tests/test_service_roles.py` 에 같은 내용을 넣는다.
- 함수는 PUBLIC 이 기본으로 EXECUTE 를 받는다(V022 의 스키마 단위 REVOKE 는 PG15 에서 기본 권한 항목을 남기지 않음) → 새 함수마다 `REVOKE EXECUTE … FROM PUBLIC` 후 필요한 role 에 GRANT.
- 예외 없이 적용 role 과 무관한 결과가 나와야 한다. 확인: 두 클러스터에서 `scripts/cutover_fingerprint.sql` 의 `relacl.*`·`acl.default` 가 같은지.

## 사용자·권한 구조 (2단계) — 2-1, V045~V047, 2026-12-26

**역할** (앱 사용자 `app_users.role`, 계정은 지우지 않고 `is_active=false`)
| 역할 | 볼 수 있는 것 (svc_api 경유) | 2단계 인증 | 자산 IP |
|---|---|---|---|
| ADMIN · ANALYST | 전체 | 필수 — `mfa_verified_at` 없는 세션은 "아무도 아님" | 보임 |
| MANAGER | 전체 | 선택 — **켰으면 그때부터 필수**(V050) | 보임 |
| DEPT_USER | 자기 부서(`department`, 필수) 자산과 그 이벤트·조치·자산 취약점, `app_users` 는 자기 행만(V049) | 선택 — 켰으면 필수 | **안 보임**(NULL) |

**DB 접속 role** (둘 다 지금은 비밀번호 없음 = 접속 불가, 2-2 에서 secret 파일로)
| role | 할 수 있는 것 | 못 하는 것 |
|---|---|---|
| `svc_api` | 업무 4테이블 조회(아래 정책), `departments`, `app_users`(해시 제외), `fn_app_*`·`fn_api_asset_ip` | 해시·`app_sessions`·`audit_log` 조회, IP·embedding 컬럼, 소유자 권한 뷰·매트뷰, 다른 role 로 `SET ROLE`(소속 없음), 쓰기(2-3·2-4) |
| `svc_auth` | 로그인 함수 `fn_auth_*`(V050·V065) — 표는 하나도 직접 못 읽음(V065 가 `app_users` 조회 회수) | 업무 테이블 전부, `app_sessions`·2단계·잠금·인증 기록 테이블 직접 접근(V050 에서 회수 — 함수로만) |

**세션 토큰 → 사용자**
1. 로그인 시 API(svc_auth)가 난수 토큰을 만들어 브라우저 쿠키로 주고, DB 에는 `sha256(토큰)` 32바이트만 `app_sessions.token_hash` 에 넣는다.
2. 요청마다 API(svc_api)가 트랜잭션 안에서 `SELECT set_config('app.session', $1, true)` — **토큰 원문만**. 사용자 번호·역할을 넘기지 않는다.
3. `fn_app_session_user()`(SECURITY DEFINER) 가 해시를 계산해 찾는다. 토큰 없음·틀림·만료·폐기·비활성·필수 2단계 인증 미완료 → 0행 → 모든 업무 조회 0건.
4. `true`(트랜잭션 로컬) 라 커밋·롤백과 함께 사라진다 — 풀 연결을 다음 사용자가 이어 써도 앞 사람 신원이 남지 않는다(pytest).
- 무효화: `revoked_at` 즉시 반영(다음 트랜잭션부터). V050 부터 로그아웃·잠금·관리 함수가 이 값을 쓴다.

**svc_api 조회 정책** (쓰기 정책 없음 — 2-3·2-4)
| 테이블 | 정책 |
|---|---|
| assets · security_events · asset_vulnerabilities | `asset_id IN (SELECT fn_app_visible_asset_ids())` |
| responses | 그 이벤트가 위 조건으로 보일 때 |
- `IN (SELECT 함수())` 는 쿼리당 1번 계산되는 해시 집합(실행 계획 `hashed SubPlan`) — 행마다 함수를 부르지 않는다.
  운영 덤프 복원본(이벤트 3,764)에서 이벤트 건수 조회: RLS 없음 0.8ms · 기존 dept_dev 행별 함수 17ms · svc_api DEPT_USER 1.5ms · ADMIN 1.4ms.
- IP: svc_api 에 `assets.ip_address` 를 주지 않고 `fn_api_asset_ip(asset_id)` 로만(ADMIN·ANALYST·MANAGER 만 값) — API 실수로 IP 를 SELECT 해도 DB 가 거부.
- `asset_vulnerabilities` RLS 를 켰다 — 기존 role(security_admin 전체, analyst·manager 조회, svc_kisa_import 조회·삽입·수정)은 같은 범위의 정책.

**감사 로그** (V047)
- `app_user_id`(유효 세션의 앱 사용자) + `hash_version`(옛 행 1, 새 행 2 — v2 는 사용자 포함·UTC 고정 표기). `changed_by` 는 DB role 그대로.
- 감사 대상(security_events·responses·app_users) 쓰기 문장은 시작할 때 체인 잠금(`pg_advisory_xact_lock(45170047)`)을 커밋까지 쥔다.
  다른 감사 대상 쓰기는 그동안 기다린다(threatlink 평소 0.1~0.2초, 이벤트 30건 밀림 1.7초). REPEATABLE READ 이상에서 감사 대상 쓰기는 거부.
- `audit_log`·`audit_log_archive` 직접 쓰기 권한은 사람용 role 에 없다. archive 는 수정·삭제·TRUNCATE 를 트리거가 항상 거부하고,
  INSERT 는 `fn_archive_audit_log()` 안에서만. 검증 `fn_verify_audit_chain()` 은 archive + audit_log 를 하나의 체인으로 genesis 부터.
- `app_users` 변경은 `password_hash` 를 빼고 기록, 비밀번호가 바뀌면 `"password_hash_changed": true` 만.

**토큰·비밀번호 해시가 남을 수 있는 곳 — 막는 방법**
| 경로 | 지금 | 2-2 에서 지킬 것 |
|---|---|---|
| 서버 로그(오류 문장·DETAIL·느린 쿼리·파라미터) | svc_api·svc_auth role 기본값 `log_min_error_statement=panic`, `log_error_verbosity=terse`, `log_parameter_max_length(_on_error)=0`, `log_statement=none` 으로 막음(db-test 확인) | 이 설정을 바꾸지 않는다 |
| `pg_stat_activity.query` | **같은 role(svc_api)의 다른 연결이 실행 중인 SQL 원문을 볼 수 있다** — 토큰을 SQL 문자열에 넣으면 노출(db-test 확인) | 토큰은 **서버 측 바인드 파라미터**(psycopg 3 / asyncpg)로만 보낸다 → `$1` 로 보임. psycopg2 는 문자열에 끼워 넣어서 안 됨 |
| 클라이언트가 받는 오류 DETAIL("Failing row contains …") | DB 가 막을 수 없다(해시 컬럼을 읽을 수 있는 svc_auth 에 포함될 수 있음) | DB 오류 상세를 로그·응답에 넣지 않는다 |
| 감사 로그 | 토큰은 기록 안 함(사용자 번호만), 해시는 제외 | — |
| `pg_stat_statements`·`auto_explain` | 설치 안 됨 | 설치하면 다시 검토 |

**알려진 문제** — `fn_current_dept()` 의 `app.department` 우회는 **V048 에서 막음**(아래).

### 로그인 DB (2-2A) — V048~V052, 2026-12-26

**부서 DB role (V048)**: `fn_current_dept()`·`p_assets_dept_scope` 는 `rls_role_department` 매핑만 본다(`app.department` 무시).
`dept_infra`·`dept_dev`·`dept_sales` 는 `NOLOGIN` — role 과 권한은 남아 `SET ROLE` 점검은 된다. 부서 담당자는 API(DEPT_USER)로 들어온다.

**세션 규칙** (DB 가 강제 — `fn_app_session_user()` 가 아래를 모두 통과해야 업무 조회가 된다)
| 조건 | 값 |
|---|---|
| 미사용 | `last_used_at` 이 30분 넘게 지나면 끝. 갱신은 `fn_auth_touch(토큰)` — 1분 넘었을 때만 UPDATE |
| 최대 | 처음 로그인부터 8시간(CHECK `app_sessions_max_8h`). 2단계 완료·비밀번호 변경으로 새로 발급해도 끝 시각은 이어 감 |
| 2단계 | ADMIN·ANALYST, 또는 2단계를 켠 사용자(`app_user_mfa.enabled_at`)는 `mfa_verified_at` 이 있어야 함 |
| 임시 비밀번호 | `must_change_password`(관리자가 만들거나 초기화한 계정) 인 동안은 비밀번호 변경만 |
| 토큰 | 43자(256비트 base64url) 이상만 받는다. DB 에는 sha256 만 |

**로그인 흐름 (svc_auth, 모두 SECURITY DEFINER 함수 · 토큰은 함수 인자 = 바인드 파라미터)** — ⚠️ V065 부터 바뀜: 「로그인 구조 (3-3)」. 아래 1·2·4·5 의 함수 모양은 V064 까지의 것
1. `fn_auth_lookup(아이디)` → 해시·활성·잠금. 없는 아이디면 0행 — API 는 가짜 해시로 같은 시간 검증.
2. 틀림 → `fn_auth_login_failed(user_id | NULL, HMAC, 주소)`. 맞음 → `fn_auth_login_succeeded(user_id, 새 토큰, 주소, UA)` → 세션(2단계 전).
3. `fn_auth_session_state(토큰)` 로 2단계 필요·등록 여부·임시 비밀번호 확인.
4. 2단계: 등록 `fn_auth_mfa_begin(토큰, 암호문)` → `fn_auth_mfa_complete(토큰, 시간단계, 새 토큰, 복구코드[≥8])`.
   확인 `fn_auth_mfa_complete(토큰, 시간단계, 새 토큰, NULL)` · 틀림 `fn_auth_mfa_failed` · 복구 코드 `fn_auth_recovery_complete`.
   성공하면 옛 세션 폐기 + 새 토큰(세션 고정 방지).
5. 이후 `fn_auth_touch`, `fn_auth_logout`, `fn_auth_change_password(토큰, 새 해시, 새 토큰)`(그 사용자 세션 전부 폐기 후 새로 1개),
   `fn_auth_my_sessions` / `fn_auth_revoke_my_session`.

**2단계 인증 저장**
- TOTP 비밀키: API 가 `secrets/` 의 키로 암호화한 **암호문만** `app_user_mfa.secret_ciphertext`. TOTP 계산은 API, DB 는 평문을 모른다.
- 재사용 차단: API 가 맞춘 시간 단계를 넘기면 `last_used_step` 보다 **클 때만** 받는다 — 같은 코드·이전 코드 거부(실패 1회로 셈).
- 복구 코드: `sha256` 만(`app_user_recovery_codes`), 한 번 쓰면 `used_at`.

**잠금 (V052 에서 규칙 보완)**: 계정별 15분 안의 실패 5회 → 15분 잠금. 저절로 풀리고 관리자가 `fn_admin_unlock` 으로 먼저 풀 수 있다.
- 세는 실패: 비밀번호 틀림·2단계 코드 틀림·재사용 코드·복구 코드 틀림·**세션 안 현재 비밀번호 확인 틀림**(`fn_auth_reauth_failed(토큰, 주소)`, 기록 `PASSWORD_CHECK_FAIL`) 을 한 횟수로 합산.
- 횟수가 0 이 되는 때: 2단계가 **필요 없는** 사용자는 비밀번호 성공, **필요한** 사용자(ADMIN·ANALYST·켠 사람)는 **2단계 완료(코드·복구 코드)** 때만, 그리고 비밀번호 변경 성공.
  (V050 은 비밀번호만 맞아도 0 이라 "코드 4번 틀림 → 다시 로그인" 반복으로 코드를 무제한 맞혀 볼 수 있었다 — V052 에서 막음)
- 잠기면 **새 로그인만** 막는다. 인증을 끝낸 기존 세션은 유지(아이디만 아는 사람이 남을 쫓아내지 못하게, 사용자 결정 2026-12-26).
  끊는 것: 인증을 끝내지 않은 세션(2단계 대기, 임시 비밀번호 상태)과 **실패가 일어난 그 세션**(훔친 세션으로 현재 비밀번호를 5번 틀린 경우).
- 잠긴 동안 거부: 새 로그인, 2단계 완료·복구 코드(기록만 하고 NULL — 맞는 코드도 받지 않음), 비밀번호 변경(insufficient_privilege). 잠긴 동안의 시도는 기록만(잠금 연장 없음). **접속 주소별은 기록만**(`fn_auth_addr_failures(주소)`) —
API 컨테이너에서는 모든 요청이 Docker 게이트웨이 주소 하나로 보여 주소 잠금 = 전원 잠금(사용자 결정 2026-12-26).

**인증 기록 `auth_events`** (추가만 — UPDATE·DELETE·TRUNCATE 는 소유자도 트리거가 거부)
- 종류: LOGIN_OK·LOGIN_FAIL·LOCKED·LOGOUT·SESSION_REVOKE·MFA_ENROLL_BEGIN·MFA_ENROLL·MFA_OK·MFA_FAIL·RECOVERY_USED·PASSWORD_CHANGE·PASSWORD_CHECK_FAIL(V052)·
  USER_CREATE·USER_UPDATE·USER_DEACTIVATE·USER_ACTIVATE·PASSWORD_RESET·MFA_RESET·UNLOCK.
- **없는 아이디는 원문을 저장하지 않는다** — API 가 `secrets/` 의 키로 만든 HMAC-SHA256(소문자 아이디) 32바이트만 `login_hmac`.
- 보존 1년: `fn_purge_auth_events()`(svc_maintenance) 가 1년 지난 기록과 만료·폐기 30일 지난 세션을 지운다. 잡 `purge_auth_events`(매일 03:20, 2-2B 에서 연결).

**사용자 관리 (V051, svc_api 가 부름 — 함수가 유효한 ADMIN 세션인지 확인)**
| 함수 | 하는 일 | 세션 폐기 |
|---|---|---|
| `fn_admin_create_user` | 생성(임시 비밀번호 → `must_change_password`) | — |
| `fn_admin_update_user` | 이름·역할·부서 | 역할·부서가 바뀌면 |
| `fn_admin_set_active` | 비활성화·다시 활성화 | 비활성화 |
| `fn_admin_reset_password` | 임시 비밀번호 + 잠금 해제 | 예 |
| `fn_admin_reset_mfa` | 2단계 비밀키·복구 코드 삭제 | 예 |
| `fn_admin_unlock` | 잠금 해제 | — |
| `fn_admin_user_status` | 잠금·2단계·남은 복구 코드·세션 수 | — |
- 마지막 활성 ADMIN 은 강등·비활성화 불가. 관리 함수는 advisory lock(45170051)으로 한 번에 하나씩 — 두 관리자가 동시에 서로를 내리는 경우도 막는다.
- 기록: `auth_events.actor_user_id` + 감사 로그 `app_user_id`(관리자). 비밀번호 해시는 API 가 argon2id 로 만들어 넘긴다(svc_api 는 읽을 수 없음).
- 관리자가 전부 잠기거나 2단계 기기를 잃었을 때: `scripts/api_admin.py recover` — 「API 서버 (2-2B)」.

## API 서버 (2-2B) — `api` 컨테이너, https://localhost:8443, 2026-12-26

**구조**
```
브라우저 ──HTTPS(127.0.0.1:8443, 개발용 CA 로 발급한 api.crt)──▶ api 컨테이너(FastAPI + uvicorn, uid 10001)
                                                                  ├─ svc_auth 풀 → fn_auth_*  (로그인·세션·2단계·비밀번호)
                                                                  └─ svc_api  풀 → 업무 조회(RLS) + fn_admin_* + fn_api_vulnerabilities
                                                                         └── 요청 하나 = 트랜잭션 하나, set_config('app.session', $1, true)
```
- 이미지 `security-db/api:2-2`(`deploy/api/Dockerfile`, python:3.11-slim, 약 64 MB) — 워커 이미지·torch 를 쓰지 않는다.
  의존성은 `api/requirements.lock`(해시 검증, `--require-hashes`, `pip check`). 워커 lock 과 겹치는 패키지는 같은 버전.
- 컨테이너 제약: 처음부터 uid 10001(root 단계 없음), 루트 FS 읽기 전용(+`/tmp` tmpfs 16 MB), `cap_drop: ALL`, `no-new-privileges`,
  포트는 `127.0.0.1:8443` 만, 헬스체크 `python -m app.healthcheck`(HTTPS `/healthz` → svc_auth `SELECT 1`).
- DB 연결: 토큰은 **서버 측 바인드 파라미터**(psycopg 3) — `pg_stat_activity.query` 에는 `$1` 만 보인다. 연결을 풀에 돌려줄 때
  `app.session` 이 비었는지 확인하고 롤백한다(신원이 다음 요청으로 넘어가지 않음). DB 오류 내용은 응답·로그에 넣지 않는다(SQLSTATE 만 로그).
- 보안 헤더: CSP `default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`(JS 없음),
  nosniff, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`(**`no-referrer` 로 두지 말 것** — 브라우저가 같은 사이트 폼 POST 에도 `Origin: null` 을 보내 CSRF 검사가 모든 폼을 403. 2-2 수정), COOP·CORP, `/static` 외 `Cache-Control: no-store`, `server` 헤더 없음.
  **HSTS 는 보내지 않는다** — localhost 에 HSTS 를 걸면 http 로 여는 대시보드(8501)까지 브라우저가 https 로 바꿔 버린다.
- 허용 Host 는 `localhost:8443` 하나(정확히 일치, 아니면 400). 요청 본문 64 KiB(넘으면 413), 페이지 크기 ≤100, page ≤10000.
  요청 로그는 메서드·경로·상태·시간만(쿠키·본문·쿼리 문자열·토큰 없음).
- API 문서: `/docs`(우리가 만든 표, 외부 CDN 없음)와 `/openapi.json` — **ADMIN 로그인 뒤에만**. FastAPI 기본 Swagger UI 는 끔(CDN 을 씀).

**로그인 흐름 (화면 `/login` · JSON `/api/v1/auth/*`)**
1. `GET /api/v1/auth/csrf`(또는 `/login` 화면) → 로그인 전 CSRF 값(`__Host-csrf` 쿠키와 같은 값).
2. `POST /api/v1/auth/login` → 실패는 사유와 상관없이 같은 문구·같은 시간(없는 아이디도 가짜 해시로 검증). 성공하면 `__Host-sid` 쿠키
   (Secure, HttpOnly, SameSite=Strict, Path=/, 최대 8시간) — **2단계가 필요하면 이 세션은 2단계 등록·확인·로그아웃만** 된다.
3. 2단계: 처음이면 `/mfa` 에서 QR(otpauth, SVG) → 앱 코드로 확인 → **복구 코드 10개를 한 번만 보여 줌**. 이후 로그인은 코드 또는 복구 코드.
   완료하면 새 토큰(세션 고정 방지).
4. 임시 비밀번호 계정은 `/password` 에서 바꾸기 전까지 다른 것을 못 한다. 바꾸면 그 사용자의 세션이 모두 끊기고 새 토큰 1개.
5. 쓰기 요청(POST·PATCH)은 CSRF 필수: 헤더 `X-CSRF-Token` 또는 폼 `csrf` = HMAC(세션 토큰). `Origin` 이 있으면 `https://localhost:8443` 이어야 하고
   (`null` 도 거부) `Sec-Fetch-Site: cross-site` 는 거부. 거부하면 서버 로그에 종류만 `거부 bad_origin|csrf 메서드 경로`(토큰·Origin 값 없음).
6. 로그아웃은 DB 에서 즉시 폐기. 내 세션 목록·다른 세션 끊기: `/api/v1/me/sessions`.
- 비밀번호 정책(`api/app/passwords.py`): 12~128자, argon2id(t=3, m=64 MiB, p=4), 흔한 비밀번호(목록 + 연속 문자 제거 후 6자 미만) 거부,
  아이디·이름이 들어가면 거부, 공백·제어 문자 거부. 해시 계산은 동시에 4개까지(메모리 상한).

**엔드포인트 요약** (역할별 허용은 `tests/test_api.py::test_role_matrix`)
| 경로 | 누가 |
|---|---|
| `/api/v1/auth/*`, `/api/v1/me`, `/api/v1/me/password`, `/api/v1/me/sessions` | 로그인한 사람 전부 |
| `/api/v1/departments`, `/assets`, `/assets/{id}`, `/assets/{id}/vulnerabilities`, `/events`, `/events/{id}`, `/vulnerabilities`, 이벤트 처리 동작(아래 2-3) | 4역할 — 보이는 범위는 DB(RLS)가 정한다. DEPT_USER 는 자기 부서만, IP 는 NULL |
| `/api/v1/admin/users` (목록·생성·수정·비활성화·활성화·비밀번호 초기화·2단계 초기화·잠금 해제), `/docs`, `/openapi.json` | ADMIN |
- `vulnerabilities` 는 svc_api 에 테이블 권한이 없다 → **V053 `fn_api_vulnerabilities()`**(SECURITY DEFINER): ADMIN·ANALYST·MANAGER 는 전체,
  DEPT_USER 는 자기 부서 자산에 걸린 취약점(asset_vulnerabilities·이벤트)만, 세션이 없으면 0행.
- 다른 부서 자산·이벤트 번호를 직접 넣으면 404(없는 것과 같다).

**비밀 파일** (전부 `.gitignore`. 600. 화면·로그에 내지 않는다)
| 파일 | 만드는 법 | 잃으면 |
|---|---|---|
| `secrets/pgpass_api` | `bootstrap_role_passwords.py --roles svc_api svc_auth --pgpass-file secrets/pgpass_api --pgpass-host db --pgpass-port 5432 --no-print` | 같은 명령으로 다시 → `docker compose up -d --force-recreate api` |
| `secrets/api_mfa_key` | `bash scripts/gen_api_keys.sh` (`1:base64url(32바이트)`) | **모든 사용자의 2단계를 다시 등록해야 한다** → 비밀번호 관리자에 사본 |
| `secrets/api_hmac_key` | 같은 스크립트 | 다시 만들면 된다(없는 아이디 HMAC 이 이어지지 않고, 열려 있는 폼만 새로 고침) |
| `deploy/certs/api.crt`, `api.key` | 같은 스크립트(기존 개발용 CA 로 발급, SAN localhost·127.0.0.1, 825일). 다시 발급 `--renew-cert` | 다시 발급 → `docker compose restart api` |
- svc_api·svc_auth 비밀번호는 `secrets/pgpass`(다른 서비스 role)와 **섞지 않는다** — `pgpass_container` 등으로 파생될 때 따라가지 않게.
- `api_mfa_key` 교체: 새 줄(`2:…`)을 **맨 위에** 추가하고 옛 줄은 남긴다 — 새로 등록하는 비밀키는 첫 줄 키로, 옛 암호문은 번호로 찾아 푼다.
- **리눅스 호스트로 옮길 때**: Docker Desktop(맥)은 바인드한 secret 파일을 읽는 uid 의 것으로 보여 600 이어도 읽힌다. 리눅스에서는
  `sudo chown 10001:10001 secrets/pgpass_api secrets/api_mfa_key secrets/api_hmac_key deploy/certs/api.key` 가 필요하다.

**브라우저가 인증서를 믿게 하기** (자동으로 하지 않는다 — 사용자가 고른다)
- 그냥 열면 "안전하지 않음" 경고가 뜬다. 경고를 넘기지 말고, 개발용 CA 를 **로그인 키체인에** 직접 신뢰로 넣는다:
  `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db deploy/certs/ca.crt`
  (이 CA 키 `deploy/certs/ca.key` 를 가진 사람은 이 맥이 믿는 어떤 사이트 인증서든 만들 수 있게 된다 — 키는 이 맥 밖으로 내보내지 않는다.
   빼기: 키체인 접근 → 로그인 → `security_db dev CA` 삭제.)

**첫 관리자 만들기 · 복구 (`scripts/api_admin.py`, 맥에서 사용자가 직접)**
```
python scripts/api_admin.py create-admin --login <아이디> --name "<이름>"    # 비밀번호 두 번(화면에 안 보임)
python scripts/api_admin.py status                                         # 관리자 목록·잠김·2단계·세션 수
python scripts/api_admin.py recover --login <아이디> --unlock               # 관리자 전원 잠김
python scripts/api_admin.py recover --login <아이디> --reset-mfa            # 2단계 기기 분실 → 다음 로그인 때 다시 등록
python scripts/api_admin.py recover --login <아이디> --password             # 비밀번호 분실(잠금도 함께 풂)
python scripts/api_admin.py recover --login <아이디> --activate             # 비활성화된 관리자
```
- 비밀번호는 getpass 로만 받는다(인자·환경변수 없음). 정책은 API 와 같은 코드. 기본 접속은 운영 `localhost:5434`(postgres, TLS verify-full,
  비밀번호는 `secrets/postgres_password` → `.env`) — 5432·5433 은 거부. 한 일은 `auth_events`(`detail.via = api_admin.py`)에 남고
  recover 는 그 사용자의 세션을 모두 끊는다. 활성 관리자가 이미 있으면 `create-admin` 은 `--additional` 이 있어야 한다.
- 일반 사용자는 관리자가 API(`/api/v1/admin/users`)로 만든다: 관리자가 정책에 맞는 **임시 비밀번호**를 정해 전달 → 사용자가 첫 로그인 때 바꾼다.

**운영**
```
docker compose up -d api                      # 기동(이미지: docker compose build api)
docker compose ps api                         # (healthy)
curl --cacert deploy/certs/ca.crt https://localhost:8443/healthz
docker compose logs --tail 50 api             # 요청 로그: 메서드 경로 상태 ms
```
- 바깥 감시(`docker_watch.py`)가 `security-db-api` 도 본다. 인증 기록 정리 잡 `purge_auth_events`(03:20, svc_maintenance).
- 시험: `tests/test_api.py`(db-test 의 `security_db_pytest_api`), **실제 브라우저 `tests/test_api_browser.py`**(Playwright Chromium — 폼을 끝까지 눌러 봄, Chromium 없으면 실패: `python -m playwright install chromium`, 끄기 `SKIP_BROWSER_TESTS=1`), 컨테이너 스모크 `scripts/ci_api_smoke.sh`(db-test 의 일회용 DB,
  분리된 네트워크 — 운영 db 에 닿지 않음). 운영 DB 에는 시험 계정·세션을 만들지 않는다.

## 이벤트 처리 흐름 (2-3) — V054, `api/app/routes_cases.py`, 2026-12-27

**상태** (`event_cases.state`, 이벤트당 1행) — `security_events.status` 는 3값 그대로 두고 DB 가 맞춰 둔다
| 처리 상태 | 뜻 | `security_events.status` |
|---|---|---|
| `NEW` 신규 | 담당자 없음 | OPEN |
| `ASSIGNED` 배정됨 | 담당자 있음, 아직 손대지 않음 | IN_PROGRESS |
| `IN_PROGRESS` 조치 중 | 담당자가 조치 시작 | IN_PROGRESS |
| `PENDING_REVIEW` 확인 대기 | 완료 요청(COMPLETION) 또는 종료 제안(CLOSE_PROPOSAL) | IN_PROGRESS |
| `CLOSED` 종료 | 사유 FIXED·FALSE_POSITIVE·DUPLICATE·RISK_ACCEPTED | RESOLVED |

```
신규 ─배정/맡기→ 배정됨 ─조치 시작→ 조치 중 ─(조치 등록 ≥1)완료 요청→ 확인 대기 ─종료→ 종료
  └──────────────┴─────────────┴─종료 제안(오탐·중복·위험 수용)──↗     │돌려보내기→ 조치 중(담당자 없으면 신규)
  └──────────────┴─────────────┴─바로 종료(LOW·MEDIUM)────────────────────────→ 종료 ─다시 열기→ 신규·배정됨
```

**누가 무엇을** (DB 함수가 세션 사용자로 판단. 표에 없는 조합은 모두 거부. MANAGER 는 조회만)
| 동작 · API (`POST /api/v1/events/{id}/…`) | 상태 | 할 수 있는 사람 |
|---|---|---|
| 배정·재배정 `assign` | 신규·배정됨·조치 중 → 배정됨 | ADMIN, ANALYST. 대상은 활성 ADMIN·ANALYST 또는 그 자산 부서의 활성 DEPT_USER |
| 스스로 맡기 `claim` | 신규 → 배정됨 | ADMIN, ANALYST |
| 조치 시작 `start` | 배정됨 → 조치 중 | 담당자 |
| 조치 등록 `responses` | 조치 중(유지) | 담당자. `request_id`(uuid) 필수 — 같은 값으로 다시 보내면 한 번만 등록 |
| 완료 요청 `request-review` | 조치 중 → 확인 대기 | 담당자, 이번 조치 시작 뒤 조치 1건 이상 |
| 종료 제안 `propose-close` | 신규·배정됨·조치 중 → 확인 대기 | ADMIN, ANALYST. 사유 오탐·중복(원본 번호)·위험 수용 + 설명 |
| 종료 `close` | 확인 대기 → 종료 | ADMIN, ANALYST. **HIGH·CRITICAL 은 이 건에 조치·완료 요청·종료 제안을 한 적이 있는 사람이 아니어야 함**. 위험 수용은 ADMIN 만 |
| 바로 종료 `close-now` | 신규·배정됨·조치 중 → 종료 | ADMIN, ANALYST. LOW·MEDIUM 만, DEPT_USER 가 조치한 적 없는 건만. 위험 수용은 ADMIN 만 |
| 돌려보내기 `send-back` | 확인 대기 → 조치 중(담당자가 더는 맡을 수 없으면 신규) | ADMIN, ANALYST, 사유 필수 |
| 다시 열기 `reopen` | 종료 → 신규(또는 담당자를 주면 배정됨) | ADMIN, ANALYST, 사유 필수 |
- 등급은 **종료하는 순간의 값**으로 본다. svc_api 는 등급·상태·처리 건·이력·조치를 직접 쓸 권한이 없다(함수 `fn_case_*` 만).
- 모든 쓰기는 `version` 을 받는다(상세의 `case.version`). 그새 바뀌었으면 409 `version_conflict`.
- 응답: 볼 수 없음 404 · 권한 403 `forbidden` · 상태 409 `invalid_state` · 충돌 409 `version_conflict` · 입력 400 `invalid_input`/422. 사유·조치 ≤2000자.
- 중복: 원본은 있는 이벤트, 자기 자신 아님, 원본을 따라가 이 이벤트로 돌아오면(순환) 거부.
- 조회: `GET /events?case_state=…&assignee=me|none|<id>&pending_review=true`, `GET /events/{id}` 에 `case`·`history`·`responses`·`allowed_actions`(지금 이 사람이 할 수 있는 동작),
  `GET /events/{id}/assignees`(ADMIN·ANALYST). DEPT_USER 는 자기 부서 건만, 사람은 **표시 이름만**(아이디·역할·부서 없음).
- 담당자가 비활성화·역할 변경·부서 이동되거나 자산 부서·이벤트 자산이 바뀌어 더는 맡을 수 없으면 배정됨·조치 중 건은 신규로 돌아가고 이력에 `AUTO_UNASSIGN`(사유 코드)이 남는다. 확인 대기 건은 그대로 두고 돌려보낼 때 신규로.
- 이력 `event_case_history` 는 덧붙이기만(UPDATE·DELETE·TRUNCATE 거부). 처리 건 변경은 `audit_log` 에도 실제 사용자(`app_user_id`)로.
- V054 이전 이벤트: OPEN→신규, IN_PROGRESS→조치 중, RESOLVED→종료로 옮기고 `legacy=true`(담당자·종료 사유는 지어내지 않고 비워 둠). 흐름 동작을 한 번 하면 false.
- `responses.staff_id` 는 이제 NULL 가능 — 직원(`staff_id`) 또는 앱 사용자(`app_user_id`) 중 하나는 있어야 한다. 합성 생성기는 예전처럼 직원으로 넣는다.
- 시험: `tests/test_event_cases_db.py`(4역할 × 10동작 × 5상태 표 등), `tests/test_api_cases.py`.

## 취약점 처리 흐름 + 처리 기한 (2-4) — V055, `api/app/routes_vulns.py`, `scripts/deadline_job.py`, 2026-12-28

**단위는 자산 × 취약점**(`vuln_cases`, `asset_vulnerabilities` 1행당 1행). 상태 5개·동작 10개·누가 무엇을 은 위 2-3 표와 **같다**
(두 흐름이 같은 규칙 함수 `fn_flow_rule` 을 쓴다). API 는 `POST /api/v1/assets/{asset_id}/vulnerabilities/{vuln_id}/…`(assign·claim·start·responses·
request-review·propose-close·close·close-now·send-back·reopen), 함수는 `fn_vcase_*`. 다른 점:
| | 이벤트 | 취약점 |
|---|---|---|
| 종료 사유 | 수정·오탐·중복·위험 수용 | 수정·오탐·위험 수용 (중복 없음) |
| `asset_vulnerabilities.status` | — | 종료+수정 → `PATCHED`, 종료+위험 수용 → `ACCEPTED_RISK`, 종료+오탐 → **`FALSE_POSITIVE`(새 값)**, 그 밖 → `OPEN`. DB 가 맞춰 두고, 다른 값으로 직접 바꾸면 거부(55000) |
| 위험 수용 | ADMIN 만 | ADMIN 만 + **만료일 `accept_until` 필수**(내일 ~ 오늘+90일, KST). 지나면 자동으로 다시 열림 |

**다시 발견될 때**(KISA 가져오기가 새 점검 회차 `scan_run_id` 로 같은 항목을 넣을 때 — 가져오기는 이제 상태를 건드리지 않는다)
| 지금 | 결과 | 이력 |
|---|---|---|
| 종료(수정) | 다시 열림(신규, 새 기한) | `AUTO_REOPEN redetected_after_fix` |
| 종료(오탐), 관측값 같음 | 그대로 | `REDETECTED false_positive_kept` |
| 종료(오탐), 관측값 바뀜 | 다시 열림 | `AUTO_REOPEN redetected_detail_changed` |
| 종료(위험 수용) | 그대로(만료일까지) | `REDETECTED risk_accepted_kept` |
| 열린 상태 | 그대로 — **기한을 늘리지 않음**, 마지막 발견 시각만 | 없음 |
- 같은 회차를 다시 넣으면 아무 일도 없다. 나중 점검에 안 나와도 **자동으로 닫지 않는다** — 상세 `scan.not_in_later_scan_since` 로만 보여 준다.

**처리 기한** — 정책은 `deadline_policy`·`deadline_settings` 한 곳(바꾸면 `audit_log`, 바꾸는 API 없음 — postgres 로만)
| 등급 | 취약점(날짜) | 이벤트(시각) |
|---|---|---|
| CRITICAL | 7일 | 1일 |
| HIGH | 30일 | 3일 |
| MEDIUM | 90일 | 7일 |
| LOW | 180일 | 14일 |
- 취약점: 회차 시작일(KST) + 기간의 **그날 끝(다음 날 00:00 KST)까지**. EPSS 백분위 **≥ 0.95** 면 한 등급 위 기한(CRITICAL 은 7일 그대로). 등급은 우리 `vulnerabilities.severity`.
- 이벤트: 들어온 시각 + 기간. **`[SIM]` 이벤트, V055 이전 이벤트, 처음부터 흐름 밖(OPEN 아님)으로 들어온 이벤트는 기한 없음**(`has_deadline=false`).
- 회차: 처음 열릴 때·다시 열릴 때 새로 센다. 배정·재배정·돌려보내기·재발견으로는 바뀌지 않는다. 처음 발견일(`first_seen_on`)은 따로 남는다.
- 등급·EPSS 가 바뀌면 **줄어들기만**: min(지금 기한, 바뀐 날 + 짧은 기간). 실제로 줄었을 때만 이력 `DEADLINE_SHORTENED`. 늘어나지 않는다.
- 종료하면 이력에 `on_time`(기한 안에 끝냈는지)이 남는다 — 통계의 준수율.
- 위험 수용 만료: 만료일 다음 날 00:00 KST 를 새 회차 시작으로 다시 열림(`AUTO_REOPEN risk_acceptance_expired`). 잡이 늦게 돌아도 같은 시각으로 센다.
- V055 적용 때 있던 열린 취약점 33건은 **적용일부터** 센다(시드 데이터 발견일 기준이면 전부 초과). 기존 위험 수용 3건은 만료일 기록이 없어 **적용일 + 90일(2027-03-28)**로 정했다(사용자 결정, 이력 `LEGACY_EXPIRY_SET`).
- 기한 연장 기능은 없다.

**조회**
- `GET /api/v1/vulnerability-cases?state=&assignee=me|none|<id>&pending_review=&deadline=overdue|due_soon&severity=&source=&asset_id=&department=`
- `GET /api/v1/assets/{a}/vulnerabilities/{v}` — `case.deadline{due_date, due_at, period_days, basis_severity, epss_bump, overdue, due_soon, met}`, `scan`, `history`, `responses`, `allowed_actions`
- 이벤트 목록·상세에 `has_deadline`·`due_at`·`overdue`·`due_soon`, 목록 필터 `deadline=overdue|due_soon|none|any`. `/assets/{id}/vulnerabilities` 에 처리 상태·기한.
- `GET /api/v1/stats/cases?sim=all|exclude&days=` — 이벤트·취약점 각각 상태별·부서별·초과·임박·준수율. **볼 수 있는 범위로만** 센다(DEPT_USER 는 자기 부서).

**잡** (role `svc_deadline` — 세 함수 EXECUTE 만, 테이블 직접 권한 없음, 연결 2 · 60s)
| 잡 | 주기 | 하는 일 |
|---|---|---|
| deadline_refresh | 매시 35분 | 위험 수용 만료 처리 + 열린 건 기한 다시 맞춤(줄이기만) |
| deadline_digest | 매일 09:00 (밀리면 catchup) | refresh 후 요약 1건: 초과·24시간 안 건수 + 급한 순 5건(번호·자산 이름·등급·기한, IP 없음). **해당 없으면 보내지 않고 기록도 없음.** 하루 1건(`alert_log` `DEADLINE_DIGEST`, 키 `digest:<KST 날짜>`). 어느 채널로도 못 보냈으면 exit 1 이고 다음 실행 때 다시 보냄 |
```
docker compose exec -u app scheduler /app/scripts/run_job.sh deadline_refresh
docker compose exec -u app scheduler /app/scripts/run_job.sh deadline_digest
```
- **끄기**: `deploy/worker/crontab` 의 두 줄을 주석 처리 → `docker compose build scheduler && docker compose up -d --no-deps scheduler`, 그리고 `scripts/healthcheck.py` `JOB_PERIODS`·`scripts/catchup.sh` `TARGETS` 에서도 빼야 FAIL·밀린 실행이 안 생긴다.
  기한 계산 자체(트리거)는 DB 안이라 잡을 꺼도 계속된다 — 만료 처리와 알림만 멈춘다.
- role 비밀번호(처음 한 번): `bootstrap_role_passwords.py --roles svc_deadline --pgpass-file secrets/pgpass --pgpass-host localhost --pgpass-port 5434 --save-to-file secrets/<파일> --no-print`
  → `--derive-pgpass localhost:5434 db:5432 --derive-roles svc_deadline --derive-out <임시>` 의 그 줄만 `secrets/pgpass_container` 에 덧붙임(파일 전체를 다시 만들지 않는다).
- 새 잡을 넣고 scheduler 를 다시 띄우면 **첫 실행 기록이 생기기 전에 healthcheck 가 돌면 `jobs` FAIL** 이 한 번 난다 — 다시 띄운 직후 두 잡을 손으로 한 번 돌린다(2-4 적용 때 FAIL·복구 알림 1쌍이 나감).
- 시험: `tests/test_vuln_cases_db.py`(4역할 × 10동작 × 5상태 표, 재발견, 기한·EPSS 경계·KST 자정, 만료·요약), `tests/test_api_vulns.py`(흐름·집계 범위·잡 스크립트, 가짜 notify).

## 종료 확인 규칙 회차 기준 + 잠금 순서 (2-5A) — V056, 2026-12-28

- **회차**: HIGH·CRITICAL 의 "조치·제안한 사람은 종료 못 함"과 "부서 담당자가 조치한 건은 확인 절차"는 **이번 회차**(마지막 다시 열기 뒤)만 본다.
  경계는 시각이 아니라 이력 번호 `history_id`(같은 시각이어도 순서가 정해짐) — 이벤트는 `REOPEN`, 취약점은 `REOPEN`·`AUTO_REOPEN`(수정 뒤 재발견·오탐 관측값 변경·위험 수용 만료).
  배정·재배정·돌려보내기·`REDETECTED`(유지)는 회차를 바꾸지 않는다. 이력이 생기기 전(2-3 이전) 조치는 첫 회차로 본다. 혼자 조치하고 혼자 종료하는 새 길은 없다(시험).
- **잠금 순서 = 감사 체인 잠금(45170047) → 대상 행 → 처리 건**. 처리 동작 입구 20개(`fn_case_*`·`fn_vcase_*`)·`fn_vcase_expire_acceptances`·`fn_deadline_refresh`·관리 함수 입구(`fn_admin_require`)가 맨 먼저 체인 잠금을 잡고,
  감사 대상이 아니지만 처리 건으로 이어지는 표 4개(`asset_vulnerabilities`·`vulnerabilities`·`nvd_cve_details`·`assets`)에는 문장 단위 트리거로 같은 잠금. 감사 표 7개는 V047 부터 있던 문장 트리거.
- 고친 교착(db-test 재현 → V056 뒤 0): 비활성화 ↔ 그 사용자의 조치, threatlink 식 UPDATE ↔ 같은 이벤트 배정, 만료 12건 ↔ 다시 열기, KISA 가져오기 ↔ 같은 취약점 맡기.
  등급 변경은 2개 자산으로는 재현 안 됨 — PL/pgSQL FOR 커서가 10행씩 미리 읽어 10행 이하면 체인 잠금 전에 행 잠금이 끝나기 때문(11행부터 같은 모양).
- 체인 잠금을 오래 쥐는 것: `threatlink` 가 임베딩 계산(건당 약 40 ms) 동안 쥐고 있던 것을 계산 뒤 UPDATE 로 바꿈(20건 기준 맡기 대기 892 ms → 10 ms). 전체 이벤트 일괄 UPDATE 는 쥐는 동안 다른 처리가 기다린다(3,800건 333 ms) — 일회성 작업은 한산할 때.
- 시험: `tests/test_cycle_lock_db.py`(회차 규칙 5, 재현 교착 4가지, 8스레드 8초 섞어 돌리기 — 교착 0·체인 0·상태 불일치 0).

## 웹 화면 (2-5B) — V057, `api/app/pages_work.py`·`pages_admin.py`, 2026-12-28

https://localhost:8443 — 로그인하면 **할 일**로. JavaScript 없음(CSP 그대로), 밝게·어둡게는 시스템 설정, 폰 너비(375px)에서 가로 넘침 없음. 외부 글꼴·CDN 없음.

| 메뉴 | 주소 | 내용 |
|---|---|---|
| 할 일 | `/todo` | 내 담당 · 내가 종료할 수 있는 확인 대기 · 기한 초과·임박(24시간) · 담당자 없음 + 숫자. 매니저는 요약만(조회), 부서 담당자는 내 담당 위주. `[SIM]` 은 기본으로 빼고(숫자도 같은 규칙) 뺀 건수를 적음 — `?sim=show` |
| 이벤트 | `/events`, `/events/{id}` | 거르기(상태·심각도·담당·기한·부서·자산·합성) — 주소에 남음, 50건씩. 상세: 내용·자산·기한·담당·조치·이력(시간순)·할 수 있는 일 |
| 취약점 | `/vulns`, `/vulns/{asset}/{vuln}` | 자산×취약점 처리 건. 위험 수용은 날짜 입력(내일 ~ 90일) |
| 현황 | `/stats` | `/stats/cases` 를 표 + 막대(`<meter>`). "내가 볼 수 있는 범위만" 명시 |
| 사용자 관리 | `/admin/users`(ADMIN) | 목록·만들기·이름/역할/부서·비활성화·비밀번호/2단계 초기화·잠금 해제 |
| 내 정보 | `/me` | 내 세션(끊기)·비밀번호 변경·2단계 켜기(선택) |

- **화면과 JSON 은 같은 DB 함수**: 읽기는 `routes_data`·`routes_vulns` 함수를 그대로 부르고, 쓰기는 `fn_case_*`·`fn_vcase_*`·`fn_admin_*`. 버튼은 `allowed_actions` 에 있는 것만,
  못 하는 중요한 이유(다른 사람이 종료해야 함·위험 수용은 관리자만·바로 종료 불가·조치를 먼저 등록·조회만·담당자만)는 `fn_case_blocked`/`fn_vcase_blocked`(V057, 규칙 함수 그대로)로 글로 보여 준다.
- **쓰기 뒤 303**(새로 고침해도 다시 안 보냄). 조치 등록은 화면을 그릴 때 만든 요청 번호를 함께 보내 같은 번호는 한 번만(두 번 누르기·뒤로 가기). 종료·바로 종료·비활성화는 **확인 화면**을 거친다.
  버전이 바뀌었으면(409) 새로 불러온 상태와 함께 **입력한 글을 그대로** 돌려준다.
- **이스케이프**: 저장된 글자(설명·조치·사유·표시 이름·관측 내용)는 전부 이스케이프. `safe` 는 서버가 만든 QR SVG 하나뿐. 시험: `<script>`·`onerror`·따옴표가 글자로 보이고 실행되지 않음.
- **사용자 관리 재확인(V057)** — 사용자 만들기·**역할 변경**·비밀번호 초기화·2단계 초기화는 같은 폼에서 **내 현재 비밀번호를 다시 입력**해야 한다.
  0. (V065 부터 1·2 는 DB 가 확인: `fn_auth_password_begin` → `fn_auth_reauth_finish`)
  1. 앱이 argon2 로 확인. 틀리면 `fn_auth_reauth_failed`(2-2A 규칙 — 로그인 실패와 같이 세어 5번이면 잠금·세션 종료).
  2. 맞으면 `fn_auth_reauth_ok`(svc_auth)가 **이 세션**에 `app_sessions.reauth_at` 을 남김.
  3. 위 4가지 관리 함수가 `fn_admin_consume_reauth()` 로 5분 안의 표시를 **지우고** 진행, 없으면 42501 `reauth_required`. → JSON 으로 바로 불러도 DB 가 거부한다.
  JSON 쓰는 법: `POST /api/v1/auth/reauth {"password": …}` → 5분 안에 민감한 동작 **1번**. 이름·부서 변경·비활성화·활성화·잠금 해제는 재확인 없이.
  (관리 함수가 다른 이유로 실패하면 트랜잭션과 함께 표시도 되돌아가 5분 안에서 남는다.)
- **자기 자신**: 자기 비활성화·역할 변경·관리 경로로 자기 비밀번호·2단계 초기화는 DB 가 거부(409 `self_action`) — 자기 비밀번호는 `/me` 에서. **마지막 관리자** 보호(V051)는 그대로. 화면은 버튼 대신 이유(`fn_admin_target_flags`).
- **임시 비밀번호**는 관리자가 입력하고 화면·주소·로그에 다시 나오지 않는다(오류 뒤에도 빈 칸, POST 본문만, 요청 로그는 경로·상태만).
- 응답 시간(db-test, 이벤트 5,000건 · 확인 대기 600건, 중앙값): 할 일 분석가 190~390 ms·매니저 85 ms·부서 담당자 40 ms, 목록 20~35 ms, 현황 20~45 ms.
  할 일의 '내가 종료할 수 있는 확인 대기'는 건마다 규칙 함수(`fn_case_can`, COST 1000)를 부르므로 확인 대기가 수천 건이 되면 느려진다.
- 시험: `tests/test_api_web_pages.py`(TestClient 20), `tests/test_api_web_browser.py`(Chromium 4 — 4역할 흐름·위험 수용·사용자 만들기 → 첫 로그인 → 2단계·좁은 화면/키보드/라벨). 스크린숏 `WEB_SCREENSHOTS=1 bash scripts/run_tests.sh -k web_browser` → `screenshots/2-5_*.png`.

## 대시보드 평소 끄기 + 로그인 이상 알림 (2-6B) — V059, `compose.yaml`·`scripts/login_watch.py`, 2026-12-28

**대시보드(Streamlit, 8501)는 평소에 꺼 둔다**(사용자 결정) — 공용 비밀번호 하나로 모든 부서 데이터가 보이고 2단계 인증이 없어 앱의 권한 구분을 우회한다.
compose 의 profile `dashboard` 에만 있어 `docker compose up -d` 로는 뜨지 않는다.
```
docker compose --profile dashboard up -d dashboard     # 켜기 (http://127.0.0.1:8501)
docker compose stop dashboard                          # 끄기
```
- 켜 둔 채 잊지 않게: `DASHBOARD_MAX_RUNTIME`(기본 `8h`)이 지나면 스스로 멈춘다(`timeout`, 종료 코드 124). `restart: "no"` 라 Docker·맥을 다시 켜도 살아나지 않는다.
- 바깥 감시(dockerwatch)는 꺼진·없는 대시보드를 장애로 보지 않고(`containers OK … 꺼 둠: dashboard`), 켜져 있을 때만 healthy 를 본다. 헬스체크는 원래 대시보드를 보지 않는다.

**로그인 이상 알림**(사용자 결정 — 알리기만, 로그인은 막지 않음)
| 상황 | 기준 | 같은 상황 |
|---|---|---|
| 실패 몰림 | 지금부터 15분 안 `LOGIN_FAIL`+`MFA_FAIL` **20회 초과**(없는 아이디 포함) | 몰린 상태가 이어지는 동안 1번(`login_alert_state`). 기준 이하로 내려가면 알림 없이 표시만 내림 → 다시 몰리면 새 알림 |
| 관리자 잠김 | 지금 ADMIN 인 계정의 `LOCKED` 가 15분 안 | 같은 계정이 그 앞 1시간 안에도 잠겼으면 같은 상황 |
- 잡 `loginwatch`(5분, role `svc_loginwatch` — 함수 2개 EXECUTE 만). 판단은 `fn_login_alert_claim()`, 보낸 뒤 `fn_login_alert_mark()`. 기록은 `alert_log` `LOGIN_ANOMALY`.
- **끝났다는 알림은 없다.** 늦게 돌아도(맥이 자다 깸) 언제나 '지금부터 15분 전'까지만 보므로 지난 일을 새 일처럼 보내지 않는다. 못 보낸 알림은 15분 안이면 다음 실행이 다시 보내고(exit 1), 지나면 버린다.
- 본문은 건수·계정 수·없는 아이디 수·2단계 실패 수, 관리자 잠김은 사용자 번호와 시각뿐 — **아이디 원문·비밀번호·토큰·주소 없음**.
- 수동 실행: `docker compose exec -u app scheduler /app/scripts/run_job.sh loginwatch` (`--dry-run` 은 `python scripts/login_watch.py --dry-run`).
- 끄기: `deploy/worker/crontab` 의 `loginwatch` 줄을 막고 worker 이미지 재빌드 → scheduler 재시작, `scripts/healthcheck.py` `JOB_PERIODS` 에서도 뺀다.
- role 비밀번호(처음 한 번): 2-4 의 `svc_deadline` 과 같은 방법(`--roles svc_loginwatch` → `--derive-roles svc_loginwatch` 그 한 줄만 `secrets/pgpass_container` 에 덧붙임).
- 기준을 바꾸려면 새 마이그레이션으로 `fn_login_alert_window()`·`fn_login_alert_threshold()` 를 바꾼다.
- 시험: `tests/test_login_watch_db.py`(20/21회 경계·2단계 실패 포함, 몰림 1번·끝남 무알림·다시 몰림, 16분 전 기록 무시·오래된 미발송 버림, 재시도, 관리자 잠김 1시간 규칙·다른 역할 무알림, 본문에 아이디·주소 없음, role 최소권한, 잡 스크립트 가짜 notify),
  `tests/test_docker_watch.py`(대시보드 꺼짐 OK, 다른 컨테이너는 그대로 FAIL).

## 보안 점검 고친 것 (2-6C) — V060, `api/app/serve.py`·`main.py`, 2026-12-28

결과 전체: `reports/security_review_2-6C.md`. 다시 해 보기: `scripts/pentest_env.sh up` → `scripts/pentest_probe.py` → `scripts/pentest_env.sh down`
(db-test 와 내부 전용 네트워크만. **이 환경을 띄운 동안 `run_tests.sh` 를 돌리지 않는다** — 끝날 때 db-test 를 지워 환경의 DB 가 사라진다).
- **API 실행**: 이미지 CMD 가 `python -m app.serve`(uvicorn 명령줄 대신).
  - 요청을 10초 안에 다 보내지 않는 연결은 끊는다(`API_RECEIVE_DEADLINE`).
  - 동시 처리 상한은 연결이 아니라 **처리 중인 요청 64개**, 비밀번호 해시 경로는 따로 **16개**. 넘으면 503 "잠시 뒤에 다시 하세요."
- **오류 응답**: DB 의 DataError(글자 속 NUL 등)는 400, NoDataFound 는 404(처리 중 세션이 끊긴 경우 포함). 로그에 남기는 경로의 제어 문자는 `\xNN`.
- **V060**: `fn_purge_auth_events` 는 1년 미만, `fn_purge_job_runs` 는 90일 미만을 거부한다(22023). 잡은 기본값을 써서 그대로 돈다.
- **API 이미지**: setuptools·wheel 을 지운다(실행에 필요 없음, Trivy 의 빌드용 패키지 취약점).

### 키 교체 (db-test 일회용 환경에서 직접 해 봄, 2026-12-28)
| 키 | 순서 | 영향 |
|---|---|---|
| `secrets/api_mfa_key` | 1) 새 줄 `<새 번호>:<새 키>` 를 **맨 위에** 넣고 옛 줄은 둔다 → `docker compose restart api`<br>2) `PGHOST=localhost PGPORT=5434 PGUSER=postgres PGDATABASE=security_db PGPASSFILE=… .venv/bin/python scripts/rekey_mfa.py --key-file secrets/api_mfa_key` (미리 보기) → 같은 명령에 `--apply`<br>3) "키 번호별 행" 에 옛 번호가 없으면 옛 줄을 지우고 → `docker compose restart api` | 없음(로그인한 세션 유지, 2단계 다시 등록 불필요). 키 파일 사본은 비밀번호 관리자에 |
| `secrets/api_hmac_key` | 새 값으로 바꾼다(`gen_api_keys.sh` 는 있으면 그대로 두므로 직접 32바이트 base64) → `docker compose restart api` | 세션은 유지. 열려 있던 화면의 폼만 한 번 새로 고침. 없는 아이디 HMAC 이 이어지지 않음 |
| 서비스 role 비밀번호 | `bootstrap_role_passwords.py --roles <role> …`(위 「API 서버」·2-4 와 같은 방법) → 해당 pgpass 파일 → 그 컨테이너 재시작 | 재시작 전에는 열린 연결로 계속 돈다 |
- 파일을 바꿀 때는 **같은 파일을 덮어쓴다**(편집기·`>`). 새 파일로 바꿔치기(`mv`)하면 bind mount 된 컨테이너에는 옛 내용이 보인다.

## 데이터 출처 (3-1) — V061, 2026-12-28

- **출처 목록** `data_sources`: 종류 3가지 — `COLLECTED`(수집·실제) / `EXAMPLE`(손으로 적은 예시) / `SYNTHETIC`(합성).
  `writer_role` = 그 출처로 넣을 수 있는 유일한 계정. 목록은 바꾸거나 지울 수 없다(새 출처는 새 마이그레이션으로).

  | 출처 | 종류 | 넣는 계정 | 무엇 |
  |---|---|---|---|
  | `example_seed` | 예시 | 없음(마이그레이션만) | 이벤트 42건(V001 4·V009 26·V034 12), 자산 14개, 자산×취약점 27행 |
  | `synthetic_generator` | 합성 | `svc_event_ingest` | `generate_synthetic_events.py` 의 이벤트(설명 `[SIM]`) |
  | `kisa_u_scan` | 수집 | `svc_kisa_import` | KISA-U 점검 대상 자산(지금 1개: 노트북의 시험용 Ubuntu 컨테이너를 2026-09-07 한 번 점검) |
- `security_events.source_code`·`assets.source_code`: NOT NULL, **기본값 없음**(안 적으면 실패), 넣은 뒤 바꿀 수 없음,
  넣는 계정은 자기 출처로만(superuser 만 예외). `svc_event_ingest` 는 합성 출처 + `[SIM]` 설명 **둘 다** 맞아야 넣는다.
- 자산×취약점은 칸을 더하지 않았다: `scan_run_id` 가 있으면 실제 점검 결과(14행), 없으면 예시(27행).
- 처리 기한: 새 이벤트 중 **종류가 수집인 것만**. 예시·합성은 기한 없음. 기존 건의 기한은 바꾸지 않았다.
- `security_events.ingested_at`: DB 에 들어온 시각. V061 이전 행은 적용 시각(2026-12-28 20:28)이 들어 있다(진짜 입력 시각 아님).
- 화면·JSON 거르기 `kind=real|example|synthetic|all`(기본 real). 옛 `sim=` 도 받는다(hide·exclude→real, show·all→all, only→synthetic).
- 새 수집기를 붙일 때: 새 마이그레이션으로 `data_sources` 에 (출처, `COLLECTED`, 전용 계정) 1행 + 그 계정에 INSERT 권한.
  수집기는 INSERT 에 `source_code` 를 적는다. 시험은 시험 DB 에만 있는 `pytest_collected`(conftest)를 쓴다.

### 합성 생성(synth) — 3-1 부터 멈춤
스케줄러 crontab 에서 뺐다. 스크립트(`generate_synthetic_events.py`)·계정(`svc_event_ingest`)·`run_job.sh synth` 는 남아 있다.
- **손으로 한 번 만들기**(예: 시연 전): `docker compose exec -T -u app scheduler /app/scripts/run_job.sh synth`
  (1~3건, 출처는 `synthetic_generator`, 기한 없음, 기본 화면에서는 숨김 — '합성'·'전부'에서 보임)
- **다시 켜기**: `deploy/worker/crontab` 에 `*/25 * * * * /app/scripts/run_job.sh synth` 를 되돌리고
  `scripts/healthcheck.py` 의 `JOB_PERIODS` 에 `"synth": dt.timedelta(minutes=25)` 를 넣은 뒤
  `docker compose build scheduler && docker compose up -d --no-deps scheduler` → 바로 손으로 한 번 실행 → healthcheck.
  (주기를 넣지 않으면 jobs 점검이 synth 를 보지 않고, 넣고 실행하지 않으면 '기록 없음'으로 FAIL)
- 헬스체크 `fresh_sim` 은 없앴다. `fresh_match` 는 "임베딩 안 된 이벤트가 들어온 지 30분 넘게 남았는가"로 본다
  (새 이벤트가 없으면 OK, 들어왔는데 threatlink 가 멈추면 FAIL).

## 컨테이너 이미지 취약점 점검 (3-2) — V062·V063, `scripts/scan_images.sh`

> 2026-12-28 에 코드·시험까지만 만들었다(3-2A). **운영 적용·실제 검사·자동 실행 등록은 3-2B(맥)** 에서 한다.

- **V062**: 지어낸 내용에 실제 CVE 번호를 쓰던 예시 12건 → 번호를 비우고 `finding_ref` = `EXAMPLE-01`~`12`, `source` = `MANUAL`.
  번호·설명이 예상과 하나라도 다르거나 처리 건·기한·이력이 바뀌면 실패하고 되돌린다. 옛 번호와 그 번호로 받아 둔 NVD·EPSS 행은
  `example_vuln_cve_archive`(서비스 계정 권한 없음, 백업 계정 제외)에 옮겨 두었다. 이벤트 설명 글의 옛 번호는 고치지 않고 검증절이 건수만 출력한다.
- **V063**: 출처 `trivy_image_scan`(수집), 계정 `svc_image_scan`(함수 `fn_image_scan_import` 실행만), 자산 종류 `CONTAINER_IMAGE`, `vulnerabilities.source` 값 `TRIVY`.

  | 표 | 한 줄 | 비고 |
  |---|---|---|
  | `image_scan_targets` | 받는 이미지 | api·worker = 개발팀, postgres = 인프라팀. 여기 없는 이미지는 거부 |
  | `image_scans` | 점검 1회 | digest(이미지 ID), Trivy 버전, 취약점 DB 날짜, OS, 건수 |
  | `image_findings` | 이미지 × 번호 × 패키지 | 높음·긴급만. `vuln_id` 가 있으면 처리 건 있음, 없으면 "수정본 없음" |
- **처리 건**은 이미지 × 번호당 하나, 고친 버전이 하나라도 있을 때만. 관측값은 `패키지 설치버전` 을 정해진 순서로 이은 글자(고친 버전은 넣지 않음 —
  고친 버전 번호만 바뀌어도 오탐이 다시 열리는 것을 막는다). 고친 버전은 상세 화면의 '영향받는 패키지' 표에 있다.
- **등급**은 Trivy 가 고른 값(배포판 등급 우선, 없으면 NVD 등). 이미 있던 CVE 행(NVD·예시)은 덮어쓰지 않는다. NVD 와 다른 것이 당연하므로 불일치 뷰 2개에서 `TRIVY` 행은 뺀다.
- **거부(22023, 아무것도 안 남음)**: 형식, 모르는 이미지, 비었거나 OS 를 못 알아봄, 지난번보다 오래된 결과, 취약점 DB 가 7일 넘게 오래됨,
  지난번 10건 이상이던 이미지가 0건. 마지막 것은 확인한 뒤 `--confirm-zero security-db/<이름>`.
- 사라진 항목은 자동으로 닫지 않는다("마지막 점검에서 안 나옴"만 표시). 다시 나오면 V055 재발견 규칙.
- 화면: `/vulns`·`/todo`·`/stats` 의 취약점도 `kind=real|example|all`(기본 real, 취약점에는 합성이 없음). 내 담당·내가 종료할 확인 대기는 항상 보인다. 수정본 없는 것은 `/unfixed`.
  JSON: `/api/v1/image-scans`, `/api/v1/image-findings/unfixed`, `/api/v1/assets/{id}` 의 `image_scan`.

### 점검 실행 (맥)
```
bash scripts/scan_images.sh --no-import      # 검사하고 건수만(DB 에 안 넣음). 끝에 나오는 import 명령으로 나중에 넣는다
bash scripts/scan_images.sh                  # 검사 + 가져오기
```
- `docker save` 파일 → digest 로 고정한 Trivy 컨테이너. **Docker 소켓 없음**, 루트 읽기 전용, 권한 0, 일반 사용자. 취약점 DB 를 받는 단계만 인터넷이 되고(그때 이미지는 안 보임) 검사 단계는 네트워크가 없다.
- 결과·취약점 DB 캐시: `logs/image_scan/`(gitignore, 700). 수정본 없는 취약점 목록이 들어 있으니 **공개 저장소에 올리지 않는다**. 결과는 최근 8번만 남는다.
- 자동 실행: `scripts/com.security-db.imagescan.plist` — 매일 12:40 에 깨어나 마지막 성공(`logs/image_scan/last_success`)이 7일 지났을 때만 돈다. 등록(3-2B):
  `cp scripts/com.security-db.imagescan.plist ~/Library/LaunchAgents/ && launchctl load ~/Library/LaunchAgents/com.security-db.imagescan.plist`
- 헬스체크 `image_scan`: 이미지마다 마지막 성공이 10일 이내. 한 번도 안 돌았으면 SKIP.
- **Trivy 올리기**: ghcr.io 와 Docker Hub 의 새 판 digest 가 같은지 보고, **cosign 서명을 확인한 뒤에만** `scan_images.sh` 의 `TRIVY_IMAGE` 한 줄을 바꾼다(2026년 3월 Trivy 공급망 사고 때문). cosign 은 Homebrew 로 설치했다(3-2B, 3.1.7). 서명자는 릴리스 태그의 `reusable-release.yaml` 이다(`release.yaml` 로 지정하면 거부됨):
  `cosign verify ghcr.io/aquasecurity/trivy@sha256:… --certificate-identity-regexp '^https://github\.com/aquasecurity/trivy/\.github/workflows/reusable-release\.yaml@refs/tags/v<판>$' --certificate-oidc-issuer https://token.actions.githubusercontent.com`
  0.77.0(`sha256:6c905f47…`)은 2026-12-29 에 ghcr.io·Docker Hub 둘 다 통과, 다른 서명자로 지정하면 거부됨을 확인했다. 매주 자동 실행은 서명을 다시 보지 않고 고정한 digest 만 쓴다.
- **가져오기만 따로 했을 때**: `logs/image_scan/last_success` 에 그 시각(유닉스 초)을 적어 두면 자동 실행이 7일 뒤부터 돈다. 적지 않으면 다음 12:40 에 바로 한 번 돈다.
- **NVD 동기화 나눠 처리**: 키 없이 한 건 약 7초(대기 6초 + 응답) → 3600초 제한에 약 510건. 그래서 `nvd_sync.py` 는 한 번에 40분(약 340건, `NVD_SYNC_BUDGET_SEC`)까지만 하고 다음 날 잇는다(못 받은 것 → 오류 → 오래된 순, 20건마다 저장).

## 프로그램 위치·묶음 처리 (3-2C-1) — V064, 2026-12-29

- **왜**: V063 의 발견 키(이미지 × 번호 × 패키지 종류 × 이름)로는 같은 Go stdlib 가 두 프로그램(postgres 이미지의 gosu·supercronic)에 있으면
  한 줄로 묶여 화면에서 어느 프로그램 것인지 알 수 없었다.
- **`image_findings.pkg_target`**: 언어 패키지만 Trivy `Target`(예: `usr/local/bin/gosu`, 파이썬은 `Python`)을 저장하고 키에 넣는다.
  OS 패키지는 `''` — OS 의 Target 은 태그·OS 버전 글자라 키로 쓰면 버전만 바뀌어도 새 발견이 된다. 가져오기 스크립트는 언어 패키지에 `target` 을 보낸다(없으면 거부).
- **옛 줄(`target_pending`)**: V064 이전에 들어온 언어 패키지 줄. 같은 (번호·종류·이름)이 경로와 함께 다시 들어오면 경로별 줄로 **옮겨 적는다** —
  처음 발견 시각·처음 점검·처리 건 연결은 옛 줄 값 그대로, 옛 줄은 지운다(그래서 "마지막 점검에서 안 나옴"으로 남지 않는다).
- **같은 점검에 경로만 채우기**: 이미 넣은 결과를 경로와 함께 다시 넣으면, 경로를 뺀 내용의 해시가 저장된 해시와 같고 옛 줄이 있을 때만
  새 점검 회차 없이 경로만 채운다(결과 `targets_filled`). 다른 것이 하나라도 다르면 지금처럼 거부한다.
- **관측값은 예전과 같은 글자**: 패키지(종류·이름)마다 설치 버전을 경로와 관계없이 모아 정해진 순서로. 경로 칸 때문에 오탐으로 닫은 건이 다시 열리지 않는다.
  `image_scans.cnt_findings` 는 앞으로 경로별 줄 수다(같은 번호가 두 프로그램에 있으면 2).
- **운영 적용(12-29 13:43)**: 백업 → 운영 덤프로 예행연습 → V064 → 승인했던 12-28 결과(`logs/image_scan/results/20261228T150749Z/`)를 그대로 다시 넣어 경로 채움
  (postgres 옛 줄 31·worker 7 → 발견 325 → 329줄, 묶였던 4건이 gosu·supercronic 으로 나뉨). 처리 건·기한·이력·관측값·감사 로그 건수는 전후 같음.

### 화면
- `/vulns`: 자산 칸에 프로그램 이름(`gosu, supercronic` 등, 경로를 아직 모르면 '위치 미확인'), **마지막 점검** 칸(나옴·안 나옴·점검 결과 아님 —),
  거르기 **이미지 · 프로그램 · 마지막 점검(나옴/안 나옴)**. JSON `GET /api/v1/vulnerability-cases?program=gosu&last_scan=gone` 도 같다(항목에 `programs`·`last_scan`).
- 상세 '영향받는 패키지' 표: 프로그램·위치 칸. `/unfixed`: 패키지 옆에 프로그램 이름.
- 한 건 종료 확인 화면: 점검에서 온 건이 **마지막 점검에 아직 나오면 경고**(막지는 않음).

### 묶음 처리(취약점만, `POST /vulns/bulk`, 화면 전용)
- 목록에서 고르기 칸으로 골라 **배정 · 조치 시작 · 조치 등록(같은 내용) · 완료 요청 · 종료**. 자바스크립트 없음, 한 번에 **50건까지**(넘으면 하나도 처리하지 않음).
  목록 한 쪽이 50건이므로 38건은 한 화면에서 고를 수 있다(이미지·종류 거르기).
- **이 화면 모두 고르기 · 모두 풀기**(3-2C-1 보완): 지금 거른 조건과 쪽을 그대로 둔 링크(`select=all`). 서버가 **그 쪽에 보이는 건만** 체크된 채로 보여 주고
  고른 건수를 적는다. 종료된 건은 체크하지 않는다. 링크를 여는 것은 보기만 바꾸고, 처리는 지금처럼 버튼을 눌러야 한다. 다음 쪽 링크에는 고르기가 따라가지 않는다.
- 역할: 관리자·분석가 = 다섯 가지 전부, 부서 담당자 = 조치 시작·조치 등록·완료 요청, 매니저 = 없음(403).
- **건마다 지금 있는 DB 함수(`fn_vcase_*`)를 따로** 부른다 — 고를 때의 버전을 건마다 확인하고, 이력도 건마다 남는다. 규칙을 건너뛰는 새 길은 없다.
  한 건이 실패해도 나머지는 처리하고, 결과 화면에 처리한 건수와 **안 된 건·이유**(버전이 바뀜, 볼 수 없음, 규칙 위반 등)를 보여 준다.
- 두 번 보내기: 조치 등록은 화면을 열 때 만든 묶음 번호 + 건 번호로 요청 번호를 정해, 같은 화면에서 다시 보내도 한 번만 등록된다("이미 등록돼 있어 다시 넣지 않음").
  다른 동작은 버전이 바뀌어 두 번째가 "상태가 바뀌었습니다"로 실패한다.
- **묶음 종료**: 확인 화면이 먼저. "조치 완료"로 확인 요청됐고 **마지막 점검에서 안 나온** 건만 닫는다. 아직 나오는 건, 오탐·위험 수용 제안, 점검 결과가 아닌 건은
  이유와 함께 뺀다(확인 화면을 건너뛴 요청도 같은 규칙). 높음·긴급은 조치한 사람이 아닌 사람이 닫는다는 규칙도 건마다 그대로다.
- 오탐·위험 수용·중복 종료는 건마다 이유가 달라 묶지 않는다.
- 측정(db-test): 50건 묶음 배정 0.14~0.15초, 그동안 다른 사람의 한 건 처리 최대 0.05초.

## 이미지 고치기 (3-2C-2) — 2026-12-29, DB 변경 없음

처리 건 38(고친 버전 있음)을 없애려고 이미지 두 개를 새로 만들었다. api 이미지는 바꾸지 않았다.

| 무엇 | 건수 | 바꾼 것 |
|---|---|---|
| postgres 이미지의 gosu(Go 1.24.6 stdlib) | 30 | gosu 를 빼고 Debian `setpriv`(util-linux)를 부르는 셸 스크립트 `deploy/postgres/gosu-setpriv.sh` 로 바꿈 |
| postgres·worker 이미지의 supercronic(Go 1.27.4 stdlib) | postgres 1 · worker 5 | 같은 v0.2.52 소스(커밋 고정)를 Go 1.27.5 로 직접 빌드 |
| worker 의 파이썬 `jaraco.context`·`wheel`(setuptools 안에 딸린 것) | 2 | `setuptools`·`wheel` 을 지움(API 이미지와 같게) |

- **태그**: 새 이미지는 `security-db/postgres:15.20-pgvector0.8.0-pgbackrest2.60.2-3-2c`(db·db-test·backup)와 `security-db/worker:3-2c`(scheduler·dashboard).
  옛 이미지는 그대로 두고 되돌리기용 태그를 하나 더 붙였다: `…pgbackrest2.60.2-pre3-2c`(`4a13bfe43147`) · `security-db/worker:2-2-pre3-2c`(`d9101722862b`).
  옛 태그 `…pgbackrest2.60.2` · `worker:2-2` 도 지우지 않았다. **지우지 않는다**(사용자 승인 없이).
- **되돌리기**: `compose.yaml` 의 네 줄을 `-pre3-2c` 태그로 바꾸고 `docker compose up -d --no-deps db backup scheduler`. 데이터 디렉터리·WAL·pgBackRest 저장소 형식은 바뀌지 않아
  그대로 뜬다(예행연습에서 옛 → 새로 같은 볼륨 재시작을 확인. 반대 방향도 같은 PG 15.20·pgBackRest 2.60.2).

### gosu → setpriv
- 부르는 곳은 두 군데뿐이다: 공식 `docker-entrypoint.sh`·`docker-ensure-initdb.sh` 의 `exec gosu postgres "$BASH_SOURCE" "$@"`, `deploy/backup/entrypoint.sh` 의 `exec gosu postgres "$@"`.
  공식 스크립트를 고치지 않으려고 같은 경로(`/usr/local/bin/gosu`)에 스크립트를 둔다.
- 스크립트는 **`gosu postgres 명령 [인자…]` 하나만** 받는다. 다른 사용자, `사용자:그룹`, 숫자 id, 명령 없음, root 가 아닐 때는 거부한다(종료 코드 64).
- **실행 정보 비교(옛 이미지 → 새 이미지, db 와 backup 의 PID 1)**: 사용자 999·그룹 999·추가 그룹 `101`(ssl-cert)·capability 전부 0(Prm·Eff·Amb)·경계 `a80425fb`·
  `NoNewPrivs 0`·seccomp 2·PID 1 이름(postgres·supercronic)·`HOME=/var/lib/postgresql`·환경 변수 이름 목록·자식 프로세스 사용자·`StopSignal SIGINT`·정지 시 fast shutdown —
  **모두 같다.** 권한은 넓어지지 않았다.
  - 처음 쓴 `setpriv --init-groups` 는 추가 그룹에 주 그룹 999 까지 넣어 gosu 와 달랐다(`101 999`). 그래서 `/etc/group` 에서 주 그룹을 뺀 목록을 `--groups` 로 준다.
- `RUN rm /usr/local/bin/gosu` 를 먼저 둔 뒤 스크립트를 넣는다. 덮어쓰기만 하면 Trivy 가 아래 층의 Go 바이너리를 그대로 본다(셸 스크립트는 Go 분석 대상이 아니라 덮어쓴 것으로 치지 않는 것으로 본다 — 추정. 지우는 층을 넣자 사라진 것은 확인).
- **바탕 이미지의 아래 층(tar)에는 원래 gosu 파일이 남는다** — 실행되는 파일 시스템에는 없다(지운 층이 가림). `docker save` 로 꺼낸 tar 를 풀어 보면 보인다.
  환경 변수 `GOSU_VERSION=1.20` 도 바탕 이미지 설정이라 남는다(쓰이지 않음).

### supercronic 직접 빌드
- 두 Dockerfile 의 첫 단계(`AS supercronic`)는 **글자 하나까지 같다**(`tests/test_image_build.py` 가 확인).
  - Go 이미지 `golang:1.27.5-bookworm@sha256:d545147393d9…`(digest 고정, `GOTOOLCHAIN=local`).
  - 소스는 태그가 아닌 커밋 `f3c366a413c50a240d91f52df125c3d5d2ad2896`(v0.2.52)으로 받고 HEAD 를 대조.
  - `go mod download` + `go mod verify`(go.sum 해시, `GOSUMDB=sum.golang.org`), `-trimpath`, `CGO_ENABLED=0`, 공식과 같은 `-X main.Version=v0.2.52`.
  - 빌드 안에서 `go version` 이 go1.27.5 인지, `supercronic -test` 가 통과하는지 확인. 최종 이미지에는 바이너리만 복사한다(Go·git 없음).
- 확인: 두 이미지의 바이너리 sha256 이 같음, `go version -m` 이 go1.27.5·모듈 `github.com/aptible/supercronic v0.0.0-20261130183200-f3c366a413c5`,
  `-version` 이 v0.2.52. scheduler·backup crontab `-test` 통과(`scripts/ci_worker_smoke.sh`). 운영 재시작 직후 예약 잡이 시각에 돌았다(loginwatch 15:45:00 등).
- **공식 빌드로 돌아가기**(supercronic 새 판이 고쳐진 Go 로 나오면):
  1. 두 Dockerfile 에서 `AS supercronic` 단계와 `COPY --from=supercronic …` 를 지운다.
  2. 옛 방식(커밋 `37d2253` 의 `deploy/worker/Dockerfile` 31~41줄, `git show 37d2253:deploy/worker/Dockerfile`)처럼 릴리스 파일을 받아 sha256 을 대조한다.
     새 판의 sha256 은 GitHub 릴리스 자산 digest 와 직접 받은 파일을 대조해 정한다(1-3 과 같은 방법).
  3. `tests/test_image_build.py` 의 supercronic 시험을 고치고, 이미지 태그를 올린 뒤 이 절의 확인을 다시 한다.

### worker 파이썬
- `jaraco.context` 5.3.0·`wheel` 0.45.1 은 setuptools 79.0.1 이 안에 들고 있는 것이다(맨 위 `wheel` 0.46.3 과 별개).
- 런타임에 setuptools 를 쓰는 곳: torch 의 `torch/utils/cpp_extension.py`(C++ 확장 빌드)뿐. 잡·대시보드는 쓰지 않는다. torch 메타데이터가 `setuptools>=77.0.3` 을 요구해 `pip check` 는 경고하지만 실행과 무관하다.
- 확인: 잡 스크립트 26개 컴파일·주요 13개 import·대시보드 의존성(`ci_worker_smoke.sh`), 운영 `hfcache` 볼륨을 읽기 전용으로 붙여 실제 임베딩 1건(768차원),
  Streamlit 대시보드를 컨테이너 안에서 띄워 `/_stcore/health` ok.
- 다시 필요하면(예: torch C++ 확장 빌드) setuptools 84 이상을 넣는다 — 84.2.1 은 jaraco.context 6.1.0·wheel 0.46.3 을 들고 있다.

### 예행연습 `scripts/image_rehearsal.sh`
- 운영과 분리된 일회용 compose 프로젝트(`security-db-rehearsal`, 포트 `127.0.0.1:5437`, 볼륨 3개, 이번에 새로 만든 비밀번호·저장소 키는 `/tmp/secdb-rehearsal`(700)).
  끝나면 성공·실패 모두 컨테이너·볼륨·폴더를 지운다. 이미지는 지우지 않는다.
- `fresh <새 이미지>`: 빈 볼륨 → initdb(gosu 스크립트 경로) → 마이그레이션 → stanza → 전체 백업 → check → WAL 보관 → `pitr_drill latest`.
- `existing <옛> <새> [덤프]`: 옛 이미지로 덤프 복원 → stanza → 전체 백업 → **새 이미지로 같은 볼륨 재시작** → 지문(이벤트·처리 건·상태 해시·감사 로그·vector 판) 같음 → 차등 백업 → check → WAL 보관 → 드릴.
- 데이터를 넣는 동안은 `archive_command=/bin/true` 로 둔다. stanza 가 없을 때 archive-push 의 비동기 자식이 실패하면 PID 1(postgres)이 그 고아 프로세스를 거두며
  서버를 재시작하기 때문이다(운영은 stanza 가 이미 있어 해당 없음, 1-4 도입 순서와 같다).

### 운영 적용(12-29 15:44)
- 맥 전체 시험 769 → 읽기 전용 지문 → 덤프 백업(`security_db_20261229_154437.dump`) + pgBackRest 차등 → `docker compose up -d --no-deps db backup scheduler`
  (db 다시 healthy 까지 약 7초) → PID 1 실행 정보 확인 → 헬스체크 8개 OK → pgbackrest check → WAL 보관(실패 0) → `pitr_drill latest`(RTO 2.1초, RPO 약 8초)
  → 바깥 감시 4개 OK → 지문 전후 같음.
- 다시 검사·가져오기(`scripts/scan_images.sh`, 매주 자동 실행과 같은 길): 처리 건 38 모두 **마지막 점검에서 안 나옴**, 새 처리 건 0.
  고친 버전 있는 높음·긴급 0(세 이미지 모두). 수정본 없음은 그대로(api 33 · postgres 42 · worker 34, 모두 Debian 12 패키지).
- 처리 건은 닫지 않았다. 닫는 일은 사용자가 화면에서 한다.

## 로그인 구조 (3-3) — V065·V066

> 3-3A(코드·시험) → **3-3B 운영 적용 2026-12-30 01:16**(맨 아래 「운영 적용 결과」).

### 무엇이 바뀌나
- 전에는 API 가 비밀번호·2단계 코드를 확인하고 DB 함수는 그 말을 믿었다. V065 부터 **DB 가 근거를 받아 직접 확인**한다. "맞았다/틀렸다"를 알리기만 하던 함수는 없앴다.
- **비밀번호**: API 는 `fn_auth_password_params(아이디)` 로 소금값과 계산 조건만 받아 argon2id 결과값(32바이트)을 만들어 보낸다. DB 는 `sha256(결과값)` 만 갖고 비교한다.
  - 저장 형식 `$argon2id-sha256$v=19$m=65536,t=3,p=4$소금값$sha256(결과값)`. 저장값을 읽어도 그것으로 로그인할 수 없다. 옛 형식·다른 조건은 제약이 거부한다.
  - V065 가 옛 해시를 그 자리에서 바꾼다. 비밀번호는 그대로 쓴다.
  - 없는 아이디에는 `app_auth_secret` 의 난수 키로 만든 늘 같은 가짜 소금값. 계산 조건은 모든 계정이 같다. **조건을 올리려면 새 마이그레이션 + `passwords.py` 를 함께** 바꿔야 한다.
- **2단계**: `app_user_mfa.secret_sha256 = sha256(비밀키)`. API 가 푼 비밀키와 코드를 보내면 DB 가 비밀키를 확인하고 RFC 6238 코드를 직접 계산한다(앞뒤 1단계, 재사용 차단). 확인값이 없으면 통과할 수 없다(복구 코드는 됨).
- `svc_auth` 는 `app_users` 를 직접 읽을 수 없다. pgcrypto 는 전용 스키마 `secdb_crypto` 에 두고 아무 서비스 role 에도 열지 않는다(함수 안에서만).

### 시도 → 커밋 → 결과 (두 트랜잭션)
`svc_auth` 를 쥔 사람은 트랜잭션도 마음대로 한다. 결과를 본 뒤 되돌리면 실패 기록이 사라지므로 확인을 둘로 나눴다.

| 할 일 | 시도 (번호만 돌려줌) | 결과 (**시도가 커밋된 뒤 다른 트랜잭션에서만**) |
|---|---|---|
| 로그인 | `fn_auth_login_begin(아이디, 결과값, HMAC, 주소)` | `fn_auth_login_finish(번호, 새 토큰, UA)` |
| 재확인 | `fn_auth_password_begin(토큰, 결과값, 주소)` | `fn_auth_reauth_finish(토큰, 번호)` |
| 비밀번호 변경 | 〃 | `fn_auth_change_password(토큰, 번호, 새 해시, 새 토큰)` |
| 2단계 등록 시작 | — | `fn_auth_mfa_begin(토큰, 암호문, sha256(비밀키), 주소)` |
| 2단계 코드 | `fn_auth_mfa_code_begin(토큰, 비밀키, 코드, 주소)` | `fn_auth_mfa_complete(토큰, 번호, 새 토큰, 복구 코드[]\|NULL)` |
| 복구 코드 | `fn_auth_recovery_begin(토큰, 코드, 주소)` | `fn_auth_recovery_complete(토큰, 번호, 새 토큰)` |

- 시도는 `app_auth_attempts` 에 남는다(맞았는지는 결과 단계 전까지 아무도 못 봄). 한 번만 쓰고 60초 뒤 무효. 그 사이 비밀번호·비밀키가 바뀌거나 비활성이 되면 실패.
- **결과를 받지 않은 시도도 5회 한도에 든다.** 60초가 지나면 실패로 적는다(다음 시도 때, 또는 `loginwatch` 가 5분마다).
- 잠금 시각은 `clock_timestamp()`, 트랜잭션은 READ COMMITTED 만 받는다(오래 연 트랜잭션·옛 스냅샷으로 피하지 못하게).
- 2단계 대기 세션은 비밀번호 재확인을 할 수 없다. 받아 주면 실패 횟수가 지워져 2단계 코드를 잠금 없이 계속 맞혀 볼 수 있었다(V057 부터 있던 길, 웹 화면이 아니라 DB 함수에서).
- 잠금 순서: 감사 체인 → `app_users` → `app_login_state` → `app_auth_attempts` → 나머지.

### 비밀값이 새는 길
- 결과값과 풀린 비밀키는 비밀번호만큼 민감하다. 서버 측 바인드 인자로만 보낸다.
- `deploy/postgres/postgresql.conf` 에 `log_parameter_max_length = 0`(와 `_on_error = 0`) — 나중에 느린 문장 로그를 켜도 인자는 적히지 않는다.
- 시험(`test_login_secrets_leave_no_trace`)이 서버 로그·`pg_stat_activity`·감사 로그·인증 기록·API 로그를 실제로 뒤진다. 일부러 낸 오류와 느린 문장 로그를 켠 경우도 본다.

### 관리자 로그인 알림 (V066)
- 관리자가 2단계까지 마치고 로그인할 때마다 Discord 로 한 번. 복구 코드로 들어온 경우와 2단계를 새로 등록한 경우는 제목·문장이 다르다. 시각과 사용자 번호만 보낸다.
- `loginwatch`(5분)가 보내므로 **로그인 뒤 최대 5분쯤 늦게 도착**한다. 못 보내면 다음 실행이 15분 안에서 다시 보낸다.
- 되돌아보는 시간은 40분이다. 그래서 **적용 직후 첫 실행은 그 전 40분 안의 관리자 로그인도 알린다**(정상). 스케줄러가 40분 넘게 멈췄다 켜지면 그 사이 로그인은 알리지 않는다(`auth_events` 에는 있음).

### 운영 적용 순서 (3-3B, 맥)
1. `bash scripts/run_tests.sh` 전체 → 백업(pg_dump + pgBackRest) → 운영 덤프로 예행연습(V065·V066·확인값 채우기까지).
2. 사용자에게 묻고 답을 기다린다: 지금 관리자로 로그인되는가, 복구 코드를 갖고 있는가.
3. 새 api·worker 이미지를 **미리** 빌드하고, 지금 이미지는 `…-pre3-3` 태그로 남긴다.
4. DB 설정 반영: `SHOW log_parameter_max_length`·`log_parameter_max_length_on_error` 가 둘 다 `0` 인지 본다. **`postgresql.conf` 는 파일 하나만 바인드 마운트라 `git pull` 로 파일이 바뀌면 컨테이너는 옛 파일을 그대로 본다**(다시 읽어도 옛 값). 그때는 `docker compose up -d --force-recreate --no-deps --wait db`(약 7초 끊김)로 다시 만든다. 둘 다 0 이 아니면 5 로 넘어가지 않는다.
5. `migrate.py up`(V065·V066) → 바로 `python3 scripts/fill_mfa_verifier.py`(미리 보기) → `--apply` → api·scheduler 를 새 이미지로 재시작.
   V065 와 api 재시작 사이에는 새 로그인이 안 된다(옛 API 가 없어진 함수를 부름). 로그인해 있던 세션은 유지된다.
6. 옛 결과값이 있던 자리 치우기: `VACUUM FULL app_users;` `VACUUM pg_statistic;`
7. `loginwatch` 를 손으로 한 번 → 헬스체크 → 사용자가 직접 로그인(관리자 2단계, 부서 담당자) → Discord 알림 확인.

### 되돌리기
- `sha256` 은 되돌릴 수 없으므로 **V065 만 거꾸로 돌리는 방법은 없다.**
- 적용이 도중에 실패하면 한 트랜잭션이라 전부 저절로 되돌아간다. 옛 API 를 그대로 쓰면 된다.
- 적용 뒤 문제가 있으면 먼저 고칠 수 있는 것부터: 2단계만 안 되면 `fill_mfa_verifier.py` 다시, 계정 하나면 `scripts/api_admin.py recover`.
- 그래도 안 되면 api·scheduler 를 멈추고 적용 직전 덤프로 복원 + `-pre3-3` 이미지. **적용 뒤에 처리한 내용은 사라진다**(사용자 승인 필요).

### 운영 적용 결과 (3-3B, 2026-12-30)
- 적용 직전 pg_dump `security_db_20261230_011536.dump` 를 db-test 에 복원해 운영 스냅샷과 같음을 확인한 뒤 진행.
- 01:16:10 db 컨테이너 다시 만들기(7초) → 두 설정 0 → 01:16:26 V065·V066(66·0·0, 검증절 기대대로) → 확인값 채우기 1건 → 01:16:34 api·scheduler 새 이미지 healthy. **새 로그인이 안 되던 시간 8초.**
- 이미지 태그는 그대로(`api:2-2`, `worker:3-2c`)이고 옛 이미지는 `security-db/api:2-2-pre3-3`, `security-db/worker:3-2c-pre3-3` 로 남김.
- 적용 뒤: 해시 형식 4명 모두 새 형식, `updated_at` 4행·감사 +4 외에 사용자·세션·2단계·복구 코드·잠금·처리 건 같음(예행연습과 같은 결과). 헬스체크 8개·바깥 감시 4개 OK, DB 로그의 인자 값 0건.
- 사용자가 직접 관리자(2단계 포함)·부서 담당자 로그인 확인, Discord 관리자 로그인 알림 도착 확인(적용 전 40분 안의 2건 + 적용 뒤 1건).
- 적용 뒤 백업: pg_dump `security_db_20261230_012102.dump` → db-test 복원이 운영 스냅샷과 같음. pgBackRest 전체 `20261230-012105F` → 최신 시점 드릴 OK(RTO 2.0초, RPO≈34초, 마이그레이션 66개).

### 막지 못하는 것
- **API 컨테이너 전체가 뚫린 경우**: 그때 로그인하는 사람의 비밀번호를 볼 수 있고, 2단계 비밀키도 풀 수 있다.
- `svc_auth` 를 쥔 사람이 일부러 틀려 계정을 잠그는 것(서비스 방해). 로그인해 있던 세션은 유지된다.
- 적용 전 백업·WAL 에는 옛 결과값이 남는다. 신경 쓰이면 적용 뒤 비밀번호를 바꾼다.

## 리눅스 로그인 로그 (3-4) — V067, `scripts/collect_linux_log.py`

> 코드·시험 3-4A, **운영 적용·launchd 등록·공격 실습 3-4B(2026-12-31 12:40~14:11 KST)**. 사례 `docs/CASE_LINUX_ATTACK.md`. 아래 「운영 적용 순서」는 그때 쓴 순서의 기록이다.

- **흐름**: 맥 launchd 5분 → `fn_linux_log_begin`(저장된 자리) → SSH 강제 명령 `logread`(읽기만) → `linux_log_parse.py` 가 쓰는 줄·쓰는 칸만 고름 → `fn_linux_log_import`(줄 + 자리 + 이벤트, 한 트랜잭션). 못 읽으면 `fn_linux_log_report` 로 이유만 남기고 자리는 그대로.
- **계정 `svc_linux_log`**: 함수 3개 실행만. 표는 하나도 못 읽고 못 바꾼다. 출처 `linux_auth_log` 는 이 함수로만 넣을 수 있다(V061 규칙).

  | 표 | 한 줄 | 비고 |
  |---|---|---|
  | `linux_log_sources` | 받는 서버 | `edr-victim`(인프라팀, 실습). 자산은 첫 가져오기 때 만들어짐 |
  | `linux_log_state` | 서버마다 지금 상태 | 자리(커서), 마지막 성공, 시계 차이, NEVER·OK·OFF·ERROR |
  | `linux_log_collections` · `linux_log_gaps` | 수집 1회 · 빠진 구간 | 받을 때마다 시계 차이와 줄 수(저장·안 씀·수집기 접속·가짜·버림) |
  | `linux_auth_lines` | 정리한 로그 줄 | 원래 시각, 받은 시각, 추정 범위. 원문 없음 |
  | `linux_auth_events` · `linux_auth_event_lines` | 이벤트의 근거 | 규칙, 처음·마지막, 횟수, 줄 |
  | `linux_log_seqs` · `linux_auth_streaks` | 내부 | 어디까지 받았나 · 규칙이 어디까지 셌나 |
- **규칙 기준값은 `fn_linux_rule`·`fn_linux_admin_group` 두 함수에만** 있다.

  | 규칙 | 세는 줄 | 묶는 단위 | 결과 |
  |---|---|---|---|
  | 1 | `Failed password` 10분 5회 | 주소 | 무차별대입시도, 중간 |
  | 2 | 1의 주소가 마지막 실패 뒤 30분 안 `Accepted` | 주소 | 침입시도, 긴급 (Discord) |
  | 3 | `unix_chkpwd` 실패 10분 3회 | 실행한 사람의 그룹 번호(`_GID`) | 권한상승시도, 중간 |
  | 4 | 계정 생성 / 관리자 그룹 추가 | 계정 / 계정 + 그룹 | 정책위반, 중간 / 권한상승시도, sudo·lxd·docker 높음·adm 중간 |

  이어지는 실패는 한 이벤트로 묶고 30분 조용하면 끝난다. 처리 건이 종료된 뒤 같은 실패가 또 오면 새 이벤트.
- **진짜 줄**: sshd·`unix_chkpwd`·계정 변경은 `_UID=0` 이어야 한다. `_EXE` 가 다른 프로그램이면 버리고, 비었으면 받되 "확인 안 됨"(`_COMM` 까지 비어도 `_UID=0` 이면 받는다 — 3-4B 에서 진짜 줄이 그렇게 왔다). sudo·su 자신의 줄은 규칙에서 세지 않고 참고로만 잇는다.
- **겹쳐 세지 않기**: SSH 실패의 `unix_chkpwd` 줄은 `_GID=0` 이라 버린다. sudo·su 실패는 `unix_chkpwd` 줄만 센다.
- **시각**: 벽시계 차이가 아니라 monotonic 으로 가장 이른 때·늦은 때를 구한다(식은 V067 머리말). 범위가 1분보다 넓은 줄은 확실하지 않은 줄, 이벤트를 만든 줄이 그렇거나 규칙의 간격이 기준을 걸치면 이벤트에 "시각 불확실". 한 번에 5,000줄 넘게 밀렸을 때는 이 표시가 더 붙을 수 있다.
- **첫 수집**: 쌓여 있던 줄은 `baseline=true` 로 저장만. 규칙은 이 줄을 보지 않는다. 첫 수집이 0줄이면 거부(저널을 못 읽은 것일 수 있음).
- **보존**: 90일(하한, `fn_purge_linux_log`, 잡 `purge_linux_log` 03:25). 근거 줄은 처리 건이 열려 있거나 종료한 지 90일이 안 됐으면 남는다. 줄을 지워도 이벤트의 시각·횟수는 남는다.
- **헬스체크 `linux_log`**: 켜져 있는데 15분 넘게 못 읽음, 또는 수집기가 30분 넘게 안 돎 → 실패. VM 이 꺼져 있거나 아직 시작 전이면 SKIP(알리지 않음).
- **화면**: 이벤트 목록·상세·할 일·JSON 에 `실습`·`시각 불확실`(JSON 은 `lab`·`time_uncertain`), 상세에 근거 로그, `/stats` 아래에 수집 상태. JSON `/api/v1/linux-logs`.

### 운영 적용 순서 (3-4B)
1. main CI 확인 → `bash scripts/run_tests.sh` → 백업(pg_dump + pgBackRest) → 운영 덤프로 예행연습(V067).
2. 되돌리기용으로 지금 api·worker 이미지에 `-pre3-4` 태그를 붙인 뒤 새로 빌드.
3. `migrate.py up`(V067) → `bootstrap_role_passwords.py` 로 `svc_linux_log` 비밀번호만 만들기 → api·scheduler 재시작.
   **재시작 직후 바로** `docker compose exec -u app scheduler /app/scripts/run_job.sh purge_linux_log` → 그다음 `… run_job.sh healthcheck`.
   순서를 지킨다: `purge_linux_log` 는 실행 기록이 하나도 없어 헬스체크(30분마다)가 먼저 돌면 실패로 알린다.
4. VM 을 켜고 `python3 scripts/collect_linux_log.py --dry-run`(건수만) → 건수가 이상 없으면 한 번 실제로 → 두 번째 실행에서 이벤트 0건·저장 0줄 근처인지.
5. 규칙마다 사용자가 직접 해 보기(지시서 3-4B) → VM 을 끄고 OFF·SKIP 확인.
6. `cp scripts/com.security-db.linuxlog.plist ~/Library/LaunchAgents/ && launchctl load ~/Library/LaunchAgents/com.security-db.linuxlog.plist`
7. `sql/schema_dump.sql` 을 운영 컨테이너 기준으로 갱신(3-4A 에서는 갱신하지 않음).

### 되돌리기
- 수집만 멈추기: `launchctl unload ~/Library/LaunchAgents/com.security-db.linuxlog.plist`. 30분 뒤 헬스체크가 "돌지 않음"으로 알리므로, 오래 멈출 때는 scheduler 도 옛 이미지로 되돌린다.
- 화면·잡: api·scheduler 를 `-pre3-4` 이미지로. V067 은 표와 칸을 **더하기만** 해서 옛 이미지가 그대로 돈다(옛 이미지로 실제 확인은 3-4B 예행연습에서).
- 표와 들어온 이벤트는 지우지 않는다(감사 로그에 남은 기록과 어긋남). VM 쪽은 `deploy/linux_vm/uninstall_logread.sh`.

## 순서·의존성 표

| V### | 파일 | 구분 | 선행 의존 |
|---|------|------|-----------|
| 0 | `CREATE DATABASE security_db;` + `CREATE EXTENSION vector;` | 준비 | pgvector 설치 필요 |
| V001 | `security_db_starter` | 원본 스키마 | — |
| V002 | `vector_search_addon` | 원본(벡터검색) | 1 (security_events 참조) |
| V003 | `audit_log` | 고도화 1 | 1 |
| V004 | `rbac` | 고도화 2 | 1 |
| V005 | `risk_scoring` | 고도화 3 | 4 |
| V006 | `row_level_security` | 고도화 4 | 4 |
| V007 | `anomaly_detection_queries` | 고도화 5 | 1 (쿼리 전용) |
| V008 | `attack_mapping` | 고도화 6 | 1 |
| V009 | `sample_data_expansion` | 데이터 확충 | **8**(vulnerabilities 의 attack_* 컬럼에 INSERT), 3 |
| V010 | `transaction_example` | 트랜잭션 예제 | 9. 전체가 `@migrate:verify`(스키마 변경 없음, B 절 의도적 FK 위반) |
| V011 | `indexes` | 인덱스 전략 | 9 |
| V012 | `type_hardening` | 마이그레이션 1 | 4 |
| V013 | `cvss_consistency_check` | 마이그레이션 2 | 4 |
| V014 | `audit_log_hardening` | 마이그레이션 3 | 3, 6, **9 이후**(9 가 audit_log TRUNCATE, 이 파일이 차단) |
| V015 | `rls_expansion` | 마이그레이션 4 | 6 |
| V016 | `auth_hardening` | 마이그레이션 5 | 4, 6 — ⚠️ **이 파일의 role 비밀번호(`<역할명>#Tmp-2026!chg`)는 평문 커밋돼 노출된 것으로 간주. V037 + `bootstrap_role_passwords.py` 로 교체됨** |
| V017 | `nvd_integration` | NVD 연동 | 1, **13**(`fn_severity_rank()`) |
| V018 | `fk_policy_hardening` | 보완: FK 참조동작 | 1, 2. 검증절에 RESTRICT 거부 테스트(`@migrate:verify`) |
| V019 | `departments_normalization` | 보완: 부서 마스터 | 1, **6**(`rls_role_department`). `@migrate:verify` |
| V020 | `additional_check_constraints` | 보완: CHECK 제약 | 1, **17** |
| V021 | `search_path_hardening` | 보안: SECURITY DEFINER search_path 고정 | 3,6,14 |
| V022 | `function_privilege_hardening` | 보안: 함수 EXECUTE 최소화 | 4,6,13,17 |
| V023 | `audit_log_hash_chain` | 보안: 감사로그 해시 체인 + 검증함수 | 3,14. 백필 위해 트리거 DISABLE/ENABLE |
| V024 | `column_level_grants` | 보안: assets 컬럼 단위 권한(ip_address 차단) | 4,6. `security_invoker` 뷰(PG15+). `@migrate:verify` |
| V025 | `materialized_risk_score` | 성능: mv_asset_risk_score + 갱신함수 | 1,4,5,9 |
| V026 | `resource_limits` | 보안: 연결수/타임아웃 role 제한 | 4,6. `@migrate:verify`(의도적 timeout 테스트) |
| V027 | `event_types` | 확장: event_type CHECK → 마스터테이블 + FK | **20**(V020 의 CHECK 제거), 9. `@migrate:verify` |
| V028 | `response_timing_check` | 무결성: responses.action_date ≥ event.detected_at 트리거 | 1, 3(트리거 공존). `@migrate:verify` |
| V029 | `synthetic_events_support` | 합성 이벤트 지원: `security_events.description` 컬럼 + `svc_event_ingest` 서비스 계정 + RLS(`[SIM]` 태그 강제) | 1, 4, 6, 20(event_types), 26(자원제한 방침). `@migrate:verify` |
| V030 | `scan_findings_integration` | KISA 설정취약점 통합: `vulnerabilities.source`/`finding_ref`/`remediation` 컬럼 + `scan_runs` 테이블 + `asset_vulnerabilities.scan_run_id`/`observed_detail` | 1, 4(GRANT). `@migrate:verify`. 데이터는 `import_kisa_results.py` 가 적재 |
| V031 | `epss_priority_scoring` | EPSS 연동: `nvd_cve_details.epss_*` 컬럼(0~1 CHECK) + `nvd_status` 에 `PENDING` 추가 + `vw_priority_vulnerabilities`(priority = cvss×epss) | **17**(nvd_cve_details). `@migrate:verify`. 데이터는 `epss_sync.py` 가 적재 |
| V032 | `alert_log` | 실시간 알림 dedup 테이블: `(alert_type, ref_key)` UNIQUE. `alert_poller.py` 가 중복 알림 방지에 사용 | 4(GRANT). `@migrate:verify` |
| V033 | `event_threat_matching` | 벡터검색-이벤트 연결: `security_events.embedding`(threat_reports 와 동일 차원) + `event_threat_matches`(THREAT_REPORT/PAST_EVENT) + `vw_event_threat_matches` | 2(pgvector/threat_reports), 4(GRANT). `@migrate:verify`. 데이터는 `event_threat_linker.py` 가 채움 |
| V034 | `threat_campaign_events` | **데이터 전용**: 실제 이벤트 12건(캠페인 8 + 일반 4) + 대응 12건 INSERT, `threat_reports` 3·5·6·7·8 의 `related_event_id` 연결(이제 8/8). 표본 확충 + 매칭 커버리지 | 9(샘플데이터), 27(event_types), 28(응답 타이밍), 33(임베딩). `@migrate:verify`. 적재 후 `event_threat_linker.py` 재실행 |
| V035 | `reembed_korean_model` | 임베딩 모델 교체: `threat_reports`/`security_events` 의 `embedding` 을 `VECTOR(384)`→`VECTOR(768)` 로 DROP+ADD, HNSW 인덱스 재생성, `event_threat_matches` TRUNCATE. 모델 `all-MiniLM-L6-v2`→`jhgan/ko-sroberta-multitask` | 2, 33. `@migrate:verify`. 적용 후 `generate_embeddings.py` + `event_threat_linker.py` 로 전량 재임베딩 |
| V036 | `cleanup_sim_threat_matches` | **데이터 정리**: `event_threat_matches` 에서 `match_type='THREAT_REPORT'` 이면서 `[SIM]` 합성 이벤트 발인 행 삭제(6건). 합성 이벤트가 실 위협 인텔과 매칭되는 걸 막음. `link_threat_reports()` 쿼리에도 `[SIM]%` 제외 추가(재발 방지) | 33(`event_threat_matches`). `@migrate:verify` |
| V037 | `rotate_exposed_role_passwords` | **보안**: V016 에 평문 커밋된 role 비밀번호 폐기 기록. 본문은 6개 role 에 `COMMENT ON ROLE`(멱등)로 "V016 값은 노출·폐기, `bootstrap_role_passwords.py` 로 로테이션됨" 기록. **⚠️ 선행 조건: `python3 scripts/bootstrap_role_passwords.py` 를 먼저 실행**해 6개 role 비밀번호를 랜덤값으로 교체해 둔 상태여야 함. `@migrate:verify`(옛 비밀번호 로그인 실패 테스트 — 현재 trust 인증이라 SKIP, scram 전환 후 재검증) | 16 |
| V065 | `auth_verify_in_db` | **보안**: DB 가 비밀번호(sha256(argon2id 결과값))·2단계 코드를 직접 확인, 시도 → 결과 두 단계, pgcrypto(`secdb_crypto`). 적용 뒤 `scripts/fill_mfa_verifier.py --apply` 와 새 API 이미지 필요 | 46~52, 57. 「로그인 구조 (3-3)」 |
| V066 | `admin_login_alert` | 관리자 로그인 알림(`ADMIN_LOGIN`), 버려진 확인 시도 정리 | 59, 65 |
| V067 | `linux_auth_log` | 실습 VM 로그인 로그: 출처 `linux_auth_log`, 계정 `svc_linux_log`(함수 3개만), 줄·수집 상태·규칙 4개, `assets.is_lab`, 90일 보존 | 54~56, 60, 61, 63. 「리눅스 로그인 로그 (3-4)」 |

각 그룹(V018~20, V021~26)은 대체로 상호 독립이며 표 순서가 자연스럽다.
V021(search_path)은 V022(EXECUTE 회수)보다 먼저 — 함수 정의를 만지므로.
V023(hash_chain)은 `fn_audit_row_change` 를 재정의하므로 V021 뒤 (파일에 `SET search_path` 를 다시 넣어둠).
V027 은 V020 이 건 `chk_security_events_event_type` 를 제거하고 FK 로 대체하므로 V020 뒤여야 한다.

## 향후 과제 (미적용)

- **파티셔닝**: 아래 "파티셔닝 검토" 섹션 참고. 스크래치 DB(`security_db_part`)에서 검증한
  결과 **라이브 미적용, 향후 과제로 보류**.
- **TLS/SSL**: `TLS_SSL_GUIDE.md` 참고. 운영 반영 시 절차만 문서화, 라이브 미적용.
- **auth_hardening / pg_hba scram 전환**: `auth_hardening.sql` 주석 가이드. 라이브 미적용.

## 보안 감사 대응 (2026-09-08)

### 노출된 V016 비밀번호 로테이션 — `scripts/bootstrap_role_passwords.py` + `V037`

V016 이 6개 운영 role(`security_analyst/admin/manager`, `dept_infra/dev/sales`)의 비밀번호를
`<역할명>#Tmp-2026!chg` 패턴으로 평문 커밋했고 교체된 적이 없었다. 패턴이 예측 가능해
저장소 접근자가 전 계정 비밀번호를 유추할 수 있다.

**적용 순서 (반드시 이 순서):**
```
# 1) 6개 role 비밀번호를 secrets.token_urlsafe(24) 랜덤값으로 로테이션.
#    새 비밀번호는 터미널에 1회만 출력됨 → 즉시 비밀번호 관리자에 저장(재조회 불가).
python3 scripts/bootstrap_role_passwords.py                 # --dry-run 으로 대상만 미리보기 가능
#    --save-to-file secrets/roles_<date>.txt  (secrets/ 는 .gitignore 로 제외됨. 다른 경로는 거부)

# 2) "V016 값은 폐기됨" 을 스키마(role 코멘트)에 기록.
python3 scripts/migrate.py up                               # V037 적용
```
- 새 고정 비밀번호를 SQL/코드/커밋에 다시 하드코딩하지 않는다(그러면 같은 문제 반복).
- 현재 로컬 인증은 `trust` 라 비밀번호 값이 검사되지 않는다 → 이 로테이션은 **scram 전환
  대비 선제 조치**. V037 `@migrate:verify` 의 "옛 비밀번호 로그인 실패" 테스트는 trust 를
  감지하면 SKIP 표시(거짓 통과 아님), scram 전환 후 재실행해 6건 전부 인증 실패해야 정상.
- 2026-09-08 실행: 6개 role 전부 로테이션 완료(scram-sha-256 검증자 저장 확인), V037 적용.

### SOC 대시보드 로그인 게이트 — `scripts/soc_dashboard.py`

DB 레벨 RBAC(`security_manager`)만 있고 앱에는 로그인이 없어, `streamlit run` 포트에
접근 가능한 누구나 SOC 데이터 전체를 볼 수 있었다. `st.set_page_config` 직후, DB 접속/쿼리
전에 실행되는 로그인 게이트를 자체 구현(외부 라이브러리 없음).
```
python3 -c "import bcrypt; print(bcrypt.hashpw(b'비밀번호', bcrypt.gensalt()).decode())"
export SOC_DASHBOARD_AUTH_HASH='<생성된 bcrypt 해시>'
streamlit run scripts/soc_dashboard.py
```
- 비밀번호는 bcrypt 해시로만 비교, 해시는 환경변수로만 주입(코드에 없음).
- `SOC_DASHBOARD_AUTH_HASH` 미설정 시 에러 + `st.stop()` → **fail-closed**(그냥 열어주지 않음).
- 미인증이면 로그인 폼만 렌더하고 `st.stop()` → DB 접속/쿼리 전혀 실행 안 됨.
- 사이드바 "로그아웃" 버튼(`st.session_state.clear()` + `st.rerun()`).
- 앱 레벨 방어이며 DB 레벨 RBAC 는 그대로 유지(defense in depth).

## 파티셔닝 검토 (2026-09-07, 스크래치 DB `security_db_part`)

전체 26개 파일을 스크래치 DB 에 재구축한 뒤 `security_events` / `audit_log` 를
`detected_at` / `changed_at` 기준 월 RANGE 파티션으로 전환 시도.

### `security_events` — **불가 (FK 무결성과 충돌)**

- 파티션 테이블의 UNIQUE/PK 는 **파티션 키 컬럼을 반드시 포함**해야 한다.
  → `PRIMARY KEY (event_id)` 불가 (`ERROR: unique constraint on partitioned table must
  include all partitioning columns`). `PRIMARY KEY (event_id, detected_at)` 만 가능.
- 그러면 `event_id` **단독 UNIQUE** 가 없어져,
  `responses.event_id → security_events(event_id)` 와
  `threat_reports.related_event_id → security_events(event_id)` FK 를 만들 수 없다
  (`ERROR: there is no unique constraint matching given keys`).
- 이 FK 들은 방금 `fk_policy_hardening.sql` 로 정비한 핵심 무결성 장치다. 유지하려면
  `responses`/`threat_reports` 에 `detected_at` 를 복제하고 복합 FK 로 바꾸는 모델 전반의
  침습적 변경이 필요 → 이번 범위를 크게 벗어남.
- **결론: 보류.** 데이터가 수백만 건대로 커지면 그때 (a) 복합키 모델 재설계 또는
  (b) 파티션 대신 `BRIN(detected_at)` 인덱스 + 오래된 데이터 아카이브 테이블 이관을 검토.

### `audit_log` — **기술적으로는 가능하나 이득 대비 복잡도 커서 보류**

- 유입 FK 가 없어 복합 PK `(audit_id, changed_at)` 로 파티션 가능. 기존 행 이관,
  불변성/ TRUNCATE 트리거의 파티션 부모 부착까지 스크래치에서 정상 확인.
- 그러나:
  1. 해시 체인(`fn_audit_row_change` 의 "직전 행 row_hash 조회", `fn_verify_audit_chain`
     의 `ORDER BY audit_id` 순회)이 파티션 다중 스캔이 되고, `audit_id` 단독 인덱스를
     PK 로 못 써서 별도 인덱스 설계가 필요.
  2. 해시 체인 백필의 `ALTER TABLE ... DISABLE TRIGGER` 가 파티션 부모/자식에서 의미가
     달라 마이그레이션 재작성 필요.
  3. `audit_log_archive` (`LIKE audit_log`), `TRUNCATE ... RESTART IDENTITY` 상호작용 재검증 필요.
  4. 다음 달 파티션 사전 생성 잡(pg_partman/cron) 없으면 DEFAULT 파티션에 쌓임.
  5. 현재 이득이 거의 없음 — `audit_log` 는 이미 `fn_archive_audit_log()` →
     `audit_log_archive` 라는 보존/이관 경로가 있다.
- **결론: 보류.** 도입한다면 `fn_archive_audit_log` 를 "월 파티션 detach + archive" 방식으로
  바꾸는 별도 설계로 진행.

라이브 `security_db` 에는 **아무 변경도 적용하지 않았다.**

## 파이썬 후속 단계 (마이그레이션 적용 후)

```
python3 scripts/migrate.py up                          # ← 스키마: V001~V031 적용 (드리프트 검사 포함)
python3 scripts/generate_embeddings.py                 # threat_reports.embedding 8건 채움
python3 scripts/nvd_sync.py                            # nvd_cve_details UPSERT (재실행 안전)
python3 scripts/epss_sync.py                           # nvd_cve_details.epss_* UPSERT (FIRST.org EPSS, 재실행 안전)
python3 scripts/nvd_watch.py                           # nvd_watch_candidates UPSERT (재실행 안전)
python3 scripts/alert_poller.py --dry-run              # 알림 대상 미리보기 (launchd 2분 주기로 자동 실행)
streamlit run scripts/soc_dashboard.py                 # SOC 대시보드 (security_manager 접속)
bash    scripts/backup_scheduled.sh                    # 수동 백업 1회 (launchd 스케줄은 헤더 참고)
```

### 합성(시뮬레이션) 이벤트 생성 — `scripts/generate_synthetic_events.py`

실제 SOC 로그가 없으므로, 현실적 패턴의 **합성** 보안 이벤트를 주기적으로 넣어
대시보드가 살아있게 한다. 접속 계정은 최소권한 서비스 계정 `svc_event_ingest`(V029).

```
python3 scripts/generate_synthetic_events.py            # 1~3개(랜덤) 생성
python3 scripts/generate_synthetic_events.py --count 5  # 5개 (최대 50)
python3 scripts/generate_synthetic_events.py --dry-run  # INSERT 없이 미리보기
```

- **실사건과 구분**: 모든 합성 행의 `description` / `action_taken` 이 `'[SIM] '` 로 시작.
  `WHERE description LIKE '[SIM]%'` 로 골라 삭제/분석제외 가능. 게다가 `svc_event_ingest` 의
  RLS `WITH CHECK (description LIKE '[SIM]%')` 가 태그 없는 INSERT 를 DB 레벨에서 거부한다.
- `event_types` 를 동적 SELECT(하드코딩 없음), 심각도 분포 LOW40/MED35/HIGH20/CRIT5,
  자산은 `assets` 에서 랜덤, `detected_at`≈now, 약 30% 는 `responses` 도 생성
  (`action_date` 는 V028 트리거 통과하도록 항상 `detected_at` 이후).

### KISA 설정취약점 스캔 → DB 통합 — `kisa_scanner.py` + `import_kisa_results.py`

KISA 주요정보통신기반시설 U-01~U-72 진단(설정 취약점)을 실제 리눅스에서 돌려 결과를 DB 에 통합한다.

```
# 1) 리눅스 대상에서 스캔 (root 권장). systemd 컨테이너가 아니면 서비스 항목 일부는 "점검불가".
docker run -d --name kisa_target ubuntu:22.04 sleep infinity
docker exec kisa_target bash -c 'apt-get update -qq && apt-get install -y -qq python3 openssh-server cron rsyslog'
docker cp scripts/kisa_scanner.py kisa_target:/root/
docker exec kisa_target python3 /root/kisa_scanner.py --output-dir /root/scan_out --format both --verbose
docker cp kisa_target:/root/scan_out/. reports/kisa_scans/
docker rm -f kisa_target

# 2) JSON 리포트를 DB 에 적재 ("취약" 만. "점검불가/양호" 는 로그로만)
python3 scripts/import_kisa_results.py            # reports/kisa_scans/ 최신 리포트
python3 scripts/import_kisa_results.py --dry-run  # 미리보기
```

- 설계(V030): KISA 항목 = `vulnerabilities` 행(`source='SCAN'`, `finding_ref='KISA-U-##'`, `cve_id=NULL`).
  스캔 대상 asset 이 없으면 `import_kisa_results.py` 가 생성(`asset_type='SERVER'`, `department='보안팀'`,
  `importance_level=2`). `asset_vulnerabilities` 로 연결하고 `scan_runs` 에 실행 메타 기록.
- **KISA 중요도 → severity / 환산 cvss_score**: 상→HIGH/7.5, 중→MEDIUM/5.0, 하→LOW/2.5.
  환산 cvss 는 실제 CVE 점수가 아니며(`source='SCAN'` 으로 구분) `vw_asset_risk_score`
  (importance × max_open_cvss) 재사용을 위한 것. severity 라벨과 밴드가 일치해
  `vw_cvss_severity_mismatch` 에 오탐을 만들지 않는다.
- 재실행 안전: `finding_ref` UNIQUE + `(asset_id, vuln_id)` PK 로 UPSERT.
- 접속 계정: 관리자 ETL(`nvd_sync.py` 와 동일) → 소유자 계정.

### 실시간 알림 / 에스컬레이션 — `alert_notifier.py` + `alert_poller.py` (V032)

두 소스에 알림을 건다: (a) 최근 CRITICAL `security_events`, (b) 감사로그 해시체인 손상.

- **채널**: `alert_notifier.notify()` 가 macOS 네이티브 알림(기본, 의존 없음) → Slack 웹훅
  (`SLACK_WEBHOOK_URL`) → 이메일(`ALERT_SMTP_*`) 순으로 시도. 발송 여부와 무관하게 `logs/alerts.log` 기록.
- **트리거 방식 = 폴링(launchd 2분)**. LISTEN/NOTIFY 대신 폴링을 고른 이유:
  · 이 프로젝트 운영 계층이 이미 전부 launchd 주기 잡 → 일관성, 상주 데몬 수명관리 불필요.
  · NOTIFY 는 리스너 없을 때 유실(영속성 없음). 폴링 + `alert_log` dedup 은 실행이 밀려도 다음 주기에 자가복구.
  · 규모가 작아(이벤트 수십~수백/일) 2분 지연은 데모에 충분.
  · 대량/즉시성이 필요해지면 `security_events` 트리거 `pg_notify` + 상주 리스너로 전환(그때도 `alert_log` dedup 재사용).
- **중복 방지**: `alert_log(alert_type, ref_key)` UNIQUE. `INSERT .. ON CONFLICT DO NOTHING RETURNING` →
  행이 반환되면 신규 → 발송. `security_events` 는 안 건드리므로 감사 트리거/해시체인에 영향 없음.
  ref_key: CRITICAL_EVENT=`event_id`, AUDIT_CHAIN=`db명:breaks수:깨진audit_id들`.
- **CRITICAL 범위**: `detected_at >= now() - 2h` (오래된 이벤트 알림은 무의미). `[SIM]` 이벤트도 알림하되
  문구에 `[SIM]` 표기(`ALERT_INCLUDE_SIM=0` 으로 제외 가능).
- `verify_audit_chain.sh` 는 ALERT(exit 2) 시 `alert_poller.py --source audit` 를 호출한다(같은 dedup 경유).

### 유사 사례 자동 매칭 — `event_threat_linker.py` (V033)

기존 벡터검색(`generate_embeddings.py` + `search_similar_reports.py`)은 threat_reports 에만
임베딩이 있어서 "사람이 검색어를 입력"해야 유사 사례를 찾을 수 있었다. `event_threat_linker.py`
는 이를 `security_events` 인입 파이프라인에 붙인다.

- **1단계 임베딩**: `security_events.description IS NOT NULL AND embedding IS NULL` 인 행을
  threat_reports 와 동일 모델(**jhgan/ko-sroberta-multitask, 768차원** — V035 에서
  all-MiniLM-L6-v2 384차원에서 교체)로 임베딩 → 같은 벡터 공간이라 코사인 거리(`<=>`)로 직접 비교.
- **2단계 매칭**: 아직 해당 `match_type` 을 시도하지 않은 이벤트(`NOT EXISTS` 체크)마다
  - `THREAT_REPORT`: threat_reports 중 유사도 상위 TOP_K(3), `MIN_SIMILARITY`(**0.60** — V035
    ko-sroberta 분포 기준 재튜닝, 이전 MiniLM 은 0.45) 이상만
  - `PAST_EVENT`: 이미 임베딩된 다른 security_events(자기 자신 제외) 중 유사도 상위 TOP_K, 임계값 이상만
  `event_threat_matches` 에 저장.
- **재실행 안전**: "아직 그 match_type 을 시도 안 한 이벤트"만 대상으로 삼는 것 + `(event_id, match_type,
  대상)` UNIQUE 인덱스(`uq_etm_dedup`, `matched_report_id`/`matched_event_id` 는 `COALESCE(-1)` 로 감싸
  NULL 이 서로 다른 값 취급되는 걸 피함) + `ON CONFLICT DO NOTHING` 이중 방어.
- **왜 재계산이 아니라 저장인가**: alert_log/scan_runs 와 같은 이유 — 대시보드가 매 새로고침마다
  벡터 유사도를 다시 계산할 필요가 없고, threat_reports 가 나중에 늘어나면 같은 이벤트라도 새 매칭
  행이 추가되는 이력이 남는다.
- **대시보드**: `soc_dashboard.py` 섹션 i — **i-0(수동 연결 ground truth)** / i-1(THREAT_REPORT
  자동매칭) / i-2(PAST_EVENT 자동매칭) 로 분리. i-0 는 `threat_reports.related_event_id` 로 사람이
  확인한 정답 쌍 + "자동매칭 재현" 컬럼(정답 대비 모델 재현율). i-1/i-2 는 각자 유사도순 상위
  15건, SIM 필터(`coalesce(description,'') NOT LIKE '[SIM]%'`) 연동.
- **적용 완료**: V033(2026-09-08) → V034 실제 이벤트 12건 → **V035 한국어 임베딩 모델 교체**.
  V035 후: `threat_reports` 커버리지 **8/8**(report 5 포함), i-0 정답 8쌍 전부 i-1 이 재현(재현율
  100%), PAST_EVENT 인위적 유사도 1.000 **0건**. 상세: PROJECT_LOG 2026-09-08 V035 항목.

### 원본 이벤트 description 백필 — `scripts/backfill_event_descriptions.py`

`security_events.description` 은 V029 에서 뒤늦게 추가된 컬럼이라, 그 전에 넣은 큐레이션
이벤트(event_id 1~30)는 `description IS NULL` → V033 임베딩/매칭 대상에서 통째로 빠져 있었다.
이 스크립트가 그 30건을, 이벤트가 이미 참조하는 실데이터만으로 한 줄 한국어 요약해 채운다.

- 근거 컬럼: `assets.asset_name`, `vulnerabilities.cve_id`/`description`(vuln_id 있을 때),
  `severity`, `event_type`, `status`, `detected_at`, `responses.action_taken`.
  **새 사실 생성 안 함**, `[SIM]` 접두사 안 붙임(실제 이벤트 구분 유지).
- 두 모드:
  · **백필**(기본): `description IS NULL` 인 이벤트만, `UPDATE … WHERE description IS NULL` 멱등.
  · **`--rewrite`**(2026-09-08): 이미 채워진 큐레이션 이벤트(1~30, non-SIM)를 재작성.
    `UPDATE … WHERE event_id = %s` 로 명시 지정. 문장 끝에 그 이벤트의 실제 `status` +
    첫 `responses.action_taken` 요지를 붙여, (event_type, asset, CVE) 조합이 같아도 문장이
    갈라지게 한다 — 1차 백필의 "완전 동일 문장 → 유사도 1.000" 문제 해소용.

```
python3 scripts/backfill_event_descriptions.py                    # 백필 미리보기
python3 scripts/backfill_event_descriptions.py --apply            # 백필 반영
python3 scripts/backfill_event_descriptions.py --rewrite          # 재작성 미리보기
python3 scripts/backfill_event_descriptions.py --rewrite --apply  # 재작성 반영
psql -d security_db -c "SELECT count(*) FROM fn_verify_audit_chain();"   # breaks=0 확인
python3 scripts/event_threat_linker.py                            # 임베딩/매칭
```

- 1차 백필(2026-09-08)은 (event_type, asset, CVE) 동일 시 문장이 완전히 같아 PAST_EVENT
  매칭에 유사도 1.000 이 26건 생겼다. `--rewrite`(status 조각 추가) + V035(ko-sroberta) 재임베딩
  후 30건 전부 고유 문장이 되고 인위적 1.000 은 0건이 됐다.

### 합성 이벤트 THREAT_REPORT 매칭 제외 — `V036` + `event_threat_linker.py`

`threat_reports` 는 사람이 큐레이션한 실제 위협 인텔리전스다. `generate_synthetic_events.py`
가 템플릿으로 찍어내는 `[SIM]` 합성 이벤트가 여기에 매칭되면 `event_threat_matches` 에
분석 신호를 오염시키는 노이즈가 쌓인다(대시보드 SIM 토글은 화면에서만 가림).

- **스크립트**: `event_threat_linker.py` 의 `link_threat_reports()` pending 쿼리에
  `AND coalesce(e.description,'') NOT LIKE '[SIM]%'` 추가 → 합성 이벤트는 THREAT_REPORT
  매칭 후보에서 아예 빠진다. `link_past_events()` 는 그대로(합성/실이벤트 간 패턴 반복 관찰용).
- **V036 (`cleanup_sim_threat_matches`)**: 스크립트 수정 전에 이미 저장된 SIM 발 THREAT_REPORT
  매칭 6건(event 41·53·57·58·62·63, 전부 report 4)을 DELETE. `@migrate:verify` 에서
  SIM 발 THREAT_REPORT = 0, PAST_EVENT SIM 매칭은 유지, `fn_verify_audit_chain()` 0행 확인.
- 적용 후 `python3 scripts/event_threat_linker.py` 재실행 → THREAT_REPORT 시도 로그에 실제
  이벤트만 나오고 SIM `event_id` 는 안 나오면 정상.

## 자동 스케줄 (launchd) — 등록 완료 (threatlink 는 2026-09-08 추가)

> ⛔ **1-5B(2026-12-25)부터 쓰지 않는다.** 7종은 내려서 `~/Library/LaunchAgents/disabled_security_db/` 로 옮겼다 — 잡은 `scheduler` 컨테이너가 돌린다.
> 아래 "등록" 을 그대로 하면 읽기 전용 Homebrew 5432 에 붙어 전부 실패한다. 되돌릴 때는 「되돌리기 절차 (1-5B)」를 따른다.
> 아래 "해제" 의 `rm` 은 쓰지 말 것(plist 는 지우지 않고 옮겨 둔다). launchd 에 남는 것은 바깥 감시 `com.security-db.dockerwatch` 하나다.

프로젝트를 `~/security_db_project` 로 옮긴 뒤 아래 **여섯 개** LaunchAgent 가 정상 등록·실행됨
(`launchctl start` → 전부 **exit 0** 확인).

| plist (scripts/) | Label | 주기 | 하는 일 | 실행 로그 |
|---|---|---|---|---|
| `com.security-db.backup.plist` | `com.security-db.backup` | 매일 03:30 | `pg_dump --format=custom` → `db_backups/` + `pg_dumpall --roles-only` → `roles_<ts>.sql`, 14일/7개 보존정책 | `db_backups/backup.log` (+ `~/Library/Logs/security-db-backup.{out,err}.log`) |
| `com.security-db.synth.plist` | `com.security-db.synth` | 25분마다 | `generate_synthetic_events.py` 로 합성 이벤트 1~3건 생성 | `~/Library/Logs/security-db-synth.{out,err}.log` |
| `com.security-db.threatlink.plist` | `com.security-db.threatlink` | **10분 주기** (`StartInterval 600`) | `event_threat_linker.py` — 신규 `security_events` 임베딩 채우기 + `threat_reports`/과거 이벤트 코사인 유사도 자동 매칭 (`event_threat_matches`). synth(25분)보다 촘촘하게 잡아 신규 이벤트를 놓치지 않음 | `~/Library/Logs/security-db-threatlink.{out,err}.log` |
| `com.security-db.auditverify.plist` | `com.security-db.auditverify` | 매일 04:00 | `verify_audit_chain.sh` — `fn_verify_audit_chain()` 실행, breaks>0 이면 `*** ALERT ***` 기록 + `alert_poller.py --source audit` 호출 + exit 2 | `logs/audit_verify.log` |
| `com.security-db.epsssync.plist` | `com.security-db.epsssync` | 매일 05:00 | `epss_sync.py` — FIRST.org EPSS 재동기화 (EPSS 값은 매일 갱신) | `~/Library/Logs/security-db-epsssync.{out,err}.log` |
| `com.security-db.alertpoll.plist` | `com.security-db.alertpoll` | **2분 주기** (`StartInterval 120`) | `alert_poller.py` — 최근 2h CRITICAL 이벤트 + 감사체인 손상 폴링 → `alert_notifier` 발송 (`alert_log` dedup) | `~/Library/Logs/security-db-alertpoll.{out,err}.log` |
| `com.security-db.healthcheck.plist` (2026-12-22 추가) | `com.security-db.healthcheck` | **30분 주기** + `RunAtLoad` | `healthcheck.py` — 위 6개 잡의 등록·종료코드, 최신 백업, `vector` 동작, 파이프라인 신선도, 해시체인 점검 → FAIL 은 하루 1번·복구 시 1번 알림 (`logs/healthcheck_state.json` 1차, `alert_log` HEALTH 2차, V038) | `logs/healthcheck.log` (+ `~/Library/Logs/security-db-healthcheck.{out,err}.log`) |

### 등록 / 해제 / 확인

```
# 등록 (일곱 개)
cp scripts/com.security-db.*.plist ~/Library/LaunchAgents/
for j in backup synth threatlink auditverify epsssync alertpoll healthcheck; do launchctl load ~/Library/LaunchAgents/com.security-db.$j.plist; done

# 스케줄이 살아있는지 확인 (가운데 숫자 = 마지막 종료코드, 0 이면 정상)
launchctl list | grep security-db

# 즉시 1회 실행
for j in backup synth threatlink auditverify epsssync alertpoll healthcheck; do launchctl start com.security-db.$j; done

# 로그 확인
tail -f db_backups/backup.log
tail -f logs/audit_verify.log
tail -f ~/Library/Logs/security-db-synth.out.log
tail -f ~/Library/Logs/security-db-threatlink.out.log
tail -f ~/Library/Logs/security-db-alertpoll.out.log
tail -f logs/alerts.log            # 알림 발송 이력 (모든 채널)
tail -f logs/healthcheck.log       # 헬스체크 한 줄 요약 (30분마다)

# 해제
for j in backup synth threatlink auditverify epsssync alertpoll healthcheck; do launchctl unload ~/Library/LaunchAgents/com.security-db.$j.plist; done
rm ~/Library/LaunchAgents/com.security-db.*.plist
```

주의:
- `com.security-db.{synth,threatlink,epsssync,alertpoll,healthcheck}.plist` 의 `ProgramArguments` 는 프로젝트
  전용 가상환경 **`/Users/summer/security_db_project/.venv/bin/python`** 을 가리킨다(2026-12-22, anaconda 기본
  환경에서 교체 — 다른 프로젝트 설치에 휘둘리지 않게). `.venv` 를 다시 만들면 경로가 같으므로 plist 수정은 불필요.
  `verify_audit_chain.sh` 가 해시체인 손상 시 부르는 `alert_poller.py` 도 같은 `.venv` 를 쓴다.
- `alertpoll` 은 macOS 네이티브 알림이 기본. `EnvironmentVariables` 에 `SLACK_WEBHOOK_URL` /
  `ALERT_SMTP_*` 를 넣으면 해당 채널도 자동 시도한다. `ALERT_INCLUDE_SIM=0` 이면 `[SIM]` CRITICAL 은 알림 제외.
- `epss_sync` 가 만든 `nvd_status='PENDING'` 행은 `nvd_sync.py` 실행 시 SYNCED 로 정리된다
  (정기화하려면 05:00 잡 앞에 `nvd_sync.py` 도 등록).
- 25분 주기면 하루 약 100~150건이 쌓인다. 데모 기간에만 `load`, 끝나면 `unload` 하거나
  `ProgramArguments` 에 `--count 1` 을 추가해 볼륨을 줄일 수 있다.

### threatlink 등록 이력 (2026-09-08)

V033 마이그레이션 적용 + `event_threat_linker.py` 첫 실행을 확인한 뒤 여섯 번째 잡으로 등록함.
`launchctl load` → `launchctl start` → `launchctl list | grep security-db` 결과 가운데 숫자 **0**
(exit 0) 확인. 첫 launchd 실행 로그: 신규 임베딩 9건 · THREAT_REPORT 매칭 12건 · PAST_EVENT 매칭
27건 추가 → `event_threat_matches` 누적 THREAT_REPORT 52건 / PAST_EVENT 99건. `.err.log` 은 위
"주의" 의 numpy/scipy `UserWarning` 한 줄뿐.

## PostgreSQL 업그레이드 절차 (2026-12-22 추가)

2026-11-26 `postgresql@15` 15.19 → 15.20 업그레이드로 keg 가 바뀌면서 소스 빌드로 넣어 둔
pgvector(`vector.so`, `extension/vector*`)가 사라졌고, 이후 26일간 백업·합성·매칭·알림이 조용히
실패했다(`reports/PROJECT_LOG.md` 0-1 장애 보고서). 그래서 `postgresql@15` 는 평소 **`brew pin`**
상태로 두고, 업그레이드는 아래 순서로만 한다. `brew upgrade` 전체 실행도 pin 덕분에 이 포뮬러는 건너뛴다.

```
# 1) pin 해제
brew unpin postgresql@15

# 2) 업그레이드 전 수동 백업 (실패하면 exit 1 — 여기서 멈출 것)
bash scripts/backup_scheduled.sh

# 3) 업그레이드 (pgvector 포뮬러는 설치하지 않는다 — 다른 메이저 버전을 끌어옴)
brew upgrade postgresql@15
brew services restart postgresql@15      # 이 Mac 은 brew services(sh.brew.postgresql@15)로 서버를 띄운다

# 4) pgvector 재빌드 — DB extversion 과 같은 태그를 PG_SYSROOT 우회로 빌드·설치·확인
bash scripts/rebuild_pgvector.sh

# 5) 전체 점검 (알림 없이 결과만) — 전부 OK 여야 한다
python3 scripts/healthcheck.py --dry-run

# 6) 다시 pin
brew pin postgresql@15
brew list --pinned                         # postgresql@15 확인
```

- 4)에서 `ALTER EXTENSION vector UPDATE` 는 하지 않는다. 확장 버전을 올리는 건 별도 작업으로 다룬다.
- 5)가 FAIL 이면 6)으로 가지 말고 원인부터 본다. 백업 FAIL 은 2) 결과, `extension` FAIL 은 4) 결과를 확인한다.

## 컨테이너 DB (병행 운영) — 1-1·1-2, 2026-12-22

> 🔁 **1-5B(2026-12-25)부터 5434 가 운영, 5432 의 `security_db` 는 읽기 전용** — 아래 포트 표는 전환 전 기록. 지금 표는 문서 맨 앞.
>
> ⚠️ **지금은 PostgreSQL 이 이 맥에 여러 개 떠 있다.** 포트를 반드시 확인하고 쓴다.
>
> | 포트 | 무엇 | 역할 |
> |---|---|---|
> | **5432** | Homebrew `postgresql@15` (`security_db`) | **운영** — launchd 잡 7종이 여기에 쓴다. trust 인증 |
> | **5434** | 이 저장소 `compose.yaml` 의 `db` (`security-db-postgres`) | **검증용 병행 DB** — scram + TLS |
> | 5435 | `compose.yaml` 의 `db-test` (profile `test`, `cluster_name=security_db_test`, tmpfs) | **pytest 전용 일회용** — `run_tests.sh` 가 띄웠다 내림 |
> | 5433 | 다른 프로젝트 컨테이너 `aegis-postgres` (pg17) | **이 프로젝트와 무관 — 접속 금지** |
>
> 컨테이너 포트는 `.env` 의 `PG_CONTAINER_PORT`(기본 5433, 이 맥은 5433 충돌로 5434). 셸에 `PGPORT`/`PGHOST` 를
> **전역 export 하지 않는다** — 명령마다 앞에 붙이고, 쓰기·삭제 전에 대상 포트를 출력해 확인한다.

구성: `compose.yaml`(서비스 `db`, 테스트용 `db-test`) · `deploy/postgres/Dockerfile`(자체 이미지) ·
`deploy/postgres/postgresql.conf`(바꾸는 항목만) · `deploy/postgres/pg_hba.conf`(trust 없음, `hostssl`/`local` 만 scram,
비SSL `host` 는 reject) · `deploy/certs/`(TLS, 커밋 금지) · `.env`(관리자·테스트 비밀번호, 커밋 금지) ·
`secrets/pgpass`(서비스 role 비밀번호, 커밋 금지). 이미지는 **자체 빌드 `security-db/postgres:15.20-pgvector0.8.0`**
(공식 `postgres:15.20-bookworm@sha256:d779f60c…` + pgvector 0.8.0 소스 빌드 — 운영 DB extversion 과 같음).
1-1 의 `pgvector/pgvector:0.8.0-pg15`(PG 15.14)는 15.15~15.20 보안 수정이 빠져 1-2 에서 교체했다.

### 기동 / 정지
```
bash scripts/gen_dev_certs.sh                 # 처음 한 번 (deploy/certs/)
cp .env.example .env                           # POSTGRES_PASSWORD 를 secrets.token_urlsafe(32) 로 채움(화면 출력 금지)
docker compose up -d db
docker compose ps                              # STATUS 가 (healthy), PORTS 가 127.0.0.1:5434->5432
docker compose logs -f db                      # 접속·인증 실패 로그(log_connections=on)
docker compose stop db                         # 정지 (데이터 볼륨 security-db_pgdata 는 남음)
docker compose down                            # 컨테이너 삭제 (볼륨은 남음). 볼륨까지 지우는 -v 는 쓰지 말 것
```

### 접속 (항상 `sslmode=verify-full`)
```
PGHOST=localhost PGPORT=5434 PGUSER=postgres PGSSLMODE=verify-full PGSSLROOTCERT=deploy/certs/ca.crt \
  psql -d security_db                           # 비밀번호는 프롬프트 입력 또는 ~/.pgpass(600)
# 또는 URI
psql "postgresql://postgres@localhost:5434/security_db?sslmode=verify-full&sslrootcert=deploy/certs/ca.crt"
```
- `localhost` 는 `::1` 을 먼저 시도해 `Connection refused` 한 줄을 찍은 뒤 `127.0.0.1` 로 붙는다(포트는 IPv4 에만 바인딩). 오류 판단은 마지막 줄을 본다.
- `sslmode=disable` 은 `pg_hba.conf rejects connection … no encryption` 으로 거부된다(의도).
- 운영 role 6개와 서비스 role 9개는 1-2 에서 비밀번호를 새로 설정했다(`secrets/` 아래 600 파일·`secrets/pgpass`). `summer` 는 컨테이너에서 `NOSUPERUSER NOLOGIN`, superuser 는 `postgres` 하나.

### 복원 절차 (운영 DB 덤프 → 컨테이너)
```
# 1) 운영 DB(5432)에서 새 덤프 — 운영 db_backups/ 와 보존정책은 건드리지 않게 임시 폴더로
PGPORT=5432 BACKUP_DIR=/tmp/sdb_restore PGDATABASE=security_db bash scripts/backup_scheduled.sh

# 2) 컨테이너(5434)에 role → DB 순서로 복원 (아래 C 는 컨테이너 접속 환경변수 묶음)
C="PGHOST=localhost PGPORT=5434 PGUSER=postgres PGSSLMODE=verify-full PGSSLROOTCERT=deploy/certs/ca.crt"
env $C psql -X -d postgres -v ON_ERROR_STOP=0 -f /tmp/sdb_restore/roles_<ts>.sql
env $C createdb -T template0 -E UTF8 --locale=en_US.utf8 security_db
env $C pg_restore -d security_db --no-owner /tmp/sdb_restore/security_db_<ts>.dump

# 3) 검증: env $C python scripts/migrate.py status --database security_db  → 적용 38 · 미적용 0 · drift 0
```
- roles 파일에는 같은 Homebrew 클러스터의 다른 프로젝트 role(`course_*`, `svc_fds_scorer`)도 들어 있다 — 비밀번호가 없어 로그인 불가, 무해.
- 덤프가 `--no-owner` 라 복원된 객체 소유자는 `postgres` 다(운영 DB 는 `summer`).

### 테스트는 `scripts/run_tests.sh` 로만 — 운영 클러스터에서 pytest 금지
```
bash scripts/run_tests.sh                 # db-test 기동(--wait) → pytest tests/ -v → db-test 정지·삭제(tmpfs 폐기)
bash scripts/run_tests.sh -k service_roles  # 추가 인자는 pytest 로
```
- **왜**: pytest 의 스크래치 DB 프로비저닝(`migrate.py up`)이 V004·V006·V016·V029 를 다시 실행하고, role 은
  **클러스터 전체** 객체라 같은 클러스터의 운영 role 비밀번호가 마이그레이션에 적힌 공개 값으로 덮인다
  (1-1 에서 발견 — Homebrew 운영 DB 의 6개 role 이 V016 값이었다. 1-2 에서 재로테이션).
- **안전장치**: `tests/conftest.py` 가 어떤 쓰기보다 먼저 `SHOW cluster_name` 을 보고 `security_db_test` 가 아니면
  `pytest.exit` 한다. Homebrew 5432·컨테이너 `db` 에 직접 pytest 를 돌려도 "no tests ran" 으로 멈추고 아무것도 바뀌지 않는다(1-2 에서 두 곳 확인).
- 정리에 `docker compose down` 을 쓰지 않는다 — `db` 까지 내려간다. `run_tests.sh` 는 `db-test` 만 stop/rm 한다.
- CI(`migrate-check.yml`)도 같은 이미지를 빌드해 `db-test` 에서 마이그레이션 재현 + `run_tests.sh` 를 돈다.

### 컨테이너 DB 이미지 빌드·업그레이드 (1-2)
`deploy/postgres/Dockerfile` — 멀티스테이지. build 단계에서 이미지의 `postgresql-15` 와 **같은 패키지 버전**의
`postgresql-server-dev-15` 로 pgvector `v0.8.0` 을 `make OPTFLAGS=""` 빌드하고, 최종 이미지에는 `lib/`(vector.so·bitcode)와
`extension/` 파일만 복사한다(빌드 도구 없음).
```
# PG 마이너 업그레이드 (예: 15.20 → 15.21)
#  1) Docker Hub 에서 postgres:15.21-bookworm 의 digest 확인
docker pull postgres:15.21-bookworm && docker image inspect postgres:15.21-bookworm --format '{{index .RepoDigests 0}}'
#  2) Dockerfile 의 ARG PG_IMAGE 태그·digest, compose.yaml 의 image 태그(15.21-pgvector0.8.0)를 교체
#  3) 컨테이너 DB 덤프를 임시 폴더에 먼저 뜬다 (pg_dump -Fc)
#  4) 빌드 → 재기동 (같은 볼륨 — 같은 메이저 안의 마이너 업그레이드라 데이터 형식 동일)
docker compose build db && docker compose up -d db
#  5) 확인: SELECT version() / extversion 0.8.0 / HNSW indisvalid / fn_verify_audit_chain() 0행 / migrate.py status
bash scripts/run_tests.sh
```
- pgvector 버전을 올릴 때는 `ARG PGVECTOR_VERSION` 과 함께 `ALTER EXTENSION vector UPDATE` 를 별도 작업으로 다룬다(운영 DB 와 함께).
- 1-2 스캔(trivy 0.76.2, HIGH/CRITICAL): 자체 이미지 HIGH 127·CRITICAL 4 (PostgreSQL·libpq 관련 0) / 이전 `0.8.0-pg15` HIGH 359·CRITICAL 23 (PostgreSQL·libpq 관련 114). 남은 것은 Go stdlib(gosu)·krb5·sqlite·libxml2 등 베이스 OS 패키지 — 수정은 별도 범위.

### 서비스 role (V039) 과 `secrets/pgpass`
잡마다 `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` role 을 두고 코드가 실제로 쓰는 것만 GRANT 했다.
RLS 테이블은 BYPASSRLS 대신 role 별 정책(`p_events_svc_*`, `p_assets_svc_*`)을 추가했다.

| role | 잡/스크립트 | 읽기 | 쓰기 | 실행 | 연결·시간 제한 |
|---|---|---|---|---|---|
| `svc_event_ingest` (V029) | synth `generate_synthetic_events.py` | assets(id·name·dept), event_types, staff(id·name) | security_events·responses INSERT (RLS `[SIM]` 강제) + 시퀀스 | — | 3 · 15s |
| `svc_threatlink` | `event_threat_linker.py` | security_events(event_id·description·embedding), threat_reports(report_id·title·embedding), event_threat_matches | security_events UPDATE(embedding), event_threat_matches INSERT + 시퀀스 | — | 2 · 60s |
| `svc_alertpoll` | `alert_poller.py` (auditverify 손상 알림 포함) | security_events(7컬럼), assets(id·name), alert_log, audit_log | alert_log INSERT(6컬럼)·UPDATE(channels) + 시퀀스 | fn_verify_audit_chain | 2 · 30s |
| `svc_epss` | `epss_sync.py` | vulnerabilities(cve_id), nvd_cve_details, vw_priority_vulnerabilities | nvd_cve_details INSERT(cve_id·nvd_status·epss 4)·UPDATE(epss 4) | — | 2 · 30s |
| `svc_nvd` | `nvd_sync.py`, `nvd_watch.py` | vulnerabilities(cve_id), nvd_cve_details, vw_cvss_nvd_mismatch, nvd_watch_candidates | nvd_cve_details INSERT/UPDATE(NVD 컬럼), nvd_watch_candidates INSERT/UPDATE | — | 2 · 60s |
| `svc_healthcheck` | `healthcheck.py` | security_events(description·detected_at), event_threat_matches(matched_at), nvd_cve_details(epss_model_date), audit_log, alert_log(id·type·ref_key) | alert_log INSERT(6컬럼) + 시퀀스 | fn_verify_audit_chain | 2 · 60s |
| `svc_auditverify` | `verify_audit_chain.sh` | audit_log | — | fn_verify_audit_chain | 2 · 120s |
| `svc_maintenance` | 정비(1-3 스케줄러) | — | — | fn_archive_audit_log(interval), fn_refresh_risk_score() — 둘 다 SECURITY DEFINER + search_path 고정 | 1 · 10min |
| `svc_kisa_import` | `import_kisa_results.py` | assets(id·name), scan_runs, vulnerabilities, asset_vulnerabilities | assets INSERT(5컬럼), scan_runs·vulnerabilities·asset_vulnerabilities INSERT/UPDATE(필요 컬럼) + 시퀀스 | — | 2 · 60s |
| `security_manager` (V004) | 사람용(1-5 부터 대시보드는 svc_dashboard) | 대시보드 테이블·뷰 전부 SELECT | audit_log INSERT ⚠️(V014 설계 — 대시보드에는 불필요, 회수 후보) | — | 15 · 30s |
| `svc_dashboard` (V043) | SOC 대시보드 컨테이너 `soc_dashboard.py` | security_events(6컬럼)·responses(2)·vulnerabilities(2)·audit_log(6, 해시·변경값 제외)·threat_reports(3)·event_threat_matches(3)·nvd_watch_candidates(6) + 뷰 5개 | **없음** (+ `default_transaction_read_only=on`) | fn_cvss_band, fn_severity_rank (뷰 안 함수는 조회 role 기준 검사) | 5 · 30s |
| `svc_deadline` (V055) | 기한 잡 `deadline_job.py` | — | — | fn_deadline_refresh, fn_deadline_digest_claim, fn_deadline_digest_mark (SECURITY DEFINER) | 2 · 60s |
| `svc_loginwatch` (V059) | 로그인 이상 알림 `login_watch.py` | — | — | fn_login_alert_claim, fn_login_alert_mark (SECURITY DEFINER, V066: 관리자 로그인 알림 포함) | 2 · 30s |
| `svc_image_scan` (V063) | 이미지 점검 가져오기 `import_image_scan.py`(맥, `scan_images.sh`) | — | — | fn_image_scan_import (SECURITY DEFINER) | 2 · 120s |
| `svc_linux_log` (V067) | 실습 VM 로그인 로그 가져오기 `collect_linux_log.py`(맥 launchd) | — | — | fn_linux_log_begin, fn_linux_log_import, fn_linux_log_report (SECURITY DEFINER) | 2 · 60s |

- 모든 서비스 role 은 다른 테이블 쓰기·DELETE·DDL·감사로그 수정·role 생성이 거부된다(`tests/test_service_roles.py`, V039 검증절 20건).
- 비밀번호는 마이그레이션에 넣지 않는다. 설정·갱신:
```
# 컨테이너 db (5434) — 서비스 role 9개, 해당 host:port:db 줄만 교체
PGHOST=localhost PGPORT=5434 PGUSER=postgres PGSSLMODE=verify-full PGSSLROOTCERT=deploy/certs/ca.crt \
  python scripts/bootstrap_role_passwords.py --database security_db --service-roles \
    --pgpass-file secrets/pgpass --pgpass-host localhost --pgpass-port 5434 --no-print
```
- 스크립트는 코드에 비밀번호 없이 `PGPASSFILE=secrets/pgpass` + 잡별 `*_DB_USER`(.env.example) 로 접속한다:
```
PGHOST=localhost PGPORT=5434 PGSSLMODE=verify-full PGSSLROOTCERT=deploy/certs/ca.crt PGPASSFILE=secrets/pgpass \
  HEALTHCHECK_DB_USER=svc_healthcheck python scripts/healthcheck.py --dry-run
```
- `*_DB_USER` 를 비우면 libpq 기본(OS 사용자 `summer`)으로 접속 — **지금 launchd 잡(Homebrew 5432, trust)은 이 상태 그대로**다.
  잡 전환은 1-3(스케줄러 컨테이너)에서 `secrets/pgpass` 를 secret 으로 마운트해 한다.
- ⚠️ 새 클러스터에 마이그레이션만 적용하면 V004·V006·V016·V029 의 공개된 비밀번호가 role 에 들어간다. 적용 직후
  `bootstrap_role_passwords.py`(운영 role 6개)와 `--service-roles`(9개)를 반드시 실행한다.

### 인증서 재생성
```
bash scripts/gen_dev_certs.sh --force          # CA·서버 인증서를 새로 만든다(825일)
docker compose restart db                       # 시작 명령이 deploy/certs → /var/lib/postgresql/certs 로 다시 복사
```
- **개발용 자체 서명 인증서다.** 운영 장비로 옮길 때는 정식 CA 발급 인증서(서버 이름 SAN 포함)로 교체하고,
  클라이언트 `sslrootcert` 도 그 CA 로 바꾼다. SAN 은 `localhost, 127.0.0.1, ::1, db`.
- 키는 호스트에 600 으로 두고, 컨테이너가 시작할 때 root 단계에서 `postgres:postgres 600` 으로 복사한다
  (맥 바인드 마운트는 uid 999 소유권을 그대로 보여주지 않고, PostgreSQL 은 키 파일 소유자·권한을 검사한다).

## 스케줄러 컨테이너 (그림자 운영) — 1-3, 2026-12-23

> ✅ **1-5B(2026-12-25)부터 유일한 잡 실행기다.** launchd 7종은 내렸고, 아래 "그림자 운영" 설명은 전환 전 기록이다(외부 API 이중 호출도 끝).
>
> ⚠️ **그림자 운영 중**: 같은 잡이 두 곳에서 돈다 — launchd 7종 → Homebrew 5432(운영), `scheduler` 컨테이너 → 컨테이너 `db`(5434).
> 두 DB 는 서로 독립이라 행 수가 조금씩 달라진다(합성 이벤트 무작위 등). 실제 전환(최종 덤프 → launchd 종료)은 1-5 에서 한 번에.
> **외부 API 를 두 곳에서 하루 두 번씩 부른다** — NVD(nvd_sync 04:30 + nvd_watch 05:15, 키 없으면 요청당 6초)·FIRST EPSS(05:00).
> 호출량이 작아(CVE 12개) 제한에 걸리진 않지만, 전환 전까지만 이 상태로 둔다.

구성: `deploy/worker/Dockerfile`(python:3.11-slim-bookworm digest 고정, `requirements.txt -c requirements.lock`, torch CPU 휠,
`postgresql-client-15` 15.20, supercronic v0.2.52 sha256 검증 — 3-2C-2 부터는 같은 소스를 Go 1.27.5 로 직접 빌드, 비root `app`(uid 10001)) · `deploy/worker/crontab` ·
`deploy/worker/entrypoint.sh`(root 로 secrets 를 `/run/app`(tmpfs)에 app 소유 600 으로 복사 → `HOME=/app` 으로 app 권한으로 내려감) ·
`scripts/run_job.sh`(잡 → 서비스 role·명령·제한시간, 결과를 `job_runs`(V041)에 기록) · `.dockerignore`(허용 목록: scripts·requirements·deploy/worker 만).
런타임 비밀은 compose `secrets:` 로만: `secrets/pgpass_container`(주소만 `db:5432` 인 pgpass), `deploy/certs/ca.crt`, Discord 웹훅(선택).

| 잡 | 주기 (TZ=Asia/Seoul) | DB role | 비고 |
|---|---|---|---|
| alertpoll | 2분 | svc_alertpoll | 컨테이너는 `ALERT_INCLUDE_SIM=0` — 수집이 아닌(예시·합성) CRITICAL 은 알림 안 함(3-1 부터 출처로 판단) |
| threatlink | 10분 | svc_threatlink | 모델은 `hfcache` 볼륨(`HF_HUB_OFFLINE=1`) |
| ~~synth~~ | **3-1(2026-12-28)부터 멈춤** | svc_event_ingest | 예전 `*/25`. 손으로 실행·다시 켜기는 위 「데이터 출처 (3-1)」 |
| healthcheck | 30분 | svc_healthcheck | `HEALTHCHECK_MODE=container` — launchd 대신 `jobs` 점검(job_runs) |
| refresh_risk | 매시 05분 | svc_maintenance | `fn_refresh_risk_score()` — pg_cron 이 없어 그동안 미실행 |
| deadline_refresh | 매시 35분 | svc_deadline | 위험 수용 만료·기한 다시 맞춤(2-4) |
| loginwatch | 5분 | svc_loginwatch | 로그인 이상 알림(2-6): 15분 실패 20회 초과·관리자 잠김. 같은 상황 1번, 끝남 알림 없음 |
| archive_audit | 03:00 | svc_maintenance | `fn_archive_audit_log(interval '1 year')` — V014 기본값 |
| purge_job_runs | 03:10 | svc_maintenance | `fn_purge_job_runs()` — job_runs 90일 보존(V041) |
| purge_auth_events | 03:20 | svc_maintenance | `fn_purge_auth_events()` — 인증 기록 1년·끝난 세션 30일(V050, 2-2B) |
| backup | 03:30 | svc_backup | `pg_dump` → 맥 폴더 `db_backups/container/`(1-5, 700·600, 14일). `pg_read_all_data` + BYPASSRLS, 쓰기 없음(V041). pgBackRest 와 별개의 Docker 밖 사본 |
| auditverify | 04:00 | svc_auditverify | 손상 시 알림은 svc_alertpoll 로 |
| nvd_sync | 04:30 | svc_nvd | epss 보다 먼저(PENDING 정리 순서). NVD 를 기다리는 동안 DB 트랜잭션을 열어 두지 않는다(2-2B — idle_in_transaction 1분에 끊기던 것) |
| epss | 05:00 | svc_epss | |
| nvd_watch | 05:15 | svc_nvd | 지금까지 수동이던 것 |
| deadline_digest | 09:00 | svc_deadline | 처리 기한 요약 알림(2-4). 해당 없으면 안 보냄, 하루 1건 |

### 기동 / 확인
```
python scripts/bootstrap_role_passwords.py --derive-pgpass localhost:5434 db:5432 \
    --pgpass-file secrets/pgpass --derive-out secrets/pgpass_container        # 비밀번호 변경 없이 주소만 파생
docker compose build scheduler && docker compose up -d scheduler
docker compose logs -f scheduler                       # 잡 출력은 [잡이름] 접두사, 종료 줄 "[잡] 종료 exit=N"
docker compose exec -u app scheduler /app/scripts/run_job.sh epss     # 잡 1개 수동 실행 (반드시 -u app)
# 최근 실행 기록
PGHOST=localhost PGPORT=5434 PGSSLMODE=verify-full PGSSLROOTCERT=deploy/certs/ca.crt PGPASSFILE=secrets/pgpass PGUSER=svc_jobmon \
  psql -d security_db -c "SELECT job, exit_code, finished_at FROM job_runs ORDER BY finished_at DESC LIMIT 20"
```
- 첫 기동 때 한 번, 호스트의 모델 캐시를 `hfcache` 볼륨에 복사한다(1GB 재다운로드 방지):
```
M=models--jhgan--ko-sroberta-multitask
docker compose run --rm --no-deps --entrypoint sh -v "$HOME/.cache/huggingface/hub/$M:/src:ro" scheduler \
  -c "mkdir -p /hfcache/hub && cp -a /src /hfcache/hub/$M && chown -R app:app /hfcache"
```
- `run_job.sh` 는 표에 없는 잡 이름을 거부(exit 64)하고, 잡 결과 기록(svc_jobmon)이 실패해도 잡의 종료 코드를 그대로 돌려준다.
- 헬스체크(container 모드)의 `jobs` 점검: 잡마다 마지막 성공이 "주기 × 2 + 10분" 안이고 가장 최근 실행이 성공이어야 OK.
  일일 잡은 새로 기동한 직후 기록이 없으면 FAIL — 수동으로 1회씩 돌려 두거나 다음 날까지 기다린다.

### 잡 하나만 멈추기
`deploy/worker/crontab` 에서 그 줄 앞에 `#` → `docker compose up -d --build scheduler`(crontab 은 이미지에 들어간다).
급할 땐 컨테이너째 `docker compose stop scheduler`(다른 잡도 멈춤). healthcheck 의 `JOB_PERIODS` 에서도 그 잡을 빼야 `jobs` 점검이 FAIL 하지 않는다
(`tests/test_healthcheck.py::test_job_periods_match_worker_crontab` 가 둘의 불일치를 잡는다).

### 컨테이너에 파일 연결하기 — 3-4B 규칙
**파일 하나를 연결하지 않는다.** git 이 그 파일을 새로 만들면(브랜치 바꾸기·pull·편집기 저장) 컨테이너는 지워진 옛 파일을 가리킨다. 두 번 겪었다: `postgresql.conf`(3-3), backup 의 `run_job.sh`(12-31, 11시간 반 동안 pgBackRest 잡 멈춤).
- 스크립트·crontab → **이미지에 넣는다**. 고친 뒤 `docker compose build backup && docker compose up -d --no-deps backup`(scheduler·api 도 같은 방식). DB 이미지 태그를 바꾸면 `deploy/backup/Dockerfile` 의 `PG_IMAGE` 도 바꾼다(시험이 확인).
- 설정(`deploy/postgres/*.conf`) → **폴더째** `/etc/postgresql/conf` 에 연결. 바뀐 내용은 reload·재시작 때 적용.
- 비밀 파일(`secrets:`)은 예외 — 값을 바꾸면 그것을 쓰는 컨테이너를 **다시 만든다**(`up -d --force-recreate --no-deps <서비스>`).
- `tests/test_image_build.py::test_compose_has_no_single_file_mounts` 가 막는다.

**운영에 바꿔 넣는 순서**(웹이 잠깐 끊김): 백업(pg_dump) → `docker compose build backup scheduler` → `docker compose up -d --no-deps db`(healthy 확인, `SHOW config_file`·`hba_file`·`log_parameter_max_length*`) → `up -d --no-deps backup scheduler` → `pgbackrest_check`·`pgbackrest_diff`(`-u postgres`) → healthcheck.
되돌리기: `git show a1b3957:compose.yaml > logs/old_compose.yaml` 뒤 `docker compose --project-directory . -f logs/old_compose.yaml up -d --no-deps <서비스>` 로 옛 연결 방식을 되살린다(데이터 볼륨은 그대로), worker 는 `3-2c-pre3-4b` 태그.

### 밀린 잡 자동 실행 — 1-6, 2026-12-25
supercronic 은 맥이 잠들거나 꺼져 놓친 시각을 채우지 않는다(12-24 재시동·12-25 잠자기로 새벽 백업이 실제로 빠짐). 그래서 `scheduler`·`backup`
컨테이너가 각각 **10분마다 `scripts/catchup.sh run <자기 crontab>`** 을 돌려 밀린 잡을 1번씩 실행한다. 새벽 일정 자체는 그대로다.

| 컨테이너 | 맡는 잡 (crontab 순서, 단 맨 앞 우선) | 실행 순서 |
|---|---|---|
| scheduler (`/app/crontab`) | archive_audit · purge_job_runs · purge_auth_events · backup · auditverify · nvd_sync · epss · nvd_watch | **backup(pg_dump) 먼저**, 나머지는 crontab 순서 |
| backup (`/deploy/backup/crontab`) | pitr_drill · pgbackrest_full · pgbackrest_diff | **pitr_drill → full → diff**. full 이 밀렸으면 diff 는 안 돌린다(full 이 대신함) |

- **판정**(`scripts/catchup_plan.sql`, `svc_jobmon` 으로 `job_runs` 를 읽기만): crontab 의 가장 최근 예정 시각 이후 **성공 기록이 없으면** 밀린 것.
  여러 번 놓쳤어도 가장 최근 1회분만 1번 실행한다. 예정 시각은 **crontab 에서만** 읽는다(스크립트에 시각을 적지 않음 — pytest 가 확인).
  짧은 주기 잡(alertpoll·threatlink·synth·healthcheck·refresh_risk·pgbackrest_check)은 저절로 다시 돌아 대상이 아니다.
- **겹침 방지**: `run_job.sh` 가 잡별 잠금(`flock`, `/tmp/run_job_locks/<잡>.lock`)을 잡는다. 같은 잡이 이미 돌고 있으면
  `[잡] 이미 실행 중 — 건너뜀` 을 찍고 exit 0 — `job_runs` 에 남기지 않는다. 예정 시각 뒤 15분은 정기 실행에 맡긴다. catchup 자체도 한 번에 하나만.
- **재시도**: 밀린 실행이 실패하면 **1시간 뒤**, 예정 1회당 **최대 3번**. 그 뒤는 시도하지 않고 헬스체크 `jobs` FAIL 알림에 맡긴다.
  정기 실행 실패도 1시간 간격은 지키지만 3번 횟수에는 넣지 않는다.
- **깨어난 직후**: nvd_sync·nvd_watch(services.nvd.nist.gov)·epss(api.first.org)는 TCP 443 연결을 먼저 확인하고, 안 되면 횟수를 쓰지 않고 다음 확인(10분 뒤)으로 미룬다.
  실행 중에 다시 잠들어 제한시간에 걸리면 실패 1회로 세고 1시간 뒤 다시 한다. 잠금은 프로세스가 죽으면 커널이 푼다.
- **구분**: 밀린 실행은 `job_runs.message` 첫 줄이 `[catchup] 예정 <시각>`, 컨테이너 로그는 `[catchup] …` 줄과 `[잡] 시작 … (밀린 실행, 예정 …)`. 스키마 변경 없음.
- **헬스체크 유예**: container 모드는 `job_runs` 에서 15분 넘는 공백 뒤 잡이 다시 돌기 시작한 시각을 '재개' 로 보고, **60분 동안** `backup`(덤프 나이)·`jobs`(오래됨)·신선도를
  SKIP 한다. 실패한 실행·기록 없음은 유예 없이 FAIL, 60분이 지나면 오래된 것도 FAIL. 지금도 잡이 멈춰 있으면(공백 진행 중) 유예하지 않는다.
- **짧은 주기 잡은 '깨어 있던 시간'으로 센다(3-4B)**: 위의 '재개' 판정은 15분 넘는 공백만 본다. 맥이 자다 깨다를 되풀이하면(12-31 새벽~정오) 공백이 짧아 유예가 일찍 끝나고,
  매시간 잡이 자는 사이 한 번 빠진 것만으로 13:30 에 거짓 FAIL 이 왔다. 그래서 주기 1시간 이하 잡·fresh_match·linux_log 는 `scripts/awake_clock.py` 로 잔 시간을 뺀다.
  alertpoll(2분)과 healthcheck 가 `logs/awake_clock.tsv` 에 벽시계와 CLOCK_MONOTONIC(Docker VM 이 멈추면 함께 멈춤)을 적는다. 기록이 없는 구간은 예전처럼 벽시계로 센다.
  일일·주간 잡, 실패한 실행, 기록 없음은 그대로다. 대가: 매시간 잡이 정말 멈추면 벽시계가 아니라 깨어 있던 시간으로 2시간 남짓 뒤에 알린다.
- **한계**: 잠든 동안의 WAL 보관·알림·짧은 주기 잡 공백은 채워지지 않는다(맥이 깨어 있어야 돈다).

```
# 판정만 보기 (실행 안 함)
docker compose exec -u app scheduler /app/scripts/catchup.sh plan /app/crontab
docker compose exec -u postgres backup /deploy/scripts/catchup.sh plan /deploy/backup/crontab
#   → 잡|예정 시각|판정(done·due·wait_regular·retry_wait·gave_up·covered_by_full)|밀린 실행 실패 횟수|마지막 실패
# 무엇이 밀린 실행이었나
docker compose logs scheduler backup | grep '\[catchup\]'
# 끄기 (두 컨테이너 모두): .env 에 CATCHUP_DISABLED=1 → docker compose up -d scheduler backup   (켜기: 0 또는 줄 삭제)
```

### Discord 알림 설정 (사용자가 할 일)
1. Discord 에서 알림 받을 채널 → **채널 편집 → 연동 → 웹후크 → 새 웹후크** → 이름 지정 → **웹후크 URL 복사**
2. 저장소 루트의 터미널에서 **아래 명령을 먼저 실행**하고, 입력 대기 상태가 되면 그때 URL 을 붙여 넣고 Enter (화면에 표시되지 않는다):
   ```
   printf '웹훅 URL 붙여넣기 후 Enter: '; read -rs DISCORD_URL; echo
   ( umask 077; printf '%s\n' "$DISCORD_URL" > secrets/discord_webhook_url ); unset DISCORD_URL
   ```
   - 명령을 먼저 실행하는 이유: `pbpaste > …` 방식은 그 명령을 복사하는 순간 클립보드의 URL 이 명령 텍스트로 덮어써져,
     URL 대신 명령 문자열이 파일에 저장된다(1-3 에서 실제로 발생).
   - `umask 077` 로 처음부터 600 으로 만들고, 셸 내장 `printf` 로 써서 URL 이 프로세스 목록·셸 히스토리에 남지 않는다.
     bash·zsh(맥 기본) 둘 다 동작한다(`read -p` 는 zsh 에서 뜻이 달라 쓰지 않음).
   - 파일 내용은 `https://discord.com/api/webhooks/…` 한 줄이어야 한다. URL 이 아닌 값이면 `alert_notifier.py` 가 보내지 않고 "URL 형식이 아님" 만 기록한다.
3. `.env` 에 `DISCORD_WEBHOOK_SECRET_FILE=./secrets/discord_webhook_url` → `docker compose up -d --force-recreate scheduler`
   (secrets 원본 경로만 바뀐 경우 compose 가 변경을 감지하지 못해 `--force-recreate` 가 필요하다 — 1-3 에서 확인)
4. 1회 테스트(값은 출력되지 않는다):
   `docker compose exec -u app scheduler python /app/scripts/alert_notifier.py --title "테스트" --message "연결 확인"` → `발송 채널: discord`
- 웹훅 URL 은 비밀번호와 같다(아는 사람은 누구나 채널에 글을 쓸 수 있음). 커밋·로그 금지 — `alert_notifier.py` 는 URL 을 어떤 로그에도 남기지 않고,
  URL 형식이 아닌 값이면 보내지 않는다. 메시지는 embed 1개·2000자 이내, 실패 시 재시도 3회(429 는 retry_after) 후 포기 — 잡은 계속 돈다.

## 백업과 시점 복구 (pgBackRest) — 1-4, 2026-12-23

대상은 **컨테이너 db(5434)** 뿐(Homebrew 5432 는 기존 pg_dump `backup` 잡이 계속 — 1-5 전환 전까지).

- **WAL 보관**: db 가 `archive_mode=on`, `archive_command=pgbackrest --stanza=security_db archive-push %p`, `archive_timeout=300`(compose `command` 의 `-c` — db-test 엔 없음).
  비동기 push(`archive-async`) + `archive-push-queue-max=4GiB`.
- **백업 컨테이너 `backup`**: db 와 같은 이미지(pgBackRest 2.60.2), postgres(비root), **네트워크 없음**(`network_mode: none`), pgdata **읽기 전용**,
  DB 는 공유 유닉스 소켓(`pgsocket` 볼륨)으로만 `svc_pgbackrest`(V042: 백업 시작·종료·WAL 전환·설정 조회만, 테이블 권한 없음)로 접속.
  저장소 `pgbackrest_repo` 볼륨, 암호화 `aes-256-cbc`, 압축 zst, 보존 full 2개. 드릴 공간 `/drill`(tmpfs 1 GiB). 일정은 supercronic(`deploy/backup/crontab`).
- **잡**(모두 `job_runs` 기록, healthcheck `jobs` 가 감시): `pgbackrest_full` 일 02:00 · `pgbackrest_diff` 월~토 02:00 · `pgbackrest_check` 매시 20분 · `pitr_drill` 일 **01:20**(02:00 전체 백업 직전 — 이유는 아래 「드릴」).
- **감시**: healthcheck(container) `wal_archive` — `pg_stat_archiver` 의 가장 최근 시도가 실패면 FAIL, 현재 WAL 이 2개 넘게 앞서고 마지막 보관이 15분 넘으면 FAIL. 쓰기가 없어 WAL 이 안 생기는 건 OK.

### 상태 확인 / 수동 백업
```
docker compose exec -u postgres backup pgbackrest --stanza=security_db info          # 백업 목록·크기·WAL 범위
docker compose exec -u postgres backup pgbackrest --stanza=security_db check         # WAL 1개 보관까지 확인
docker compose exec -u postgres backup /deploy/scripts/run_job.sh pgbackrest_full    # 수동 full (job_runs 기록)
docker compose exec -u postgres backup /deploy/scripts/run_job.sh pgbackrest_diff    # 수동 차등
```
처음 한 번: `docker compose exec -u postgres backup pgbackrest --stanza=security_db stanza-create` → `check` → full.

### 드릴 (`scripts/pitr_drill.sh`, backup 컨테이너 안)
```
docker compose exec -u postgres backup /deploy/scripts/run_job.sh pitr_drill                       # 최신 시점: 행 수·해시체인·vector·HNSW·마이그레이션 + RTO/RPO
docker compose exec -u postgres -e DRILL_QUERY="SELECT ..." backup \
    /deploy/scripts/run_job.sh pitr_drill time '2026-12-23 11:43:10+09'                            # 그 시각으로 복원해 DRILL_QUERY 실행
# 복원할 백업 지정(선택, 두 모드 모두): 끝에 --set <라벨>. 라벨은 pgbackrest info 의 값, 형식이 다르거나 저장소에 없으면 복원 전에 실패
docker compose exec -u postgres backup /deploy/scripts/run_job.sh pitr_drill latest --set 20261223-114245F
```
- **정기 드릴은 백업 직전(일 01:20)**: 전날 02:00 백업 이후 하루치 WAL 을 재생하는 가장 불리한 상태를 매주 시험한다. 백업 직후(이전 02:40)에는 재생할 WAL 이 거의 없어 아래 결함이 드러나지 않았다.
  소요는 WAL 170개에 10초 안팎이라 02:00 전에 끝난다. 같은 분의 `pgbackrest_check` 와 동시에 돌려도 충돌이 없었다(2026-12-24).
- **WAL 누적 결함(2026-12-24 run 1033, 수정됨)**: 복원된 WAL 은 `pg_wal` 에 남아 있다가 restartpoint 때 지워진다. 기본 `max_wal_size`(1 GB)에서는 지워지기 전에 `/drill`(1 GiB)이 가득 차,
  백업에서 WAL 58개를 넘게 재생하면 실패했다. 임시 서버에 `max_wal_size=128MB`, `checkpoint_completion_target=0` 을 줘 약 4~6개마다 지우게 했다.
  WAL 168개를 재생해도 `/drill` 최대 약 250 MiB(25%), `pg_wal` 최대 약 130 MiB 이고 WAL 수에 비례해 늘지 않는다. `/drill` 은 1 GiB 그대로다.
- 결과에 `재생 WAL N개, restartpoint N회, /drill 최대 …, pg_wal 최대 …` 한 줄이 남는다. `/drill` 이 80% 를 넘으면 ⚠ 를 찍는다. 이 경고가 보이면 운영에서 체크포인트 사이에 대량 쓰기가 있었는지 본다
  (restartpoint 는 WAL 안의 체크포인트 기록에서만 만들 수 있다).
- 복구 중 임시 서버가 죽으면 기다리지 않고 바로 실패로 끝내고 서버 로그 마지막 부분을 남긴다(전에는 10분을 다 기다렸다).
- 복원은 `/drill`(tmpfs)에만. 대상이 pgdata 거나 그 안이면, `/drill` 이 tmpfs 가 아니면 아무것도 안 하고 exit 1.
- 임시 서버는 `archive_mode=off`(같은 저장소에 WAL·타임라인을 올리지 않음), `cluster_name=pitr_drill`, TCP 없음(전용 소켓 + trust), 상한은 복원본 pg_control 이상.
  끝나면 항상 정지·삭제. 실패는 exit 1 → `job_runs` 에 실패로 남는다(잘못된 키·없는 시점으로 확인).

### 실제 장애 때 복구 (새 볼륨에 복원 → 검증 → 전환)
> ⚠️ 이 절차의 **복원 단계**는 드릴(tmpfs)로 검증했지만, **볼륨 전환까지 한 번에 해 본 적은 없다**. 처음 할 때는 아래 순서를 그대로 따르고 각 단계 결과를 확인한다.
> **복구 대상은 절대 기존 `pgdata` 볼륨이 아니다**(기존 볼륨은 원인 조사·되돌리기용으로 남긴다).
```
# 0) 쓰기를 멈춘다. 공간: Docker 디스크에 DB 크기 + 약 1 GB(아래 설명) 이상 남았는지 확인 — docker system df, 맥 디스크 여유
docker compose stop scheduler
# 1) 새 볼륨에 복원 (최신 시점. 특정 시각이면 --type=time --target='…' --target-action=promote 추가)
docker volume create security-db_pgdata_restore
docker compose run --rm --no-deps --entrypoint sh -v security-db_pgdata_restore:/restore backup -c \
  'chown postgres:postgres /restore && chmod 700 /restore && exec /bin/sh /deploy/backup/entrypoint.sh \
   pgbackrest --stanza=security_db --pg1-path=/restore restore'
# 2) 검증: 새 볼륨으로 임시 서버(WAL 보관 끔)를 띄워 행 수·fn_verify_audit_chain()·migrate.py status 확인
docker compose run --rm --no-deps -v security-db_pgdata_restore:/var/lib/postgresql/data db \
  postgres -c config_file=/etc/postgresql/conf/postgresql.conf -c hba_file=/etc/postgresql/conf/pg_hba.conf -c archive_mode=off      # 다른 셸에서 접속해 확인 후 종료
# 3) 전환: db 정지 → compose.yaml 의 volumes.pgdata 에 `name: security-db_pgdata_restore` 지정 → db 기동
docker compose stop db && docker compose up -d db
# 4) 복구 후 첫 full 백업(새 타임라인 기준) → scheduler 재개
docker compose exec -u postgres backup /deploy/scripts/run_job.sh pgbackrest_full && docker compose start scheduler
```

- **재생할 WAL 전체만큼의 공간은 필요 없다.** 운영 설정(`max_wal_size` 1 GB)으로 WAL 169개(2.6 GB)를 재생했을 때 `pg_wal` 은 최대 1,008 MiB, DB 를 합쳐 1,119 MiB 였다(2026-12-24, 일회용 컨테이너에서 측정).
  그래서 새 볼륨에는 **DB 크기 + 약 1 GB** 를 최소로, 체크포인트 사이 대량 쓰기에 대비해 2 GB 이상을 여유로 잡는다. 공간이 모자라면 2) 에서 `-c max_wal_size=128MB -c checkpoint_completion_target=0` 을 더하면 된다(드릴과 같은 설정).

### 암호화 키 보관 (사용자가 할 일)
- 키 파일: `secrets/pgbackrest_cipher`(600, gitignore). db·backup 컨테이너는 시작할 때 tmpfs 의 `/run/pgbackrest/conf.d/cipher.conf`(600)로만 받는다 —
  이미지·볼륨·`docker inspect` 환경변수에 없다(1-4 확인). pgBackRest 로그에는 `<redacted>` 로 표시된다.
- ⚠️ **이 키를 잃으면 저장소의 백업 전체를 복구할 수 없다.** 같은 맥이 고장 나면 키도 함께 잃으므로 **비밀번호 관리자에 따로 보관**한다.
  (`cat secrets/pgbackrest_cipher` 를 화면에 띄우지 말고, 관리자 앱의 "파일 첨부" 또는 클립보드 복사 `pbcopy < secrets/pgbackrest_cipher` 후 붙여넣기.)

### 한계
- **저장소가 DB 와 같은 디스크(이 맥의 Docker 볼륨)에 있다.** 맥이나 디스크가 고장 나면 DB 와 백업을 함께 잃는다 — 원격 저장소(repo2: S3 호환 등)를 추가해야 해결된다(장비를 옮길 때).
- `archive-push-queue-max=4GiB`: 저장소가 막혀 pg_wal 이 4 GiB 를 넘으면 pgBackRest 가 WAL 을 **버리고** PostgreSQL 에는 성공으로 알린다 → 디스크는 지키지만 그 구간은 PITR 공백.
  보관 실패는 healthcheck `wal_archive` 가 큐가 차기 훨씬 전에 FAIL(30분 주기)로 알리고, 공백은 주간 `pitr_drill`(최신 시점 복원)이 실패로 드러낸다.
- RPO 는 최대 `archive_timeout`(5분) + 비동기 push 지연. 맥 잠자기 동안은 Docker VM 이 멈춰 보관·백업도 멈춘다(1-3 관찰).
- 백업 컨테이너는 db 의 소켓 디렉터리를 `pgsocket` 볼륨으로 공유한다 — db 컨테이너를 다시 만들어도 backup 재시작 없이 새 소켓을 본다(1-4 에서 db 재생성 직후 `check` 성공 확인).

## 대시보드 컨테이너 · 바깥 감시 · Docker 밖 백업 사본 — 1-5A, 2026-12-23

> 전환(1-5B) 전 준비로 만들었다(당시 운영은 Homebrew 5432). 1-5B(2026-12-25)부터 컨테이너 `db`(5434)가 운영이다.

### 대시보드 컨테이너 `dashboard`
- 워커 이미지(`security-db/worker:<단계>`, streamlit 포함)를 재사용하고 명령만 `streamlit run`. 비root(app, uid 10001), 루트 파일시스템 읽기 전용,
  `cap_drop: ALL`(entrypoint 가 secret 을 app 소유로 복사하는 데 필요한 5개만 다시 줌), `no-new-privileges`, 포트 **`127.0.0.1:8501`** 만, 헬스체크 `/_stcore/health`.
- DB 는 **읽기 전용 `svc_dashboard`(V043)** 한 줄짜리 pgpass(`secrets/pgpass_dashboard`)만 받는다. 다른 서비스 role 비밀번호·웹훅은 넘기지 않는다.
- 대시보드에 쿼리를 추가하면 V043 방식의 새 마이그레이션으로 GRANT 를 더하고 `tests/test_service_roles.py` 의 `DASHBOARD_QUERIES` 에도 넣는다.

#### 로그인 비밀번호 설정 (사용자가 할 일)
```
python scripts/set_dashboard_password.py          # 입력 2번(화면에 안 보임, 12자 이상) → secrets/dashboard_auth_hash (bcrypt 해시만, 600)
echo 'DASHBOARD_AUTH_HASH_SECRET_FILE=./secrets/dashboard_auth_hash' >> .env
docker compose up -d --force-recreate dashboard   # http://127.0.0.1:8501
```
- 해시가 없으면 빈 자리표시 파일(`deploy/worker/no_dashboard_auth_hash`)이 넘어가 **대시보드가 열리지 않는다**(fail-closed, "로그인 비밀번호가 설정되지 않아…").
- 렌더 확인: `SOC_DASHBOARD_SHOOT_PW=<비밀번호> SOC_DASHBOARD_SHOT_DIR=<임시 폴더> python scripts/_shoot_dashboard.py` — 9개 섹션 + 예외 0 이면 exit 0.

### 바깥 감시 `com.security-db.dockerwatch` (맥 launchd, 5분)
헬스체크는 Docker 안(scheduler)에서 돈다 — Docker 가 멈추면 알림도 멈춘다. 그래서 Docker 밖에서 하나 더 본다. **알리기만 하고 재시작하지 않는다.**

| 점검 | 기준 |
|---|---|
| docker | `docker info` 가 20초 안에 응답 |
| containers | postgres·backup·scheduler·dashboard running, 헬스체크 있는 것(db·dashboard)은 healthy |
| scheduler | `job_runs` 마지막 alertpoll 10분 이내 (컨테이너 db 5434, svc_healthcheck, verify-full). 깨어난 지 30분 미만이면 SKIP |
| disk | 맥 디스크 여유 20GB 미만 WARN, 10GB 미만 FAIL (GB=10^9) |

- 알림: 맥 팝업 + Discord. 같은 항목은 하루 1번, 나빠지면(WARN→FAIL) 한 번 더, OK 로 돌아오면 '복구됨' 1번(healthcheck.py 방식). Docker 가 응답하지 않으면 containers·scheduler 는 SKIP.
- 기록: `logs/dockerwatch.log`(한 줄 요약), `logs/dockerwatch_state.json`(중복 방지), 알림은 `logs/alerts.log`.
```
cp scripts/com.security-db.dockerwatch.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/com.security-db.dockerwatch.plist
launchctl list | grep dockerwatch ; tail -3 logs/dockerwatch.log
python scripts/docker_watch.py --dry-run          # (plist 의 PGHOST/PGPORT 등을 명령 앞에 붙여서)
```
- **전환(1-5B) 때 launchd 7종을 내려도 dockerwatch 는 남긴다.**

### Docker 밖 백업 사본 `db_backups/container/`
- pgBackRest 저장소와 pg_dump 볼륨이 모두 `Docker.raw` 하나에 있어 그 파일이 깨지면 함께 잃는다 → scheduler 의 `backup`(pg_dump) 잡을 맥 폴더 바인드 마운트로 옮겼다.
- **덤프는 평문(전 테이블 데이터)이다.** 폴더 700, 파일 600(`run_job.sh` 가 backup 잡에 `umask 077`). 보존정책은 그대로 14일·최소 7개. 저장소(git)에는 들어가지 않는다(`.gitignore` 의 `db_backups/`).
- 옛 볼륨 `security-db_backups` 는 지우지 않고 남겨 뒀다(1-4 까지의 컨테이너 덤프). 맥 자체가 고장 나면 이 사본도 잃는다 — 다른 장비/외장 디스크 사본은 아직 없다.

### CI (1-5)
- 워커 이미지도 빌드하고 `scripts/ci_worker_smoke.sh` 로 확인: `supercronic -test`(scheduler·backup crontab), `scripts/*.py` 전부 컴파일 + 주요 13개 import + 대시보드 의존성, 실행 사용자 uid 10001, 이미지에 `secrets/`·`.env`·인증서 없음.
- `db-test` 비밀번호는 환경변수 대신 secret 파일 `secrets/pg_test_password`(600). `run_tests.sh` 가 없으면 `.env` 의 `PG_TEST_PASSWORD`(없으면 새 난수)로 만든다.

### 전환 예행연습 (B-2 의 "새 DB 로 복원 → 비교" 까지)
```
# 1) Homebrew 5432 에서 REPEATABLE READ 스냅샷을 내보내고(pg_export_snapshot) 같은 스냅샷으로 지문 + pg_dump --snapshot
#    → 덤프와 비교 기준이 정확히 같은 시점 (잡이 계속 돌아도 어긋나지 않음)
# 2) 컨테이너 5434: createdb -T template0 -E UTF8 --locale=en_US.utf8 <새 DB>; pg_restore --no-owner --exit-on-error
# 3) psql -X -At -F $'\t' -f scripts/cutover_fingerprint.sql   (양쪽) → diff. 소유자(owner.*)는 summer→postgres 가 정상
# 4) job_runs: pg_dump --data-only -t public.job_runs (컨테이너 security_db) → pg_restore 새 DB (SEQUENCE SET 포함)
```
- `scripts/cutover_fingerprint.sql`: 전 테이블 행 수·시퀀스, 1-1 의 구조 항목(뷰·매트뷰·함수·트리거·인덱스·정책·RLS·FK·CHECK), HNSW, 확장 버전, 해시체인, 최대 id,
  마이그레이션 개수·체크섬, 벡터 연산·상위 3, DB 권한(`datacl`), DB 단위 설정(`pg_db_role_setting`), 시스템 함수 권한(`svc_pgbackrest`),
  테이블·컬럼·함수 권한, 스키마 권한, RLS 정책 본문, 소유자. 정렬은 `COLLATE "C"`(macOS 와 glibc 의 정렬이 달라 해시가 달라지는 것 방지).
- 1-5A 결과와 발견한 문제(`job_runs` 권한)는 PROJECT_LOG 1-5A, V044 로 해결한 뒤의 재확인(108항목, 문제 0)은 PROJECT_LOG 1-5B 준비 항목.
- 1-5B 준비부터 지문에 테이블·뷰·시퀀스별 권한 전체(`relacl.*`, 소유자는 OWNER 로)와 `acl.default`(pg_default_acl)도 들어간다.

## 최종 전환 (1-5B) — 2026-12-25 00:06~00:08

Homebrew 5432 `security_db` → 컨테이너 `db`(5434) `security_db`. 결과·수치는 PROJECT_LOG 1-5B 항목.

| 단계 | 한 일 |
|---|---|
| B-1 멈추기 (00:06:39) | launchd 7종 `launchctl bootout` → plist 를 `~/Library/LaunchAgents/disabled_security_db/` 로 이동(삭제 아님, dockerwatch 는 남김). `docker compose stop dashboard scheduler backup`(exit 0). 두 `security_db` 접속 0 확인 |
| B-2 옮기기 | Homebrew 스냅샷(REPEATABLE READ + `pg_export_snapshot`)으로 지문 + 최종 덤프 → `db_backups/cutover_20261225/`(700, 파일 400, `SHA256SUMS`). 컨테이너에 새 DB `security_db_new` 로 복원(`--no-owner --exit-on-error`). 지문 비교(`scripts/cutover_fingerprint.sql`). `job_runs` 를 그림자 DB 에서 이동. 이름 바꾸기: `security_db` → **`security_db_shadow_20261225`**, `security_db_new` → `security_db` |
| B-3 다시 켜기 (00:07:59) | backup → scheduler → dashboard. pgBackRest full(`20261225-000759F`) → 최신 시점 드릴(새 DB 행 수 확인). nvd_sync → epss → nvd_watch, backup(pg_dump), healthcheck 8개 OK, dockerwatch 4개 OK |
| B-4 잠그기 | `ALTER DATABASE security_db SET default_transaction_read_only = on`(5432). UPDATE·CREATE TABLE·nextval 거부 확인. 서버·다른 DB 는 그대로 |

### 되돌리기 절차 (컨테이너 → launchd + Homebrew)
> ⚠️ **전환 뒤 컨테이너 `security_db` 에 쌓인 데이터(새 이벤트·매칭·감사로그·알림 기록·job_runs 등)는 되돌리면 빠진다.** Homebrew 는
> 2026-12-25 00:06 의 상태 그대로다. 필요하면 1) 에서 뜬 덤프로 나중에 골라 옮긴다(자동 병합 절차는 없다).
```
# 0) 무엇이 문제인지 먼저 기록(PROJECT_LOG). 되돌리기는 마지막 수단.
# 1) 컨테이너 쓰기 멈춤 + 그 시점 덤프 보관
docker compose stop dashboard scheduler          # backup·db 는 계속 (WAL 보관 유지)
PGHOST=localhost PGPORT=5434 PGUSER=postgres PGSSLMODE=verify-full PGSSLROOTCERT=deploy/certs/ca.crt \
  pg_dump -Fc -d security_db -f db_backups/rollback_<날짜>/security_db_container.dump      # 폴더 700, umask 077
# 2) Homebrew 잠금 해제 (대상 포트 확인 후)
echo "대상 5432"; PGPORT=5432 psql -X -d postgres -c "ALTER DATABASE security_db RESET default_transaction_read_only"
# 3) launchd 7종 복귀
mv ~/Library/LaunchAgents/disabled_security_db/com.security-db.*.plist ~/Library/LaunchAgents/
for j in backup synth threatlink auditverify epsssync alertpoll healthcheck; do
  launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.security-db.$j.plist; done
launchctl list | grep security-db                 # 7종 + dockerwatch, 가운데 숫자 0
# 4) 확인: Homebrew 로 healthcheck (launchd 모드) — 전부 OK
PGPORT=5432 .venv/bin/python scripts/healthcheck.py --dry-run
# 5) 바깥 감시: dashboard·scheduler 를 멈춘 채 두면 dockerwatch 가 containers FAIL 을 알린다 →
#    plist 의 DOCKER_WATCH_CONTAINERS 를 security-db-postgres,security-db-backup 으로 줄이거나 원인을 고친 뒤 다시 켠다.
```
- 다시 컨테이너로 갈 때는 이 절차(B-1~B-4)를 처음부터 다시 한다. Homebrew 가 원본이 되므로 최종 덤프·복원·지문 비교를 생략하지 않는다.

### 7일 뒤(2027-01-01 이후) 문제가 없으면 정리할 후보 — 목록만, 지우지 않았다
| 대상 | 어디 | 크기·비고 |
|---|---|---|
| `security_db_shadow_20261225` | 컨테이너 db(5434) | 73 MB. 그림자 운영 DB(전환 직전 상태 + job_runs 원본) |
| `disabled_security_db/` 의 plist 7개 | `~/Library/LaunchAgents/` | 되돌리기용 |
| Homebrew `security_db`(읽기 전용) | 5432 | 되돌리기 원본. 7일보다 오래 두는 것을 권장 — `db_backups/cutover_20261225/` 덤프로도 대신할 수 있다 |
| 옛 볼륨 `security-db_backups` | Docker | 1-4 까지의 컨테이너 pg_dump(지금은 `db_backups/container/` 바인드 마운트) |
| 옛 이미지 `security-db/worker:1-4` | Docker | 2.72 GB. 지금은 `1-5` 사용 |
| `db_backups/` 의 Homebrew 시절 덤프·roles | 맥 | 보존정책 밖(launchd backup 이 멈춰 더 늘지 않음). `cutover_20261225/` 는 영구 보관 |
- 남길 것: `postgres:15.20-bookworm`(DB 이미지 재빌드 기반), `pgvector/pgvector:pg17`(다른 프로젝트), 다른 프로젝트의 DB·role·컨테이너.

## 운영 검증 (2026-09-07 수행)

- **복구 드릴**: `db_backups/` 최신 덤프를 `security_db_restore_test` 로 `pg_restore` →
  원본과 **모든 지표 완전 일치**(행수·뷰·함수·트리거·인덱스·FK/CHECK·RLS 정책·테이블/컬럼 GRANT·
  pgvector 확장·`threat_reports.embedding` 8건·해시체인 breaks=0). 벡터검색·RLS(`SET ROLE`)도 정상.
  **RTO(데이터 복원 구간) ≈ 0.2초.**
  발견사항: `pg_dump`(단일 DB)에는 **role 정의가 안 담긴다**(cluster-global). 같은 클러스터로
  복구하면 role 이 이미 있어 무해하나, **새 클러스터 복구 시 role 을 먼저 만들어야** GRANT/RLS 가
  붙는다 → `backup_scheduled.sh` 가 이제 `pg_dumpall --roles-only` 로 `roles_<ts>.sql` 도 함께 뜬다.
- **감사로그 해시체인 자동검증**: `verify_audit_chain.sh` + `com.security-db.auditverify`(매일 04:00).
  스크래치 DB 에서 `audit_log` 한 행을 강제 조작 → `logs/audit_verify.log` 에 `*** ALERT ***` +
  깨진 `audit_id`·해시 diff 기록, exit 2 확인. (라이브 감사로그는 미변경)
- **대시보드 합성(SIM) 필터**: `soc_dashboard.py` 사이드바 "합성(시뮬레이션) 데이터 포함 보기"
  체크박스. **기본값 OFF**(제외) — 이 대시보드의 1차 목적은 큐레이션된 실제 데이터를 보여주는 것이고,
  합성 이벤트는 `vuln_id`/ATT&CK 가 없어 e/f 섹션을 "(미매핑)" 으로 희석시키기 때문. 데모에서
  "피드가 흐른다"를 보일 때만 켠다. 토글 시 카드·차트·표 전부 일관 필터
  (`security_events.description` / `responses.action_taken` / `audit_log` 대상행).
- **성능 점검**: `PERFORMANCE_NOTES.md` 참고. 현재 규모(테이블당 6~45행)에서 이슈 없음.
  규모 확대 시 1순위 병목은 **RLS 부서 정책의 행별 함수 호출**(`fn_asset_department`/`fn_current_dept`).

## 숨은 의존성 3가지 (순서를 바꾸면 실패)

1. **8 → 9**: `sample_data_expansion.sql` 은 `vulnerabilities` 에 `attack_tactic` 등
   ATT&CK 컬럼을 포함해 INSERT 한다. `attack_mapping.sql`(8) 이 먼저 그 컬럼을 추가해야 한다.
2. **9 → 14**: `sample_data_expansion.sql`(9) 마지막에 `TRUNCATE audit_log` 가 있다.
   `audit_log_hardening.sql`(14) 는 audit_log 의 TRUNCATE/UPDATE/DELETE 를 트리거로 차단하므로
   반드시 9 뒤에 와야 한다. (같은 이유로 `audit_log.sql` 도 14 이후에는 재실행 불가 — 자체 TRUNCATE 때문.)
3. **13 → 17**: `nvd_integration.sql` 의 `vw_cvss_nvd_mismatch` 뷰가
   `cvss_consistency_check.sql`(13) 이 만드는 `fn_severity_rank()` 함수를 참조한다.
4. **6 → 19**: `departments_normalization.sql`(19) 는 `assets`+`staff`+`rls_role_department`
   세 곳의 distinct 부서명을 마스터에 채운 뒤 FK 를 건다. `rls_role_department` 는
   `row_level_security.sql`(6) 이 만들므로 6 이후여야 3곳 모두 반영된다.
5. **17 → 20**: `additional_check_constraints.sql`(20) 이 `nvd_cve_details` /
   `nvd_watch_candidates` 에 CHECK 를 걸므로 `nvd_integration.sql`(17) 이후여야 한다.

6. **20 → 27**: `V027__event_types.sql` 는 `V020` 이 건 `chk_security_events_event_type`
   CHECK 를 제거하고 `event_types(event_type_name)` FK 로 대체한다. V020 뒤여야 한다.

## 재실행(idempotency) 주의

- `migrate.py up` 은 이미 적용된(checksum 일치) 마이그레이션을 건너뛴다. 두 번 실행해도 무해.
- 각 파일도 대부분 `CREATE ... IF NOT EXISTS` / `OR REPLACE` / `DROP ... IF EXISTS` 로 재실행 안전.
- **예외**: `V009__sample_data_expansion.sql` — 1회성 적재(INSERT 존재검사 없음).
  이미 적재된 DB 에 재실행하면 PK/UNIQUE 위반. `migrate.py` 가 checksum 으로 재적용을 막으므로 정상 흐름에선 문제없음.

## `\!` 서브셸 주의 (V014, V015, V024)

`V014__audit_log_hardening.sql`, `V015__rls_expansion.sql`, `V024__column_level_grants.sql` 의
검증절(`@migrate:verify` 아래)은 `\! psql -d security_db ...` 로 **DB 이름이 하드코딩된**
서브셸을 띄운다. 다른 이름의 DB 로 재구축할 때 그 검증절 출력은 테스트 DB 가 아니라
`security_db` 를 향한다(마이그레이션 본문·적용에는 영향 없음. V027/V028 은 이 문제를 피해
`SET ROLE` + `BEGIN..ROLLBACK` 로 검증한다).
