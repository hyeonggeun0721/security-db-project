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

- **PostgreSQL 15+** 와 **pgvector** 확장 (`CREATE EXTENSION vector;` 가능해야 함).
  로컬 개발은 Homebrew `postgresql@15`(pin) + pgvector **소스 빌드**로 검증됨. Homebrew `pgvector`
  포뮬러는 다른 PostgreSQL 메이저 버전을 끌어오므로 쓰지 않는다 — 설치·업그레이드 후에는
  `bash scripts/rebuild_pgvector.sh` (절차: [`sql/RUN_ORDER.md`](sql/RUN_ORDER.md) 「PostgreSQL 업그레이드 절차」).
- **Python 3.11** — 프로젝트 전용 가상환경 `.venv` 에서만 쓴다(로컬은 Homebrew `python@3.11`, pin).
  정확한 버전은 `requirements.lock`(로컬 `pip freeze`)으로 고정하고 CI 도 같은 lock 으로 설치한다.
  임베딩 스크립트는 `sentence-transformers` + PyTorch 를 쓰므로 메모리 여유 권장.
- `psql` 이 `PATH` 에 있어야 한다 (`scripts/migrate.py` 가 psql 래퍼다).

---

## 5분 퀵스타트

```bash
# 1) DB 생성 + 확장
createdb security_db
psql -d security_db -c "CREATE EXTENSION IF NOT EXISTS vector;"

# 2) 파이썬 가상환경 + 의존성 (lock 으로 버전 고정). 이후 명령은 전부 venv 활성화 상태 기준
python3.11 -m venv .venv                 # Homebrew: "$(brew --prefix python@3.11)/bin/python3.11" -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt -c requirements.lock   # 운영 의존성 + pytest/playwright

# 3) 스키마 적용 — V001 부터 최신까지 한 흐름으로
python3 scripts/migrate.py up
python3 scripts/migrate.py status        # "미적용 0 · drift 0" 이면 정상

# 4) (선택·권장) 운영 role 비밀번호를 랜덤값으로 로테이션
#    sql/V016 에 커밋돼 있던 예시 비밀번호를 무력화한다. 자세히는 아래 "보안 주의사항".
python3 scripts/bootstrap_role_passwords.py

# 5) SOC 대시보드 — 로그인 비밀번호를 직접 입력해 해시만 secrets/ 에 저장(셸 기록에 비밀번호가 남지 않게)
python3 scripts/set_dashboard_password.py
SOC_DASHBOARD_AUTH_HASH_FILE=secrets/dashboard_auth_hash streamlit run scripts/soc_dashboard.py
#    컨테이너(1-5): docker compose up -d dashboard → http://127.0.0.1:8501 (sql/RUN_ORDER.md 「대시보드 컨테이너」)
```

환경변수 전체 목록과 용도는 [`.env.example`](.env.example) 참고.

---

## 주요 스크립트 / 자동화

`scripts/` 의 파이썬·쉘 스크립트 중 상시 도는 것은 launchd(macOS) job 7종이다. 파이썬 job 은
전부 `/Users/summer/security_db_project/.venv/bin/python` 으로 실행한다(plist 에 절대경로). Linux 로 옮길
때의 systemd/cron 대응은 [`sql/SYSTEMD_DEPLOYMENT_GUIDE.md`](sql/SYSTEMD_DEPLOYMENT_GUIDE.md) 참고.

| launchd job | 주기 | 스크립트 | 하는 일 |
|---|---|---|---|
| `com.security-db.backup` | 매일 03:30 | `backup_scheduled.sh` | `pg_dump`(custom) + `pg_dumpall --roles-only`, 14일/7개 보존정책 |
| `com.security-db.synth` | 25분마다 | `generate_synthetic_events.py` | 합성(`[SIM]`) 보안 이벤트 1~3건 생성 — 대시보드가 "살아있게" |
| `com.security-db.threatlink` | 10분마다 | `event_threat_linker.py` | 신규 이벤트 임베딩 + `event_threat_matches` 자동 매칭 |
| `com.security-db.auditverify` | 매일 04:00 | `verify_audit_chain.sh` | `fn_verify_audit_chain()` — 해시체인 깨지면 ALERT + 알림 |
| `com.security-db.epsssync` | 매일 05:00 | `epss_sync.py` | FIRST.org EPSS 악용확률 재동기화 |
| `com.security-db.alertpoll` | 2분마다 | `alert_poller.py` | 최근 CRITICAL 이벤트 / 감사체인 손상 폴링 → `alert_notifier` 발송 |
| `com.security-db.healthcheck` | 30분마다 + 로그인 시 | `healthcheck.py` | 위 6종 잡·최신 백업·`vector` 동작·파이프라인 신선도·해시체인 점검 → 실패 시 하루 1번, 복구 시 1번 알림 |

그 외 수동 실행 스크립트: `nvd_sync.py`(NVD CVE 적재), `kisa_scanner.py` + `import_kisa_results.py`
(KISA U-01~U-72 설정 점검), `generate_embeddings.py`(threat_reports 임베딩),
`search_similar_reports.py`(자유 텍스트로 유사 리포트 검색).

---

## 테스트 실행

`tests/` 는 pytest 회귀 스위트다(103개). 마이그레이션 검증절(`-- @migrate:verify`) 중 보안·무결성상
중요한 것(V018 FK RESTRICT / V023 감사 해시체인 / V028 시간 무결성 / V029·V015 RLS /
V033 제약 / V036 SIM 정리 / V037 비밀번호 로테이션 기록 / V038 alert_log / V039 서비스 role 최소권한)과
`healthcheck.py` 판정 로직을 자동 pass/fail 로 확인한다.

```bash
bash scripts/run_tests.sh                # 테스트 전용 컨테이너(db-test)를 띄우고 pytest 후 내린다 (Docker 필요)
```

- **운영 클러스터(Homebrew 5432, 컨테이너 `db`)에서 pytest 를 직접 돌리지 않는다.** role 은 클러스터 전체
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
| `compose.yaml` | 컨테이너 DB(`db`, scram+TLS) — 1-1 부터 Homebrew DB 와 병행 운영. 사용법: `RUN_ORDER.md` 「컨테이너 DB (병행 운영)」 |
| `deploy/` | 컨테이너 설정: `postgres/`(Dockerfile — postgres 15.20 + pgvector 0.8.0 자체 이미지, postgresql.conf·pg_hba.conf), `certs/`(개발용 TLS 인증서 — `scripts/gen_dev_certs.sh` 로 생성, 커밋 안 함) |
| `deploy/worker/` · `scripts/run_job.sh` | 워커/스케줄러 컨테이너(supercronic, 1-3 그림자 운영) — 잡 표·Discord 설정: `RUN_ORDER.md` 「스케줄러 컨테이너」 |
| `deploy/backup/` · `scripts/pitr_drill.sh` | 백업 컨테이너(pgBackRest 2.60.2, WAL 보관, 주간 PITR 드릴, 1-4) — 사용법·장애 복구 절차·키 보관: `RUN_ORDER.md` 「백업과 시점 복구」 |
| `scripts/soc_dashboard.py` · `scripts/set_dashboard_password.py` | SOC 대시보드 컨테이너 `dashboard`(1-5, 127.0.0.1:8501, 읽기 전용 `svc_dashboard` V043) — 비밀번호 설정: `RUN_ORDER.md` 「대시보드 컨테이너」 |
| `scripts/docker_watch.py` · `scripts/com.security-db.dockerwatch.plist` | Docker 바깥 감시(맥 launchd 5분, 알림만) — `RUN_ORDER.md` 「바깥 감시」 |
| `scripts/cutover_fingerprint.sql` · `scripts/ci_worker_smoke.sh` | 전환 비교 지문(1-5) · CI 워커 이미지 점검 |
| `scripts/run_tests.sh` | 테스트 전용 일회용 클러스터(`db-test`)에서 pytest — 운영 클러스터 pytest 금지. 사용법: `RUN_ORDER.md` 「컨테이너 DB」 |
| `secrets/` | 비밀번호 파일(600, 커밋 안 함): role 비밀번호, 잡별 서비스 role 의 libpq `pgpass`. 권한 표: `RUN_ORDER.md` 「서비스 role (V039)」 |

> 프로젝트 초기 단계의 스냅샷/스크래치 출력은 [`reports/archive/`](reports/archive/) 에 있다(활성 문서 아님, 낡았을 수 있음).

---

## 보안 주의사항

- **로컬 인증은 `trust`(개발용)** 이다. `pg_hba.conf` 가 로컬/루프백을 비밀번호 없이 허용한다.
  운영 반영 전에 반드시:
  1. `scripts/bootstrap_role_passwords.py` 로 6개 운영 role 비밀번호를 랜덤값으로 교체
     (`sql/V016` 에 커밋돼 있던 `<역할명>#Tmp-2026!chg` 예시 비밀번호는 **노출된 것으로 간주**한다.
     `sql/V037` 이 이 사실을 각 role 코멘트에 기록한다).
  2. [`sql/TLS_SSL_GUIDE.md`](sql/TLS_SSL_GUIDE.md) 절차대로 `pg_hba.conf` 를 `scram-sha-256` 으로 전환.
- SOC 대시보드는 **fail-closed** 다. `SOC_DASHBOARD_AUTH_HASH`(bcrypt 해시) 환경변수가 없으면
  대시보드를 열지 않는다. 해시는 코드/저장소에 두지 말고 환경변수/시크릿 매니저로만 주입한다.
- `.env`, `secrets/`, `db_backups/`, `*.dump`, `*.pem`/`*.key` 는 `.gitignore` 로 제외돼 있다.
