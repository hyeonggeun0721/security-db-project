# security_db 프로젝트 로그

> 규칙: 아래 **「현재 상태」** 섹션은 매 작업 후 최신 상태로 **덮어쓴다**.
> **「히스토리」** 섹션은 작업마다 새 타임스탬프 항목을 **위쪽에 추가**하며,
> 기존 항목은 절대 수정/삭제하지 않는다.
> (제출용 4대 문서(제안서/중간보고서/최종보고서/기술문서)는 이 로그와 별개이며 건드리지 않는다.)

---

## 현재 상태

_최종 갱신: 2026-12-30 01:40 KST — **3-3 완료(운영 적용 12-30 01:16)**: V065(DB 가 비밀번호·2단계 직접 확인, R-1 고침)·V066(관리자 로그인 알림). **다음은 3-4(사용자 지시 전에는 시작하지 않음)**. 아래 운영 값은 12-30 01:25 기준_

### 1. 위치 · 환경
- 경로 **`~/security_db_project/`**. GitHub **공개(PUBLIC)** 저장소 `origin` → `github.com/hyeonggeun0721/security-db-project`. 비밀번호·키·인증서·덤프는 절대 커밋 금지(`.gitignore`: `.env*`, `secrets/`, `deploy/certs/`, `db_backups/`, `logs/`, `*.dump`, `reports/private/` 등). 매 라운드 commit + push.
- **운영 = Docker Compose(`compose.yaml`)**, 2026-12-25 00:07 전환. 맥 한 대, 모든 포트 127.0.0.1 만(외부 공개한 적 없음).
  | 서비스 | 이미지 | 하는 일 |
  |---|---|---|
  | `db` (`security-db-postgres`) | 자체 `security-db/postgres:15.20-pgvector0.8.0-pgbackrest2.60.2-3-2c`(gosu 대신 setpriv 스크립트, supercronic 직접 빌드) | **PostgreSQL 15.20** + **pgvector 0.8.0**, `127.0.0.1:5434`, WAL 보관 |
  | `scheduler` | `security-db/worker:3-2c` (python 3.11, supercronic 직접 빌드, setuptools·wheel 없음) | 잡 15개(3-1 에서 synth 뺌) + 밀린 잡 확인, 비root(uid 10001). 12-30 01:16 3-3 이미지로 다시 만듦(같은 태그, 새 빌드) |
  | `backup` | DB 이미지와 같음 | pgBackRest, 네트워크 없음, pgdata 읽기 전용 |
  | `api` (`security-db-api`) | `security-db/api:2-2` (python 3.11-slim, 해시 검증 lock, setuptools·wheel 없음) | FastAPI 웹 화면 + JSON, **`https://localhost:8443`**, `python -m app.serve`(받기 시한 10초·처리 중 요청 64개·해시 경로 16개), uid 10001·읽기 전용 FS·cap_drop ALL. DB 가 비밀번호·2단계를 직접 확인(V065). 12-30 01:16 3-3 이미지로 다시 만듦(같은 태그, 새 빌드). **앱 사용자 4명(활성 3·비활성 1, 모두 사용자가 만든 계정 — 손대지 않음)** |
  | `dashboard` | `security-db/worker:3-2c` | Streamlit, **평소 꺼 둠**(profile `dashboard`, 2-6B). 켜면 `127.0.0.1:8501`, 8시간 뒤 스스로 멈춤 |
- 되돌리기용 옛 이미지 태그(지우지 않음): `security-db/postgres:…pgbackrest2.60.2-pre3-2c` · `security-db/worker:2-2-pre3-2c`(「이미지 고치기 (3-2C-2)」), **`security-db/api:2-2-pre3-3` · `security-db/worker:3-2c-pre3-3`**(3-3 직전, 「로그인 구조 (3-3)」 되돌리기 — V065 는 거꾸로 못 돌리므로 적용 직전 덤프 `security_db_20261230_011536.dump` 와 함께).
- 대시보드 켜기 `docker compose --profile dashboard up -d dashboard` · 끄기 `docker compose --profile dashboard stop dashboard`.
- 맥 launchd: **바깥 감시 `com.security-db.dockerwatch`**(5분, 알림만) + **이미지 점검 `com.security-db.imagescan`**(3-2B, 매일 12:40 깨어나 마지막 성공이 7일 지났을 때만 Trivy 검사·가져오기). 첫 자동 검사는 2027-01-05 12:40. 옛 launchd 7종은 `~/Library/LaunchAgents/disabled_security_db/`(지우지 않음).
- **Homebrew PostgreSQL 15.20(5432)**: 같은 서버에 다른 DB 가 있어 계속 돈다. 이 프로젝트의 `security_db` 는 `default_transaction_read_only=on` 으로 잠금(되돌리기용).
- 포트: 5434 운영 · 8443 API · 8501 대시보드(켤 때만) · 5432 Homebrew(잠금) · 5435 `db-test`(pytest·공격 시험 전용, 평소 없음) · 5433 다른 프로젝트(접속 금지). **설정 없이 스크립트를 돌리면 5432 로 붙는다** — 접속법은 `sql/RUN_ORDER.md` 맨 앞.
- 호스트 도구: 프로젝트 전용 **`.venv`**(Homebrew `python@3.11`) + `requirements.lock` + `api/requirements.lock`. `brew pin`: `postgresql@15`, `python@3.11`. **cosign 3.1.7**(Homebrew, 3-2B — Trivy 이미지 서명 확인용).
- Trivy **0.77.0** `ghcr.io/aquasecurity/trivy@sha256:6c905f47…`(digest 고정, cosign 서명 확인 12-29). 결과·캐시 `logs/image_scan/`(gitignore, 700).
- 임베딩 모델 `jhgan/ko-sroberta-multitask`(768차원) — 컨테이너는 `hfcache` 볼륨, `HF_HUB_OFFLINE=1`.
- 맥 디스크 여유 약 65 GB(12-29 00:30, `df`).

### 2. 스키마
- `migrate.py status`(컨테이너 5434) → **적용됨 66 · 미적용 0 · drift 0**. 최신 **`V066__admin_login_alert.sql`**(3-3, 12-30 01:16). `sql/schema_dump.sql` 은 컨테이너 기준(12-30 01:18).
- 2단계 마이그레이션: V045~V047 사용자·세션·RLS·감사(2-1) · V048~V052 로그인·2단계·잠금·사용자 관리(2-2A) · V053 API 조회(2-2B) · V054 이벤트 처리(2-3) · V055 취약점 처리·기한(2-4) · V056 회차 기준·잠금 순서, V057 관리 재확인(2-5) · **V058 직원 고르기(2-6A) · V059 로그인 이상 알림(2-6B) · V060 정리 함수 보존 하한(2-6C)**. 3단계: **V061 데이터 출처(3-1) · V062 예시 취약점 번호 · V063 이미지 점검(3-2) · V064 프로그램 위치(3-2C-1) · V065 DB 가 비밀번호·2단계 직접 확인 · V066 관리자 로그인 알림(3-3)**.
- 저장소와 운영의 마이그레이션이 같다(V001~V066).
- **forward-only**: 적용된 `V###` 는 불변(sha256 drift), 변경은 새 `V###` 로만. 새 테이블·시퀀스는 필요한 role 에만 명시적으로 GRANT(`RUN_ORDER.md` 「마이그레이션 작성 방법」).
- 업무 표: 이벤트·처리 건(`event_cases`·이력)·조치, 자산·취약점·처리 건(`vuln_cases`·이력·응답), 기한 정책, 위협 보고서·매칭, NVD·EPSS, 앱 사용자·세션·2단계·인증 기록, 감사 로그(+보관), `job_runs`·`alert_log`. 구조 설명은 `RUN_ORDER.md` 각 단계 절.
- **데이터 출처(V061 `data_sources`)**: 수집(실제) `kisa_u_scan`·`trivy_image_scan`(V063) · 예시 `example_seed` · 합성 `synthetic_generator`. 이벤트·자산은 `source_code` 칸(비울 수 없음·바꿀 수 없음·넣는 계정은 자기 출처로만), 자산×취약점은 `scan_run_id` 유무로 구분.
- **이미지 점검(V063)**: `image_scan_targets`(받는 이미지 3개) · `image_scans`(점검 1회) · `image_findings`(이미지 × 번호 × 패키지 × 프로그램 위치(언어 패키지만, V064), 높음·긴급만). 가져오기는 `svc_image_scan` 이 `fn_image_scan_import` 로만. 처리 건은 고친 버전이 있는 것만.
- 데이터(12-29 00:25): **실제 수집 이벤트 0건, 손으로 쓴 예시 42건, 합성 3,881건**(합성 생성은 3-1 부터 멈춤) · 이벤트 처리 건 3,923(신규 2,733 · 조치 중 590 · 종료 600) · **첫 실제 데이터 = 이 노트북의 이미지 3개(api·postgres·worker) Trivy 결과**(12-28 15:08 UTC 점검): 발견 329줄(V064 로 프로그램 위치를 채워 325 → 329, 12-29), 처리 건 38(긴급 1·높음 37, 기한 2027-01-05·01-28), 수정본 없음 109 · 자산 18(예시 14, KISA 점검 대상 1 — 노트북의 시험용 Ubuntu 컨테이너를 2026-09-07 한 번 점검, 이미지 3) · 자산×취약점 79(예시 27, KISA 14, 이미지 38) · 취약점 처리 건 신규 71·종료 8 · 취약점 61(예시 12건은 `EXAMPLE-01`~`12`, V062 · Trivy 33) · 위협 보고서 8 · 매칭 11,835 · 조치 1,183 · 감사 로그 9,398(12-30 01:25, 해시체인 이상 0) · DB 81 MB.

### 3. 자동 실행 잡 (`scheduler` 컨테이너, TZ=Asia/Seoul, 결과는 `job_runs`)
| 잡 | 주기 | DB role |
|---|---|---|
| alertpoll | 2분 | svc_alertpoll (Discord, 수집이 아닌 — 예시·합성 — CRITICAL 제외, 3-1 부터 출처로 판단) |
| loginwatch | 5분 | svc_loginwatch (로그인 이상 알림 2-6B + **관리자 로그인마다 1번** V066 — 최대 5분쯤 늦음) |
| threatlink | 10분 | svc_threatlink |
| ~~synth~~ | **3-1 부터 멈춤**(손으로 실행·다시 켜기: `RUN_ORDER.md` 「데이터 출처 (3-1)」) | svc_event_ingest |
| healthcheck | 30분 | svc_healthcheck |
| refresh_risk | 매시 05분 | svc_maintenance |
| deadline_refresh | 매시 35분 | svc_deadline |
| archive_audit · purge_job_runs · purge_auth_events | 03:00 · 03:10 · 03:20 | svc_maintenance (V060: 보존 1년·90일 미만 거부) |
| backup (pg_dump → `db_backups/container/`) | 03:30 | svc_backup |
| auditverify | 04:00 | svc_auditverify |
| nvd_sync · epss · nvd_watch | 04:30 · 05:00 · 05:15 | svc_nvd · svc_epss · svc_nvd |
| deadline_digest | 09:00 | svc_deadline (하루 1건, 해당 없으면 안 보냄) |
| (backup 컨테이너) pgbackrest_full · diff · check · pitr_drill | 일 02:00 · 월~토 02:00 · 매시 20분 · 일 01:20 | svc_pgbackrest |
| (두 컨테이너) catchup — 밀린 일일·주간 잡 1번씩 | 10분 | 판정 svc_jobmon, 실행은 각 잡 role |
- 같은 잡은 동시에 하나만(`run_job.sh` 잡별 잠금). **새 잡을 넣으면 재시작 직후 손으로 한 번 돌린 뒤 healthcheck**(2-4 교훈).
- 12-28 23:46 수동 backup·pgbackrest_diff, 23:48 재시작 → healthcheck. 12-29 00:20 nvd_sync(Trivy CVE 포함 35건 SYNCED)·epss 손으로 실행 — 모두 exit 0.
- 12-30 01:16 3-3 적용 직후 loginwatch 손으로 1번(관리자 로그인 알림 2건 — 적용 전 40분 안의 로그인), healthcheck 8개 OK, 01:21 backup·pgbackrest_full 손으로.
- 맥(launchd) 이미지 점검: `scripts/scan_images.sh --if-due`, 마지막 성공 `logs/image_scan/last_success`(12-29 00:19:27, 손으로 넣은 가져오기 시각). 실패하면 Discord 1번(취약점 내용 없음).

### 4. 안전장치
- **인증·전송**: 컨테이너 `pg_hba` 는 `local`·`hostssl` 만 scram-sha-256, `ssl=on`, 클라이언트 `verify-full`(개발용 CA). superuser 는 `postgres` 하나.
- **최소권한**: 로그인 가능한 서비스 role **18개**(3-2 `svc_image_scan` — 비밀번호는 맥 `secrets/pgpass` 에만)(잡마다 다름, `svc_api`·`svc_auth` 포함). 비밀번호는 compose `secrets:` 파일로만(이미지·`docker inspect` 에 없음 — 2-6C 확인). API role 은 superuser·BYPASSRLS·표 소유자 아님.
- **앱 사용자**: **DB 가 비밀번호(sha256(argon2id 결과값)만 저장)와 2단계 코드(RFC 6238 을 DB 가 계산)를 직접 확인**(V065). 시도와 결과는 다른 트랜잭션, 결과를 받지 않은 시도도 한도에 듦. `svc_auth` 는 `app_users` 를 읽지 못함, pgcrypto 는 전용 스키마 `secdb_crypto`. DB 로그에 바인드 인자 없음(`log_parameter_max_length`·`_on_error` = 0, 운영 확인). 토큰은 sha256 만 저장, DB 가 세션 → 사용자 → RLS 를 정한다. 미사용 30분·최대 8시간, 2단계(ADMIN·ANALYST 필수), 계정별 5회 실패 → 15분 잠금, 인증 기록 1년. 관리 동작은 현재 비밀번호 재확인(5분·1회), 자기 자신에게 위험한 동작 거부, 마지막 관리자 보호.
- **API 서버**: argon2id, 쿠키 `__Host-sid`(Secure·HttpOnly·SameSite=Strict), CSRF(HMAC + Origin), 허용 Host 하나, 본문 64 KiB, CSP(JS 없음)·no-store. 2-6C: 로그의 제어 문자 이스케이프, NUL·범위 밖 값 400·404(500 없음), 느린 연결 시한, 처리 중 요청 상한.
- **처리 규칙**: 이벤트·취약점 상태는 DB 함수로만 바뀐다. HIGH·CRITICAL 은 조치한 사람이 아닌 사람이 종료(이번 회차 기준), 위험 수용은 ADMIN 만·90일 안 만료. 고치지 않은 취약점을 PATCHED 로 둘 수 없다. 기한은 줄어들기만.
- **로그인 이상 알림(2-6B)**: 15분 안 실패 20회 초과·관리자 잠김 → Discord 1번. **관리자 로그인 알림(V066)**: 2단계까지 마칠 때마다 1번(복구 코드·새 등록은 다르게), 시각과 사용자 번호만. 아이디 원문·비밀번호·토큰·주소 없음, 늦게 돌아도 지난 일을 새로 보내지 않음.
- **헬스체크**(30분): backup·jobs·wal_archive·extension·fresh_match·fresh_epss·audit_chain·**image_scan** **8개**(3-2: 이미지마다 마지막 점검 10일 이내, 기록이 없으면 SKIP) — **12-30 01:17 8개 OK**. 알림은 하루 1회 + 복구 1회.
- **바깥 감시** dockerwatch(5분): docker·containers·scheduler·disk — 12-30 01:17 4개 OK. 대시보드는 켜져 있을 때만 본다.
- **백업 2중**: pgBackRest(WAL 연속 보관 + 주간 full, aes-256-cbc) / pg_dump 사본 `db_backups/container/`(폴더 700·파일 600 — 2-6C 에서 옛 덤프 12개 권한 바로잡음). 전환 원본 `db_backups/cutover_20261225/` 영구 보관.
- **PITR 드릴**: 주간 정기(일 01:20). **12-30 01:21 최신 시점 OK(3-3 적용 뒤 전체 백업 `20261230-012105F`), RTO 2.0초, RPO≈34초.**
- **해시체인**: `fn_verify_audit_chain()` 0행 — 매일 auditverify + 30분 헬스체크.
- **보안 점검(2-6C)**: 일회용 환경에서 직접 공격 시험 20가지(최종 문제 0·막힘 19·참고 1, **3-3 새 API 이미지로 12-30 다시 실행 — 같은 결과**), ZAP 로그인 전·후(실패 0), Trivy·bandit·gitleaks(이력 비밀값 0). 결과 `reports/security_review_2-6C.md`, 공개 요약 `docs/SECURITY_REVIEW.md`. 재현 절차는 `scripts/pentest_env.sh`·`pentest_probe.py`(운영 주소 거부).
- **키 교체**: 2단계 암호화 키(`scripts/rekey_mfa.py`)·CSRF/HMAC 키·서비스 비밀번호 절차를 db-test 에서 6단계 모두 해 봄(`RUN_ORDER.md` 「보안 점검 고친 것 (2-6C)」).
- **테스트 격리**: pytest 는 `scripts/run_tests.sh` → 일회용 `db-test` 에서만(conftest 가 `cluster_name` 확인).

### 5. 테스트 · CI
- pytest **804개**(`run_tests.sh`, 12-30 01:00 맥 전체 통과). 3-3A 추가: `test_auth_verify_db.py`(svc_auth 공격 목표 1~5)·`test_auth_upgrade.py`(V064 → V065 옮기기), 비밀값 흔적 찾기, V066 알림. 3-2C-2 추가: `test_image_build.py`(5개). 3-2C-1 추가: `test_image_target_db.py`·`test_api_vuln_bulk.py`, 브라우저 묶음 배정 1개, 가져오기 경로 1개 — 실제 브라우저(Playwright Chromium) 시험 포함. 3-2A 추가: `test_example_vulns_db.py`·`test_image_scan_db.py`·`test_image_scan_scripts.py`·`test_api_image_scan.py`. 시험의 '수집' 이벤트는 시험 DB 에만 있는 출처 `pytest_collected`(conftest)로 넣는다.
- CI(`migrate-check.yml`, 매 push): DB·워커·API 이미지 빌드 → pip-audit(API 실패 처리, 워커 경고) → 빈 DB 에 V001~최신 → `미적용 0 · drift 0` → API 컨테이너 스모크 → pytest. 최근 성공 run 52563086466(`02c4c8d`, 3-3B) — 804 passed, V001~V066 재현 66·0·0, API 스모크 통과.
- CI·pytest 가 대신하지 않는 검증: `RUN_ORDER.md` 「CI 에서 빠지는 검증」.
- 시험 스크립트 두 개: 맥 `scripts/run_tests.sh`(db-test 컨테이너, 전체) · 클라우드 `scripts/cloud_test.sh`(Docker 없이 PG 16, 브라우저·Docker 시험 제외, 맥에서는 종료 코드 2). 작업 규칙은 루트 `CLAUDE.md`.

### 6. 완료된 기능 (누적)
- 0단계 이전: 핵심 스키마·pgvector·감사로그 해시체인·RBAC/RLS·CVSS/EPSS·NVD·KISA 스캐너·실시간 알림·유사 사례 매칭·SOC 대시보드(V001~V037).
- 0단계(2026-12-22): 장애 복구, 재발 방지(헬스체크·백업 실패본 처리·brew pin), 전용 `.venv`.
- **1단계 운영 기반(2026-12-22~25)**: 컨테이너 DB(scram + TLS)·테스트 전용 클러스터·서비스 role 최소권한, 스케줄러 + `job_runs` + Discord, pgBackRest + PITR 드릴, 대시보드 컨테이너·바깥 감시, Homebrew → 컨테이너 전환, 놓친 잡 자동 실행.
- **2단계 API·사용자(2026-12-26~28, 완료)**:
  - 2-1 사용자·권한 DB, 2-2A 로그인 DB(세션 만료·2단계·잠금·인증 기록·사용자 관리), 2-2B API 서버.
  - 2-3 이벤트 처리 흐름, 2-4 취약점 처리 흐름·처리 기한·위험 수용 만료.
  - 2-5 회차 기준·잠금 순서 통일, 웹 화면(할 일·이벤트·취약점·현황·사용자 관리·내 정보)·관리 재확인.
  - **2-6** A 화면 정렬·현황·링크·직원 고르기, B 대시보드 평소 끄기·로그인 이상 알림, C 보안 점검과 수정 8건, D README·시연 순서·보안 점검 문서.
- **3단계 실제 데이터 수집(2026-12-28~)**: 계획 `reports/prompts/3-0_3단계_계획.md`.
  - **3-1** 데이터 출처(V061): 수집·예시·합성 구분, 넣는 계정은 자기 출처로만, 기한은 수집만, 화면·JSON 데이터 종류 거르기(기본 실제만), 합성 생성 중지, 헬스체크 fresh_match 재정의.
  - **3-2C-1** 화면 준비(V064): 프로그램 위치(Trivy Target, 언어 패키지만)·옛 줄 옮겨 적기·같은 점검에 경로만 채우기, 목록 프로그램 이름·마지막 점검 칸·거르기(이미지·프로그램·마지막 점검), 묶음 처리(배정·조치 시작·조치 등록·완료 요청·종료, 50건까지, 건마다 기존 DB 함수, 이 화면 모두 고르기·모두 풀기 링크), 한 건 종료 시 '아직 점검에 나옴' 경고.
  - **3-2C-2** 이미지 고치기: gosu → setpriv 스크립트(실행 정보 같음), supercronic 소스 커밋 고정·Go 1.27.5 직접 빌드(두 이미지 같은 단계), worker setuptools·wheel 제거, 일회용 예행연습 `scripts/image_rehearsal.sh`, 운영 적용·다시 검사에서 38건 모두 안 나옴.
  - **3-3** 로그인 구조(V065·V066, 12-30 운영 적용): DB 가 비밀번호·2단계 직접 확인(R-1 고침), 비밀번호·2단계·복구 코드 그대로 옮김, 관리자 로그인 알림.
  - **3-2** 이미지 취약점(V062·V063): 예시 취약점 번호 `EXAMPLE-01`~`12`, Trivy(digest 고정·cosign 확인·소켓 없음) → 전부 아니면 전무 가져오기, 고친 버전 있는 것만 처리 건, '수정본 없음' 화면, 매주 자동 실행(launchd), 헬스체크 image_scan.

### 7. 알려진 한계
**해결된 것**
- ~~인증 trust·TLS 없음, 운영 계정 SUPERUSER~~ → scram + TLS verify-full, 잡마다 서비스 role(1단계).
- ~~pg_cron 없음·NVD 수동~~ → scheduler 잡(1단계). ~~백업 하루 1번~~ → WAL 연속 보관 + PITR 드릴(1단계).
- ~~놓친 일일 잡이 그대로 사라짐~~ → catchup(1-6).
- ~~부서 role 로 RLS 우회 가능~~ → NOLOGIN, `app.department` 우회 제거(2-2A).
- ~~이벤트·취약점 상태를 아무나 표에서 바꿈~~ → DB 함수와 처리 규칙(2-3·2-4). ~~위험 수용이 영원히 남음~~ → 90일 안 만료(2-4).
- ~~종료 확인이 옛 회차 조치까지 봄, 잠금 순서 교착~~ → 회차 기준·순서 통일(2-5A).
- ~~할 일에서 긴급이 맨 뒤로 가 15건 밖으로 밀림, 배정받은 합성 이벤트가 안 보임~~ → 등급 순 정렬, 배정·확인 대기는 항상 표시(2-6A).
- ~~대시보드가 공유 비밀번호로 늘 켜져 있음~~ → 평소 꺼 둠, 8시간 뒤 스스로 멈춤(2-6B).
- ~~로그인 대량 시도를 아무도 모름~~ → 로그인 이상 알림(2-6B).
- ~~합성 이벤트를 `[SIM]` 제목 글자로만 구분, 예시 42건을 "실제 이벤트"라고 부름~~ → 출처 칸(V061), 넣는 계정은 자기 출처로만, 화면 기본은 수집만(3-1).
- ~~취약점 1~12 가 지어낸 내용에 실제 CVE 번호를 씀~~ → `EXAMPLE-01`~`12`, 옛 번호·NVD·EPSS 는 보관 표로(V062, 처리 기록 그대로).
- ~~실제 데이터 없음(이벤트·취약점 모두)~~ → 첫 실제 데이터: 이미지 3개 Trivy 결과(3-2). 이벤트는 아직 0건.
- ~~처리 화면에서 Go stdlib 가 gosu·supercronic 중 어느 것의 것인지 구분 안 됨~~ → 프로그램 위치 칸·화면 표시·거르기(V064, 3-2C-1).
- ~~`svc_auth` 비밀번호가 새면 어떤 계정으로든 세션을 만들 수 있음(R-1)~~ → DB 가 비밀번호·2단계를 직접 확인(V065, 3-3, 12-30 운영 적용).
- ~~느린 연결 64개로 전체 503, 로그인 대량 시도가 다른 사용자까지 막음, 정리용 role 로 인증 기록 전체 삭제 가능, 로그 주입, NUL 500, 세션이 끊기면 500, 옛 덤프 다른 사용자 읽기 가능~~ → 2-6C 수정(C-1~C-8).

**남은 것**
- **API 컨테이너 전체가 뚫리면 막지 못함** — 그때 로그인하는 사람의 비밀번호를 볼 수 있고 2단계 비밀키도 풀 수 있다(R-1 을 고친 뒤 남는 부분, 3-3). `svc_auth` 를 쥔 사람이 일부러 틀려 계정을 잠그는 것(서비스 방해)도 막지 못한다. 3-3 적용 전 백업·WAL 에는 옛 형식 비밀번호 해시가 남는다.
- **스케줄러 컨테이너 하나가 모든 잡 role 비밀번호를 가짐** — 뚫리면 전부 노출(`svc_backup` 은 전체 읽기). 2-6C 에서 정리 role 은 하한으로 막았다(V060).
- **같은 세션을 두 곳에서 동시에 쓸 수 있음** — 쿠키를 훔치면 세션도 훔친다(HttpOnly·Secure·SameSite=Strict·30분 미사용 만료로 줄임).
- **주소별 로그인 제한 없음** — 컨테이너 안에서는 모든 요청이 게이트웨이 주소로 보인다. 계정별 잠금 + 해시 경로 상한 + 이상 알림까지만.
- **종료 확인을 한 사람이 두 계정으로 함** — 운영 앱 사용자 4명(활성 3·비활성 1)이 모두 사용자 본인이라 "조치한 사람이 아닌 사람이 닫기" 규칙은 계정으로만 지켜진다(3-2C). 실제 여러 사람이 쓸 때까지.
- **이미지의 고치지 않은 취약점** — 고친 버전 있는 높음·긴급은 0(3-2C-2 이미지 고치기 뒤 다시 검사, 처리 건 38 은 12-29 23:07 사용자가 모두 종료). 수정본 없음 109(api 33·postgres 42·worker 34, 모두 Debian 12 패키지)는 고칠 판이 나올 때까지 남음. 워커 lock `pillow` 1건(고친 판 없음, CI 경고).
- **postgres 바탕 이미지의 아래 층에 원래 gosu 파일이 남음** — 실행되는 파일 시스템에는 없다(3-2C-2). 바탕 이미지를 gosu 없이 직접 만들기 전까지.
- **supercronic 을 직접 빌드함** — 공식 새 판이 고쳐진 Go 로 나오면 공식 파일 + sha256 대조로 돌아간다(`RUN_ORDER.md`).
- **worker 에 setuptools 없음** — torch C++ 확장 빌드가 필요해지면 setuptools 84 이상을 넣는다. `pip check` 는 torch 가 요구한다고 경고한다.
- **묶음 처리는 웹 화면만**(JSON API 없음) — 건마다 기존 함수를 부르므로 JSON 으로는 한 건씩 같은 결과를 낼 수 있다.
- **프로그램 이름은 경로의 마지막 부분**(`gosu`·`supercronic`·`Python`) — 같은 이름의 프로그램이 다른 경로에 있으면 상세 화면의 경로로 구분한다.
- **예시 이벤트 설명 글 27건에 옛 CVE 번호가 남음** — V062 는 고치지 않고 건수만 셌다(지시서). 이벤트는 예시로 표시된다.
- **HSTS 헤더 없음(의도)** — 개발용 CA·localhost 라서. 정식 인증서로 옮길 때 켠다.
- **노트북 잠자기·재시동 중 정지** — 잡·WAL 보관·알림이 멈춘다. 놓친 일일 잡만 깨어난 뒤 채운다. → 상시 서버로 옮길 때.
- **백업·키가 같은 맥에 있음** — pgBackRest 저장소·덤프·`secrets/pgbackrest_cipher`·`secrets/api_mfa_key`. → 원격 저장소(repo2), 사용자가 비밀번호 관리자에 사본.
- **`secrets/roles_*.txt` 평문 5개 남음** — 사용자가 비밀번호 관리자로 옮긴 뒤 지운다(Claude 는 지우지 않음).
- **옛 V016 role 비밀번호** — 2026-12-22(1-2 C) 운영 컨테이너 클러스터에서 6개 role 모두 거부 확인, 그 뒤 pytest 는 운영과 분리. 2-6 에서는 다시 확인하지 않음(2-7 정정).
- **실제 이벤트 수집 없음** — 실제 수집 이벤트 0건(예시 42·합성 3,881). 실제 데이터는 이미지 취약점(3-2)과 KISA 1회뿐. 여러 사람이 실제 업무에 써 본 적 없음. → **3단계**(Linux VM 로그 → edr-agent)
- **예시 이벤트는 기본 화면에서 숨김** — 시연은 데이터 종류 '예시'에서 고른다(`docs/DEMO.md`).
- **`ingested_at` 은 V061 이전 행에 적용 시각이 들어 있음**(진짜 입력 시각 아님).
- **기존 이벤트 1,173건은 `legacy`** — 담당자·종료 사유 없이 옮김(지어내지 않음).
- **할 일의 '종료할 수 있는 확인 대기'는 건마다 규칙 함수** — 확인 대기 600건에서 분석가 할 일 로컬 226 ms, CI 1.08초·1.12초(2-6A 에서 합성 건도 세어 `fn_case_can` 호출 약 400 → 600, CI 기계는 약 5배 느림). 응답 시간 시험 기준은 **로컬 1초 미만 그대로, CI(`CI` 환경변수)에서만 2초 미만**(2-6E, 사용자 결정). 수천 건이면 더 느려진다(4단계).
- **재확인 표시가 실패한 관리 동작 뒤에 남음**(5분 안, 같은 세션·같은 관리자만).
- **취약점의 자산이 바뀌는 경우는 다루지 않음**, **'나중 점검에 없음'은 참고만**(점검 범위를 모름).
- **감사 v1 해시가 세션 TimeZone 에 의존**(옛 행만), 개발용 자체 서명 인증서, Homebrew 잠금은 세션에서 풀 수 있음.
- RLS 부서 정책의 행별 함수 호출, `security_events` 파티셔닝 보류. → **4단계**

**3단계에서 정할 것**
- ~~합성 이벤트를 `[SIM]` 글자로만 구분함~~ → 출처 칸 + 합성 생성 중지(3-1, 3-0 결정).
- ~~취약점 화면의 기본 거르기, 취약점 1~12 정리~~ → 기본 실제만, `EXAMPLE-01`~`12`(3-2).
- **`fds-integration` 브랜치의 V038·V039 번호 충돌** — 그 브랜치의 `V038__fds_fraud_events.sql`·`V039__fds_alert_digest.sql` 이 main 의 V038(헬스체크)·V039(서비스 role)와 번호가 겹친다(마지막 커밋 2026-11-06). 합치려면 새 번호로 다시 써야 하고, 합칠지부터 정한다.
- ~~`svc_auth` 구조(R-1)~~ → 3-3. 스케줄러 비밀번호 나누기, 실제 수집 경로의 인증.
- **사람용 DB 계정(`security_analyst`·`security_admin`·`security_manager`)을 NOLOGIN 으로 바꿀지** — 지금 운영에서 로그인하는 곳은 없고, 남은 곳은 대시보드 직접 실행 기본값·옛 문서 예시·비밀번호 교체 스크립트(2-7 조사).

### 8. 다음 단계 로드맵
| 단계 | 내용 |
|---|---|
| 1. 운영 기반 | ✅ 완료(2026-12-25) |
| 2. API·사용자 | ✅ 완료(2026-12-28) — 2-1 · 2-2A · 2-2B · 2-3 · 2-4 · 2-5 · 2-6. 계획 `reports/prompts/2-0_2단계_계획.md` |
| 3. 실제 데이터 수집 | 진행 중 — ✅ 3-1 데이터 출처 · ✅ 3-2 이미지 취약점(첫 실제 데이터) · ✅ 3-2C-1 화면 준비 · ✅ 3-2C-2 이미지 고치기 · ✅ 38건 종료(사례 `docs/CASE_IMAGE_VULNS.md`) · ✅ 3-3 로그인 구조(12-30). 다음 3-4, 그 뒤 Linux VM 로그 → edr-agent. 계획 `reports/prompts/3-0_3단계_계획.md` |
| 4. 규모·품질 | 대용량 부하 테스트, 파티셔닝 재설계, RLS 성능, 테스트 확대, **확인 대기 건마다 `fn_case_can`을 부르는 구조를 한 번에 판정하도록 바꾸고 CI 기준도 1초로 되돌리기** |

---

## 히스토리

### 2026-12-30 01:40 KST — 3단계(3-3B): 로그인 구조 운영 적용 — V065·V066, R-1 고침

지시서 `reports/prompts/3-3_로그인구조.md` 의 3-3B, 순서는 `sql/RUN_ORDER.md` 「로그인 구조 (3-3)」. 3-4 는 시작하지 않았다. **Claude Code 는 운영에 로그인하지 않았고 운영 계정·세션·2단계 설정을 건드리지 않았다**(V065 의 해시 형식 변환과 확인값 채우기는 순서에 있던 일).

**한 것과 확인한 것 (시간순)**
- `git pull` → PR #2 병합 `c72d2f9`, main CI run 52558352867 성공.
- 맥 전체 시험 **804 passed**(2분 43초).
- 백업: pg_dump `security_db_20261230_010457.dump` · pgBackRest 차등 exit 0.
- 예행연습(db-test, 그 덤프 복원 — 운영 스냅샷과 같음): V065·V066 0.5초, 검증절 기대대로(옛 형식 0, `svc_auth`·`svc_api` 권한 f f f f, RFC 6238 시험값 6개, 체인 0, 알림 권한 t t f f), `fill_mfa_verifier.py` 미리 보기 1 → 채움 1 → 다시 돌리면 이미 있음 1. 전후 비교: 해시 형식 4명·`updated_at` 4행·감사 +4 외에 같음. db-test 지움.
- 새 api·worker 이미지 빌드(같은 태그). 옛 이미지는 `api:2-2-pre3-3`·`worker:3-2c-pre3-3`. 새 api 에 새 로그인 함수, worker 의 `login_watch.py`·`fill_mfa_verifier.py` 가 저장소와 같음을 확인.
- **`pentest_probe.py` 첫 실행**(일회용 환경, db-test + 내부 네트워크 + 새 API 이미지, 26초): **문제 0 · 막힘 19 · 참고 1**. 참고 1건은 2-6C 와 같은 세션 동시 사용(R-2). 있는 아이디 29ms·없는 아이디 30ms, 대량 시도 200번 중 다른 사용자 조회 200(중앙값 4ms). 환경·네트워크·DB 정리.
- 사용자 확인(12-30): 시크릿 창에서 관리자 로그인·2단계 됨, 복구 코드 갖고 있음 → 적용 승인.
- 01:15 적용 직전 pg_dump `security_db_20261230_011536.dump`(32,024,376 B) → db-test 에 복원해 운영 스냅샷과 같음 확인 → 지움.
- **01:16:10 db 컨테이너 다시 만들기**(7초): 컨테이너가 옛 `postgresql.conf` 를 보고 있었다(`log_parameter_max_length = -1`). 파일 하나 바인드 마운트라 `git pull` 이 파일을 바꾸면 옛 내용이 남는다(사용자가 미리 짚음). 다시 만든 뒤 `log_parameter_max_length = 0`·`_on_error = 0`, WAL 보관 on.
- **01:16:26 V065·V066**(0.08초·0.05초) → 66·0·0, 검증절 예행연습과 같음 → 확인값 채우기 1건 → **01:16:34 api·scheduler 새 이미지 healthy. 새 로그인이 안 되던 시간 8초.** 다시 돌리면 이미 있음 1건.
- `VACUUM FULL app_users`, `VACUUM pg_statistic`. 전후 비교는 예행연습과 같다(해시 형식·`updated_at`·감사 +4, 사용자·살아 있는 세션 2·2단계·복구 코드·잠금·처리 건 같음).
- loginwatch 손으로 1번 → 관리자 로그인 알림 2건(적용 전 00:59·01:13 로그인 — 첫 실행이 40분을 되돌아보는 설계대로). healthcheck 8개 OK, dockerwatch 4개 OK, api 로그 오류 0, 적용 뒤 DB 로그의 인자 값 0건. `sql/schema_dump.sql` 다시 뜸.
- **사용자 확인**: 관리자(2단계 포함)·부서 담당자 로그인 됨, Discord 관리자 로그인 알림 도착(적용 전 2건 + 적용 뒤 1건).
- 적용 뒤 백업: pg_dump `security_db_20261230_012102.dump`(32,061,016 B) → db-test 복원(66·0·0)이 운영 스냅샷과 같음, 복원본에서 2단계 계산(RFC 시험값) 동작. pgBackRest **전체** `20261230-012105F` → 최신 시점 드릴 OK(RTO 2.0초, RPO≈34초, 마이그레이션 66, 체인 0, HNSW 정상).
- 문서: `docs/SECURITY_REVIEW.md` R-1 을 "고친 것"으로 옮기고 남은 위험 3개(API 컨테이너 전체 침해, svc_auth 로 계정 잠그기, 적용 전 백업의 옛 해시)를 적음. `reports/security_review_2-6C.md` R-1 에 고친 곳 표시. README(문제 표·구조 그림·권한 경계·V066·시험 804·한계). `RUN_ORDER.md` 「로그인 구조 (3-3)」에 적용 결과와 db 컨테이너 다시 만들기.
- PROJECT_LOG 「현재 상태」의 앱 사용자 수를 **2명 → 4명(활성 3·비활성 1, 모두 사용자가 만든 계정)** 으로 바로잡음(사용자 지적, 운영에서 읽어 확인).

**확인하지 못한 것**
- 복구 코드로 로그인하는 경로와 2단계를 새로 등록하는 경로는 운영에서 해 보지 않았다(자동 시험으로만).
- 적용 전 백업·WAL 의 옛 형식 해시는 그대로다(지우지 않음, 남은 위험으로 적음).

**결정(되돌리기 쉬워 추천안대로)**
- 이미지 태그는 그대로 두고 새로 빌드, 옛 것은 `-pre3-3` 태그(RUN_ORDER 와 같음 — compose·CI·시험의 태그를 바꾸지 않으려고).
- 적용 뒤 pgBackRest 는 차등이 아니라 전체 백업(적용 뒤 상태를 새 기준으로).

**CI**: run 52563086466(`02c4c8d`) 성공 — 804 passed, 빈 DB V001~V066 재현 66·0·0, API 스모크 통과.

**지시서와 다르게 한 것**: 없음. RUN_ORDER 4번 "다시 읽기" 대신 db 컨테이너를 다시 만들었다(사용자 지시, 이유는 위). 확인 쿼리에서 열 이름을 잘못 써 운영 DB 로그에 ERROR 1줄(읽기 전용, 영향 없음).

### 2026-12-30 00:22 KST — 3단계(3-3A): 로그인 구조 — DB 가 비밀번호·2단계를 직접 확인(V065), 관리자 로그인 알림(V066). 클라우드, 운영 적용 전

지시서 `reports/prompts/3-3_로그인구조.md` 의 3-3A 만. 3-3B 는 시작하지 않았다. 설명은 `sql/RUN_ORDER.md` 「로그인 구조 (3-3)」.

**한 것**
- **V065**: API 는 argon2id 결과값을 보내고 DB 는 sha256(결과값)만 저장·비교. 옛 해시는 그 자리에서 변환(비밀번호 그대로). 2단계는 sha256(비밀키) 확인값 + DB 가 RFC 6238 코드 계산. "맞았다"고 말만 하던 함수 6개 삭제, `svc_auth` 의 `app_users` 조회 회수.
- **V066**: 관리자가 2단계까지 마칠 때마다 알림 1번(복구 코드·새 등록은 다르게), 시각과 사용자 번호만. `loginwatch` 에 추가라 최대 5분쯤 늦음.
- API(`services.py`·`passwords.py`·`security.py`), `api_admin.py`, `login_watch.py`, `pentest_probe.py`, 새 `scripts/fill_mfa_verifier.py`.
- 시험: `test_auth_verify_db.py`(목표 1~5 공격), `test_auth_upgrade.py`(V064 → V065), 비밀값 흔적 찾기, V066 알림. 기존 로그인 시험은 새 함수로(도우미 `tests/authkit.py`).

**만들면서 찾아 막은 것**
- 결과를 본 뒤 트랜잭션을 되돌리면 실패 기록이 사라져 잠금 없이 맞혀 볼 수 있음 → 시도와 결과를 다른 트랜잭션으로 나눔. 결과를 안 받은 시도도 한도에 넣고 60초 뒤 실패로 적음.
- 오래 연 트랜잭션·옛 스냅샷으로 잠금을 피하는 길 → 실제 시각 사용, READ COMMITTED 만.
- **예전(V057)부터 있던 길**: 2단계 대기 세션에서 비밀번호 재확인에 성공하면 실패 횟수가 0 이 됨 → 대기 세션은 재확인을 받지 않음.

**확인한 것** — `bash scripts/cloud_test.sh` 전체 793 passed · 3 skipped · 3 deselected(실패 0, PostgreSQL 16)
- 목표 1~5 를 `SET ROLE svc_auth` 로 공격 — 모두 막힘. 되돌리기·동시 20번·같은 코드 동시 사용·시도 재사용 포함.
- V064 DB 의 사용자가 V065 뒤 옛 비밀번호·2단계·복구 코드로 로그인, 진행 중 세션 유지. 일부러 실패시킨 두 경우(형식이 다른 해시, COMMIT 직전 오류) 모두 전부 되돌아감.
- RFC 6238 시험값 6개. 결과값·비밀키·비밀번호·토큰이 서버 로그·`pg_stat_activity`·감사 로그·인증 기록·API 로그에 없음(느린 문장 로그를 켠 경우 포함).

**CI**: PR 2번, run 52551413261(`d9854f5`) 성공 — PostgreSQL 15.20 이미지에서 804 passed(브라우저·Docker 시험 포함, 건너뜀 0), 빈 DB V001~V066 재현 66·0·0, API 스모크 통과.

**확인하지 못한 것**
- `scripts/pentest_probe.py` 는 새 방식에 맞게 고쳤지만 실행해 보지 않았다(Docker 필요).
- 운영 덤프로 옮기기, 실제 Discord 도착, 이미지 재빌드 뒤 운영 동작 — 모두 3-3B.

**결정(되돌리기 쉬워 추천안대로)**
- 확인을 두 트랜잭션으로 나눔(지시서의 방법은 그대로, 더 엄격).
- 비밀번호 변경은 새 비밀번호 규칙을 먼저 보고 현재 비밀번호를 확인(전에는 반대). 틀린 코드와 이미 쓴 코드는 같은 문구.
- 관리자 로그인 알림이 되돌아보는 시간 40분(다른 알림은 15분) — 늦게 커밋한 로그인도 놓치지 않게. 적용 직후 그 전 40분의 로그인도 알린다.
- `postgresql.conf` 에 `log_parameter_max_length = 0` — 로그에 인자가 남지 않게(지시서의 '새는 길').

**사용자 결정(2026-12-30)**: 화면 응답 시간 시험 기준을 클라우드 세션에서도 CI 처럼 2초로. 이 기계는 분석가 할 일 화면이 1.01~1.06초이고, 바꾸기 전 코드도 1.06초였다. 맥 1초는 그대로.

**지시서와 다르게 한 것**: 없음(위 두 단계 구조와 로그 설정은 더한 것).

**3-3B 순서**(자세한 것은 RUN_ORDER): 전체 시험 → 백업 → 운영 덤프 예행연습 → 사용자에게 로그인·복구 코드 확인 → 새 이미지 미리 빌드, 옛 것은 `-pre3-3` 태그 → DB 설정 다시 읽기 → V065·V066 → `fill_mfa_verifier.py --apply` → api·scheduler 재시작 → `VACUUM FULL app_users; VACUUM pg_statistic;` → loginwatch 손으로 1번·헬스체크 → 사용자 로그인·알림 확인 → 보안 문서 R-1·README 고치기.
**되돌리기**: V065 를 거꾸로 돌리는 방법은 없다(sha256). 도중 실패는 저절로 전부 되돌아감. 적용 뒤에는 `fill_mfa_verifier.py` 재실행이나 `api_admin.py recover` 먼저, 안 되면 적용 직전 덤프 + `-pre3-3` 이미지(그 사이 처리한 내용은 사라지므로 사용자 승인).

### 2026-12-29 23:15 KST — 3단계(3-2C 마무리): 38건 종료 확인 · 사례 문서 · README 정리

사용자 요청. 코드·운영·DB 는 바꾸지 않았다(문서만). 운영은 읽기 전용으로만 조회했다. 3-3 은 시작하지 않았다(지시서 `reports/prompts/3-3_로그인구조.md` 만 커밋).

**확인한 것(운영 읽기 전용)**
- 사용자가 웹 화면에서 조치 등록(23:03~23:05)·완료 요청(23:04~23:05)·묶음 종료(23:07:57)를 마쳤다.
- 처리 건 38건(postgres 31·worker 7) **모두 종료, 사유 FIXED**. 전체 처리 건은 종료 46·신규 33.
- **종료한 계정 ≠ 조치한 계정**: 38건 모두 종료한 계정이 그 건의 조치 시작·조치 등록·완료 요청 계정과 다르다(종료 1계정 ADMIN, 조치 1계정 DEPT_USER).
  두 계정 모두 사용자 한 사람이 쓰는 계정이라 실제 두 사람의 확인은 아니다(문서에 적음).
- **기한 안**: 38건 모두 `closed_at` ≤ 기한 끝, 종료 이력의 `on_time` 도 38건 참(기한 긴급 1건 2027-01-05, 높음 37건 2027-01-28).
- 이력: 배정 38(15:18)·조치 시작 38(15:19~15:20)·조치 등록 42(4건은 gosu·supercronic 두 조치를 함께 — 두 프로그램에 같은 번호가 있던 4건)·완료 요청 38·종료 38.
- 프로그램별(처리 건 기준): gosu 만 26(긴급 1 포함)·gosu+supercronic 4·postgres supercronic 만 1·worker supercronic 5·worker 파이썬 2.
  3-2C 지시서의 "gosu 30건·supercronic 6건"은 gosu 가 들어 있는 건 30(26+4)과 그 밖의 supercronic 건 6(1+5)으로 센 것이다.
- 전후(점검 회차 3~5 → 6~8): 고친 버전 있음 38 → 0, 긴급 8 → 7, 높음 139 → 102, 수정본 없음 109 → 109(api 33·postgres 42·worker 34).
- 처음 빌드에서 그대로 나온 30건: 결과 파일 `logs/image_scan/results/20261229T063647Z/`(gitignore)에서 긴급 1·높음 29, 모두 `usr/local/bin/gosu` 로 다시 셈.

**한 것(문서)**
- `docs/CASE_IMAGE_VULNS.md`(새로): 발견 → 배정 → 고치기 → 다시 검사 → 종료 시간순, 사용자가 한 일과 AI 가 한 일 구분, 전후 건수, gosu·supercronic·파이썬을 그렇게 고친 이유,
  처음 빌드의 30건, 남은 수정본 없음 109건. 계정 아이디와 수정본 없는 취약점 목록은 넣지 않았다.
- README: "찾은 이미지 취약점은 아직 고치지 않았습니다" → 남은 109건과 38건 종료로 고치고 사례 문서 연결(맨 앞 요약·한계·문서 표). 함께 낡은 숫자 둘(마이그레이션 V001~V063 → V064, 자동 시험 744 → 769개).
- DEMO: '데이터는 진짜인가요?' 에 38건 종료, 새 질문 '찾은 취약점은 고쳤나요?'.
- RUN_ORDER: Trivy 가 아래 층 gosu 를 계속 본 원인 설명에 "추정"을 붙임(지우는 층을 넣자 사라진 것만 확인). 같은 설명이 `deploy/postgres/Dockerfile` 주석에도 있으나 코드는 바꾸지 말라는 지시라 두었다.

**확인하지 못한 것**: 운영 화면을 직접 열어 보지 않았다(로그인하지 않음). 숫자는 모두 DB 와 결과 파일·기록에서 셌다.

**CI**: run 52538956983(`356e1fe`) 성공 — 769 passed, 빈 DB V001~V064 재현, API 스모크 통과.

**지시서와 다르게 한 것**: 없음.

### 2026-12-29 16:00 KST — 3단계(3-2C-2): 이미지 고치기 — gosu → setpriv · supercronic 직접 빌드 · worker setuptools 제거(맥, 운영 적용)

지시서 `reports/prompts/3-2C_취약점_고치기.md` C-2. DB 변경 없음(마이그레이션 없음). 처리 건은 배정·종료하지 않았고 운영에 로그인하지 않았다. 3-3 은 시작하지 않았다.

**시작 조건**: 운영 읽기 전용으로 "조치 중" **38건** 확인(postgres 31·worker 7, 사용자가 배정·조치 시작). 신규 33·종료 8.

**한 것**
- **gosu → setpriv**(postgres 이미지, 30건): `deploy/postgres/gosu-setpriv.sh` 를 `/usr/local/bin/gosu` 로. `gosu postgres 명령 [인자…]` 만 받고 나머지와 root 가 아닐 때는 64 로 거부.
  Dockerfile 은 `RUN rm /usr/local/bin/gosu` 다음에 스크립트를 넣는다(덮어쓰기만 하면 Trivy 가 아래 층 Go 바이너리를 계속 봄 — 첫 빌드에서 30건이 그대로 나와 알아냄).
- **supercronic 직접 빌드**(postgres 1·worker 5): 두 Dockerfile 에 글자까지 같은 첫 단계 — Go 1.27.5(digest 고정), v0.2.52 커밋 고정·HEAD 대조, `go mod verify`, 빌드 안에서 Go 판·`-test` 확인.
  최종 이미지에는 바이너리만.
- **worker 파이썬**(2건): `pip uninstall -y setuptools wheel`(API 이미지와 같게), 빌드 안에서 import 안 됨 확인.
- 새 태그 `…pgbackrest2.60.2-3-2c` · `worker:3-2c`(compose 4줄, `test_image_scan_scripts.py` 기대값). 옛 이미지에 되돌리기 태그 `-pre3-2c` 를 더 붙임(옛 태그·이미지 지우지 않음).
- `tests/test_image_build.py`(5개): supercronic 단계가 두 파일에서 같고 고정돼 있음, gosu 지움 → 스크립트 순서, setuptools·wheel 제거, compose 태그,
  만든 이미지의 스크립트 동작(id·추가 그룹·HOME·capability 0·거부 5가지, 도커 없으면 건너뜀).
- `scripts/image_rehearsal.sh`: 일회용 compose 프로젝트로 처음 시작·기존 데이터로 시작 예행연습(아래).
- 문서: `sql/RUN_ORDER.md` 「이미지 고치기 (3-2C-2)」(되돌리기·공식 supercronic 으로 돌아가기·gosu 아래 층 남음), 1-3 워커 구성 한 줄.

**결정(답 없음 → 추천안, 되돌리기 쉬움)**
- 옛 태그를 덮어쓰지 않고 새 태그를 만듦 — 옛 이미지가 그대로 남아 되돌리기가 compose 4줄.
- gosu 대체 스크립트는 `--init-groups` 대신 주 그룹을 뺀 `--groups` — `--init-groups` 는 추가 그룹에 999 를 더 넣어 gosu 와 달랐다(처음 비교에서 발견, 고친 뒤 같음).
- worker 의 setuptools 는 올리지 않고 지움(지시서·2-6C 계획). torch C++ 확장 빌드만 쓰고 잡·대시보드는 쓰지 않음.
- 예행연습은 db-test 가 아닌 별도 일회용 프로젝트(포트 5437) — db-test 는 `run_tests.sh` 가 만들고 지우므로 옛 → 새 이미지 전환을 해 볼 수 없다.

**확인한 것**
- 이미지: supercronic 두 이미지 바이너리 sha256 같음, `go version -m` go1.27.5·커밋 f3c366a413c5, `-version` v0.2.52. worker `ci_worker_smoke.sh` 통과,
  운영 hfcache 읽기 전용으로 실제 임베딩(768차원), Streamlit health ok, setuptools·wheel 없음.
- **실행 정보 비교**(옛 → 새, 일회용 컨테이너, db 와 backup PID 1): 사용자·그룹·추가 그룹 101·capability(Prm·Eff·Amb 0, Bnd a80425fb)·NoNewPrivs·seccomp·
  PID 1 이름·HOME·환경 변수 이름·자식 프로세스·StopSignal SIGINT·fast shutdown — **모두 같음**.
- 맥 전체 시험 **769 passed**(db-test 가 새 postgres 이미지로 initdb — gosu 스크립트 경로).
- 예행연습(`image_rehearsal.sh`, 최종 이미지로 다시 한 번 더):
  - 처음 시작: initdb → 마이그레이션 → stanza → 전체 백업 → check → WAL 보관(실패 0) → 최신 시점 드릴 RTO 2.0초.
  - 기존 데이터: 옛 이미지에 12-29 13:43 운영 덤프 복원 → 전체 백업 → 새 이미지로 같은 볼륨 재시작(5초) → 지문 같음(이벤트 3,923·처리 건 79·상태 해시·감사 9,200·vector 0.8.0)
    → 차등 백업 → check → WAL 보관 → 드릴 RTO 2.1초. 끝나고 컨테이너·볼륨·비밀 폴더 지움.
  - 처음엔 데이터 복원 중 db 가 재시작했다 — stanza 전 archive-push 실패가 원인(PID 1 이 고아 프로세스를 거둠). 예행연습에서만 데이터를 넣는 동안 보관을 끄도록 고침(운영과 무관).
- **운영 적용(15:44)**: 읽기 전용 지문 → 덤프 백업 `security_db_20261229_154437.dump` + pgBackRest 차등 → `docker compose up -d --no-deps db backup scheduler`
  (db 다시 healthy 까지 약 7초) → PID 1: db·backup 999/추가 그룹 101/CapEff 0, scheduler 10001 → 헬스체크 8개 OK → pgbackrest check → WAL 보관 실패 0
  → `pitr_drill latest` RTO 2.1초·RPO 약 8초 → 바깥 감시 4개 OK → 지문 전후 같음. 재시작 뒤 예약 잡이 시각대로 돎(loginwatch 15:45:00, alertpoll 15:46:00, 오류 로그 없음).
- **다시 검사·가져오기**(`scan_images.sh`, 15:45, 회차 6~8): 처리 건 38 모두 **마지막 점검에서 안 나옴**(postgres 31·worker 7, 표에서 직접 계산 —
  `fn_vcase_missing_since` 는 앱 세션의 볼 수 있는 자산만 보므로 세션 없이는 비어 있음). 새 처리 건 0. 고친 버전 있는 높음·긴급은 세 이미지 모두 0.
  수정본 없음은 그대로(api 33·postgres 42·worker 34, 모두 Debian 12 패키지). 남은 것·새로 나온 것 없음.

**확인하지 못한 것**
- 운영 화면을 직접 열어 보지 않았다(로그인하지 않음). '안 나옴' 표시는 같은 규칙을 표에서 계산해 확인했다.
- 새벽 잡(백업·드릴·NVD 등)은 새 이미지로 아직 한 번도 시각에 돌지 않았다(손으로 백업·check·드릴만 돌림). `cloud_test.sh` 는 돌리지 않았다.

**조치 등록 글(사용자가 화면에서 묶음 조치 등록에 쓸 것)**
- gosu(postgres, 30건): "postgres 이미지에서 gosu(Go 1.24.6)를 지우고 Debian setpriv 를 부르는 스크립트로 바꿈(3-2C-2, 이미지 …-3-2c). 옛·새 이미지의 PID 1 사용자·그룹·capability 가 같음을 확인했고, 12-29 15:45 다시 검사에서 이 항목이 나오지 않음."
- supercronic(postgres 1·worker 5): "supercronic v0.2.52 를 같은 소스 커밋으로 Go 1.27.5 에서 직접 빌드해 두 이미지에 넣음(3-2C-2). go1.27.5 빌드·crontab 검사·예약 잡 실행을 확인했고, 12-29 15:45 다시 검사에서 이 항목이 나오지 않음."
- python(worker 2건): "worker 이미지에서 setuptools·wheel 을 지움(jaraco.context·wheel 은 setuptools 안에 딸린 것, 런타임에 쓰지 않음, 3-2C-2). 잡 import·실제 임베딩·대시보드 기동을 확인했고, 12-29 15:45 다시 검사에서 이 항목이 나오지 않음."

**CI**: run 52467344380(`0c9fd12`) 성공 — 769 passed(새 이미지로 빌드, gosu 스크립트 시험 포함), 빈 DB V001~V064 재현 64·0·0, API 스모크 통과.

**지시서와 다르게 한 것**: 없음. README 의 "아직 고치지 않았습니다"는 지시대로 두었다(사용자가 종료한 뒤 고침).

### 2026-12-29 14:20 KST — 3단계(3-2C-1 보완): 이 화면 모두 고르기 · 모두 풀기(api 만 배포)

사용자 요청. DB 변경 없음. 운영에 로그인하지 않았고 처리 건을 건드리지 않았다. C-2 는 시작하지 않았다.

**한 것**
- `/vulns` 묶음 처리 위에 링크 두 개: **이 화면 모두 고르기**(`select=all`) · **모두 풀기**. 지금 거른 조건과 쪽을 그대로 둔 GET 링크라
  자바스크립트가 없고, 서버가 **그 쪽에 보이는 건만** 체크된 채로 보여 준다. 종료된 건은 체크하지 않고, "이 화면에서 N건 골랐습니다(종료된 건 제외)"를 보여 준다.
  링크는 보기만 바꾸고, 처리는 지금처럼 할 일을 고르고 버튼을 눌러야 한다. 다음·이전 쪽 링크에는 고르기가 따라가지 않는다. 매니저(묶음 처리 없음)에게는 링크도 없다.
- **함께 고친 것(답 없음 → 추천안, 되돌리기 쉬움)**: 목록 상태 거르기에서 '전부'(빈 값)를 고르면 다음 쪽 링크에서 기본값 '종료 아닌 것'(OPEN)으로 바뀌던 문제
  (이벤트·취약점 목록 둘 다, 전부터 있던 것). 새 링크가 거른 조건을 유지하려면 필요해 `views.qs` 가 `state` 의 빈 값을 주소에 남기게 했다.
- 시험 1개(`test_select_all_link_checks_only_this_page_and_processes_nothing`): 53건(그중 종료 1) — 1쪽 50건 모두 체크·건수 50, 다음 쪽은 거른 조건 유지·체크 없음,
  다음 쪽 모두 고르기는 2건(종료된 건은 체크 안 됨), 모두 풀기 링크는 같은 조건·쪽·체크 없음, 링크를 연 전후 처리 건·이력 지문 같음, 매니저에게는 링크 없음.

**확인한 것**
- 맥 전체 시험 **764 passed**(브라우저 포함, db-test).
- 운영: `api` 이미지만 다시 빌드·재시작(14:16). 배포된 컨테이너의 템플릿에 새 링크가 있음을 확인. 재시작 전후 운영 DB 읽기 전용 지문 같음(마이그레이션 64·0·0 그대로).
  헬스체크 8개 OK, 바깥 감시 4개 OK.

**확인하지 못한 것**: 운영 화면을 직접 열어 보지 않았다(로그인하지 않음). 브라우저 시험에는 새 링크를 누르는 단계를 넣지 않았다(서버 렌더링 시험으로 확인).

**CI**: run 52455360443(`b2a938a`) 성공 — 764 passed, 빈 DB V001~V064 재현 64·0·0, API 스모크 통과.

**지시서와 다르게 한 것**: 없음. 위 '전부' 거르기 유지 수정은 요청 범위의 링크가 조건을 유지하려면 필요한 것이라 함께 했다.

### 2026-12-29 KST — 3단계(3-2C-1): 화면 준비 — 프로그램 위치(V064)·거르기·묶음 처리(맥, 운영 적용)

지시서 `reports/prompts/3-2C_취약점_고치기.md` 의 **C-1 만**. C-2(이미지 고치기)는 시작하지 않았다. 처리 건을 직접 배정·종료하지 않았고, 운영 화면에 로그인하지 않았다.

**한 것**
- **V064** `image_findings.pkg_target`(언어 패키지만 Trivy Target, OS 는 `''`) + `target_pending`(V064 이전 언어 패키지 줄 38개 표시), 키에 경로 추가.
  `fn_image_scan_rows` 가 `target` 을 받고, `fn_image_scan_import` 는 (1) 옛 줄을 경로별 줄로 옮겨 적고(처음 발견·처음 점검·처리 건 연결 유지)
  (2) 같은 점검을 경로와 함께 다시 넣으면 새 회차 없이 경로만 채우며(`targets_filled`, 경로를 뺀 해시가 같을 때만) (3) 관측값을 V063 과 같은 글자로 만든다.
- 가져오기 스크립트: 언어 패키지에 `target`(없으면 거부), 정렬은 경로를 뺀 내용 먼저(V063 때 순서 그대로).
- 화면·JSON: 목록 프로그램 이름·마지막 점검 칸, 거르기(이미지·프로그램·마지막 점검), 상세 '프로그램·위치' 칸, `/unfixed` 프로그램 이름, 한 건 종료 확인 화면의 '아직 점검에 나옴' 경고.
- **묶음 처리** `POST /vulns/bulk`(화면 전용): 배정·조치 시작·조치 등록·완료 요청·종료, 50건까지, 건마다 기존 `fn_vcase_*` 를 따로 호출, 부분 실패 계속·결과 화면에 이유,
  조치 등록은 묶음 번호로 두 번 보내도 한 번만, 묶음 종료는 확인 화면 → "조치 완료" 확인 요청 + 마지막 점검에서 안 나온 건만.
- 시험 19개 추가: DB 9(`test_image_target_db.py` — 새 결과 분리, 경로 채우기·거부, 다음 점검에서 옮겨 적기, 관측 글자 변화에도 상태·기한 그대로, 오탐 안 다시 열림),
  웹 8(`test_api_vuln_bulk.py` — 프로그램 표시·거르기, 마지막 점검 거르기, 묶음 흐름·두 번 보내기, 부분 실패·버전 충돌·부서 섞기, 역할·CSRF·51건, 종료 규칙, 한 건 경고, 50건 시간),
  브라우저 1(고르기 → 묶음 배정 → 결과), 가져오기 1.

**확인한 것**
- 맥 전체 시험 **763 passed**(브라우저 포함, db-test).
- 측정(db-test): 50건 묶음 배정 0.14~0.15초, 그동안 다른 사람의 한 건 처리 최대 0.05초.
- 운영 적용: 읽기 전용 지문 → 백업(덤프 `security_db_20261229_134309.dump` + pgBackRest diff) → db-test 에 운영 덤프 복원(지문이 운영과 같음) → V064 → 경로 채우기 →
  두 번째는 `unchanged` → 운영 13:43 V064(64·0·0, 검증절 옛 줄 38/325·키·권한·해시체인 0) → 승인했던 12-28 결과 파일로 가져오기 스크립트를 다시 돌려 경로 채움
  (api `unchanged`, postgres 옛 줄 31·worker 7 `targets_filled`, 새 처리 건 0).
- 운영 전후 지문: 처리 건(전체 행)·이력·자산×취약점 상태·관측값·점검 회차·취약점·감사 로그 건수·이벤트 등 **모두 같음**, 달라진 것은 발견 줄 수 325 → 329 뿐.
  패키지 단위로 묶은 발견(처음 발견·처음 점검·마지막 점검·처리 건 연결·설치 버전) 지문도 같음. 옛 줄 0, 두 줄로 나뉜 것 4건(gosu `v1.24.6` / supercronic `v1.27.4`) — 예행연습과 같은 결과.
  프로그램별 줄: postgres gosu 30·supercronic 5, worker supercronic 5·Python 2.
- 스키마 덤프, `api`·`scheduler` 이미지 다시 빌드·재시작(13:44) → 헬스체크 8개 OK(jobs 는 아래 참고), 바깥 감시 4개 OK, 최신 시점 복구 드릴 RTO 2.1초·RPO 약 100초, 해시체인 이상 0.
- 참고: 맥이 밤새 잠들었다가 13:17 에 깨어나 그 뒤 헬스체크가 jobs FAIL 알림(alert 213, 밀린 잡)을 냈고, 13:44 재시작 뒤 헬스체크에서 복구됨으로 기록됐다(이번 작업 전의 일).

**확인하지 못한 것**
- 운영 화면을 직접 열어 보지 않았다(로그인하지 않음). 화면은 db-test 시험·브라우저 시험으로만 확인.
- 클라우드 시험 스크립트(`cloud_test.sh`)로는 돌리지 않았다.

**결정(답 없음 → 추천안, 되돌리기 쉬운 것)**
- 프로그램 이름 = 경로의 마지막 부분, 경로를 모르는 옛 줄은 '위치 미확인'. OS 패키지는 경로를 키에 넣지 않음.
- 옛 줄은 지우지 않고 표시해 두었다가 경로와 함께 다시 들어올 때 옮겨 적기(처음 발견 유지). 운영 옛 줄은 **이미 승인한 같은 결과 파일**을 다시 넣어 채움(새 검사 아님, 새 회차 없음).
- 관측값은 경로와 관계없이 예전 글자 그대로(오탐 재발견 규칙을 건드리지 않음). `cnt_findings` 는 앞으로 경로별 줄 수.
- 묶음 처리는 화면 전용(JSON 없음). 부서 담당자는 배정·종료 묶음 불가(한 건 처리 권한과 같게). 배정 후보는 목록에 나온 부서마다 한 건씩 물어 합친 것.
- 조치 등록 두 번 보내기 막기: 화면마다 묶음 번호 → 건마다 요청 번호(UUID v5).
- 묶음 종료에서 '점검 결과가 아닌 건'(예시 등)도 뺌(마지막 점검 판정이 없으므로).

**CI**: run 52451281614(`b5d5f8e`) 성공 — 763 passed, 빈 DB V001~V064 재현 64·0·0, API 스모크 통과.

**지시서와 다르게 한 것**: 없음.

**사용자가 할 일(다음)**: 화면에서 38건 배정 → 담당자가 조치 시작. 그 뒤 C-2 를 시작하라고 알려 주면 된다.

### 2026-12-29 00:40 KST — 3단계(3-2B): 이미지 취약점 실제 검사·운영 적용·매주 자동 실행(맥)

지시서 `reports/prompts/3-2_이미지취약점.md` 의 B. 순서는 바로 아래 3-2A 항목의 "B 에서 할 일 순서". 시험은 db-test 에서만. **운영 계정·세션·2단계·처리 중인 건은 건드리지 않았다**(운영 로그인 없음). 3-3 은 시작하지 않음, 찾은 취약점을 고치는 일(이미지 업데이트)도 하지 않음.

**0. 시작 확인**: 처음 `git pull` 때 PR #1 이 아직 OPEN 이라 멈추고 알림 → 사용자가 병합(`9597d7c`, 12-28 23:33 KST) → `git pull` → main CI run 52316308639 **success**(744 passed, V001~V063 63·0·0, API 스모크 통과).

**1. 시험·백업·예행연습·적용**
- 맥 `bash scripts/run_tests.sh` **744 passed**(23:45, 브라우저·Docker 시험 포함).
- 23:46 백업: pg_dump `security_db_20261228_234634.dump`·pgbackrest diff — exit 0.
- 예행연습(db-test): 시드 DB 로 role → 덤프 복원(운영 지문과 같음) → V062·V063(0.06초·0.06초). 이벤트·처리 건·이력·취약점 처리 건(전체 행 해시)·이력·자산·자산×취약점·사용자·감사 행 수 **전후 같음**, 해시체인 0.
  - 뷰 8개 중 3개가 바뀜 — 모두 예시 12건이 NVD·EPSS 뷰에서 빠진 것(의도): `vw_priority_vulnerabilities` 12 → 2(46·47 만 남음), `vw_cvss_nvd_mismatch` 7 → 0, `vw_cvss_severity_mismatch` 11 → 11(참조 번호 글자만 바뀜, 번호를 뺀 내용 해시 같음).
  - V062 검증절: 예시 12 / CVE 0 / MANUAL 12, 동기화 대상·NVD 행·뷰 0/0/0. **설명 글에 옛 번호가 남은 예시 이벤트 27건**(고치지 않음). V063 검증절: 계정은 함수 1·표 0, 받는 이미지 3, RLS t t t.
- **23:47:51 운영 V062·V063** → 63·0·0, 지문 적용 전과 같음, 뷰 해시 예행연습과 같음, 체인 0 → `sql/schema_dump.sql` 다시 뜸 → worker·api 이미지 다시 빌드 → scheduler·api 재시작(23:48, api healthy).
- `bootstrap_role_passwords.py --roles svc_image_scan --pgpass-file secrets/pgpass --pgpass-host localhost --pgpass-port 5434 --no-print` — 비밀번호는 `secrets/pgpass`(600)에만, 화면·기록 없음. 로그인 확인(`current_user`). 처음 확인 때 셸에 남은 `PGPASSWORD`(postgres 용) 때문에 인증 실패 → `unset` 하고 다시 해서 성공(스크립트 문제 아님, `scan_images.sh` 는 원래 `unset PGPASSWORD`).
- healthcheck: 7개 OK + `image_scan` SKIP(기록 없음, 정상).

**2. Trivy 이미지 확인(사용자 조건: cosign 서명 확인 전에는 실행하지 않음)**
- 맥에 cosign 이 없었고 `gh attestation verify` 는 aquasecurity 증명이 없어 404 → **멈추고 물음** → 사용자 결정 "Homebrew 로 cosign 설치" → cosign 3.1.7.
- `cosign verify` (keyless): ghcr.io/aquasecurity/trivy 와 docker.io/aquasec/trivy 의 `sha256:6c905f47…` **둘 다 통과**. 서명자 `https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.77.0`, 발급자 `token.actions.githubusercontent.com`, 저장소 `aquasecurity/trivy`. 다른 서명자(`release.yaml`, 다른 저장소)로 지정하면 거부(exit 1)도 확인.

**3. 검사(`scan_images.sh --no-import`, 12-29 00:07~00:09, 1분 21초)**
- "확인하지 못한 것" 대조: 읽기 전용·일반 사용자·권한 0·메모리 4GB 로 끝까지 돎 / `RepoTags`·`ImageID` 예상 모양 / 높음·긴급만 골라도 패키지 목록 나옴(133·179·228) / `version` 이 취약점 DB 날짜(2026-12-28 13:15 UTC)를 냄 / 번호는 모두 CVE, 한 번호에 등급이 섞인 것 0 / 꺼낸 이미지 파일·Trivy 컨테이너 남지 않음, 결과 폴더 700. 맥 bash 3.2·`df`·`mktemp` 문제 없음.
- 건수(이미지 × 번호): api 긴급 0/2·높음 0/31(고친 버전 있음/없음) · postgres 긴급 1/3·높음 30/39 · worker 긴급 0/2·높음 7/32 → 처리 건이 될 것 38, 수정본 없음 109. 원본 JSON 을 따로 센 값과 같음.
- **사용자에게 보여 주고 승인을 받음**(답을 기다림).

**4. 가져오기(00:19:27)와 대조**
- 결과: api 회차 3·postgres 4·worker 5, **새 처리 건 38**(postgres 긴급 1 기한 2027-01-05 · 높음 30, worker 높음 7 기한 2027-01-28), 수정본 없음 33·42·34.
- **발견 목록 325줄 = 원본 329줄에서 postgres 4줄이 묶임**(사용자가 미리 짚은 대로): postgres 이미지의 gosu(Go 1.24.6)와 supercronic(Go 1.27.4)에 같은 stdlib 번호 4건이 나와, 키(이미지 × 번호 × 패키지 종류 × 이름)가 같아 한 줄이 됨 → postgres 140 → 136, api 89·worker 100 그대로. 묶인 4줄은 설치 버전이 `v1.24.6, v1.27.4` 로 이어 붙고 고친 버전·등급은 원본과 같음.
- 325줄 전부를 원본과 대조: 키 집합 같음, 설치 버전·등급·고친 버전 불일치 0. `image_scans` 건수(89·136·100, 긴급·높음·고칠 수 있음·없음)도 같음. 처리 건 표본(긴급 1건, 파이썬 패키지 2건)의 등급·패키지·설치·고친 버전·기한이 원본과 같음.
- 기존 처리 건 41개(자산 1~16) 전체 행 해시 가져오기 전과 같음, 감사 로그 9,194 그대로, 체인 0.
- **한 번 더 넣기**: 세 이미지 모두 "이미 넣은 결과 — 바뀐 것 없음", 새 처리 건 0, 지문·`image_findings` 전체 해시·점검 수 같음.
- 00:20 `nvd_sync`(SYNCED 35, 불일치 0)·`epss` 손으로 실행 — exit 0. 새 처리 건 38개 모두 EPSS 값이 있고 0.95 이상 0건 → 기한 그대로.
- **처리 화면의 stdlib 구분(사용자 요청 확인)**: 구분 **안 된다**. 상세 화면 '영향받는 패키지'(`vuln.html`)는 `pkg_name`·`pkg_type`·설치·고친 버전만 보여 `stdlib gobinary` 로만 나오고, `image_findings` 에 Trivy `Target`(프로그램 경로)을 저장하지 않는다. 코드·DB 로 확인했고 운영 화면에는 로그인하지 않아 직접 보지 않았다. → 지금 고치지 않고 「현재 상태」 남은 것에 "다음에 고칠 것"으로 적음.

**5. 자동 실행 등록**
- `cp scripts/com.security-db.imagescan.plist ~/Library/LaunchAgents/ && launchctl load …` → `launchctl kickstart` 로 한 번 돌려 launchd 경로 확인: "할 때가 아님 — 마지막 성공 0일 전"(exit 0). plist PATH 에 `docker`(/usr/local/bin) 있음, `plutil -lint` OK.
- healthcheck **8개 OK**(`image_scan` 이미지 3개, 가장 오래된 점검 16분 전), dockerwatch 4개 OK, 로그인 없이 `/unfixed` 303 `/login`, API 로그 오류 0, 최신 시점 드릴 RTO 1.7초·RPO≈30초.

**6. 문서**: README(첫머리 "첫 실제 데이터 = 이 노트북의 이미지 3개 Trivy 결과", 헬스체크 8개, V001~V063, 설계 결정 한 줄, 시험 744, 한계), `docs/DEMO.md`(첫 대사·데이터 질문·Trivy 질문), `sql/RUN_ORDER.md`(cosign 확인 절차와 서명자, `last_success` 적는 법), 「현재 상태」. 수정본 없는 취약점의 구체 목록은 어디에도 올리지 않았다(결과 파일은 `logs/`, gitignore).

**지시서·B 순서와 다르게 한 것**
- **B 순서 7(첫 자동 실행이 다음 12:40 에 바로 돎)을 따르지 않았다**: 가져오기를 손으로 한 뒤 `logs/image_scan/last_success` 에 그 시각(00:19:27)을 적었다. 그대로 두면 오늘 12:40 에 승인 없이 새 결과를 한 번 더 가져오게 되고, 12시간을 기다릴 수 없어서다. 대신 `launchctl kickstart` 로 launchd 경로만 확인했다. **실제 자동 검사·가져오기는 아직 한 번도 돌지 않았다** → 첫 자동 실행 2027-01-05 12:40.
- cosign 을 맥에 설치했다(사용자 결정).

**실수**: 표본 대조 중 한 번, 접속 설정 파일 경로를 틀리게 적어 `psql` 4번이 **맥 5432(Homebrew, 잠금)** 유닉스 소켓으로 붙으려 했다 — DB `summer` 가 없어 접속 단계에서 끝났고 질의는 실행되지 않았다. 그 뒤 명령마다 `PGPORT=5434` 확인을 넣었다.

**CI**: run 52326145382(`557efe0`) **success** — 744 passed, 빈 DB 에 V001~V063 재현 63·0·0, API 스모크 통과.

**확인하지 못한 것**: launchd 가 실제로 검사·가져오기까지 하는 자동 실행(위 이유), 자동 실행 실패 알림, 운영 화면에서 새 처리 건·`/unfixed` 를 직접 본 것(운영 로그인 안 함 — 화면은 시험에서만), 클라우드 `cloud_test.sh`(맥 라운드).


### 2026-12-28 23:14 KST — 3단계(3-2A): 컨테이너 이미지 취약점 점검 — 코드·시험(클라우드, 운영 미적용)

지시서 `reports/prompts/3-2_이미지취약점.md` 의 A 만 했다. 작업 브랜치 `claude/hopeful-ramanujan-0yhdm4`, `main` 에 합치지 않음. B 는 시작하지 않음.

**한 것**
- **V062** 예시 12건: CVE 번호 → `EXAMPLE-01`~`12`(번호·설명이 정확히 맞을 때만). 옛 번호와 그 번호로 받은 NVD·EPSS 행은 `example_vuln_cve_archive` 로 옮김(되돌릴 수 있음).
- **V063** 출처 `trivy_image_scan`, 계정 `svc_image_scan`(가져오기 함수 실행만), 표 3개(대상·점검·발견), 가져오기 함수(전부 아니면 전무, 거부 조건), 새 표 RLS.
- `scripts/import_image_scan.py`(Trivy JSON 읽기·`--dry-run`·`--confirm-zero`), `scripts/scan_images.sh`(소켓 없는 Trivy, 7일 판정·잠금·디스크·정리), `scripts/com.security-db.imagescan.plist`, 헬스체크 `image_scan`.
- `scripts/nvd_sync.py` 나눠 처리: 키 없이 한 건 약 7초라 3600초 제한에 약 510건이 끝이다 → 한 번에 40분(약 340건)까지, 다음 날 이어서. 가짜 시계로 800건이 3일에 끝나고 매번 제한 안인 것을 시험.
- 화면·JSON: 취약점 목록·할 일·현황에 데이터 종류(기본 실제만), "수정본 없는 취약점" 화면(`/unfixed`, 버튼 없음), 이미지 자산의 마지막 점검 시각·digest·취약점 DB 날짜, 처리 건 상세의 패키지별 고친 버전.
- 시험 파일 4개 추가(`test_example_vulns_db.py`·`test_image_scan_db.py`·`test_image_scan_scripts.py`·`test_api_image_scan.py`).

**확인한 것(클라우드, PostgreSQL 16)**
- `scripts/cloud_test.sh` 전체를 파일 묶음 4개로 나눠 동시에 돌림: **735 passed · 2 skipped · 3 deselected**(242+201+207+85). 빠진 것은 원래 클라우드에서 안 도는 브라우저 시험 파일 2개와 Docker 시험 3개.
- 빈 DB 에 V001~V063: 적용 63 · 미적용 0 · drift 0, V062·V063 검증절 출력이 기대값과 같음. V062·V063 전후 처리 건 25개의 상태·기한·등급 기준·버전 같음.
- 예시 이벤트 설명 글의 옛 번호: 마이그레이션만으로 만든 DB 에서는 **0건**. 운영은 스크립트가 글을 보강한 적이 있어 다를 수 있다 → B 에서 V062 검증절 출력으로 센다.
- 900줄(처리 건 450)을 한 번에 넣는 데 0.46초, 그동안 다른 처리가 기다린 최대 0.38초.
- Trivy v0.77.0 결과 형식은 공식 소스(문서 `docs/`, `pkg/types`, `integration/testdata`)로 확인하고, 그 시험 자료 중 이미지 결과를 읽기 코드에 넣어 봄(패키지 목록이 없는 자료라 그 칸만 채움). 문서 사이트(trivy.dev)는 네트워크 정책으로 막혀 같은 내용을 소스에서 읽음.
- Trivy 0.77.0 의 digest `sha256:6c905f47…` 가 ghcr.io 와 Docker Hub 에서 같음(레지스트리에 직접 조회).

**확인하지 못한 것 → 3-2B 에서 확인**
- 실제 Trivy 실행 전부(이 환경에 Docker 데몬이 없음): 읽기 전용·일반 사용자·권한 0 으로 도는지, 메모리 4GB·임시 폴더로 충분한지, 맥의 `docker save` 파일에서 `RepoTags`·`ImageID` 가 예상 모양인지, 높음·긴급만 고를 때도 패키지 목록이 함께 나오는지, `version` 이 취약점 DB 날짜를 내는지. 모양이 다르면 가져오기가 **거부**한다(잘못 들어가지는 않음).
- `scan_images.sh` 는 가짜 docker 로 흐름만 봄. 맥의 bash 3.2·`df`·`mktemp` 와 launchd 에서는 안 돌려 봄. Trivy 이미지의 cosign 서명도 확인 안 함.
- 브라우저 시험(새 화면 `/unfixed` 를 목록에 더함)·Docker 시험, PostgreSQL 15.20 이미지에서의 전체 시험, 이미지 빌드. GitHub Actions 는 `main` push·PR 에서만 돌아 이 브랜치에서는 **돌지 않았다**.
- 운영 덤프에서의 V062(운영 12건의 번호·설명이 마이그레이션 원본 그대로인지 — 다르면 실패하고 되돌린다).

**답 없음 → 추천안(되돌리기 쉬운 결정, 묻지 않고 정함)**
- 이미지 자산 중요도: postgres 5 · api 4 · worker 3. digest 는 이미지 ID(`Metadata.ImageID`) — 우리가 만든 이미지는 레지스트리 digest 가 없다.
- 등급은 Trivy 가 고른 값(배포판 우선). 점수는 NVD → 등급을 준 출처 → Red Hat → GitHub 순. 기존 CVE 행은 덮어쓰지 않음.
- 관측값에 고친 버전을 넣지 않음(넣으면 고친 버전 번호만 바뀌어도 오탐이 다시 열림).
- "취약점 DB 가 오래됨" = 7일 초과, "많던 것" = 지난번 10건 이상.
- 수정본 없는 것은 `vulnerabilities` 에 넣지 않음(NVD 동기화 대상이 수백 건 늘지 않게). `source` 값 `TRIVY` 를 새로 만들고 점수·등급 불일치 뷰에서 뺌.
- 예시 12건의 `source` 는 `MANUAL`. EPSS 로 이미 앞당겨진 기한은 그대로 둠(기한 불변). 다시 열리면 등급만으로 계산한다.
- Trivy 를 두 단계로 나눔(DB 받기 = 인터넷 있음·이미지 안 보임 / 검사 = 네트워크 없음). 링크는 저장하지 않음.
- 7일 판정은 DB 가 아니라 맥의 성공 기록 파일로 함(전용 계정에 읽기 권한을 주지 않으려고). DB 기준 확인은 헬스체크가 한다.
- 자동 실행이 실패하면 그 실행마다 Discord 로 1번 알림(취약점 내용은 넣지 않음). 결과 폴더는 최근 8번만 남김.
- 화면 `/unfixed` 는 메뉴가 아니라 취약점 화면의 링크로 연다. 자산 화면이 따로 없어 이미지 점검 정보도 여기와 JSON 에 보여 준다.

**지시서와 다르게 하거나 더한 것**
- `scripts/cloud_test.sh` 에 `CLOUD_TEST_PORT`(기본 5435 그대로) — 시험을 나눠 동시에 돌리려고. 지시서에 없는 작은 변경.
- 시험 도우미 `new_vuln` 의 기본을 '실제 점검 결과'로 바꿈(화면 기본이 실제만이 되어서). 할 일 안내 문구도 바뀌어 그 문구를 보는 시험 1개를 고침.
- `sql/schema_dump.sql` 은 PG 15.20 기준이라 여기서 갱신하지 않음 → B.

**B 에서 할 일 순서(맥)**
1. PR 또는 병합으로 CI(`migrate-check`) 통과 확인 → `git pull` → `bash scripts/run_tests.sh`(브라우저·Docker 시험 포함).
2. 백업 → 운영 덤프로 예행연습: V062·V063 적용, 처리 건·기한·이력이 같은지, 검증절의 "설명 글에 옛 번호가 남은 이벤트" 건수 기록.
3. 운영 적용 → `sql/schema_dump.sql` 갱신 → `scheduler`·`api` 이미지 다시 빌드·재시작. **DB 를 먼저** 올린다(새 헬스체크·화면이 새 표를 읽음).
4. `bootstrap_role_passwords.py --roles svc_image_scan --pgpass-file secrets/pgpass --pgpass-host localhost --pgpass-port 5434 --no-print`(운영 접속 설정은 `RUN_ORDER.md`) → 헬스체크: `image_scan` 은 아직 SKIP 이 정상.
5. Trivy 이미지 출처·digest(가능하면 cosign 서명) 확인 → `bash scripts/scan_images.sh --no-import` → 위 "확인하지 못한 것" 대조 → **이미지별 건수를 사용자에게 보여 주고 승인**.
6. 승인 뒤 5번 끝에 출력된 가져오기 명령 실행 → 원본과 DB 건수·처리 건 몇 개 대조 → 한 번 더 넣어 "바뀐 것 없음" 확인 → `nvd_sync`·`epss` 손으로 한 번.
7. launchd 등록. 6번처럼 가져오기만 따로 하면 성공 기록 파일이 없어 **첫 자동 실행이 다음 12:40 에 바로 돈다**(정상, 자동 실행 확인을 겸함) → 그 뒤 헬스체크 OK 확인.
8. README·DEMO·「현재 상태」 갱신(수정본 없는 취약점의 구체 목록은 공개 저장소에 올리지 않음) → 커밋·push·CI → 멈춤(3-3 시작 안 함).

### 2026-12-28 KST — 3단계(3-1): 데이터 출처 — 수집(실제)·예시·합성

지시서 `reports/prompts/3-0_3단계_계획.md`·`3-1_데이터출처.md`. 시험은 db-test 에서만. **운영 계정·세션·2단계·처리 중인 건은 건드리지 않았다**(운영 로그인 없음, 운영 이벤트로 시험하지 않음).

**먼저 확인한 것(운영 읽기 전용) — 예상과 다른 것 2가지는 멈추고 물었다**
- 비합성 이벤트 42건 = V001 4 + V009 26(id 1~30, 탐지 2025-02~09) + V034 12(id 77~88, 사람이 넣은 시나리오). V007 의 6건은 같은 파일의 BEGIN…ROLLBACK 안이라 남지 않았다. 감사 로그의 INSERT 13건 중 1건(id 59 "알림 파이프라인 테스트 (실이벤트)")은 나중에 지워졌다(DELETE 1). 다른 입력 경로 없음 → **실제로 수집한 이벤트는 0건**이고, 지금까지 "실제 이벤트 42건"이라 적은 것은 손으로 쓴 예시였다(옛 기록·적용한 SQL 은 고치지 않고 여기서 바로잡는다).
- 자산 1~14 는 V001·V009 예시, 16 은 KISA 가져오기(scan_run 1: 호스트 044ccaaddc20, Ubuntu 22.04.5, root, 72항목 중 취약 14). 자산×취약점 41 = 예시 27(`scan_run_id` 없음) + KISA 14 → `scan_run_id` 로 충분히 구분된다.
- **질문 1** 취약점 1~12(출처 'NVD')는 설명·점수를 지어냈고 CVE 번호만 관계없는 실제 CVE 와 겹침(예: CVE-2025-0001 은 실제로 Abacus ERP 6.5, 2건은 NVD 에 없음) → 사용자 결정 **"예시로 표시·문서만"**: 그 12건을 쓰는 자산×취약점 27행을 화면에 '예시'로, 문서에 적음. `vulnerabilities` 표·NVD 동기화는 그대로, 정리는 3-2.
- **질문 2** 자산 16 과 점검 결과 14행 → 사용자 결정 **"수집(실제 점검)"**: 문서에는 "노트북의 시험용 Ubuntu 컨테이너를 한 번 점검한 결과(회사 자산 아님)"로 적는다.

**A. DB (V061)**
- `data_sources`(출처·종류·넣는 계정): `example_seed`(예시, 넣는 계정 없음) · `synthetic_generator`(합성, `svc_event_ingest`) · `kisa_u_scan`(수집, `svc_kisa_import`). 바꾸기·지우기·TRUNCATE 는 트리거가 거부.
- `security_events.source_code`·`assets.source_code`: NOT NULL·FK, **기본값 없음**. 채우는 법: 열을 상수 기본값(합성/예시)과 함께 추가(행 재작성·트리거 없음 → 합성 3,881행은 감사 로그에 남지 않음) → 예시 42행만 UPDATE(**감사 로그 42행, changed_by postgres**) → 자산 16 만 UPDATE(자산은 감사 대상 아님) → 기본값 제거.
- 확실하지 않으면 실패: `[SIM]` 이 아닌 이벤트가 알려진 예시 42건(종류·탐지 시각 목록, id 는 CI 와 운영이 달라 내용으로)과 하나라도 다르면, 예시 자산 14개 이름도 KISA 대상도 아닌 자산이 있으면 RAISE → 전체 ROLLBACK.
- 넣은 뒤 출처 변경 거부(superuser 포함), 넣는 계정은 자기 출처로만(superuser 만 예외 — 사람 계정 `security_admin` 도 이제 이벤트·자산을 못 넣음). `p_events_svc_ingest` = 합성 출처 **그리고** `[SIM]`.
- 이벤트 기한: 새 건 중 종류가 수집인 것만(글자 비교 제거). 기존 기한 그대로(바뀐 것은 INSERT 트리거뿐 — 예행연습에서 처리 건 해시 같음).
- `security_events.ingested_at`(fresh_match 용). 권한: `data_sources` 읽기는 필요한 계정만, `svc_api`·`svc_alertpoll`·`svc_threatlink`·`svc_dashboard` 에 `source_code`, `svc_healthcheck` 에 `ingested_at`·`embedding`, `svc_dashboard` 에 `responses.event_id`, `svc_kisa_import` 에 `assets.source_code` INSERT. 새 트리거는 잠그지 않아 V056 잠금 순서·감사 트리거는 그대로.

**B. 화면·JSON·잡**
- 거르기 '합성' → **데이터 종류**(실제만[기본]·예시·합성·전부) — 할 일·이벤트·현황·JSON(`kind=`) 같은 규칙, 링크를 따라 유지. 옛 `sim=` 은 오류 없이 받는다(hide·exclude→실제만, show·all→전부, only→합성, 모르는 값→기본).
- 내 담당·내가 종료할 확인 대기는 종류와 관계없이 항상 보임(2-6A 유지). 목록·상세에 '예시'·'합성' 표시, 상세에 설명 한 줄.
- 빈 기본 화면: "아직 수집한 이벤트가 없습니다. 예시·합성은 거르기에서 볼 수 있습니다" + 숨긴 건수와 링크(`by_kind`).
- 취약점: 자산×취약점에 '예시' 표시만(`scan_run_id` 없음), 기본 거르기 그대로(3-2).
- 알림: 출처 종류로 판단, 예시는 `[예시]`·합성은 `[합성]` 을 붙이고 컨테이너(`ALERT_INCLUDE_SIM=0`)에서는 수집이 아닌 CRITICAL 을 보내지 않음. 매칭: THREAT_REPORT 에서 합성 제외(규칙 그대로, 판단만 출처로). 대시보드·KISA 가져오기·합성 생성기·`pentest_probe.py` 도 출처를 쓴다.

**C. 합성 생성 중지**
- crontab 에서 synth 를 뺐다(스크립트·계정·`run_job.sh synth` 는 남김). 손으로 한 번·다시 켜기: `RUN_ORDER.md` 「데이터 출처 (3-1)」.
- 헬스체크: `fresh_sim`·`SIM_MAX_AGE` 제거, `JOBS`·`JOB_PERIODS` 에서 synth 제거. `fresh_match` = "설명이 있는데 임베딩 안 된 이벤트가 들어온 지(`ingested_at`) 30분 넘게 남았는가" → 새 이벤트가 없으면 OK(거짓 실패 없음), 들어왔는데 threatlink 가 멈추면 FAIL. 항목 8 → 7.
- dockerwatch(synth 를 보지 않음)·catchup(`catchup.sh plan` — synth 없이 일일 잡 판정 정상) 확인.

**D. 문서**: README(첫머리·설계 결정·한계·시험 수), `docs/DEMO.md`(준비에서 '예시' 이벤트 고르기, 할 일 화면 설명, 데이터 질문 답), `sql/RUN_ORDER.md`(「데이터 출처 (3-1)」·스케줄러 표), 「현재 상태」.

**시험(db-test)**: `bash scripts/run_tests.sh` **649 passed**(브라우저 포함, 20:26). 새 시험 `test_data_sources_db.py`(출처 없이·바꾸기·목록 바꾸기 거부, 계정별 남의 출처 거부, `svc_event_ingest` 는 합성+`[SIM]` 둘 다, KISA 자산, 시드 = 예시 42·기한 없음, 기한은 수집만), 화면(기본값·옛 주소·JSON 같은 규칙·종류별 합 = 전부·빈 화면 안내·예시 상세), 헬스체크(fresh_match 거짓 실패 없음·멈춤 FAIL·synth 없음). 기존 시험은 넣는 이벤트에 출처를 적도록 고쳤다(수집이 필요한 곳은 시험 DB 전용 `pytest_collected`). 처음 돌렸을 때 실패 3건(JSON 기본이 실제만이 되어 시드만 있는 목록이 빈 시험 1, 새 시험이 RETURNING·SELECT 권한을 잘못 가정 2) → 시험을 고침.

**운영 적용(20:27~20:31)**
1. 20:27 `pg_dump`(`security_db_20261228_202751.dump`)·pgbackrest diff — exit 0.
2. 예행연습: 그 덤프를 db-test 에 복원(운영 지문과 같음) → V061 → 이벤트·처리 건·이력·취약점 처리 건·자산·조치·사용자 지문 같음, 뷰 8개 해시 같음, 감사 +42, 검증절(예시 42/0·합성 3,881/3,881·자산 예시 14·KISA 1·거부 3가지) 기대대로, 해시체인 0.
3. 20:28 운영 V061(0.13초) → 지문 비교 결과 예행연습과 같음(감사 9,151 → 9,193 만 다름), 해시체인 0.
4. 20:29 worker·api 이미지 다시 빌드 → scheduler·api 재시작 → alertpoll·threatlink·healthcheck 손으로 실행(exit 0, healthcheck 7개 OK) → 20:30 정기 healthcheck 7개 OK → dockerwatch 4개 OK → 로그인 없이 `/todo` 는 303 `/login`, API 로그 오류 0 → 최신 시점 드릴 RTO 2.5초·RPO≈111초.
5. `sql/schema_dump.sql` 다시 뜸(20:33).

**지시서와 다르게 한 것**
- **"synth 를 먼저 멈춘다"** 를 그대로 하지 못했다: crontab 이 워커 이미지 안에 있어 synth 만 멈추려면 이미지를 다시 만들어야 하는데, 새 코드는 V061 전에는 돌 수 없다(알림·헬스체크가 출처 칸을 읽음). 그래서 **synth 실행(20:25) 직후 시작해 다음 실행(20:50) 전에 적용·새 이미지 배포를 마쳤다**. 20:25 이후 synth 실행 기록 0, 적용 전후 이벤트 수 같음(3,923) — 사이에 합성이 끼지 않았다.
- JSON `/events`·`/stats/cases` 의 기본이 '전부'에서 **'실제만'**으로 바뀌었다(지시서 B-1 "같은 규칙"). 예전 기본을 쓰던 호출은 `kind=all`.
- 사람 계정(`security_admin` 등)도 이제 이벤트·자산을 넣을 수 없다(writer 가 아니므로). 지금 그렇게 넣는 곳은 없다.

**확인하지 못한 것**: 클라우드 `cloud_test.sh` 로는 돌리지 않음(맥 전용 라운드). 실제 수집 이벤트가 들어왔을 때의 기본 화면은 시험 DB 의 `pytest_collected` 로만 봤다(운영에는 아직 없음). 20:50 에 synth 가 돌지 않는 것은 crontab(15줄, synth 없음)으로 확인했다 — 실제 20:50 기록 확인은 아래 CI 기록에 덧붙인다.

**CI·확인 추가(20:51)**: run 52286224718(`6dfdfda`) **success** — 649 passed, 빈 DB 에 V001~V061 재현 61·0·0, API 스모크 통과, pip-audit API 0건·워커 1건(pillow, 고친 판 없음, 경고). 20:50 이 지난 뒤 synth 실행 기록 0, 이벤트 3,923 그대로. 20:31~20:51 잡(alertpoll 10·loginwatch 4·threatlink 2·deadline_refresh 1) 모두 exit 0.

### 2026-12-28 KST — 2단계(2-7): 문서 정정 + 클라우드 준비

지시서 `reports/prompts/2-7_문서정정_클라우드준비.md`. **운영 DB·API·컨테이너는 바꾸지 않았다. 새 마이그레이션 없음.** 운영에는 접속하지 않았다(GRANT·POLICY 는 `sql/schema_dump.sql` 로 확인).

**1. 사실과 다른 설명 고침**

| 문서 | 고치기 전 | 고친 뒤 | 근거 |
|---|---|---|---|
| README 「권한 경계」 2 · DEMO 예상 질문 | `svc_api` 는 표를 직접 못 읽는다 / 읽을 권한이 없다 | 필요한 열만 SELECT(V046·V050·V054·V055), 그 표는 모두 RLS → 유효한 세션 토큰이 없으면 업무 데이터 0행. **예외: `departments`(이름·설명)는 RLS 없음.** INSERT·UPDATE·DELETE 권한 없음, 바꾸는 일은 DB 함수로만 | `schema_dump.sql`: `GRANT SELECT(열) … TO svc_api` 11개 표, `p_*_svc_api` 정책 10개, 쓰기 GRANT 0 |
| README 구조 그림 | `svc_api → 함수 → RLS → 표` 한 길, `svc_auth: 로그인 함수만`, `svc_dashboard: 뷰 읽기만`, 잡은 `함수 몇 개씩` | `svc_api` 읽기는 RLS 를 거쳐 표로, 쓰기는 함수로 두 길. `svc_auth: 로그인 함수 + 사용자 표 읽기`, `svc_dashboard: 읽기만(표·뷰 일부)`, 잡은 `필요한 표·함수만` + 일부 잡의 표 직접 읽기·추가 | `svc_auth` 는 `app_users` SELECT(정책 `USING true`) + 함수 17개. `svc_dashboard` 는 표 7개·뷰 5개 SELECT. 잡 role 9개에 표 권한(alertpoll 19 · nvd 24 · healthcheck 18 …), 함수만인 것은 maintenance·deadline·loginwatch·pgbackrest |
| README 「권한 경계」 3 | 잡 계정은 필요한 함수만 실행 | 필요한 표·열·함수에만 권한, 함수만인 계정도 있음 | 위와 같음 |
| README 설계 결정 표 | API DB 계정은 슈퍼유저·소유자·RLS 우회 아님 | + 읽기는 열 권한 + RLS, 쓰기는 함수로만 | 위와 같음 |
| README 설계 결정 · DEMO 0:50 | 합성은 할 일·현황에서 기본으로 뺌 | 많이 쌓이는 숫자에서만 빼고, 배정된 건·내가 종료할 확인 대기는 '합성' 표시로 보임 | 2-6A(`pages_work.todo`) |
| DEMO 1:10 | 그 부서 담당자이거나 활성 관리자·분석가 | 활성 사용자 중 그 부서 담당자이거나 관리자·분석가 | `fn_case_eligible`(모두 `is_active`) |
| DEMO Q 실제 사용 | 개발자가 역할별 계정으로 | 제가 역할별 시험 계정으로 | README 「만든 방법」(사용자 문안) |
| SECURITY_REVIEW · 2-6C 보고서 | 로그인 응답 시간 27·28 ms | 최종 실행 26·26 ms(고치기 전 27·28) | `probe_final` 18:15 결과 |
| SECURITY_REVIEW | 일회용 API 이미지는 운영과 같음 | 운영과 같은 Dockerfile·같은 코드에서 만든 이미지 | `pentest_env.sh`(`security-db/api:pentest`) |

- 그대로 둔 것(코드·기록과 맞음): 이벤트 3,911/실제 42/합성 3,869, RTO 2.2초, 헬스체크 8개 항목, 잡 16개, 시험 632, 직접 공격 시험 20가지, 8번 동시 종료 → 1건, 기한 7/30/90/180·1/3/7/14·EPSS 0.95, 5회 → 15분 잠금, 화면 문구 2개(`routes_cases.py`), 매니저 조회만(`fn_flow_rule` `read_only`), bandit 21·gitleaks 72커밋, C-5 취약점 2건, R-4 문장. README 첫머리 "대학 데이터베이스 강의 기말 프로젝트에서 시작" 은 저장소에 근거가 없어 물었고 **사용자가 사실이라고 답해 그대로 둠**.
- 구조 그림은 mermaid-cli 로 다시 그려 오류 없이 그려지는 것을 확인.

**2. 옛 V016 비밀번호 "확인 안 함" 정정**
- 1-2 C(2026-12-22) 표: 운영 컨테이너 클러스터에서 6개 role 모두 V016 옛 비밀번호 **거부**, 새 비밀번호 접속. 12-25 전환(1-5B)은 같은 클러스터 안에 `createdb` + `pg_restore` 로 DB 만 복원해 role 비밀번호는 12-22 값 그대로(roles 덤프는 `--no-role-passwords`). 그 뒤 pytest 는 운영과 분리된 db-test 에서만.
- `docs/SECURITY_REVIEW.md`·`reports/security_review_2-6C.md`·「현재 상태」를 "12-22 에 거부 확인, 그 뒤 pytest 는 운영과 분리, 2-6 에서는 다시 확인하지 않음"으로. 2-6 히스토리의 "확인 안 함" 줄은 규칙대로 고치지 않음(이 항목이 정정).
- 운영에 다시 로그인하거나 권한 판정을 우회하지 않았다.
- **사람용 DB 계정(`security_analyst`·`security_admin`·`security_manager`) 쓰는 곳 조사**(코드·설정만):
  - 지금 운영에서 이 계정으로 로그인하는 곳 **없음**: API 는 `svc_api`·`svc_auth`, 잡은 `svc_*`, 대시보드는 compose 가 `SOC_DASHBOARD_DB_USER=svc_dashboard`. `secrets/pgpass`·`pgpass_container`·`pgpass_api` 에 이 계정 줄 0개(사용자 이름 열만 셈).
  - 남은 곳: `scripts/soc_dashboard.py` 기본값과 `.env.example` 의 `SOC_DASHBOARD_DB_USER=security_manager`(compose 밖에서 직접 띄울 때), `RUN_ORDER.md` 의 옛 `streamlit run`(security_manager 접속) 안내·`TLS_SSL_GUIDE.md` psql 예시, `bootstrap_role_passwords.py`(이 계정 비밀번호 교체), 시험(`SET ROLE` 만 — 로그인 불필요).
  - 아직 LOGIN + 비밀번호가 있다. NOLOGIN 으로 바꿀지는 **3단계에서 사용자가 정함**(「현재 상태」 3단계 항목에 추가).

**3. 클라우드 준비**
- `CLAUDE.md`·`scripts/cloud_test.sh` 를 저장소 규칙과 대조해 고침(두 파일 모두 이번에 처음 커밋):
  - `cloud_test.sh`: `deploy/postgres/postgresql.conf` 를 그대로 붙여 `listen_addresses='*'`(컨테이너용)가 됐다 → `-c listen_addresses=localhost`(127.0.0.1 규칙). `migrate.py` 가 부르는 `psql` 을 서버와 같은 판으로 `PATH` 앞에 PG 16 bin 추가. 실행 권한 755(run_tests.sh 와 같게).
  - `CLAUDE.md`: 맥 5432(Homebrew 잠금)·5433(다른 프로젝트) 접속 금지와 접속법, 운영 적용은 끝까지 할 수 있을 때만, 새 잡은 재시작 직후 손으로 한 번, `run_tests.sh` 가 db-test 를 지우는 점 추가.
  - 맞는 것 확인: 건너뛰는 시험(브라우저 2파일은 `SKIP_BROWSER_TESTS=1` 을 지킴, Docker 가 필요한 것은 `test_catchup.py` 잠금 3개뿐), conftest 의 `cluster_name=security_db_test` 확인, 인증서 SAN(localhost·127.0.0.1), 설치 패키지가 시험 import 를 덮음, CI 이름 `migrate-check`.
- 맥에서 `bash scripts/cloud_test.sh` → 안내 한 줄, **종료 코드 2**, 아무것도 만들지 않음(고친 뒤 다시 확인).
- README 시험 항목과 `RUN_ORDER.md` 「테스트」에 두 시험 스크립트 차이 한 줄.
- **확인 안 함**: 클라우드 세션에서 실제로 끝까지 도는지(PG 16 + pgvector 0.8.0 설치, `runuser`·`/opt` 권한)는 맥에서 확인할 수 없다.

**지시서와 다르게 한 것**: 없음. 지시서 밖으로 README 「설계 결정」의 합성 문장·DEMO 문장 3개, 2-6C 보고서의 V016·응답 시간 줄도 같은 기준으로 고침.

**CI**: run 52274666912(`17b0f86`) 성공 — 632 passed, 빈 DB V001~V060 60·0·0, API 컨테이너 스모크 통과. 코드 변경이 없어 로컬 전체 시험은 돌리지 않음(지시서대로 CI 로 확인).

### 2026-12-28 KST — 2단계(2-6): 화면 수정(V058) · 대시보드 끄기·로그인 이상 알림(V059) · 보안 점검(V060) · README — **2단계 완료**

지시서 `reports/prompts/2-6_보안점검_마무리.md`(계획 `2-0_2단계_계획.md`). A·B·C·D 를 나눠 커밋. 중간에 노트북 종료로 한 번 멈췄다(사용자 지시로 "2-6C 진행 중" 로컬 커밋 `59f4fa4`, push 안 함) → 다시 켠 뒤 ZAP 부터 이어서 진행.

**A `aa7b967`** — 등급 정렬(긴급 → 낮음), 현황 막대 = 열림 ÷ 전체, 할 일 숫자와 링크 조건 맞춤, 배정·확인 대기 합성 건 항상 표시, 직원 이름으로 고르기(V058). db-test 606 passed → 운영 14:33.

**B `d7415ff`** — 대시보드 profile 로 평소 끔(8시간 뒤 스스로 멈춤), 로그인 이상 알림(V059, `svc_loginwatch`, 5분). db-test 618 passed → 운영 14:45.
- B 시험 버그로 실제 notify 가 2번 불림(14:38·14:41) — macOS 알림만, Discord 없음. 고침.

**C `59f4fa4` + `18f85ed`** — 보안 점검. 결과 `reports/security_review_2-6C.md`.
- 일회용 환경: db-test 안의 일회용 DB + 분리 네트워크의 일회용 API 컨테이너(`scripts/pentest_env.sh`, 운영 주소 거부). 운영 API·DB·다른 프로젝트·외부 주소는 스캔하지 않음.
- 직접 공격 시험 20가지(`scripts/pentest_probe.py`) — 고친 이미지로 최종 문제 0·막힘 19·참고 1(같은 세션 동시 사용).
- 고친 것 8건: C-1 로그 주입 · C-2 NUL 500 · C-3 느린 연결 64개로 전체 503(`app/serve.py` 받기 시한 + 처리 중 요청 상한) · C-4 로그인 대량 시도가 다른 사용자까지 막음(해시 경로 16개) · C-5 API 이미지 setuptools·wheel · C-6 정리용 role 로 인증 기록 전체 삭제(V060 하한) · C-7 옛 덤프 12개 다른 사용자 읽기(600·700, 바로 적용) · C-8 처리 중 세션이 끊기면 500(→ 404).
- 새던 role 가정: svc_api(토큰 없이 0건) · **svc_auth(아무 계정 세션 발급 가능, R-1 — 3단계 결정)** · svc_event_ingest(`[SIM]` 만) · svc_maintenance(전체 삭제 → V060 으로 막음) · svc_backup(전체 읽기).
- ZAP: 로그인 전 실패 0·경고 4. 로그인 후 네 번째 시도 17:50~18:10 끝남(URL 238, 실패 0, 경고 3 — 경로 거슬러 오르기 오탐·자산 IP 의도·HSTS 의도). 앞선 시도: 브라우저 규칙 멈춤 / 비밀번호 폼 5번 → 계정 잠김(설계대로) / 노트북 종료로 중단.
- Trivy·bandit·gitleaks(이력 72커밋·두 브랜치 비밀값 0), KISA 웹 21·OWASP Top 10 표, 설정 점검, 키 교체 6단계 db-test 시험.
- 전체 시험 **632 passed**(18:15) → 백업(pg_dump 18:16, 덤프 폴더 700 에서 정상 · pgbackrest diff) → 운영 덤프 복원 예행연습(뷰 8·app_users·auth_events·job_runs 지문 11개 같음) → **운영 V060 18:17**(60·0·0) → api 재빌드·재시작 18:18(`python -m app.serve`, setuptools 없음, 로그인 없이 /healthz 200·/login 200·보호 화면 303·CSS 200, 로그 오류 0) → purge 2개 exit 0 → healthcheck FAIL 0 → 바깥 감시 4개 OK → 최신 시점 드릴 RTO 2.2초·RPO≈27초.
- 실수: C 커밋에 D 문서가 같이 들어가 push 전에 `reset --soft` 로 나눠 다시 커밋.

**D `00ab70c`** — README 다시 쓰기(지시서 순서, Mermaid 구조 그림은 mermaid-cli 로 그려 확인), `docs/DEMO.md`(5분 시연), `docs/SECURITY_REVIEW.md`(고치지 않은 약점의 공격 방법은 뺌). AI 사용 문구는 사용자에게 물어 **사용자가 준 문장 그대로** README 끝 「만든 방법」에 넣음.

**지시서와 다르게 하거나 직접 정한 것**
| 항목 | 한 것 | 이유 |
|---|---|---|
| 마이그레이션 번호 | A 가 V058 을 써서 B 는 V059, C 는 V060 | 지시서는 B 를 V058 로 적음 |
| 이벤트 '최신순' | 등급은 시각이 같을 때만, 기한순은 `sort=due` | 최신순의 뜻을 바꾸지 않으려고 |
| 로그인 실패 수 | MFA_FAIL 포함 | 2단계 무차별 대입도 같은 위험 |
| ZAP 로그인 검사 범위 | `/password`·`/mfa*`·로그아웃·재확인·세션 끊기 제외 | 계정이 잠기고 세션이 끊겨 검사가 멈춤. 그 경로는 자동 시험·직접 시험으로 확인 |
| `svc_auth` R-1 | 고치지 않고 남김 | 로그인 구조를 바꾸는 일이라 3단계 결정 |
| HSTS | 켜지 않음 | localhost·개발용 CA. 켜면 브라우저가 오래 기억함 |

**공개 저장소 개인·내부 정보 점검(목록만, 이력은 고치지 않음)**: 커밋 작성자 이메일(69커밋 전부), `PROJECT_LOG` 의 git 사용자 줄, GitHub 아이디, 맥 홈 경로 `/Users/<이름>`(plist 8개·KISA 가져오기 로그 2개·`RUN_ORDER.md`·지시서 0-3), 다른 프로젝트 이름(`aegis-postgres` — compose·.env.example·api_admin·RUN_ORDER·LOG, FDS·course DB·`~/fds` — LOG·지시서), Anaconda 경로. 사설 IP 는 예시 자산(192.168.x)뿐.

**사용자 할 일**: `secrets/roles_*.txt` 5개(svc_loginwatch 포함)를 비밀번호 관리자로 옮긴 뒤 지우기. 옛 V016 role 비밀번호 비교는 "확인 안 함".

**CI**: push 뒤 첫 run 52265407909(`6a8e665`)는 응답 시간 시험 1개 실패(분석가 할 일 1.08초, 다시 돌려 1.12초, 기준 1초 — 나머지 631 통과). 사용자 결정으로 로컬 1초·CI 만 2초로 나눔(`467f0d4`, 운영 변경 없음) → **run 52269106473 성공**: 632 passed, 빈 DB V001~V060 60·0·0, API 컨테이너 스모크 통과, pip-audit API 0건·워커 1건(pillow 13.0.0, 고친 판 없음 — 경고).

### 2026-12-28 KST — 2단계(2-5): 종료 확인 회차 기준·잠금 순서(V056) + 웹 화면·관리 재확인(V057)

지시서 `reports/prompts/2-5_웹화면.md`(계획 `2-0_2단계_계획.md`). A 를 끝내 커밋(`787b0de`)한 뒤 B.
**결과: A — V056(db-test 575 passed → 백업 → 덤프 복원 예행연습 → 운영 13:14:33). B — V057 + 웹 화면(db-test 599 passed → 백업 → 예행연습 → 운영 13:51:47, `api` 재시작).
운영 관리자 계정·세션·2단계는 건드리지 않았고 운영에 로그인하지 않았다. 운영 이벤트·취약점으로 시험하지 않았다(스크린숏도 시험 DB).**

#### 사용자 결정 (2026-12-28, 지시서)
- HIGH·CRITICAL 의 "조치·제안한 사람"은 **마지막으로 열린 뒤(이번 회차)**만 — 이벤트·취약점 모두. 부서 담당자 조치 → 확인 절차도 같은 기준.
- 첫 화면은 할 일 목록(내 담당·내 확인 대기·급한 기한·간단한 숫자), 역할마다 다르게. JavaScript 없음(CSP 그대로).

#### A. 보완 — V056
- **회차 경계 = 이력 번호** `fn_case_cycle_floor`/`fn_vcase_cycle_floor` = 마지막 `REOPEN`(취약점은 `AUTO_REOPEN` 포함)의 `history_id`. 같은 시각 이력이 여러 개여도 순서가 정해진다(시험: 모든 이력 `occurred_at` 같게).
  `fn_case_is_actor`·`fn_case_dept_responded`(취약점 같음)가 경계 뒤만 본다. 이력 이전 조치(2-3 이전 `responses`)는 첫 회차로. 배정·돌려보내기·재발견 유지는 경계가 아니다.
- **교착 재현**(db-test, V056 전): 비활성화 ↔ 그 사용자의 조치 시작 / threatlink 식 2문장 UPDATE ↔ 같은 이벤트 맡기 / 만료 12건 ↔ 12번째 다시 열기 / KISA upsert ↔ 같은 취약점 맡기 — **4가지 모두 40P01**.
  등급 변경 ↔ 처리는 자산 2개로는 재현 안 됨: PL/pgSQL FOR 커서가 10행을 미리 읽어 10행 이하면 체인 잠금 전에 행 잠금이 끝난다(만료도 2건으로는 안 나고 12건에서 남). 11행 이상이면 같은 모양이라 같은 방법으로 막았다.
- **순서 통일 = 체인 잠금 → 대상 행 → 처리 건**: 처리 입구 20개(SQL 래퍼 `SELECT fn_audit_chain_lock_now(); SELECT fn_*_apply(…)`), `fn_vcase_expire_acceptances`·`fn_deadline_refresh`·`fn_admin_require` 맨 앞,
  감사 대상이 아니면서 처리 건으로 이어지는 4표(asset_vulnerabilities·vulnerabilities·nvd_cve_details·assets)에 문장 트리거. 재현 4가지 → 교착 0(B 결과 not_found·ok·state·ok).
- **오래 쥐는 경로 측정**(db-test, 이벤트 3,850): 기한 잡 6 ms, 200건 넣기 36 ms(맡기 대기 5 ms), **옛 threatlink(임베딩 20건 × 40 ms 를 트랜잭션 안에서) 937 ms — 맡기가 892 ms 기다림** → 계산을 먼저 하고 UPDATE 만 하게 바꿈(대기 10 ms). 전체 일괄 UPDATE 333 ms(일회성).
- 예행연습(운영 덤프 `…_131401.dump` 복원 → V056): 검증절 문장 트리거 11 · 입구 20/1/1/1 · svc_api·svc_kisa_import EXECUTE f · 체인 0, **뷰 8개 md5 전후 같음**. 운영도 같은 값, 다시 열린 적 있는 건 0/0(규칙 변화 없음).
- 운영 뒤: worker 이미지 다시 빌드 → scheduler 만 재시작 → synth·threatlink·alertpoll·deadline_refresh·healthcheck 바로 한 번씩(2-4 의 재시작 직후 FAIL 방지) — 모두 exit 0, 임베딩 대기 0.

#### B. 화면 — V057 + `api/app/pages_work.py`·`pages_admin.py`·`views.py`·템플릿 15개
- 메뉴 할 일 / 이벤트 / 취약점 / 현황 / 사용자 관리(ADMIN) / 내 정보. 로그인 뒤 첫 화면 `/todo`(전에는 `/me`). 구조·규칙은 `RUN_ORDER.md` 「웹 화면 (2-5B)」.
- 읽기는 JSON 과 같은 함수(`routes_data.events`·`routes_vulns.vuln_cases`·`stats` 등을 그대로 호출), 쓰기는 같은 DB 함수. JSON 목록에 `case_state=OPEN`·이벤트 `department` 필터 추가(화면이 씀).
- **V057**: 관리 재확인(`reauth_at`, `fn_auth_reauth_ok`, `fn_admin_consume_reauth` — 만들기·역할 변경·비밀번호·2단계 초기화), 자기 자신 거부(`self_action`), 화면용 `fn_case_blocked`·`fn_vcase_blocked`(못 하는 이유)·`fn_case_can`·`fn_vcase_can`(한 동작만, COST 1000)·`fn_admin_target_flags`. JSON `POST /api/v1/auth/reauth`.
- 스크린숏 22장(`screenshots/2-5_*`, 밝게·어둡게, 시험 데이터만 — 비밀번호·QR·복구 코드 화면 없음) 모두 열어 확인. 처음 찍은 것에서 고친 것: 확인 종류가 `CLOSE_PROPOSAL` 그대로 보임, 확인 대기 건에 '담당자만' 잡음, 열린 건수 두 개가 한 칸, 조치 상태 영어, 이력 메모 앞 빈 줄.

#### 지시서와 다르게 하거나 직접 정한 것 (이유)
| 무엇 | 이유 |
|---|---|
| 회차 경계는 시각이 아니라 `history_id` | 같은 시각(한 트랜잭션·시계 해상도) 이력도 순서가 정해져야 한다(지시서 "시각이 같아도 정확히") |
| 문장 잠금 트리거는 4표에만 새로 | 감사 대상 7표는 V047 부터 같은 트리거가 있다. 같은 이름의 트리거 함수(`fn_audit_chain_lock()`, RETURNS trigger)가 있어 호출용은 `fn_audit_chain_lock_now()` 로 |
| threatlink 를 '계산 먼저, UPDATE 나중'으로 | 지시서 "오래 쥐는 경로 측정" — 임베딩 계산 동안 체인 잠금을 쥐어 처리 동작이 1초 가까이 기다렸다 |
| 재확인 = 세션에 5분·1회 표시를 남기고 관리 함수가 소비 | 화면만 막으면 JSON 으로 우회된다(지시서 "JSON API 로 우회 불가"). 비밀번호를 DB 함수에 넘기지 않으려고 확인은 앱(argon2), 표시는 DB |
| 역할 변경만 재확인, 이름·부서·비활성화·잠금 해제는 아님 | 지시서가 적은 4가지(비밀번호·2단계 초기화·역할 변경·사용자 만들기)만. 비활성화는 확인 화면 |
| 자기 비활성화·자기 역할 변경·관리 경로의 자기 비밀번호/2단계 초기화를 DB 에서 거부 | 지시서 "자기 자신에게 위험한 동작은 막힌 이유를 설명". 자기 비밀번호는 `/me` 에서(현재 비밀번호 필요) |
| `[SIM]` 은 할 일뿐 아니라 이벤트 목록·현황도 기본으로 뺌 | "숫자도 같은 규칙" — 화면끼리 숫자가 어긋나지 않게. 거르기로 포함·합성만 |
| 시간 표시 KST 고정 +9 | API 이미지(slim)에 시간대 DB 가 없어도 되게. 한국은 서머타임 없음 |
| 새 시험 파일 이름 `test_api_web_*` | 뒤쪽 모듈(`test_service_roles` 등)이 서비스 role 비밀번호를 바꿔 API 스크래치 연결이 끊김 — API 시험들과 함께 앞에서 돈다 |
| V057 검증절에서 임시 관리자를 넣는 시험을 빼고 정적 확인으로 | 롤백되더라도 운영 사용자 표에 손대지 않으려고. 동작은 pytest 가 본다 |

#### 시험 — db-test 599 passed(568 + A 7 + B 24)
- A `test_cycle_lock_db.py` 7: 지난 회차 조치자가 다시 열린 뒤 종료 가능(HIGH·CRITICAL, 이력 시각 모두 같게), 이번 회차 조치자는 막힘·다시 열기만으로는 조치자 아님·돌려보내기/배정은 경계 아님, 부서 담당자 확인 규칙 회차별, 취약점 경계 3가지(재발견·만료·오탐 유지),
  재현 교착 4가지 사라짐, 8스레드 8초 섞어 돌리기(이벤트·취약점 동작, 활성/비활성, 기한 잡, 임베딩 UPDATE, 등급 변경) — 교착 0·기타 오류 0·성공 100+·체인 0·상태 불일치 0.
- B `test_api_web_pages.py` 20: 로그인 전 303·2단계 전 `/mfa`·역할별 메뉴/화면·관리 화면 403, 역할별 할 일, `[SIM]` 기본 숨김·숫자 합 일치, 필터 주소 유지·다음 쪽, 폼 흐름(매니저 버튼 없음·두 번 보내도 조치 1건·확인 화면 전 상태 그대로·다시 보내기 409·두 번 종료 없음),
  이번 회차 조치자 이유 표시, **버전 충돌 409 + 입력 글 보존 + 새 버전**, CSRF 없음/틀림/다른 Origin 403, 위험 수용 화면(분석가 막힘 이유·91일 거부·확인 화면·만료일 저장), **XSS 7화면**(설명·조치·사유·표시 이름·관측 내용),
  부서 담당자 주소 바꾸기(다른 부서 404·관리 403·다른 부서 숫자 없음·자기 부서 건수 일치), 현황 = JSON, **재확인**(없음·틀림 → 안 만듦·실패 횟수 +1, 맞음 → 만듦·표시 소비, 임시 비밀번호 응답·주소·로그 없음),
  **JSON 재확인 없이 4가지 403 `reauth_required`·1회만·6분 지난 것 거부·남의 세션 재확인 무효**, 재확인 5번 틀림 → 잠금·세션 종료, 자기 자신(화면 숨김·숨긴 필드 바꿔 보내도 409), 역할 변경·비활성화 확인·비밀번호 초기화·잠금 해제, 내 세션 끊기, 오류 화면, **응답 시간**.
- B `test_api_web_browser.py` 4(Chromium): 4역할이 이벤트 하나를 배정 → 조치(더블클릭 1건·새로 고침) → 완료 요청 → 종료(확인 화면), 취약점 위험 수용(날짜 입력), 사용자 만들기(틀린 재확인 → 비밀번호 칸 비움) → JSON 우회 403 → 첫 로그인 비밀번호 변경 → 2단계 등록 → 할 일,
  375px 넓이 5화면 가로 넘침 0·라벨 없는 입력 0·첫 Tab = 본문으로 건너뛰기·메뉴 Tab 이동, 부서 담당자 다른 부서 404·관리 403. **콘솔·CSP 오류 0**(의도한 400·403·404·409 의 'Failed to load resource' 줄만 제외), POST Origin 모두 우리 출처.
- **응답 시간**(이벤트 5,000 · 확인 대기 600, 중앙값): 처음 전체 실행에서 분석가 할 일 **3.3초** — 확인 대기마다 동작 10개를 다 판단(`fn_case_actions`)하고 개수·목록 두 번, 그리고 조건이 이벤트 표 쪽에 붙어 전체 이벤트에 불림.
  → 한 동작만 보는 `fn_case_can`(COST 1000, 처리 건 쪽에 붙임) + 한 번 조회로 개수·앞부분 → **390 ms**. 매니저 할 일 85 ms, 부서 담당자 43 ms, 목록 20~35 ms, 현황 20~45 ms.
- 기존 시험 수정: `test_auth_db.py`(관리 함수 앞 재확인, 자기 강등 대신 다른 관리자가 강등), `test_api.py`(역할 표·오류 시험에 재확인, 마지막 관리자 자기 비활성화는 이제 `self_action`), `test_api_browser.py`(첫 화면 `/todo`).

#### 운영 적용 (5434)
- A 13:13~13:16: pgBackRest diff exit 0, pg_dump `security_db_20261228_131401.dump`(31,360,726 B) → 예행연습 → `migrate.py up` 13:14:33 → 56·0·0 → worker 다시 빌드·scheduler 재시작 → 잡 5개 exit 0 → healthcheck FAIL 0 → 스키마 덤프 → 커밋 `787b0de`.
- B 13:50~13:55: pg_dump `security_db_20261228_135032.dump`(31,429,787 B), pgBackRest diff exit 0 → 예행연습(뷰 8개·사용자 표 md5 전후 같음, 검증절 기대값) → `migrate.py up` 13:51:47 → **57·0·0**,
  검증절 svc_auth t·svc_api f, 재확인 4함수, 화면용 함수 EXECUTE t ×5, 남은 재확인 표시 0, 체인 0 → api 이미지 다시 빌드·`api` 만 재시작(healthy) →
  로그인 없이 확인: `/healthz` 200·`/login` 200·`/todo`·`/events`·`/admin/users` → 303 `/login`·CSS 200·CSP 같음·API 로그 오류 0 → healthcheck FAIL 0(7 OK + jobs SKIP) → 바깥 감시 4개 OK → **최신 시점 드릴 exit 0, RTO 2.1초, RPO≈126초** → 스키마 덤프.
- 실수 하나: 백업 전에 `pgbackrest_diff` 를 scheduler 컨테이너에서 불러 exit 127 기록 1행(그 컨테이너엔 pgBackRest 없음). 바로 backup 컨테이너에서 다시 돌려 exit 0. 알림 없음.

#### CI
- run **52227679051**(`3e59741`) **성공**, 6분 59초(04:55:37Z~05:02:36Z) — pytest **599 passed**, 빈 DB 에 V001~V057 재현(57 · 0 · 0), API 컨테이너 스모크 통과,
  pip-audit API lock 0건 · 워커 lock 1건(pillow, 경고 — 그대로).

#### 남은 것
- 사용자가 직접: 시험용 분석가·부서 담당자 계정을 화면에서 만들고, 데모 이벤트 하나를 처음부터 종료까지 — 최종 보고에 순서.
- 대시보드(Streamlit) 공유 비밀번호와 앱 로그인 연결은 아직(2-6 이후).

### 2026-12-28 KST — 2단계(2-4): 취약점 처리 흐름 + 처리 기한 (V055)

지시서 `reports/prompts/2-4_취약점처리_기한.md`(계획 `2-0_2단계_계획.md`).
**결과: V055 + API + 기한 잡 2개. db-test 에서 pytest 568개(새 45개) 통과 → 운영 백업 → 운영 덤프 복원본 예행연습(위험 점수·대시보드 뷰 8개·표 해시 전후 같음) → 운영(5434) 적용 00:29:06~07 →
`api`·`scheduler`·`dashboard` 재시작. 운영 관리자 계정·세션·2단계는 건드리지 않았고 로그인하지 않았다. 운영 이벤트·취약점으로 시험하지 않았다.**

#### 사용자 결정
- (지시서) 상태 5개·확인 규칙은 이벤트와 같게, 단위는 자산×취약점. 수정 종료 뒤 다시 발견 → 자동으로 다시 열림. 기한 표(취약점 7/30/90/180일, 이벤트 1/3/7/14일), EPSS ≥ 0.95 한 등급 위. 위험 수용은 ADMIN 이 90일 안 날짜, 지나면 다시 열림.
- (이번 라운드에 물어봄) **기존 위험 수용 3건(CRITICAL 2·MEDIUM 1)은 만료일 기록이 없다 → 적용일 + 90일(2027-03-28)**, 이력 `LEGACY_EXPIRY_SET`.

#### 한 것
- **V055**(1,395줄, db-test 0.08초·예행연습 0.5초·운영 1초 안):
  - 정책 `deadline_policy`(종류×등급 → 기간)·`deadline_settings`(EPSS 기준 0.95, 위험 수용 최대 90일, 임박 24시간) — 감사 트리거, TRUNCATE 거부, 바꾸는 API 없음.
  - 공통 규칙 함수 `fn_flow_rule`: 2-3 `fn_case_rule` 본문을 그대로 옮기고 `fn_case_rule` 은 같은 서명의 껍데기로(필요한 값만 계산). 이벤트 허용 표가 그대로인지 시험으로 확인.
  - `vuln_cases`(키 asset_id·vuln_id): 상태·담당자·확인 종류·종료 사유·위험 수용 만료일·종료 때 관측값·`first_seen_on`·`cycle_opened_at`·`due_date`·근거 등급·EPSS 반영 여부·마지막 발견. 이력·조치는 덧붙이기만.
  - `asset_vulnerabilities.status` 는 처리 상태에서 계산(동기화 트리거), 다른 값으로 직접 바꾸면 55000. 새 점검 회차(`scan_run_id` 변경) 행은 상태를 건드리지 않고 재발견 규칙을 탄다.
  - 재발견: 수정 → 다시 열림 / 오탐 → 관측값 같으면 유지·바뀌면 다시 열림 / 위험 수용 → 유지 / 열린 상태 → 기한 그대로·마지막 발견만.
  - 기한: 취약점은 KST 날짜(그날 끝까지), 이벤트는 시각. 등급·EPSS(`nvd_cve_details`) 변경 → `min(지금, 바뀐 날 + 짧은 기간)`, 줄었을 때만 이력. 종료 이력에 `on_time`.
  - 이벤트: `event_cases` 에 `has_deadline`·`cycle_opened_at`·`due_at` 등. 새 실제 이벤트(OPEN 으로 들어온 것)만 기한, `[SIM]`·V055 이전·흐름 밖은 없음. 다시 열면 새 회차.
  - 잡 함수: `fn_deadline_refresh()`(만료 + 줄이기 재확인), `fn_deadline_digest_claim(limit)`·`fn_deadline_digest_mark(id, channels)` — role `svc_deadline`(이 3개만).
  - 기존 데이터: 열린 33건 → 신규(적용일부터, 기한 2027-01-04~06-26), 수정 5건·위험 수용 3건 → 종료 `legacy`.
- **API**(`api/app/routes_vulns.py`): 취약점 동작 10개 + 배정 후보, 상세(`case.deadline`·`scan.not_in_later_scan_since`·이력·조치·`allowed_actions`), 목록 `/vulnerability-cases`(상태·담당·확인 대기·기한·등급·출처·자산·부서),
  집계 `/stats/cases`(이벤트·취약점 각각 상태별·부서별·초과·임박·준수율, 볼 수 있는 범위만). 이벤트 목록·상세에 기한 필드와 `deadline` 필터. `routes_cases.py` 의 404 문구를 호출별로.
- **가져오기**: `import_kisa_results.py` 가 이제 상태를 바꾸지 않는다(관측값·회차·날짜만) — 재발견 판단은 DB.
- **잡**: `scripts/deadline_job.py`(refresh / digest), crontab 매시 35분·09:00, `run_job.sh`·`healthcheck.py` `JOB_PERIODS`·`catchup.sh` `TARGETS`(digest 는 외부 접속 확인 뒤)·`bootstrap_role_passwords.py`.
- 문서: `RUN_ORDER.md` 「취약점 처리 흐름 + 처리 기한 (2-4)」(흐름 차이·재발견 표·기한 표·규칙·조회·잡·끄는 법·role 비밀번호), 잡·role 표에 행 추가. `sql/schema_dump.sql` 갱신.

#### 지시서와 다르게 하거나 직접 정한 것 (이유)
| 무엇 | 이유 |
|---|---|
| 오탐 종료는 `asset_vulnerabilities.status = 'FALSE_POSITIVE'`(새 값) | 지시서 "고치지 않은 것을 PATCHED 로 두지 않는다". 위험 점수·대시보드는 OPEN 만 세므로 숫자는 같다(예행연습 확인) |
| 기한 근거 등급은 우리 `vulnerabilities.severity` | NVD 등급은 없는 항목(SCAN·MANUAL)이 있고, 화면·위험 점수도 이 값을 쓴다 |
| 위험 수용 만료일은 **종료(또는 바로 종료) 때 ADMIN 이 함께** 정함, 내일 ~ 오늘+90일(KST) | 제안자는 ANALYST 일 수 있어 날짜 결정은 승인하는 ADMIN 몫. 오늘 날짜는 당일 만료라 거부 |
| 만료로 다시 열린 건의 새 회차 = 만료 시각(다음 날 00:00 KST) | 잡이 늦게 돌아도 기한이 밀리지 않게(지시서 "늦게 돌아도 맞게") |
| 요약 키는 KST 날짜 `digest:YYYY-MM-DD`, 어느 채널로도 못 보냈으면 다음 실행 때 다시 보냄(exit 1) | 하루 1건이면서 Discord 장애로 하루를 통째로 잃지 않게. 해당 없으면 `alert_log` 에도 안 남김 |
| `asset_vulnerabilities.detected_date` 는 가져오기 때마다 그날(사실상 마지막 발견일) | 원래 동작 그대로 둠. 처음 발견일은 `vuln_cases.first_seen_on` 으로 따로 |
| 이벤트 기한은 들어온 시각(`now()`)부터, 처음부터 OPEN 이 아닌 이벤트는 기한 없음 | 이벤트 `detected_at` 은 수집기가 넣는 값이라 과거일 수 있다. 흐름 밖에서 들어온 건(스크립트 입력)은 처리 대상이 아님 |
| `deadline_digest` 를 catchup 의 외부 접속 잡으로(discord.com 확인) | 네트워크 없을 때 실패 횟수를 쓰지 않게 — 다른 외부 잡과 같은 방식 |
| 자산×취약점의 `asset_id` 변경은 다루지 않음 | 바꾸는 경로가 없다. 「알려진 한계」에 적음 |

#### 시험 — db-test 568 passed(기존 523 + 45)
- `test_vuln_cases_db.py` 36: 4역할 × 10동작 × 5상태 표(이벤트와 같은 기대 함수) + 상태 값 일치, 이벤트 규칙 회귀(공통 함수), 다른 부서·세션 없음 404, HIGH·CRITICAL 다른 사람 종료, 부서 담당자 조치 → 확인 절차, 위험 수용 ADMIN 만·날짜 없음·오늘·과거·91일·수정에 날짜 거부, 중복 사유 없음,
  오탐 → FALSE_POSITIVE·위험 점수에서 빠짐, 버전 충돌·재전송·직접 쓰기 거부(svc_api·security_admin 의 어긋난 상태), 자동 해제 2가지, 표시 이름 범위,
  재발견 4가지 + 같은 회차 재입력 무변화 + 옛 가져오기 모양, 나중 점검에 없음(닫지 않음), 등급별 기한 4, EPSS 0.9499/0.95 × 4등급, 줄이기만·EPSS 오르내림 이력 1번·min 규칙, KST 자정 경계(세션 UTC), 다시 열기 회차·배정은 기한 그대로·on_time 참/거짓,
  적용 전 항목은 적용일부터(초과 0)·기존 위험 수용 +90일, 이벤트 기한(SIM·흐름 밖·옛 이벤트 없음, 등급 변경 줄이기만, 종료 on_time, 다시 열기), 만료(23:59:59 아직·다음 날·5일 늦게 같은 회차·두 번 0), 요약(없음·하루 1건·급한 순·IP 없음·못 보냄 재시도), svc_deadline 권한·거부 6, 정책 변경 감사·svc_api 거부, 감사 체인·실제 사용자, 상태 불일치·누락 0.
- `test_api_vulns.py` 9: 전체 흐름(부서 담당자·재전송), 오류 코드·위험 수용 날짜 문구, 목록 필터·이벤트 기한 필드, **집계: 다른 부서 초과 1건 → 관리자 +1·부서 담당자 그대로·부서 목록에 자기 부서만**, 동시 claim 200 1·409 2, 저장 글자 원문 JSON·문서 경로, 잡 스크립트(가짜 notify — 실제 Discord 안 보냄): 없음·하루 1건·IP 없음·못 보냄 재시도·refresh 두 번.
- 기존 시험 수정: `test_catchup.py` 기대 잡 목록에 `deadline_digest`(외부 접속 확인 4개).

#### 운영 적용 (5434) — 12-28 00:27~00:41
1. 백업: pgBackRest diff `20261227-043132F_20261228-002756D` exit 0, pg_dump `security_db_20261228_002757.dump`(31,159,887 B) exit 0.
2. 예행연습: db-test 에 V001~V054 로 role 시드 → 그 덤프 복원(54·1·0) → V055 0.5초, 검증절 운영과 같은 값. **뷰 8개(`vw_asset_risk_score`·`vw_priority_vulnerabilities` 등 대시보드가 읽는 것 전부) md5 전후 같음**, `mv_asset_risk_score`·`asset_vulnerabilities`·`security_events`·`responses`·`event_cases`·세션·2단계·인증 기록 해시 같음, 사용자 표는 운영(적용 전)과 같음. 체인 0. 초과 0·24시간 안 0, 첫 요약 `nothing`. db-test 정리.
3. 운영 `migrate.py up` 00:29:06~07 → 55 · 0 · 0. 검증절: 불일치 0·누락 0, 분포 신규 33 / 수정 legacy 5 / 위험 수용 legacy 3(2027-03-28), 이벤트 기한 0/3,881, EXECUTE svc_api t f · svc_deadline f t · svc_dashboard f f, svc_api 직접 쓰기 전부 f, 체인 0.
4. `svc_deadline` 비밀번호: `secrets/pgpass`(localhost:5434 줄)·`secrets/roles_container_db_svc_deadline_20261228.txt`(600)에만, 화면 출력 없음. `secrets/pgpass_container` 에 db:5432 그 한 줄만 덧붙임(다른 줄 그대로). 로그인·`fn_deadline_refresh()` 확인.
5. 이미지 다시 빌드(api, worker) → `api`·`scheduler`·`dashboard` 만 재시작(00:29:50 무렵), 모두 healthy.
6. 확인: `deadline_refresh` {expired 0, shortened 0} · `deadline_digest` **nothing — 보내지 않음**(오래된 데이터로 알림 쏟아지지 않음), healthcheck 00:30:10·00:30:18 **8개 OK**(jobs 19개), 바깥 감시 00:30:28 4개 OK, synth·threatlink·alertpoll exit 0,
   **최신 시점 드릴**(pg_switch_wal 뒤 00:30:43) OK — 마이그레이션 55개, 체인 0, RTO 2.0초, RPO≈26초. API healthz 200 · 대시보드 200 · API 로그 오류 0 · 상태 불일치 0 · 체인 0 · 사용자 표 변경 없음 · 처리 이력 0행(운영 데이터로 시험하지 않음).

#### 생긴 일 — 재시작 직후 healthcheck FAIL·복구 알림 1쌍
- scheduler 가 00:30:00 에 다시 올라오자 정기 healthcheck 가 **새 잡 두 개의 첫 실행 기록이 생기기 전에** 돌아 `jobs: deadline_refresh·deadline_digest 실행 기록 없음` FAIL → Discord 알림 1건, 00:30:10 다음 실행에서 복구 알림 1건(`alert_log` HEALTH 2행).
  같은 00:30:00 에 catchup 이 `deadline_digest` 를 "어제 09:00 밀린 실행"으로 한 번 돌렸다(새 잡은 기록이 없어 밀린 것으로 본다 — 결과 nothing, 보낸 것 없음).
- 데이터·서비스 영향 없음. 다음부터는 새 잡을 넣고 재시작하면 healthcheck 전에 손으로 한 번 돌린다 — `RUN_ORDER.md` 2-4 절에 적음.

#### CI
- run **52130894457**(`cdc6912`) **성공**, 7분 2초(15:33:30Z~15:40:32Z) — pytest **568 passed**, 빈 DB 에 V001~V055 재현(55 · 0 · 0), API 컨테이너 스모크 통과,
  pip-audit API lock 0건 · 워커 lock 1건(pillow, 경고 — 그대로).

#### 남은 것
- 화면(2-5): 취약점·이벤트 처리 버튼(`allowed_actions`), 기한·초과 표시, 위험 수용 날짜 입력, 집계. 조치·사유 글자는 반드시 이스케이프.
- 기한 연장 기능 없음(지시서). 정책 변경은 postgres 로 `deadline_policy` UPDATE(감사 남음).
- 첫 실제 요약은 초과·임박 건이 생겨야 나간다(지금 가장 이른 기한 2027-01-04, 그날 끝 01-05 00:00 → 24시간 안에 드는 01-04 09:00 요약부터).

### 2026-12-27 KST — 2단계(2-3): 이벤트 배정·조치·확인·종료 흐름 (V054)
지시: `reports/prompts/2-3_이벤트처리.md`(사용자 결정 2026-12-26). 범위는 DB·JSON API 만(화면 2-5, 취약점·기한 2-4).
중간에 사용량 한도로 한 번 끊겼고, 남아 있던 파일을 그대로 이어서 완성했다(V054 는 그때 운영 미적용이라 고쳐 씀).

#### 만든 것
- **V054 `event_case_flow`**: `event_cases`(이벤트당 1행: 상태·담당자·확인 종류·제안 사유·종료 사유·중복 원본·버전·legacy) + `event_case_history`(덧붙이기만).
  - `security_events.status` 3값은 그대로. 신규=OPEN, 배정됨·조치 중·확인 대기=IN_PROGRESS, 종료=RESOLVED 를 트리거가 맞추고, 다르게 바꾸려는 UPDATE 는 거부(같은 값 UPDATE 는 됨 — 기존 시험·잡 영향 없음). 새 이벤트(합성 포함)는 트리거가 처리 건을 만든다.
  - 동작 10개 = SECURITY DEFINER 함수 `fn_case_assign/claim/start/respond/request_review/propose_close/close/close_now/send_back/reopen`(svc_api 만 EXECUTE). 모두 내부 `fn_case_apply` 한 곳을 지나며 세션 사용자·역할·볼 수 있는지·담당 여부·상태·버전을 확인. 규칙 판단은 `fn_case_rule` 하나 — `fn_case_actions`(지금 할 수 있는 동작)도 같은 함수를 써서 화면과 실제가 어긋나지 않는다.
  - 오류: 볼 수 없음 P0002 · 권한 42501 · 상태 55000 · 입력 22023 · 충돌 `EV409`(메시지는 코드 문자열, API 가 문구로 바꿈).
  - `responses`: `app_user_id`·`client_request_id` 추가, `staff_id` NULL 허용 + "둘 중 하나는 있어야" CHECK, 앱 조치 2000자, (이벤트, 요청 번호) 유일. 가짜 직원 행은 만들지 않았다.
  - 담당자 자격이 사라지면(비활성화·역할·부서 변경, 자산 부서 변경, 이벤트 자산 변경) 배정됨·조치 중 → 신규 + 이력 `AUTO_UNASSIGN`(사유 코드, 행위자 없음).
  - 감사: `event_cases` UPDATE·DELETE 를 감사 체인에(`fn_audit_row_change` 에 행 번호 한 줄 추가, 나머지 V047 그대로). 상태 동기화로 바뀐 `security_events` 도 같은 실제 사용자로 남는다.
  - RLS: svc_api 는 볼 수 있는 이벤트의 처리 건·이력만. 이력의 `actor_role` 은 svc_api 에 주지 않음. `fn_case_user_names` 는 DEPT_USER 에게 자기 부서 건에 나오는 사람의 **표시 이름만**.
- **API** `api/app/routes_cases.py`: `POST /api/v1/events/{id}/{assign,claim,start,responses,request-review,propose-close,close,close-now,send-back,reopen}`, `GET /events/{id}/assignees`. `/events` 에 `case_state`·`assignee=me|none|<id>`·`pending_review` 필터와 처리 상태·담당자, `/events/{id}` 에 `case`·`history`·`responses`(앱 사용자 이름)·`allowed_actions`. 404/403/409 invalid_state/409 version_conflict/400 구분. `/docs` 는 자동 반영.
- **C**: `scripts/db_target_guard.py` — `healthcheck.py`·`docker_watch.py` 가 PGHOST·PGPORT 둘 다 없거나 붙은 DB 가 `default_transaction_read_only=on` 이면 점검·알림 전에 거부(exit 2). 접속 실패는 거부가 아니라 진짜 장애로 FAIL. `api_admin.py create-admin`: 대소문자만 다른 아이디가 있으면 "대소문자만 다른 'x' 와 겹칩니다" 안내(사이에 생긴 UniqueViolation 도 문구로).
- 문서: `RUN_ORDER.md` 「이벤트 처리 흐름 (2-3)」(상태 흐름·권한 표·오류·이전 데이터) + 맨 앞 접속 안내에 거부 규칙. `sql/schema_dump.sql` 갱신.

#### 정한 것 · 지시서와 다르게 한 것 · 이유
- **이전 데이터**: OPEN→신규, IN_PROGRESS→조치 중, RESOLVED→종료로 옮기고 `legacy=true`. 담당자·종료 사유는 비워 둠(지어내지 않음 — CHECK 가 legacy 일 때만 비어 있는 것을 허용). 흐름 동작을 한 번 하면 false. 조치 중 legacy 건은 담당자가 없어 "스스로 맡기"(신규 전용)는 안 되고 배정으로 이어 간다.
- **HIGH·CRITICAL "조치했거나 제안한 사람"** = 그 건에서 지금까지 조치 등록·완료 요청·종료 제안을 한 적이 있는 사람 전부(이번 회차만이 아님). 재배정·돌려보내기·다시 열기로 기록을 씻어 내는 길을 막기 위해서.
- **"DEPT_USER 가 조치한 건"** = 조치 등록 당시 역할이 DEPT_USER 인 이력이 한 번이라도 있으면. 이후 분석가가 담당을 가져가도 바로 종료 불가.
- **완료 요청 조건** "조치 1건 이상" = 이번 조치 시작 뒤 본인이 등록한 조치 1건 이상(돌려받은 뒤 옛 조치로 다시 요청하지 못하게).
- **확인 대기 중 담당자 자격 상실**: 확인 대기는 그대로 두고(이미 일을 넘긴 상태), 돌려보낼 때 신규로. 지시의 "진행 중 건"을 배정됨·조치 중으로 읽었다.
- **흐름으로 등록한 조치**는 `responses.status='COMPLETED'`(등록 = 한 일). 재전송은 같은 사용자·같은 요청 번호면 버전 검사 전에 처음 결과를 돌려준다(`replayed: true`). 다른 사람이 같은 번호를 쓰면 400.
- **DEPT_USER 가 보는 이름**: 담당자만이 아니라 자기 부서 건의 이력·조치에 나오는 사람의 표시 이름까지(이력 화면에 "누가"가 필요). 아이디·역할·부서는 여전히 안 보인다.
- **중복 순환**: 확정된 종료뿐 아니라 제안 중인 원본까지 따라가 검사, 종료 때 한 번 더 검사.
- **pillow**: 고친 판이 없다(PyPI 최신 13.0.0, pip-audit fix_versions 없음). 지시대로 기록하고 넘어감 — 워커 pip-audit 은 계속 경고, 올리지 않았으니 대시보드 화면 확인은 하지 않았다.

#### 시험에서 찾아 고친 것
- **교착(deadlock)**: 처음엔 이벤트 행을 공유 잠금(FOR SHARE)한 뒤 처리 건을 잠갔는데, 상태 동기화가 이벤트 행을 고치면서 동시에 두 요청이 서로 기다렸다(동시 `claim` 3개 → 503 두 개, 40P01). 이벤트 행을 `FOR NO KEY UPDATE` 로 먼저 잡고 처리 건을 잡는 순서로 통일(자격 상실 처리도 같은 순서). 이후 5번 반복해 매번 1개 성공·나머지 409.
- 시험 쪽 실수 3건(합성 조치 문구의 `[SIM]` 접두어, 페이지 크기 상한 100, 날짜 형식) — 코드 문제 아님.

#### 시험 — db-test 523 passed(기존 474 + 49)
- `test_event_cases_db.py` 35: 역할 4 × 동작 10 × 상태 5(담당자 본인/남) 허용 표 — 표 밖은 전부 42501/55000, 허용되면 목표 상태·두 상태 값 일치. `fn_case_actions` 가 표와 같음. HIGH·CRITICAL 본인 종료 거부·재배정 우회·다시 열기 뒤에도 기록 유지, 종료 순간 등급, svc_api 직접 쓰기 5종 거부, 위험 수용 ADMIN 만, 부서 담당자 조치 → 확인 절차, 남의 건·다른 부서(404), 옛 버전 충돌, 재전송 1건, 입력 길이·사유, 중복 자기·없음·순환, 자격 상실 5가지, 상태 값을 어떤 순서로 바꿔도 불일치 0·처리 건 누락 0, 합성 생성기 role 로 OPEN·IN_PROGRESS·RESOLVED 넣기, 기존 잡 role, 가짜 직원 없음, 이력 덧붙이기만, 감사 체인 0행·실제 사용자, 표시 이름만.
- `test_api_cases.py` 9: 전체 흐름(재전송 포함), 오류 종류별 상태 코드·문구, CSRF·로그인, 목록 필터, 배정 후보, **동시 claim 3개 → 200 1개·409 2개·이력 1줄**, 저장된 `<script>`·`onerror` 글자가 원문 그대로 JSON(+nosniff·CSP)으로만 나감(2-5 화면용 이벤트), `/openapi.json`·`/docs` 에 새 경로, `api_admin.py` 대소문자 겹침.
- `test_db_target_guard.py` 5: 설정 없음 → 두 스크립트 모두 점검·알림·상태 파일 없이 2, 읽기 전용 DB 거부, 접속 실패는 거부 아님, 정상 DB 통과.
- 기존 시험(브라우저 2개 포함) 전부 통과.

#### 운영 적용 (5434) — 12-27 23:41~23:45
1. 백업: pgBackRest diff exit 0, pg_dump `security_db_20261227_234150.dump`(30,999,860 B).
2. 예행연습: 그 덤프를 db-test 에 복원 → V054 0.074초, 불일치 0·누락 0, 분포 신규 2,699 / 조치 중 579(legacy) / 종료 594(legacy), EXECUTE·직접 쓰기 기대값, 해시체인 0, 사용자 1·인증 기록 그대로. db-test 정리.
3. 운영 `migrate.py up` → 적용 54 · 미적용 0 · drift 0, 검증절 같은 값, 해시체인 0, 사용자 1(관리자 계정·세션·2단계는 건드리지 않음, 로그인하지 않음).
4. 이미지 다시 빌드(api, worker) → `api`·`scheduler`·`dashboard` 만 재시작, 모두 healthy.
5. 확인: 헬스체크 8개 OK · 바깥 감시(launchd 와 같은 설정) 4개 OK · 설정 없이 실행 → 거부 exit 2 · 5432(잠긴 옛 DB) → 거부 exit 2 · synth(OPEN 1건 생성 → 처리 건 자동 생성)·threatlink·alertpoll exit 0 · pitr_drill OK(RPO≈193초, RTO 2.0초) · 대시보드 200 · API healthz 200 · 상태 불일치 0 · 처리 건 누락 0 · 처리 이력 0행(운영 이벤트로 시험하지 않음).

#### CI
- run **52124828818**(`c161d97`) **성공**, 6분 53초(14:44:47Z~14:51:40Z) — pytest **523 passed**, API 컨테이너 스모크 통과,
  pip-audit API lock 0건 · 워커 lock 1건(pillow, 경고 — 고친 판 없음), 빈 DB 에 V001~V054 재현.

#### 남은 것
- 화면(2-5): `allowed_actions` 로 버튼을 그리고, 조치·사유 글자는 반드시 이스케이프(`test_stored_text_is_not_executed` 의 이벤트로 확인).
- 등급 변경 기능은 이번에 없음 — 생길 때 "종료 순간 등급" 규칙과 함께 시험해야 한다.
- pillow 고친 판이 나오면 올리고 워커 pip-audit 을 실패 처리로.

### 2026-12-26 KST — 2단계(2-2 수정): 브라우저 폼 403(Referrer-Policy) + 실제 브라우저 시험

지시서 `reports/prompts/2-2_수정_로그인403.md`. 사용자가 운영 `https://localhost:8443/login` 에서 맞는 아이디·비밀번호로 로그인했는데 403.
**결과: Referrer-Policy 를 `same-origin` 으로 고치고, Playwright Chromium 시험 2개를 추가. db-test 에서 474 passed + 컨테이너 스모크 통과 → API 이미지 다시 빌드 → 운영 `api` 만 다시 띄움(13:57, healthy).
DB 변경 없음. 운영 계정·세션·2단계는 건드리지 않았고, 운영에서 로그인하지 않았다.**

#### 원인
- 응답 헤더(`api/app/main.py`)와 `base.html` 의 meta 가 `Referrer-Policy: no-referrer`. 이 정책이면 Chromium 은 **같은 사이트 폼 POST 에도 `Origin: null`** 을 보낸다.
  `deps._check()` 는 Origin 이 있으면 `https://localhost:8443` 과 정확히 같아야 해서 `bad_origin` 403. 로그인·2단계 등록·비밀번호 변경·로그아웃 **모든 HTML 폼**이 해당(JSON API 는 영향 없음).
- 재현: 새 브라우저 시험을 옛 정책으로 돌림 → `로그인 폼 POST → 403, 브라우저가 보낸 Origin='null'`. 고친 뒤 같은 시험 통과.

#### 놓친 이유
- 2-2B 시험은 모두 httpx(TestClient)·curl 이었다. 이들은 브라우저가 스스로 붙이는 `Origin`·`Sec-Fetch-*`·`Referer` 를 만들지 않아, 시험에서는 Origin 이 없어 토큰 검사만 거쳤다.
  화면 시험(`test_html_login_mfa_pages`)도 같은 이유로 통과. 보안 헤더를 고르면서 헤더와 CSRF 검사가 브라우저 안에서 어떻게 만나는지 확인하지 않았다.

#### 수정
| 무엇 | 내용 |
|---|---|
| `api/app/main.py`, `templates/base.html` | `Referrer-Policy` 헤더·meta 를 `same-origin` — 다른 사이트로는 여전히 아무 주소도 보내지 않는다 |
| `api/app/deps.py` | 검사 강도는 그대로(`Origin: null` 허용하지 않음, `Sec-Fetch-Site: cross-site` 거부, 토큰 필수). 거부할 때 로그에 `거부 bad_origin|csrf 메서드 경로` 만(토큰·Origin 값 없음) |
| `tests/test_api_browser.py` (새) | 같은 앱을 uvicorn TLS 로 테스트 프로세스 안에 띄우고(127.0.0.1 빈 포트, 일회용 자체 서명 인증서 — Chromium 은 `ignore_https_errors`), db-test 일회용 사용자로 진행. **Chromium 이 없으면 건너뛰지 않고 실패**(끄기 `SKIP_BROWSER_TESTS=1`) |
| `scripts/ci_api_smoke.sh` | 실제 컨테이너 응답의 `referrer-policy: same-origin` 확인 추가 |
| CI | `python -m playwright install --with-deps chromium` 단계 추가(시간은 아래 CI) |
| 로컬 | 맥의 Playwright Chromium 이 lock 의 playwright 1.66.1 과 맞지 않아 시험이 뜨지 못했다 → `python -m playwright install chromium`(headless shell v1260, 103 MiB) |

#### 브라우저 시험 (2개)
| 시험 | 확인한 것 | 결과 |
|---|---|---|
| `test_browser_full_form_flow` | 로그인 → 2단계 등록 시작 → QR(SVG) → 코드 → 복구 코드 10개 → 계속 → 내 정보 → 비밀번호 변경(새 세션 토큰) → 로그아웃(쿠키 삭제) → 새 비밀번호로 로그인 → 2단계 확인 → 내 정보. **폼 POST 7개 모두 Origin = 우리 출처**, 4xx/5xx 0, 콘솔 오류·경고(CSP 위반 포함)·페이지 예외 0, `__Host-sid` Secure·HttpOnly·SameSite=Strict·Path=/·호스트 전용·8시간 이내, 응답 `referrer-policy: same-origin`, 거부 로그 0 | 통과 |
| `test_browser_null_and_cross_origin_still_403` | 쿠키·CSRF 값은 맞고 `Origin: null` 만 → 403 / `Origin: https://evil.example` → 403 / **다른 사이트 페이지의 실제 폼 제출**(브라우저가 Origin·Sec-Fetch-Site 를 붙임) → 403 / Origin 맞고 토큰 틀림 → 403. 로그 `거부 bad_origin` 3·`거부 csrf` 1, 토큰·비밀번호 값 없음, LOGIN_OK 0 | 통과 |
- 브라우저 시험에서 다른 문제는 나오지 않았다(우리 서버 응답 4xx/5xx 0, 콘솔·CSP 오류 0, 쿠키 속성 정상).
- 전체 pytest 474 passed(29.6초, 이전 472 개 28.8~30.4초 — 브라우저 2개가 로컬 약 5초).

#### 운영 적용
- `docker compose build api` → `docker compose up -d --no-deps api`(13:57:33) → healthy. 다른 컨테이너·DB 그대로.
- `https://localhost:8443/login` 200, 헤더 `referrer-policy: same-origin`, meta `same-origin` 확인. 운영에서 로그인·계정 조회는 하지 않음.

#### CI
- `4f08a0a` run 51899865035 **성공**(6분 19초) — 적용됨 53 · 미적용 0 · drift 0, API 컨테이너 스모크 통과(`referrer-policy: same-origin` 포함), pytest **474 passed**(브라우저 시험 2개 PASSED, 건너뜀 0).
- 늘어난 시간: Chromium 설치 단계 **16초**, pytest 단계 31초 → 35초(+4초). 전체 6분 7초(직전 run 51897042823) → 6분 19초(+12초) — 크게 늘지 않음.

### 2026-12-26 KST — 2단계(2-2B): API 서버 컨테이너 + 로그인·2단계 인증·사용자 관리 (V053)

지시서 `reports/prompts/2-2_API서버_로그인.md` B·C·D. 시작 전 디스크 여유 89 GB(40 GB 이상 확인).
**결과: db-test 에서 pytest 472개(새 API 시험 39개) + API 컨테이너 스모크 통과 → 백업 → 운영 덤프 복원본 예행연습 → V053 운영 적용(13:16:29) → `api` 기동(13:16:57, healthy).
적용 53 · 미적용 0 · drift 0, 해시체인 0. 운영 DB 앱 사용자·세션·인증 기록 0건(시험 계정 없음).**

#### 만든 것
| 무엇 | 파일 |
|---|---|
| API 서버(FastAPI + uvicorn TLS) | `api/app/` — `main.py`(미들웨어: Host → 크기 → 보안 헤더·요청 로그·예외), `db.py`(svc_auth·svc_api 풀 2개), `services.py`(로그인·2단계·비밀번호), `routes_auth.py`·`routes_admin.py`·`routes_data.py`(JSON), `pages.py`+`templates/`(화면: 로그인·2단계 등록 QR·확인·복구 코드·비밀번호 변경·내 정보·문서), `passwords.py`, `security.py`(토큰·CSRF·TOTP·AES-GCM), `healthcheck.py` |
| 이미지 | `deploy/api/Dockerfile`(python 3.11-slim 같은 digest, `--require-hashes` + `pip check`, uid 10001, 64 MB), `api/requirements.in`/`.lock`(해시 604개, 워커 lock 과 겹치는 패키지는 같은 버전) |
| compose `api` | 127.0.0.1:8443, `user 10001`, `read_only` + tmpfs `/tmp`, `cap_drop: ALL`, `no-new-privileges`, secrets 6개(pgpass_api·api_mfa_key·api_hmac_key·api_tls_crt·api_tls_key·db_ca_crt) |
| V053 `fn_api_vulnerabilities()` | svc_api 에 `vulnerabilities` 권한이 없어 SECURITY DEFINER 함수로: ADMIN·ANALYST·MANAGER 전체, DEPT_USER 는 자기 부서 자산에 걸린 것만, 세션 없으면 0행. svc_api 만 EXECUTE |
| 첫 관리자·복구 | `scripts/api_admin.py` — `create-admin` / `recover --password --reset-mfa --unlock --activate` / `status`. getpass 두 번, 인자·환경변수 없음, 5432·5433 거부, `auth_events`(via) 기록, recover 는 세션 전부 끊음 |
| 비밀 파일 준비 | `scripts/gen_api_keys.sh`(키 2개 + 개발용 CA 로 서버 인증서, 값 출력 없음, 키는 덮어쓰지 않음. 처음 이름 `gen_api_secrets.sh` 는 `.gitignore` 의 `**/*secret*` 에 걸려 바꿈 — 규칙은 그대로). svc_api·svc_auth 비밀번호는 `bootstrap_role_passwords.py --pgpass-file secrets/pgpass_api` |
| 스케줄러 | 잡 `purge_auth_events`(03:20, svc_maintenance — 2-2A 에서 미뤄 둔 것): crontab·`run_job.sh`·헬스체크 `JOB_PERIODS`·`catchup.sh` 대상. 이미지 `security-db/worker:2-2`(scheduler·dashboard) |
| 바깥 감시 | `docker_watch.py` 기본 감시 목록에 `security-db-api` |
| 시험·CI | `tests/test_api.py`, conftest `api_scratch_db`(API 전용 스크래치 DB + 일회용 role 비밀번호, 끝나면 NULL), `scripts/ci_api_smoke.sh`, CI 에 API 이미지 빌드·pip-audit·스모크 |

#### 지시서와 다르게 한 것 · 이유
| 지시서 | 한 것 | 이유 |
|---|---|---|
| API 문서는 관리자 로그인 뒤에만 | FastAPI 기본 Swagger UI·ReDoc 은 끄고, `app.openapi()` 를 우리 템플릿으로 표로 그린 `/docs` + `/openapi.json`(둘 다 ADMIN) | Swagger UI 는 외부 CDN 의 JS 를 쓴다 — "외부 CDN 금지"와 CSP(JS 없음)를 지키려고 |
| (사용자 관리) | 새 사용자·비밀번호 초기화의 **임시 비밀번호는 관리자가 정해** 보낸다(정책 검사). 서버가 만들어 응답에 담지 않음 | 응답·로그·브라우저 기록에 비밀값을 남기지 않으려고. 사용자는 첫 로그인 때 바꿔야 함(DB 강제) |
| 보안 헤더 | **HSTS 를 보내지 않음** | localhost 전체에 걸려 http 로 여는 대시보드(8501)까지 https 로 바뀐다. 127.0.0.1 전용이라 중간자 위험이 작다 |
| 기능: 취약점 조회 | **V053** 추가 | svc_api 에 `vulnerabilities` 테이블 권한이 없음(2-1 설계). 테이블을 열면 DEPT_USER 범위를 RLS 로 다시 짜야 해서 함수 하나로 |
| secret 파일로 비밀번호 | svc_api·svc_auth 줄은 **`secrets/pgpass_api` 에 따로**(`secrets/pgpass` 와 섞지 않음) | `pgpass_container`(스케줄러) 같은 파생 파일에 API 비밀번호가 따라 들어가지 않게 |
| 비root | **root 단계가 아예 없는** 컨테이너(`user: 10001`, entrypoint 로 권한 내리기 없음) | Docker Desktop 에서 uid 10001 이 바인드한 600 secret 파일을 읽는 것을 시험으로 확인(READ_OK). 리눅스로 옮길 때는 파일 소유자를 10001 로(RUN_ORDER) |
| (범위 밖) | `nvd_sync.py`·`nvd_watch.py`: 대상 CVE 를 읽은 뒤 **연결을 닫고** NVD 를 기다린 다음 저장할 때 다시 연결 | 12-26 07:15·12:25 catchup 의 nvd_sync 가 실패 — 첫 SELECT 로 연 트랜잭션이 NVD 응답을 기다리는 동안 svc_nvd 의 `idle_in_transaction_session_timeout`(1분)에 끊겼다(DB 로그 12:38:05). nvd_watch 도 같은 구조. 13:17 수동 실행 exit 0(SYNCED 12, NOT_FOUND 2) |
| `docker_watch.py` 에 api 추가 | 코드는 먼저 썼지만 **`api` 가 healthy 가 된 뒤에** 반영 | launchd 가 저장소의 스크립트를 5분마다 바로 실행 — 먼저 바꾸면 "컨테이너 없음" 거짓 알림 |
| pip-audit | API lock 은 실패 처리, **워커 lock 은 경고만** | 워커 lock 에 이미 있던 `pillow` 취약점(아래) 때문에 CI 가 매번 막히지 않게. 숨기지 않고 CI 경고·이 기록·「남은 위험」에 남김 |

#### 시험 (C) — db-test, `tests/test_api.py` 39개 + 스모크
| 항목 | 시험 | 결과 |
|---|---|---|
| 로그인 | 성공(쿠키 `__Host-sid` Secure·HttpOnly·SameSite=Strict·Path=/, 256비트), 틀린 비밀번호·없는 아이디·잠김·비활성 → 같은 401 본문, 없는 아이디는 HMAC 만 저장, 없는 아이디·있는 아이디 시간 비 0.5~2 | 통과 |
| 잠금 | 5회 → 맞는 비밀번호도 401, 기존 인증 세션 유지, 15분 지난 것으로 옮기면 로그인 됨 / 2단계 코드 4회 → 재로그인 → 1회 = 잠김(API 경로) / 세션 안 비밀번호 확인 5회 → 그 세션만 끊김, 잠긴 동안 변경 거부 | 통과 |
| 만료 | 미사용 29분 유지·31분 끊김, 7시간 59분 유지·8시간 1분 끊김 | 통과 |
| 로그아웃·세션 고정 | 로그아웃한 토큰 재사용 401, 심어 둔 쿠키 무시 → 로그인·2단계 때 각각 새 토큰, 2단계 전 토큰은 끊김 | 통과 |
| 2단계 | 완료 전 업무·관리·비밀번호 변경·문서 403(DB 에서도 0건), 같은 코드 두 번 거부, 등록: QR SVG(스타일 속성 없음)·DB 에는 암호문만·복구 코드 10개(sha256)·한 번만 사용, 켠 뒤 다시 등록 409 | 통과 |
| 역할 표 | 4역할 + 미로그인 × 조회 6 · 관리 GET 3 · 관리 쓰기 7 — ADMIN 만 관리, 나머지 403, 미로그인 401 | 통과 |
| IDOR·IP | DEPT_USER: 다른 부서 자산·자산 취약점·이벤트 번호 404, 필터로도 0건, 목록은 자기 부서만, IP 전부 null. ANALYST 는 IP·다른 부서 보임. 취약점은 자기 부서 자산 관련만 | 통과 |
| CSRF | 토큰 없음·가짜·다른 Origin·`Sec-Fetch-Site: cross-site`·로그인 전 토큰 재사용·다른 사용자 토큰 → 403, HTML 폼도 | 통과 |
| 입력 | 잘못된 Host 6종 400, 64 KiB 넘는 본문 413, 긴 아이디 422, SQL 주입 문자열 8종(로그인·필터·경로) → 401/422/0건, 페이지 범위 밖 422 | 통과 |
| 오류 내용 | 422 에 입력값 없음, 중복 아이디 409·없는 부서 400·404 에 traceback·psycopg·SQLSTATE·제약 이름·테이블 이름 없음 | 통과 |
| 동시 요청 | 서로 다른 부서 3명 + MANAGER 를 스레드 4개로 15회씩 — `me`·자산 부서·IP 섞임 0 | 통과 |
| 비밀값 노출 | `pg_stat_activity`: API 연결은 svc_api·svc_auth 만, 토큰·비밀번호 없음, 트랜잭션 도중에도 `$1` 만 / 앱 로그·`auth_events` 에 토큰·비밀번호 없음 / 반납한 연결 `app.session` 빈 값·업무 0건 | 통과 |
| 관리 | 마지막 관리자 비활성화·강등 409, 비활성화하면 그 사용자 세션 끊김, 목록에 해시 없음, 약한 임시 비밀번호 거부 / 비밀번호 정책 4종 거부·변경 후 새 토큰 | 통과 |
| `api_admin.py` | 활성 관리자 있으면 `--additional` 필요, 약한 비밀번호 거부, 출력에 비밀번호 없음, 첫 로그인 = 2단계 등록, recover(비밀번호·잠금·2단계) 후 세션 끊김·새 비밀번호 로그인, 기록 4건(via) | 통과 |
| 화면 | 로그인 → 2단계 등록(QR, script 없음) → 복구 코드 10개 → 내 정보 → 로그아웃 | 통과 |
| 컨테이너 스모크(`ci_api_smoke.sh`) | db-test 일회용 DB, 분리된 네트워크(db-test 를 별칭 `db` 로) — healthy, `/healthz`, CSP·nosniff·server 헤더 없음, Host 400, 로그인 → 자산 → 로그아웃 → 토큰 재사용 401, uid 10001, 루트 FS 쓰기 불가, cap·no-new-privileges, inspect·로그·pg_stat_activity·auth_events 에 비밀값 6종 없음 | 통과 |
- 처음 실패했다가 고친 것(모두 시험 쪽): Set-Cookie 여러 줄 중 첫 줄만 봄 / httpx 가 이상한 Host 를 URL 로 못 만듦 → 헤더로 / `pg_stat_activity` 를 요청 끝난 뒤 보면 `ROLLBACK` 만 남음 → 트랜잭션 도중 확인으로 / 스모크의 로그인 본문에 줄바꿈이 붙음.
- 이미지 태그를 올린 직후 전체 시험에서 `test_catchup` 3개가 실패 — 시험이 compose 의 새 태그(`worker:2-2`) 이미지를 쓰는데 아직 빌드 전이었다. 빌드 후 472 passed.
- **pip-audit**: `api/requirements.lock` 알려진 취약점 없음. 워커 `requirements.lock`: **`pillow 13.0.0` GHSA-rr9w-vmjp-9cg9** 1건(API 이미지에는 pillow 없음 — QR 은 SVG). 고치지 않음.

#### 운영 적용 (5434)
1. 백업 13:15: pgBackRest diff `20261225-000759F_20261226-131552D` exit 0 · pg_dump `security_db_20261226_131554.dump`(30,265,916 B) exit 0.
2. 예행연습: db-test 에 그 덤프 복원 → 52·1·0 → `migrate.py up`(검증절 포함) → 53·0·0, 체인 0. 검증절: EXECUTE svc_api t · svc_auth f · dept_dev f, 세션 없이 0행.
3. 운영 `migrate.py up` 13:16:29(0.046s), 같은 검증절 결과, 53·0·0, 체인 0.
4. `gen_api_keys.sh`(키 2개 + 인증서, 만료 2029-03-30), `bootstrap_role_passwords.py --roles svc_api svc_auth --pgpass-file secrets/pgpass_api --no-print`. 전부 gitignore 확인.
5. 진행 중 잡 0 확인 → `docker compose up -d api scheduler dashboard` → api·dashboard healthy, scheduler 새 이미지.
6. `purge_auth_events` 1회 수동(purged=0, exit 0) — 헬스체크 jobs 가 "실행 기록 없음"으로 실패하지 않게. `nvd_sync` 1회 수동 exit 0(수정 확인).
7. 점검: 헬스체크(scheduler 안) **8개 OK**(jobs 17개 — 12:45 의 jobs FAIL 해소) · docker_watch **4개 OK**(containers 에 api 포함) · `https://localhost:8443/login` 200(개발용 CA 로 검증) · `/healthz` ok ·
   잘못된 Host 400 · 포트 `127.0.0.1:8443` 만 · `docker inspect`·`docker logs` 에 비밀값 4종 없음 · API 연결 svc_api·svc_auth 2개 · 앱 사용자·세션·인증 기록 0건.

#### 실수 1건 (알림이 갔을 수 있음)
- 13:19 운영 점검 때 `healthcheck.py` 와 `docker_watch.py` 를 맥에서 **접속 설정 없이** 실행 → 5432(Homebrew 의 잠긴 옛 `security_db`)를 보고 판정.
  헬스체크 FAIL 3(backup 2일 전·launchd 미등록·epss), docker_watch FAIL 1(alertpoll 기록 없음) — **둘 다 옛 DB 를 본 거짓 결과**이고, 그 실행이 Discord 알림을 보냈을 수 있다.
  바로 정상 경로(헬스체크는 scheduler 안 `run_job.sh healthcheck`, docker_watch 는 launchd 와 같은 5434 환경)로 다시 돌려 모두 OK, 각각 복구 알림 1회. 운영 데이터 변화 없음
  (헬스체크의 `alert_log` 쓰기는 읽기 전용이라 거부됨).

#### 남은 위험
- 첫 관리자가 아직 없다(사용자가 만든다). `secrets/api_mfa_key` 를 잃으면 전원 2단계 재등록 — 사본 보관 필요.
- 주소별 로그인 제한 없음(Docker 게이트웨이 주소 하나로 보임), 대량 요청으로 argon2 CPU 소모는 동시 4개·연결 64개로만 묶음. 127.0.0.1 전용이라 지금은 맥 안 프로그램만 가능.
- 개발용 CA 를 키체인에 신뢰로 넣으면 `deploy/certs/ca.key` 가 이 맥이 믿는 인증서를 만들 수 있게 된다.
- 워커 lock `pillow` 취약점 1건 — 다음 라운드 결정.
- API 서버 한 프로세스(uvicorn 1 worker) — 2단계 규모에서는 충분, 4단계 부하 시험 대상.

#### 사용자가 할 일
```
# 1) 첫 관리자 — 비밀번호를 두 번 묻는다(화면에 안 보임). 아이디·이름은 직접 정한다
cd ~/security_db_project && .venv/bin/python scripts/api_admin.py create-admin --login <아이디> --name "<이름>"

# 2) (선택) 브라우저 경고 없애기 — 개발용 CA 를 로그인 키체인에 신뢰로
security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db deploy/certs/ca.crt

# 3) 접속: https://localhost:8443/login → 로그인 → 2단계 등록 화면의 QR 을 인증 앱(Google Authenticator 등)으로 찍고 코드 입력
#    → 복구 코드 10개가 한 번만 나온다: 비밀번호 관리자에 저장

# 4) 새 키 보관: 아래 파일 내용을 비밀번호 관리자에 따로 저장(화면에 띄우지 말고 복사해서)
pbcopy < secrets/api_mfa_key        # 붙여 넣은 뒤 클립보드 비우기: pbcopy < /dev/null
```
- 잠기거나 2단계 기기를 잃으면: `.venv/bin/python scripts/api_admin.py recover --login <아이디> --unlock` / `--reset-mfa` / `--password` (RUN_ORDER 「API 서버」).

#### CI
- `874928d`(2-2B) run 51896210911 **실패**(6분 46초) — 이미지 3개 빌드·pip-audit·마이그레이션 재현·**API 컨테이너 스모크는 통과**, pytest 471 passed / 1 failed:
  `test_docker_watch.py::test_containers_all_running_and_healthy`. 감시 목록에 api 를 넣은 뒤 시험 도우미가 컨테이너 4개만 만들었다. docker_watch 변경을
  api 기동 뒤로 미뤄 다시 붙이면서 그 시험을 로컬에서 다시 돌리지 않은 내 실수 — 운영 감시 코드는 맞았다(13:19 실제 감시 OK).
- `707dc5d`(시험 도우미에 api 추가) run 51897042823 **성공**(6분 7초) — 적용됨 53 · 미적용 0 · drift 0, API 스모크 통과, pytest **472 passed**,
  pip-audit: API lock "No known vulnerabilities found", 워커 lock "Found 1 known vulnerability"(pillow, 경고로 통과).
- V052 커밋 `f75717f` 는 따로 push 하지 않고 이번 push 에 함께 올라가 위 두 run 에 포함됐다.

### 2026-12-26 KST — 2단계(2-2A 보완): 2단계 코드 무제한 시도 차단 + 잠금 시 기존 세션 유지 (V052)

지시서 `reports/prompts/2-2_API서버_로그인.md` 「A 보완. 잠금 규칙 (V052)」. 운영 앱 사용자 0명이라 피해는 없었다.
**결과: 재현 시험 → V052 → db-test pytest 433개 통과 + 운영 덤프 복원본 예행연습 → 운영 백업 → 운영(5434) 적용 12:44:54. 적용 52 · 미적용 0 · drift 0.**

#### 재현 (V051 스키마, db-test)
- 새 시험 9개를 먼저 만들어 V051 스키마에서 돌림 → 9개 모두 실패. 핵심 두 가지:
  - `test_v052_mfa_guessing_across_relogins_locks`(ADMIN·ANALYST·2단계 켠 MANAGER): 코드 4번 틀림 → 다시 로그인 → 5번째 코드 실패에서 **잠기지 않음**(`fn_auth_login_succeeded` 가 횟수를 0 으로).
  - `test_v052_locked_refuses_mfa_and_recovery_completion`: 잠긴 상태에서 맞는 코드로 **2단계 완료가 됨**.

#### V052 (V050 은 고치지 않고 함수를 바꿈)
| 바뀐 것 | 내용 |
|---|---|
| `fn_auth_login_succeeded` | 2단계가 필요 없는 사용자만 횟수 0. 필요한 사용자(ADMIN·ANALYST·켠 사람, 아직 등록 안 한 ADMIN 포함)는 2단계 완료 때만 |
| `fn_auth_register_failure`(내부) | 5회째 잠금 때 폐기 대상: 인증 미완료 세션(2단계 대기·임시 비밀번호) + 실패가 일어난 세션. 인증을 끝낸 세션은 유지. LOCKED 기록에 `revoked_sessions` 수 |
| `fn_auth_mfa_complete`·`fn_auth_recovery_complete` | 잠겨 있으면 실패 기록만(잠금 연장 없음) 하고 NULL — 맞는 코드·복구 코드도 받지 않음(복구 코드는 소모되지 않음) |
| `fn_auth_change_password` | 잠겨 있으면 거부(insufficient_privilege). 성공하면 횟수 0 |
| 새 `fn_auth_reauth_failed(토큰, 주소)` | 세션 안 현재 비밀번호 확인 실패(API 가 argon2 로 확인 후 호출). svc_auth 만. 기록 `PASSWORD_CHECK_FAIL`(CHECK 에 추가), 주소별 실패 수·인덱스에도 포함 |
| 새 `fn_auth_lock_held`(내부, EXECUTE 없음) | 잠금 행을 `FOR UPDATE` 로 잡고 잠김 여부 — 같은 사용자의 실패·성공을 한 줄로 세움(실패 5회째와 맞는 코드가 동시에 와도 한쪽 결과만) |

#### 시험 (pytest 433 = 424 + 새 9)
| 시험 | 확인한 것 |
|---|---|
| mfa_guessing ×3 | 코드 4회 → 재로그인 → 1회 = 잠김, 새 로그인 거부, 기록 MFA_FAIL×5 + LOCKED |
| mixed_failures | 비밀번호 1 + 코드 1 + 재사용 1 + 복구 코드 1 + 세션 안 비밀번호 확인 1 = 5 → 잠김 |
| count_reset | MANAGER 는 비밀번호 성공 때 0 / ANALYST 는 비밀번호 성공 뒤 4 그대로 → 2단계 성공 때 0 / 미등록 ADMIN 도 4 그대로 |
| lock_keeps_authenticated | 잠겨도 MANAGER·ANALYST 의 인증 세션 유지, 2단계 대기·임시 비밀번호 세션은 끊김 |
| locked_refuses | 잠긴 동안 대기 세션·인증 세션 모두 코드·복구 코드 거부, last_used_step·복구 코드 그대로, 기록 4건(locked) |
| reauth_failures | 같은 세션에서 4회까지 유지 → 5회째 잠금 + 그 세션만 끊김, 다른 인증 세션 유지, 잠긴 동안 비밀번호 변경 거부, 풀린 뒤 변경 성공 → 횟수 0 |
| reauth_failed 권한 | 없는 토큰 NULL, svc_api·security_admin EXECUTE 없음 |
- **기대값이 바뀐 기존 시험 1개**: `test_v050_five_failures_lock_15min_and_revoke_sessions` → `…_keeps_authenticated_session`. V050 의 기대("잠기면 기존 세션도 끊김")가
  사용자 결정(아이디만 아는 사람이 5번 틀려 다른 사용자를 쫓아낼 수 있음 → 새 로그인만 막음)으로 반대가 됨. 나머지 V050·V051 시험은 그대로 통과.
- 시험 도우미 `can_login` 첫 판은 실패한 트랜잭션에서 `RESET ROLE` 을 불러 다른 오류를 냈다 — 세이브포인트 안에서 `SET LOCAL ROLE` 하고 되돌리게 고침(시험 결함).

#### 예행연습 · 운영 적용
- 적용 전 백업(12:43): pgBackRest diff `20261225-000759F_20261226-124323D` · pg_dump `security_db_20261226_124324.dump`(30,215,370 B), 둘 다 exit 0(`-u postgres backup` / `-u app scheduler`).
- 예행연습(db-test): 시드 DB 로 role 생성 → 위 덤프 복원 → 51·1·0 → `migrate up` 0.04초, 검증절 기대값 → 52·0·0, 체인 0. db-test 정지·삭제.
  첫 예행연습에서 검증절의 재현 결과(NOTICE)가 migrate 발췌(stdout 만)에 안 보여 SELECT 로 바꿈 — 운영 적용 전이라 파일을 고침.
- 운영 `migrate.py up`(5434, postgres) 12:44:54 V052 0.047초. 검증절: reauth EXECUTE svc_auth t / svc_api f / security_admin f, 내부 도우미 EXECUTE 0행,
  재현 `locked t / full_alive t / pending_revoked t`(ROLLBACK). 운영 사용자·세션·인증 기록·잠금·2단계 행 **0**, 체인 0행. `schema_dump.sql` 재생성.
- 적용 뒤 auditverify exit 0. healthcheck 12:45 `jobs` FAIL — **V052 와 무관**(아래).

#### 적용 뒤 확인하다 찾은 것 (V052 와 무관, 적용 전부터)
- 맥이 01:30~07:15, 08:20~12:25 잠듦. 밀린 잡 catchup 의 **`nvd_sync` 가 07:15·12:25 두 번 실패**: `SSL connection has been closed unexpectedly`.
  DB 로그 12:38:05 `terminating connection due to idle-in-transaction timeout` — `nvd_sync.py` 가 첫 SELECT 로 트랜잭션을 연 채 NVD API 를 기다리다(이번엔 13분, 평소 2분) 끊김.
  고치는 법: SELECT 직후 커밋하고 HTTP 를 기다림. 스케줄러 이미지를 다시 만드는 2-2B 에서 함께 고친다.
- `refresh_risk`·`pgbackrest_check` "마지막 성공 11시간 전"은 잠든 동안 못 돈 것 — 다음 정시에 돈다.

### 2026-12-26 KST — 2단계(2-2A): 로그인·2단계 인증 DB + 부서 role 차단 (V048~V051)

지시서 `reports/prompts/2-2_API서버_로그인.md` 의 A. **사용자 요청(작업 중)으로 A 까지만 하고 멈춤 — B(API 서버)는 다음 날.**
**결과: db-test 에서 pytest 424개 통과 + 운영 덤프 복원본 예행연습 → 운영 백업 → 운영(5434) 적용 00:57:53~54. 적용 51 · 미적용 0 · drift 0.**

#### 사용자 결정 (이번 라운드)
- 접속 주소별 실패: **기록만, 잠금은 계정별만**. API 컨테이너에서는 모든 요청이 Docker 게이트웨이 주소 하나로 보여(127.0.0.1 포트 연결) 주소 잠금이 곧 전원 잠금이 되기 때문. 외부 공개·프록시를 둘 때 다시 정한다.

#### 만든 것
- **V048 부서 role**: `fn_current_dept()` 가 `rls_role_department` 매핑만 보고, `p_assets_dept_scope` 도 같은 기준으로 다시 만듦(`(SELECT fn_current_dept())`, 쿼리당 1번). `dept_infra`·`dept_dev`·`dept_sales` → NOLOGIN(role·권한·V037 로테이션 코멘트는 그대로).
- **V049 app_users 조회 제한**: RLS — svc_api 는 유효 세션 없으면 0건, ADMIN·ANALYST·MANAGER 전체, DEPT_USER 는 **자기 행만**(지시서의 "필요한 최소" — 2-3 에서 배정 담당자 이름이 필요하면 이름만 주는 함수로). svc_auth 는 로그인 전이라 전체.
- **V050 세션·2단계·잠금·인증 기록**
  - `fn_app_session_user()` 에 미사용 30분(`last_used_at`), 임시 비밀번호(`must_change_password`), "2단계를 켠 사람은 필수" 추가. 최대 8시간은 CHECK. 갱신 `fn_auth_touch` 는 1분 넘었을 때만 UPDATE.
  - 2단계: `app_user_mfa`(암호문·`last_used_step`), `app_user_recovery_codes`(sha256). 재사용은 시간 단계가 마지막보다 커야만 받음.
  - 잠금 `app_login_state`(감사 대상 아님 — 실패마다 감사 행이 생기지 않게 app_users 와 분리). 실패 5회/15분 → 15분 잠금 + 세션 전부 폐기.
  - `auth_events` 추가만(소유자도 UPDATE·DELETE·TRUNCATE 거부, 정리 함수 안에서만 DELETE). 없는 아이디는 `login_hmac` 32바이트만.
  - 로그인 흐름 함수 15개(svc_auth 만 EXECUTE), 내부 도우미는 EXECUTE 없음. **svc_auth 의 `app_sessions` 직접 권한(V045 의 조회·생성·수정) 회수** — 함수로만.
- **V051 사용자 관리**: `fn_admin_create_user`·`update_user`·`set_active`·`reset_password`·`reset_mfa`·`unlock`·`user_status`(svc_api 만 EXECUTE). 각 함수가 `fn_app_session_user()` 로 **유효한 ADMIN 세션**인지 확인.
  마지막 활성 ADMIN 강등·비활성화 거부, 관리 함수는 advisory lock(45170051)으로 직렬화(동시에 서로 내리기 방지). 역할·부서 변경·비활성화·비밀번호 초기화·2단계 초기화 → 그 사용자 세션 전부 폐기.

#### 지시서에 없어서 정한 것 (B 에서 바꿀 수 있음)
| 항목 | 정한 것 | 이유 |
|---|---|---|
| TOTP 비밀키 | API 가 `secrets/` 키로 암호화한 값만 DB 에(키·평문은 DB 에 없음) | DB 덤프·백업만으로는 비밀키를 못 얻게 |
| 없는 아이디 | HMAC-SHA256(서버 키, 소문자 아이디) | 원문 금지 + 같은 문자열 반복 시도는 묶어 볼 수 있게 |
| 인증 기록 보존 | 1년(audit_log 와 같음), `fn_purge_auth_events()` — 만료·폐기 30일 지난 세션도 정리 | 잡 연결은 스케줄러 이미지를 다시 만드는 2-2B 에서 |
| 실패 합산 | 비밀번호·2단계 코드·복구 코드·재사용 코드 실패를 한 계정 횟수로 | 6자리 코드 무차별 대입 방지 |
| 관리자가 만든 계정 | `must_change_password` — 첫 로그인 때 비밀번호 변경만 가능 | 관리자가 아는 비밀번호로 업무를 하지 않게 |
| 복구 코드 | 등록 때 8개 이상 필수 | 기기 분실 대비 |
| 2단계 켠 뒤 비밀키 교체 | 사용자가 직접 못 함 — 관리자 `fn_admin_reset_mfa` 후 다시 등록 | 세션을 훔친 사람이 2단계를 바꿔치기 못 하게 |

#### 예행연습 (db-test, 운영 덤프 복원본)
- 운영 `pg_dump`(00:55, 30,117,976 B) → db-test 에 V001~V047 로 role 을 만든 seed 후 복원 → 47개 상태 확인.
- **적용 전 우회 재현**: dept_dev 739건 → `app.department='인프라팀'` 1,248건. **적용 뒤** 739 → 739, 보이는 자산 부서 개발팀 하나.
- `migrate up` 4건 0.45초, 검증절 모두 기대값. 체인 0행(감사 8,797). dept_dev·dept_infra 이벤트 건수 12~13ms(2-1 때 16~21ms). 상태 51 · 0 · 0. db-test 는 정지·삭제.

#### 시험 (pytest 424개 = 기존 303 + 새 `tests/test_auth_db.py` 121)
| 묶음 | 확인한 것 |
|---|---|
| 부서 role | 셋 다 NOLOGIN, `app.department` 를 다른 부서·없는 부서·빈 값으로 바꿔도 범위 그대로, 기존 `SET ROLE` 시험(`test_rls_rbac`) 통과 |
| app_users | 세션 없음·틀린 토큰 0건, DEPT_USER 자기 행만, MANAGER·svc_auth 전체 |
| 세션 | 미사용 29분 살아 있음 / 31분 끝, 7시간 59분 살아 있음 / 8시간 1분 끝, 9시간 세션 INSERT 거부, touch 1분 규칙, 짧은 토큰 거부, 로그아웃 즉시 끝·재사용 불가, 토큰 원문이 세션·인증 기록 어디에도 없음 |
| 잠금 | 5회째 잠금(정확히 15분) + 기존 세션 끊김 + 로그인 거부, 잠긴 동안 실패해도 연장 없음, 15분 지나면 풀림·횟수 0, 15분 창 밖 실패는 새로 셈, 같은 주소 12회 실패해도 다른 계정 로그인 가능, 비활성 계정 거부 |
| 2단계 | ADMIN·ANALYST 는 완료 전 업무 0, 완료하면 새 토큰·옛 토큰 끊김(세션 고정), MANAGER 는 켜기 전 바로 업무·켠 뒤 필수, DEPT_USER 선택, 같은 코드·이전 코드 거부, 코드 실패 5회 잠금, 복구 코드 해시만·한 번만·틀린 코드 실패, 복구 코드 8개 미만 거부, 켠 뒤 덮어쓰기 거부, 2단계 전 비밀번호 변경 거부 |
| 비밀번호·내 세션 | 임시 비밀번호인 동안 업무 0 → 변경하면 새 토큰만 살고 다른 세션 전부 끊김, 내 세션 목록은 내 것만, 남의 세션 번호로 끊기 거부 |
| 권한 | svc_auth·svc_api·security_admin·security_analyst 모두 새 테이블 5개 직접 조회·쓰기 거부(28), svc_api 는 로그인 함수 거부, svc_auth 는 내부 도우미·정리 함수 거부 |
| 인증 기록 | 소유자도 UPDATE·DELETE·TRUNCATE 거부, 정리 함수는 1년 넘은 것만 지움·30일 지난 세션 정리, 정리 뒤에도 보호 유지 |
| 사용자 관리 | 관리 함수 7개 × (세션 없음·MANAGER·ANALYST·DEPT_USER·2단계 안 한 ADMIN·미사용 31분 ADMIN) 전부 거부(42), svc_auth·security_admin·dept_dev 는 EXECUTE 없음, 생성은 임시 비밀번호·인증 기록 행위자·감사 로그 관리자 번호(해시 없음), 부서 없는 DEPT_USER 거부, 이름만 바꾸면 세션 유지 / 부서·역할 바꾸면 폐기, 마지막 관리자 강등·비활성화 거부(다른 관리자가 있으면 됨), 잠금 해제·2단계 초기화·비밀번호 초기화·비활성화 각각 세션 폐기와 기록 |
- 2-1 시험 2개 수정: `app_sessions` 문자열 컬럼 없음 → 새 `user_agent`(200자, 표시용) 제외 / svc_auth 직접 INSERT·UPDATE → 함수 경유 + 직접 조회·INSERT 거부 확인.

#### 운영 적용 (00:57)
- 적용 전: pgBackRest diff `20261225-000759F_20261226-005742D` · pg_dump `security_db_20261226_005724.dump`(30,117,990 B), 둘 다 exit 0.
- `migrate.py up`(5434, postgres): V048 0.03s · V049 0.03s · V050 0.06s · V051 0.03s. 검증절: 부서 role f f f · 우회 739/739 개발팀 · 세션 없는 app_users 0 · 로그인 함수 svc_auth 만 · 새 테이블 직접 권한 0행 · 관리 함수 svc_api 만.
  운영에 남은 사용자·세션·인증 기록·2단계·잠금 행 **0**(검증절은 ROLLBACK).
- 적용 뒤(00:57~01:02): auditverify·refresh_risk(손으로 1회)·pitr_drill·alertpoll 3·synth·threatlink·healthcheck 01:00 — **전부 exit 0**.
  **최신 시점 드릴**(pg_switch_wal 뒤 00:58): **마이그레이션 51개**, 체인 0, RTO 2.0초, RPO≈23초. healthcheck 01:00 **8개 OK**·알림 0, dockerwatch 00:58 4개 OK, 대시보드 healthy·로그 오류 0. 체인 0행.

- **CI**: `3559ef2` run 51811649232 성공(5분 23초) — 빈 DB 에 V001~V051 적용 51 · 미적용 0 · drift 0, pytest 424 passed.

#### 지시서·관례와 다르게 된 것
- **백업을 잘못된 사용자로 먼저 실행**: `backup` 컨테이너 잡 경로를 틀린 뒤 root 로 `pgbackrest_diff` 를 돌려 **exit 31 기록 1건**(pgBackRest 가 root 거부, 백업은 안 만들어짐) — 바로 `-u postgres` 로 다시 돌려 성공.
  scheduler `backup` 도 `-u app` 없이(root) 돌렸다 — 성공했고, 덤프 파일 주인은 원래도 모두 uid 0(맥 바인드 마운트)이라 차이 없음. 정상 경로는 `RUN_ORDER.md` 의 `exec -u app scheduler` / `exec -u postgres backup`.
- 적용 뒤 healthcheck·dockerwatch 를 처음엔 접속 설정 없이 손으로 돌려 FAIL 이 나왔다(서비스 role·launchd 환경변수 없음) — 같은 설정으로 다시 돌려 OK. 실제 장애 아님, 알림도 안 감(dry-run).
- 인증 기록 정리 잡은 아직 crontab 에 없다(스케줄러 이미지 재빌드와 healthcheck `JOB_PERIODS` 시험이 함께 바뀌어 B 에서).

#### 남은 위험 (B 에서 지킬 것)
- 토큰은 반드시 **함수 인자로, 서버 측 바인드**(psycopg 3)로 — `pg_stat_activity` 노출(2-1)은 그대로.
- 없는 아이디와 있는 아이디의 **시간 차이**는 DB 가 막을 수 없다 — API 가 가짜 해시로 argon2 검증을 똑같이 해야 한다.
- 비밀번호 변경 감사 행의 `app_user_id` 는 비어 있다(svc_auth 는 `app.session` 을 쓰지 않음) — 누가 바꿨는지는 `auth_events`(PASSWORD_CHANGE, actor) 에 있다.
- 관리자 전원 잠김·2단계 기기 분실 복구 스크립트는 아직 없다(B). 지금은 ADMIN 이 0명이라 영향 없음.

### 2026-12-26 KST — 2단계(2-1): 사용자·세션·RLS 연계 + 감사 로그 보강 (V045~V047)

지시서 `reports/prompts/2-0_2단계_계획.md`·`2-1_사용자권한DB.md`. **DB 만** — API·로그인 코드·화면 없음. 2-2 는 시작하지 않음.
**결과: db-test 에서 pytest 303개 통과 + 운영 덤프 복원본 예행연습 → 운영 백업 → 운영(5434) 적용 00:17:12~13. 적용 47 · 미적용 0 · drift 0.**

#### 사용자 결정 (진행 중 물어봄)
- **보관(archive) 뒤의 해시체인 검증**(2026-12-26 00:0x): 지금 설계는 보관이 한 번이라도 일어나면 남은 첫 행의 `prev_hash` 가 genesis 와 달라 매일 1건 FAIL,
  보관 테이블엔 해시 컬럼이 없어 보관된 행은 검증 불가(현재 보관 0행, 가장 오래된 행 112일 — 보존 1년이라 첫 보관은 2027-09 무렵).
  → **"보관 테이블이 해시를 갖고, archive + audit_log 를 하나의 체인으로 검증"** 으로 결정.
- **사용자 추가 요청**(작업 중): `audit_log_archive` 도 `audit_log` 와 같은 수준으로 — 사람용 role 직접 INSERT 회수, 수정·삭제·TRUNCATE 차단, 보관 함수만 쓰기, 시험 추가.

#### V045 사용자·세션 테이블 + role
- `app_users`: login_name(형식 CHECK, `lower()` 유일), display_name, password_hash(PHC 형식 CHECK — 평문 거부), role(ADMIN·ANALYST·MANAGER·DEPT_USER),
  department(FK, **DEPT_USER 는 필수 CHECK**), staff_id(선택, UNIQUE = 한 직원 한 계정), is_active, created_at·updated_at(트리거가 관리). 삭제 대신 비활성 — FK 는 RESTRICT.
- `app_sessions`: `token_hash bytea`(sha256 32바이트 CHECK, UNIQUE) · user_id · created/last_used/expires/revoked/mfa_verified 시각. 토큰 원문 컬럼 없음.
- `svc_api`·`svc_auth`: LOGIN 이지만 **PASSWORD NULL**(scram 불가 → 접속 불가). superuser·BYPASSRLS·소유자·다른 role 소속 없음.
  role 기본값으로 오류 문장·DETAIL·파라미터·느린 쿼리를 서버 로그에 남기지 않음(아래 「토큰 노출 경로」).
- 2단계 인증 비밀키·로그인 실패 기록은 2-2.

#### V046 세션 → 사용자 + svc_api RLS
- `set_config('app.session', 토큰, true)` → `fn_app_session_user()`(SECURITY DEFINER) 가 sha256 으로 찾음. 무효(없음·틀림·만료·폐기·비활성·ADMIN/ANALYST 의 2단계 미완료)면 0행 → 업무 데이터 0건.
- 정책(조회만): assets·security_events·asset_vulnerabilities `asset_id IN (SELECT fn_app_visible_asset_ids())`, responses 는 그 이벤트가 보일 때. 쓰기는 2-3·2-4.
- **자산 IP(V024 규칙)** — 정한 방법: svc_api 에 `assets.ip_address` 컬럼 권한을 **주지 않고** `fn_api_asset_ip(asset_id)`(ADMIN·ANALYST·MANAGER 만 값, 그 외 NULL).
  이유: role 이 하나라 컬럼 GRANT 로 역할을 나눌 수 없고, 뷰 + CASE 방식은 svc_api 가 원본 컬럼을 읽을 수 있어야 해서 API 실수(ip_address 를 직접 SELECT)를 DB 가 막지 못한다.
- svc_api 컬럼: assets(IP 제외)·security_events(embedding 제외)·responses·asset_vulnerabilities·departments·app_users(해시 제외). 소유자 권한 뷰·매트뷰는 주지 않음.
- `asset_vulnerabilities` RLS 켬 — 기존 role 마다 같은 범위 정책(security_admin 전체 / analyst·manager 조회 / svc_kisa_import 조회·삽입·수정). 운영 적용 뒤 세 role 모두 41건(전체와 같음).
- **실행 계획·시간**(운영 덤프 `security_db_20261225_231337.dump` 를 db-test 에 복원, 이벤트 3,764, EXPLAIN ANALYZE 6회):
  | 조회 | RLS 없음(postgres) | 기존 dept_dev(행별 함수) | svc_api ADMIN | svc_api DEPT_USER(개발팀) |
  |---|---|---|---|---|
  | 이벤트 건수 | 0.5~1.1ms | 16~21ms | 1.4~2.0ms | 1.3~2.4ms |
  | 최신 100건 + 자산 이름 | 1.2~2.5ms | 3.7~7.7ms | 2.1~3.2ms | 1.8~2.5ms |
  계획: `Seq Scan … Filter: (hashed SubPlan 1)` — 보이는 자산 집합을 쿼리당 1번 계산(DEPT_USER 739건 통과 / 3,025건 제거). 행마다 함수 호출 없음.

#### V047 감사 로그 보강
1. **실제 사용자**: `audit_log.app_user_id`(유효 세션일 때) + `hash_version`(기존 8,791행 = 1, 고치지 않음 / 새 행 = 2). v2 해시는 사용자 번호와 `v2` 를 넣고,
   시각을 UTC 고정 표기로 — v1 의 `changed_at::text` 는 세션 TimeZone 에 따라 글자가 달라져, 검증 세션의 TimeZone 이 다르면 옛 행이 불일치로 보인다(발견, v1 은 그대로 둠).
   `fn_audit_hash()` 하나를 트리거·검증이 같이 쓴다.
2. **보관**: archive 에 prev_hash·row_hash·app_user_id·hash_version 추가, `fn_archive_audit_log()` 가 그대로 옮김, `fn_verify_audit_chain()` 은 archive + audit_log 를 하나의 체인으로.
   audit_log 가 비면 트리거는 archive 마지막 행에 잇는다. 검증 role(analyst·alertpoll·healthcheck·auditverify)에 archive SELECT 추가(검증이 invoker 권한이라).
3. **동시 수정**: db-test 재현 — V044 스키마에서 T1(커밋 전 3초) 과 T2 가 겹치면 audit 26·27 이 같은 prev_hash → 검증 2건(링크 끊김·해시 불일치).
   고침: 감사 대상 테이블(security_events·responses·app_users)의 쓰기 문장이 **시작할 때(BEFORE STATEMENT)** `pg_advisory_xact_lock(45170047)` 을 잡고 커밋까지 쥔다.
   같은 시험에서 T2 는 T1 커밋까지 기다리고 체인 0건.
   - **교착**: T1 A→(대기)→B, T2 B→A — V044 는 행 잠금 교착(`deadlock detected`) + 체인 2건, V047 은 교착 없음·체인 0건(T2 가 행을 잠그기 전에 체인 잠금에서 기다림).
     행 트리거에서만 잠갔다면 "B 행 잠금 → 체인 대기 / 체인 → B 행 대기" 교착이 생겨 문장 시작으로 옮겼다. 남는 경우: 감사 대상이 아닌 문장(`SELECT … FOR UPDATE` 등)으로 행을 먼저 잠근 뒤 쓰면 교착 가능 — PostgreSQL 이 1초 뒤 한쪽을 실패시킴.
   - **기다리는 시간**: threatlink 는 이벤트마다 임베딩(평균 61ms, 컨테이너 실측) 뒤 UPDATE 하고 끝에 커밋 → 잠금 ≈ (건수−1)×61ms. 최근 3일 평소 1~3건 → 0.1~0.2초.
     30건 밀림 흉내(db-test): 다른 쓰기 대기 1.69초(V044 는 0.12초지만 체인 4건 깨짐).
   - **REPEATABLE READ 이상에서 감사 대상 쓰기는 거부**(지시서에 없던 추가): 스냅샷이 잠금보다 먼저 잡혀 앞 트랜잭션의 행을 못 보고 체인이 갈라질 수 있다. 기존 잡은 모두 READ COMMITTED.
4. **직접 쓰기 제거**: 트리거가 SECURITY DEFINER 라 쓰는 role 에 INSERT 가 필요 없음을 확인(pytest: security_analyst 수정 → 감사 1행 기록) →
   security_admin·analyst·manager·dept_infra·dept_dev·dept_sales 의 audit_log INSERT(+시퀀스) 회수.
5. **audit_log_archive 보호(사용자 요청)**: 사람용 role 의 INSERT·TRIGGER·REFERENCES 회수(SELECT 유지), 트리거가 UPDATE·DELETE·TRUNCATE 를 **소유자에게도** 항상 거부,
   INSERT 는 보관 함수 안(트랜잭션 로컬 표시)에서만. 표시는 설정값이라 누구나 켤 수 있지만 INSERT 권한이 소유자뿐이라 의미가 없다(pytest: 표시를 켠 5개 role 의 4가지 쓰기 모두 거부).
   superuser 는 트리거를 끌 수 있어 막을 수 없다.
6. `app_users` 변경도 감사 — `password_hash` 는 빼고, 바뀌면 `"password_hash_changed": true` 만.

#### 시험
- **pytest 303개 통과**(`run_tests.sh`, 기존 215 + 새 `tests/test_app_auth.py` 88): 역할 4종 × 4테이블 건수, DEPT_USER 다른 부서 0건(행 단위), IP 비노출(DEPT_USER 0 / ANALYST 전부),
  무효 세션 8가지 → 0건, MANAGER·DEPT_USER 는 2단계 선택, 연결 재사용(커밋·롤백 뒤 신원 없음), svc_api 우회 20가지(SET ROLE 4·해시·세션·감사 로그 쓰기·RLS 끄기·정책 삭제·
  embedding·소유자 권한 뷰·매트뷰 등) 거부, `row_security=off` 거부, `app.department` 무효, svc_auth 범위, asset_vulnerabilities 기존 role 그대로,
  감사: 사용자 기록·조작 감지·v1/v2 혼합·버전 바꿔치기 감지·TimeZone 무관·직접 INSERT 회수·app_users 해시 제외·RR 거부·보관 뒤 하나의 체인·보관 행 조작 감지·archive 보호,
  동시 쓰기 8스레드×6회(교착 0·체인 0·같은 prev_hash 0)·두 번째 쓰기 대기·교차 행 교착 없음.
- 첫 실행 4건 실패는 시험 결함: `SET LOCAL ROLE svc_api` 만으로는 session_user 가 superuser 라 `SET ROLE` 이 통과 → `SET SESSION AUTHORIZATION svc_api` 로 고침.
- **예행연습**(db-test, 운영 덤프 복원): 검증절 전부 기대대로, 적용 0.8초.

#### 운영 적용 (00:17)
- 적용 전: pgBackRest diff `20261225-000759F_20261226-001704D`(66.7MB) · pg_dump `security_db_20261226_001705.dump`(30,064,998 B), 둘 다 exit 0.
- `migrate.py up`(5434, postgres): V045 0.06s · V046 0.05s · V047 0.05s. 검증절: role 속성·해시 접근(f f t)·토큰 없이 0 0 0 0·asset_vulnerabilities 41/41/41·체인 0행·사람용 쓰기 권한 0·v2 기록.
  운영에 남은 시험 사용자·세션 0(검증절은 ROLLBACK).
- 적용 뒤(00:17~00:32): job_runs 가 alertpoll 8 · threatlink 2(임베딩 UPDATE 포함) · synth 1(이벤트·조치 INSERT) · healthcheck 1 · pgbackrest_check 1 · auditverify 1 · refresh_risk 1 · archive_audit 1(archived=0) — **전부 exit 0**.
  refresh_risk(매시 05분)·archive_audit(매일)·auditverify 는 손으로 1회씩 실행. 새 v2 감사 행 4(app_user_id 없음 — 잡), v1 8,791, 체인 0행.
  healthcheck 00:30 **8개 OK**, dockerwatch 00:22·00:27 4개 OK, 대시보드 healthy·재시작 0·예외 0. DB 로그 ERROR 4건은 모두 검증절의 의도된 거부.
  **최신 시점 드릴**: 00:17·00:18 은 적용 직후라 WAL 이 아직 보관 전이어서 마이그레이션 44개 상태로 복원(성공). 00:29 드릴 — **마이그레이션 47개**, 체인 0, vector·HNSW OK, RTO 2.1초, RPO≈275초.

- **CI**: `e4734b1` run 51807732856 성공(4분 35초) — 빈 DB 에 V001~V047 적용 47 · 미적용 0 · drift 0, pytest 303 passed.

#### 토큰이 남을 수 있는 경로 (db-test 에서 확인)
- **서버 로그**: svc_api 로 토큰이 든 문장에서 오류 → 로그에 토큰 없음. 같은 문장을 postgres 로 → 로그에 토큰 있음. → role 기본값(`log_min_error_statement=panic` 등)이 막는다.
- **`pg_stat_activity`**: **svc_api 의 다른 연결이 실행 중인 SQL 원문(토큰 포함)을 본다** — API 에 SQL 주입이 있으면 다른 사용자 토큰을 훔칠 수 있는 경로.
  막는 법(2-2): 토큰을 **서버 측 바인드 파라미터**(psycopg 3 / asyncpg)로 보내 `$1` 로만 보이게. psycopg2 는 문자열에 끼워 넣어 안 된다. (시험용으로 db-test 클러스터의 svc_api 에만 임시 비밀번호를 줬다가 바로 지움)
- 감사 로그엔 사용자 번호만(토큰 없음 — pytest), `pg_stat_statements`·`auto_explain` 없음.
- 클라이언트가 받는 오류 DETAIL("Failing row contains …")은 DB 가 막을 수 없다 — svc_auth 는 해시를 읽을 수 있어 포함될 수 있음. API 가 DB 오류 상세를 로그·응답에 넣지 않아야 한다.

#### 확인해서 보고만 (고치지 않음)
- **`fn_current_dept()` 우회 — 있다.** db-test(V047 스키마)에서 dept_dev 로 `set_config('app.department','인프라팀')` → 이벤트 14건(개발팀) → 16건(인프라팀), 자산도 인프라팀만.
  `rls_role_department` 에 없는 부서(보안팀 등)도 이름만 알면 볼 수 있다. 사용처: dept_* 정책(p_assets_dept_scope 는 식을 직접, p_events·p_responses_dept_scope 는 fn_current_dept)
  과 V006·V015 의 예시 주석뿐 — 코드(스크립트·대시보드)에서 이 설정을 넣는 곳은 없다.
  **고치는 법**: 새 V### 에서 `fn_current_dept()` 를 `rls_role_department` 매핑만 쓰게 바꾸고, p_assets_dept_scope 를 `department = fn_current_dept()` 와 같은 식(설정값 없이)으로 다시 만든다.
  dept_* role 을 2단계 뒤에도 남길지(→ API 로 대체)와 함께 정하면 된다.
- **security_invoker 가 아닌 뷰·매트뷰 8개**(소유자 권한 → RLS 우회). 부서 담당자에게 열리면 새는 것:
  - `vw_asset_risk_score`·`mv_asset_risk_score`: 전 부서 자산 이름·종류·부서·중요도·취약점 수·최대/평균 CVSS·위험 점수.
  - `vw_asset_vuln_summary`: 전 자산 이름과 열린/전체 취약점 수.
  - `vw_open_high_risk_events`: 전 부서 고위험 이벤트(자산 이름·유형·심각도·시각).
  - `vw_event_threat_matches`: 전 이벤트 설명·심각도·시각과 매칭된 위협 보고서·과거 이벤트 설명.
  - `vw_cvss_nvd_mismatch`·`vw_cvss_severity_mismatch`·`vw_priority_vulnerabilities`: 취약점 기준 정보(CVE·점수·EPSS·자산 수) — 부서별 정보는 적지만 `open_on_assets` 로 전체 규모가 보임.
  지금은 dept_*·svc_api 어느 쪽에도 주지 않았다. API 에 필요하면 security_invoker 로 새로 만든다.

#### 지시서와 다르게 한 것 / 해석
- **REPEATABLE READ 이상에서 감사 대상 쓰기 거부** — advisory lock 만으로는 그 격리 수준에서 체인이 갈라질 수 있어 추가.
- **잠금을 문장 시작(BEFORE STATEMENT)에서** — 행 트리거에서만 잡으면 교차 행 교착이 생겨서. 행 트리거에서도 다시 잡는다(재진입, 비용 없음).
- **비밀번호 해시 PHC 형식 CHECK** — 평문이 실수로 들어가는 것을 막으려고 추가(알고리즘은 정하지 않음 — 2-2).
- **svc_auth 에 사용자 관리 쓰기(app_users INSERT/UPDATE)는 주지 않음** — 사용자 관리는 2-2 범위라 그때 role 과 함께 정한다.
- **MANAGER·DEPT_USER 가 2단계 인증을 켠 경우의 필수 판정**은 2단계 인증 정보가 생기는 2-2 로 미룸(지금은 ADMIN·ANALYST 만 필수).
- 검증 role 4개에 `audit_log_archive` SELECT 를 줌 — 검증 함수가 invoker 권한이라 하나의 체인을 검증하려면 필요(이미 audit_log 를 읽는 role 들).

### 2026-12-25 KST — 운영기반(1-6): 놓친 일일·주간 잡 자동 실행

지시서 `reports/prompts/1-6_놓친작업_자동실행.md`. 사용자 결정: 밀린 작업 자동 실행을 먼저 넣고 2단계로 간다. 새벽 일정은 그대로.
**결과: 배포(23:01) 뒤 손대지 않고 첫 확인(23:10)에서 밀려 있던 8개 잡이 1번씩 자동 실행, 전부 exit 0.**

#### 시작 전 밀린 상태 (22:52, 손으로 돌리지 않음)
- 맥이 12-25 새벽(02:00~05:15)과 낮에 잠들어 그날 일일 잡이 하나도 돌지 않았다(`pmset` 마지막 완전 깨어남 22:45:55). 손으로 돌리지 않고 기록만 함.
- 밀린 것 8개: scheduler 의 archive_audit·purge_job_runs·auditverify(마지막 성공 12-25 00:00) · backup·nvd_sync·epss·nvd_watch(00:10), backup 컨테이너의 pgbackrest_diff(00:00).
  pgbackrest_full·pitr_drill 은 마지막 예정(일 12-20) 이후 00:08 성공 → 밀리지 않음.

#### 구현
- **`scripts/catchup.sh`** (`plan`·`run`) + **`scripts/catchup_plan.sql`**: scheduler·backup 컨테이너가 각자 crontab 에서 `*/10` 으로 돈다. 자기 crontab 의 대상 잡만 맡는다
  (scheduler 7개, backup 3개). 예정 시각은 crontab 줄을 awk 로 읽어(분·시·요일; 일·월이 `*` 가 아니거나 분·시가 숫자가 아니면 거부) SQL 에 넘긴다 — 코드에 시각을 적지 않음.
  판정은 SQL(`svc_jobmon`, `job_runs` 읽기만): 가장 최근 예정 시각 이후 성공이 없으면 `due`. 여러 번 놓쳐도 1회. 예정 뒤 15분은 `wait_regular`(정기 실행 몫).
  full 이 밀렸으면 diff 는 `covered_by_full`, full 이 diff 예정 뒤에 성공했으면 diff 도 충족. 순서: scheduler 는 backup 먼저 + crontab 순, backup 은 pitr_drill → full → diff.
- **재시도**: 실패 뒤 1시간(`retry_wait`), 예정 1회당 밀린 실행 실패 최대 3번(`gave_up`, 이후 헬스체크 알림에 맡김). 정기 실행 실패는 간격만 지키고 횟수에 안 넣는다.
  nvd_sync·nvd_watch·epss 는 TCP 443 연결 확인 뒤 실행, 안 되면 횟수 안 쓰고 다음 확인으로 미룸(깨어난 직후 네트워크·dark wake 대비).
- **`run_job.sh`**: 잡별 `flock` 잠금(`/tmp/run_job_locks/<잡>.lock`). 이미 실행 중이면 `[잡] 이미 실행 중 — 건너뜀` + exit 0, `job_runs` 기록 없음.
  잡 프로세스엔 잠금 fd 를 넘기지 않는다(`9<&-`). 밀린 실행은 `RUN_KIND=catchup` → message 첫 줄 `[catchup] 예정 <시각>`, 로그 `(밀린 실행, 예정 …)`. 스키마 변경 없음.
- **`healthcheck.py`**(container 모드): 맥 sysctl 이 컨테이너에서 안 보여 `job_runs` 공백(15분 이상 아무 잡도 안 끝남) 뒤 재개 시각을 '깨어남' 으로 본다. 유예 60분 동안
  `jobs` 의 '오래됨'·backup 나이·신선도만 SKIP. 실패한 실행·기록 없음은 유예 없이 FAIL, 60분 뒤엔 오래된 것도 FAIL, 지금도 공백 중이면 유예 없음.
- 끄기: `.env` 에 `CATCHUP_DISABLED=1` → `docker compose up -d scheduler backup`. compose: 워커 이미지 `1-6`(1-5·1-4 이미지는 남김), backup 에 catchup 2개 파일 읽기 전용 마운트.
- 문서: `RUN_ORDER.md` 스케줄러 절에 「밀린 잡 자동 실행」(동작·대상·재시도·끄기·판정 보기).

#### 시험
- **pytest 215개 통과**(`run_tests.sh`, 기존 189 + 26). 판정: 매일·요일·자정 경계, 밀림, 1회, 15분, full/diff, 재시도 간격·한도·정기 실패, crontab 외 시각 없음, 지원 안 하는 일정 거부.
  실행: 순서, 1회, full 이 대신한 diff 생략, 네트워크 없을 때 미룸, 끄기. 잠금(워커 이미지 안 `flock`): 같은 잡 건너뜀·다른 잡 무관·끝나면 풀림·catchup 중복 건너뜀.
  헬스체크: 재개 계산 3, 유예 안 SKIP/유예 뒤 FAIL/정보 없으면 FAIL, 실패·기록 없음은 유예 중에도 FAIL. `ci_worker_smoke.sh`(1-6 이미지) OK.
- **실제(배포 23:01:31, 손으로 돌리지 않음)** — 23:10 첫 확인:
  | run_id | 잡 | 시작 | 걸린 시간 | exit | message 첫 줄 |
  |---|---|---|---|---|---|
  | 1737 | pgbackrest_diff | 23:10:00 | 1초 | 0 | `[catchup] 예정 2026-12-25 02:00` (diff 66.4MB, `20261225-000759F_20261225-231000D`) |
  | 1738 | backup | 23:10:00 | 5초 | 0 | `[catchup] 예정 2026-12-25 03:30` |
  | 1739 | archive_audit | 23:10:05 | 0초 | 0 | `[catchup] 예정 2026-12-25 03:00` |
  | 1740 | purge_job_runs | 23:10:05 | 0초 | 0 | `[catchup] 예정 2026-12-25 03:10` |
  | 1741 | auditverify | 23:10:05 | 0초 | 0 | `[catchup] 예정 2026-12-25 04:00` |
  | 1744 | nvd_sync | 23:10:05 | 2분 | 0 | `[catchup] 예정 2026-12-25 04:30` |
  | 1745 | epss | 23:12:05 | 1초 | 0 | `[catchup] 예정 2026-12-25 05:00` |
  | 1746 | nvd_watch | 23:12:06 | 44초 | 0 | `[catchup] 예정 2026-12-25 05:15` |
  직후 `plan`: 10개 모두 `done`. (전: 위 「밀린 상태」 표, 후: 이 표)
- **동시 실행**: scheduler 에서 `backup` 을 1초 간격으로 2번 → 두 번째 `이미 실행 중 — 건너뜀`, exit 0, `job_runs` 는 1건(run 1749)만. 운영 잠금 파일을 잡아 둔 채 `refresh_risk` → 즉시 건너뜀, 기록 수 44→44.
- **재시작**: 23:13:43 `docker compose restart scheduler backup` → 23:20 확인에서 실행 0건(재시작 뒤 `[catchup]` 기록 0).
- **헬스체크**: 23:30 정기 실행 — 7개 OK + `fresh_match` SKIP("깨어난 지 43분 — 밀린 잡 대기", 재개 시각은 job_runs 공백으로 계산), 복구 알림 2건(jobs·fresh_sim).
  23:42 `--dry-run`(threatlink 23:40 뒤) — **8개 전부 OK**.
- **dockerwatch**: 23:07~23:37 매회 4개 OK.
- **CI**: `dd9663b` run 51801467528 성공(5분 28초) — 적용 44 · 미적용 0 · drift 0, pytest 215 passed(잠금 시험 포함, 워커 이미지 1-6).

#### 확인만 (바꾸지 않음)
- **Docker 로그인 항목**: `osascript`(System Events) 로그인 항목 목록에 **Docker 가 있다**(SKCertService, RunCat, Docker, Spectacle, 카카오톡) — 12-25 00:00 확인 때는 없었다. Docker `AutoStart: true`.
  `sfltool dumpbtm` 은 이번엔 300초 안에 끝나지 않아 활성(enabled) 표시는 다시 확인하지 못했다 → 다음 재시동 뒤 Docker 가 저절로 뜨는지로 확인.
- **대시보드**: `security-db-dashboard` healthy, 재시작 0, 22:40 이후 로그에 예외 0. DB 로그에 `svc_dashboard` 가 scram-sha-256 + TLSv1.3 으로 접속(22:49:26, 사용자 로그인 직후). 비밀번호는 묻거나 찾지 않음.

#### 관찰
- 배포 전 22:58·23:00 헬스체크(옛 코드)는 깨어난 직후 synth·fresh_sim·fresh_match 오래됨으로 FAIL 알림을 보냈다 — 이번 유예가 막으려는 경우. 23:30 에는 복구 2건(jobs·fresh_sim).
- 깨어난 직후 supercronic 이 멈췄던 타이머를 늦게 쏘는 것으로 보인다(refresh_risk 22:54, healthcheck 22:58 — 정시가 아님). synth 는 18:27 뒤 23:25 정기 실행까지 없었다. 짧은 주기 잡이라 대상 밖, 기록만.

#### 지시서와 다르게 한 것 / 해석
- **backup 컨테이너 순서 = pitr_drill → full → diff**: 지시서 "backup 을 먼저" 는 scheduler 의 pg_dump `backup` 으로 해석, backup 컨테이너는 1-5 보완 의도(새 full 전에 드릴)에 따랐다.
- **catchup 확인 자체는 `job_runs` 에 기록하지 않음**(10분마다 쌓이지 않게) — 컨테이너 로그에만. 밀린 잡이 실제로 돌면 그 잡은 기록된다.
- **동시 실행 시험에 실제 `backup` 1회 추가 실행**: 짧은 잡은 겹치지 않아(0.3초에 끝남) 5초 걸리는 pg_dump 로 겹침을 만들었다 — 덤프 1개(`security_db_20261225_231337.dump`)가 늘었다.

### 2026-12-25 KST — 운영기반(1-5B): 컨테이너 DB 로 최종 전환

지시서 `reports/prompts/1-5_최종전환.md` B·C. 사용자 요청(2026-12-24 23:59): 일일 잡 보충 → Docker 정지 원인 기록 → B-0 재점검 → 충족하면 B·C, **01:15 까지 B-1 을 못 시작하면 전환하지 않음**.
**결과: B-1 시작 00:06:39, 서비스 중단 00:06:39~00:07:59(1분 20초), 이름 바꾸기 00:07:23. 운영 DB 는 이제 컨테이너 `db`(5434).**

#### 1) 최근 24시간 성공 기록이 없던 잡 1회씩 (00:00~00:03)
- 원인: 12-24 00:44~10:19 Docker 정지로 그날 02:00·03:00~05:15 정기 잡이 돌지 않았다. healthcheck 는 18:30 부터 `backup` FAIL(마지막 덤프 12-23 16:15, 기준 26시간) — 12-24 00:30~23:30 healthcheck 실패 15건은 모두 이 원인 또는 이미 기록된 원인(run 1036: 드릴 1033, 1056·1077: Docker 정지).
- 실행(정기 순서): `pgbackrest_diff`(`20261223-114245F_20261225-000036D`) · archive_audit(archived=0) · purge_job_runs(purged=0) · backup(30,433,559 B) · auditverify · nvd_sync · epss · nvd_watch — **8개 전부 exit 0**.
- 바로 healthcheck 수동 1회(00:03:31): **8개 전부 OK**, 복구 알림 2건(backup·jobs) 발송.

#### 2) 12-24 00:44 Docker 정지 원인 · 자동 시작 설정 (설정은 바꾸지 않음)
- **원인: macOS 자동 업데이트(27.2.1 → 27.3.1) 재시동.** `softwareupdated` 가 00:40 에 준비, Docker Desktop 이 `[ELECTRON] before-quit`(12-23T15:44:07Z = 00:44:07 KST)으로 정상 종료, `last`: `reboot 00:48`, 로그인 00:50. 설치 기록 `macOS 27.3.1 2026. 12. 24. 00:50`. `/Library/Preferences/com.apple.SoftwareUpdate`: `AutomaticallyInstallMacOSUpdates = 1`, `AutomaticDownload = 1`, `CriticalUpdateInstall = 1`.
- **재시동 뒤 Docker 가 뜨지 않은 이유: 로그인 항목이 꺼져 있다.** Docker 설정(`settings-store.json`)은 `AutoStart: true` 지만, macOS 로그인 항목(`sfltool dumpbtm`)의 `/Applications/Docker.app`(`2.com.docker.docker`)은 **`disabled`**. `osascript` 로그인 항목 목록에도 Docker 없음. 10:19 에 `reason: 'open-tray'`(사람이 연 것)로 시작됨.
- 영향: 9시간 35분 동안 컨테이너 잡·WAL 보관·백업 정지(Homebrew launchd 쪽은 로그인 뒤 정상). dockerwatch 가 00:51 에 FAIL 알림 1건, 10:23 복구 알림.
- 사용자 조치(제안만): 시스템 설정 → 일반 → 로그인 항목 에서 Docker 켜기(또는 Docker Desktop 설정의 "Start Docker Desktop when you sign in" 을 껐다 켜서 다시 등록). macOS 자동 설치를 끄거나 설치 시각을 정할지는 선택.

#### 3) B-0 재점검 (00:00~00:06)
| 조건 | 결과 | |
|---|---|---|
| 맥 디스크 여유 40GB 이상 | 97.3 GB | ✅ |
| 그림자 운영 24시간 이상, 설명되지 않는 실패 0 | 12-23 00:14 부터 누적 약 38시간(Docker 정지 9.5시간 제외), 10:19 재개 뒤 연속 13시간 45분. 최근 24시간 실패 16건(healthcheck 15 + pitr_drill 1033) 모두 원인 기록됨. 놓친 일일 잡은 1) 에서 보충·성공. launchd 8종 last exit 0 | ✅ (판단 아래) |
| 컨테이너 헬스체크 OK, 직전 백업·최신 시점 드릴 성공 | 헬스체크 8개 OK(00:03). 직전 백업 diff 00:00:36 성공. **최신 시점 드릴 00:04 run 1649 성공** — RTO 1.9초, RPO≈262초, WAL 2개, /drill 최대 12%, 무결성 4항목 OK | ✅ |
| A·V044 완료, CI 성공, 재예행연습 0건 | `b4dda63` run 51492241132 · `a4c5ae2` run 51493149548 성공. 재예행연습 0건(1-5B 준비) | ✅ |
- 그림자 비교(00:04 `shadow_snap.sh`): security_events Homebrew 3,759 / 컨테이너 3,818 · event_threat_matches 11,343 / 11,520 · audit_log 8,768 / 8,909 · alert_log 190 / 194 — 앞선 라운드와 같은 양상.
- **판단**: 지시서의 "24시간 이상" 을 누적으로 봤다. 연속 24시간은 아니지만 끊긴 원인(OS 재시동)이 밝혀졌고, 그 사이 놓친 잡을 다시 돌려 모두 성공했다.

#### B-1 멈추기 (00:06:29~00:06:39)
- 직전 확인: launchd 7종 PID 없음(실행 중 아님), 두 `security_db` 접속 0, 마지막 잡 alertpoll 00:06:00 종료.
- launchd 7종 `launchctl bootout gui/501/…` → plist 7개를 `~/Library/LaunchAgents/disabled_security_db/` 로 이동. dockerwatch 는 남김.
- `docker compose stop dashboard scheduler backup` → 3개 exit 0(00:06:39). 정지 뒤 접속 Homebrew 0 / 컨테이너 0.

#### B-2 옮기기 (00:06:53~00:07:23)
| 단계 | 결과 |
|---|---|
| 1. 최종 덤프 | Homebrew 스냅샷 `00000003-0000271D-1` 로 지문 + `pg_dump -Fc` 3.0초 → `db_backups/cutover_20261225/`(700): `security_db_homebrew_final.dump` 29,889,181 B · `fingerprint_homebrew_final.tsv`(108항목) · `SHA256SUMS`, 파일 400 |
| 2. 복원 | `createdb -T template0 -E UTF8 --locale=en_US.utf8 security_db_new` → `pg_restore --no-owner --exit-on-error` 2.1초, rc 0 |
| 3. 비교 | Homebrew ↔ 새 DB: **105항목 차이 0**(행 수 19개 테이블·시퀀스·최대 id·구조·권한 `relacl`·기본 권한·RLS·해시체인 0행·마이그레이션 44·체크섬·벡터 상위 3 `4:0.768132 2:0.716601 8:0.683212`·HNSW valid·DB 권한·DB 설정). 소유자 3항목만 summer → postgres(의도). 새 DB ↔ 그림자 DB: 데이터 항목 빼고 **76항목 차이 0** |
| 4. job_runs | 그림자 DB → 새 DB(`--data-only`, 시퀀스 포함): **1,649행 · max 1651 · 시퀀스 1651 · md5 같음** |
| 5. 이름 | `security_db` → **`security_db_shadow_20261225`**, `security_db_new` → `security_db`(접속 0 확인 후) |

#### B-3 다시 켜기와 확인 (00:07:29~00:11)
- backup → scheduler → dashboard 순서로 시작(dashboard healthy).
- pgBackRest full `20261225-000759F`(1.8초) → **최신 시점 드릴 성공**: 행 수 security_events 3,759 · audit_log 8,768 · event_threat_matches 11,343 · responses 1,137 = **Homebrew 최종 값과 같음(새 DB 내용 복원 확인)**, RTO 2.0초, RPO≈3초.
- nvd_sync → epss → nvd_watch, 그리고 backup(pg_dump, 새 DB 내용으로 Docker 밖 사본 29,977,729 B) — 서비스 role 로 전부 exit 0.
- healthcheck 00:10:53 **8개 전부 OK**, dockerwatch(즉시 실행) **4개 OK**. 전환 뒤 job_runs 9종 실패 0.
- 서비스 중단 1분 20초가 dockerwatch 5분 주기 사이에 있어 알림 0건.

#### B-4 Homebrew `security_db` 잠그기
- `ALTER DATABASE security_db SET default_transaction_read_only = on`(5432). 새 세션: `UPDATE`·`CREATE TABLE`·`nextval()` 모두 `cannot execute … in a read-only transaction`. `pg_isready` OK, 다른 DB 6개 그대로, DB 단위 설정은 `security_db` 한 줄만 추가.
- 잠금은 세션에서 풀 수 있다는 점, V045~ 는 컨테이너에만, 5432 기본 접속 주의 → `RUN_ORDER.md` 맨 앞 「운영 DB 는 컨테이너」.
- `migrate.py status`: 컨테이너 44·0·0, Homebrew 44·0·0. `sql/schema_dump.sql` 을 컨테이너 기준으로 재생성 — 차이는 서버 버전 줄과 CHECK 제약 10개의 표기(`ARRAY[...]::text[]` → `ARRAY[(...)::text]`, 같은 뜻 — 덤프 복원 시 다시 파싱된 결과)뿐.

#### B-5 되돌리기 · 정리 후보
- `RUN_ORDER.md` 「최종 전환 (1-5B)」: 되돌리기 순서(컨테이너 덤프 → 잠금 해제 → plist 복귀·bootstrap → 확인 → dockerwatch 대상 조정), **전환 뒤 컨테이너에 쌓인 데이터는 빠진다**는 경고, 7일 뒤 정리 후보 표(`security_db_shadow_20261225`, 비활성 plist, Homebrew `security_db`, 볼륨 `security-db_backups`, 이미지 `security-db/worker:1-4`, Homebrew 시절 덤프). 아무것도 지우지 않았다.

#### C. 문서
- PROJECT_LOG 「현재 상태」 전체 갱신(1단계 완료 기준, 해결된 한계 / 남은 한계 구분).
- README: 사전 요구사항·퀵스타트를 `docker compose` 기준으로, 「주요 스크립트 / 자동화」를 compose 서비스 4개 + dockerwatch 로, 문서 지도·보안 주의사항 갱신, pytest 개수 189.
- RUN_ORDER: 맨 앞 운영 접속 안내, launchd·병행 운영·스케줄러 절에 "전환 전 기록" 표시(launchd "해제" 예시의 `rm` 금지 표시), 1-5A 절 문구, 「최종 전환 (1-5B)」 절.

#### 지시서와 다르게 한 것 (이유)
1. **그림자 운영 24시간을 누적으로 판단** — 위 3) 판단.
2. **최종 덤프 스크립트의 `createdb` 옵션 오류로 한 번 멈춤** — `-d postgres` 는 createdb 옵션이 아니라 2단계 시작에서 실패(DB 는 만들어지지 않음). 1단계 덤프는 이미 끝나 있어 `--maintenance-db=postgres` 로 고쳐 2단계부터 이어 했다. 멈춘 사이(약 10초)에도 쓰기는 모두 정지 상태였다.
3. **연습 덤프 1개를 지움** — B-1 전 스냅샷 스크립트를 시험하려고 scratchpad 에 만든 Homebrew 덤프(29,889,181 B, 600)를 확인 뒤 `rm` 했다. "덤프를 삭제하지 않는다" 규칙에 어긋난다. 운영·백업 폴더의 파일이 아니고 같은 내용의 최종 덤프가 `cutover_20261225/` 에 있지만 기록해 둔다.
4. **이전 세션 scratchpad 가 사라져 보조 스크립트(`c5434.sh`, `shadow_snap.sh`)를 다시 만듦** — 내용은 1-3·1-5A 와 같다(비밀번호는 `.env` 에서 읽고 출력 안 함).
5. **전환 직후 pg_dump `backup` 도 1회** — 지시서 B-3 목록엔 없지만 Docker 밖 사본이 그림자 DB(옛 내용)로 남아 있어, 새 DB 내용으로 하나 만들었다.
6. **B 커밋에 CI 결과를 넣지 않고 별도 커밋** — 지시서 C 대로.

#### CI 결과
- run **51612719116 성공**(커밋 `6ba5dce`, 4분 37초): crontab 2개 valid, 빈 DB 재현 **적용됨 44 · 미적용 0 · drift 0**, pytest **189 passed**.

#### 사용자가 할 일
- **Docker 로그인 시 자동 시작 켜기** — 시스템 설정 → 일반 → 로그인 항목 에서 Docker 허용(지금 `disabled`). 다음 OS 자동 업데이트 재시동 때 같은 정지가 생긴다.
- **대시보드 비밀번호 설정** — `python scripts/set_dashboard_password.py` → `.env` 에 `DASHBOARD_AUTH_HASH_SECRET_FILE=./secrets/dashboard_auth_hash` → `docker compose up -d --force-recreate dashboard`. 지금은 열리지 않는다(fail-closed).
- `secrets/pgbackrest_cipher` 를 비밀번호 관리자에 보관(1-4 부터).
- (선택) macOS 자동 업데이트 설치 시각 관리.

### 2026-12-24 KST — 운영기반(1-5 보완): 복원 드릴 WAL 누적 수정 + 백업 직전 드릴

지시서 `reports/prompts/1-5_보완_복원드릴.md`. 바로 아래 항목(run 1033)의 결함을 고쳤다. **전환(B)은 시작하지 않았다.**
사용자 결정(2026-12-24): 결함을 고치고, 정기 드릴을 백업 직후가 아니라 **백업 직전**으로 옮긴다.

#### 한 일
- `scripts/pitr_drill.sh`
  - 임시 서버에 `max_wal_size=128MB`, `checkpoint_completion_target=0` — 재생 중 restartpoint 가 자주, 바로 끝나 지난 WAL 이 지워진다. `/drill` tmpfs 는 1 GiB 그대로.
  - 복구 대기 중 임시 서버가 죽으면 바로 실패(전에는 10분 대기). 실패 때 사용량 한 줄 + 서버 로그 마지막 부분(pgBackRest·재생 반복 줄 제외)을 남긴다.
  - 결과에 `재생 WAL N개, restartpoint N회, /drill 최대, pg_wal 최대` 한 줄. `/drill` 80% 초과 시 ⚠.
  - `--set <백업 라벨>` 선택 옵션(라벨 형식만 허용, 저장소에 없으면 복원 전에 실패). 없으면 전과 같다.
  - 정리할 때 작업 디렉터리가 `/drill/data` 인 프로세스가 모두 끝난 것을 확인하고 지운다(postmaster 만 죽은 경우 대비).
- `deploy/backup/crontab`: `pitr_drill` 일 02:40 → **일 01:20**. `docker compose restart backup` 으로 반영. healthcheck.py·run_job.sh·compose.yaml 은 주석만 수정.
- `sql/RUN_ORDER.md` 「백업과 시점 복구」: 원인·수정·새 시각·`--set`·실제 복구 때 필요한 공간.

#### 설정을 고른 근거 (12-23 11:42 full 부터 최신까지, 임시 사본으로 측정, 사용량은 0.2초 간격 표본)
| 임시 서버 설정 | 재생 WAL | restartpoint | /drill 최대 | pg_wal 최대 | 결과 |
|---|---|---|---|---|---|
| 기본(수정 전) | 58 | 0 | 1,024 MiB (100%) | 932 MiB | 실패 — run 1033 재현 |
| max_wal_size=128MB | 168 | 35 | 301 MiB | 211 MiB | 성공 |
| + min_wal_size=32MB, wal_recycle=off | 168 | 35 | 291 MiB | 200 MiB | 성공 |
| **max_wal_size=128MB + checkpoint_completion_target=0 (채택)** | 168 | 27 | 245 MiB | 123~128 MiB | 성공(2회) |
| 네 가지 모두 | 168 | 27 | 222~244 MiB | 112~118 MiB | 성공(2회) |
- `min_wal_size`·`wal_recycle` 은 표본 오차 수준의 차이라 넣지 않았다.
- **하루치(약 290개)도 1 GiB 안에 든다고 판단**: 채택 설정에서 재생 43개 → 204 MiB, 110개 → 237, 127개 → 228, 168개 → 245. WAL 이 4배가 돼도 41 MiB 늘었고 DB 크기 증가가 섞여 있다. 290개를 실제로 재생해 본 것은 아니다.
- 남는 조건: restartpoint 는 WAL 안의 체크포인트 기록에서만 생긴다. 운영에서 체크포인트 사이에 대량 쓰기(운영 `max_wal_size` 1 GB)가 있으면 그만큼 쌓일 수 있고, 이때는 80% 경고나 실패로 드러난다.

#### 시험
| 시험 | 결과 |
|---|---|
| 최신 시점, 12-23 11:42 full(`20261223-114245F`)부터 | 성공. WAL 169개, /drill 최대 237 MiB(23%), RTO 8.7초, 무결성 4항목 OK. **동시에 `pgbackrest check` 실행 → 둘 다 성공** |
| 최신 시점, 기본(최근 diff) — `run_job.sh` | 성공. WAL 167개, 최대 256 MiB(25%), RTO 7.6초. **job_runs run 1050 exit 0** |
| 시각 지정 `2026-12-23 21:30:00+09`(백업에서 9시간 48분 뒤) | 성공. WAL 127개, 최대 228 MiB(22%). 운영과 대조: security_events 는 복원본의 최대 id 4275 까지 3,705건으로 일치, 21:30 이후 job_runs 0건. 운영의 21:30:00 행 2개(run 905·906)는 21:30:00.46 이후 커밋이라 빠진 것이 맞음 |
| 재생 중 드릴 서버 강제 종료(2회) | 1~2초 안에 exit 1, `/drill` 0%·남은 프로세스 없음. `/drill/data/postmaster.pid` 이면서 작업 디렉터리가 `/drill/data` 인 프로세스만 종료했고, 운영 db 는 계속 healthy |
| 잘못된 라벨(형식 오류 3종, 저장소에 없는 라벨, 값 없음, 모르는 옵션) | 전부 복원 전에 exit 1, `/drill` 비어 있음 |
- 의도적 실패는 `run_job.sh` 를 거치지 않고 `pitr_drill.sh` 를 직접 실행해 **job_runs·알림에 남지 않았다.**
- pytest(`scripts/run_tests.sh`): **189 passed**.
- 헬스체크·알림: 10:30(run 1056) FAIL → 11:00(run 1077) FAIL → **11:30(run 1099) 전부 OK**. 10:30 부터 `pitr_drill` 은 실패 목록에서 빠졌고, 남은 FAIL(`refresh_risk`·`healthcheck` 의 실행 공백, `fresh_match`)은
  Docker 가 00:44~10:19 에 멈춘 탓이라 잡을 따로 돌리지 않고 정기 실행으로 풀리기를 기다렸다. 00:30 에 드릴 실패로 나간 `[jobs]` FAIL 알림의 **복구 알림이 11:30 에 Discord 로 발송**됐다.
- 01:20 시작이면 10초 안팎에 끝나 02:00 전체 백업과 겹치지 않는다.

#### 실제 복구(새 볼륨) 때 필요한 공간
- 재생할 WAL 전체만큼은 필요 없다. 운영과 같은 `max_wal_size` 1 GB 로 WAL 169개(2.6 GB)를 재생하니 pg_wal 최대 1,008 MiB, 합계 1,119 MiB. → **DB 크기 + 약 1 GB 이상**, 여유로 2 GB 이상(RUN_ORDER 에 기재).

#### 지시서와 다르게 한 것 (이유)
1. **복구 공간 측정에 일회용 컨테이너를 썼다** — `/drill` 은 1 GiB 라 잴 수 없어, compose 설정을 바꾸지 않고 `docker compose run --rm` 에 4 GiB tmpfs 를 따로 붙였다. 정기 드릴의 tmpfs 는 키우지 않았다. 볼륨은 만들거나 지우지 않았다.
2. **12-24 02:00 정기 diff 는 돌지 않았다** — Docker 가 00:44~10:19 에 멈춰 있었다. 그래서 WAL 이 쌓인 조건이 그대로 남아 있었고, 가장 최근 백업은 여전히 12-23 11:42 diff 다.
3. healthcheck 는 판정 기준이 주기(7일)라 코드 변경 없이 주석만 고쳤다. 워커 이미지는 다시 빌드하지 않았다(실행 내용이 같다).

#### CI 결과
- run **51492241132 성공**(커밋 `b4dda63`): 빈 DB 재현 **적용됨 44 · 미적용 0 · drift 0**, pytest **189 passed**. 드릴 자체는 CI 에서 돌지 않는다(위 로컬 시험이 근거).

#### B-0 현재 상태 (참고 — 전환 전에 지시서대로 다시 점검한다)
| 조건 | 2026-12-24 11:30 | |
|---|---|---|
| 맥 디스크 여유 40GB 이상 | 96.0 GB | ✅ |
| 그림자 운영 24시간 이상, 설명되지 않는 실패 0 | 누적 24시간은 지났다. 12-23 11:43 이후 실패 9건은 모두 원인이 있다(489·492·493·494·496·1033, 1033 때문에 FAIL 한 healthcheck 1036, Docker 중단 때문에 FAIL 한 healthcheck 1056·1077). **다만 00:44~10:19 에 Docker 가 멈춰 그 사이 정기 잡(02:00 diff, 03:30 backup 등)이 돌지 않았다** | 재점검 필요 |
| 컨테이너 헬스체크 OK, 직전 백업·최신 시점 드릴 성공 | 최신 시점 드릴 성공(run 1050). 직전 백업은 12-23 11:42 성공. 헬스체크: 11:30 에 8개 항목 모두 OK(run 1099) | ✅ |
| A 전체·V044 완료, CI 성공, 재예행연습 0건 | 완료(ff8f0be). 이번 커밋의 CI 는 별도 커밋으로 기록 | ✅ |

### 2026-12-24 KST — 1-5B B-0 재점검: 최신 시점 드릴 실패로 전환 시작 안 함

지시서 `reports/prompts/1-5_최종전환.md` B-0 을 다시 점검했다. **최신 시점 PITR 드릴이 실패해 B-0 미충족 → B(전환)·C 는 시작하지 않았다.** 멈추기·덤프·복원·이름 바꾸기 등 운영 변경은 없음(launchd 7종·컨테이너 그대로).

#### B-0 점검 (2026-12-24 00:16~00:30)
| 조건 | 결과 | |
|---|---|---|
| 맥 디스크 여유 40GB 이상 | 43.1 GB (`shutil.disk_usage`, GB=10^9) | ✅ |
| 그림자 운영 24시간 이상, 설명되지 않는 실패 0 | 24시간 경과(00:14 → 00:16 점검 시작). 그 24시간 동안의 실패 6건은 1-5A 표와 같은 run(23·489·492·493·494·496, 원인 기록됨) — 설명되지 않는 실패 0 | ✅ |
| 컨테이너 헬스체크 OK, 직전 pgBackRest 백업·**최신 시점 드릴** 성공 | 컨테이너 4개 Up(db·dashboard healthy), 직전 백업 full·diff 12-23 11:42 성공, pgbackrest_check 13회 실패 0. **최신 시점 드릴(00:17, run 1033) 실패** | ❌ |
| A 전체·V044 완료, CI 성공, 재예행연습 문제 0건 | ff8f0be CI run 51282541901 성공(적용 44·미적용 0·drift 0, 189 passed), 재예행연습 0건 | ✅ |

그림자 운영 24시간 집계(12-23 00:14 ~ 12-24 00:16, 컨테이너 `job_runs` / launchd `launchctl print`):
| 잡 | 실행 | 실패 | 마지막 |
|---|---|---|---|
| alertpoll | 695 | 0 | 12-24 00:16 |
| threatlink | 140 | 0 | 12-24 00:10 |
| synth | 71 | 0 | 12-24 00:00 |
| healthcheck | 52 | 2 | 12-24 00:00 |
| refresh_risk | 24 | 0 | 12-24 00:05 |
| archive_audit · purge_job_runs · auditverify · nvd_sync · epss · nvd_watch | 각 1 | 0 | 12-23 03:16~05:47 |
| backup (pg_dump) | 2 | 0 | 12-23 16:15 |
| pgbackrest_full · diff | 각 1 | 0 | 12-23 11:42 |
| pgbackrest_check | 13 | 0 | 12-23 23:20 |
| pitr_drill | 7 | 4 | 12-23 11:46 (이 집계 뒤 00:17 run 1033 실패 — 아래) |
| launchd 8종(7종 + dockerwatch) | — | last exit code 0 전부 | 00:27 |
- 행 수(00:27 `shadow_snap.sh`): security_events Homebrew 3,687 / 컨테이너 3,726 · event_threat_matches 11,127 / 11,235 · audit_log 8,601 / 8,690 · alert_log 187 / 185 — 1-3·1-4·1-5A 와 같은 양상(두 DB 독립, 합성 이벤트만큼 차이).
- 참고: 12-24 03:30 의 scheduler `backup`, 02:00 의 pgbackrest_diff 는 아직 오지 않은 시각이라 위 표의 일일 잡은 12-23 실행분 1회씩.

#### 드릴 실패 원인 (run 1033)
- 실행: `docker compose exec -u postgres backup /deploy/scripts/run_job.sh pitr_drill`(최신 시점). 복원 후 임시 서버가 WAL 을 재생하다 `FATAL: could not extend file "base/25760/1249" … Check free disk space`(WAL 0/431DC9C8, 세그먼트 …43) 로 00:17:12 에 멈췄다.
- **`/drill` tmpfs(1 GiB)가 가득 참.** DB 는 92 MB 뿐이지만, 마지막 백업(11:42, WAL …0D 부근) 이후 12시간 반 동안 WAL 이 …A9 까지 쌓였다(`archive_timeout=300` 로 5분마다 세그먼트 전환 → 약 150개 × 16 MB ≈ 2.4 GB). 임시 서버의 `max_wal_size` 가 기본 1 GB 라, 재생 중 restartpoint 로 지워지기 전에 복원된 세그먼트가 `pg_wal` 에 1 GB 가까이 쌓였다(실패 시점 …0D→…43 ≈ 54개 ≈ 860 MB + 데이터 92 MB).
- 1-4·1-5A 의 드릴이 성공한 것은 백업 직후(4분 뒤)라 재생할 WAL 이 거의 없었기 때문. 주간 정기 드릴(일 02:40)도 full 40분 뒤라 드러나지 않았다. **백업에서 멀어질수록 최신 시점 드릴이 실패하는 결함**이다.
- 부수 결함: `pitr_drill.sh` 의 대기 반복문이 임시 서버가 죽은 뒤에도 10분을 다 기다린다(서버 종료를 감지하지 않음). 그래서 실패 판정이 00:27 에야 났다.
- 임시 데이터는 스크립트가 정리(`/drill` 0% 사용 확인). pgdata·저장소는 건드리지 않았다.
- 영향: `job_runs` 의 마지막 pitr_drill 이 실패라 다음 healthcheck(30분 주기)가 FAIL 알림(맥·Discord)을 보낸다 — **이 드릴 실패가 원인**. 성공한 드릴이 기록될 때까지 유지된다.

#### 고칠 방향 (결정 필요, 이번에 바꾸지 않음)
1. 드릴 임시 서버에 `-c max_wal_size=…`(예: 128MB)를 줘 재생 중 restartpoint 가 자주 일어나게 — 근본 수정, tmpfs 1 GiB 유지.
2. 대기 반복문에서 `pg_ctl status` 로 서버 종료를 감지해 바로 실패 처리.
3. (보조) B-0 재점검 때는 diff 백업 직후 드릴. 다만 1 없이 이것만 하면 결함이 남는다.
- 1·2 는 `scripts/pitr_drill.sh` 변경 + 드릴 재시험(최신 시점·시각 지정·의도적 실패 3종 — 1-4 방식)이 필요하다. 지시서 B 범위 밖이라 사용자 확인 후 진행.

### 2026-12-23 KST — 운영기반(1-5B 준비): 새 테이블 자동 권한 제거(V044) + 예행연습 재확인

지시서 `1-5_최종전환.md` 「B 준비」만 했다(사용자 결정 2026-12-23: 새 테이블에 사람용 role 권한을 자동으로 주지 않고 마이그레이션마다 명시 GRANT). **B-0 이후는 시작하지 않았다.**

#### V044 `V044__explicit_grants.sql`
- `pg_default_acl` 을 읽어(주인 role·스키마 하드코딩 없음) 사람용 role 3개의 테이블(r)·시퀀스(S) 기본 권한을 `ALTER DEFAULT PRIVILEGES FOR ROLE <주인> IN SCHEMA <스키마> REVOKE ALL` 로 제거. 함수(f) 기본 권한은 건드리지 않음.
- `job_runs`: security_admin **SELECT 만**, security_manager·security_analyst **없음**. 시퀀스의 사람용 권한 제거. V041 서비스 role 권한(svc_jobmon·svc_healthcheck) 유지.
- 검증절 15건: job_runs 허용·거부(security_admin 조회 ALLOW / INSERT·DELETE·TRUNCATE·nextval DENY, 나머지 둘 조회 DENY), V041 유지 2건, 기존 테이블 권한 유지 3건, **새 테이블 `v044_probe` 를 하위 트랜잭션에서 만들어 세 role 모두 권한 NONE**.
- pytest 4개 추가(기본 권한 0, job_runs 세 role, 새 테이블 자동 권한 없음, 기존 권한 유지) → `run_tests.sh` **189 passed**.

| 적용 | 적용 전 기본 권한 | 검증 | 결과 |
|---|---|---|---|
| db-test(새 DB, V001~V043 → V044, `cluster_name=security_db_test`) | `postgres` 소유 2건(r·S) | 0 / 15 FAIL | 44·0·0, 기본 권한 0 |
| 컨테이너 db 5434 | 복원된 `summer` 소유 2건 | 0 / 15 FAIL | 44·0·0, 기본 권한 0 |
| Homebrew 5432 | `summer` 소유 2건 | 0 / 15 FAIL | 44·0·0, 기본 권한 0 |

- **다른 테이블 권한 불변 확인**
  - Homebrew: 커밋돼 있던 `sql/schema_dump.sql`(V043 후·V044 전)과 적용 후 덤프의 GRANT·REVOKE·ALTER DEFAULT 문(490줄 → 483줄)을 비교. 차이는 기본 권한 4줄, job_runs 테이블 3줄(security_admin ALL→SELECT, analyst·manager SELECT 제거), 시퀀스 1줄뿐.
  - 컨테이너: 1-5A 예행연습 때 뽑은 테이블·컬럼 권한 목록(16:23, 2,044줄)과 적용 후(2,052줄)를 비교. 차이는 job_runs 에 security_admin SELECT 가 붙은 8줄뿐.
- 적용 후 두 클러스터의 job_runs ACL 은 소유자만 다르고 같다: `OWNER=arwdDxt, svc_jobmon=r, security_admin=r` / 시퀀스 `OWNER=rwU, svc_jobmon=U`.
- `sql/schema_dump.sql` 재생성(Homebrew 5432, V044 반영 — 전환 전 마지막 Homebrew 기준).

#### 예행연습 재확인 (`security_db_rehearsal`, 문제 **0건**)
- 지문 `scripts/cutover_fingerprint.sql` 에 **테이블·뷰·매트뷰·시퀀스별 권한 전체 `relacl.*`**(소유자는 OWNER, grantor 제거)와 **`acl.default`(pg_default_acl)** 를 추가해 68 → **108항목**.
- 순서·시간: Homebrew 스냅샷 지문 + `pg_dump --snapshot` 28,993,643 B **2.8초** → `createdb` 0.1초 → `pg_restore --no-owner --exit-on-error` **1.9초**(rc 0, stderr 0줄) → 지문 0.4초 → job_runs 이동 0.1초.
- Homebrew 스냅샷 ↔ 복원본: 소유자(owner.*, summer→postgres)를 빼고 **차이 0**(행 수·시퀀스·최대 id 포함).
- 복원본 ↔ 현재 컨테이너 `security_db`: 구조·권한·소유자 전 항목 **차이 0**(1-5A 의 job_runs 권한 차이 해소). 행 수는 두 DB 가 독립이라 비교 대상 아님.
- job_runs 이동: 713행·max run_id 715·시퀀스 715·내용 md5 원본과 같음.
- 연습용 DB 삭제. 연습 덤프는 scratchpad 에 600 으로 둠(삭제 안 함).

#### 지시서와 다르게 한 것 (이유)
1. **"적용 전" 권한 스냅샷을 새로 뜨지 못하고 기존 기록과 비교** — 제가 쓴 스냅샷 쿼리가 형 변환 오류(`text || "char"`)로 실패했는데, 그 뒤 명령이 그대로 이어져 5434·5432 적용이 먼저 됐다. 그래서 적용 전 기준으로 이미 있던 두 기록(Homebrew 는 커밋된 schema_dump.sql, 컨테이너는 1-5A 16:23 권한 목록 — 둘 다 V043 이후·V044 이전)을 썼다. 컨테이너 쪽 기록은 information_schema 기준이라 시퀀스 ACL 은 포함되지 않는다(시퀀스는 적용 후 relacl 로 확인).
2. **V022 의 함수 기본 권한은 "남길" 항목 자체가 없었다** — 세 클러스터 모두 `pg_default_acl` 에 함수(f) 항목이 0건. V022 의 스키마 단위 `REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC` 은 PG15 에서 항목을 남기지 않는다(V022 주석에 이미 기록, 새 함수마다 REVOKE 로 대신해 옴). V044 는 f 항목을 건드리지 않게만 했고, 이 규칙을 RUN_ORDER 「마이그레이션 작성 방법」에 적었다.
3. **db-test 적용은 run_tests.sh(검증절 생략)와 별도로 한 번 더** — pytest 스크래치 DB 는 `--skip-verify` 라 검증절이 돌지 않는다. db-test 를 띄워 새 DB 에 V001~V043 을 먼저 적용(임시 sql 폴더)한 뒤 V044 를 검증절과 함께 적용하고 db-test 를 정리했다.

#### B-0 (참고, 시작하지 않음)
- 이번에 채운 것: V044 완료, 재예행연습 문제 0건. CI 는 이 커밋 push 후.
- 남은 것: 그림자 운영 24시간(**2026-12-24 00:14** 이후, 지금 16시간 50분), 그 시점의 헬스체크·백업·드릴·디스크 재확인.

### 2026-12-23 KST — 운영기반(1-5A): 대시보드 컨테이너(V043) + 바깥 감시 + 백업 사본 + 워커 CI

지시서 `reports/prompts/1-5_최종전환.md` 의 **A 부분만** 했다. **B(최종 전환)는 시작하지 않았다** — B-0 조건을 다 채우지 못했다(아래 「B-0 점검」).

#### B-0 점검 (16:25 기준)
| 조건 | 결과 | |
|---|---|---|
| 맥 디스크 여유 40GB 이상 | 46.7 GB (`shutil.disk_usage`, GB=10^9 · `df -g` 43 GiB) | ✅ |
| 그림자 운영 24시간 이상, 설명되지 않는 실패 0 | **16시간 11분**(시작 00:14) — 24시간은 **2026-12-24 00:14** 이후. 지금까지 실패 6건은 전부 이미 원인이 기록된 것(아래) | ❌ |
| 컨테이너 헬스체크 전부 OK, 직전 pgBackRest 백업·최신 시점 드릴 성공 | 헬스체크 8개 OK(16:24), full·diff 11:42 성공, 드릴 latest 11:46 성공(run 495) | ✅ |
| A 전체 완료, CI 성공, 예행연습 문제 0건 | A 완료 · CI 는 이 커밋 push 후 · **예행연습 문제 1건**(job_runs 권한·기본 권한, 아래 A-5) | ❌ |

그림자 운영 중간 집계(00:14~16:24, `job_runs` 컨테이너 / launchd `launchctl list`):
| 잡 | 실행 | 실패 | 마지막 |
|---|---|---|---|
| alertpoll | 459 | 0 | 16:24 |
| threatlink | 93 | 0 | 16:20 |
| synth | 47 | 0 | 16:00 |
| healthcheck | 35 | 2 | 16:00 |
| refresh_risk | 16 | 0 | 16:05 |
| archive_audit · purge_job_runs · auditverify · nvd_sync · epss · nvd_watch | 각 1 | 0 | 03:16~05:47 |
| backup (pg_dump) | 2 | 0 | 16:15 (1-5A 수동 1회 포함) |
| pgbackrest_full · diff | 각 1 | 0 | 11:42 |
| pgbackrest_check | 6 | 0 | 16:20 |
| pitr_drill | 7 | 4 | 11:46 |
| launchd 7종(Homebrew) | — | exit 0 전부 | 16:25 |
- 실패 6건: healthcheck run 23(00:30, 새 기동 직후 일일 잡 기록 없음 — 1-3 기록), pitr_drill 489·492·493·494(1-4 (다) 의도적 실패 시험 + 제 스크립트 옵션 버그 — 1-4 기록), healthcheck 496(그 드릴 실패를 잡은 것 — 1-4 기록). **설명되지 않는 실패 0.**
- 행 수(16:24 `shadow_snap.sh`): Homebrew security_events 3,642 / 컨테이너 3,672 · event_threat_matches 10,992 / 11,082 · audit_log 8,494 / 8,566 · alert_log 186 / 185 — 두 DB 는 독립이라 합성 이벤트만큼 차이(1-3·1-4 와 같은 양상).

#### A-1. 대시보드 컨테이너
- **V043 `svc_dashboard`**: LOGIN NOSUPERUSER NOBYPASSRLS, `CONNECTION LIMIT 5`, `statement_timeout 30s`, **`default_transaction_read_only=on`**. 대시보드 쿼리 전수에서 뽑은 컬럼 단위 SELECT 7개 테이블 + 뷰 5개 + 뷰가 부르는 함수 2개(`fn_cvss_band`, `fn_severity_rank`) EXECUTE. 쓰기 GRANT 0. RLS 는 SELECT 전용 정책 `p_events_svc_dashboard`·`p_responses_svc_dashboard`. `security_manager` 는 바꾸지 않음.
  - 검증절 **18/18 OK**(5434·5432 각각). 적용: 컨테이너 db 5434 → Homebrew 5432 (db-test 는 pytest 가 매번 적용). 세 곳 **적용 43 · 미적용 0 · drift 0**.
  - pytest(V039 방식) 29개 추가: 속성·쓰기 권한 0, 대시보드 쿼리 16개 각각 허용, 범위 밖 12개 거부.
  - 비밀번호: `bootstrap_role_passwords.py --roles svc_dashboard` 로 5434 에만 설정(`--no-print`, `secrets/pgpass` 해당 줄만) → `--derive-roles svc_dashboard` 로 `secrets/pgpass_dashboard`(600, 1줄). Homebrew 쪽은 비밀번호 없음(trust, 쓰지 않음).
- **컨테이너**: 워커 이미지 재사용(`security-db/worker:1-5`), `streamlit run`, 비root(PID 1 uid 10001, CapEff 0), 루트 FS 읽기 전용, `cap_drop: ALL` + 5개, `no-new-privileges`, `127.0.0.1:8501` 만(`lsof` 확인), 헬스체크 healthy. `docker inspect` 환경변수에 비밀값 0(파일 경로만).
- **로그인 해시**: `SOC_DASHBOARD_AUTH_HASH_FILE`(compose secret `dashboard_auth_hash`, 없으면 빈 자리표시 파일). `scripts/set_dashboard_password.py`: getpass 2번·12자 이상·bcrypt 해시만 600 원자적 저장·gitignore 경로만.
- **시험**: 해시 없음 → "로그인 비밀번호가 설정되지 않아…", 비밀번호 칸·표 0개(열리지 않음) ✅. 일회용 난수 비밀번호(화면에 안 띄움)로 해시를 `secrets/dashboard_auth_hash_test` 에 만들어 재생성 → `_shoot_dashboard.py` **로그인 OK · 9개 섹션 전부 OK · stException 0 · stError 0** (접속 계정 표시 `svc_dashboard`). 끝나고 시험 해시 삭제 → 재생성 → 다시 열리지 않음 확인. **실제 비밀번호는 정하지 않았다 → 사용자 조치 필요.**

#### A-2. 바깥 감시 `com.security-db.dockerwatch`
- `scripts/docker_watch.py`: docker(`docker info` 20초 제한), containers(4개 running + 헬스체크 있는 것 healthy), scheduler(마지막 alertpoll 10분 — 컨테이너 db 를 `svc_healthcheck` 로 읽기), disk(20GB WARN / 10GB FAIL). 알림·중복 방지·복구·잠자기 유예는 healthcheck.py 의 함수를 import 해 재사용, WARN 단계와 "악화 시 재알림"만 추가. 재시작 명령 없음(테스트가 소스에서 확인).
- pytest 26개(가짜 inspect JSON·시각·바이트 수, 시나리오는 run_checks·notify 교체 + 임시 경로).
- **실제 감지**: 이름이 다른 임시 컨테이너 `security-db-watchtest`(네트워크 없음, `sleep`)를 감시 목록에 더해 ① 실행 중 OK → ② `docker stop` → **FAIL "security-db-watchtest exited(exit 137)"**, 알림 1건(macos·discord) → ③ 반복 실행은 알림 0 → ④ `docker start` → **복구 알림 1건**. 임시 상태·로그 파일 사용, 시험 컨테이너 삭제. 운영 컨테이너는 멈추지 않았다.
- plist 등록 → 첫 실행 16:18 **4개 OK, exit 0**. 웹훅·pgpass 는 파일 경로만 plist 에.

#### A-3. Docker 밖 백업 사본
- scheduler `backup` 잡 출력: 볼륨 `backups` → 바인드 마운트 `./db_backups/container`(700). `run_job.sh` 가 backup 잡에만 `umask 077`.
- 수동 1회 16:15: `security_db_20261223_161538.dump` 29,264,049 B · roles · backup.log 모두 **600**, `pg_restore -l` 정상, 보존정책 동작. 헬스체크 `backup` 이 새 폴더를 보고 OK. 옛 볼륨은 그대로 둠.

#### A-4. CI
- `scripts/ci_worker_smoke.sh`(로컬·CI 공용): `supercronic -test` 두 crontab, `scripts/*.py` 19개 컴파일, 주요 13개 import + streamlit/plotly/bcrypt/psycopg2/pandas, uid 10001, 이미지에 secrets·.env·인증서 없음, pg_dump 15.20. 로컬 통과. 워크플로에 "워커 이미지 빌드 + 점검" 단계 추가.
- **db-test 비밀번호를 secret 파일로**: `POSTGRES_PASSWORD_FILE=/run/secrets/pg_test_password`. `run_tests.sh` 가 파일이 없으면 `.env` 의 값(없으면 난수)으로 600 생성. CI 는 마스킹된 일회용 값으로 파일 생성. db-test `docker inspect` → `POSTGRES_PASSWORD_FILE` 만.
- `run_tests.sh` 전체 **185 passed**(1-4 의 130 + V043 29 + docker_watch 26). 

#### A-5. 전환 예행연습 (`security_db_rehearsal`, 이름 바꾸기 없음)
| 단계 | 시간 |
|---|---|
| Homebrew 스냅샷(REPEATABLE READ + `pg_export_snapshot`) 지문 + `pg_dump --snapshot` (28,970,771 B) | 2.8초 |
| 컨테이너 `createdb -T template0 -E UTF8 --locale=en_US.utf8` | 0.1초 |
| `pg_restore --no-owner --exit-on-error` | 1.9초, rc 0, stderr 0줄 |
| 지문 2곳 | 0.4초 |
| job_runs 이동(`pg_dump --data-only -t job_runs` → restore, SEQUENCE SET 포함) | 0.1초 |
- 비교(`scripts/cutover_fingerprint.sql`, 68항목): Homebrew 스냅샷 ↔ 복원본 — **19개 테이블 행 수·시퀀스·최대 id 전부 같음**, 뷰 8·매트뷰 1·함수 12·트리거 5·인덱스 43·정책 15·RLS 테이블 3·FK 17·CHECK 26, HNSW 2개 valid, vector 0.8.0, 해시체인 0행, 마이그레이션 43·체크섬, 벡터 연산 0.00853986601633272, report 1 상위 3 `4:0.768132 2:0.716601 8:0.683212`, DB 권한(`datacl`) 기본 = 기본, DB 단위 설정(`pg_db_role_setting`) 양쪽 0건, `svc_pgbackrest` 시스템 함수 권한 4개, 테이블·컬럼·함수 권한, 스키마 권한, RLS 정책 본문 — **전부 같음**. 소유자만 summer → postgres(`--no-owner`, 현재 컨테이너 DB 와 같음 — 의도).
- job_runs 이동: 682행·max run_id 683·시퀀스 683·내용 md5 원본과 같음.
- 비교 끝난 뒤 `security_db_rehearsal` 삭제(지시서 허용). 연습 덤프는 지우지 않고 scratchpad 에 600 으로 둠.
- **발견한 문제 1건 — 전환 전에 결정 필요**: 복원본(=Homebrew)과 **현재 컨테이너 DB 의 `job_runs` 권한이 다르다**. Homebrew 는 `security_admin` ALL(DELETE·UPDATE·TRUNCATE 포함), `security_analyst`·`security_manager` SELECT 가 있고 컨테이너는 없다. 원인: Homebrew 에서 V041 을 summer 가 적용해 `ALTER DEFAULT PRIVILEGES FOR ROLE summer`(V0xx 설계, 새 테이블마다 사람용 role 에 자동 GRANT)가 붙었고, 컨테이너는 postgres 가 적용해 안 붙었다.
  - 전환하면(B-2) 새 `security_db` 는 Homebrew 쪽(사람용 role 권한 있음)이 된다 — 의도한 최소권한(V041: svc_jobmon·svc_healthcheck 만)과 다르다.
  - **앞으로도 같은 문제**: 전환 뒤 V044~ 는 컨테이너에서 postgres 가 적용하므로 summer 의 기본 권한이 붙지 않는다 → 새 테이블은 사람용 role 이 못 본다(지금까지와 다른 동작).
  - 선택지: (가) 새 마이그레이션으로 `job_runs` 의 사람용 role 권한을 명시적으로 정리 + `ALTER DEFAULT PRIVILEGES FOR ROLE postgres` 를 summer 와 같게(또는 일부러 안 두고 매 마이그레이션에서 명시 GRANT), (나) Homebrew 쪽을 그대로 받아들임. 어느 쪽이든 B 전에 정해야 "예행연습 문제 0건" 이 된다. 이번에는 바꾸지 않았다.
- 부수 발견: macOS 와 glibc 의 `en_US.UTF-8` 정렬이 달라 `string_agg … ORDER BY` 해시가 내용이 같아도 달랐다 → 지문은 전부 `COLLATE "C"`. 함수 ACL 지문은 소유자를 `OWNER` 로 바꿔 비교.

#### 문서
- `sql/RUN_ORDER.md` 「대시보드 컨테이너 · 바깥 감시 · Docker 밖 백업 사본 — 1-5A」(설정·비밀번호·감시 표·백업 사본·CI·예행연습 절차), 서비스 role 표에 `svc_dashboard`, 스케줄러 표 backup 행. README 문서 지도 3줄 + 퀵스타트 대시보드 단계를 `set_dashboard_password.py` 로(비밀번호가 셸 기록에 남던 예시 교체). `.env.example`(db-test 비밀번호 파일, 대시보드 2개). `sql/schema_dump.sql` 재생성(Homebrew 5432, V043 반영 — 전환 전이라 아직 Homebrew 기준).

#### 지시서와 다르게 한 것 (이유)
1. **B 를 시작하지 않음** — B-0 의 "24시간"(16시간 11분)과 "예행연습 문제 0건"(1건)이 미충족. 지시대로 A 까지 커밋하고 멈춤.
2. **V043 을 커밋 전에 한 번 고침** — 5434 에 먼저 적용했더니 검증절이 "뷰 5개 DENY" 를 잡았다(뷰 안 함수 EXECUTE 는 조회 role 기준). 아직 커밋·다른 클러스터 적용 전이라 새 V044 대신 파일을 고치고, 5434 는 본문을 다시 실행(멱등) + `schema_migrations.checksum` 을 새 파일 값으로 맞췄다(drift 0). Homebrew 는 고친 파일을 정상 `migrate.py up` 으로 적용.
3. **대시보드 전용 이미지를 따로 만들지 않고 워커 이미지 재사용** — 의존성(streamlit 등)이 이미 들어 있고 디스크가 빠듯해서(1-4 이후 13GB 까지 떨어진 적 있음). 명령·secret·권한만 다르게. 태그를 `1-5` 로 올려 scheduler 도 재생성됨(실행 중 잡 끊김 확인 못 함 — 컨테이너에 ps 없음. 재생성 뒤 alertpoll·threatlink·backup·healthcheck 정상).
4. **entrypoint 의 볼륨 chown 반복문을 "쓰기 가능할 때만"** — dashboard 는 루트 FS 읽기 전용이라 `set -e` 에 걸려 멈춘다. scheduler 동작은 같다.
5. **`set_dashboard_password.py --password-stdin`** — 자동 시험용(일회용 비밀번호를 화면에 띄우지 않고 넘기기 위해). 사용자 안내는 대화형만.
6. **`_shoot_dashboard.py` 에 `SOC_DASHBOARD_SHOT_DIR`, 기본 URL 8501** — 시험 스크린샷이 저장소의 `screenshots/` 이미지를 덮어쓰지 않게(시험 이미지는 scratchpad).
7. **dockerwatch 의 스케줄러 점검은 DB(job_runs)로** — 지시서 기준 "마지막 alertpoll 10분" 을 가장 정확히 보는 곳. 쓰기 권한 없는 `svc_healthcheck` 를 쓰고 plist 에는 파일 경로만. DB 가 안 되면 FAIL 사유에 오류가 찍힌다.
8. **WARN 단계 추가** — healthcheck.py 에는 OK/FAIL/SKIP 만 있어 디스크 "경고/위험" 을 표현하려고 decide 를 확장(하루 1번 + 악화 시 재알림).
9. **워커 Dockerfile 에 `chmod -R u=rwX,go=rX /app/scripts`** — 스모크 검사가 로컬 `scripts/kisa_scanner.py`(600)를 app 이 못 읽는 것을 잡았다. 이미지가 호스트 파일 모드에 좌우되지 않게.
10. **`tests/test_docker_watch.py` 를 작성 직후 한 번 `.venv` pytest 로 직접 돌림** — DB 를 쓰지 않는 단위 테스트지만 "pytest 는 run_tests.sh 로만" 규칙을 글자 그대로는 어겼다. 이후 전체는 run_tests.sh 로 실행(185 passed).
11. **예행연습에 job_runs 이동(B-2 4번)까지 포함** — 이번 전환에만 있는 단계라 시간·방법을 미리 확인했다(이름 바꾸기는 안 함).
12. **`scripts/cutover_fingerprint.sql` 을 저장소에 추가** — B-2 3번 비교를 예행연습과 똑같이 하려고.
13. **「현재 상태」 전체 갱신과 README 퀵스타트의 compose 전환은 1-5B 로 미룸** — 지시서 C 는 "1단계가 끝났으므로" 라고 했는데 전환 전이라 1단계가 끝나지 않았고, 운영 DB 가 아직 Homebrew 라 지금 compose 기준으로 쓰면 사실과 다르다. 이번에는 1-5A 한 줄만 추가.
14. **시험 알림 2건** — dockerwatch 실제 감지 시험에서 FAIL 1건·복구 1건이 맥 팝업과 Discord 로 갔다(감시 대상 이름 `security-db-watchtest` 로 시험임이 드러남).

#### CI 결과
- run **51275979979 성공**(커밋 `bb1d908`, 4분 33초): db-test 비밀번호 secret 파일 단계 ✓, 자체 DB 이미지 빌드 ✓(PG 15.20 x86_64), **워커 이미지 빌드 + 점검 ✓**(crontab 2개 valid, 컴파일 19개, import 13개 + 대시보드 의존성, pg_dump 15.20), 빈 DB 재현 **적용됨 43 · 미적용 0 · drift 0**, pytest **185 passed**, 인증 실패 로그 0줄.
- 이로써 B-0 의 "CI 성공" 은 충족. 남은 미충족: 그림자 운영 24시간(2026-12-24 00:14 이후), 예행연습 문제 1건(job_runs 권한·기본 권한 결정).

#### 사용자가 할 일
- 대시보드 비밀번호: `python scripts/set_dashboard_password.py` → `.env` 에 `DASHBOARD_AUTH_HASH_SECRET_FILE=./secrets/dashboard_auth_hash` → `docker compose up -d --force-recreate dashboard`.
- 전환 전 결정: 위 A-5 의 `job_runs` 권한·기본 권한 처리 방향.
- (1-4 에서 이어짐) `secrets/pgbackrest_cipher` 를 비밀번호 관리자에 보관.

### 2026-12-23 KST — 운영기반(1-4): pgBackRest 백업 컨테이너 + WAL 보관 + PITR 드릴(V042)

지시서: `reports/prompts/1-4_백업PITR.md`. 대상은 컨테이너 db 뿐 — Homebrew 5432 변경은 V042 적용(스키마 동일 유지)뿐, launchd 7종 그대로.

#### 0. 그림자 운영 비교 (스케줄러 재생성 02:12 → 11:34, **실제 경과 9시간 21분** — 24시간 아님)
| 지표 | Homebrew 02:12 → 11:34 | 증가 | 컨테이너 02:12 → 11:34 | 증가 |
|---|---|---|---|---|
| security_events (`[SIM]`) | 3,585 → 3,626 | +41 | 3,585 → 3,648 | **+63** |
| event_threat_matches | 10,821 → 10,944 | +123 | 10,821 → 11,010 | **+189** |
| 임베딩 대기 | 0 → 0 | — | 0 → 0 | — |
| nvd_cve_details / EPSS 행 | 14 / 12 | — | 14 / 12 | — |
| epss_updated_at | 12-22 22:45 → **12-23 05:00:05** | launchd 05:00 | 12-23 00:09 → **12-23 05:31:39** | 예약 epss(지연 아래) |
| nvd_watch_candidates | 38 → 38 | (launchd 에 nvd_watch 없음) | 137 → 139 | +2 |
| alert_log | 184 → 186 | +2 (`[SIM]` CRITICAL) | 184 → 184 | 0 (`ALERT_INCLUDE_SIM=0`) |
| audit_log | 8,370 → 8,459 | +89 | 8,369 → 8,511 | +142 |

- 컨테이너 쪽이 이벤트·매칭이 많은 이유: synth 가 `*/25`(시간당 3회) vs launchd 1500초(2.4회), 합성 건수 1~3 무작위. audit_log 는 이벤트·대응·임베딩 갱신에 비례.
- **job_runs (02:12:55 이후, 전부 예약 실행)**: alertpoll 267/267 · threatlink 54/54 · synth 28/28 · healthcheck 19/19 · refresh_risk 9/9 ·
  **새벽 잡 7개 모두 1/1 성공**(archive_audit · purge_job_runs · backup · auditverify · nvd_sync · epss · nvd_watch). **실패 0.**
- **맥 잠자기로 빠지거나 밀린 실행**: pmset 로그상 02:57~03:14, 05:10~05:25 잠자기 — alertpoll 간격 15.8·17.0분(약 14회 누락), threatlink 2회 누락.
  일일 잡은 예정보다 **16분 40초**(03:00 → 03:16:40 등), 두 번째 잠자기 뒤 epss·nvd_watch 는 **약 31분** 늦게 시작 — 잠자기 동안 Docker VM 이 멈추면서
  supercronic 의 대기 타이머도 멈췄다가 이어 흐른 것. 매시·분 잡은 실행 때마다 다음 시각을 다시 잡아 곧 정시로 돌아왔다(refresh_risk 11:05 정시).
  설명되지 않는 실패 없음 → 진행.

#### 1. DB 이미지와 설정
- `deploy/postgres/Dockerfile`: pgBackRest **`2.60.2-1.pgdg12+1`**(PGDG apt, 버전 고정) + 백업 컨테이너용 supercronic v0.2.52(빌드 단계에서 sha256 `OK`).
  태그 **`security-db/postgres:15.20-pgvector0.8.0-pgbackrest2.60.2`**. 최종 이미지 PG 15.20 · vector 0.8.0 · gcc/make/curl 없음. 설정 파일·키는 이미지에 없음.
- `db` 에만 `-c archive_mode=on -c archive_command='pgbackrest --stanza=security_db archive-push %p' -c archive_timeout=300` (db-test compose 설정에 archive 0건 확인).
  `deploy/postgres/pgbackrest.conf`(비밀 없음): 저장소 `/var/lib/pgbackrest`, aes-256-cbc, zst, full 2개 보존, `archive-async=y`, **`archive-push-queue-max=4GiB`**.
- 재기동 전 컨테이너 덤프 29,061,500 B(목록 506). 재기동 후 1-2 A-3 재확인 — 15.20 · extversion 0.8.0 · 거리 0.00853986601633272 · HNSW 2개 valid ·
  해시체인 0행 · 상위 3 `4:0.768132, 2:0.716601, 8:0.683212` · migrate **42 · 0 · 0** · archiver 보관 1 / 실패 0.

#### 2. 백업 컨테이너 `backup`
- 같은 이미지, entrypoint 가 root 로 비밀을 tmpfs(600, postgres 소유)에 넣고 `gosu postgres` 로 supercronic(`deploy/backup/crontab`). **`network_mode: none`**, 포트 없음.
  볼륨: `pgdata` **읽기 전용**, `pgsocket`(db 와 유닉스 소켓 공유), `pgbackrest_repo`, `/drill` tmpfs **1 GiB**(pgdata 172 MB 기준).
- **`V042__pgbackrest_role.sql`**: `svc_pgbackrest` — `pg_read_all_settings` + EXECUTE `pg_backup_start/stop`·`pg_switch_wal`·`pg_create_restore_point`.
  테이블 권한·`pg_read_all_data`·BYPASSRLS·REPLICATION 없음(데이터 파일은 읽기 전용 볼륨으로 직접 읽음). 검증절 9건 — db-test·컨테이너 db·Homebrew 모두 **0 FAIL / 9**, 세 곳 **42·0·0**.
  이 role 로 `stanza-create`·`check`·full·diff 가 실제로 성공 — 추가 권한 불필요.
- 비밀번호: `svc_pgbackrest` 만 새로 설정(컨테이너 db). `--derive-pgpass … --derive-roles svc_pgbackrest svc_jobmon` 로 **두 줄만** 든 `secrets/pgpass_backup`(유닉스 소켓 → host `localhost`).
- 암호화 키 `secrets/pgbackrest_cipher`(600, 64자, 화면 출력 없이 생성) → db·backup 모두 시작 시 `/run/pgbackrest/conf.d/cipher.conf`(tmpfs 600)로만.
  pgBackRest 로그엔 `repo1-cipher-pass=<redacted>`. `docker inspect` 3개 컨테이너 모두 키 값 포함 0건.
  ⚠️ **키를 잃으면 백업 전체를 복구할 수 없다 — 사용자가 비밀번호 관리자에 따로 보관해야 한다**(RUN_ORDER 「암호화 키 보관」).

#### 3. 백업 일정·첫 백업·크기
| 잡 | 주기 | 첫 실행(수동, run_job.sh → job_runs) |
|---|---|---|
| pgbackrest_full | 일 02:00 | exit 0, 2s — DB 91.6 MB → 저장소 **33.1 MB**(zst+암호화), 파일 1,397 |
| pgbackrest_diff | 월~토 02:00 | exit 0, 1s — 변경 304.3 KB → **29 KB** |
| pgbackrest_check | 매시 20분 | exit 0, 0s |
| pitr_drill | 일 02:40 | 아래 4 |

- `stanza-create` 39ms → `check`(WAL 000…06 보관) → full → diff. `pgbackrest info`: status ok, cipher aes-256-cbc, WAL 000…06 ~ 000…0B.
- 저장소 46 MB(backup 40 MB + archive 6.7 MB). 보관 WAL 은 세그먼트당 0.7~50 KB(5분마다 거의 빈 세그먼트를 전환해도 zst 로 작아짐, 재기동 직후 첫 세그먼트만 6.7 MB).
  **하루 WAL 추정**: 최대 288 세그먼트 × ~50 KB ≈ **15 MB/일** 안팎, 보존분 전체(full 2개 + 2주 WAL·diff) **< 1 GB** — 디스크 여유 대비 작다.
  단 **디스크 여유가 30 GiB(사용률 94%)로 1-1(45 GiB, 90%)보다 15 GiB 줄었다** — Docker 이미지 11.8 GB(회수 가능 8.9 GB)·빌드 캐시 4.2 GB. 다른 프로젝트 것도 섞여 있어 정리하지 않고 보고만 함. 24시간 실측은 다음 확인 때.
- 기존 pg_dump `backup` 잡(scheduler, svc_backup)은 지시대로 1-5 까지 그대로.

#### 4. 복구 드릴 `scripts/pitr_drill.sh`
- 안전장치: 실행자 postgres 확인, 복원 대상이 pgdata(실경로) 이거나 그 안이면 중단, `/drill` 이 **tmpfs 마운트가 아니면 중단**, 이미 있으면 중단 — 아무것도 바꾸기 전에.
  임시 서버: `archive_mode=off` · `cluster_name=pitr_drill` · `listen_addresses=''` · 전용 소켓(700)+trust · `max_*` 는 복원본 `pg_controldata` 값으로. 끝나면 항상 정지·삭제.

**(가) 실수로 지운 데이터 되살리기 (수동)**
| 단계 | 결과 |
|---|---|
| 드릴 전용 테이블 `pitr_drill_marker` 생성 → A 삽입 | 운영 테이블 미사용 |
| T 기록 | **2026-12-23 11:43:10.427218+09** |
| 2초 뒤 B 삽입 → A 삭제 → `pg_switch_wal()` | 000…0C 보관 확인(archived 9, failed 0) |
| `run_job.sh pitr_drill time T` | 복원 0.3s + 복구 1.5s(RTO 1.8s), 로그 `recovery stopping before commit of transaction 2056, time 11:43:12.50929` |
| **복원본** | **`A` 만 있음(B 없음)** ✅ |
| **원본** | **`B` 만 있음(A 없음)** ✅ |
| 정리 | 드릴 테이블 DROP, `/drill` 0개, 저장소엔 타임라인 1 만(history 파일 0) — 드릴이 저장소에 쓰지 않음 |

**(나) 최신 시점 (주간 자동과 같은 경로 `run_job.sh pitr_drill`)**
- 1차 **실패(exit 1)** — 제 스크립트 버그: 최신 모드에 `--target-action` 을 붙여 pgBackRest 가 거부(`option 'target-action' not valid without option 'type'`). job_runs 에 실패로 기록됨. time 모드에만 붙이게 수정.
- 2차 **성공**: 복원 0.4s + 복구 1.3s → **RTO 1.6s**. 마지막 복구 트랜잭션 11:43:29.85 → **RPO ≈ 22s**.
  행 수 security_events 3,648 · responses 1,102 · audit_log 8,511 · event_threat_matches 11,010 · vulnerabilities 28 · assets 15 — **원본과 같음**(job_runs 만 487 vs 489:
  마지막 보관 WAL 이후 기록). `fn_verify_audit_chain()` 0 · vector 0.00853986601633272 · HNSW 2개 valid · 마이그레이션 42(최신 042).
- 같은 날 다시 돌렸을 때 RTO 1.6s, RPO ≈ 161s — 아직 보관 안 된 현재 세그먼트만큼. 평상시 RPO 상한은 `archive_timeout`(5분) + 비동기 push 지연.

**(다) 실패를 실패로 알리는지**
| 경우 | 결과 |
|---|---|
| 잘못된 키(`PGBACKREST_CONFIG_INCLUDE_PATH` 로 임의 키) | exit 1 — 복호화된 `backup.info` 가 깨진 바이트 → `no backup set found to restore`. **처음엔 job_runs 기록 실패**(아래 「다르게 한 것」 4) → 고친 뒤 exit 1 기록 ✅ |
| 백업 이전 시점 `2000-01-01` | exit 1 `unable to find backup set with stop time less than …`, job_runs 기록 ✅ |
| 미래 시점 `2099-01-01` | exit 1, 같은 문구, job_runs 기록 ✅ — 실패는 맞지만 문구가 상황(모든 백업이 그보다 앞섬)과 맞지 않는다. pgBackRest 가 이 시각을 어떻게 해석했는지는 확인하지 못함(관찰만 기록) |
| 원본·저장소 | 전후 저장소 백업 파일 지문·WAL 파일 수(12) 동일, 원본 events/audit/타임라인 동일, `/drill` 0개 ✅ |

#### 5. 감시
- healthcheck(container): `JOB_PERIODS` 에 새 잡 4개(full 7일·diff 1일·check 1시간·drill 7일), 주간 잡(full·drill)은 첫 실행 전 기록이 없어도 실패 아님(`FIRST_RUN_PENDING_OK`).
  crontab 일치 테스트는 scheduler·backup **두 crontab** 을 모두 읽는다.
- **`wal_archive`**: `pg_stat_archiver` — 가장 최근 시도가 실패면 FAIL, 현재 WAL 이 2개 넘게 앞서고 마지막 보관 15분 초과면 FAIL(밀림), 쓰기가 없어 WAL 이 안 생긴 경우는 OK, archive_mode off·보관 기록 없음은 FAIL.
- 가짜 입력 pytest 7건(정상·유휴·최근 실패·실패 후 회복·밀림·따라잡는 중·꺼짐·기록 없음). **실제 고장 감지**: db-test 를 `archive_command=/bin/false` 로 띄워(운영 컨테이너 아님)
  `pg_switch_wal()` → `pg_stat_archiver failed=1` → `check_wal_archive → FAIL: 최근 보관 실패 000…01 (0분 전, 누적 실패 1)`. 테스트 컨테이너 정리.
- 워커 이미지 재빌드(`security-db/worker:1-4`, scripts 갱신) 후 healthcheck: 처음엔 **jobs FAIL**(가장 최근 pitr_drill = (다)의 고의 실패) → **Discord FAIL 알림 1건 발송**,
  정상 드릴 1회 뒤 **8개 점검 전부 OK**(jobs 16개 잡 · wal_archive 마지막 보관 2분 전) → **Discord 복구 알림 1건**. 두 알림 모두 시험으로 생긴 것.
- pytest(`run_tests.sh`) **130 passed** (+7: wal_archive 6 · 주간 잡 1, V042 role 1 — crontab 테스트는 이름 변경).

#### 지시서와 다르게 한 것 (이유)
1. **pgBackRest 2.60.2 (릴리스 이틀 된 버전)** — 2.60.1(5주 전)도 저장소에 있었지만, 2.60.2 는 버그 수정만 담은 릴리스이고 그중 "백업의 타임라인을 대상으로 한 restore 수정", "살아 있는 백업의 history 매니페스트를 expire 가 지우는 문제 수정" 이 이번 단계(복원·보존)와 직접 관련돼 골랐다.
2. **순서: V042·비밀번호를 db 재기동보다 먼저** — db 를 먼저 archive_mode=on 으로 재기동하면 stanza 가 없어 archive-push 가 계속 실패한다. 계정·키·pgpass 를 준비한 뒤 db 재기동 → backup 기동 → 바로 stanza-create.
3. **스크립트·crontab 을 이미지에 넣지 않고 읽기 전용 마운트** — DB 이미지의 빌드 컨텍스트가 `deploy/postgres` 라 `scripts/` 를 넣으려면 컨텍스트를 바꿔야 한다. `run_job.sh`·`pitr_drill.sh`·`deploy/backup/` 을 `:ro` 로 마운트(crontab 만 바꿀 땐 재빌드 불필요).
   이 과정에서 `scripts/run_job.sh` 에 **실행 비트가 없던 것**을 발견(1-3 은 워커 이미지 빌드 때 chmod 해서 가려짐) — 첫 실행 3건 exit 255(스크립트가 시작조차 못 해 job_runs 기록 없음) → `chmod +x`(git 모드 100755).
4. **`run_job.sh` 가 job_runs 메시지를 UTF-8 로 정리** — 잘못된 키 시험의 출력에 깨진 바이트가 섞여 psql 변수 치환이 `invalid multibyte character` 로 거부되고 INSERT 가 문법 오류가 났다(잡은 exit 1 인데 기록이 없음). `iconv -c` 로 유효한 UTF-8 만 남기게 고쳐 재시험 → 기록됨.
5. **db 의 `POSTGRES_PASSWORD` 환경변수 → `POSTGRES_PASSWORD_FILE` + secret `secrets/postgres_password`** — 지시서 "비밀번호를 docker inspect 환경변수에 남기지 않는다" 를 점검하다 1-1 부터 db 에 관리자 비밀번호가 환경변수로 있던 것을 발견. 같은 값으로 파일을 만들어(초기화 때만 쓰이는 값이라 DB 비밀번호 변화 없음) db 재생성, 로그인·archive·check 정상. db-test(일회용, tmpfs) 의 `PG_TEST_PASSWORD` 는 그대로 — 1-5 후보.
6. **실제 장애 복구 절차는 문서화만** — 복원 경로는 드릴(tmpfs)로 검증했지만 "새 볼륨 → 검증 → compose 볼륨 전환" 을 끝까지 실행하진 않았다(운영 볼륨 전환이 필요). RUN_ORDER 에 미검증이라고 표시.
7. **워커 이미지 태그 `1-3` → `1-4`** — healthcheck(wal_archive·새 잡)·run_job.sh 가 이미지에 복사돼 있어 재빌드가 필요했다.
8. **시험 중 Discord 알림 2건 발생** — 헬스체크가 (다) 의 고의 실패를 실제 실패로 알린 것(정상 동작). 시험 실패를 job_runs 에서 지우진 않았다(기록은 있는 그대로).
9. **`sql/schema_dump.sql` 재생성** — 스키마가 바뀐 라운드마다 해 왔다(V042 반영, Homebrew 5432 기준).

#### CI 결과 (push 후, 별도 커밋)
- 커밋 `ee98cd4` → `gh run list --limit 1`: **`completed success`** migrate-check, run 51231754109, 3m13s.
- 로그: DB 이미지 x86_64 빌드에서 `/out/supercronic: OK`(amd64 sha256 검증) · `pgBackRest 2.60.2` → `server PostgreSQL 15.20 … x86_64` · `vector 0.8.0` →
  `✔ 완료. 42건 적용.` · `적용됨 42 · 미적용 0 · drift 0` → pytest **`130 passed`**. `password authentication failed` 0줄.
- CI 는 db-test 만 띄운다 — WAL 보관·backup 컨테이너·드릴은 로컬(arm64)에서만 검증. backup·scheduler·db 는 계속 동작 중.

### 2026-12-23 KST — 운영기반(1-3): 워커/스케줄러 컨테이너(supercronic) 그림자 운영 + job_runs(V041) + Discord 알림

지시서: `reports/prompts/1-3_스케줄러컨테이너.md`. Homebrew 5432·launchd 7종은 그대로(5432 변경은 V041 적용 — 스키마 동일 유지 — 뿐).
모든 잡은 서비스 role 로만 접속, superuser 비밀번호는 스케줄러에 넣지 않음.

#### 1. 워커 이미지 `deploy/worker/Dockerfile` → `security-db/worker:1-3` (574 MB)
- 베이스 **`python:3.11-slim-bookworm@sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254`**(Python 3.11.18, 로컬 .venv 와 같음).
- `postgresql-client-15` **15.20-0+deb12u1** — bookworm 기본 저장소에 15.20 이 있어 PGDG 저장소 불필요. 빌드 중 `pg_dump --version` 이 15.20 이상인지 검사.
- supercronic **v0.2.52**(2026-11-30): arm64·amd64 바이너리의 sha256 을 직접 계산해 GitHub 릴리스 자산 digest 와 대조 후 고정, 빌드 시 `sha256sum -c` → `OK`.
- `requirements.txt -c requirements.lock` + torch `2.16.0+cpu`(CPU 휠). pytest·playwright 없음. `tzdata`, `TZ=Asia/Seoul`(컨테이너 `date` = KST).
- 비root `app`(uid/gid 10001). `.dockerignore` 는 **허용 목록**(requirements·scripts·deploy/worker 만). 이미지에 `/app/scripts`·`/app/crontab`·`/app/logs` 만 — 잡이 런타임에 sql 파일을 읽지 않아 `sql/` 은 넣지 않음.
- 비밀 미포함 확인: `docker history --no-trunc` 에 비밀 관련 명령 0건, 이미지 tar 를 풀어 파일명(pgpass/.env/secrets/키/덤프) 0건, **실제 비밀번호 19개 문자열 검색 일치 0건**.
- 모델: 호스트 `~/.cache/huggingface` 의 `jhgan/ko-sroberta-multitask`(423 MB)를 볼륨 `hfcache` 에 복사 → 컨테이너에서 `HF_HUB_OFFLINE=1` 로 로드 OK(768차원), 새 다운로드 없음.
- trivy 0.76.2: **HIGH 94(수정판 있음 7) · CRITICAL 2(수정판 없음)** — OS 패키지 89(krb5 계열 각 16, libsqlite3 8 …), Python 패키지 2, Go 바이너리(supercronic) 5. 수정은 범위 밖(기록만).

#### 2. 잡 실행 래퍼와 실행 기록
- **`V041__job_runs.sql`**: `job_runs(run_id, job, started_at, finished_at, exit_code, host, message)` + 인덱스 `(job, finished_at DESC)` + 보존 90일 `fn_purge_job_runs()`(SECURITY DEFINER + search_path 고정, svc_maintenance 만 EXECUTE).
  role `svc_jobmon`(job_runs INSERT + SELECT 만), **`svc_backup`**(pg_dump 전용 — 아래 3), `svc_healthcheck` 에 job_runs 조회 컬럼 GRANT.
  검증절 14건(V039 방식) — db-test·컨테이너 db·Homebrew 5432 모두 **0 FAIL / 14**, 세 곳 **적용 41 · 미적용 0 · drift 0**.
- **`scripts/run_job.sh <job>`**: 잡 → (서비스 role, 제한시간, 명령) 표. 표에 없는 잡은 거부(`drop_everything` → exit 64), role 이 `svc_*` 가 아니면 거부.
  `PGHOST=db PGPORT=5432 sslmode=verify-full`, `PGPASSFILE=/run/app/pgpass`, `PGPASSWORD` 는 unset. `timeout` 으로 잡별 제한시간.
  끝나면 svc_jobmon 으로 job_runs 1행(값은 psql 변수로 넘겨 SQL 조립 없음). 기록이 실패해도 잡 종료 코드는 그대로(첫 기동 때 실제로 이 경로를 탔다 — 아래 6).
- **pgpass**: 비밀번호를 바꾸지 않고 주소만 파생 — `bootstrap_role_passwords.py --derive-pgpass localhost:5434 db:5432 --derive-out secrets/pgpass_container`(DB 접속 없음).
  새로 만든 비밀번호는 V041 의 `svc_jobmon`·`svc_backup` 2개뿐(컨테이너 db). 기존 9줄 값 동일 확인, 파생 파일은 db:role:비밀번호가 원본과 같고 주소만 다름.
  SERVICE_ROLES 에 두 role 추가. 컨테이너에선 entrypoint 가 root 로 `/run/app`(tmpfs)에 **app 소유 600** 으로 복사(`ls -l` 확인) — 맥 바인드 마운트 소유권 문제를 db 인증서와 같은 방식으로 해결.

#### 3. 스케줄 `deploy/worker/crontab` (TZ=Asia/Seoul)
| 잡 | 주기 | role | 비고 |
|---|---|---|---|
| alertpoll | `*/2` | svc_alertpoll | |
| threatlink | `*/10` | svc_threatlink | |
| synth | `*/25` | svc_event_ingest | launchd 1500초 간격의 근사 — :00 :25 :50(25·25·10분, 시간당 3회 vs launchd 2.4회) |
| healthcheck | `*/30` | svc_healthcheck | container 모드 |
| refresh_risk | 매시 05분 | svc_maintenance | pg_cron 부재로 그동안 미실행 |
| archive_audit | 03:00 | svc_maintenance | `interval '1 year'`(V014 기본값) |
| purge_job_runs | 03:10 | svc_maintenance | **추가**(아래 「다르게 한 것」 3) |
| backup | 03:30 | **svc_backup** | 볼륨 `backups` |
| auditverify | 04:00 | svc_auditverify | |
| nvd_sync | 04:30 | svc_nvd | epss 보다 먼저 |
| epss | 05:00 | svc_epss | |
| nvd_watch | 05:15 | svc_nvd | |

- **backup role 판단**: pg_dump 는 `row_security=off` 로 돌아 RLS 테이블을 읽으려면 우회가 필요하고, 전 테이블 SELECT 가 필요하다. 그래서 `svc_backup` = **`pg_read_all_data` 멤버 + BYPASSRLS, 쓰기·DDL·role 관리 불가, superuser 아님**.
  db-test 에서 이 role 로 `pg_dump -Fc` exit 0(목록 502), `pg_dumpall -l security_db --roles-only --no-role-passwords` exit 0 확인 → **비활성 대신 활성**으로 두었다(1-4 pgBackRest 전까지 임시).
- `backup_scheduled.sh` 수정: `stat -f%z/-f%m`(macOS 전용) → GNU 우선 `fsize`/`fmtime` 헬퍼(리눅스에서 `stat -f` 는 파일시스템 정보), `pg_dumpall -l "$DB"`(서비스 role 의 pgpass 에 security_db 줄만 있음).
  맥(launchd 경로)에서 회귀 확인 — 임시 BACKUP_DIR 로 exit 0, 덤프 28,431,142 B.

#### 4. 헬스체크 container 모드
- `HEALTHCHECK_MODE=launchd|container`(기본 launchd — 맥 그대로, 갱신 후에도 맥 dry-run FAIL 0). container 모드는 `launchd` 대신 **`jobs`**: job_runs 에서 잡마다
  마지막 성공이 "주기 × 2 + 10분" 안인지, 가장 최근 실행이 실패인지. 나머지(backup `/backups`·extension·신선도·해시체인)는 그대로, 상태·로그는 볼륨 `workerstate`(`/app/logs`).
- 주기 표 `JOB_PERIODS` 와 crontab 의 잡 목록이 어긋나지 않는지 pytest 로 고정(`test_job_periods_match_worker_crontab`).

#### 5. 알림: Discord
- `alert_notifier.py` 에 Discord 채널: `DISCORD_WEBHOOK_URL` 또는 `DISCORD_WEBHOOK_URL_FILE`. embed 1개, 제목+본문+꼬리말 2000자 이내, 멘션 끔, 타임아웃 10초,
  5xx·429(retry_after)·네트워크 오류 재시도 3회, 그 밖의 4xx 는 바로 포기, 실패해도 False 만 반환(잡 계속). 예외 문자열엔 URL 이 들어갈 수 있어 **예외 종류만** 기록.
  URL 형식이 아닌 값이면 보내지 않고 내용 없이 한 줄만 기록. macOS 채널은 리눅스에서 자동 건너뜀. 컨테이너 기본 `ALERT_INCLUDE_SIM=0`.
- pytest `tests/test_alert_notifier.py` 9건(로컬 가짜 HTTP 서버): payload·2000자 잘림·색상, 성공 1회, 500→429→204 재시도, 재시도 소진, 400 즉시 포기,
  연결 거부 재시도 + **URL 비노출**, `_FILE` 로 읽기 + notify 경유 비노출, URL 없으면 건너뜀, URL 아닌 값 거부.
- **실제 Discord 전송: 성공 (1회).**
  - 처음 확인 때 `secrets/discord_webhook_url` 내용은 URL 이 아니라 명령어 문자열 `pbpaste > secrets/discord_webhook_url && chmod 600 secrets/discord_webhook_url` 이었다.
    문서의 pbpaste 방식은 그 명령을 복사하는 순간 클립보드의 URL 이 명령 텍스트로 덮어써지는 문제가 있었던 것. URL 을 대신 만들거나 추측하지 않고 "사용자 조치 필요" 로 두었다.
  - 사용자가 올바른 URL 을 다시 저장한 뒤: 형식 검사(값 출력 없이) — 600, 한 줄, `https://discord.com/api/webhooks/<숫자>/<토큰>` 형식 맞음.
    `.env` 에 `DISCORD_WEBHOOK_SECRET_FILE=./secrets/discord_webhook_url` → `docker compose up -d scheduler` 로는 재생성되지 않아(secrets 원본 경로만 바뀐 변경을 compose 가 감지 못함)
    `--force-recreate` 로 재생성(02:12). 컨테이너 `/run/app/discord_webhook_url` app 소유 600 생성 확인.
  - 컨테이너 안 app 사용자로 `alert_notifier.py --title "✅ security_db 테스트 알림 (1-3)" …` **1회** → `발송 채널: discord`, exit 0(Discord 2xx 응답).
    URL 노출 검사(건수만): 스크립트 출력 0 · `alerts.log` 0 · `docker compose logs scheduler` 0 · PROJECT_LOG/RUN_ORDER/README/.env.example 0.
  - 재생성 후 확인: alertpoll 연속 exit 0, threatlink 02:20·02:30 exit 0, synth 02:25 exit 0, healthcheck 02:30 **7개 전부 OK**(jobs: 12개 잡 최근 성공) exit 0.
  - `RUN_ORDER.md` 「Discord 알림 설정」 2번을 **명령 먼저 실행 → 입력 대기 때 URL 붙여넣기** 방식으로 교체:
    `printf '…'; read -rs DISCORD_URL; echo` + `( umask 077; printf '%s\n' "$DISCORD_URL" > secrets/discord_webhook_url ); unset DISCORD_URL`
    (처음부터 600, 셸 내장 printf 라 프로세스 목록·히스토리에 안 남음, `read -p` 는 zsh 에서 뜻이 달라 미사용). 가짜 URL 로 bash·zsh 둘 다 600 파일 + 정확한 내용 확인.
    3번에 `--force-recreate`, 4번에 1회 테스트 명령 추가. `.env.example` 예시도 같은 방식으로.

#### 6. compose 와 기동
- `scheduler`: `depends_on: db (healthy)`, `restart: unless-stopped`, json-file 로그 10m×5, 볼륨 `hfcache`·`backups`·`workerstate`, tmpfs `/run/app`,
  secrets `pgpass_container`·`db_ca_crt`·`discord_webhook_url`(기본 빈 자리표시). 실행 프로세스: supercronic PID 1 · **uid 10001 · CapEff 0**.
- **첫 기동 실패와 수정**: 예약된 threatlink(00:10)·alertpoll(00:12)가 `could not open certificate file "/root/.postgresql/postgresql.crt": Permission denied` 로 실패.
  `setpriv` 가 uid 만 바꾸고 `HOME=/root` 가 남아 libpq 가 클라이언트 인증서 기본 경로를 열다 막힌 것(수동 `exec -u app` 은 HOME=/app 이라 정상). 이때 job_runs 기록도
  같은 이유로 실패했지만 설계대로 잡 exit 1 은 supercronic 에 그대로 전달됐다. entrypoint 에서 `HOME=/app USER=app LOGNAME=app` → 재빌드·재생성.
- **두 번째 발견 — 헬스체크 자기 참조**: container 모드 healthcheck 가 "healthcheck 잡의 최근 실행 exit=1" 을 실패로 봐서, 한 번 FAIL 하면 원인이 사라져도 계속 FAIL.
  healthcheck 잡만 종료 코드 대신 "최근에 돌았는가"로 판정(`EXIT_AGNOSTIC_JOBS`) + 테스트. 이후 container 모드 **7개 전부 OK**(jobs: 12개 잡 최근 성공), "복구 1" 기록.
- 예약 실행(수정 후 00:14~00:30): alertpoll **8회 연속 exit 0**, threatlink 2회(00:20·00:30) exit 0, synth(00:25) exit 0.
- 일일·매시 잡 수동 1회(`docker compose exec -u app scheduler /app/scripts/run_job.sh <잡>`):

| 잡 | exit | 시간 | 결과 줄 |
|---|---|---|---|
| refresh_risk | 0 | 1s | `refreshed` |
| archive_audit | 0 | 0s | `archived=0` |
| purge_job_runs | 0 | 0s | `purged=0` |
| backup | 0 | 3s | 덤프 28,441,494 B → 볼륨 `backups`, `=== 백업 종료 ===` |
| auditverify | 0 | 0s | `breaks=0`(로그는 `/app/logs`) |
| epss | 0 | 2s | `epss_updated_at: 2026-12-23 00:09:38` |
| nvd_sync | 0 | 91s | 불일치 7 |
| nvd_watch | 0 | 43s | 후보 심각도 분포 출력 |
| synth | 0 | 0s | `[SIM]` 1~3건 |
| healthcheck | 1→0 | 0s | 수정 전 jobs FAIL(위 두 발견), 수정 후 7개 OK |

- pytest(`run_tests.sh`) **123 passed** (+18: Discord 9, jobs 판정 6, V041 role 3).

#### 그림자 운영 비교 (같은 시각 두 DB 스냅샷, 읽기 전용)
스케줄러 기동 직전 00:09 → +1h 01:12 → +2h 02:12. Homebrew 5432 는 launchd 7종, 컨테이너 db 5434 는 scheduler 가 쓴다.

| 지표 | Homebrew 00:09 → 01:12 → 02:12 | 증가(1h / 2h째) | 컨테이너 00:09 → 01:12 → 02:12 | 증가(1h / 2h째) |
|---|---|---|---|---|
| security_events | 3,575 → 3,580 → 3,585 | +5 / +5 | 3,573 → 3,580 → 3,585 | **+7** / +5 |
| └ `[SIM]` | 3,533 → 3,538 → 3,543 | +5 / +5 | 3,531 → 3,538 → 3,543 | +7 / +5 |
| event_threat_matches | 10,791 → 10,806 → 10,821 | +15 / +15 | 10,785 → 10,806 → 10,821 | **+21** / +15 |
| 임베딩 대기(embedding NULL) | 0 → 0 → 0 | — | 0 → 0 → 0 | — |
| nvd_cve_details / EPSS 채워진 행 | 14 / 12 (변화 없음) | — | 14 / 12 (변화 없음) | — |
| epss_updated_at | 12-22 22:45 (그대로 — 다음 05:00) | — | 12-22 23:43 → **12-23 00:09** | 수동 실행 1회 |
| nvd_watch_candidates | 38 (그대로 — launchd 에 nvd_watch 없음) | — | 79 → **137** → 137 | 수동 실행 1회 +58 |
| alert_log | 182 → 183 → 184 | +1 / +1 | 182 → 184 → 184 | +2 / 0 |
| audit_log | 8,346 → 8,358 → 8,370 | +12 / +12 | 8,341 → 8,358 → 8,369 | +17 / +11 |

- **2시간째(01:12→02:12)는 두 곳이 거의 같다** — 이벤트 +5·매칭 +15 동일, audit_log +12 / +11(합성 대응 건수 무작위 차이).
- 1시간째 컨테이너가 더 많은 이유: 기동 직후 수동 실행한 synth 1회(+이벤트·매칭) + healthcheck 의 HEALTH 알림 2건(FAIL → 복구, alert_log +2). Homebrew 의 alert_log +1·+1 은 `[SIM]` CRITICAL 알림(launchd alertpoll 은 SIM 포함, 컨테이너는 `ALERT_INCLUDE_SIM=0`).
- 컨테이너 쪽 2시간 job_runs(00:12 이후): alertpoll 60/60 · threatlink 12/12 · synth 6/6 · refresh_risk 2/2 · healthcheck 4/5 성공(실패 1 = 00:30 수정 전 실행, 위 「두 번째 발견」).
- 24시간 비교는 다음 확인 때(일일 잡 03:00~05:15 이 양쪽에서 한 번씩 돈 뒤). 스케줄러는 계속 켜 둔다.

#### 지시서와 다르게 한 것 (이유)
1. **backup 을 비활성 대신 `svc_backup` 으로 활성** — 지시서는 "서비스 role 로 pg_dump 가 안 되면 비활성" 이었다. 기존 role 로는 안 되지만, 읽기 전용 백업 role(pg_read_all_data + BYPASSRLS, 쓰기 없음)을 V041 에 두면 superuser 없이 되는 것을 확인해 활성으로 두었다.
2. **`backup_scheduled.sh` 수정(GNU stat, `pg_dumpall -l`)** — 리눅스 컨테이너에서 돌리려면 필요했다. 맥 경로 회귀 확인함.
3. **잡 `purge_job_runs`(03:10) 추가** — 지시서가 job_runs 보존 기간을 정하라고 했는데 지울 주체가 필요했다. svc_maintenance 의 정비 함수로 추가.
4. **pgpass 를 같은 파일에 줄 추가가 아니라 별도 파일 `secrets/pgpass_container`** — 컨테이너에는 컨테이너가 쓰는 주소 줄만 넘기는 편이 노출 범위가 작다(지시서가 허용한 "별도 파일").
5. **compose secrets 의 Discord 항목은 빈 자리표시 파일이 기본** — compose 는 secrets 를 조건부로 지정할 수 없다. `.env` 의 `DISCORD_WEBHOOK_SECRET_FILE` 로 실제 파일을 지정한다.
6. **`alert_notifier` 에 URL 형식 검사 추가** — 실제로 URL 이 아닌 값이 들어 있었다. 그대로 두면 알림마다 3회 재시도·대기가 생긴다.
7. **헬스체크의 healthcheck 잡은 종료 코드로 판정하지 않음** — 위 6 의 자기 참조 문제.
8. **entrypoint 에서 HOME 등 환경변수 재설정** — 위 6 의 첫 기동 실패.
9. **Discord 웹훅 지정 후 `--force-recreate`** — `docker compose up -d scheduler` 는 secrets 원본 경로만 바뀐 경우 컨테이너를 다시 만들지 않았다(Up 2 hours 유지). 문서에도 반영.
10. **웹훅 저장 안내를 pbpaste → `read -rs` 로 교체(사용자 요청)** — 명령을 복사하는 순간 클립보드의 URL 이 덮어써져 1회차 저장이 명령 문자열이 됐다.
11. **`sql/schema_dump.sql` 재생성** — 지시서엔 없지만 스키마가 바뀐 라운드마다 해 왔다(V041 반영, Homebrew 5432 기준).

#### CI 결과 (push 후, 별도 커밋)
- 커밋 `7da18a7` → `gh run list --limit 1`: **`completed success`** migrate-check, run 51123712443, 2m38s.
- 로그: `server PostgreSQL 15.20 … x86_64` · `vector 0.8.0` → `✔ 완료. 41건 적용.` · `적용됨 41 · 미적용 0 · drift 0` → pytest **`123 passed`**. `password authentication failed` 0줄.
- CI 는 DB 이미지(db-test)만 빌드한다. 워커 이미지(`deploy/worker/Dockerfile`)는 이번 지시서 범위에 CI 빌드가 없어 로컬(arm64)에서만 빌드·검증했다 — 1-5(문서·CI) 후보.
- 스케줄러는 계속 켜 둔다(Discord 알림 동작 중). 24시간 그림자 비교는 다음 확인 때.

### 2026-12-22 KST — 운영기반(1-2): PG 15.20+pgvector 자체 이미지, 테스트 격리(db-test), role 비밀번호 재로테이션, 잡별 최소권한 계정(V039·V040)

지시서: `reports/prompts/1-2_이미지_격리_최소권한.md`. Homebrew 5432 에 한 변경은 허용된 두 가지(C-2 비밀번호 재로테이션,
D 의 마이그레이션 적용)와 그 연장선(아래 「다르게 한 것」 2·3)뿐. launchd 잡 7종은 계속 exit 0.

#### A. 자체 DB 이미지
- Docker Hub 확인: 최신 15.x 는 **15.20**(15.21 없음), `15.20-bookworm` 존재 → 진행.
- `deploy/postgres/Dockerfile`(멀티스테이지): 베이스 **`postgres:15.20-bookworm@sha256:d779f60c7ab018259d986f11f14f5ab741e76f94d2d8781019d1b946bb4bd4f7`**(2026-12-19, arm64).
  build 단계에서 이미지의 `postgresql-15` 버전(`15.20-1.pgdg12+1`)을 읽어 **같은 버전의 `postgresql-server-dev-15`** 로 pgvector `v0.8.0` 을
  `make OPTFLAGS=""` → `make install DESTDIR`. 최종 이미지엔 `lib/`(vector.so + JIT bitcode)와 `extension/` 만 복사, gcc/make/git 없음. 158 MB.
- `compose.yaml`: `db` 를 `build: ./deploy/postgres` + `image: security-db/postgres:15.20-pgvector0.8.0` 으로(공통부는 `x-db-base` 앵커).
  교체 전 컨테이너 DB 덤프 28,389,986 B(`pg_restore --list` 402) + roles 를 임시 폴더에 보관. **기존 볼륨 그대로** 재기동 → healthy.

| 확인 | 결과 |
|---|---|
| `version()` | PostgreSQL **15.20** (Debian 15.20-1.pgdg12+1) |
| `extversion` | **0.8.0** |
| `'[1,2,3]'::vector <=> '[1,2,4]'::vector` | 0.00853986601633272 (이전과 같음) |
| HNSW `indisvalid` | security_events / threat_reports 모두 t |
| `fn_verify_audit_chain()` | 0행 |
| `migrate.py status` | 38 / 0 / 0 (V039 전) |
| threat_reports 유사도 상위 3 | **4:0.768132, 2:0.716601, 8:0.683212** — 1-1 과 같음 |

- 이미지 취약점(trivy **0.76.2** 컨테이너, `docker save` tar 를 읽기 전용으로 스캔 — docker scout 는 Docker 로그인 필요):

| 이미지 | HIGH (수정판 있음) | CRITICAL (수정판 있음) | PostgreSQL·libpq 관련 |
|---|---|---|---|
| 자체 `security-db/postgres:15.20-pgvector0.8.0` | 127 (29) | 4 (1) | **0** |
| 이전 `pgvector/pgvector:0.8.0-pg15` | 359 (264) | 23 (20) | 114 |

  남은 것: Go stdlib 30(gosu), krb5 계열 각 16, libsqlite3 8, libxml2 7 등 베이스 OS 패키지 — 수정은 이번 범위 밖(기록만).

#### B. 테스트 격리
- `compose.yaml` 에 `db-test`: `profiles: ["test"]`, 같은 자체 이미지, `tmpfs: /var/lib/postgresql/data:size=1g`, `127.0.0.1:${PG_TEST_PORT:-5435}`,
  비밀번호 `.env` 의 `PG_TEST_PASSWORD`(새로 생성, 출력 없음), `-c cluster_name=security_db_test`.
- `tests/conftest.py`: `scratch_db` 가 **어떤 DB 작업보다 먼저** `SHOW cluster_name` 만 실행해 `security_db_test` 가 아니면 `pytest.exit(returncode=2)`. 라이브 dbname 차단은 유지.
- 운영 클러스터 대상 실제 확인 — 실행 전후 `pg_authid` 전체(이름·검증값·superuser)·DB 목록·cluster_name 지문을 비교(값 출력 없음):

| 대상 | pytest 결과 | 지문 |
|---|---|---|
| Homebrew 5432 | `Exit: 안전장치: cluster_name='' …` · **no tests ran** · exit 2 | 전후 동일 |
| 컨테이너 db 5434 | 같은 메시지 · **no tests ran** | 전후 동일 |

- `scripts/run_tests.sh`: `docker compose --profile test up -d --wait db-test` → PG* 를 db-test(verify-full)로 지정해 pytest → `trap` 으로 **db-test 만** stop/rm(tmpfs 폐기).
  `docker compose down` 은 `db` 까지 내리므로 쓰지 않는다. 결과: 33 passed(도입 시) → 최종 **105 passed**, 매번 db-test 0개로 정리 확인.
- CI(`migrate-check.yml`): `pgvector/pgvector:pg15` 서비스 컨테이너 제거 → 일회용 비밀번호(마스킹)·인증서 생성 → **자체 이미지 빌드**(`compose build db-test`) →
  db-test 기동 → `cluster_name` 확인 후 빈 DB 에 V001~최신 `--skip-verify` 재현 + drift 검사 → `run_tests.sh`. 로컬에서 같은 흐름을 흉내 내 15.20 / vector 0.8.0 / `38건 적용` / 33 passed 확인 후 push.

#### C. role 정리와 비밀번호 재로테이션
- 컨테이너 `db` 에서만: `course_analyst`·`course_dept_viewer`·`svc_fds_scorer` — `pg_shdepend` 0건·멤버십 0·DB 소유 0 확인 후 **DROP**. `summer` → **NOSUPERUSER NOLOGIN**
  (`pg_default_acl` 2건만 소유 — 기본 권한 설정이라 영향 없음). 컨테이너 superuser = `postgres` 하나. Homebrew 쪽 role 은 그대로(사용자 결정).
- `bootstrap_role_passwords.py` 에 `--no-print`(화면 출력 없이 파일로만), 600 으로 처음부터 만드는 원자적 저장 추가 → 6개 운영 role 재로테이션:
  컨테이너 `db` → `secrets/roles_container_db_20261222.txt`, Homebrew 5432 → `secrets/roles_homebrew_5432_20261222.txt`(서로 다른 값, 둘 다 600).

V037 재검증:

| role | 컨테이너: V016 옛 비밀번호 | 컨테이너: 새 비밀번호 | Homebrew: V016 값과 (오프라인 SCRAM) | Homebrew: 새 값과 |
|---|---|---|---|---|
| security_analyst | 거부 ✅ | 접속 ✅ | 불일치 ✅ | 일치 ✅ |
| security_admin | 거부 ✅ | 접속 ✅ | 불일치 ✅ | 일치 ✅ |
| security_manager | 거부 ✅ | 접속 ✅ | 불일치 ✅ | 일치 ✅ |
| dept_infra | 거부 ✅ | 접속 ✅ | 불일치 ✅ | 일치 ✅ |
| dept_dev | 거부 ✅ | 접속 ✅ | 불일치 ✅ | 일치 ✅ |
| dept_sales | 거부 ✅ | 접속 ✅ | 불일치 ✅ | 일치 ✅ |

- **C-4 핵심 확인**: 두 운영 클러스터 지문을 떠 두고 `run_tests.sh`(33 passed) → **Homebrew 5432·컨테이너 db 지문 모두 동일**, 위 표 결과도 그대로. 라운드 끝(105 passed 후)에도 다시 확인 — 동일.

#### D. 잡별 최소권한 계정 + 시크릿 분리
- 권한 조사: 스크립트별 SQL 을 코드에서 추출(upsert·`ON CONFLICT`·`RETURNING`·시퀀스·RLS·뷰 security_invoker 여부·함수 SECURITY DEFINER/INVOKER 확인). 결과 표는 `RUN_ORDER.md` 「서비스 role (V039)」.
  - `fn_verify_audit_chain()` 은 SECURITY **INVOKER** → 호출 role 에 `audit_log` SELECT 필요. 정비 함수 2개는 이미 SECURITY DEFINER + search_path 고정 → 래퍼 없이 EXECUTE 만.
  - 뷰(`vw_priority_vulnerabilities`, `vw_cvss_nvd_mismatch`)는 invoker 가 아니라 뷰 SELECT 만 주면 됨.
  - RLS: `security_events`(threatlink SELECT·UPDATE, alertpoll·healthcheck SELECT), `assets`(alertpoll·kisa SELECT, kisa INSERT) 에 role 별 정책 추가. **BYPASSRLS 없음**.
  - 기존 `svc_event_ingest`(synth) 권한은 코드와 일치. 대시보드 `security_manager` 는 SELECT 외에 **`audit_log` INSERT** 가 있다(V014 의 "직접 INSERT 도 허용" 설계) — 대시보드엔 불필요한 권한이라 회수 후보로 기록만.
- **`V039__service_roles.sql`**: `svc_threatlink, svc_alertpoll, svc_epss, svc_nvd, svc_healthcheck, svc_auditverify, svc_maintenance, svc_kisa_import`
  (LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS, 비밀번호 없음, CONNECTION LIMIT 1~2, statement_timeout 30s~10min, idle_in_tx 5min).
  role 은 클러스터 객체라 "없을 때만 CREATE + 매번 ALTER" 로 다른 DB 재적용에도 안전. 검증절은 `SET LOCAL ROLE` + 롤백으로 20건(허용 9 / 거부 11) — DB 이름 하드코딩 없음.
  - 적용: db-test(검증 **0 FAIL / 20**), 컨테이너 `db`(0/20, `적용됨 39`), Homebrew 5432(0/20, `적용됨 39`).
- **`V040__threatlink_vector_exec.sql`** (아래 「다르게 한 것」 1): `svc_threatlink` 에만 `array_to_vector(numeric[],int,bool)`·`vector(vector,int,bool)`·`cosine_distance(vector,vector)` EXECUTE.
  적용: 컨테이너·Homebrew 모두 **적용됨 40 · 미적용 0 · drift 0**. Homebrew 에서 `SET LOCAL ROLE svc_threatlink` 로 캐스트·`<=>` 성공, svc_alertpoll 은 `permission denied for function cosine_distance` 확인.
- 시크릿: `bootstrap_role_passwords.py` 에 `--service-roles`(V039 8개 + synth `svc_event_ingest`), `--pgpass-file/--pgpass-host/--pgpass-port`(같은 host:port:db:role 줄만 교체, `:`·`\` 이스케이프, 600 원자적 저장) 추가.
  컨테이너 `db` 의 9개 role 비밀번호를 **`secrets/pgpass`**(600, gitignore)에 저장. 스크립트 7개(+`verify_audit_chain.sh`)가 잡별 `*_DB_USER` 환경변수를 받게 함 —
  비우면 libpq 기본(OS 사용자)이라 **launchd 잡 동작은 그대로**. `.env.example` 에 `PG_TEST_*`, `PGPASSFILE`, 잡별 `*_DB_USER` 기본값 추가.
- pytest `tests/test_service_roles.py` **72건**: role 속성(평범한 LOGIN), superuser 는 `postgres` 하나, 잡별 실제 SQL 성공 9건(+V040 실제 캐스트·`<=>` 경로), 자기 일 밖 작업 거부 20건,
  8 role × (DDL·CREATE ROLE·audit_log UPDATE/DELETE/TRUNCATE) 40건, V040 다른 role 거부 1건 — 전부 `42501`.
- **실제 확인**(컨테이너 `db`, 각 서비스 role, `PGPASSFILE=secrets/pgpass`, verify-full, superuser 미사용 — `svc_auditverify|ssl=t|rolsuper=f` 확인):

| 스크립트 | role | 방식 | 결과 |
|---|---|---|---|
| healthcheck.py | svc_healthcheck | `--dry-run` | exit 0, 7개 OK |
| generate_synthetic_events.py | svc_event_ingest | 실제 `--count 1` | exit 0, `security_events +1` |
| event_threat_linker.py | svc_threatlink | 실제 | **1차 exit 1** `permission denied for function array_to_vector` → V040 후 **exit 0**(신규 임베딩 1 · PAST_EVENT 매칭 3) |
| alert_poller.py | svc_alertpoll | 실제 | exit 0 (events 0 · audit 깨진행 0) |
| epss_sync.py | svc_epss | 실제 (FIRST API) | exit 0, epss 12행 |
| verify_audit_chain.sh | svc_auditverify | 실제 (로그는 임시 폴더) | exit 0, `breaks=0` |
| fn_refresh_risk_score / fn_archive_audit_log('100 years') | svc_maintenance | 실제 (psql) | exit 0, archived=0 |
| import_kisa_results.py | svc_kisa_import | 실제 (2026-09-07 리포트) | exit 0, asset 16 신규·asset_vulnerabilities 14건 |
| nvd_sync.py | svc_nvd | 실제 (NVD API, 키 없음) | exit 0, 92초, 불일치 7 |
| nvd_watch.py `--days 3` | svc_nvd | 실제 | exit 0, 후보 누적 79 |

  (synth·kisa 로그의 "권한" 매치는 출력 내용 — 이벤트 유형 "권한상승시도", KISA 항목명 — 이라 권한 오류 아님. 실제 쓰기라 컨테이너 데이터는 이제 운영과 조금 다르다: 이벤트 +1, KISA asset 16 등. `import_kisa_results.py` 가 남긴 `reports/kisa_scans/import_20261222_234316.log` 는 컨테이너 대상 테스트 기록이라 저장소에서 빼 두었다(이 폴더 로그는 실제 가져오기 기록만 커밋).)

#### 결과 요약
- 이미지 PG 15.20 · vector 0.8.0 · 기존 데이터·벡터 결과 동일 / pytest 는 테스트 클러스터에서만, 운영 두 곳 모두 거부·무변경 확인 /
  운영 role 6개 + `svc_event_ingest` 재로테이션 완료(공개 값 0) / 서비스 role 8개(V039·V040) 로 스크립트 9종 실제 실행 exit 0 / 스키마 40·0·0 / pytest 105 passed.

#### 지시서와 다르게 한 것 (이유)
1. **`V040` 을 추가함** — 지시서는 "새 스키마는 V039 로만" 이었지만, V039 를 컨테이너·Homebrew 에 적용(체크섬 기록)한 뒤 D-5 실제 실행에서 `svc_threatlink` 가
   `array_to_vector` 권한 부족으로 실패했다. V022 가 public 스키마의 vector 확장 함수 118개 EXECUTE 까지 PUBLIC 에서 회수한 탓(그동안 모든 잡이 superuser 라 숨어 있었음).
   적용된 V039 를 고치면 drift 가 나므로 forward-only 원칙대로 V040 으로 **필요한 3개 함수만, 그 role 에만** 추가했다. pytest 가 놓친 이유(`embedding = embedding` 으로만 확인)도 고쳐
   실제 캐스트·`<=>` 경로 테스트를 넣었다.
2. **Homebrew `svc_event_ingest` 비밀번호도 바꿈** — 지시서의 재로테이션 대상은 6개지만, V029 가 `svc_event_ingest` 를 공개된 `SvcIngest#Tmp-2026!chg` 로 만들었고 Homebrew 값이
   그것과 일치했다(오프라인 SCRAM 비교). synth 는 trust 로 접속해 영향이 없어 C-2 와 같은 취지로 교체했다. V004·V006(운영 role 초기 비밀번호 `analyst_pw` 등)도 공개 값이지만
   "없을 때만 생성" 이라 기존 클러스터엔 영향 없음 — 새 클러스터 적용 직후 재로테이션 필수로 문서화.
3. **Homebrew 에 V040 도 적용** — 허용된 변경 D 의 이유(스키마를 운영과 같게 유지)와 같다. 적용하지 않으면 Homebrew 의 migrate status 가 미적용 1 이 된다.
4. **`bootstrap_role_passwords.py` 에 `--no-print` 추가** — 기존 스크립트는 새 비밀번호를 항상 터미널에 출력해 "화면·로그에 남기지 않는다" 규칙과 충돌.
5. **docker scout 대신 trivy** — scout 는 Docker 계정 로그인이 필요해(사용자 자격증명) 쓰지 않았다. trivy 컨테이너에 Docker 소켓을 넘기지 않으려고 `docker save` tar 를 읽기 전용으로 스캔했다.
6. **접속 계정은 공통 `PGUSER` 대신 잡별 `*_DB_USER` 환경변수로** — "스크립트는 `PGPASSFILE` + 잡별 `PGUSER` 로 접속" 을 그대로 하면 launchd 에서 쓰는 `PGUSER` 하나로 모든 잡이 같은 계정이 된다.
   synth 의 기존 `SYNTH_DB_USER` 방식에 맞춰 잡별 변수로 했다. `verify_audit_chain.sh` 는 macOS `/bin/bash` 3.2 + `set -u` 에서 빈 배열 확장이 오류라 `${A[@]+"${A[@]}"}` 형태로 썼다(bash 3.2 로 확인).
7. **D-5 를 dry-run 이 아니라 실제 실행** — dry-run 은 쓰기 권한을 검증하지 못한다. 컨테이너 `db` 는 검증용 병행 DB 라 실제 쓰기를 허용했다(운영 로그를 쓰는 verify_audit_chain.sh 만 임시 로그 경로).
8. **`security_manager` 의 `audit_log` INSERT 는 회수하지 않음** — V014 가 의도적으로 준 권한이고 사람용 role 설계를 바꾸는 일이라 기록만 했다(1단계 후속 후보).
9. **「현재 상태」 에 "1-2 반영 수치" 한 줄 추가** — 지시서는 role 경고·superuser 항목만 고치라고 했지만, 스키마 38·pytest 33 같은 옛 수치가 남으면 현재 상태가 틀린다. 전체 갱신은 1단계 끝.
10. **`sql/schema_dump.sql` 재생성** — 지시서엔 없지만 스키마가 바뀐 라운드마다 재생성해 왔다(V039·V040 반영, Homebrew 5432 기준 `pg_dump --schema-only --no-owner`).

#### CI 결과 (push 후, 별도 커밋)
- 커밋 `d2e2325` → `gh run list --limit 1`: **`completed success`** migrate-check, run 51087279481, **3m11s** (이미지 빌드 포함, 직전 2m40s).
- 로그: 자체 이미지 빌드 `naming to docker.io/security-db/postgres:15.20-pgvector0.8.0 done` → `security-db-postgres-test` Started/Healthy →
  `server PostgreSQL 15.20 (Debian 15.20-1.pgdg12+1) on x86_64-pc-linux-gnu` · `vector 0.8.0` → `✔ 완료. 40건 적용.` · `적용됨 40 · 미적용 0 · drift 0` →
  `run_tests.sh`(cluster_name=security_db_test) **`105 passed`**. `password authentication failed` 0줄.
- 같은 Dockerfile 이 로컬(arm64)과 CI(x86_64) 양쪽에서 빌드됨을 확인 — `OPTFLAGS=""` 로 CPU 전용 최적화를 뺀 효과.

### 2026-12-22 KST — 운영기반(1-1): 컨테이너 DB 병행 기동 — scram+TLS, 덤프 복원 검증, V037 보류 검증

지시서: `reports/prompts/1-1_컨테이너DB.md`. Homebrew DB(5432)와 launchd 잡 7종은 건드리지 않음(라이브에는 읽기 전용 통계·덤프만).
`sql/V###` 변경 없음.

#### 0. 사전 확인
- Docker Desktop 이 꺼져 있어 `open -a Docker` 로 기동. `docker version` 29.0.1 (linux/arm64), CPU 10, 메모리 7.65 GiB, 스토리지 overlayfs.
  `Docker.raw` 실사용 7.2 GB(최대 460 GB 희소 파일), `/System/Volumes/Data` 여유 45 GiB(사용률 90%). 다른 프로젝트 컨테이너 7개 실행 중(lago-*, aegis-postgres).
- `gh repo view --json visibility` → **`PUBLIC`**. 「현재 상태」의 "비공개" 를 "공개(PUBLIC)" 로 고침.

#### 1. 파일 구성
- `compose.yaml`: 서비스 `db` 하나, 프로젝트 이름 `security-db`, 컨테이너 `security-db-postgres`, 볼륨 `pgdata`, healthcheck `pg_isready`, `TZ=Asia/Seoul`, `POSTGRES_INITDB_ARGS=--auth=scram-sha-256`, 포트 `127.0.0.1:${PG_CONTAINER_PORT}:5432`.
- 이미지 **`pgvector/pgvector:0.8.0-pg15@sha256:1dec32aaba982ea73c51e93bee0319abf54150110321e24101c3d9de0b88db98`** (생성 2025-08-15, arm64) — **PG 15.14**, `vector.control` default_version **0.8.0**(운영 DB extversion 과 같음 → 진행).
- `deploy/postgres/postgresql.conf`(바꾸는 항목만: listen, hba_file, `password_encryption=scram-sha-256`, `ssl=on`, `ssl_min_protocol_version=TLSv1.2`, 인증서 경로, `timezone/log_timezone=Asia/Seoul`, datestyle, `log_connections`), `deploy/postgres/pg_hba.conf`(`local`·`hostssl` scram, 비SSL `host` reject, trust 없음).
- `scripts/gen_dev_certs.sh`: 자체 서명 CA(RSA 4096) + 서버(RSA 2048, SAN `localhost, 127.0.0.1, ::1, db`, 825일), 키 600. `deploy/certs/` 를 `.gitignore` 에 추가. `openssl verify` OK.
- `.env`(600, 커밋 안 함): `POSTGRES_PASSWORD`(secrets.token_urlsafe(32), 화면 출력 없이 파일에 직접), `PG_CONTAINER_PORT=5434`. `.env.example` 에 두 항목을 빈 값/기본값과 설명으로 추가.

#### 2. 기동과 복원
- `docker compose up -d db` → `(healthy)`, `127.0.0.1:5434->5432/tcp`. 서버 로그 `starting PostgreSQL 15.14 … KST`.
- 복원 원본: `PGPORT=5432 BACKUP_DIR=<scratchpad>/restore_src bash scripts/backup_scheduled.sh` → `security_db_20261222_231640.dump` 28,385,421 B + `roles_20261222_231640.sql`, exit 0. 운영 `db_backups/`(덤프 2개)·보존정책 영향 없음.
- 역할: roles 파일 적용 **오류 0**. `postgres` 관련 오류도 없었음(파일에 postgres role 이 없음). 같은 Homebrew 클러스터의 다른 프로젝트 role(`course_analyst`·`course_dept_viewer` NOLOGIN, `svc_fds_scorer` LOGIN)도 함께 넘어옴 — 비밀번호가 없어 로그인 불가. `summer` 는 SUPERUSER·비밀번호 없음(의도대로 로그인 불가).
- DB: `createdb -T template0 -E UTF8 --locale=en_US.utf8 security_db` → `pg_restore -d security_db --no-owner` **exit 0, 오류 0줄**, 2초. 덤프가 `--no-owner` 라 복원 객체 소유자는 `postgres`(운영은 `summer`).

#### 3. 같은지 검증 (덤프 직전 라이브 통계 = 덤프 직후 통계, 변화 없음)
| 항목 | 라이브(덤프 직전) | 컨테이너 | 결과 |
|---|---|---|---|
| 테이블 19개 행 수 (security_events 3,572 · event_threat_matches 10,782 · audit_log 8,339 · responses 1,082 · alert_log 182 · nvd_watch_candidates 38 · schema_migrations 38 …) | 19개 값 | 19개 값 | 전부 같음 |
| 뷰 / 매트뷰 / 함수(public, 확장 제외) / 트리거 | 8 / 1 / 11 / 5 | 8 / 1 / 11 / 5 | 같음 |
| 인덱스 / RLS 정책 / RLS 켠 테이블 / FK / CHECK | 41 / 9 / 3 / 17 / 23 | 41 / 9 / 3 / 17 / 23 | 같음 |
| HNSW `indisvalid` (security_events, threat_reports) | t / t | t / t | 같음 |
| `extversion` vector | 0.8.0 | 0.8.0 | 같음 |
| `fn_verify_audit_chain()` | 0행 | 0행 | 같음 |
| max(audit_id) / max(event_id) | 8359 / 4142 | 8359 / 4142 | 같음 |

- 34개 항목 전부 일치. 비교 시점(23:17)의 라이브 현재값도 덤프 직전과 같아 "덤프 이후 잡이 쓴 행" 차이는 없음.
- `migrate.py status --database security_db` (컨테이너, verify-full) → **적용됨 38 · 미적용 0 · drift 0**.
- 벡터: `'[1,2,3]'::vector <=> '[1,2,4]'::vector` = 0.00853986601633272 (양쪽 같음). `threat_reports` report 1 기준 유사도 상위 3 = **4:0.768132, 2:0.716601, 8:0.683212** (양쪽 같음).
- **pytest (컨테이너 대상): 33 passed.** trust 를 가정해 깨진 테스트 없음.

#### 4. 보안 설정 검증
| 검증 | 결과 |
|---|---|
| `sslmode=disable` | 거부 — `pg_hba.conf rejects connection for host "172.19.0.1" … no encryption` ✅ |
| `sslmode=verify-full` + `ca.crt` | 접속, `pg_stat_ssl` **ssl=t, TLSv1.3**, `TLS_AES_256_GCM_SHA384` ✅ |
| `verify-full` + 다른 CA | 거부 — `SSL 오류: certificate verify failed` ✅ |
| 틀린 비밀번호(postgres) | 거부 — `password authentication failed for user "postgres"` ✅ |
| `summer`(비밀번호 없음) — 빈 값 / 임의 값 | 둘 다 거부 — `password authentication failed for user "summer"` ✅ |
| 컨테이너 안 local 소켓, 비밀번호 없이 | 거부 — `fe_sendauth: no password supplied` ✅ |
| 적용된 pg_hba (`pg_hba_file_rules`) | `local`·`hostssl` scram 3줄 + `host` reject 2줄, **trust 0줄** ✅ |
| 포트 | `lsof`: `TCP 127.0.0.1:5434 (LISTEN)` 만, compose `{127.0.0.1 5432 5434 tcp}` ✅ |

**V037 보류 검증 (V016 옛 비밀번호로 6개 운영 role 로그인, 컨테이너 대상)**:

| role | pytest 직후 (1차) | 비밀번호 NULL 복원 후 (2차) |
|---|---|---|
| security_analyst | **로그인 성공** ❌ | 거부 `password authentication failed` |
| security_admin | **로그인 성공** ❌ | 거부 |
| security_manager | **로그인 성공** ❌ | 거부 |
| dept_infra | **로그인 성공** ❌ | 거부 |
| dept_dev | **로그인 성공** ❌ | 거부 |
| dept_sales | **로그인 성공** ❌ | 거부 |

- **1차 실패 원인**: pytest 의 스크래치 DB 프로비저닝(`conftest.py` → `migrate.py up`)이 V016 본문 `ALTER ROLE … PASSWORD '…#Tmp-2026!chg'` 을 다시 실행한다. role 은 클러스터 전체 객체라 같은 클러스터의 운영 role 비밀번호가 V016 공개 값으로 덮인다.
- **라이브(Homebrew 5432)도 같은 상태로 확인**: `pg_authid` 의 SCRAM 검증값을 V016 비밀번호로 오프라인 계산해 비교(해시 출력 없음, 읽기 전용) → **6개 전부 "V016 옛 비밀번호와 일치"**. 2026-09-08 V037 로테이션 이후 pytest 를 돌릴 때마다 되돌려진 것으로 보인다. 라이브는 trust 라 지금은 비밀번호를 쓰지 않아 실제 영향은 없지만, scram 전환 순간 공개 저장소의 비밀번호로 로그인 가능해진다. `test_v037_…_use_scram_verifier` 는 저장 형식만 봐서 이를 못 잡았다. **라이브는 이번 단계 규칙대로 건드리지 않았다 → 1-2 에서 수정**(테스트 격리 + role 비밀번호 재로테이션 + 테스트에 "V016 값이 아님" 검사 추가).
- **2차 6건 거부는 비밀번호가 아예 없어서 나온 결과**다. "로테이션된 새 비밀번호가 있고 옛 값은 거부" 상태의 검증은 role 에 실제 비밀번호를 넣는 1-2 에서 다시 한다.

#### 5. 문서
- `sql/RUN_ORDER.md` 「컨테이너 DB (병행 운영)」: 포트 경고 표(5432 운영 / 5434 이 컨테이너 / 5433 다른 프로젝트), 기동·정지, verify-full 접속 예시, 복원 절차, pytest 가 role 비밀번호를 바꾸는 문제, 인증서 재생성·운영 교체 안내.
- README 문서 지도에 `compose.yaml`, `deploy/` 한 줄씩. PROJECT_LOG 「현재 상태」에 컨테이너 DB 병행 기동·공개 저장소·role 비밀번호 발견 3줄.

#### 지시서와 다르게 한 것 (이유)
1. **호스트 포트 5433 → 5434** — 5433 은 다른 프로젝트 컨테이너 `aegis-postgres`(pgvector pg17)가 `0.0.0.0:5433` 으로 쓰고 있다. 이 프로젝트 소관이 아니라 멈추지 않았다. compose 는 `${PG_CONTAINER_PORT:-5433}` 로 두고(다른 장비에선 지시서대로 5433), 이 맥의 `.env` 만 5434. 5433 으로 접속하면 aegis DB 에 붙는다는 경고를 RUN_ORDER 에 표로 남겼다.
2. **인증서 소유권은 호스트가 아니라 컨테이너 시작 시 맞춤** — 지시서는 `gen_dev_certs.sh` 가 "컨테이너 postgres 가 읽을 수 있는 소유권" 으로 두라고 했지만, 맥에서 uid 999 로 chown 하려면 sudo 가 필요하고 바인드 마운트는 그 소유권을 그대로 보여주지 않는다. 호스트엔 600 으로 두고, compose 의 시작 명령이 root 단계에서 `install -o postgres -g postgres -m 600` 으로 복사한 뒤 공식 `docker-entrypoint.sh` 로 넘긴다.
3. **이미지 PG 마이너가 15.14(운영 15.20)** — vector 0.8.0 이 든 PG15 고정 태그는 `0.8.0-pg15`(2025-08) 하나뿐. 더 새 태그(0.8.1~1.0.0)를 쓰면 덤프의 `CREATE EXTENSION vector` 가 기본 버전으로 만들어져 extversion 이 0.8.0 과 달라진다(지시서의 정지 조건). 그래서 0.8.0-pg15 를 digest 로 고정하고 마이너 차이는 기록만 했다. 확장 버전을 올리는 시점에 이미지도 함께 올린다.
4. **V037 검증을 두 번 실행하고, 컨테이너 role 비밀번호를 NULL 로 되돌림** — pytest 가 V016 비밀번호를 다시 넣은 상태(1차)와 복원 직후 상태(2차)를 모두 기록했다. 컨테이너는 검증용이라 되돌렸고, 라이브는 건드리지 않았다.
5. **라이브 `pg_authid` 를 읽어 비밀번호 상태를 확인함** — 지시서 범위 밖이지만 1차 결과의 원인이 라이브에도 해당하는지 확인해야 했다. 읽기 전용이고 해시는 출력하지 않았다.
6. **「현재 상태」에 role 비밀번호 경고 1줄 추가** — 지시서는 컨테이너 DB·공개 여부만 반영하라고 했지만, "완료된 기능: 노출 비밀번호 로테이션(V037)" 이 사실과 달라져 그대로 두면 잘못된 현재 상태가 된다.
7. **pg_restore 대상 DB 를 `-T template0 --locale=en_US.utf8` 로 생성** — 운영 DB 와 같은 인코딩·로캘을 명시했다. 다만 macOS 와 glibc(Debian)의 `en_US.UTF-8` 정렬 규칙은 다를 수 있어 문자열 `ORDER BY` 결과가 운영과 다를 수 있다(이번 비교 항목에는 영향 없음).

#### CI 결과 (push 후, 별도 커밋)
- 커밋 `8df039b` → `gh run list --limit 1`: **`completed success`** migrate-check, run 51080680297, 2m40s.
- 로그: `password authentication failed` 0줄, `적용됨 38 · 미적용 0 · drift 0`, pytest `33 passed`. (CI 는 컨테이너 DB 를 쓰지 않는다 — 이번 변경은 CI 대상 밖의 파일 추가뿐이라 결과가 직전과 같은 것이 정상.)
- 컨테이너 `security-db-postgres` 는 `restart: unless-stopped` 로 계속 떠 있다(127.0.0.1:5434, healthy). 운영 Homebrew DB 와 launchd 잡 7종은 이번 라운드 내내 그대로.

### 2026-12-22 KST — 0단계 완료: 「현재 상태」 전체 갱신 + 로드맵

지시서: `reports/prompts/0-4_현재상태정리.md`. 코드·스키마 변경 없음(문서와 기록만).

#### 0단계 요약
- **0-1 장애 복구** (`d83e018`): pgvector pg15 라이브러리 소실(26일 정지) → v0.8.0 소스 재빌드 + 11월 정상 백업 대피, 잡 6종 재가동.
- **0-2 재발 방지** (`aebeb8c`, CI 기록 `d35ff7e`): `healthcheck.py` + 실패/복구 알림(V038), 백업 `.partial` 처리·0바이트 보존정책 제외, `rebuild_pgvector.sh`, `brew pin postgresql@15`.
- **0-3 전용 환경** (`855b6f3`, CI 기록 `310e81e`): `.venv`(python 3.11.18) + `requirements.lock`, launchd 7종 경로 교체, CI `--skip-verify` 로 인증 실패 잡음 42→0줄.
- **0-4 현재 상태 정리** (이 커밋 — 해시는 아래 「CI 결과」 커밋에서 기록): 「현재 상태」를 2026-12-22 22:58 확인값으로 전부 다시 쓰고 알려진 한계 + 4단계 로드맵 정리, README 어긋난 곳 수정.

#### 한 일
- **0. 0-3 마무리 확인**: 지시서는 「CI 결과」 기록이 없다고 봤지만(`855b6f3` 기준), 0-3 라운드 마지막에 이미 별도 커밋 `310e81e` 로 추가돼 있었다. `gh run list --limit 3` 로 다시 확인 — `855b6f3` run 51074035093 성공 2m43s, `310e81e` run 51074736024 성공 2m3s. 기록 내용(성공·run id·소요 시간·인증 실패 0줄·torch `2.16.0+cpu`·`적용됨 38 · 미적용 0 · drift 0`·`33 passed`)이 요구 항목을 모두 담고 있어 **새로 추가하지 않았다**. 그 소절은 0-3 항목의 끝이 아니라 「5. 0-2 후속 정리」 바로 아래에 있다(내용상 그 절의 "push 후 확인" 항목과 붙여 둔 것이라 옮기지 않음).
- **0-3 CI 결과 커밋과 이번 커밋은 나눴다**(`310e81e` 는 0-3 라운드에서 이미 push).
- **1. 「현재 상태」 전체 교체**: 위치·환경 / 스키마 / 잡 7종 표(주기·실행 파일·로그·exit) / 안전장치 / 테스트·CI / 완료 기능(한 줄씩 + 히스토리 날짜) / 알려진 한계(근거 + 로드맵 단계) / 로드맵 표. 기존 「라이브 DB 상태값」 은 이번 확인 수치 한 줄로 줄여 「스키마」 에 합쳤다. 기존 「남은 이슈」 중 취소선(해결) 4건은 삭제, 나머지는 모두 「알려진 한계」 로 옮기며 로드맵 단계를 표시했다.
- **2. README**: 아키텍처 표에 헬스체크 1줄(V038), 문서 지도의 `tests/`(8개→33개)·CI 설명(lock 설치·`--skip-verify`)·RUN_ORDER 설명(업그레이드 절차·CI 에서 빠지는 검증) 수정, `reports/prompts/` 줄 추가. launchd 표는 0-3 에서 이미 7종·`.venv` 로 맞춰져 있어 변경 없음.

#### 지시서와 다르게 한 것 (이유)
1. **0번 「CI 결과」 를 새로 추가하지 않음** — 이미 `310e81e` 에 있다(위). 같은 내용을 두 번 적으면 히스토리가 중복된다.
2. **「알려진 한계」 3개는 기록에 '한계' 로 적힌 적이 없어 근거를 직접 확인해 적음** — 지시서는 "프로젝트 기록에 이미 적힌 것만" 이라고 했지만:
   - `summer` SUPERUSER: V016·V024 주석에 사실로만 있었다 → 22:58 `pg_roles.rolsuper` 로 확인.
   - 실제 이벤트 수집 경로 없음: 같은 문장은 없고 V034("손으로 작성해 적재")·0-1 보고서("2026-09-07 이후 실제 이벤트 없음")에 같은 사실이 있다 → 그 근거로 적음.
   - API·사용자 계층 없음: 기록에 없다 → 코드 확인(API 서버 코드·사용자 테이블 0, 대시보드는 공유 비밀번호 1개) 후 "이번에 코드로 확인" 이라고 밝혀 적음.
3. **README 「테스트 실행」 첫 문장도 수정** — 지시서 범위(아키텍처·문서 지도·launchd 표) 밖이지만 "8가지" 가 현재 33개와 정면으로 어긋나 한 문장만 고쳤다.
4. **「남은 이슈」 의 소소한 정리 대상**(테스트 알림 1건, chaintest 로그 흔적, alerts.log 테스트 2줄, 알림 채널 macOS 만)은 7개 한계 어디에도 맞지 않아 「알려진 한계」 의 "기타(정리 대상) → 1단계" 한 줄로 묶었다. bge-m3 미채택은 한계가 아닌 결정 기록이라 "→ 4단계 재검토" 로 남겼다.

#### CI 결과 (push 후, 별도 커밋)
- 이번 라운드 커밋 **`8998557`** ("문서: 0단계 완료 — 현재 상태 전체 갱신 + 로드맵").
- `gh run list --limit 1`: **`completed success`** migrate-check, run 51076319111, 2m12s. 로그: `password authentication failed` 0줄, `적용됨 38 · 미적용 0 · drift 0`, pytest `33 passed`.
- 참고: 이 지시서 파일(`reports/prompts/0-4_현재상태정리.md`)은 0-3 의 CI 기록 커밋 `310e81e` 시점에 이미 폴더에 있어 그 커밋의 `git add -A` 에 함께 들어갔다.

### 2026-12-22 KST — 환경: 프로젝트 전용 .venv(python 3.11) + requirements.lock + launchd 경로 교체 + CI 검증절 잡음 제거

지시서: `reports/prompts/0-3_가상환경.md`. 자동 실행 잡이 Anaconda 기본 환경(3.9, x86_64/Rosetta)에서 돌아 11월에
다른 프로젝트 설치로 대시보드가 깨졌던 문제를 없애고, 로컬·CI 버전을 맞춘다. 스키마 변경 없음. Anaconda 기본 환경에는
설치·삭제 없음(읽기만: 버전 조회, 임베딩 비교 1회).

#### 1. python@3.11 + .venv
- `HOMEBREW_NO_INSTALL_UPGRADE=1 brew install python@3.11` → **3.11.18 (arm64)** 신규 설치. 이미 설치된 의존 포뮬러(openssl 등)는 올리지 않도록 환경변수를 붙였다. `postgresql@15` 15.20 그대로.
- `brew pin python@3.11` → `brew list --pinned` = `postgresql@15`, `python@3.11` ✅
- `$(brew --prefix python@3.11)/bin/python3.11 -m venv .venv` → pip 26.3.1 → `pip install -r requirements-dev.txt` exit 0, 78 패키지, `pip check` 문제 없음. `.gitignore` 에 `.venv/` 이미 있음.
- 임베딩 모델: `HF_HUB_OFFLINE=1` 로 `jhgan/ko-sroberta-multitask` 로드 성공(768차원), `~/.cache/huggingface` 크기 변화 0 KB → **기존 캐시 재사용, 새 다운로드 없음**.

| 패키지 | 전 (anaconda base) | 후 (.venv) |
|---|---|---|
| Python | 3.9.20 (x86_64) | 3.11.18 (arm64) |
| psycopg2-binary | 2.9.12 | 2.9.13 |
| streamlit | 1.50.0 | 1.69.0 |
| pandas | 2.0.3 | 3.1.2 |
| torch | 2.2.2 | 2.16.0 |
| sentence-transformers | 5.1.2 | 6.3.0 |
| pytest | 7.1.1 | 9.2.0 |
| (참고) numpy / transformers | 1.24.4 / 4.57.6 | 2.4.6 / 5.27.1 |

#### 2. 버전 고정
- `requirements.lock` = `.venv/bin/pip freeze` 78줄 + 헤더(생성일·Python 3.11.18·macOS arm64·`pip install -r requirements.txt -c requirements.lock` 사용법). `requirements*.txt` 의 하한선 방식은 그대로.
- CI: `pip install -r requirements-dev.txt -c requirements.lock`. torch 만 먼저 `--index-url https://download.pytorch.org/whl/cpu` 로 설치(lock 의 `torch==` 값을 읽어 씀) — PyPI 기본 torch 는 리눅스에서 CUDA 휠 수 GB 를 끌어온다. `2.16.0+cpu` 는 `torch==2.16.0` 을 만족.
- **리눅스 설치 불가로 CI 에서 제외한 패키지: 없음** (pyobjc 류 macOS 전용 패키지가 lock 에 없음). 별도 "개발 의존성 설치" 단계는 위 단계로 합침.

#### 3. 새 환경 검증 (잡 교체 전)
- `.venv/bin/python scripts/migrate.py status` → `적용됨 38 · 미적용 0 · drift 0` ✅
- `.venv/bin/python -m pytest tests/ -v` → `31 passed` ✅
- 스크립트 1회씩 (전부 exit 0, 출력에 Traceback/Error 0줄):
  - `healthcheck.py --dry-run` → 7개 OK
  - `generate_synthetic_events.py --dry-run` → 미리보기 후 "(dry-run) 실제 INSERT 는 수행하지 않았습니다."
  - `event_threat_linker.py --dry-run` → "신규 임베딩 1건 · THREAT_REPORT 매칭 0건 · PAST_EVENT 매칭 0건 (dry-run, 실제 DB 반영 없음)"
  - `alert_poller.py --dry-run` → events 0건 / audit 깨진행 0
  - `epss_sync.py` (dry-run 옵션 없음) → **실행해도 안전하다고 판단**: 매일 05:00 잡과 같은 동작이고, 대상이 CVE 12개라 FIRST API 요청 1회, 같은 값을 덮어쓰는 idempotent UPSERT. 결과 "epss 채워진 행 12, PENDING 0".
- 대시보드: `.venv/bin/streamlit run scripts/soc_dashboard.py --server.port 8502 --server.headless true` + 이번 세션 한정 임시 비밀번호/bcrypt 해시(파일 권한 600, 확인 후 삭제) → `_shoot_dashboard.py` 결과 `OK login`, 전체 + 섹션 **9개 전부 OK**(a·b·f·c·d·e·h·g·i), `stException=0 stError=0`, exit 0. Streamlit 서버 로그 31줄에 warning/error 없음. 스크린샷 2장(a, i)을 직접 열어 렌더 확인 후 서버 종료.
- 임베딩 일치 (event 1 = 실제 이벤트, event 4138 = [SIM]):

| event | cos(3.9, 3.11) | cos(3.11, DB 저장 벡터) | cos(3.9, DB 저장 벡터) |
|---|---|---|---|
| 1 | 1.000000 | 1.000000 | 1.000000 |
| 4138 | 1.000000 | 1.000000 | 1.000000 |

  → 기준 0.999 이상, **기존 벡터 그대로 사용**. (anaconda 쪽은 x86_64 TensorFlow import 가 AVX 오류로 멈춰, `event_threat_linker.py` 와 같은 `USE_TF=0 USE_TORCH=1` 을 비교 스크립트에 넣고 실행)

#### 4. 잡 교체
- `grep -rn anaconda scripts/` → plist 5개(synth·threatlink·alertpoll·epsssync·healthcheck)의 `ProgramArguments`·`PATH` + `verify_audit_chain.sh` 의 `PYBIN`. backup·auditverify plist 는 `/bin/bash` 라 python 경로 없음. 교체 후 남은 `anaconda` 는 교체 이력 주석 6줄뿐.
- 교체 전 `~/Library/LaunchAgents` 복사본 7개가 저장소 사본과 전부 동일함을 확인.
- 하나씩 unload → 복사 → load → `kickstart -k` → `launchctl list`:

| 잡 | 결과 | 멈춘 시간(대략) |
|---|---|---|
| alertpoll | exit 0, `.venv/bin/python` | 2초 |
| synth | exit 0 | 2초 |
| threatlink | exit 0 (모델 로딩 포함) | 6초 |
| epsssync | exit 0 | 3초 |
| healthcheck | exit 0 (load 시 RunAtLoad + kickstart 2회 실행) | 12초 |
| backup / auditverify | plist 변경 없음, kickstart exit 0 | — |

- 교체 후 `healthcheck.py --dry-run` → **7개 전부 OK** ✅. threatlink `.err.log` 의 새 줄은 모델 로딩 진행 표시뿐(예전 anaconda scipy `UserWarning` 은 더 안 생김).

#### 5. 0-2 후속 정리
- **헬스체크 로그 분리**: `healthcheck.py --log-file`(기본 `logs/healthcheck.log`) 추가. `tests/test_healthcheck.py` 에 autouse 픽스처를 넣어 모듈의 운영 경로 상수(`HEALTH_LOG`, `DEFAULT_STATE_FILE`)를 tmp_path 로 교체. 0-2 의 수동 시나리오(2회 FAIL→알림 1번, OK 전환→복구 1번)와 dry-run 무기록을 `main()` 수준 pytest 2개로 자동화(임시 `--state-file`/`--log-file`, notify 는 가짜로 호출 수만 셈). 결과 `19 passed`, 운영 로그 마지막 줄 변화 없음 확인.
- 운영 로그의 테스트 4줄(2~5번째 줄, 15:45:44~15:45:45) 앞에 `[TEST] ` 를 붙임. 줄 수 13 → 13 (삭제 없음).
- **CI 잡음 정리**: `migrate.py up --skip-verify`. `sql/RUN_ORDER.md` 에 「CI 에서 빠지는 검증」 표 추가 — 검증절이 있는 19개 파일 중 pytest 가 대신하지 않는 항목을 마이그레이션별로 정리하고, 각 항목에 수동 확인 방법과 주의(V010 은 라이브 실행 금지, V014 시드는 audit_log 에 2행을 남김, V035 "[3]" 은 지금은 거짓이 정상 등)를 적음. V028 수동 쿼리는 라이브에서 0 확인.
- push 후 CI 로그 `password authentication failed` 줄 수: 아래 「CI 결과」(별도 커밋).

#### CI 결과 (push 후, 별도 커밋)
- `gh run list --limit 1` (`855b6f3`): **`completed success`** migrate-check, run 51074035093, 2m43s.
- `password authentication failed`: **0줄** (직전 라운드 42줄) ✅
- 로그 확인: torch `2.16.0+cpu` (cp311 manylinux, 223 MB) CPU 휠 설치 → `적용됨 38 · 미적용 0 · drift 0` → `OK: 빈 DB 재현 성공, drift 없음` → pytest **`33 passed`**.
- torch 단계가 의존성으로 `filelock 4.6.1`·`MarkupSafe 3.0.3` 을 먼저 깔았지만, 다음 `-c requirements.lock` 단계가 lock 값(`4.7.0`·`3.0.4`)으로 교체함을 확인(`Attempting uninstall` 2건) — 최종 환경은 lock 과 일치.
- 로그의 `ERROR: update or delete on table "assets"/"staff" violates foreign key constraint` 2줄은 pytest V018 RESTRICT 테스트가 일부러 일으킨 거부의 서버 로그(정상).

#### 6. 문서
- README: 사전 요구사항을 Python 3.11 + `.venv` + `requirements.lock`, pgvector 소스 빌드(`rebuild_pgvector.sh`)로 수정. 퀵스타트 2) = `python3.11 -m venv .venv` → `source .venv/bin/activate` → `pip install -r requirements-dev.txt -c requirements.lock`. launchd 표에 healthcheck 행 추가(6종 → 7종), 테스트 실행 절도 venv 기준으로.
- RUN_ORDER: 「적용 방법」 첫머리에 "`python3 scripts/...` 예시는 venv 활성화 상태 기준" 한 줄. launchd 등록/해제 루프에 healthcheck 추가, 「주의」의 anaconda 인터프리터 설명을 `.venv` 로 교체.
- 스크린샷: 3번 확인 과정에서 `screenshots/soc_*.png` 7장이 현재 데이터로 갱신되고 f·h·i 3장이 새로 생겨 함께 커밋함(포트폴리오용 이미지 — 이전 이미지가 필요하면 `git checkout HEAD~1 -- screenshots/`).

#### 지시서와 다르게 한 것 (이유)
1. **`brew install` 에 `HOMEBREW_NO_INSTALL_UPGRADE=1` 을 붙임** — `brew install` 은 기본적으로 이미 깔린 의존 포뮬러도 올린다. postgresql@15 가 링크한 openssl 등이 바뀌는 것을 피하려고.
2. **CI `setup-python` 은 `3.11`(마이너)까지만 고정** — 패치 `3.11.18` 까지 적으면 러너 이미지에 그 버전이 없을 때 CI 가 실패한다. 패키지 버전은 lock 으로 맞추므로 패치 차이는 영향이 작다.
3. **`_shoot_dashboard.py` 수정** — V037 로그인 게이트 이전에 만든 스크립트라 로그인을 못 했고 섹션도 6개(f·h·i 빠짐)만 찍었다. "로그인 후 전 섹션 확인" 을 하려면 필요했다: 비밀번호를 `SOC_DASHBOARD_SHOOT_PW` 환경변수로만 받아 로그인, 9개 섹션, `stException`/에러 박스 검사 후 실패 시 exit 1.
4. **README 퀵스타트에 `python3 -m venv` 대신 `python3.11 -m venv`** — 이 Mac 에서 `python3` 는 PATH 상 anaconda 3.9 로 잡힐 수 있다. 3.9 로 venv 를 만들면 lock(3.11 기준)과 어긋난다.
5. **CI 의 "개발 의존성(pytest) 설치" 단계 삭제** — 지시대로 `-r requirements-dev.txt -c requirements.lock` 으로 바꾸면 dev 파일이 운영 의존성을 포함하므로 두 번째 설치 단계가 할 일이 없다.
6. **시나리오 테스트를 pytest 로 옮김** — 0-2 의 헬스체크 시나리오는 손으로 친 셸 명령이라 "임시 로그 경로를 쓰게 바꿀" 파일이 없었다. 다시 돌려도 운영 로그·실제 알림을 건드리지 않게 `main()` 수준 테스트로 만들었다.
7. **`logs/alerts.log` 의 0-2 테스트 알림 2줄은 손대지 않음** — 지시서가 healthcheck.log 만 지정했다.

### 2026-12-22 KST — 재발방지(V038): 헬스체크+실패알림, 백업 실패본 처리, pgvector 재빌드 스크립트, brew pin

지시서: `reports/prompts/0-2_재발방지.md`. 0-1 장애의 핵심("26일간 실패했는데 아무도 몰랐다")을 없애는 라운드.

**0-1 「재발 방지 후보」 처리 결과**: ① 실패 알림 헬스체크 → `scripts/healthcheck.py` + launchd 30분 잡 + V038 (아래 1·2) / ② brew pin → `postgresql@15` pin + `rebuild_pgvector.sh` + RUN_ORDER 업그레이드 절차 (아래 4) / ③ 실패 시 0바이트 파일 처리 → `backup_scheduled.sh` `.partial` 방식 + 0바이트를 MIN_KEEP 에서 제외 (아래 3).

#### 1. `scripts/healthcheck.py` (신규) + `V038__alert_log_health.sql`
- 점검 7개(OK/FAIL/SKIP + 사유): `backup`, `launchd`, `extension`(`SELECT '[1,2,3]'::vector`), `fresh_sim`(2h), `fresh_match`(2h), `fresh_epss`(2일), `audit_chain`. 기준은 상수 + 근거 주석.
- backup·launchd 는 DB 없이 판정. DB 접속 실패 시 DB 점검은 각각 FAIL.
- 중복 방지: `logs/healthcheck_state.json`(1차, 원자적 저장) → 같은 점검 FAIL 은 하루 1번, FAIL→OK 시 '복구됨' 1번. DB 가 살아 있으면 `alert_log`(alert_type `HEALTH`, ref_key `backup:2026-12-22` / `backup:recovered:<시각>`)에 2차 기록.
- `logs/healthcheck.log` 한 줄 요약(RotatingFileHandler 5MB×5, alert_notifier 와 같은 방식). 종료코드 FAIL 있으면 1.
- V038: `alert_log_alert_type_check` 에 `'HEALTH'` 추가 + ref_key 코멘트 갱신. 라이브 적용 → `migrate.py status` **적용 38 · 미적용 0 · drift 0**.

#### 2. launchd 등록 — `scripts/com.security-db.healthcheck.plist`
- `StartInterval 1800` + `RunAtLoad true`, 인터프리터는 다른 plist 와 같은 anaconda python3.
- `launchctl load` → `kickstart -k` → `launchctl list` **`- 0 com.security-db.healthcheck`** (exit 0). 로그: `OK backup=OK launchd=OK extension=OK fresh_sim=OK fresh_match=OK fresh_epss=OK audit_chain=OK | 알림 FAIL 0 복구 0`.

#### 3. `scripts/backup_scheduled.sh`
- pg_dump / pg_dumpall 을 `*.partial` 에 쓰고 성공 + 크기>0 일 때만 `mv`. DB 덤프 실패 시 `.partial` 삭제 후 exit 1. `trap ... EXIT` 로 중간 종료 시에도 `.partial` 정리.
- roles 덤프 실패 시: DB 덤프는 이미 성공이므로 보존정책까지 진행하고 마지막에 exit 1.
- 보존정책: 크기 0 파일은 MIN_KEEP 계산에서 제외(나이 기준 삭제는 동일 적용).
- `BACKUP_DIR` 환경변수로 경로 지정 가능(테스트용, 기본값은 기존과 동일).

#### 4. 재발 원인 차단
- `brew pin postgresql@15` → `brew list --pinned` = `postgresql@15` ✅
- `scripts/rebuild_pgvector.sh` (신규): DB `extversion` 읽기 → 같은 태그 clone(mktemp 폴더) → `PG_SYSROOT="$(xcrun --show-sdk-path)"` 빌드·설치 → `::vector` 확인 → trap 으로 빌드 폴더 삭제. **실제 실행 결과** exit 0, `commit 2627c5ff…`, 설치 `vector.so`, 확인 OK, 빌드 폴더 잔존 0.
- `sql/RUN_ORDER.md`: 「PostgreSQL 업그레이드 절차」 절(unpin → 수동 백업 → `brew upgrade postgresql@15` + `brew services restart` → `rebuild_pgvector.sh` → `healthcheck.py --dry-run` → pin) + launchd 표에 healthcheck 행 추가.

#### 5. 테스트 결과 (실제 출력 기준)
| 테스트 | 방법 | 결과 |
|---|---|---|
| 백업 실패(접속 단계) | 임시 BACKUP_DIR + `PGDATABASE=no_such_db_hc` | exit 1, 폴더에 `backup.log` 만 (0바이트·`.partial` 없음) ✅ |
| 백업 실패(쿼리 단계 — 장애와 같은 유형) | 스크래치 DB `hc_backup_scratch` + 권한 없는 role 로 `LOCK TABLE` 실패 유도 | `쿼리 실패: permission denied` → exit 1, 파일 없음 ✅. 스크래치 DB·role 삭제 |
| 백업 정상 | 임시 BACKUP_DIR + security_db | exit 0, 새 dump 28,214,225 bytes, `.partial` 0 ✅ |
| 보존정책 | 더미 정상 10개(1·2·3·20~26일 전) + 0바이트 8개(0·4·5·6·15~18일 전) | 정상 최신 7개 보존, 23~26일 정상 4개 + 15~18일 0바이트 4개 삭제 — 0바이트가 MIN_KEEP 에 안 세짐 ✅ |
| 헬스체크 dry-run | 오래된 덤프만 있는 임시 `--backup-dir` + 임시 `--state-file` | `backup FAIL (4일 12시간 경과)`, exit 1, 상태파일 미생성 ✅ |
| 헬스체크 중복 방지 | 같은 조건 실제 알림 모드 2회 | 1회차 `알림 FAIL 6`, 2회차 `알림 FAIL 0` → alerts.log 증가 **1** ✅ |
| 헬스체크 복구 | 오늘 덤프 + 정상 로그로 교체 후 2회 | 1회차 `복구 1`, 2회차 `복구 0` → alerts.log 증가 **1**, 0 ✅ |
| 라이브 dry-run | 기본 경로 | 7개 전부 OK, exit 0 ✅ |
| pytest | `tests/test_healthcheck.py` 17개 신규(백업 나이·0바이트·실패로그·진행중·.partial·잠자기 유예, 신선도/EPSS 경계, launchctl 파싱, unload SKIP, vector 오류 FAIL, 상태 전이, 상태파일, V038 dedup·CHECK — 스크래치 DB) | **31 passed** (기존 14 + 신규 17) ✅ |
| migrate status | — | 적용 38 · 미적용 0 · drift 0 ✅ |

- 헬스체크 시나리오 테스트는 `--database no_such_db_hc` 로 돌려 라이브 `alert_log` 에 테스트 행을 남기지 않았다(동시에 "DB 가 죽어도 알림" 경로 검증). 실제 macOS 알림 2건(FAIL 6건 / 복구됨 1건)이 떴고 `logs/alerts.log`, `logs/healthcheck.log` 에 15:45 테스트 줄이 남아 있다.
- 보존정책 2차 실행에서는 테스트가 만든 "0일 전 0바이트" 더미가 같은 초에 생성된 새 덤프와 이름이 겹쳐 덮어써졌다(테스트 아티팩트, 판정 영향 없음).

#### 6. CI
- push(`aebeb8c`) 후 `gh run list --limit 1`: **`completed success`** migrate-check, run 50993712827, 2m30s.
  - 로그: `→ V038 V038__alert_log_health.sql` 적용 → `적용됨 38 · 미적용 0 · drift 0` → `OK: 빈 DB 재현 성공, drift 없음` → pytest `31 passed`.
  - 로그의 `password authentication failed for user "security_admin"` 등 42줄은 기존 검증절(V014/V015/V024) `\!` 서브셸 출력이다. 직전 실행(50989785648, `d83e018`)도 같은 42줄이라 이번 변경과 무관하다(검증절은 `ON_ERROR_STOP=0`).
- 이 CI 결과 기록은 push 뒤에야 알 수 있어 별도 커밋으로 남긴다.

#### 7. 0-1 잔여 파일 정리 (사용자 승인분)
- 남길 덤프 `security_db_20261126_034547.dump` `pg_restore --list` 402 엔트리 OK, SHA256 일치 확인 후 삭제.
- 전: `failed_20261127_20261222/` 26개 0B · `pre_incident_20261126/` 29개 351M · `/tmp/pgvector-0.8.0` 194개 1.7M
- 후: `failed_…` 삭제 · `pre_incident_20261126/` 3개 27M(덤프 + roles + 재생성한 `SHA256SUMS.txt`) · `/tmp/pgvector-0.8.0` 삭제

#### 지시서와 다르게 한 것 (이유)
1. **잠자기 유예(WAKE_GRACE 30분) 추가** — 지시서 기준값(2h/2h/2일/26h)은 그대로지만, 정상 운영이던 2026-11-12~11-26 에도 `[SIM]` 이벤트 간격이 2h 를 넘은 경우가 수십 번(최대 15시간대) 있었다. 노트북 잠자기 동안 launchd 주기 잡이 멈추기 때문. 그대로면 거의 매일 오탐 FAIL 이 나서 알림을 무시하게 된다. launchd 는 깨어날 때 밀린 잡을 실행하므로, `kern.waketime` 기준 깨어난 지 30분 미만이면 시간 기준 항목(backup 나이, fresh_sim, fresh_match)만 SKIP. 0바이트·실패 로그·vector 오류에는 유예가 없다.
2. **`fresh_match` 도 synth unload 시 SKIP** — 매칭은 새 SIM 이벤트에서만 생긴다(11-12~11-26 SIM 622건 중 622건 매칭). synth 가 없으면 매칭도 멈추는 게 정상이라 같이 SKIP. threatlink unload 시에도 SKIP.
3. **알림을 실행당 1건으로 묶음** — DB 가 죽으면 DB 점검 5개가 동시에 FAIL 이라 팝업 5개가 뜬다. 점검별 중복 방지는 그대로 두고, 이번 실행에서 새로 알릴 항목만 notify() 한 번에 모았다.
4. **`--dry-run` 은 상태파일·healthcheck.log 도 쓰지 않음** — "결과만 출력" 을 문자 그대로 적용. 상태파일을 쓰면 dry-run 이 다음 실제 실행의 알림을 삼킨다.
5. **`--database` 옵션 추가** — 지시서의 옵션은 `--dry-run`, `--state-file`, `--backup-dir` 뿐이지만, 이것만으로는 실제 알림 모드 테스트가 라이브 `alert_log` 에 테스트 행을 남긴다. alert_poller.py 와 같은 이름의 옵션으로 추가.
6. **`backup_scheduled.sh` 에 `BACKUP_DIR` 환경변수 추가** — 기존엔 경로가 고정이라 "임시 BACKUP_DIR 로 실행" 테스트가 불가능했다.
7. **`backup_scheduled.sh` 기존 버그 수정** — `prune()` 안 `log`(tee)가 stdout 으로도 나가 `$(prune …)` 반환값에 섞여, 삭제가 있는 날 요약 줄이 `DB덤프 보존 2026-12-22/삭제 15:45:12 보존정책 삭제: …` 로 깨졌다(지금까지 삭제가 없어 드러나지 않음). 해당 log 출력을 `>/dev/null`(파일 기록은 유지). 수정 후 `보존 10/삭제 8` 정상.
8. **roles 덤프 실패 시 바로 exit 하지 않음** — "같은 방식" 의 `.partial` 처리는 그대로 하되, DB 덤프는 이미 성공했으므로 보존정책까지 돌고 마지막에 exit 1.
9. **`rebuild_pgvector.sh` 를 라이브에서 1회 실행** — 같은 0.8.0 을 같은 위치에 재설치하는 것이라 장애 재현이 아니고, 스크립트가 실제로 도는지 확인하는 유일한 방법이라 실행했다.

### 2026-12-22 KST — 장애 보고서: pgvector pg15 라이브러리 소실로 26일간 백업·합성·매칭·알림 중단

스키마/마이그레이션 변경 없음(`sql/V###` 미수정, `ALTER EXTENSION` 미실행). 확장 바이너리 재빌드 + 백업 파일 재배치만 수행.

#### 타임라인 (KST)
| 시각 | 사건 |
|---|---|
| 2026-11-26 03:45 | 마지막 정상 백업 `security_db_20261126_034547.dump` (28,073,075 bytes) |
| 2026-11-26 15:41~15:53 | 장애 전 마지막 DB 쓰기(security_events·audit_log·event_threat_matches) |
| 2026-11-26 16:01~16:02 | Homebrew `postgresql@15` 15.19 → 15.20 설치(INSTALL_RECEIPT 16:02:21). alertpoll stdout 마지막 기록 16:01 |
| 2026-11-27 03:30 | 첫 백업 실패 `could not access file "$libdir/vector"` → 이후 매일 0바이트 덤프 생성 (총 26개) |
| 2026-11-27 ~ 12-22 | synth/threatlink/alertpoll 매 실행 같은 오류로 exit 1. auditverify·epsssync 는 vector 미사용이라 정상 |
| 2026-12-22 15:20~15:23 | 정상 백업 대피 → 원인 확인 → pgvector 0.8.0 소스 재빌드 → 잡 6종 수동 실행 exit 0 |

#### 영향
- **멈춘 기능(2026-11-26 16:02 ~ 2026-12-22 15:22, 약 26일)**: DB 백업(26회 실패), 합성 이벤트 생성(security_events 11-27 이후 0건), 이벤트-위협 매칭(event_threat_matches 0건), 알림 폴러(실행 자체 실패). `vector` 타입을 건드리는 모든 쿼리 실패.
- **정상이던 것**: 해시체인 검증(audit_log 8,292행 고정 상태로 매일 OK — 쓰기가 없어 행 수가 멈춘 것), EPSS 동기화(`epss_model_date` 2026-12-21까지 매일 갱신).
- **데이터 손실**: 없음. 실제(비-SIM) 이벤트는 2026-09-07 이후 없음 → 공백기 실데이터 유실 없음. 합성 이벤트만 미생성.
- **백업 공백**: 2026-11-26 03:45 ~ 2026-12-22 15:22. 이 기간 DB 변경이 사실상 없어 RPO 영향은 미미.
- **잠재 위험(이번에 차단)**: 보존정책(최신 7개 무조건 보존 + 14일 경과 삭제)상 다음 백업이 성공하는 순간 11월 정상 덤프 14개 전부와 0바이트 실패본 12개(11-27~12-08)가 삭제될 상태였음.

#### 원인
pgvector 는 Homebrew 포뮬러가 아니라(현재 포뮬러는 pg18/19 전용) **소스 빌드로 `postgresql@15` 15.19 keg 안**(`lib/postgresql/vector.so`, `share/postgresql@15/extension/vector*`)에 설치돼 있었음. 15.20 업그레이드로 keg가 교체되면서 확장 파일이 함께 사라짐. DB 카탈로그에는 `vector 0.8.0` 이 그대로 남아 있어 로드 시점에 실패.

#### 복구 절차
1. **정상 백업 대피**: `db_backups/pre_incident_20261126/` 로 크기>0 덤프 14개(11-13~11-26) + `roles_*.sql` 14개를 `mv`. `SHA256SUMS.txt` 기록. 보존정책 glob `ls -1t $BACKUP_DIR/security_db_*.dump` 은 하위 폴더를 보지 않음을 확인(매칭 0건).
   - 작업 지시서는 `2026112*` (11-20~11-26) 만 옮기도록 했으나, 실제 정상 덤프가 11-13부터 14개 남아 있었고 전부 14일 경과라 삭제 대상이어서 **전부** 옮김.
2. **진단**: pg15 `pkglibdir`/`sharedir/extension` 에 vector 파일 없음, brew pgvector 미설치, DB `extversion=0.8.0`, `SELECT '[1,2,3]'::vector` 실패 확인.
3. **재빌드**: `git clone --branch v0.8.0 --depth 1 https://github.com/pgvector/pgvector.git /tmp/pgvector-0.8.0` (commit `2627c5ff`).
   - 첫 `make` 실패: pg15 bottle 의 `pg_config` 가 존재하지 않는 `MacOSX27.sdk` 를 sysroot 로 갖고 있어 `stdio.h` 못 찾음 → `make PG_CONFIG=/opt/homebrew/opt/postgresql@15/bin/pg_config PG_SYSROOT="$(xcrun --show-sdk-path)"` 로 해결 후 `make install`.
4. **0바이트 실패본 보존**: 5단계 백업이 12개를 지울 수 있어 26개 전부 `db_backups/failed_20261127_20261222/` 로 `mv`(삭제 안 함, 삭제 여부는 사용자 결정).
5. **잡 재가동**: `launchctl kickstart -k` 로 backup → synth → threatlink → alertpoll → epsssync → auditverify 순차 실행.

#### 검증 결과
- `SELECT '[1,2,3]'::vector <=> '[1,2,4]'::vector` = 0.00854 ✅
- HNSW 인덱스 2개(`idx_security_events_embedding_hnsw`, `threat_reports_embedding_idx`) `indisvalid=t` ✅
- `threat_reports` 유사도 검색 EXPLAIN: 8행뿐이라 기본 플랜은 Seq Scan, `enable_seqscan=off` 시 `Index Scan using threat_reports_embedding_idx` ✅
- 잡 6종 exit 0 ✅. 새 덤프 `security_db_20261222_152211.dump` 28,206,286 bytes, `pg_restore --list` 402 엔트리, 보존정책 삭제 0 ✅
- 재가동 후 쓰기 재개: security_events +1(임베딩 완료), event_threat_matches +3, audit_log 8,292 → 8,294, `fn_verify_audit_chain()` 문제 0행 ✅
- `pre_incident_20261126/` SHA256 28개 전부 일치, 실패본 26개 보존 ✅
- `migrate.py status`: 적용 37 · 미적용 0 · drift 0 ✅ / `pytest tests/ -v`: 14 passed ✅

#### 남은 정리 대상 (사용자 결정)
- `db_backups/failed_20261127_20261222/` 0바이트 덤프 26개(11-27~12-22) — 삭제 후보
- `/tmp/pgvector-0.8.0` 빌드 디렉터리

#### 재발 방지 후보 (다음 단계)
- **실패 알림 헬스체크**: 백업 실패·잡 연속 exit≠0·audit_log 행 수 정체를 alert_log/알림 채널로 통지 (이번엔 26일간 아무도 몰랐음)
- **brew pin**: `brew pin postgresql@15` 로 의도치 않은 업그레이드 방지, 업그레이드 시 pgvector 재빌드 절차 문서화(`PG_SYSROOT` 우회 포함)
- **실패 시 0바이트 파일 처리**: `backup_scheduled.sh` 가 pg_dump 실패 시 `$OUT` 을 남기지 않도록 하고, 보존정책이 0바이트/실패본을 MIN_KEEP 계산에서 제외하도록 수정

### 2026-09-08 KST — 저장소 정리(포트폴리오 대비): ERD 중복 제거 + README ERD 섹션 + 낡은 파일 아카이브

스키마/DB 변경 없음. 순수 파일 정리.

#### 1. ERD 중복 제거 + README ERD 섹션
- `erd.png` 와 `erd_1.png` 가 **바이트 단위로 동일**(md5 `ea308b4749…` 일치)했고 둘 다 커밋돼
  있는데 README 어디서도 참조가 없었다. `git rm erd_1.png` → `erd.png` 하나만 유지.
- `README.md` 「아키텍처 개요」에 **`### ERD (핵심 스키마)`** 하위 섹션 신설:
  `![ERD …](erd.png)` 상대경로 이미지(루트 기준) + 설명. 이미지를 열어 확인한 내용 기준으로,
  ERD 가 V001 핵심 6개 테이블(`assets` / `vulnerabilities` / `asset_vulnerabilities` N:M /
  `security_events` / `responses` / `staff`)과 그 관계만 담고 있고, 이후 추가된 마스터·감사·매칭·
  외부연동 테이블은 생략돼 있음을 명시(전체 구조는 `sql/schema_dump.sql` 로 위임).

#### 2. 낡은 스크래치 파일 아카이브
- `reports/archive/` 신설. `git mv` 로 이동:
  - `roles_list.txt` (초기 `\du` + `resource_limits.sql` 기준 연결제한 psql 덤프 — 정적이라
    이후 role 변경 미반영)
  - `example_query_results.txt` (**"전체 17개 SQL 파일 적용" = V017 시절** 기준 예제쿼리 검증
    결과 — 현재 V037 까지라 완전히 낡음)
- `reports/archive/README.md` 신설: "초기 스냅샷/스크래치, 현재 상태와 안 맞을 수 있음 —
  참고용. 최신은 `PROJECT_LOG.md` 「현재 상태」 / `sql/schema_dump.sql` / `sql/RUN_ORDER.md`."
- 루트 `README.md` 「문서 지도」 아래에 한 줄 인용구로 "초기 스냅샷은 `reports/archive/` 참고"
  만 언급(활성 문서 표에는 넣지 않음).

#### 확인
- `git status`: `D erd_1.png`, `R roles_list.txt → reports/archive/…`, `R example_query_results.txt
  → reports/archive/…`, `M README.md`, `M reports/PROJECT_LOG.md`, 새 `reports/archive/README.md`
  전부 스테이징됨.
- README 의 `erd.png` 는 루트 기준 상대경로라 GitHub 에서 정상 렌더링(파일이 루트에 그대로 있음).
- `sql/RUN_ORDER.md` 는 스키마/문서지도와 무관해 갱신 안 함(이미 최신).

### 2026-09-08 KST — 테스트: pytest 회귀 스위트 신설(8개 시나리오) + CI 연동

마이그레이션 검증절(`-- @migrate:verify`)이 "사람이 눈으로 판단"하던 것 중 보안·무결성상
중요한 8가지를 자동 pass/fail 하는 pytest 로 옮겼다. **스키마 변경 없음** — 새 `V###` 없음.
라이브 `security_db` 는 어떤 단계에서도 접속 대상이 아니고, 전용 스크래치 DB 에서만 돈다.

#### 구조
- **`tests/conftest.py`** — 세션 스코프 픽스처 `scratch_db`:
  - `template1` 로만 유지보수 접속 → `DROP DATABASE IF EXISTS security_db_pytest` →
    `CREATE DATABASE security_db_pytest TEMPLATE template0` → `CREATE EXTENSION vector` →
    `python3 scripts/migrate.py up --database security_db_pytest --skip-verify`.
  - `yield` 후 **성공/실패 무관**하게(`finally`) `security_db_pytest` DROP. `PYTEST_KEEP_DB=1`
    이면 디버깅용으로 남긴다.
  - **라이브 DB 보호(코드로 강제)**: `_connect(dbname)` 은 `security_db_pytest` 와 유지보수용
    `template1` **두 개만** 허용하고, `"security_db"` 는 명시적으로 `RuntimeError`. 테스트/픽스처
    어디에도 dbname 을 바꿀 인자가 없다.
  - 픽스처 `su`(슈퍼유저 커넥션, autocommit=False, 테스트 끝에 rollback) / `set_role`
    (트랜잭션 안에서 `SET LOCAL ROLE` 걸고 빠져나올 때 rollback — 블록 자기완결).
- **`scripts/migrate.py --skip-verify`** 신설: 본문(스키마)만 적용하고 `@migrate:verify` 절은
  건너뛴다. 이유: 여러 검증절이 `\! psql -d security_db ...` 로 **하드코딩된 라이브 DB** 에
  접속한다(V014/V015/V024/V037). 스크래치 DB 프로비저닝에서 이 부작용을 없애려는 것.
- 테스트 파일 3개: `test_data_integrity.py`(#1,2,3,6,7 · 9개 함수) /
  `test_rls_rbac.py`(#4,5 · 3개 함수) / `test_security_rotation.py`(#8 · 2개 함수) — **총 14개 함수**.
  각 테스트는 자기가 만든 위반/조작 데이터를 트랜잭션 롤백으로 정리해 서로 간섭 없음.

#### 8개 시나리오 — 각 테스트가 검증하는 것
1. **V018 FK RESTRICT** — 이벤트가 걸린 `assets` 행, 대응이 걸린 `staff` 행을 `DELETE` 하면
   `ForeignKeyViolation`(`23503`).
2. **V023 감사 해시체인** — 트랜잭션 안에서 이벤트 3건 INSERT(감사 행 생성) → `fn_verify_audit_chain()`
   0 → `trg_audit_log_no_update` 끄고 한 행 `changed_by='ATTACKER'` UPDATE → 검증 ≥1 →
   `ROLLBACK` → 다시 0.
3. **V028 시간 무결성** — `detected_at` 이 `2025-06-01` 인 이벤트에 대해: 과거(`2025-05-01`)
   `action_date` 로 response INSERT → `CheckViolation`(`23514`); 이후(`2025-06-02`) → 통과;
   기존 response 의 `action_date` 를 `2020-01-01` 로 UPDATE → `CheckViolation`.
4. **V029 RLS(svc_event_ingest)** — `SET LOCAL ROLE svc_event_ingest` 후 `[SIM]` 접두사 없는
   description 으로 `security_events` INSERT → `InsufficientPrivilege`(`42501`, "row-level
   security"); `[SIM]` 붙이면 `rowcount==1`.
5. **V015/V019 부서 스코프 RLS** — 슈퍼유저로 전체 이벤트 수와 '인프라팀' 자산 이벤트 수를
   구하고(각각 total > infra_expected > 0 확인), `SET LOCAL ROLE dept_infra` 로 조회한
   이벤트 수 == infra_expected, 보이는 부서 종류 == 1.
6. **V033 제약** — `match_type='THREAT_REPORT'` 인데 `matched_event_id` 도 채운 INSERT →
   `CheckViolation`(chk_etm_target); 같은 `(event_id, match_type, 대상)` 두 번 INSERT +
   `ON CONFLICT DO NOTHING` → 두 번째 `rowcount==0`, 행은 1개.
7. **V036 SIM 정리** — 트랜잭션 안에서 `[SIM]` 이벤트 1건 생성 → 그 이벤트와 실제 이벤트에
   각각 `THREAT_REPORT` 매칭 삽입 → V036 정리 쿼리 실행 → `[SIM]` 발만 삭제, 실제 발 보존,
   "SIM 발 THREAT_REPORT 매칭" 카운트 0.
8. **V037 로테이션 기록** — 6개 운영 role 전부 `pg_shdescription` 에 "로테이션" 문구,
   `pg_authid.rolpassword` 가 전부 `SCRAM-SHA-256%`.

#### 로컬 실행 결과
- `pytest tests/ -v` → **14 passed in 1.86s** (pytest 7.1.1, anaconda python 3.9).
  `requirements-dev.txt` 핀은 `pytest>=7.4`(CI 기준); 로컬 7.1.1 도 이상 없이 통과.
- **일부러 깨뜨려 fail 확인**: 별도 throwaway DB(`security_db_pytest_brk`)에서
  `ALTER TABLE responses DISABLE TRIGGER trg_responses_time_check` →
  V028 "과거 action_date INSERT 거부" 로직이 **거부 안 함(False)** = 그 상태면 pytest 가
  FAIL. `ENABLE TRIGGER` 로 원복 → 다시 거부(True). throwaway DB 삭제. → "테스트가 진짜
  트리거 동작을 검증하고 있다" 확인.
- **라이브 `security_db` 무변화**: 라운드 전후 `current_database()=security_db`,
  `schema_migrations 37`, `migrate.py status` 적용됨 37 · drift 0, `fn_verify_audit_chain()`
  breaks 0. (`security_events`/`event_threat_matches` 행 수는 늘었으나 이는 상시 도는
  launchd `synth`/`threatlink` 잡의 정상 적재이고 테스트와 무관 — 테스트는 `security_db_pytest`
  / `security_db_pytest_brk` 만 건드렸고 둘 다 삭제됨.) 스크래치 DB 잔존 없음.

#### CI 연동
- `.github/workflows/migrate-check.yml` 에 스텝 2개 추가(기존 job 재사용): `pip install -r
  requirements-dev.txt` → `python3 -m pytest tests/ -v`. 서비스 컨테이너
  `pgvector/pgvector:pg15` 안에서 conftest 가 `security_db_pytest` 를 별도로 띄우므로 기존
  "빈 DB 에 security_db 재현" 흐름과 안 부딪힘. pytest 실패 시 job fail.
- 로컬 YAML 검증: `yaml.safe_load` OK, steps 9개.
- 실제 GitHub Actions 클라우드 실행은 이 커밋 push 로 트리거 — 결과는 다음 라운드 확인.

#### 기타
- `RUN_ORDER.md`: 「검증절의 pytest 이관」 섹션 추가(8개 표 + "나머지는 수동" 명시),
  「관련 문서」에 `tests/` 추가, `--skip-verify` 설명 추가.
- `README.md`: 「테스트 실행」 섹션 추가. `requirements-dev.txt` 에 `pytest>=7.4`.
- `.gitignore`: `.pytest_cache/` 추가(pytest 가 루트에 만드는 캐시 폴더).

### 2026-09-08 KST — 운영 준비성: README/환경설정 + 로그 로테이션 + systemd 가이드 + CI 재현성

"현직자가 바로 인수인계 받아 쓸 수 있는" 수준으로 올리기 위한 3트랙. **스키마 변경 없음**
(문서/설정/CI 파일만) — 새 `V###` 없음. 3트랙 전부 완료.

#### 트랙 1 — README + 의존성/환경변수 정비
- **`README.md` 신설(프로젝트 루트)**: 한 줄 소개, 아키텍처 개요표(8개 계층 → 대표 마이그레이션),
  사전 요구사항, **5분 퀵스타트**(createdb → CREATE EXTENSION vector → `pip install -r
  requirements.txt` → `migrate.py up`/`status` → `bootstrap_role_passwords.py` → `SOC_DASHBOARD_AUTH_HASH`
  설정 후 `streamlit run`), launchd job 6종 표, 문서 지도, 보안 주의사항(로컬 trust / scram·V037
  선행 / 대시보드 fail-closed).
- **`requirements.txt` 신설**: 스크립트 import 스캔 결과 = `psycopg2-binary`, `streamlit`, `pandas`,
  `plotly`, `bcrypt`, `requests`, `sentence-transformers`. 하한선만(`>=`), 상한 미고정.
- **`requirements-dev.txt` 신설**: `-r requirements.txt` + `playwright`(≥1.40) — `_shoot_dashboard.py`
  스크린샷 자동화 전용이라 운영 본체에서 분리.
- **`.env.example` 신설**: 코드가 실제 읽는 env 전부 — `PGDATABASE`, `SOC_DASHBOARD_DB_USER`,
  `SOC_DASHBOARD_AUTH_HASH`, `SYNTH_DB_USER`, `ALERT_INCLUDE_SIM`, `SLACK_WEBHOOK_URL`,
  `ALERT_SMTP_HOST/PORT/USER/PASS/FROM/TO`, `NVD_API_KEY`. 각 변수에 "필수/선택 · 쓰는 스크립트" 주석.
  `.env` 는 이미 `.gitignore` 에 걸려 있음(`git check-ignore .env` 로 재확인).

#### 트랙 2 — 운영 견고성
- **로그 로테이션**:
  - `alert_notifier.py`: 파일 직접 append → `logging.handlers.RotatingFileHandler`
    (`maxBytes=5_000_000`, `backupCount=5`). **라인 포맷은 기존과 완전히 동일하게 유지**
    (`Formatter("%(message)s")` + 메시지에 타임스탬프 직접 포함). 스모크 테스트: 알림 1건 발송 →
    `logs/alerts.log` 마지막 줄이 기존과 같은 `YYYY-MM-DD HH:MM:SS  channels=...  title=...  msg=...` 형식.
  - `verify_audit_chain.sh` / `backup_scheduled.sh`: 쉘이라 Python 로거 불가 →
    **스크립트 자체에 `rotate_log()` 함수 추가**(5MB 초과 시 `.1~.3` 으로 밀어냄, macOS `stat -f%z`
    / Linux `stat -c%s` 둘 다 지원, `LOG_MAX_BYTES`/`LOG_KEEP` 로 조정 가능). `mkdir -p` 직후 호출.
  - **선택 근거**: 이 프로젝트의 쉘 스크립트는 이미 자기완결적·방어적이다(`backup_scheduled.sh`
    가 보존정책·TCC 대응을 스스로 담고 있음). newsyslog/logrotate 는 root + 별도 설정 파일이
    필요해 "클론하면 바로 도는" 성질을 깬다. 그래서 **스크립트 자체 방어** 쪽을 택함. 함수를
    비우면 OS 표준 로테이터로 넘길 수 있다고 주석에 명시.
  - 테스트: 작은 파일 → 미회전, 6MB → `.1`, 다시 6MB → `.1`·`.2`, 없는 파일 → `set -e` 에서 exit 0.
- **`sql/SYSTEMD_DEPLOYMENT_GUIDE.md` 신설**(`TLS_SSL_GUIDE.md` 와 같은 톤 — "지금 미적용"):
  launchd 6종 요약, **주기 대응표**(`StartInterval` ↔ `OnUnitActiveSec` ↔ cron `*/N`,
  `StartCalendarInterval` ↔ `OnCalendar` ↔ cron 시:분), systemd `.service`+`.timer` 예시
  (반복형 `threatlink` / 시각고정형 `backup`), 더 가벼운 cron 한 줄씩, 이관 체크리스트.
- **`RUN_ORDER.md` 「forward-only 마이그레이션 정책」 섹션 추가**: 다운 마이그레이션이 없는 건
  의도된 설계 — 적용 파일 불변, 되돌릴 땐 새 `V###` 로 역작업(실사례 V036/V037). 근거 3줄:
  (1) 감사 추적 선형성 유지 (2) 다운 스크립트는 덜 테스트돼 못 믿음 (3) 되돌림도 이력에 남아야 함.
  운영 사고 시 즉시 대응은 백업 복구, 항구 수정은 새 `V###`.

#### 트랙 3 — CI 마이그레이션 재현성
- **`.github/workflows/migrate-check.yml` 신설**: `push`(main) + `pull_request`(main) 트리거.
  - 서비스 컨테이너 `pgvector/pgvector:pg15`(healthcheck 포함).
  - `postgresql-client` 설치 → `CREATE DATABASE security_db` + `CREATE EXTENSION vector` →
    `pip install -r requirements.txt` → **`python3 scripts/migrate.py up`**(V001→최신 한 흐름) →
    `migrate.py status` 출력에 `미적용 0 · drift 0` 없으면 `::error` + `exit 1`.
  - 임베딩 모델 로딩이 필요한 스크립트(`event_threat_linker.py` 등)는 CI 범위 밖 — 스키마
    재현성만 검증.
- **로컬 검증(2026-09-08)**:
  - YAML 유효성: `python3 -c "import yaml; yaml.safe_load(open(...))"` → OK (jobs 1, triggers
    push/pull_request, steps 7).
  - CI 흐름 재현: 스크래치 DB `security_db_ci` 생성 → `CREATE EXTENSION vector` →
    `migrate.py up` → **37건 전부 적용, `적용됨 37 · 미적용 0 · drift 0`**, 검증 grep 매치 확인.
    이후 스크래치 DB 삭제, 라이브 DB(`security_db`) 영향 없음(migs 37, chain breaks 0).
  - 실제 GitHub Actions 클라우드 실행은 이 커밋 push 시 첫 트리거 — 결과는 다음 라운드에 확인.

#### 검증 요약
- 라이브 스키마 무변경: `migrate.py status` 적용됨 37 · drift 0 · `fn_verify_audit_chain()` breaks 0
- `alert_notifier.py` / 두 쉘 스크립트 `py_compile` · `bash -n` 통과, 로테이션 동작 테스트 통과
- CI 워크플로 로컬 YAML + 마이그레이션 재현 통과
- `.gitignore`: 이번 라운드 추가 없음(이전에 `secrets/`, `Claude outputs/` 반영). `.env` 제외 재확인.

### 2026-09-08 KST — 보안(V037): 노출된 V016 비밀번호 로테이션 + SOC 대시보드 로그인 게이트

보안 감사에서 시급 이슈 2건 확인 → 이번 라운드에서 해결.

#### 1. V016 평문 비밀번호 무력화 — `bootstrap_role_passwords.py` + `V037`
- **문제**: `sql/V016__auth_hardening.sql` 이 6개 운영 role
  (`security_analyst`/`security_admin`/`security_manager`, `dept_infra`/`dept_dev`/`dept_sales`)의
  비밀번호를 `<역할명>#Tmp-2026!chg` 패턴으로 평문 커밋. "임시 예시, 운영 시 교체" 주석만
  있고 실제 교체된 적 없음 → 저장소 접근자가 전 계정 비밀번호를 즉시 유추 가능.
- **`scripts/bootstrap_role_passwords.py` 신규**:
  - 대상 6개 role(`--roles` 로 override). 각 role 에 `secrets.token_urlsafe(24)` 랜덤 비밀번호.
  - `psycopg2.sql.SQL("ALTER ROLE {} WITH PASSWORD %s").format(sql.Identifier(role))` — role 은
    식별자 quoting, 비밀번호는 파라미터 바인딩(문자열 concat 없음).
  - 기본은 파일 저장 안 함 → 터미널에 1회만 출력 + "지금 비밀번호 관리자에 저장, 재조회 불가" 경고.
    `--save-to-file` 은 `.gitignore` 로 걸린 경로(`git check-ignore`)만 허용, 아니면 중단.
  - `--dry-run` 지원. `.gitignore` 에 `secrets/` 추가.
  - docstring 에 "현재 trust 인증이라 비밀번호 값은 아직 검사 안 됨 — scram 전환 대비 선제 조치" 명시.
- **실행 결과(2026-09-08)**: 6개 role 전부 로테이션 완료. `pg_authid.rolpassword` 확인 →
  6개 전부 `SCRAM-SHA-256$...` 검증자로 새로 저장됨. 생성된 새 비밀번호 값은 이 로그/커밋/
  코드 어디에도 기록하지 않음(터미널 1회 출력만).
- **`sql/V037__rotate_exposed_role_passwords.sql`**:
  - 본문: `DO $$ ... FOREACH ... COMMENT ON ROLE %I IS %L $$` — 6개 role 에 "비밀번호는
    2026-09-08 `bootstrap_role_passwords.py` 로 로테이션됨, V016 하드코딩 값은 폐기됨" 코멘트(멱등).
  - `@migrate:verify`: (1) 6개 role 코멘트 확인, (2) 검증자 = scram-sha-256 확인,
    (3) `pg_hba_file_rules` 로 로컬 인증 방식 판별 → `\if :local_is_trust` 분기.
    **현재 trust 라 "옛 비밀번호 로그인 실패" 테스트는 SKIP 으로 명시 출력**(거짓 통과 아님).
    scram 전환 후 재실행하면 6개 `\!` 접속 시도가 전부 인증 실패해야 정상 — 검증절에 그 6줄 포함.
  - `migrate.py up` → **ok**. 검증절 [1][2] 통과, [3] trust 감지 SKIP 표시.
- V016 파일 자체는 불변 원칙이라 안 건드림 — `RUN_ORDER.md` V016 행에 "⚠️ 노출됨, V037 로 교체" 각주.

#### 2. SOC 대시보드 로그인 게이트 — `scripts/soc_dashboard.py`
- **문제**: DB 레벨 RBAC(`security_manager`)에만 의존, 앱에 로그인 없음 → `streamlit run` 포트
  접근자 누구나 SOC 데이터 전체 열람 가능.
- **수정**: `st.set_page_config` 직후, `get_conn`/`q` 정의·호출 전에 게이트 삽입.
  - `import bcrypt`. 해시는 `SOC_DASHBOARD_AUTH_HASH` 환경변수로만 주입(코드에 없음).
    평문 비교 없이 `bcrypt.checkpw` 만 사용. 잘못된 해시 형식은 `ValueError` 잡아 안내.
  - **fail-closed**: `SOC_DASHBOARD_AUTH_HASH` 미설정 시 해시 생성 명령을 담은 에러 메시지 +
    `st.stop()`. 절대 fail-open 아님.
  - 미인증(`st.session_state["authenticated"]` 없음/False) 시 비밀번호 입력 폼만 렌더 후
    `st.stop()` → 아래 DB 접속/쿼리 전혀 실행 안 됨. 올바른 비밀번호 시에만 세션 플래그 세팅 + `st.rerun()`.
  - 사이드바 "로그아웃" 버튼(`st.session_state.clear()` + `st.rerun()`).
  - docstring 에 설정법 + "앱 레벨 방어이며 DB 레벨 RBAC 는 유지(defense in depth)" 명시.
- **동작 확인(streamlit headless 실행)**:
  - `SOC_DASHBOARD_AUTH_HASH` 없이 기동 → 서버는 뜨지만(HTTP 200) 로그에 psycopg2/connect
    흔적 전혀 없음 = 에러 후 `st.stop()`, **DB 안 건드림**(fail-closed 확인).
  - 유효 해시 설정 + 미인증 → 동일하게 DB 접속 로그 없음 = 로그인 폼에서 멈춤.
  - `bcrypt.checkpw`: 정답 True / 오답 False / 잘못된 해시 `ValueError` 처리 확인.

#### 검증 요약
- `migrate.py status` → 적용됨 **37** · drift 0 · `fn_verify_audit_chain()` breaks **0**
- 6개 role: scram-sha-256 검증자 재저장 + `COMMENT ON ROLE` 폐기 기록
- 대시보드: 해시 미설정 fail-closed / 미인증 시 DB 미접속 확인
- `.gitignore` 에 `secrets/` 및 (지난 라운드) `Claude outputs/` 추가

### 2026-09-08 KST — 정리(V036): SIM→THREAT_REPORT 매칭 제외 + CLI 검증 + bge-m3 결정 기록

V035 라운드(커밋 6047794)에서 남긴 미해결 메모 3개를 이번 라운드에서 전부 처리.

#### 1. 합성([SIM]) 이벤트가 THREAT_REPORT 매칭에 섞이는 문제 — 데이터 레벨 원인 제거
- **원인**: `event_threat_linker.py` 의 `link_threat_reports()` 가 매칭 대상 이벤트를 뽑을 때
  `[SIM]%` 를 제외하지 않아, 템플릿으로 찍어낸 합성 이벤트가 사람이 큐레이션한 `threat_reports`
  와 매칭되어 `event_threat_matches` 에 6건 저장돼 있었다(대시보드는 SIM 토글로 화면에서만 가림).
- **스크립트 수정**: `link_threat_reports()` pending 쿼리에
  `AND coalesce(e.description,'') NOT LIKE '[SIM]%'` 추가(다른 스크립트들과 동일 컨벤션).
  `link_past_events()` 는 그대로 — 합성/실이벤트 간 패턴 반복을 보는 용도라 제외하지 않음.
- **마이그레이션 `sql/V036__cleanup_sim_threat_matches.sql`**:
  `DELETE FROM event_threat_matches WHERE match_type='THREAT_REPORT' AND event_id IN
  (SELECT event_id FROM security_events WHERE description LIKE '[SIM]%')`.
  `migrate.py up` → **ok (0.023s)**. 검증절 결과:
  - SIM 발 THREAT_REPORT 매칭: **0** (삭제 전 6건: event 41·53·57·58·62·63, 전부 report 4 와
    유사도 0.605~0.699 로 매칭돼 있던 것)
  - 남은 THREAT_REPORT 매칭 98건 전부 실제 이벤트 발
  - SIM 발 PAST_EVENT 매칭 110건은 그대로 유지(의도대로)
  - `fn_verify_audit_chain()` **0행 (breaks=0)** — `event_threat_matches` 는 감사 대상 아님
- **재실행 확인**: `python3 scripts/event_threat_linker.py` 실행 시 THREAT_REPORT 시도 로그에
  실제 이벤트(7·86·87·88)만 나오고 **SIM event_id 는 전혀 안 나옴**. 재발 안 함.
- 리포트 커버리지는 8/8 유지(삭제된 6건이 전부 report 4 라, report 4 는 실제 이벤트 매칭으로 계속 커버됨).

#### 2. `search_similar_reports.py` 대화형 CLI 첫 실사용 검증 (검색어 4개)
| 검색어(요약) | Top-1 | Top-1 유사도 | 정답 리포트 순위 | 평가 |
|---|---|---:|---|---|
| 랜섬웨어로 파일 암호화·금전요구 | rpt2 내부 DB 접근제어 우회 | 0.587 | **rpt3 = 5위 (0.540)** | 약함. 전체가 0.54~0.59 로 뭉침 — rpt3 content 가 "피싱→초기침투→권한상승" 중심이라 "암호화·금전요구" 표현과 의미 거리 |
| 피싱 메일로 인증정보 유출 의심 | **rpt5 피싱 캠페인 자격증명 탈취** | 0.793 | **rpt5 = 1위** | 매우 정확. 2위(0.577)와 격차 큼 |
| 서버에 비정상 트래픽 몰려 서비스 마비 | **rpt6 대규모 DDoS 대응** | 0.641 | **rpt6 = 1위** | 정확. 2위(0.484)와 격차 큼 |
| 협력업체 SW 업데이트 경로 침투 | **rpt8 공급망 공격 분석** | 0.616 | **rpt8 = 1위** | 정확하나 근소 — 2위 rpt4(0.613)와 0.003 차 |
- **종합**: 4개 중 3개(피싱·DDoS·공급망)는 정답 리포트가 1위. 피싱/DDoS 는 격차가 커서 확실,
  공급망은 1위지만 근소차. 랜섬웨어 검색어만 정답이 5위 — 이는 모델 문제라기보다 rpt3 의
  본문이 "랜섬웨어의 결과(암호화·협박)" 가 아니라 "초기 침투 단계" 를 다루기 때문. 코퍼스
  8건 규모의 한계이기도 함. CLI 자체는 정상 동작.

#### 3. bge-m3 비교 여부 결정 — **시도하지 않음** (코드 변경 없음)
- V035 에서 `jhgan/ko-sroberta-multitask` 로 교체해 이미 목표 달성: threat_reports 커버리지
  **8/8**, ground truth 재현율 **100%**, PAST_EVENT 인위적 유사도 1.000 **0건**.
- `BAAI/bge-m3`(1024차원)는 ko-sroberta(768) 대비 pgvector 행 크기·HNSW 인덱스·인코딩 속도
  비용이 더 크다. 현재 데이터 규모(리포트 8건, 실제 이벤트 42건)에서 추가 이득이 불확실하다.
- **재검토 조건**: 리포트/이벤트 수가 크게 늘거나, 영어 등 다국어 위협 인텔이 섞이는 상황.

#### 검증 요약
- `migrate.py status` → 적용됨 **36** · drift 0
- `event_threat_matches` THREAT_REPORT: SIM 발 **0** / 실제 발 **98** / 리포트 커버리지 **8/8**
- `fn_verify_audit_chain()` breaks = **0**

### 2026-09-08 KST — 한국어 임베딩 모델 교체(V035) + 백필 문장 다양화 + 대시보드 ground truth 병기

V034 후속 후보 3개(백필 문장 다양화 / 한국어 임베딩 모델 / 대시보드 정답 병기)를 한 라운드에
처리. 순서: (1) 문장 다양화 먼저 → (2) 모델 교체 + 전체 재임베딩 한 번 → (3) 비교 → (4) 대시보드.

#### 1. 백필 30건 문장 다양화 — `backfill_event_descriptions.py --rewrite`
- 1차 백필은 (event_type, asset, CVE) 조합이 같으면 문장이 **바이트 단위로 동일** → PAST_EVENT
  매칭에 유사도 정확히 1.000 이 26건. 대표 중복군: 결제API서버·비정상접근·CVE-2025-0255
  (event 18/19/22/25), 사내DB서버·비정상접근·CVE-2025-0099(2/26/29/30), 결제API·권한상승·
  CVE-2025-0378(20/23).
- 스크립트에 `--rewrite` 모드 추가: 문장 끝에 그 이벤트의 실제 `status`(미대응/진행 중/완료)
  + 첫 `responses.action_taken` 의 요지(쉼표 앞 구절)를 한 조각 덧붙인다. 둘 다 실데이터.
  `UPDATE … WHERE event_id = %s` 로 30건 명시 지정(이미 채워져 있으니 IS NULL 안 씀).
- 미리보기 검토 후 반영: **30건 UPDATE, 고유 문장 23 → 30/30**, 완전 동일 문장 0.
  `fn_verify_audit_chain()` **breaks = 0**.

#### 2. 임베딩 모델 교체 — `sql/V035__reembed_korean_model.sql` + 스크립트 3종
- **모델 선정**: 후보 `jhgan/ko-sroberta-multitask`(한국어 특화, 768차원) 를 먼저 사전
  평가(스크래치 스크립트). 결과가 명확해 `BAAI/bge-m3`(1024차원, 더 무거움)는 시도 안 함:
  - 피싱 대표 이벤트 80 ↔ report 5 유사도 **0.523(6위) → 0.755(1위)**.
  - 5개 캠페인 대표(77/80/82/83/84) 전부 자기 리포트가 raw 유사도 **1위**.
  - 큐레이션 1~30 쌍 유사도 ≥0.9995 개수 **0**(문장 다양화 + 새 모델로 인위적 1.000 소멸).
  - 로컬 로드 ~26s(CPU), 인코딩 빠름 — 감당 가능.
- **V035(스키마)**: `threat_reports.embedding`·`security_events.embedding` 을 `VECTOR(384)`
  DROP 후 `VECTOR(768)` ADD(차원이 달라 ALTER TYPE 불가), 두 HNSW 인덱스 DROP 후 재생성,
  `COMMENT ON COLUMN` 갱신, `event_threat_matches` **TRUNCATE**(이전 모델 기준 유사도라 폐기).
  `migrate.py up` → **ok (0.037s)**. 검증절: 두 컬럼 `vector(768)`, 인덱스 재생성, 임베딩·매칭
  전부 비워짐, `fn_verify_audit_chain()` 0행(DDL 은 감사 트리거 미발화).
- **스크립트**: `event_threat_linker.py` / `generate_embeddings.py` / `search_similar_reports.py`
  의 `MODEL_NAME` 을 새 모델로 변경(주석에 이전 모델명·교체 이유 기록).
- **재임베딩**: `generate_embeddings.py`(threat_reports 8건) + `event_threat_linker.py`
  (security_events 79건 전량 + 매칭 재계산). THREAT_REPORT 매칭 104 / PAST_EVENT 216(전체).

#### 3. `MIN_SIMILARITY` 재검토 → 0.45 → **0.60**
새 모델의 유사도 분포가 통째로 이동. 이벤트별 raw TOP-1 THREAT_REPORT 유사도:

| 이벤트 | 건수 | min | 평균 | 중앙값 | max | TOP-1 ≥ 0.60 |
|---|---:|---:|---:|---:|---:|---:|
| 실제(non-SIM) | 42 | 0.526 | 0.707 | 0.725 | 0.872 | 38 |
| SIM | 37 | 0.401 | 0.538 | 0.551 | 0.699 | 6 |

- 이전 MiniLM 은 무관 쌍이 0.45~0.53 이라 0.45 를 잡았다. ko-sroberta 는 **명백히 맞는 매칭이
  0.60~0.87 클러스터, 약한/무관 쌍이 0.40~0.55 클러스터** 로 갈라져 0.60 이 골짜기에 위치.
- 0.60 적용 시 실제 이벤트 38/42(90%) 유지, SIM 이벤트 대부분 제외.

#### 4. 비교표 — V033 / V034 / V035 (실제 non-SIM 이벤트 기준, `event_threat_matches`)

| 라운드 | 모델 | THREAT_REPORT 평균/중앙/최대 | PAST_EVENT 평균/중앙/최대 | 유사도 1.000 | 리포트 커버리지 |
|---|---|---|---|---:|---:|
| V033 (A/B) | MiniLM 384 | 0.634 / 0.603 / 0.876 | 0.907 / 0.962 / 1.000 | 26 | 6/8 |
| V034 | MiniLM 384 | 0.708 / 0.759 / 0.936 | 0.875 / 0.911 / 1.000 | 26 | 7/8 |
| **V035** | **ko-sroberta 768** | **0.694 / 0.697 / 0.872** | **0.845 / 0.859 / 0.986** | **0** | **8/8** |

- **THREAT_REPORT 평균 유사도는 비슷(~0.69)하지만 의미가 다르다**: V033/V034 는 최고 유사도
  0.936 이 *틀린 매칭*(event 77 랜섬웨어 ↔ report 4 방화벽, 산문체 유사)이었고, V035 최고
  0.872 는 *맞는 매칭*(event 82 ↔ report 6 DDoS). 크기는 조금 내려갔지만 **상위권이 신뢰 가능**.
- **PAST_EVENT**: 평균 0.875→0.845, 유사도 1.000 **26 → 0**. 남은 고유사도는 실제 사건 몰림
  구간(캠페인)이라 정상 신호.
- **리포트 커버리지 6/8 → 8/8**: report 5(피싱)가 4건, report 7(클라우드)이 1건 잡힘 등 전부 포함.

#### 5. (4) 대시보드 — `soc_dashboard.py` 섹션 i 재구성
- **i-0. 수동 연결 (ground truth)** 신설: `threat_reports.related_event_id` 로 사람이 확인한
  이벤트↔리포트 8쌍 + **"자동매칭 재현" 컬럼**(그 쌍을 i-1 모델 매칭이 잡아냈는지 O/X).
  캡션에 재현율 표기.
- 섹션 제목·캡션을 "수동 연결(ground truth) vs 자동 매칭(모델 예측)" 으로 명시. i-1/i-2 는
  "모델이 알아서 찾아낸 것" 이라고 구분.
- **결과: 정답 8쌍 전부 i-1 이 재현(재현율 100%)**. 즉 새 모델 + 임계값 0.60 조합이 사람이
  확인한 링크를 하나도 놓치지 않음.

#### 6. 결론 / 남은 것
- **모델**: `jhgan/ko-sroberta-multitask` 채택. report 5 포함 커버리지 8/8, ground truth 재현율
  100%, 인위적 유사도 1.000 소멸. 전체적으로 **명확히 개선**.
- 남은 것: (a) `search_similar_reports.py` 는 모델명만 바꿨고 실사용 검증은 안 함(대화형 CLI).
  (b) SIM 이벤트가 여전히 THREAT_REPORT 매칭에 일부(6건) 들어옴 — SIM 필터로 대시보드에선
  가려지므로 방치. (c) bge-m3 는 미시도(현 모델로 목표 달성).

### 2026-09-08 KST — 실제 이벤트 12건 추가 (V034): threat_reports 5개 주제 커버리지 + 표본 다양화

직전 라운드에서 남긴 표본 부족(실제 이벤트 30건) + `threat_reports` 커버리지 공백을 메꿨다.
`threat_reports` 8건 중 3(랜섬웨어)·5(피싱 자격증명 탈취)·6(DDoS)·7(클라우드 버킷 오설정)·
8(공급망)은 `related_event_id` 가 NULL 이라 대응까지 이어진 큐레이션 이벤트가 없었다.

#### 1. `sql/V034__threat_campaign_events.sql` (데이터 전용 마이그레이션)
- **security_events +12건** (event_id 77~88, `[SIM]` 없음, 지어낸 CVE 없음):
  - 랜섬웨어 캠페인 3건(메일서버-01 최초침투 → 직원노트북-023 권한상승[CVE-2025-0150 연결]
    → 사내DB서버 lateral movement, 시간순), 피싱 캠페인 2건(메일서버-01 피싱 신고 →
    VPN게이트웨이 도용계정 재접속[IN_PROGRESS]), DDoS 1건(사용자포털), 클라우드 버킷 1건
    (백업스토리지, 정책위반), 공급망 1건(개발자워크스테이션-07, 악성코드탐지)
  - 일반 4건: 웹취약점스캔(결제API서버, CVE-2025-0255 연결), 무차별대입시도(VPN게이트웨이,
    CVE-2025-0301 연결), 정책위반(콜센터단말-14, 미승인 SW), 로그위변조시도(로그수집서버, IN_PROGRESS)
  - 문장은 12건 전부 손으로 다르게 작성. `detected_at` 2026-08-25~09-07 분산, 캠페인 내부는 시간순.
- **responses +12건** (event 당 1건, `action_date` = `detected_at` + 오프셋 → V028
  `fn_validate_response_timing` 통과). 리포트별 실제 대응 반영(랜섬웨어=격리·IOC배포,
  피싱=전사 비번초기화+MFA, DDoS=CDN 스크러빙+레이트리밋, 클라우드=버킷 비공개+접근로그 전수검토,
  공급망=패키지 롤백+빌드 서명·해시 검증 단계 추가).
- **threat_reports.related_event_id UPDATE**: report 3→77, 5→80, 6→82, 7→83, 8→84
  (`WHERE related_event_id IS NULL` 한정). 이제 **8건 전부 연결**.
- 적용: `migrate.py up` → **ok (0.052s)**. 검증절: 타이밍 위반 0, `fn_verify_audit_chain()` 0행.

#### 2. 검증
- **FK/CHECK**: `security_events`/`responses`/`threat_reports` 의 FK 5종·CHECK 4종 전부
  `ALTER TABLE … VALIDATE CONSTRAINT` 재검증 통과(V034 트랜잭션이 커밋된 것 자체가 1차 증거).
- **감사 해시체인**: `fn_verify_audit_chain()` **breaks = 0** (INSERT 12 + UPDATE 5 로
  `audit_log` 정상 증가, 체인 무결).
- **RLS**: `SET ROLE security_analyst` → 신규 12건 전부 보임(RBAC `USING true`).
  `SET ROLE dept_dev` → 12건 중 **3건만** 보임(개발팀 자산 = 사용자포털·결제API서버·
  개발자워크스테이션-07). 부서 스코프 정상.
- `migrate.py status` → 적용됨 34 · drift 0.

#### 3. `event_threat_linker.py` 재실행 결과
신규 임베딩 12건 · THREAT_REPORT 매칭 +31 · PAST_EVENT 매칭 +34.

#### 4. (8-1) THREAT_REPORT 리포트별 커버리지 — 6/8 → **7/8** (report 5 여전히 공백)
`event_threat_matches` 에 매칭이 잡히는 리포트: 이전 라운드 6개(1,2,4,6,7,8) →
이번 **7개(+report 3)**. **report 5(피싱 자격증명 탈취)는 아직도 0건.**
- 원인은 데이터가 아니라 **임베딩 모델(all-MiniLM-L6-v2, 384d)의 한국어 의미 해상도**.
  피싱 대표 이벤트 80 의 리포트별 raw 코사인 순위: report 4(방화벽 커널 권한상승, 0.843) >
  report 7(클라우드 버킷, 0.823) > report 2(0.769) > report 8(0.723) > report 3(0.564) >
  **report 5(0.523, 6위)**. 모델이 "…대응 보고서" 산문체(리포트 4·7)를 주제 일치보다 위로
  잡아, 정작 주제가 맞는 report 5 가 `TOP_K=3` 밖으로 밀린다.
- `TOP_K` 를 6까지 올리면 report 5 가 들어오지만 모든 이벤트에 느슨한 매칭 6개가 붙어 노이즈
  급증 → 이득보다 손해. `MIN_SIMILARITY` 문제는 아님(0.523 > 0.45).
- **다만 `threat_reports.related_event_id = 80` 큐레이션 링크는 스키마에 존재**하므로,
  대시보드/분석이 임베딩 매칭 대신 이 직접 링크를 쓰면 report 5 도 이벤트와 이어진다.
- 참고: report 1 은 `related_event_id` 가 원래 있던 것이고, coverage 쿼리에서 8개 중
  report 1·5 를 빼면 나오는 7개가 아니라 **report 5 만 빠진 7개**임(report 1 은 매칭 5건 있음).

#### 5. (8-2) PAST_EVENT 인위적 1.000 중복 — **신규 이벤트에서는 사라짐**
| 구간 | PAST_EVENT 매칭 | 유사도 정확히 1.000 | 텍스트 완전 동일 | 평균 | 중앙값 | 최대 |
|---|---:|---:|---:|---:|---:|---:|
| V034 신규(77~88) 발 | 34 | **0** | **0** | 0.791 | 0.862 | 0.928 |
| 기존 백필(1~30) 발 | 90 | 26 | 26 | 0.907 | 0.962 | 1.000 |
- 문장을 12건 전부 다르게 손으로 쓴 결과, 신규 이벤트 PAST_EVENT 매칭에는 **바이트 동일
  문장이 0건**, 유사도 1.000 이 0건. 지난 라운드 백필(템플릿 평탄화로 30건 중 고유 23개,
  1.000 매칭 26개)과 대조적. 가설대로 개선됨.
- 기존 백필분의 1.000 26건은 그대로 남아 있음(재작성 안 함). 필요 시 별도 라운드에서
  `backfill_event_descriptions.py` 문장 다양화로 처리.

#### 6. 실제 이벤트 종합 분포 (1~30 + 77~88, non-SIM 42건 기준)
| match_type | 매칭수 | 1.000 | 평균 | 중앙값 | 최대 |
|---|---:|---:|---:|---:|---:|
| THREAT_REPORT | 58 | 0 | 0.708 | 0.759 | 0.936 |
| PAST_EVENT | 124 | 26 | 0.875 | 0.911 | 1.000 |
- THREAT_REPORT 평균이 지난 라운드 0.634 → **0.708**, 최대 0.876 → **0.936**(랜섬웨어 대표
  이벤트 77 ↔ report 4). 표본이 늘고 문장 품질이 좋아지며 유사도 자체는 올라감.
- 남는 한계: 유사도가 올라도 **주제 정합**은 여전히 약함(위 4번). 매칭 상위권을 여전히
  산문체 리포트 4·7 이 차지.

#### 7. 결론 / 남은 것
- **커버리지**: `related_event_id` 는 8/8 연결 완료. `event_threat_matches` 기준은 **7/8**
  (report 5 는 임베딩 모델 한계로 공백 — 데이터로는 해결 불가, 있는 그대로 기록).
- **PAST_EVENT 아티팩트**: 신규 이벤트는 인위적 1.000 없음(해결). 기존 백필분 26건은 잔존.
- 후속 후보: (a) 한국어에 강한 임베딩 모델(예: `ko-sroberta`, `bge-m3`) 로 교체 시 주제
  정합·report 5 커버리지 재평가, (b) 기존 백필 문장 다양화, (c) 대시보드 섹션 i 에
  `related_event_id` 직접 링크 표시를 임베딩 매칭과 병기.

### 2026-09-08 KST — 원본 이벤트 description 백필 + 실데이터 기준 매칭 품질 검증 (A/B)

지난 라운드(V033)에서 미확인으로 남긴 두 가지를 이번에 확인했다. **(A)** 합성 이벤트
PAST_EVENT 유사도가 0.9+ 로 몰린 게 정말 문구 템플릿 재사용 때문인지, **(B)** 순수 실제
(비-SIM) 이벤트끼리는 매칭 품질이 어떤지. (B) 확인을 위해 그동안 임베딩 대상이 아니었던
큐레이션 원본 이벤트 30건(`description IS NULL`)을 실데이터로 백필했다.

#### 1. (A) 합성 이벤트 문구 템플릿 — 코드로 확정
`scripts/generate_synthetic_events.py` 확인 결과 **가설 맞음**. 근거(코드 인용):
- `TEMPLATES` (line 66–119): event_type 별로 **고정 포맷 문자열 2~3개** 리스트. 예)
  `"악성코드탐지": ["{asset} EDR 이 의심 프로세스 격리 (sha256 {hash}...)", "{asset} 에서 알려진 악성 IOC 도메인 접속 시도", "{asset} 에 랜섬웨어 계열 행위 탐지, 자동 격리"]`
- `make_description()` (line 139–148):
  `tpl = random.choice(TEMPLATES.get(etype, GENERIC))` → `return SIM + tpl.format(ip=…, n=random.choice([3,5,7,8,12,15,22,35,48,120,300]), asset=asset_name, user=random.choice(FAKE_USERS), hash=…, etype=etype)`
- 즉 합성 description = **29개 고정 스켈레톤 중 하나** + 슬롯 치환뿐. 치환값도 `{n}` 은 11개
  고정 정수, `{user}` 는 6개 고정(`FAKE_USERS`, line 62), `{ip}` 는 문서용 대역. 문장 뼈대는
  템플릿당 100% 고정.
- 게다가 일부 템플릿은 `{asset}` 조차 안 씀 — line 94 `"피싱 의심 첨부(.html) {n}건 자동 격리"`,
  line 98 `"SMB 인증 실패 급증: 분당 {n}회, 소스 {ip}"`. 이런 템플릿에서 나온 두 이벤트는
  **숫자 하나만 다름** → 임베딩 코사인 0.97+ (지난 라운드에서 관측된 event 48↔56 = 0.972 와 일치).

#### 2. (B) 데이터 준비 — `scripts/backfill_event_descriptions.py` (신규)
- 대상: `description IS NULL` 인 큐레이션 이벤트 **30건**(event_id 1~30). V029 에서 컬럼이
  뒤늦게 추가돼 소급 반영이 안 됐던 것.
- 각 이벤트가 이미 참조하는 실데이터만으로 한 줄 한국어 요약 생성:
  `assets.asset_name` + `vulnerabilities.cve_id`/`description`(vuln_id 있을 때) + `severity`
  + `event_type`. `responses.action_taken` 은 미리보기에만 표시하고 문장엔 넣지 않음.
  **새 사실 없음** — 문장의 모든 명사가 위 컬럼에서 옴. `[SIM]` 접두사 안 붙임.
- `UPDATE … WHERE description IS NULL` 로 한정(멱등). 미리보기 30건 육안 검토 후 `--apply`.
- 결과: **30건 UPDATE·커밋**. `description IS NULL` 잔여 0. 감사 트리거 정상 발동
  (`audit_log` 에 `security_events UPDATE 30` 행). **`fn_verify_audit_chain()` breaks = 0**.
- 임베딩/매칭: `event_threat_linker.py` — launchd(`threatlink`, 10분)가 이미 30건을 처리한
  뒤라 수동 실행은 "신규 임베딩 0건". 현재 `security_events` 63건 **전부 embedding 채워짐**.

#### 3. (B) 결과 — 실제 이벤트 vs SIM 이벤트 유사도 분포 (`event_threat_matches`)

| match_type | 이벤트 | 매칭수 | 평균 | 중앙값 | 최대 | ≥0.9 |
|---|---|---:|---:|---:|---:|---:|
| PAST_EVENT | 실제(curated) | 90 | 0.907 | 0.962 | 1.000 | 58 |
| PAST_EVENT | SIM | 99 | 0.817 | 0.818 | 0.983 | 34 |
| THREAT_REPORT | 실제(curated) | 27 | 0.634 | 0.603 | 0.876 | 0 |
| THREAT_REPORT | SIM | 52 | 0.523 | 0.529 | 0.598 | 0 |

- **THREAT_REPORT — 가설 방향대로**: 실제 이벤트는 0.45~0.88 로 **넓게 퍼지고 더 높음**,
  SIM 은 52건 전부 0.45~0.60 에 **바짝 뭉침**(최대 0.598). SIM 문장("포트 스캔 15회 탐지",
  "사칭 메일 신고")은 특정 리포트와 의미 연결이 없어 임계값 바로 위 약한 매칭만 걸림.
  단, 실제 이벤트도 **정밀도는 보통** — 유일하게 의미상 정확한 짝(OpenSSL 이벤트 1·8·28 ↔
  "2024년 OpenSSL 원격코드실행 침해사고 사례 분석")이 0.67~0.76 에 그침. 오히려 vuln 연결이
  없어 문장이 일반적인 이벤트 4·6·9 가 리포트 산문체와 겹쳐 상위권(0.74~0.88)을 차지.
- **PAST_EVENT — 예상과 반대**: 실제 이벤트가 SIM 보다 **오히려 더 높음**(평균 0.907 vs
  0.817, 90건 중 58건이 ≥0.9). 원인은 **이번 백필 스크립트가 SIM 과 같은 약점을 재현**한 것:
  (event_type, asset, CVE) 가 같은 이벤트에 대해 템플릿이 **바이트 단위로 동일한 문장**을
  생성 → 30건 중 고유 description 은 23개, 26개 매칭이 유사도 **정확히 1.000**(텍스트 동일).
  텍스트가 다른 64개 매칭도 평균 0.869 (예: event 5 "사용자포털 대상 웹 취약점 스캐닝…
  CVE-2025-0210" ↔ event 17 "결제API서버 대상 웹 취약점 스캐닝… CVE-2025-0210" = 0.996,
  자산명만 다름).
- **단, 이 높은 유사도의 일부는 진짜 신호**: 큐레이션 이벤트 17~25 는 2025-08-14 결제API서버
  한 자산에 몰린 사건(같은 캠페인), 26~30 은 2025-09-01 사내DB서버에 몰린 사건. 실제로 반복된
  상관 이벤트라 유사도가 높은 게 맞다. 문제는 **정확히 1.000** 인 부분(문장 평탄화 아티팩트).
- **대시보드 확인**: `soc_dashboard.py` 섹션 i 를 "합성 데이터 포함 보기 OFF"(기본)로 보면
  이제 순수 실제 이벤트만 남는다. i-2(PAST_EVENT) 상위 15는 전부 위 사건 몰림 구간의 실제
  이벤트 1.000 쌍으로 채워짐(SIM ON 이어도 이들이 SIM 0.97 대를 눌러 상위 유지). i-1은
  0.59~0.876 범위로 채워짐. **streamlit 자체는 이 환경에서 대화형 실행 불가**라, 섹션 i 와
  동일한 필터(`coalesce(description,'') NOT LIKE '[SIM]%'`)·정렬을 SQL 로 재현해 확인함.

#### 4. 결론
- **(A)**: 확정 — 합성 이벤트는 고정 템플릿 + 슬롯 치환이라 PAST_EVENT 유사도가 구조적으로
  높다. 코드 근거 명확.
- **(B)**: THREAT_REPORT 는 실제 이벤트가 SIM 보다 높고 넓게 퍼짐(가설과 같은 방향), 다만
  절대 정밀도는 중간. PAST_EVENT 는 **가설과 반대로** 실제 이벤트가 더 높게 나왔는데, 이는
  이번 백필 문장이 (type, asset, CVE) 동일 시 같은 문장을 만들어낸 탓 — SIM 의 약점을 그대로
  재현. 있는 그대로 기록함.

#### 5. 남은 할 일
- 백필 description 다양화: `detected_at`/`status`/이벤트별 `action_taken` 요지를 한 조각 섞어
  (type, asset, CVE) 동일 이벤트도 문장이 갈라지게 하면 PAST_EVENT 1.000 아티팩트가 줄어든다.
  실데이터 범위 안에서만. (이번엔 "실데이터만·한 줄" 스펙 지키느라 미적용, 후속 후보.)
- `MIN_SIMILARITY`(0.45) 재검토: THREAT_REPORT 실제 이벤트 정밀도가 낮아, 임계값을 올리면
  약한 매칭이 정리되지만 진짜 짝(OpenSSL 0.67)도 같이 잘릴 수 있음 — 데이터 더 쌓고 판단.
- 큐레이션 원본 이벤트에 `[SIM]` 아닌 실제 대응(`responses`)이 있는데 문장에 안 녹임 —
  필요 시 별도 컬럼/뷰로.

### 2026-09-08 KST — Git 저장소 초기화 + 단계별 커밋 히스토리 재구성 + GitHub 비공개 저장소

#### 1. 저장소 초기화
- `~/security_db_project/` 는 그동안 git 관리가 아니었음(`.gitignore` 만 존재). `git init -b main`.
- `git config` 사용자: `hyeonggeun <polkmn0721@gmail.com>` (전역 설정 사용).

#### 2. 단계별 커밋 재구성 (총 14 커밋, 실제 작업 시점으로 backdate)
`schema_migrations.applied_at` + V*.sql 파일 mtime + `PROJECT_LOG.md` 히스토리를 근거로
논리적 단계별 커밋. `GIT_AUTHOR_DATE`/`GIT_COMMITTER_DATE` 를 실제 시점에 맞춤:

| 날짜 | 커밋 | 포함 |
|---|---|---|
| 2026-09-02 | 핵심 스키마 + 기본 뷰 | V001, ERD, .gitignore |
| 2026-09-03 | pgvector 벡터 유사도 검색 | V002 + 임베딩/검색 스크립트 |
| 2026-09-03 | 고도화 6종 | V003–V008 |
| 2026-09-03 | 데이터 확충 + 트랜잭션 + 인덱스 | V009–V011 |
| 2026-09-04 | 실무보완 5종 + 백업복구 | V012–V016, `backup_restore.sh` |
| 2026-09-04 | NVD 연동 + SOC 대시보드 | V017 + `nvd_*.py`, `soc_dashboard.py`, 대시보드 스크린샷 |
| 2026-09-07 | QA 라운드: FK/departments/CHECK | V018–V020 |
| 2026-09-07 | 보안 하드닝 + TLS 가이드 | V021–V026, `TLS_SSL_GUIDE.md` |
| 2026-09-07 | migrate.py 도구화 + 백업자동화 + V027/V028 | `migrate.py`, `RUN_ORDER.md`, `schema_dump.sql`, backup plist |
| 2026-09-07 | 합성 이벤트(V029) + 프로젝트 홈 이동 | V029, `generate_synthetic_events.py`, synth plist |
| 2026-09-07 | 복구드릴/SIM필터/감사자동검증/성능 | `verify_audit_chain.sh`, `PERFORMANCE_NOTES.md`, `PROJECT_LOG.md`, SIM 스크린샷 |
| 2026-09-07 | KISA 스캐너 연동(V030) | V030, `kisa_scanner.py`, `import_kisa_results.py`, `reports/kisa_scans/` |
| 2026-09-07 | EPSS 연동(V031) | V031, `epss_sync.py`, EPSS 스크린샷 |
| 2026-09-07 | 실시간 알림(V032) + EPSS 스케줄 | V032, `alert_notifier.py`, `alert_poller.py`, 2개 plist |
| 2026-09-08 | Git 워크플로 + 문서 최신화 | 이 커밋 (`RUN_ORDER.md` Git 메모, `PROJECT_LOG.md`) |

- 커밋 메시지: 각 단계 "무엇을 왜" 1~3줄 한글.
- 재구성 한계: `RUN_ORDER.md`/`schema_dump.sql`/`PROJECT_LOG.md` 는 최종본만 존재해 그 태어난 커밋에
  최신 내용이 들어감(중간 상태 재현 불가). 마이그레이션 파일·스크립트는 단계별로 정확히 배치됨.

#### 3. `.gitignore` 재점검
- 제외 확인: `db_backups/`(1.1MB, 덤프+roles), `logs/`(alerts/audit_verify), `*.dump`, `__pycache__`, `.venv/`,
  `.env*`, `.pgpass`, `*.pem/*.key`, `*secret*`, `*credential*`, `.DS_Store`.
- **포함**: `screenshots/`(7.8MB, 16장 — 포트폴리오용), `reports/kisa_scans/*.log`(스캔 증적, `!` 예외처리),
  `sql/*.sql`, `sql/schema_dump.sql`.
- 민감파일 스캔: `.env`/`.pgpass`/자격증명 파일 없음 확인. `auth_hardening.sql` 의 `Xxx#Tmp-2026!chg` 는
  "임시 예시 비밀번호"(운영 반영 시 교체 전제)라 커밋 대상 유지.
- 추적 파일 86개.

#### 4. GitHub 비공개 저장소
- `gh` CLI 는 이 세션에서 `brew install gh` 로 설치했으나 **미인증**(`gh auth status` → not logged in).
- `gh auth login` 은 브라우저/디바이스코드 대화형이라 **사용자가 직접 실행 필요**. 아래 「다음 할 일」 참고.
- 로컬 커밋 14개는 완료. 인증 후 `gh repo create` + `git push` 만 하면 됨.

#### 다음 할 일 (사용자)
```
gh auth login                       # 브라우저 로그인 (GitHub.com, HTTPS, 프로토콜 git)
gh repo create security-db-project --private --source=. --remote=origin --push
# (repo 이름 대안: security-db-soc, security-event-vuln-db 등)
```
그 다음부터는 매 라운드 종료 시 `git add -A && git commit -m "..." && git push`.

---

### 2026-09-07 22:30 KST — 실시간 알림/에스컬레이션 파이프라인 + EPSS 재동기화 스케줄 (V032)

> 작업 중 맥이 절전되며 응답이 끊겼으나, 다음 세션에서 상태 확인 결과 **모든 변경은 정상 반영**돼 있었다
> (V032 적용됨, 스크래치 DB·docker 컨테이너 정리 완료, launchd 5종 exit 0). 아래는 이번 작업 상세.

#### 1. 알림 발송 모듈 `scripts/alert_notifier.py`
- `notify(title, message, subtitle, url)` → 있는 채널을 순서대로 시도(하나 실패해도 계속):
  · **macOS 네이티브** (`osascript display notification`) — 기본, 외부 의존 없음
  · **Slack Incoming Webhook** — `SLACK_WEBHOOK_URL` 있으면
  · **이메일(SMTP)** — `ALERT_SMTP_HOST/PORT/USER/PASS/FROM/TO` 있으면
- 채널 무관하게 항상 `logs/alerts.log` 기록. CLI(`--title/--message/...`)도 지원.
- 현재 환경: macOS 채널만 활성(테스트 시 `channels=macos` 확인).

#### 2. 트리거 방식 — **폴링(launchd 2분) 채택** (LISTEN/NOTIFY 아님)
근거:
- 이 프로젝트 운영 계층이 이미 전부 launchd 주기 잡(backup/synth/auditverify) → **일관성**, 상주 데몬 수명관리 불필요.
- NOTIFY 는 리스너 없을 때 **유실**(영속성 없음). 폴링 + `alert_log` dedup 은 실행이 밀려도 다음 주기에 **자가복구**.
- 규모가 작아(이벤트 수십~수백/일) 2분 지연은 학교 SOC 데모에 충분.
- 대량/즉시성이 필요해지면 `security_events` 트리거 `pg_notify` + 상주 리스너로 전환(그때도 `alert_log` dedup 재사용).

`scripts/alert_poller.py` (launchd `com.security-db.alertpoll`, `StartInterval 120`):
- **소스 a** — `security_events` 중 `severity='CRITICAL' AND detected_at >= now()-2h` 이고 아직 미알림.
  · 시간창 2h: 1년 전 이벤트 알림은 무의미. 첫 실행이 과거 CRITICAL 로 폭주하는 것도 방지.
  · **`[SIM]` 이벤트도 알림 대상**에 포함하되 문구 앞에 `[SIM]` 표기 + 제목에 `[SIM]` (`ALERT_INCLUDE_SIM=0` 이면 제외).
    이유: 합성 주입 파이프라인이 CRITICAL 을 만들어내는지도 SOC 가 봐야 하고, 데모에서 알림이 자연스럽게 뜬다.
- **소스 b** — `fn_verify_audit_chain()` breaks>0. `verify_audit_chain.sh` 도 ALERT(exit 2) 시 `alert_poller.py --source audit` 호출.

#### 3. 중복 알림 방지 — `alert_log` 테이블 (V032)
- **별도 테이블** 선택(`security_events` 에 `alerted_at` 컬럼 추가 안 함): 컬럼 UPDATE 는 감사 트리거를
  발화시켜 `audit_log`/해시체인에 잡음을 남긴다. `alert_log` 는 `security_events` 를 안 건드린다.
- `alert_log(alert_id, alert_type CHECK IN(CRITICAL_EVENT|AUDIT_CHAIN), ref_key, severity, summary,
  channels TEXT[], is_synthetic, payload JSONB, created_at)` + **`UNIQUE(alert_type, ref_key)`**.
- 폴러: `INSERT .. ON CONFLICT (alert_type, ref_key) DO NOTHING RETURNING alert_id` → 행 반환되면 신규 → 발송,
  발송 후 `channels` 기록. 폴링이 겹쳐 돌아도 원자적으로 1회만.
- `ref_key`: CRITICAL_EVENT=`event_id`, AUDIT_CHAIN=`db명:breaks수:깨진audit_id들`(같은 손상은 재알림 안 함, 새 손상은 알림).
- GRANT: SELECT analyst/admin/manager, INSERT security_admin. RLS 없음.

#### 4. 테스트 — 전부 통과
- **CRITICAL 이벤트**: 강제로 `security_events` 에 `CRITICAL` 1건(#59) INSERT → `alert_poller.py` →
  macOS 알림 발송 확인(`logs/alerts.log`). 폴러 재실행 → **dedup, 재알림 없음**. (테스트 후 #59 삭제, `alert_log` 행은 유지 — ref_key 텍스트라 무해)
- **감사체인 ALERT**: 스크래치 `security_db_chaintest`(V001~V032) 구축 → `audit_log` 한 행 강제 조작(트리거 잠깐 비활성) →
  `verify_audit_chain.sh` exit 2 → `alert_poller.py --source audit --database security_db_chaintest` →
  `감사로그 해시체인 손상 감지! breaks=1 깨진 audit_id=[2]` 알림 발송. 재실행 → dedup. **라이브 감사로그 미변경**. 스크래치 DROP.
- 알림 로그(`logs/alerts.log`) 3건 남음: 수동 테스트 / CRITICAL #59 / chaintest ALERT.

#### 5. EPSS 재동기화 스케줄 `com.security-db.epsssync` (매일 05:00)
- `epss_sync.py` 등록 → `launchctl start` → **exit 0**, EPSS 12/14 재동기화 확인.
- **PENDING 정리**: `epss_sync.py` 가 만든 `nvd_status='PENDING'` 2건(CVE-2021-26085, CVE-2020-3452)은
  **`nvd_sync.py` 실행으로 SYNCED 로 정정됨**(NVD 실조회 CVSS 7.5 HIGH / 5.3 MEDIUM = MANUAL 값과 일치).
  → 현재 `nvd_status`: SYNCED 12 · NOT_FOUND 2 · PENDING 0. `vw_priority_vulnerabilities` 데모 케이스 유지.
  (정기 정리하려면 05:00 잡 앞에 `nvd_sync.py` 도 등록 권장)

#### 6. 검증
- `alert_log` CHECK 위반 0. `vw_cvss_nvd_mismatch` = 7 (MANUAL 2건 밴드 일치, 오탐 0). `nvd_cve_details` EPSS 범위 위반 0.
- **해시체인 breaks = 0** (`alert_log` 는 감사 트리거 대상 아님. #59 INSERT/DELETE 는 트리거 발화하나 체인은 연속).
- `migrate.py status` → **적용됨 32 · drift 0**. fresh QA 재구축(V001~V032) 예상외 ERROR 0 (테이블 17 / 뷰 7).
- RLS: `security_manager` `alert_log` 조회 OK, `dept_infra` → permission denied(의도대로).
- **launchd 5종 전부 exit 0**: backup / synth / auditverify / epsssync / alertpoll.
- `schema_dump.sql` 재생성(3213줄). `RUN_ORDER.md`: V032 행 + 「실시간 알림」 섹션 + launchd 표 5종 갱신.

#### 스크래치/테스트 리소스 정리 상태 (다음 세션 확인)
- `security_db_chaintest`, `security_db_qa` — **DROP 완료** (psql -l 에 없음).
- docker `kisa_target` 등 — **없음** (`docker ps -a` 비어있음).
- 테스트 이벤트 `security_events #59` — **삭제 완료**.
- 남은 것(의도적): `alert_log` 1행(ref_key=59), `logs/alerts.log` 3줄, `logs/audit_verify.log` 의 chaintest 흔적.

---

### 2026-09-07 22:10 KST — EPSS(악용확률) 연동 + CVSS×EPSS 우선순위 스코어링 (V031)

#### 1. EPSS 동기화 스크립트 `scripts/epss_sync.py`
- FIRST.org EPSS API(`https://api.first.org/data/v1/epss?cve=...`, 인증불필요) 배치 조회
  (요청당 50 CVE, `--batch` 조정). `nvd_sync.py` 의 재시도(429/5xx 백오프)·요약 패턴 재사용.
- 대상: `vulnerabilities WHERE cve_id IS NOT NULL` (NVD/MANUAL. KISA SCAN 행은 cve_id 없어 제외).
- `nvd_cve_details` 에 `INSERT ... ON CONFLICT (cve_id) DO UPDATE` (epss_* 컬럼만 갱신) → **idempotent**.
  기존행 없으면 `nvd_status='PENDING'` 으로 생성.

#### 2. 스키마 (V031) — **nvd_cve_details 에 컬럼 추가** 채택
- 근거: `nvd_cve_details` 는 이미 "cve_id 별 외부 CVE 인텔리전스" 테이블. EPSS 도 같은 성격
  (외부·CVE단위·주기 재동기화)이라 한곳에 모음. 뷰에서 `vulnerabilities ⨝ nvd_cve_details`
  한 조인으로 CVSS+NVD+EPSS 동시 확보. 코어 `vulnerabilities` 는 깨끗하게 유지(V017 원칙).
- 추가: `epss_score NUMERIC(8,7)`, `epss_percentile NUMERIC(8,7)`, `epss_model_date DATE`, `epss_updated_at TIMESTAMPTZ`.
- CHECK: `chk_epss_score` / `chk_epss_percentile` (0~1). `nvd_status` CHECK 에 `'PENDING'` 추가.

#### 3. CVSS + EPSS 결합 공식 (문서화)
- **`priority_score = round(cvss_score × epss_score, 3)`** (0~10, "확률 가중 CVSS").
- 해석: 기대 영향도 = 심각도(CVSS) × 악용 확률(EPSS). FIRST.org 권고 사용법과 일치.
- 곱을 쓰는 이유(가중합 대신): 가중합은 "CVSS 9.8 인데 아무도 안 건드리는" 항목을 계속 위험해
  보이게 함. 곱은 그런 항목을 자연히 낮추고 "CVSS 5.3 / EPSS 0.999" 를 최상위로 올림 — EPSS 를 쓰는 이유.
- 트레이드오프: 갓 공개된 CRITICAL 은 EPSS 가 낮아(모델 지연) 곱이 작아질 수 있음 → 뷰는
  `cvss_score`/`epss_percentile`/`epss_band` 를 함께 노출하고 `epss_over_cvss` 플래그로 별도 강조.
- `vw_priority_vulnerabilities`: 위 컬럼들 + `epss_over_cvss = (epss_percentile ≥ 0.90 AND severity IN (LOW,MEDIUM))`,
  `open_on_assets`. `ORDER BY epss_over_cvss DESC, priority_score DESC`. GRANT SELECT analyst/admin/manager.

#### 4. "낮은 CVSS / 높은 EPSS" 시연
- 우리 합성 CVE 10건은 EPSS 전부 < 0.007 (percentile ≤ 0.5) — 해당 케이스 없음.
- → 실제 CVE 2건을 `source='MANUAL'` 로 추가(예시 시나리오, `[예시]` 표기):
  · **CVE-2021-26085** Confluence pre-auth 파일읽기 — NVD CVSS **5.3 MEDIUM**, EPSS **0.9994** (TOP 1%, CISA KEV). → 사용자포털 연결.
  · **CVE-2020-3452** Cisco ASA 경로우회 파일읽기 — NVD CVSS **7.5 HIGH**, EPSS **0.9999**. → 방화벽-메인 연결.
- `epss_sync.py` 재실행 후 `vw_priority_vulnerabilities`:
  · **CVSS 1위** = CVE-2025-0001 (9.8, priority 0.054)
  · **priority 1위** = CVE-2020-3452 (7.5, priority 7.499)
  · **`epss_over_cvss` 플래그** = CVE-2021-26085 (5.3 MEDIUM, EPSS 백분위 1.000) — CVSS 로는 후순위지만 최상위로 강조됨

#### 5. 대시보드 — 섹션 h 추가
- `soc_dashboard.py` 에 **"h. EPSS 악용확률 기반 우선순위 (CVSS × EPSS)"**:
  h-1(priority 정렬, `epss_over_cvss` 는 🔴), h-2(CVSS 정렬 대조군) 나란히 + 노란 경고박스로 hidden gem 강조.
- 스크린샷 `screenshots/soc_epss_priority.png` (풀페이지, 섹션 h 포함).

#### 6. 검증 — 전부 통과
- `epss_score`/`percentile` 범위(0~1) 위반 0. `nvd_status` 분포 SYNCED 10 / NOT_FOUND 2 / PENDING 2 (전부 유효).
- av 고아 0. **해시체인 breaks = 0** (EPSS/MANUAL 삽입은 `vulnerabilities`/`asset_vulnerabilities`/`nvd_cve_details` → 감사 트리거 대상 아님, `audit_log` 45 불변).
- `vw_cvss_nvd_mismatch` = 7 (PENDING 2건 자동 제외 — `nvd_status='SYNCED'` 필터).
- `epss_sync.py` 재실행 idempotent(응답 12 동일, 카운트 동일). `migrate.py status` → 적용됨 31 · drift 0.
  fresh QA 재구축(V001~V031) 예상외 ERROR 0.
- RLS: `security_analyst`/`security_manager` 는 `vw_priority_vulnerabilities` 조회 OK, `dept_infra` → permission denied(의도대로).
- `schema_dump.sql` 재생성(3109줄).

#### 부수
- `RUN_ORDER.md`: V031 행 + 파이썬 후속단계에 `epss_sync.py` 추가. `.gitignore` 변경 없음.
- 예시 MANUAL 2건은 fresh 재구축엔 없음(스크립트/수동 데이터). PROJECT_LOG 에 INSERT 문 근거 기록.

---

### 2026-09-07 21:45 KST — KISA 취약점 스캐너 실제 연동 (스캔 실행 + DB 통합, V030)

#### 1. 스캔 대상 결정
- `~/Linux`(수업용 git 저장소), `~/linux_test`(txt 하나뿐) 는 리눅스 VM 이 아님.
- **Docker Desktop 설치돼 있음** (데몬은 꺼져 있어 이 작업 위해 기동). → `ubuntu:22.04` 컨테이너를
  띄우고 `python3 openssh-server cron rsyslog` 설치 후 그 안에서 root 로 스캔.
  판단 근거: KISA U-01~U-72 는 리눅스 전용 항목이 많아 맥에서 돌리면 대부분 "점검불가". DVWA
  이미지(Debian 9)는 python 이 없고 EOL 이라 제외. `ubuntu:22.04` 가 가장 깔끔.
- 한계: 컨테이너엔 systemd 가 없어(`System has not been booted with systemd`) 서비스 상태
  항목 일부가 "점검불가". 실제 VM/EC2 에서 돌리면 커버리지가 더 높다.

#### 2. 스캔 실행
- 스크립트 안전성 검토: `subprocess.run(capture_output=True)` 로 상태조회만, 파일 쓰기는
  `--output-dir` 안(csv/json/full_list)뿐. 시스템 변경 없음 확인 후 실행.
- `python3 kisa_scanner.py --output-dir /root/scan_out --format both --verbose` (root)
- **결과: 총 72건 → 양호 44 / 취약 14 / 점검불가 14**. 리포트를 `reports/kisa_scans/` 로 복사.
  (`kisa_report_20260907_123335.{json,csv}`, `kisa_u-15_full_list_*.txt`)
- 취약 14건: U-01(root 원격접속) U-02(패스워드 복잡성) U-06(파일 소유자) U-08(/etc/shadow 권한)
  U-11(rsyslog.conf 권한) U-15(world-writable) U-22(cron 권한) U-45(su 제한) U-47(PASS_MAX_DAYS=99999)
  U-48(PASS_MIN_DAYS=0) U-53(sync 계정 셸) U-54(TMOUT 미설정) U-57(홈디렉토리 권한) U-58(홈디렉토리 없는 계정)

#### 3. DB 스키마 설계 — **(a) vulnerabilities 재사용** 채택 (V030)
- 근거: `vw_asset_risk_score`(importance × max_open_cvss), `vw_cvss_severity_mismatch`,
  `asset_vulnerabilities` 연결을 **그대로 재사용**하려면 KISA 항목도 `vulnerabilities` 에 있어야 한다.
  (b) 별도 `scan_findings` 는 위험도 로직을 새로 만들어야 해서 제외.
- 추가: `vulnerabilities.source`(NVD/SCAN/MANUAL, 기존 12행은 DEFAULT 'NVD'), `finding_ref`(비-CVE
  식별자, UNIQUE), `remediation`(조치권고). `chk_vuln_scan_ident`: SCAN 행은 `cve_id IS NULL AND finding_ref IS NOT NULL`.
  `cve_id` CHECK(`^CVE-...`)는 유지 → KISA 행은 cve_id NULL 이라 통과.
- `scan_runs` 테이블(도구/호스트/시각/root/집계/리포트경로), `asset_vulnerabilities.scan_run_id` + `observed_detail`(그 호스트 현재 설정값).
- **KISA 중요도 → severity / 환산 cvss_score** (문서화):
  상 → HIGH / **7.5** (CVSS HIGH 밴드 대표값), 중 → MEDIUM / **5.0**, 하 → LOW / **2.5**.
  CRITICAL 은 배정 안 함(NVD CVSS≥9.0 전용). severity 라벨과 밴드가 일치해 mismatch 뷰 오탐 없음.
  전체 72항목 중요도표는 `import_kisa_results.py` 의 `KISA_IMPORTANCE` 에 (KISA 상세가이드 기준).
- 데이터(asset/vuln/연결)는 마이그레이션이 아니라 `import_kisa_results.py` 가 적재.

#### 4. 임포트 스크립트 `scripts/import_kisa_results.py`
- JSON 리포트 파싱 → "취약" 만 적재. "점검불가/양호" 는 `reports/kisa_scans/import_<ts>.log` 로만.
- 대상 asset 없으면 생성: `KISA스캔대상-Ubuntu22.04.5LTS` (asset_type SERVER, department 보안팀, importance 2).
- UPSERT: `vulnerabilities` by `finding_ref`, `asset_vulnerabilities` by `(asset_id, vuln_id)`,
  `scan_runs` by `(tool, hostname, scanned_at)`. **재실행 idempotent 확인**(2회차: 신규 0 / 갱신 14).
- 접속: 소유자 계정(관리자 ETL, `nvd_sync.py` 와 동일).
- 적재 결과: `vulnerabilities` +14 (HIGH 8 / MEDIUM 5 / LOW 1), `asset_vulnerabilities` +14 (asset_id 16), `scan_runs` +1.

#### 5. 검증 — 전부 통과
- FK/CHECK 위반 0. SCAN 행 중 cve_id 보유 0. av 고아 0. severity/cvss CHECK 위반 0.
- **해시체인 breaks = 0** (KISA 임포트는 `vulnerabilities`/`asset_vulnerabilities` 라 감사 트리거 대상 아님 → `audit_log` 불변).
- `migrate.py status` → 적용됨 30 · drift 0. fresh QA 재구축(V001~V030) 예상외 ERROR 0.
- `vw_asset_risk_score`: KISA asset → risk_score 15.0 MEDIUM (importance 2 × max_open_cvss 7.5). `mv_asset_risk_score` 도 `fn_refresh_risk_score()` 후 반영.
- `vw_cvss_severity_mismatch`: SCAN 유래 오탐 0 (밴드 일치).
- RLS: `dept_infra` 는 KISA asset(보안팀) 안 보임(5건 유지), `security_manager` 전체 조회 정상,
  `security_analyst` SCAN vuln 14건 조회. 대시보드 쿼리(섹션 a~g) 에러 없이 렌더(`screenshots/soc_kisa_full.png`).
- `schema_dump.sql` 재생성(3036줄, scan_runs/finding_ref/source/observed_detail 반영).

#### 부수
- `RUN_ORDER.md`: V030 행 + 「KISA 설정취약점 스캔 → DB 통합」 섹션 추가.
- Docker: `kisa_target` 컨테이너 제거(이미지 캐시 유지). Docker Desktop 데몬은 사용자가 필요없으면 종료 가능.
- `reports/kisa_scans/` 는 커밋 대상(작은 텍스트/JSON, 증적).

---

### 2026-09-07 21:15 KST — 복구 드릴 재검증 / 대시보드 SIM 필터 / 감사로그 자동검증 / 성능 점검

작업 4건. 상세:

#### 1. 복구(Restore) 드릴 재검증
- 대상: `db_backups/security_db_20260907_210655.dump` (custom format, `pg_dump --format=custom --no-owner`).
- `security_db_restore_test` 새로 만들어 `pg_restore --exit-on-error` → **에러/경고 0**.
- 원본(라이브, synth 잡 잠시 unload 후 새 백업 기준) vs 복원본 **모든 지표 완전 일치**:
  - 행수: assets/staff/vulnerabilities/asset_vulnerabilities/security_events(45)/responses(26)/threat_reports 등
  - 구조: 뷰 6 · matview 1 · `fn_*` 함수 · 트리거(`trg_responses_time_check`, `trg_audit_*`) · 인덱스 27 · FK 12 · CHECK 15
  - RLS: 정책 9개 **정의까지 동일**, 테이블 GRANT 206 / 컬럼 GRANT 149 동일
  - pgvector: `CREATE EXTENSION vector` 포함, `threat_reports.embedding` 8건 복원, **벡터 유사도 검색 실동작**(report 2 self-sim 1.000)
  - 해시체인: 복원본 `fn_verify_audit_chain()` breaks=0
  - `SET ROLE` 로 RLS 실동작 확인: dept_infra 20 / security_manager 45 / svc_event_ingest → permission denied
- **RTO(데이터 복원 구간) ≈ 0.2초** (createdb + roles 적용 + `CREATE EXTENSION` + pg_restore). 실제 DR 은 서버 프로비저닝·PG/pgvector 설치가 지배적 → 현실 end-to-end RTO ≈ 5~15분.
- **발견사항**: `pg_dump`(단일 DB)에는 `CREATE ROLE` 이 없다(role 은 cluster-global). 같은 클러스터 복구는 무해하나 새 클러스터 복구 시 role 을 먼저 만들어야 GRANT/RLS 가 붙는다.
  → **조치**: `backup_scheduled.sh` 가 `pg_dumpall --roles-only --no-role-passwords` 로 `db_backups/roles_<ts>.sql` 도 함께 뜨도록 수정(보존정책 동일 적용). DR 순서: `psql -f roles_<ts>.sql` → `CREATE EXTENSION vector` → `pg_restore`.
- 테스트 DB(`security_db_restore_test`) DROP 완료.

#### 2. SOC 대시보드 — 합성(SIM) 데이터 필터 토글
- `soc_dashboard.py` 사이드바 "표시 옵션" → 체크박스 **"합성(시뮬레이션) 데이터 포함 보기"**.
- **기본값 OFF(제외)**. 이유: 대시보드 1차 목적은 큐레이션된 실제 데이터(ATT&CK 매핑·의도된 급증)를 보여주는 것이고, 합성 이벤트는 `vuln_id`/ATT&CK 가 없어 e/f 섹션을 "(미매핑)" 으로 희석. 데모에서 "피드가 흐른다"를 보일 때만 ON.
- 토글 시 카드·차트·표 전부 일관 필터: `security_events.description` / `responses.action_taken` / `audit_log`(대상행이 SIM 이벤트·대응인 변경).
- 스크린샷: `screenshots/soc_sim_toggle_OFF.png`, `soc_sim_toggle_ON.png`.
- 수치 변화(OFF → ON): OPEN 4→12 · 최근 24h 0→15 · 감사로그 21→43 · 심각도 2/8/15/5 → 9/12/17/7 · ATT&CK 최상위 "Privilege Escalation 10" → "(미매핑) 18". 섹션 c(취약점 기반)는 불변(정상).

#### 3. 감사로그 해시체인 자동 검증 (launchd)
- 신규 `scripts/verify_audit_chain.sh`: `fn_verify_audit_chain()` → `logs/audit_verify.log` 에
  `OK ... breaks=0` 또는 `*** ALERT *** 해시체인 손상 감지! breaks=N` + 깨진 `audit_id`·해시 diff·조치안내. breaks>0 이면 **exit 2**.
- 신규 `scripts/com.security-db.auditverify.plist`: 매일 04:00. 등록 → `launchctl start` → **exit 0** 확인.
- **ALERT 트리거 테스트**: 스크래치 DB `security_db_chaintest`(V001~V029) 에서 `audit_log` 한 행의 `changed_by` 를 강제 조작(트리거 잠깐 비활성) → verify 재실행 시 `*** ALERT *** breaks=1`, `audit_id=2 | row_hash 불일치`, expected/stored 해시 표시, exit 2. **라이브 감사로그 미변경**(breaks=0 유지). 스크래치 DB DROP 완료.

#### 4. 성능 점검 (신규 `PERFORMANCE_NOTES.md`)
- 현재 규모(테이블당 6~45행)에서 **이슈 없음**. `EXPLAIN (BUFFERS)` 전부 `shared hit`, `read=0`. Seq Scan 이 Index Scan 보다 싸서 옵티마이저가 정확히 선택.
- 인덱스 사용: `vulnerabilities_cve_id_key`(209, NVD sync), PK들, `idx_responses_event_id`(15), **HNSW `threat_reports_embedding_idx`(2, 8행인데도 실사용)** 활발. `idx_security_events_*` 등 `idx_scan=0` 이나 **불필요 아님** — V011 근거의 사전 인덱스, `enable_seqscan=off` 로 작동 확인. 삭제 대상 없음.
- 규모 확대 시 병목(우선순위): (1) RLS 부서 정책의 행별 함수 호출(`fn_asset_department`/`fn_current_dept`) — `assets` 4,951 seq_scan, (2) 대시보드 전체집계 풀스캔, (3) `vw_asset_risk_score` → `mv` 전환, (4) `fn_verify_audit_chain()` O(n), (5) `[SIM]` 접두사 필터는 btree 불가.
- 대응안은 `PERFORMANCE_NOTES.md` 「3. 병목 + 대응」/「4. 시점별 조치」 표 참조.

#### 부수 변경
- `backup_scheduled.sh`: roles 덤프 추가 + 보존정책을 `*.dump` / `roles_*.sql` 양쪽에 적용.
- `RUN_ORDER.md`: 「자동 스케줄 (launchd)」 를 3종으로 갱신 + 「운영 검증」 섹션 추가.
- `.gitignore`: `logs/` 추가.
- launchd `com.security-db.synth` 는 복구 드릴 중 unload 했다가 작업 종료 시 재등록(현재 exit 0).

---

### 2026-09-08 11:33 KST — 벡터검색 <-> 이벤트 파이프라인 연결 (V033) — 적용/실행/검증 완료

지금까지 pgvector 유사검색(V002, `threat_reports`)과 이벤트 파이프라인(`security_events`)이
서로 연결돼 있지 않았다 — "검색어를 사람이 입력"해야만 과거 사례를 찾을 수 있었다. 이번 작업으로
그 둘을 잇는 자동 매칭 기능을 설계·구현하고, 로컬에서 `migrate.py up` → `event_threat_linker.py`
→ `streamlit run soc_dashboard.py` 순으로 실제 적용/실행까지 완료했다.

#### 1. 스키마 — `sql/V033__event_threat_matching.sql`
- `security_events.embedding VECTOR(384)` 추가 (threat_reports 와 동일 모델/차원 → 코사인 거리로
  직접 비교) + HNSW 인덱스(`idx_security_events_embedding_hnsw`).
- `event_threat_matches` 테이블: `match_type` (`THREAT_REPORT` | `PAST_EVENT`) 로 두 매칭 대상을
  한 테이블에 통합(alert_log 가 alert_type 으로 두 소스 합친 것과 동일 패턴). `chk_etm_target` 으로
  match_type 별 필수 컬럼 강제 + 자기자신 매칭 차단. `uq_etm_dedup`(COALESCE(-1) 로 NULL 처리) +
  `ON CONFLICT DO NOTHING` 으로 재실행 시 중복 저장 방지.
- `vw_event_threat_matches`: 이벤트/리포트/과거이벤트 정보를 미리 조인한 조회용 뷰.
- GRANT: `alert_log`/`scan_runs` 패턴 그대로 — SELECT 는 3개 role 전부, INSERT 는 security_admin.
- `migrate.py up` 적용 결과: **ok (0.063s)**. `@migrate:verify` 전부 기대대로 — dedup 테스트
  1행→0행, CHECK 위반 2종(대상 컬럼 오조합 / 자기자신 매칭) 모두 에러로 거부, 적용 직후
  `vw_event_threat_matches` 0건(정상 - 아직 linker 실행 전).

#### 2. 적재 스크립트 — `scripts/event_threat_linker.py` 실행 결과
- `--dry-run` 먼저 확인 후 실제 실행. **신규 임베딩 24건**(event_id 41~65, 결번 59) ·
  **THREAT_REPORT 매칭 40건** · **PAST_EVENT 매칭 72건**.
- THREAT_REPORT 유사도는 대체로 0.46~0.60 대 — report_id=2(내부 DB 접근제어 우회)·
  4(방화벽 커널 권한상승)·7(클라우드 버킷 오설정)에 매칭이 몰림. 4건(43,44,51,58,64,65)은
  임계값(0.45) 미만이라 매칭 없음(정상 동작 - 무관한 이벤트를 억지로 안 붙임).
- **PAST_EVENT 유사도가 예상보다 높게 나옴**(다수 0.85~0.97). event_id 41~65 는 이 세션 이전에
  `synth`(합성 이벤트, 25분 주기) 이 쌓은 구간과 겹쳐 보인다 — 합성 이벤트 생성기의 문구 템플릿
  풀이 제한적이라 서로 거의 같은 문장이 나왔을 가능성이 큼(확정은 아니고, 소스 문구 직접 대조는
  아직 안 함). **완화책**: 대시보드 섹션 i 가 기존 SIM 필터(`_EVT_W`)를 그대로 재사용하므로
  `합성 데이터 포함 보기` 가 기본 OFF 인 상태에서는 이 노이즈가 자동으로 걸러진다. 순수 실제
  이벤트 기준 PAST_EVENT 매칭 품질은 다음에 SIM 제외하고 다시 확인할 것.
- `MIN_SIMILARITY`=0.45 는 이번 결과 기준으로는 THREAT_REPORT 쪽 노이즈 없이 잘 작동하는 것으로
  보임(관련 없는 이벤트는 실제로 매칭 안 됨). 추가 데이터 쌓이면 재점검.

#### 3. 대시보드 — `scripts/soc_dashboard.py` 섹션 i (렌더링 확인 + 재설계)
- 1차 버전(THREAT_REPORT/PAST_EVENT 합쳐서 유사도순 상위 30건)으로 렌더링 확인한 결과, 기본값
  (합성데이터 제외 OFF)에서는 "매칭 없음"으로 보였다 — 원인: 지금까지 description 이 채워진
  이벤트가 전부 `[SIM]` 합성 이벤트(event_id 41~65)뿐이라, SIM 필터에 전부 걸러진 것
  (버그 아님, 큐레이션된 원본 이벤트 1~40 은애초에 description 이 NULL 이라 임베딩 대상이 아니었음).
- SIM 필터를 켜고 확인한 결과, **표는 정상 동작** — 다만 상위 30건이 전부 PAST_EVENT 로 채워지고
  THREAT_REPORT(40건 존재)는 한 건도 안 보임: PAST_EVENT 유사도(0.85~0.97)가 THREAT_REPORT
  유사도(0.46~0.60)보다 구조적으로 훨씬 높아서, 하나로 합쳐 정렬하면 THREAT_REPORT 가 전부 밀려남.
- **흥미로운 발견**: 실제로 뜬 PAST_EVENT 매칭들을 보니 — 예) event_id 41 "VPN게이트웨이 에서
  알려진 악성 IOC 도메인 접속 시도" ↔ event_id 57 "방화벽-메인 에서 알려진 악성 IOC 도메인 접속
  시도" (sim=0.974), event_id 48 "피싱 의심 첨부(.html) 3건 자동 격리" ↔ event_id 56 "...5건..."
  (sim=0.972) — **서로 다른 자산에서 같은 문구/패턴이 반복**되고 있음을 정확히 잡아낸 것.
  `generate_synthetic_events.py` 의 문구 템플릿이 자산명만 바꿔 재사용되는 구조라 그런 것으로
  보이지만(원인 확정은 자산명 슬롯 채우는 템플릿 소스 확인까지는 안 함), 임베딩 모델 자체는
  "거의 같은 문장"을 정확히 높은 유사도로 잡아낸 것이라 **기능은 의도대로 동작**한 것으로 판단.
  실제 SOC 맥락으로 치환하면 "여러 자산에 걸쳐 같은 공격 캠페인/기법이 반복되고 있다"를 자동으로
  잡아주는 것과 같은 신호라 오히려 긍정적인 사례.
- **수정**: THREAT_REPORT/PAST_EVENT 를 합쳐서 정렬하지 않고 **각자 상위 15건으로 분리**
  (i-1/i-2 서브섹션, `vw_cvss_severity_mismatch`/`nvd_mismatch` 의 e-1/e-2 패턴과 동일)해서 —
  유사도 크기가 다른 두 매칭 종류가 서로를 밀어내지 않도록 재설계. 재확인은 다음 렌더링 때.

#### 4. launchd — 등록 완료 (2026-09-08) — `scripts/com.security-db.threatlink.plist`
- 10분 주기(`StartInterval 600`, synth 25분보다 촘촘). 기존 5개와 같은 형식(anaconda python3,
  `PGDATABASE` 환경변수, 로그 경로).
- `cp` → `launchctl load` (rc 0) → `launchctl start` (rc 0) → `launchctl list | grep security-db`
  결과 `com.security-db.threatlink` **가운데 숫자 0 (exit 0)** 확인. 이제 여섯 개 잡 전부 exit 0.
- 첫 launchd 실행(`launchctl start`)이 그 사이 synth 가 쌓은 신규 이벤트를 처리:
  `~/Library/Logs/security-db-threatlink.out.log` 마지막 줄 = **"완료: 신규 임베딩 9건 ·
  THREAT_REPORT 매칭 12건 · PAST_EVENT 매칭 27건."** → `event_threat_matches` 누적
  **THREAT_REPORT 52건 / PAST_EVENT 99건 (총 151행)**, `security_events` 임베딩 커버리지 33/63
  (나머지는 다음 10분 주기에 순차 처리).
- `.err.log` (266 bytes): anaconda `numpy 1.24.4` ↔ `scipy` 버전 불일치 `UserWarning` **한 줄뿐**,
  기능 영향 없음(임베딩 경로는 numpy 만 사용, out.log 는 정상 완료). 실패·트레이스백 없음.

#### 5. schema_dump.sql 재생성 (2026-09-08)
- `pg_dump -d security_db --schema-only --no-owner > sql/schema_dump.sql` 실행.
- 줄 수 **3213 → 3397 (+184)**.
- `grep` 로 V033 신규 오브젝트 3종 반영 확인:
  · `security_events.embedding public.vector(384)` (컬럼 + `COMMENT` + `idx_security_events_embedding_hnsw`)
  · `CREATE TABLE public.event_threat_matches` (+ `_match_type_check` / `_similarity_check` CHECK, PK, 시퀀스)
  · `CREATE VIEW public.vw_event_threat_matches` (+ 3개 role 대상 `GRANT SELECT`, security_admin `GRANT ALL`)

#### 6. 남은 할 일
- ~~대시보드 섹션 i 렌더링 확인~~ → 이번 세션에서 i-1/i-2 분리 버전 렌더링 확인 완료(사용자).
- ~~threatlink 등록~~ / ~~schema_dump.sql 재생성~~ → 완료(위 4·5).
- PAST_EVENT 고유사도가 진짜 합성 이벤트 템플릿 반복 때문인지 `generate_synthetic_events.py` 문구
  템플릿 소스 직접 대조 (아직 미확인).
- 순수 실제(비-SIM) 이벤트 기준 PAST_EVENT 매칭 품질 재확인 — 현재는 description 이 채워진
  이벤트가 전부 `[SIM]` 이라 SIM 제외 시 표본이 없음. 큐레이션 원본 이벤트(1~40)에 description
  백필하거나 실데이터가 더 쌓인 뒤 재점검.

#### 부수 변경
- `RUN_ORDER.md`: 순서·의존성 표에 V033 행, 「유사 사례 자동 매칭」 섹션 추가. launchd 섹션은
  이번에 "다섯 개 → 여섯 개", threatlink 를 메인 표로 이동(별도 "미등록" 하위 절 제거),
  등록/해제 `for` 문 리스트에 `threatlink` 추가, numpy/scipy 경고 주석 추가, threatlink 등록
  이력 절 추가로 갱신.
- `sql/schema_dump.sql`: 위 5번대로 재생성.

### 2026-11-04 21:16 KST — Anaconda 기본 환경 라이브러리 복구 (프로젝트 파일 변경 없음)

- **원인**: 다른 프로젝트(FDS)의 `pip install -r requirements.txt`가 Anaconda 기본 환경(`~/opt/anaconda3`)에서 pandas → 2.3.3, matplotlib → 3.9.4로 올리고 contourpy·importlib-resources·tzdata를 설치함. numpy 1.24.4와 어긋나 pandas 연산에서 `TypeError: Cannot convert numpy.ndarray to numpy.ndarray` 발생
- **영향 범위**: pandas를 쓰는 건 `scripts/soc_dashboard.py`(Streamlit)뿐. launchd 자동 작업(backup/synth/auditverify/alert/epss)은 pandas 미사용이라 영향 없음, psycopg2 import 정상 확인
- **복구**: `~/opt/anaconda3/bin/python -m pip install "matplotlib==3.5.1" "pandas==2.0.3"`
  - matplotlib 3.5.1 = conda-meta에 남아 있던 원래 버전
  - pandas는 원래 pip 설치라 이전 버전 기록 없음 → numpy 1.24.4·numexpr 2.8.1·bottleneck 1.3.4와 호환되고 `pandas>=1.4`·Streamlit 조건을 만족하는 2.0.3 선택
- **검증**: 버전 `numpy 1.24.4 / pandas 2.0.3 / matplotlib 3.5.1`, `pd.DataFrame(...).describe()` 정상. `pip check`의 google-auth·spyder·daal4py·conda-verify 경고는 이번 변경과 무관한 기존 충돌이라 유지
- **재발 방지**: FDS는 전용 가상환경(`~/fds/.venv`)에서만 패키지 설치
- **미커밋**: 이 기록 추가분은 아직 git commit 전
