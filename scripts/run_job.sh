#!/bin/bash
# =====================================================================
# run_job.sh <job> — 스케줄러 컨테이너(deploy/worker)에서 잡 1개 실행 + job_runs 기록 (1-3)
#
#   - 잡 이름으로 실행 명령과 DB role(서비스 role, V039·V041)을 고른다. 표에 없는 이름은 거부(exit 64).
#   - 접속: PGHOST=db PGPORT=5432 sslmode=verify-full, 비밀번호는 PGPASSFILE(secrets → /run/app/pgpass).
#     superuser 는 쓰지 않는다. PGPASSWORD 는 지운다.
#   - 끝나면 svc_jobmon 으로 job_runs 에 1행(job, 시작·종료, exit_code, host, 출력 마지막 부분).
#     기록이 실패해도 잡 자체의 종료 코드를 그대로 돌려준다.
#   - 출력은 줄마다 [job] 접두사를 붙여 stdout 으로(docker logs).
#
# 사용 (컨테이너 안):  /app/scripts/run_job.sh alertpoll
#        (호스트에서):  docker compose exec -u app scheduler /app/scripts/run_job.sh epss
#        (backup):       docker compose exec -u postgres backup /deploy/scripts/run_job.sh pgbackrest_check
# 잡 표·주기: deploy/worker/crontab, sql/RUN_ORDER.md 「스케줄러 컨테이너(그림자 운영)」
# =====================================================================
set -uo pipefail

JOB="${1:-}"
APP="${APP_DIR:-/app}"
PY="${PYTHON:-python}"
S="$APP/scripts"

# 잡 → (role, 제한시간 초, 명령)
case "$JOB" in
    alertpoll)      ROLE=svc_alertpoll;    LIMIT=300;  CMD=("$PY" "$S/alert_poller.py") ;;
    threatlink)     ROLE=svc_threatlink;   LIMIT=900;  CMD=("$PY" "$S/event_threat_linker.py") ;;
    synth)          ROLE=svc_event_ingest; LIMIT=300;  CMD=("$PY" "$S/generate_synthetic_events.py") ;;
    healthcheck)    ROLE=svc_healthcheck;  LIMIT=300;  CMD=("$PY" "$S/healthcheck.py" --backup-dir "${BACKUP_DIR:-/backups}") ;;
    # 덤프는 평문 — 1-5 부터 맥 폴더(db_backups/container)에 바로 쓰므로 파일이 600 으로 생기게 umask 077
    backup)         ROLE=svc_backup;       LIMIT=3600; CMD=(/bin/bash -c 'umask 077 && exec /bin/bash "$0"' "$S/backup_scheduled.sh") ;;
    auditverify)    ROLE=svc_auditverify;  LIMIT=1800; CMD=(/bin/bash "$S/verify_audit_chain.sh") ;;
    nvd_sync)       ROLE=svc_nvd;          LIMIT=3600; CMD=("$PY" "$S/nvd_sync.py") ;;
    epss)           ROLE=svc_epss;         LIMIT=900;  CMD=("$PY" "$S/epss_sync.py") ;;
    nvd_watch)      ROLE=svc_nvd;          LIMIT=3600; CMD=("$PY" "$S/nvd_watch.py") ;;
    refresh_risk)   ROLE=svc_maintenance;  LIMIT=900;  CMD=(psql -X -q -v ON_ERROR_STOP=1 -Atc "SELECT 'refreshed', fn_refresh_risk_score()") ;;
    # 보존 1년 = fn_archive_audit_log 의 기본값(V014 코드·주석, PERFORMANCE_NOTES.md)
    archive_audit)  ROLE=svc_maintenance;  LIMIT=900;  CMD=(psql -X -q -v ON_ERROR_STOP=1 -Atc "SELECT 'archived=' || fn_archive_audit_log(interval '1 year')") ;;
    purge_job_runs) ROLE=svc_maintenance;  LIMIT=300;  CMD=(psql -X -q -v ON_ERROR_STOP=1 -Atc "SELECT 'purged=' || fn_purge_job_runs()") ;;
    # 인증 기록 1년 + 만료·폐기 30일 지난 세션(2-2B, V050)
    purge_auth_events) ROLE=svc_maintenance; LIMIT=300; CMD=(psql -X -q -v ON_ERROR_STOP=1 -Atc "SELECT 'purged=' || fn_purge_auth_events()") ;;
    # 리눅스 로그인 로그 90일(3-4, V067). 열린 처리 건의 근거 줄은 남긴다
    purge_linux_log) ROLE=svc_maintenance; LIMIT=300; CMD=(psql -X -q -v ON_ERROR_STOP=1 -Atc "SELECT 'purged=' || fn_purge_linux_log()") ;;
    # 처리 기한(2-4, V055): 매시 위험 수용 만료·기한 재확인 / 매일 요약 1건(scripts/deadline_job.py)
    deadline_refresh) ROLE=svc_deadline; LIMIT=300; CMD=("$PY" "$S/deadline_job.py" refresh) ;;
    deadline_digest)  ROLE=svc_deadline; LIMIT=300; CMD=("$PY" "$S/deadline_job.py" digest) ;;
    # 로그인 이상 알림(2-6B, V059): 15분 실패 20회 초과·관리자 잠김 → Discord(scripts/login_watch.py)
    loginwatch)       ROLE=svc_loginwatch; LIMIT=120; CMD=("$PY" "$S/login_watch.py") ;;
    # --- backup 컨테이너(1-4, deploy/backup/crontab): pgBackRest 는 설정 파일의 pg1-user(svc_pgbackrest)로 접속 ---
    pgbackrest_full)  ROLE=svc_pgbackrest; LIMIT=7200; CMD=(pgbackrest --stanza=security_db --type=full backup) ;;
    pgbackrest_diff)  ROLE=svc_pgbackrest; LIMIT=3600; CMD=(pgbackrest --stanza=security_db --type=diff backup) ;;
    pgbackrest_check) ROLE=svc_pgbackrest; LIMIT=600;  CMD=(pgbackrest --stanza=security_db check) ;;
    # 인자 없으면 최신 시점 드릴. 수동 PITR: run_job.sh pitr_drill time '<시각>' [--set <백업 라벨>]
    pitr_drill)       ROLE=svc_pgbackrest; LIMIT=3600; CMD=(/bin/bash "$S/pitr_drill.sh" "${@:2}") ;;
    *)
        echo "run_job.sh: 알 수 없는 잡 '$JOB' — deploy/worker/crontab 의 잡 이름만 허용" >&2
        exit 64 ;;
esac
case "$ROLE" in svc_*) ;; *) echo "run_job.sh: 서비스 role 이 아님($ROLE) — 거부" >&2; exit 64 ;; esac

# --- 잡별 잠금 (1-6) — 정기 실행·밀린 실행(catchup.sh)·수동 실행이 같은 잡을 동시에 돌리지 않게 ----------------
#   이미 실행 중이면 실패가 아니라 건너뜀: exit 0, job_runs 에 남기지 않는다. 잠금은 이 셸만 잡는다(잡 프로세스엔 fd 를
#   넘기지 않음 — pitr_drill 의 임시 서버처럼 남는 프로세스가 잠금을 붙잡지 않게). 프로세스가 죽으면 커널이 푼다.
LOCK_DIR="${RUN_JOB_LOCK_DIR:-/tmp/run_job_locks}"
mkdir -p "$LOCK_DIR" 2>/dev/null
[ -e "$LOCK_DIR/$JOB.lock" ] || : > "$LOCK_DIR/$JOB.lock" 2>/dev/null
if ! exec 9<"$LOCK_DIR/$JOB.lock"; then
    echo "[$JOB] 잠금 파일을 열 수 없음: $LOCK_DIR/$JOB.lock" >&2; exit 1
fi
if ! flock -n 9; then
    echo "[$JOB] 이미 실행 중 — 건너뜀 (job_runs 기록 안 함)"
    exit 0
fi

# 정기(supercronic)·수동 = regular, 밀린 실행 = catchup (catchup.sh 가 RUN_KIND=catchup 으로 부른다)
KIND="${RUN_KIND:-regular}"
case "$KIND" in catchup) ;; *) KIND=regular ;; esac

# --- 접속 설정 (서비스 role 전용) -----------------------------------------
unset PGPASSWORD
export PGHOST="${PGHOST:-db}" PGPORT="${PGPORT:-5432}" PGDATABASE="${PGDATABASE:-security_db}"
export PGSSLMODE=verify-full PGSSLROOTCERT="${PGSSLROOTCERT:-/run/app/ca.crt}" PGPASSFILE="${PGPASSFILE:-/run/app/pgpass}"
export PGUSER="$ROLE" PGCONNECT_TIMEOUT=10
export SYNTH_DB_USER="$ROLE" THREATLINK_DB_USER="$ROLE" EPSS_DB_USER="$ROLE" NVD_DB_USER="$ROLE" \
       HEALTHCHECK_DB_USER="$ROLE" AUDITVERIFY_DB_USER="$ROLE" KISA_IMPORT_DB_USER="$ROLE" DEADLINE_DB_USER="$ROLE" LOGINWATCH_DB_USER="$ROLE" \
       ALERTPOLL_DB_USER=svc_alertpoll                    # auditverify 가 손상 시 부르는 alert_poller 는 svc_alertpoll
export BACKUP_DIR="${BACKUP_DIR:-/backups}"

# --- 실행 ---------------------------------------------------------------
OUT="$(mktemp)"
trap 'rm -f "$OUT"' EXIT
START="$(date -Iseconds)"
if [ "$KIND" = catchup ]; then
    echo "[$JOB] 시작 role=$ROLE host=$PGHOST:$PGPORT (밀린 실행, 예정 ${CATCHUP_SCHED:-?})"
else
    echo "[$JOB] 시작 role=$ROLE host=$PGHOST:$PGPORT"
fi
timeout --kill-after=30 "$LIMIT" "${CMD[@]}" > "$OUT" 2>&1 9<&-
RC=$?
sed "s/^/[$JOB] /" "$OUT"
END="$(date -Iseconds)"
[ "$RC" -eq 124 ] && echo "[$JOB] 제한시간 ${LIMIT}s 초과로 중단"
echo "[$JOB] 종료 exit=$RC"

# --- 기록 (svc_jobmon) — 실패해도 잡 결과는 바꾸지 않는다 ---------------------
# 출력에 깨진 바이트(예: 잘못된 키로 복호화된 파일 내용)가 섞이면 psql 변수 치환이 "invalid multibyte character" 로
# 거부돼 기록이 통째로 실패한다(1-4 에서 발생) — 유효한 UTF-8 만 남긴다
MSG="$(tail -n 20 "$OUT" | tail -c 1500 | { iconv -c -f UTF-8 -t UTF-8 2>/dev/null || LC_ALL=C tr -cd '\11\12\15\40-\176'; })"
# 밀린 실행은 message 첫 줄로 구분한다(스키마 변경 없이) — catchup_plan.sql 이 재시도 횟수를 이것으로 센다
if [ "$KIND" = catchup ]; then MSG="[catchup] 예정 ${CATCHUP_SCHED:-?}"$'\n'"$MSG"; fi
if ! PGUSER=svc_jobmon psql -X -q -v ON_ERROR_STOP=1 \
        -v job="$JOB" -v st="$START" -v ft="$END" -v rc="$RC" -v host="$(hostname)" -v msg="$MSG" <<'SQL' >/dev/null 2>"$OUT.rec"
INSERT INTO job_runs (job, started_at, finished_at, exit_code, host, message)
VALUES (:'job', :'st'::timestamptz, :'ft'::timestamptz, :'rc'::int, :'host', :'msg');
SQL
then
    echo "[$JOB] ⚠ job_runs 기록 실패: $(head -c 300 "$OUT.rec")" >&2
fi
rm -f "$OUT.rec"
exit "$RC"
