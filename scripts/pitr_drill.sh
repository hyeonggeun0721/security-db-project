#!/bin/bash
# =====================================================================
# pitr_drill.sh — pgBackRest 복원 드릴 (1-4). backup 컨테이너 안에서 postgres 로 실행한다.
#
#   pitr_drill.sh latest                  최신 시점(보관된 WAL 끝)까지 복원 → 무결성 확인 → RTO·RPO 측정
#   pitr_drill.sh time '<timestamptz>'    그 시각으로 복원(PITR) → DRILL_QUERY 결과 출력
#
#   - 복원은 임시 공간(DRILL_DIR, 기본 /drill tmpfs)에만 한다. 대상이 pgdata 거나 그 안이면, 또는 DRILL_DIR 이
#     tmpfs 마운트가 아니면 아무것도 하지 않고 exit 1. 원본 DB·저장소는 바꾸지 않는다(restore 는 저장소를 읽기만 함).
#   - 임시 서버: archive_mode=off(같은 저장소에 WAL 을 올리지 않게), cluster_name=pitr_drill, TCP 없음
#     (listen_addresses=''), 전용 소켓 디렉터리(700)에 trust — 이 컨테이너의 postgres 만 접근 가능.
#     max_connections 등은 복원본 pg_control 의 값 이상으로 맞춘다(작으면 복구가 거부됨).
#   - 끝나면 성공·실패와 관계없이 임시 서버 정지 + 복원 디렉터리 삭제.
#   - 실패는 exit 1 — run_job.sh 가 job_runs 에 실패로 남긴다.
#
# 환경변수: DRILL_DIR(기본 /drill), DRILL_QUERY(time 모드에서 복원본에 실행할 SQL),
#           PGBACKREST_CONFIG / PGBACKREST_CONFIG_INCLUDE_PATH (compose 가 지정)
# =====================================================================
set -uo pipefail

MODE="${1:-latest}"
TARGET="${2:-}"
STANZA=security_db
DRILL_DIR="${DRILL_DIR:-/drill}"
SOURCE_PGDATA=/var/lib/postgresql/data          # 원본(읽기 전용 마운트) — 여기엔 절대 복원하지 않는다
DATA="$DRILL_DIR/data"
SOCK="$DRILL_DIR/sock"
LOG="$DRILL_DIR/server.log"
BIN=/usr/lib/postgresql/15/bin

die() { echo "pitr_drill: $*" >&2; exit 1; }
now_s() { date +%s.%N; }

# ---------- 안전장치 (아무것도 바꾸기 전에) ----------
[ "$(id -un)" = postgres ] || die "postgres 사용자로 실행해야 한다 (현재 $(id -un))"
case "$MODE" in
    latest) ;;
    time) [ -n "$TARGET" ] || die "time 모드는 대상 시각이 필요하다: pitr_drill.sh time '2026-12-23 12:00:00+09'" ;;
    *) die "알 수 없는 모드 '$MODE' (latest | time)" ;;
esac
[ -n "$DRILL_DIR" ] && [ "$DRILL_DIR" != "/" ] || die "DRILL_DIR 이 비어 있거나 / 다"
real_src="$(readlink -f "$SOURCE_PGDATA")"
real_data="$(readlink -m "$DATA")"
real_drill="$(readlink -f "$DRILL_DIR")" || die "DRILL_DIR($DRILL_DIR) 없음"
case "$real_data/" in
    "$real_src/"*) die "복원 대상 $real_data 이 pgdata($real_src) 이거나 그 안 — 중단" ;;
esac
case "$real_src/" in
    "$real_drill/"*) die "pgdata($real_src) 가 DRILL_DIR($real_drill) 안에 있다 — 중단" ;;
esac
grep -qE "^[^ ]+ $real_drill tmpfs " /proc/mounts || die "DRILL_DIR($real_drill) 이 tmpfs 마운트가 아니다 — 중단"
[ ! -e "$DATA" ] || die "$DATA 가 이미 있다(이전 드릴 잔여물?) — 확인 후 지울 것"

cleanup() {
    if [ -f "$DATA/postmaster.pid" ]; then
        "$BIN/pg_ctl" -D "$DATA" -m immediate -w stop >/dev/null 2>&1 || true
    fi
    rm -rf "$DATA" "$SOCK" "$DRILL_DIR/hba.conf" "$LOG"
}
trap cleanup EXIT

# ---------- 복원 ----------
T0="$(now_s)"
echo "pitr_drill: 복원 시작 mode=$MODE${TARGET:+ target=$TARGET} → $DATA"
mkdir -m 700 "$DATA" "$SOCK" || die "임시 디렉터리 생성 실패"
RESTORE_ARGS=(--stanza="$STANZA" --pg1-path="$DATA" --archive-mode=off)
if [ "$MODE" = time ]; then
    RESTORE_ARGS+=(--type=time "--target=$TARGET" --target-action=promote)
fi
# latest: 기본 유형 — 보관된 WAL 끝까지 복구한 뒤 자동 승격(--target-action 은 대상 유형이 있을 때만 유효)
pgbackrest "${RESTORE_ARGS[@]}" --log-level-console=warn restore || die "pgbackrest restore 실패"
T_RESTORED="$(now_s)"

# ---------- 임시 서버 ----------
# 복원본 pg_control 의 상한 이상으로 (작으면 "insufficient parameter settings" 로 복구 거부)
ctl() { "$BIN/pg_controldata" "$DATA" | awk -F: -v k="$1" '$1 ~ k {gsub(/ /,"",$2); print $2}'; }
MAXCONN="$(ctl 'max_connections setting')"; MAXWORK="$(ctl 'max_worker_processes setting')"
MAXSEND="$(ctl 'max_wal_senders setting')"; MAXPREP="$(ctl 'max_prepared_xacts setting')"
MAXLOCK="$(ctl 'max_locks_per_xact setting')"
printf 'local all all trust\n' > "$DRILL_DIR/hba.conf"; chmod 600 "$DRILL_DIR/hba.conf"
"$BIN/pg_ctl" -D "$DATA" -l "$LOG" -w -t 600 -o "\
 -c listen_addresses='' -c unix_socket_directories='$SOCK' -c hba_file='$DRILL_DIR/hba.conf' \
 -c archive_mode=off -c cluster_name=pitr_drill -c ssl=off -c port=5432 \
 -c max_connections=${MAXCONN:-100} -c max_worker_processes=${MAXWORK:-8} -c max_wal_senders=${MAXSEND:-10} \
 -c max_prepared_transactions=${MAXPREP:-0} -c max_locks_per_transaction=${MAXLOCK:-64} \
 -c shared_preload_libraries='' -c log_connections=off" start >/dev/null \
    || { tail -n 20 "$LOG" >&2; die "임시 서버 시작 실패"; }

q() { "$BIN/psql" -X -q -At -h "$SOCK" -p 5432 -U postgres -d security_db -v ON_ERROR_STOP=1 -c "$1"; }
# 복구 끝(승격)까지 대기
for _ in $(seq 1 600); do
    [ "$(q 'SELECT pg_is_in_recovery()' 2>/dev/null)" = f ] && break
    sleep 1
done
[ "$(q 'SELECT pg_is_in_recovery()' 2>/dev/null)" = f ] || { tail -n 20 "$LOG" >&2; die "10분 안에 복구가 끝나지 않음"; }
T_READY="$(now_s)"
RTO="$(awk -v a="$T0" -v b="$T_READY" 'BEGIN{printf "%.1f", b-a}')"
echo "pitr_drill: 조회 가능 — 복원 $(awk -v a="$T0" -v b="$T_RESTORED" 'BEGIN{printf "%.1f", b-a}')s + 복구 $(awk -v a="$T_RESTORED" -v b="$T_READY" 'BEGIN{printf "%.1f", b-a}')s, RTO=${RTO}s"
grep -E "recovery stopping|last completed transaction|selected new timeline|archive recovery complete|redo done" "$LOG" | sed 's/^/pitr_drill: [log] /' | head -6

if [ "$MODE" = time ]; then
    echo "pitr_drill: 복원 시점 = $TARGET"
    if [ -n "${DRILL_QUERY:-}" ]; then
        echo "pitr_drill: DRILL_QUERY 결과 ↓"
        q "$DRILL_QUERY" || die "DRILL_QUERY 실패"
    fi
    echo "pitr_drill: OK"
    exit 0
fi

# ---------- latest: 무결성 확인 + RPO ----------
fail=0
check() {  # 이름 기대 실제
    if [ "$2" = "$3" ]; then echo "pitr_drill: OK   $1 = $3"; else echo "pitr_drill: FAIL $1 = $3 (기대 $2)"; fail=1; fi
}
echo "pitr_drill: 행 수 $(q "SELECT string_agg(t || '=' || n, ' ' ORDER BY t) FROM (VALUES
  ('security_events', (SELECT count(*) FROM security_events)), ('responses', (SELECT count(*) FROM responses)),
  ('audit_log', (SELECT count(*) FROM audit_log)), ('event_threat_matches', (SELECT count(*) FROM event_threat_matches)),
  ('vulnerabilities', (SELECT count(*) FROM vulnerabilities)), ('assets', (SELECT count(*) FROM assets)),
  ('job_runs', (SELECT count(*) FROM job_runs))) AS v(t, n)")"
check "fn_verify_audit_chain() 행"   0     "$(q 'SELECT count(*) FROM fn_verify_audit_chain()')"
check "vector 연산"                 "0.00853986601633272" "$(q "SELECT '[1,2,3]'::vector <=> '[1,2,4]'::vector")"
check "HNSW invalid 인덱스"         0     "$(q "SELECT count(*) FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am a ON a.oid=c.relam WHERE a.amname='hnsw' AND NOT i.indisvalid")"
check "HNSW 인덱스 수"              2     "$(q "SELECT count(*) FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am a ON a.oid=c.relam WHERE a.amname='hnsw'")"
echo  "pitr_drill: 마이그레이션 $(q 'SELECT count(*) || '"'"'개, 최신 '"'"' || max(version) FROM schema_migrations')"

# RPO: 복구된 마지막 트랜잭션 시각(서버 로그) — 없으면 복원본에서 가장 늦은 job_runs.finished_at
LAST_TX="$(grep -oE 'last completed transaction was at log time [0-9-]+ [0-9:.]+[+-][0-9]+' "$LOG" | tail -1 | sed 's/.*log time //')"
[ -n "$LAST_TX" ] || LAST_TX="$(q 'SELECT max(finished_at) FROM job_runs')"
RPO="$(q "SELECT round(extract(epoch FROM now() - '$LAST_TX'::timestamptz))")"
echo "pitr_drill: 마지막 복구 트랜잭션 $LAST_TX → RPO≈${RPO}s, RTO=${RTO}s"

[ "$fail" -eq 0 ] || die "무결성 확인 실패"
echo "pitr_drill: OK"
