#!/bin/bash
# =====================================================================
# pitr_drill.sh — pgBackRest 복원 드릴 (1-4). backup 컨테이너 안에서 postgres 로 실행한다.
#
#   pitr_drill.sh latest                  최신 시점(보관된 WAL 끝)까지 복원 → 무결성 확인 → RTO·RPO 측정
#   pitr_drill.sh time '<timestamptz>'    그 시각으로 복원(PITR) → DRILL_QUERY 결과 출력
#   … --set <백업 라벨>                    복원할 백업 지정(pgBackRest --set). 없으면 pgBackRest 가 고른다(latest 는 가장 최근 백업)
#
#   - 복원은 임시 공간(DRILL_DIR, 기본 /drill tmpfs)에만 한다. 대상이 pgdata 거나 그 안이면, 또는 DRILL_DIR 이
#     tmpfs 마운트가 아니면 아무것도 하지 않고 exit 1. 원본 DB·저장소는 바꾸지 않는다(restore 는 저장소를 읽기만 함).
#   - 임시 서버: archive_mode=off(같은 저장소에 WAL 을 올리지 않게), cluster_name=pitr_drill, TCP 없음
#     (listen_addresses=''), 전용 소켓 디렉터리(700)에 trust — 이 컨테이너의 postgres 만 접근 가능.
#     max_connections 등은 복원본 pg_control 의 값 이상으로 맞춘다(작으면 복구가 거부됨).
#   - 재생할 WAL 이 아무리 많아도 /drill 이 차지 않게 임시 서버의 restartpoint 를 자주 일으켜 지난 WAL 을 지운다
#     (아래 「WAL 누적 제한」). 재생한 WAL 수와 /drill·pg_wal 최대 사용량을 결과에 남기고 80% 를 넘으면 경고한다.
#   - 복구 중 임시 서버가 죽으면 바로 실패로 끝내고 서버 로그 마지막 부분을 남긴다.
#   - 끝나면 성공·실패와 관계없이 임시 서버 정지 + 복원 디렉터리 삭제.
#   - 실패는 exit 1 — run_job.sh 가 job_runs 에 실패로 남긴다.
#
# 환경변수: DRILL_DIR(기본 /drill), DRILL_QUERY(time 모드에서 복원본에 실행할 SQL),
#           PGBACKREST_CONFIG / PGBACKREST_CONFIG_INCLUDE_PATH (compose 가 지정)
# =====================================================================
set -uo pipefail

STANZA=security_db
DRILL_DIR="${DRILL_DIR:-/drill}"
SOURCE_PGDATA=/var/lib/postgresql/data          # 원본(읽기 전용 마운트) — 여기엔 절대 복원하지 않는다
DATA="$DRILL_DIR/data"
SOCK="$DRILL_DIR/sock"
LOG="$DRILL_DIR/server.log"
BIN=/usr/lib/postgresql/15/bin

PEAK="$DRILL_DIR/peak"                          # 표본 수집기가 쓰는 "최대 사용량 pg_wal최대"(바이트)
SAMPLER=""

die() { echo "pitr_drill: $*" >&2; exit 1; }
now_s() { date +%s.%N; }

# ---------- 인자 ----------
SET=""
POS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --set) [ $# -ge 2 ] || die "--set 에는 백업 라벨이 필요하다"; SET="$2"; shift 2
               # pgBackRest 라벨 형식만: 전체 YYYYMMDD-HHMMSSF, 차등·증분은 전체_YYYYMMDD-HHMMSS{D,I}
               [[ "$SET" =~ ^[0-9]{8}-[0-9]{6}F(_[0-9]{8}-[0-9]{6}[DI])?$ ]] || die "백업 라벨 형식이 아니다: '$SET' (pgbackrest info 의 라벨)" ;;
        --*) die "알 수 없는 옵션 '$1' (--set <백업 라벨>)" ;;
        *) POS+=("$1"); shift ;;
    esac
done
[ "${#POS[@]}" -le 2 ] || die "인자가 너무 많다: pitr_drill.sh latest | time '<시각>' [--set <라벨>]"
MODE="${POS[0]:-latest}"
TARGET="${POS[1]:-}"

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

if [ -n "$SET" ]; then
    pgbackrest --stanza="$STANZA" --log-level-console=off --output=json info | grep -qF "\"label\":\"$SET\"" \
        || die "저장소에 없는 백업 라벨: $SET"
fi

# 작업 디렉터리가 복원 디렉터리인 프로세스 = 드릴 서버와 그 자식만. (이 컨테이너에서는 운영 db 의 프로세스가 보이지도 않는다)
drill_pids() {
    local p
    for p in /proc/[0-9]*; do
        [ "$(readlink "$p/cwd" 2>/dev/null)" = "$real_data" ] && echo "${p#/proc/}"
    done
}
cleanup() {
    [ -n "$SAMPLER" ] && kill "$SAMPLER" 2>/dev/null
    if [ -f "$DATA/postmaster.pid" ]; then
        "$BIN/pg_ctl" -D "$DATA" -m immediate -w -t 20 stop >/dev/null 2>&1 || true
    fi
    # postmaster 만 죽은 경우 남은 자식이 지우는 중인 디렉터리에 다시 쓰지 않게 끝난 것을 확인한다
    local i pids
    for i in $(seq 1 20); do
        pids="$(drill_pids)"; [ -z "$pids" ] && break
        [ "$i" -gt 10 ] && kill -9 $pids 2>/dev/null
        sleep 0.5
    done
    rm -rf "$DATA" "$SOCK" "$DRILL_DIR/hba.conf" "$LOG" "$PEAK" "$PEAK.tmp"
}
trap cleanup EXIT

# ---------- 사용량 측정 ----------
sample_usage() {  # 0.2초마다 — /drill 전체와 pg_wal 의 최대 사용량(바이트)
    local max=0 wmax=0 u w
    while :; do
        u="$(df -B1 --output=used "$DRILL_DIR" 2>/dev/null | tail -1)"; w="$(du -sB1 "$DATA/pg_wal" 2>/dev/null | cut -f1)"
        [ "${u:-0}" -gt "$max" ] && max="$u"
        [ "${w:-0}" -gt "$wmax" ] && wmax="$w"
        echo "$max $wmax" > "$PEAK.tmp" 2>/dev/null && mv "$PEAK.tmp" "$PEAK" 2>/dev/null
        sleep 0.2
    done
}
report_usage() {
    local max wmax size wal rp
    read -r max wmax < "$PEAK" 2>/dev/null || { max=0; wmax=0; }
    size="$(df -B1 --output=size "$DRILL_DIR" | tail -1)"
    wal="$(grep -cE 'restored log file "[0-9A-F]{24}"' "$LOG" 2>/dev/null)"
    rp="$(grep -c 'restartpoint complete' "$LOG" 2>/dev/null)"
    awk -v m="$max" -v w="$wmax" -v s="$size" -v n="${wal:-0}" -v r="${rp:-0}" 'BEGIN{
        printf "pitr_drill: 재생 WAL %d개, restartpoint %d회, /drill 최대 %.0f / %.0f MiB (%.0f%%), pg_wal 최대 %.0f MiB\n", n, r, m/1048576, s/1048576, 100*m/s, w/1048576
        if (m > 0.8*s) print "pitr_drill: ⚠ /drill 최대 사용량이 80% 를 넘었다 — WAL 이 더 쌓이면 실패할 수 있다"}'
}
fail_server() {  # 사용량 + 서버 로그 마지막 부분을 남기고 실패로 끝낸다(job_runs 에는 출력 끝부분만 남으므로 반복 줄은 뺀다)
    report_usage >&2
    grep -viE 'restored log file|restartpoint|recovery restart point|last completed transaction| P[0-9]+ +INFO: ' "$LOG" 2>/dev/null | tail -n 8 >&2
    die "$1"
}

# ---------- 복원 ----------
T0="$(now_s)"
echo "pitr_drill: 복원 시작 mode=$MODE${TARGET:+ target=$TARGET}${SET:+ set=$SET} → $DATA"
mkdir -m 700 "$DATA" "$SOCK" || die "임시 디렉터리 생성 실패"
sample_usage & SAMPLER=$!
RESTORE_ARGS=(--stanza="$STANZA" --pg1-path="$DATA" --archive-mode=off)
if [ "$MODE" = time ]; then
    RESTORE_ARGS+=(--type=time "--target=$TARGET" --target-action=promote)
fi
[ -n "$SET" ] && RESTORE_ARGS+=("--set=$SET")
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
# WAL 누적 제한: 복원된 WAL 은 pg_wal 에 남아 있다가 restartpoint 때 지워진다. 기본 max_wal_size(1 GB)로는 지워지기 전에
# /drill 이 가득 찬다(2026-12-24 run 1033).
#   max_wal_size=128MB                 약 4 세그먼트마다 restartpoint 를 요청한다
#   checkpoint_completion_target=0     restartpoint 를 천천히 나눠 하지 않고 바로 끝낸다(pg_wal 최대 약 200 → 약 120 MiB)
# 실측(2026-12-24, WAL 168개): 기본값은 58개째에 /drill 100% 로 실패, 이 설정은 최대 245 MiB. min_wal_size·wal_recycle 은 차이가 없어 넣지 않았다.
# restartpoint 는 WAL 안의 체크포인트 기록에서만 만들어진다 — 운영에서 체크포인트 사이에 대량 쓰기가 있으면 그만큼은 쌓인다(report_usage 가 드러낸다).
WAL_OPTS="-c max_wal_size=128MB -c checkpoint_completion_target=0"
"$BIN/pg_ctl" -D "$DATA" -l "$LOG" -w -t 600 -o "\
 -c listen_addresses='' -c unix_socket_directories='$SOCK' -c hba_file='$DRILL_DIR/hba.conf' \
 -c archive_mode=off -c cluster_name=pitr_drill -c ssl=off -c port=5432 \
 -c max_connections=${MAXCONN:-100} -c max_worker_processes=${MAXWORK:-8} -c max_wal_senders=${MAXSEND:-10} \
 -c max_prepared_transactions=${MAXPREP:-0} -c max_locks_per_transaction=${MAXLOCK:-64} \
 -c shared_preload_libraries='' -c log_connections=off -c log_checkpoints=on $WAL_OPTS" start >/dev/null \
    || fail_server "임시 서버 시작 실패"
PM="$(head -1 "$DATA/postmaster.pid" 2>/dev/null)"
[ -n "$PM" ] || fail_server "임시 서버가 시작 직후 종료됨"

q() { "$BIN/psql" -X -q -At -h "$SOCK" -p 5432 -U postgres -d security_db -v ON_ERROR_STOP=1 -c "$1"; }
# 복구 끝(승격)까지 대기 — 서버가 죽으면(디스크 부족 등) 기다리지 않고 바로 실패
for _ in $(seq 1 600); do
    [ "$(q 'SELECT pg_is_in_recovery()' 2>/dev/null)" = f ] && break
    kill -0 "$PM" 2>/dev/null || fail_server "복구 중 임시 서버가 종료됨"
    sleep 1
done
[ "$(q 'SELECT pg_is_in_recovery()' 2>/dev/null)" = f ] || fail_server "10분 안에 복구가 끝나지 않음"
T_READY="$(now_s)"
RTO="$(awk -v a="$T0" -v b="$T_READY" 'BEGIN{printf "%.1f", b-a}')"
echo "pitr_drill: 조회 가능 — 복원 $(awk -v a="$T0" -v b="$T_RESTORED" 'BEGIN{printf "%.1f", b-a}')s + 복구 $(awk -v a="$T_RESTORED" -v b="$T_READY" 'BEGIN{printf "%.1f", b-a}')s, RTO=${RTO}s"
report_usage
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
