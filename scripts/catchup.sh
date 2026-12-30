#!/bin/bash
# =====================================================================
# catchup.sh <plan|run> <crontab> [--now '<시각>'] — 밀린 일일·주간 잡 자동 실행 (1-6)
#
#   맥이 잠들거나 꺼져 있으면 정해진 시각의 일일·주간 잡이 그냥 건너뛰어진다(supercronic 은 놓친 실행을 채우지 않음).
#   scheduler·backup 컨테이너가 각자 10분마다 이 스크립트를 돌려 **자기 crontab 의 잡만** 확인하고, 밀린 잡을 1번씩 실행한다.
#
#   - 대상: 하루 이상 주기의 잡만(아래 TARGETS). 짧은 주기 잡은 저절로 다시 돈다.
#   - 예정 시각은 crontab 에서만 읽는다(이 파일·SQL 에 시각을 따로 적지 않음). 판정은 scripts/catchup_plan.sql.
#     밀림 = 가장 최근 예정 시각 이후 성공 기록 없음. 여러 번 놓쳤어도 1번. 예정 직후 15분은 정기 실행에 맡긴다.
#   - 순서: crontab 순서, 단 CATCHUP_FIRST(backup·pitr_drill)를 맨 앞 — pg_dump 백업을 먼저,
#     pitr_drill 은 full 전에(1-5 보완: 하루치 WAL 을 재생하는 드릴을 full 직전에). full 이 밀렸으면 diff 는 따로 안 돌림.
#   - 재시도: 밀린 실행이 실패하면 1시간 뒤, 예정 1회당 3번까지. 그 뒤는 헬스체크 FAIL 알림에 맡긴다.
#   - 외부로 나가는 잡(nvd_sync·epss·nvd_watch·deadline_digest)은 먼저 접속을 확인하고, 안 되면 시도 횟수를 쓰지 않고 다음 확인으로 미룬다.
#   - 실행은 run_job.sh 로(RUN_KIND=catchup → job_runs.message 가 '[catchup]' 로 시작). 잡별 잠금은 run_job.sh 가 한다.
#   - DB 는 svc_jobmon(job_runs 조회만 — V041)으로 읽는다. 새 권한·비밀번호 없음.
#
# 사용 (컨테이너 안):  catchup.sh plan /app/crontab              # 판정만 출력(실행 안 함)
#                      catchup.sh run  /app/crontab              # crontab 이 10분마다 부른다
#        (호스트에서):  docker compose exec -u app scheduler /app/scripts/catchup.sh plan /app/crontab
#                       docker compose exec -u postgres backup /deploy/scripts/catchup.sh plan /deploy/backup/crontab
# 끄기: compose 의 scheduler·backup 에 CATCHUP_DISABLED=1 → `docker compose up -d scheduler backup` (run 이 바로 끝남, plan 은 그대로)
#       또는 crontab 의 catchup.sh 줄을 '#' 으로 막는다(scheduler 는 이미지에 구워져 재빌드 필요). RUN_ORDER.md 「밀린 잡 자동 실행」.
# 시험용 환경변수: CATCHUP_DB_USER, CATCHUP_RUN_JOB(대신 부를 실행기), CATCHUP_NETCHECK_CMD, CATCHUP_TEST_NO_FLOCK=1
# =====================================================================
set -uo pipefail

usage() { echo "사용: catchup.sh <plan|run> <crontab> [--now '<시각>']" >&2; exit 64; }
[ $# -ge 2 ] || usage
MODE="$1"; CRONTAB="$2"; shift 2
NOW="now"
while [ $# -gt 0 ]; do
    case "$1" in
        --now) [ $# -ge 2 ] || usage; NOW="$2"; shift 2 ;;
        *) usage ;;
    esac
done
case "$MODE" in plan|run) ;; *) usage ;; esac
[ -r "$CRONTAB" ] || { echo "[catchup] crontab 을 읽을 수 없음: $CRONTAB" >&2; exit 66; }

DIR="$(cd "$(dirname "$0")" && pwd)"
PLAN_SQL="$DIR/catchup_plan.sql"
RUN_JOB="${CATCHUP_RUN_JOB:-$DIR/run_job.sh}"
TARGETS="archive_audit purge_job_runs purge_auth_events purge_linux_log backup auditverify nvd_sync epss nvd_watch deadline_digest pgbackrest_full pgbackrest_diff pitr_drill"
FIRST="${CATCHUP_FIRST:-backup pitr_drill}"
TZ_NAME="${TZ:-Asia/Seoul}"
LOCK_DIR="${RUN_JOB_LOCK_DIR:-/tmp/run_job_locks}"

# 외부 수집 잡 → 접속 확인할 호스트 (스크립트의 API 주소와 같게: nvd_sync.py·nvd_watch.py·epss_sync.py)
net_host() {
    case "$1" in
        nvd_sync|nvd_watch) echo services.nvd.nist.gov ;;
        epss)               echo api.first.org ;;
        deadline_digest)    echo discord.com ;;           # 요약 알림(2-4) — 보낼 곳에 닿을 때 돌린다
        *)                  echo "" ;;
    esac
}
# 이름 풀이 + TCP 443 연결이 10초 안에 되면 OK (curl 이 없는 이미지에서도 되게 bash /dev/tcp)
net_ok() {
    if [ -n "${CATCHUP_NETCHECK_CMD:-}" ]; then
        $CATCHUP_NETCHECK_CMD "$1"
    else
        timeout 10 bash -c 'exec 3<>"/dev/tcp/$0/443"' "$1" 2>/dev/null
    fi
}

# --- crontab → VALUES (잡, 분, 시, '{요일}', 순서). 숫자·정해진 잡 이름만 통과시킨다 ----------------------------
build_values() {
    awk -v targets="$TARGETS" -v first="$FIRST" '
    function expand(spec,   parts, n, i, a, b, k, out, seen, r) {
        n = split(spec, parts, ",")
        out = ""
        for (i = 1; i <= n; i++) {
            if (parts[i] == "*") { a = 0; b = 6 }
            else if (parts[i] ~ /^[0-9]+-[0-9]+$/) { split(parts[i], r, "-"); a = r[1] + 0; b = r[2] + 0 }
            else if (parts[i] ~ /^[0-9]+$/) { a = parts[i] + 0; b = a }
            else return ""
            if (a > 7 || b > 7 || a > b) return ""
            for (k = a; k <= b; k++) { d = (k == 7) ? 0 : k; if (!(d in seen)) { seen[d] = 1; out = out (out == "" ? "" : ",") d } }
        }
        return out
    }
    BEGIN {
        n = split(targets, t, " "); for (i = 1; i <= n; i++) T[t[i]] = 1
        m = split(first, f, " ");   for (i = 1; i <= m; i++) F[f[i]] = i
    }
    /^[ \t]*#/ || NF < 7 { next }
    {
        if ($6 !~ /run_job\.sh$/ || !($7 in T)) next
        job = $7
        if ($1 !~ /^[0-9]+$/ || $2 !~ /^[0-9]+$/ || $1 > 59 || $2 > 23 || $3 != "*" || $4 != "*") {
            print "[catchup] 지원하지 않는 일정: " $0 > "/dev/stderr"; bad = 1; next
        }
        dows = expand($5)
        if (dows == "") { print "[catchup] 지원하지 않는 요일: " $0 > "/dev/stderr"; bad = 1; next }
        if (job in DONE) { print "[catchup] 같은 잡이 두 줄: " job > "/dev/stderr"; bad = 1; next }
        DONE[job] = 1
        ord = (job in F) ? F[job] : 100 + NR
        out = out (out == "" ? "" : ",") sprintf("(%c%s%c,%d,%d,%c{%s}%c,%d)", 39, job, 39, $1, $2, 39, dows, 39, ord)
    }
    END { if (bad) exit 65; print out }
    ' "$CRONTAB"
}

plan() {
    local values
    values="$(build_values)" || return 65
    [ -n "$values" ] || return 0                         # 이 crontab 에는 대상 잡이 없다
    PGUSER="${CATCHUP_DB_USER:-svc_jobmon}" PGSSLMODE="${PGSSLMODE:-verify-full}" \
    PGSSLROOTCERT="${PGSSLROOTCERT:-/run/app/ca.crt}" PGPASSFILE="${PGPASSFILE:-/run/app/pgpass}" \
    PGHOST="${PGHOST:-db}" PGPORT="${PGPORT:-5432}" PGDATABASE="${PGDATABASE:-security_db}" PGCONNECT_TIMEOUT=10 \
        psql -X -q -At -F '|' -v ON_ERROR_STOP=1 -v sched="$values" -v now="$NOW" -v tz="$TZ_NAME" -f "$PLAN_SQL"
}

if [ "$MODE" = plan ]; then
    plan
    exit $?
fi

if [ "${CATCHUP_DISABLED:-0}" = 1 ]; then
    exit 0                                               # 꺼 둠 (조용히 — 10분마다 로그가 쌓이지 않게)
fi

# --- run: 한 번에 하나의 확인만 (앞선 확인이 긴 잡을 돌리는 중이면 이번 확인은 건너뜀) ----------------------
if command -v flock >/dev/null 2>&1; then
    mkdir -p "$LOCK_DIR" 2>/dev/null
    [ -e "$LOCK_DIR/catchup.lock" ] || : > "$LOCK_DIR/catchup.lock" 2>/dev/null
    exec 8<"$LOCK_DIR/catchup.lock" || { echo "[catchup] 잠금 파일을 열 수 없음" >&2; exit 1; }
    flock -n 8 || { echo "[catchup] 앞선 확인이 아직 실행 중 — 건너뜀"; exit 0; }
elif [ "${CATCHUP_TEST_NO_FLOCK:-}" != 1 ]; then
    echo "[catchup] flock 없음 — 실행하지 않음" >&2; exit 1
fi

PLAN_OUT="$(plan)" || { echo "[catchup] 판정 실패(DB 접속 또는 crontab) — 다음 확인 때 다시" >&2; exit 1; }
FAILED=0
while IFS='|' read -r job sched decision fails note; do
    [ -n "$job" ] || continue
    case "$decision" in
        done|wait_regular|no_schedule) continue ;;
        covered_by_full) echo "[catchup] $job 밀림(예정 $sched) — pgbackrest_full 이 대신함"; continue ;;
        gave_up)    echo "[catchup] $job 밀린 실행 ${fails}회 실패(예정 $sched, $note) — 더 시도하지 않음, 헬스체크 알림에 맡김"; continue ;;
        retry_wait) echo "[catchup] $job 밀림(예정 $sched, 밀린 실행 실패 ${fails}회, $note) — 1시간 뒤 다시"; continue ;;
        due) ;;
        *) echo "[catchup] $job 알 수 없는 판정 '$decision'" >&2; continue ;;
    esac
    host="$(net_host "$job")"
    if [ -n "$host" ] && ! net_ok "$host"; then
        echo "[catchup] $job 밀림(예정 $sched) — $host 접속 안 됨, 시도 횟수 안 쓰고 다음 확인 때"
        continue
    fi
    echo "[catchup] $job 밀린 실행 시작 (예정 $sched, 이전 밀린 실행 실패 ${fails}회)"
    RUN_KIND=catchup CATCHUP_SCHED="$sched" "$RUN_JOB" "$job"
    rc=$?
    echo "[catchup] $job 밀린 실행 끝 exit=$rc"
    [ "$rc" -eq 0 ] || FAILED=1
done <<EOF
$PLAN_OUT
EOF
exit "$FAILED"
