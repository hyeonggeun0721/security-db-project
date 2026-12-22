#!/bin/bash
# =====================================================================
# backup_scheduled.sh — security_db 자동 백업 + 보존정책 (macOS launchd 용)
#
#   - pg_dump --format=custom 으로 db_backups/<db>_<YYYYmmdd_HHMMSS>.dump 생성
#   - pg_dump/pg_dumpall 은 *.partial 에 쓰고, 성공 + 크기>0 일 때만 최종 이름으로 mv.
#     실패하면 .partial 을 지우고 exit 1 (2026-12 장애 때 0바이트 실패본 26개가 정상 백업처럼
#     쌓여 보존정책의 "최근 7개"를 차지했던 문제 재발 방지)
#   - 보존정책: 14일 지난 백업 삭제. 단 "최근 7개"(크기>0 만 셈)는 나이와 무관하게 무조건 보존
#   - 테스트용 환경변수: BACKUP_DIR(기본 <프로젝트>/db_backups), PGDATABASE
#   - 실행 로그: db_backups/backup.log
#
# --- 스케줄 등록 (매일 03:30) --------------------------------------
#   cp scripts/com.security-db.backup.plist ~/Library/LaunchAgents/
#   launchctl load ~/Library/LaunchAgents/com.security-db.backup.plist
#   launchctl list | grep com.security-db.backup        # 등록 확인
#
# --- 즉시 1회 실행 (등록된 job 트리거) ----------------------------
#   launchctl start com.security-db.backup
#
# --- 수동 실행 (등록 없이) ---------------------------------------
#   bash scripts/backup_scheduled.sh
#
# --- 스케줄 해제 -----------------------------------------------
#   launchctl unload ~/Library/LaunchAgents/com.security-db.backup.plist
#   rm ~/Library/LaunchAgents/com.security-db.backup.plist
#
# --- ⚠ macOS TCC 주의 -----------------------------------------
#   이 프로젝트는 ~/Desktop 아래에 있고, macOS 는 ~/Desktop/~/Documents/~/Downloads 를
#   백그라운드 에이전트(launchd)로부터 보호한다. 그래서 launchd 가 이 스크립트를
#   실행하면 "Operation not permitted" 로 exit 126 이 된다(수동 실행 `bash scripts/...`
#   는 터미널의 접근권한을 물려받아 정상).
#   해결(둘 중 하나):
#     (A) 시스템 설정 > 개인정보 보호 및 보안 > 전체 디스크 접근 권한 에 `/bin/bash` 추가
#     (B) 프로젝트를 보호 대상이 아닌 경로로 이동 (예: ~/security_db_project) 후 plist 경로 수정
#   스크립트/plist 자체는 정상이며, 접근권한만 확보되면 스케줄이 동작한다.
# =====================================================================
set -euo pipefail

DB="${PGDATABASE:-security_db}"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKUP_DIR="${BACKUP_DIR:-$PROJECT_DIR/db_backups}"
LOG="$BACKUP_DIR/backup.log"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"
MIN_KEEP="${BACKUP_MIN_KEEP:-7}"

# launchd 는 PATH 가 최소라 절대경로 사용
PG_DUMP="/opt/homebrew/opt/postgresql@15/bin/pg_dump"
[ -x "$PG_DUMP" ] || PG_DUMP="$(command -v pg_dump)"
PG_DUMPALL="/opt/homebrew/opt/postgresql@15/bin/pg_dumpall"
[ -x "$PG_DUMPALL" ] || PG_DUMPALL="$(command -v pg_dumpall)"

# --- 파일 크기/수정시각: GNU(Linux, 스케줄러 컨테이너) 문법을 먼저, 안 되면 BSD(macOS) ------
#   (리눅스의 `stat -f` 는 파일시스템 정보라 순서가 중요하다)
fsize()  { stat -c%s "$1" 2>/dev/null || stat -f%z "$1" 2>/dev/null || echo 0; }
fmtime() { stat -c%Y "$1" 2>/dev/null || stat -f%m "$1"; }

# --- 로그 크기 로테이션 (자체 방어) ----------------------------------------
#   무한 append 를 막는다. $LOG 가 LOG_MAX_BYTES(기본 5MB) 를 넘으면
#   $LOG.1 ~ $LOG.<LOG_KEEP> 으로 밀어낸다. macOS(stat -f%z)/Linux(stat -c%s) 모두 지원.
#   OS 표준 로테이터(newsyslog/logrotate)를 쓰고 싶으면 이 함수를 비워도 된다.
rotate_log() {
    local f="$1" max="${LOG_MAX_BYTES:-5000000}" keep="${LOG_KEEP:-3}" i sz
    [ -f "$f" ] || return 0
    sz="$(fsize "$f")"
    [ "$sz" -gt "$max" ] || return 0
    i="$keep"
    while [ "$i" -ge 1 ]; do
        if [ -f "$f.$i" ]; then mv -f "$f.$i" "$f.$((i + 1))"; fi
        i=$((i - 1))
    done
    mv -f "$f" "$f.1"
}

mkdir -p "$BACKUP_DIR"
rotate_log "$LOG"
log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*" | tee -a "$LOG"; }

TS="$(date +%Y%m%d_%H%M%S)"
OUT="$BACKUP_DIR/${DB}_${TS}.dump"
ROLES_OUT="$BACKUP_DIR/roles_${TS}.sql"

# 중간에 죽어도(kill 등) 쓰다 만 파일이 남지 않게
trap 'rm -f "$OUT.partial" "$ROLES_OUT.partial"' EXIT

log "=== 백업 시작  db=$DB  ->  $(basename "$OUT") ==="
rc=0
"$PG_DUMP" -d "$DB" --format=custom --no-owner -f "$OUT.partial" 2>>"$LOG" || rc=$?
SZ="$(fsize "$OUT.partial")"
if [ "$rc" -eq 0 ] && [ "$SZ" -gt 0 ]; then
    mv "$OUT.partial" "$OUT"
    log "DB 백업 완료  (${SZ} bytes)"
else
    rm -f "$OUT.partial"
    log "!! DB 백업 실패  (pg_dump exit ${rc}, ${SZ} bytes) — 실패본 남기지 않음"
    exit 1
fi

# 클러스터 role/권한은 pg_dump(단일 DB)에 안 담긴다. 새 클러스터로 복구할 때
# GRANT/RLS 가 붙을 대상이 되도록 role 정의를 별도로 뜬다.
# DB 덤프와 같은 방식(.partial -> mv). 실패해도 DB 덤프는 이미 성공했으므로 보존정책까지
# 진행하고, 마지막에 exit 1 로 launchd/헬스체크가 실패를 알 수 있게 한다.
ROLES_FAILED=0
rc=0
# -l "$DB": 기본 접속 DB(postgres) 대신 같은 DB 로 붙는다 — pgpass 에 security_db 줄만 있는 서비스 role(svc_backup)용
"$PG_DUMPALL" -l "$DB" --roles-only --no-role-passwords -f "$ROLES_OUT.partial" 2>>"$LOG" || rc=$?
RSZ="$(fsize "$ROLES_OUT.partial")"
if [ "$rc" -eq 0 ] && [ "$RSZ" -gt 0 ]; then
    mv "$ROLES_OUT.partial" "$ROLES_OUT"
    log "role 정의 백업 완료  ($(basename "$ROLES_OUT"))"
else
    rm -f "$ROLES_OUT.partial"
    ROLES_FAILED=1
    log "!! role 정의 백업 실패 (pg_dumpall exit ${rc}, ${RSZ} bytes) — 복구 시 role 을 수동 생성해야 함"
fi

# --- 보존정책 -------------------------------------------------------
# 최신순 목록. 크기>0 파일 중 최신 MIN_KEEP 개는 무조건 보존, 그 외 나이>=RETENTION_DAYS 면 삭제.
# 크기 0 파일은 MIN_KEEP 계산에서 뺀다 — 0바이트 실패본이 "최근 N개"를 차지해 정상 백업이
# 지워지는 일(2026-12 장애 직후 상황)을 막는다. 0바이트도 나이 기준은 똑같이 적용된다.
# DB 덤프(*.dump)와 role 덤프(roles_*.sql)에 각각 동일 정책 적용.
NOW="$(date +%s)"
prune() {  # $1 = glob 패턴
    local i=0 kept=0 deleted=0 f mtime age_days
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        if [ -s "$f" ] && [ "$i" -lt "$MIN_KEEP" ]; then
            kept=$((kept + 1))
            i=$((i + 1))
        else
            mtime="$(fmtime "$f")"
            age_days=$(( (NOW - mtime) / 86400 ))
            if [ "$age_days" -ge "$RETENTION_DAYS" ]; then
                rm -f "$f"; deleted=$((deleted + 1))
                # prune 의 stdout 은 "$kept $deleted" 반환값 전용 — log 의 tee 출력이 섞이지 않게 버린다
                log "보존정책 삭제: $(basename "$f")  (${age_days}일 경과)" >/dev/null
            else
                kept=$((kept + 1))
            fi
        fi
    done < <(ls -1t $1 2>/dev/null)
    echo "$kept $deleted"
}
read d_kept d_deleted <<EOF
$(prune "$BACKUP_DIR/${DB}_*.dump")
EOF
read r_kept r_deleted <<EOF
$(prune "$BACKUP_DIR/roles_*.sql")
EOF

remain="$(ls -1 "$BACKUP_DIR"/${DB}_*.dump 2>/dev/null | wc -l | tr -d ' ')"
log "보존정책 적용: DB덤프 보존 ${d_kept}/삭제 ${d_deleted}, role덤프 보존 ${r_kept}/삭제 ${r_deleted} · 현재 DB백업 ${remain}개 (RETENTION_DAYS=${RETENTION_DAYS}, MIN_KEEP=${MIN_KEEP})"
if [ "$ROLES_FAILED" -ne 0 ]; then
    log "=== 백업 종료 (role 덤프 실패 — exit 1) ==="
    exit 1
fi
log "=== 백업 종료 ==="
