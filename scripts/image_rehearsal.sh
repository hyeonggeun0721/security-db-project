#!/bin/bash
# =====================================================================
# image_rehearsal.sh — DB 이미지(db·backup)를 바꾸기 전 일회용 예행연습 (3-2C). 운영과 완전히 분리.
#
#   fresh <새 이미지>                 빈 볼륨에서 처음 시작(initdb) → 마이그레이션 → stanza → 전체 백업 → WAL 보관 → 시점 복구 드릴
#   existing <옛 이미지> <새 이미지> [덤프]
#                                     옛 이미지로 데이터를 만든 뒤(덤프가 있으면 복원) 백업 → 새 이미지로 같은 볼륨 재시작 →
#                                     데이터 그대로·WAL 보관 계속·차등 백업·시점 복구 드릴
#                                     OLD_MOUNTS=files 를 주면 옛 쪽은 3-4 전처럼 파일을 하나씩 연결한다
#   down                              일회용 컨테이너·볼륨·비밀 파일 삭제
#
# 분리: compose 프로젝트 이름 security-db-rehearsal(볼륨·네트워크·컨테이너 이름이 운영 security-db 와 다름),
#       포트 127.0.0.1:5437 만, 비밀번호·저장소 키는 이 실행에서 새로 만든 일회용 값($DIR, 700)이고 화면에 내지 않는다.
#       운영 볼륨·운영 비밀 파일·운영 DB(5434)에는 닿지 않는다. 끝나면(성공·실패 모두) down 으로 지운다.
# =====================================================================
set -euo pipefail
PROJ="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME=security-db-rehearsal
PORT=5437
DIR="${REHEARSAL_DIR:-/tmp/secdb-rehearsal}"
PY="${PYTHON:-$PROJ/.venv/bin/python}"
say() { echo "[rehearsal] $*"; }

# $1 = DB 이미지, $2 = 연결 방식: folder(지금, 설정은 폴더·백업 스크립트는 이미지) | files(3-4 전, 파일 하나씩 연결)
compose_file() {
    local conf backup_image db_mounts bk_mounts
    if [ "${2:-folder}" = files ]; then
        conf=/etc/postgresql; backup_image="$1"
        db_mounts="      - $PROJ/deploy/postgres/postgresql.conf:/etc/postgresql/postgresql.conf:ro
      - $PROJ/deploy/postgres/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro
      - $PROJ/deploy/postgres/pgbackrest.conf:/etc/postgresql/pgbackrest.conf:ro"
        bk_mounts="      - $PROJ/deploy/postgres/pgbackrest.conf:/etc/postgresql/pgbackrest.conf:ro
      - $PROJ/deploy/backup:/deploy/backup:ro
      - $PROJ/scripts/run_job.sh:/deploy/scripts/run_job.sh:ro
      - $PROJ/scripts/pitr_drill.sh:/deploy/scripts/pitr_drill.sh:ro"
    else
        conf=/etc/postgresql/conf; backup_image=security-db-backup:rehearsal
        docker build -q -f "$PROJ/deploy/backup/Dockerfile" --build-arg "PG_IMAGE=$1" -t "$backup_image" "$PROJ" >/dev/null
        db_mounts="      - $PROJ/deploy/postgres:$conf:ro"
        bk_mounts="$db_mounts"
    fi
    cat > "$DIR/compose.yaml" <<YAML
name: $NAME
services:
  db:
    image: $1
    entrypoint:
      - sh
      - -c
      - |
        set -e
        install -d -o postgres -g postgres -m 700 /var/lib/postgresql/certs
        install -o postgres -g postgres -m 600 /certs-src/server.key /var/lib/postgresql/certs/server.key
        install -o postgres -g postgres -m 644 /certs-src/server.crt /var/lib/postgresql/certs/server.crt
        install -o postgres -g postgres -m 644 /certs-src/ca.crt     /var/lib/postgresql/certs/ca.crt
        install -d -o postgres -g postgres -m 700 /run/pgbackrest/conf.d
        ( umask 077; printf '[global]\nrepo1-cipher-pass=%s\n' "\$\$(cat /run/secrets/cipher)" > /run/pgbackrest/conf.d/cipher.conf )
        chown postgres:postgres /run/pgbackrest/conf.d/cipher.conf
        exec docker-entrypoint.sh "\$\$@"
      - sh
    environment:
      POSTGRES_USER: postgres
      POSTGRES_PASSWORD_FILE: /run/secrets/pw
      POSTGRES_INITDB_ARGS: --auth=scram-sha-256
      TZ: Asia/Seoul
      PGBACKREST_CONFIG: $conf/pgbackrest.conf
      PGBACKREST_CONFIG_INCLUDE_PATH: /run/pgbackrest/conf.d
    command: ["postgres", "-c", "config_file=$conf/postgresql.conf", "-c", "hba_file=$conf/pg_hba.conf", "-c", "archive_mode=on",
              "-c", "archive_command=\${ARCHIVE_CMD:-pgbackrest --stanza=security_db archive-push %p}", "-c", "archive_timeout=60",
              "-c", "cluster_name=security_db_rehearsal"]
    shm_size: 256mb
    ports: ["127.0.0.1:$PORT:5432"]
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U postgres -d postgres -h /var/run/postgresql"]
      interval: 2s
      timeout: 5s
      retries: 60
    volumes:
      - pgdata:/var/lib/postgresql/data
      - pgsocket:/var/run/postgresql
      - repo:/var/lib/pgbackrest
$db_mounts
      - $PROJ/deploy/certs:/certs-src:ro
    secrets: [pw, cipher]
    tmpfs: ["/run/pgbackrest:mode=0755"]
  backup:
    image: $backup_image
    depends_on: {db: {condition: service_healthy}}
    network_mode: none
    entrypoint: ["/bin/sh", "/deploy/backup/entrypoint.sh"]
    command: ["sleep", "infinity"]
    environment:
      TZ: Asia/Seoul
      PGHOST: /var/run/postgresql
      PGPORT: "5432"
      PGDATABASE: security_db
      PGPASSFILE: /run/app/pgpass
      PGBACKREST_CONFIG: $conf/pgbackrest.conf
      PGBACKREST_CONFIG_INCLUDE_PATH: /run/pgbackrest/conf.d
      APP_DIR: /deploy
      DRILL_DIR: /drill
      CATCHUP_DISABLED: "1"
    secrets:
      - {source: cipher, target: pgbackrest_cipher}
      - {source: pgpass, target: pgpass}
    tmpfs: ["/run/pgbackrest:mode=0755", "/run/app:mode=0700", "/drill:size=1g,mode=0700"]
    volumes:
      - pgdata:/var/lib/postgresql/data:ro
      - pgsocket:/var/run/postgresql
      - repo:/var/lib/pgbackrest
$bk_mounts
secrets:
  pw: {file: $DIR/pw}
  cipher: {file: $DIR/cipher}
  pgpass: {file: $DIR/pgpass}
volumes: {pgdata: {}, pgsocket: {}, repo: {}}
YAML
}

dc() { docker compose -f "$DIR/compose.yaml" "$@"; }

down() {
    local rc=$?
    if [ "$rc" != 0 ] && [ -f "$DIR/compose.yaml" ]; then say "실패(exit $rc) — db 로그 끝부분:"; dc logs --no-color db 2>&1 | grep -vE "connection (received|authorized)" | tail -25; fi
    if [ -f "$DIR/compose.yaml" ]; then dc down -v --remove-orphans >/dev/null 2>&1 || true; fi
    docker volume rm "${NAME}_pgdata" "${NAME}_pgsocket" "${NAME}_repo" >/dev/null 2>&1 || true
    docker image rm security-db-backup:rehearsal >/dev/null 2>&1 || true
    rm -rf "$DIR"
    say "정리 완료(컨테이너·볼륨·$DIR)"
}

secrets_init() {
    rm -rf "$DIR"; (umask 077; mkdir -p "$DIR")
    rnd() { "$PY" -c 'import secrets;print(secrets.token_urlsafe(24))'; }
    (umask 077
     rnd > "$DIR/pw"; rnd > "$DIR/cipher"
     JM="$(rnd)"; BK="$(rnd)"
     printf '*:*:*:svc_pgbackrest:%s\n*:*:*:svc_jobmon:%s\n' "$BK" "$JM" > "$DIR/pgpass"
     printf '%s\n%s\n' "$BK" "$JM" > "$DIR/rolepw")
    chmod 644 "$DIR/pgpass" "$DIR/pw" "$DIR/cipher"     # compose 파일 secret 은 바인드 — 컨테이너 entrypoint 가 600 으로 복사한다(폴더는 700)
}

psqlr() {   # 일회용 클러스터에 postgres 로(TLS verify-full)
    PGHOST=localhost PGPORT=$PORT PGUSER=postgres PGPASSWORD="$(cat "$DIR/pw")" PGSSLMODE=verify-full \
        PGSSLROOTCERT="$PROJ/deploy/certs/ca.crt" psql -X -v ON_ERROR_STOP=1 "$@"
}

wait_healthy() {
    for _ in $(seq 1 90); do
        [ "$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q db)" 2>/dev/null)" = healthy ] && return 0; sleep 2
    done
    dc logs db | tail -30; return 1
}

init_db() {   # $1 = 덤프(선택)
    psqlr -d postgres -qc "CREATE DATABASE seed" -c "SHOW cluster_name" >/dev/null
    [ "$(psqlr -d postgres -Atc 'SHOW cluster_name')" = security_db_rehearsal ] || { say "거부: 예행연습 클러스터가 아님"; exit 2; }
    PGHOST=localhost PGPORT=$PORT PGUSER=postgres PGPASSWORD="$(cat "$DIR/pw")" PGSSLMODE=verify-full \
        PGSSLROOTCERT="$PROJ/deploy/certs/ca.crt" "$PY" "$PROJ/scripts/migrate.py" up --database seed --skip-verify >"$DIR/migrate.log" 2>&1 \
        || { tail -20 "$DIR/migrate.log"; exit 1; }
    if [ -n "${1:-}" ]; then
        psqlr -d postgres -qc "CREATE DATABASE security_db TEMPLATE template0 ENCODING 'UTF8' LOCALE 'en_US.utf8'"
    else
        psqlr -d postgres -qc "ALTER DATABASE seed RENAME TO security_db"
    fi
    psqlr -d postgres -q -v bk="$(sed -n 1p "$DIR/rolepw")" -v jm="$(sed -n 2p "$DIR/rolepw")" <<'SQL'
ALTER ROLE svc_pgbackrest PASSWORD :'bk';
ALTER ROLE svc_jobmon PASSWORD :'jm';
SQL
    if [ -n "${1:-}" ]; then
        PGHOST=localhost PGPORT=$PORT PGUSER=postgres PGPASSWORD="$(cat "$DIR/pw")" PGSSLMODE=verify-full \
            PGSSLROOTCERT="$PROJ/deploy/certs/ca.crt" pg_restore -d security_db --no-owner --exit-on-error "$1"
        say "덤프 복원: $(basename "$1")"
    fi
    # 데이터를 넣는 동안은 WAL 보관을 끈 채(archive_command=/bin/true) — stanza 가 없을 때 archive-push 의 비동기 자식이 실패하면
    # PID 1(postgres)이 그 고아 프로세스를 거두며 서버를 재시작하기 때문(운영은 stanza 가 이미 있다). 1-4 운영 도입 순서와 같게:
    # stanza 만들기 → 실제 archive_command 로 재시작 → 전체 백업
    dc up -d backup >/dev/null 2>&1
    bk pgbackrest --stanza=security_db stanza-create 2>&1 | tail -1
    unset ARCHIVE_CMD
    dc up -d db >/dev/null 2>&1; wait_healthy
    [ "$(psqlr -d postgres -Atc 'SHOW archive_command')" != /bin/true ] || { say "archive_command 가 그대로"; exit 1; }
}

bk() { dc exec -T -u postgres backup "$@"; }

fingerprint() {
    psqlr -d security_db -At -F' | ' -c "SELECT (SELECT count(*) FROM security_events), (SELECT count(*) FROM vuln_cases),
        (SELECT md5(string_agg(asset_id||':'||vuln_id||':'||state||':'||version, ',' ORDER BY asset_id, vuln_id)) FROM vuln_cases),
        (SELECT count(*) FROM audit_log), (SELECT extversion FROM pg_extension WHERE extname = 'vector')"
}

wal_and_archive() {   # WAL 을 넘기고 보관됐는지
    local before after
    before="$(psqlr -d postgres -Atc 'SELECT archived_count FROM pg_stat_archiver')"
    psqlr -d security_db -qAt -c "SELECT pg_switch_wal()" >/dev/null
    for _ in $(seq 1 30); do
        after="$(psqlr -d postgres -Atc 'SELECT archived_count FROM pg_stat_archiver')"
        [ "$after" -gt "$before" ] && break; sleep 1
    done
    say "WAL 보관: $(psqlr -d postgres -Atc "SELECT 'archived '||archived_count||' failed '||failed_count||' last '||coalesce(last_archived_wal,'-') FROM pg_stat_archiver")"
    [ "$after" -gt "$before" ] || { say "WAL 보관 안 됨"; return 1; }
    [ "$(psqlr -d postgres -Atc 'SELECT failed_count FROM pg_stat_archiver')" = 0 ]
}

backup_and_drill() {   # $1 = full|diff
    bk /deploy/scripts/run_job.sh "pgbackrest_$1" | tail -2
    bk /deploy/scripts/run_job.sh pgbackrest_check | tail -1
    wal_and_archive
    bk /deploy/scripts/run_job.sh pitr_drill latest | grep -E "RTO|RPO|exit" | tail -3
    say "job_runs: $(psqlr -d security_db -Atc "SELECT string_agg(job||'='||exit_code, ' ' ORDER BY run_id) FROM (SELECT * FROM job_runs ORDER BY run_id DESC LIMIT 4) j")"
    [ "$(psqlr -d security_db -Atc "SELECT count(*) FROM (SELECT exit_code FROM job_runs ORDER BY run_id DESC LIMIT 3) j WHERE exit_code <> 0")" = 0 ]
}

who() {   # PID 1 의 사용자·그룹·capability
    for s in db backup; do
        say "$s PID1: $(dc exec -T "$s" sh -c 'grep -h "^Name:\|^Uid:\|^Groups:\|^CapEff:\|^CapPrm:" /proc/1/status | tr -s "\t\n" "  "')"
    done
}

case "${1:-}" in
    fresh)
        IMG="${2:?새 이미지}"; trap down EXIT
        secrets_init; compose_file "$IMG"
        say "빈 볼륨에서 처음 시작: $IMG"
        ARCHIVE_CMD=/bin/true dc up -d db >/dev/null 2>&1; wait_healthy
        init_db
        who
        backup_and_drill full
        say "fresh 통과: $(fingerprint)"
        ;;
    existing)
        OLD="${2:?옛 이미지}"; NEW="${3:?새 이미지}"; DUMP="${4:-}"; trap down EXIT
        secrets_init; compose_file "$OLD" "${OLD_MOUNTS:-folder}"
        say "옛 이미지로 데이터 만들기: $OLD"
        ARCHIVE_CMD=/bin/true dc up -d db >/dev/null 2>&1; wait_healthy
        init_db "$DUMP"
        bk /deploy/scripts/run_job.sh pgbackrest_full | tail -1
        wal_and_archive
        F0="$(fingerprint)"; say "옛 이미지 지문: $F0"
        say "새 이미지로 같은 볼륨 재시작: $NEW"
        compose_file "$NEW"
        t0=$(date +%s); dc up -d db backup >/dev/null 2>&1; wait_healthy; t1=$(date +%s)
        say "재시작 후 준비까지 $((t1 - t0))초"
        who
        F1="$(fingerprint)"; say "새 이미지 지문: $F1"
        [ "$F0" = "$F1" ] || { say "지문 다름"; exit 1; }
        backup_and_drill diff
        say "existing 통과"
        ;;
    down) down ;;
    *) echo "사용: $0 fresh <이미지> | existing <옛 이미지> <새 이미지> [덤프] | down" >&2; exit 2 ;;
esac
