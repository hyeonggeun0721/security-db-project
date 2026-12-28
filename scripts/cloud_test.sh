#!/bin/bash
# cloud_test.sh — Claude Code 클라우드 세션 전용 pytest 실행 (Docker 없이)
#   PostgreSQL 16(기본 설치) + pgvector 0.8.0 으로 일회용 테스트 클러스터를 만들고, 끝나면 지운다.
#   빠른 확인용이다. 최종 판정은 운영과 같은 15.20 이미지로 도는 GitHub Actions(migrate-check) 결과로 한다.
# 사용: bash scripts/cloud_test.sh [pytest 인자]
set -euo pipefail
[ "${CLAUDE_CODE_REMOTE:-}" = "true" ] || { echo "클라우드 세션 전용 — 맥에서는 scripts/run_tests.sh 를 쓴다" >&2; exit 2; }
cd "$(dirname "${BASH_SOURCE[0]}")/.."

BIN=/usr/lib/postgresql/16/bin; VENV=/opt/secdb-venv; PORT="${CLOUD_TEST_PORT:-5435}"   # 나눠서 동시에 돌릴 때만 바꾼다
export PATH="$BIN:$PATH"    # migrate.py 가 부르는 psql 을 서버와 같은 판으로
RUN="$(mktemp -d /tmp/secdb-test.XXXXXX)"; chmod 755 "$RUN"
stop() { runuser -u postgres -- "$BIN/pg_ctl" -D "$RUN/data" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$RUN"; }
trap stop EXIT

# 1) 파이썬 의존성 (처음 한 번)
if [ ! -x "$VENV/bin/pytest" ]; then
    python3.11 -m venv "$VENV"
    "$VENV/bin/pip" install -q psycopg2-binary requests bcrypt httpx2 pytest playwright -c requirements.lock
    "$VENV/bin/pip" install -q --require-hashes -r api/requirements.lock
fi

# 2) 일회용 클러스터: scram + TLS, cluster_name=security_db_test
bash scripts/gen_dev_certs.sh >/dev/null
export PGPASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
install -d -o postgres -g postgres -m 700 "$RUN/data" "$RUN/certs"
for f in server.key server.crt ca.crt; do install -o postgres -g postgres -m 600 "deploy/certs/$f" "$RUN/certs/$f"; done
( umask 077; printf '%s' "$PGPASSWORD" > "$RUN/pw" ); chown postgres "$RUN/pw"
runuser -u postgres -- "$BIN/initdb" -D "$RUN/data" -U postgres --auth=scram-sha-256 --pwfile="$RUN/pw" -E UTF8 --locale=C.UTF-8 >/dev/null
install -o postgres -g postgres -m 600 deploy/postgres/pg_hba.conf "$RUN/data/pg_hba.conf"
sed -e "s#^hba_file.*#hba_file = '$RUN/data/pg_hba.conf'#" -e "s#/var/lib/postgresql/certs#$RUN/certs#" \
    deploy/postgres/postgresql.conf >> "$RUN/data/postgresql.conf"
runuser -u postgres -- "$BIN/pg_ctl" -D "$RUN/data" -l "$RUN/data/server.log" -w \
    -o "-p $PORT -k /tmp -c listen_addresses=localhost -c cluster_name=security_db_test" start >/dev/null
# (postgresql.conf 의 listen_addresses='*' 는 컨테이너용 — 여기서는 127.0.0.1 에만 연다)

# 3) pytest — Docker·Chromium 이 필요한 시험은 여기서 끄고 CI 에 맡긴다
export SKIP_BROWSER_TESTS=1
SKIP=(test_run_job_skips_when_same_job_running test_run_job_lock_is_per_job_and_released test_catchup_run_skips_when_previous_check_running)
echo ">>> 건너뜀(CI 에서 확인): 브라우저 시험 2파일, test_catchup.py 의 ${#SKIP[@]}개"
export PGHOST=localhost PGPORT=$PORT PGUSER=postgres PGSSLMODE=verify-full PGSSLROOTCERT="$PWD/deploy/certs/ca.crt"
"$VENV/bin/python" -m pytest tests/ -q "${SKIP[@]/#/--deselect=tests/test_catchup.py::}" "$@"
