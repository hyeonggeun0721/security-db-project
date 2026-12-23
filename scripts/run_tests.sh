#!/bin/bash
# =====================================================================
# run_tests.sh — 테스트 전용 일회용 클러스터(compose db-test)에서 pytest 실행
#
#   1) docker compose --profile test up -d --wait db-test   (tmpfs, cluster_name=security_db_test)
#   2) 그 클러스터를 가리키는 PG* 환경변수로 pytest (sslmode=verify-full)
#   3) 성공·실패와 관계없이 db-test 만 정지·삭제 → tmpfs 데이터도 사라짐
#      (`docker compose down` 은 운영 컨테이너 db 까지 내리므로 쓰지 않는다)
#
# ⚠️ 운영 클러스터(Homebrew 5432, 컨테이너 db)에서 pytest 를 직접 돌리지 말 것 — 스크래치 DB 마이그레이션의
#    V016 이 클러스터 전체 role 비밀번호를 바꾼다. tests/conftest.py 가 cluster_name 을 보고 막지만, 이 스크립트가 정식 경로다.
#
# 사용:
#   bash scripts/run_tests.sh                 # 전체 (pytest tests/ -v)
#   bash scripts/run_tests.sh -k healthcheck  # 추가 인자는 pytest 로 전달
# db-test 비밀번호는 secret 파일 PG_TEST_PASSWORD_FILE(기본 secrets/pg_test_password, 600)로 넘긴다(1-5, 환경변수 아님).
#   파일이 없으면 PG_TEST_PASSWORD(환경변수 또는 .env)로, 그것도 없으면 새 난수로 만든다 — db-test 는 매번 새로 만드는 일회용.
# 환경변수(없으면 .env 에서 읽음): PG_TEST_PORT(기본 5435), POSTGRES_PASSWORD(compose 보간용)
#   PYTHON(기본 .venv/bin/python, CI 는 python3)
# =====================================================================
set -uo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

env_get() {  # $1 = 키. 환경변수 우선, 없으면 .env 에서 (값은 출력하지 않는다)
    local v="${!1:-}"
    if [ -z "$v" ] && [ -f .env ]; then v="$(grep -E "^$1=" .env | tail -1 | cut -d= -f2-)"; fi
    printf '%s' "$v"
}

export PG_TEST_PASSWORD_FILE="${PG_TEST_PASSWORD_FILE:-./secrets/pg_test_password}"
if [ ! -s "$PG_TEST_PASSWORD_FILE" ]; then
    seed="$(env_get PG_TEST_PASSWORD)"
    [ -n "$seed" ] || seed="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
    mkdir -p "$(dirname "$PG_TEST_PASSWORD_FILE")"
    ( umask 077; printf '%s' "$seed" > "$PG_TEST_PASSWORD_FILE" )
    unset seed
    echo ">>> $PG_TEST_PASSWORD_FILE 생성(600)"
fi
PG_TEST_PASSWORD="$(cat "$PG_TEST_PASSWORD_FILE")"
export PG_TEST_PORT="$(env_get PG_TEST_PORT)"; PG_TEST_PORT="${PG_TEST_PORT:-5435}"
export POSTGRES_PASSWORD="$(env_get POSTGRES_PASSWORD)"     # compose 파일 전체 보간에 필요(db 서비스는 건드리지 않음)
PYTHON="${PYTHON:-$PROJECT_DIR/.venv/bin/python}"
[ -n "$PG_TEST_PASSWORD" ] || { echo "$PG_TEST_PASSWORD_FILE 가 비어 있음" >&2; exit 2; }
[ -f deploy/certs/ca.crt ] || { echo "deploy/certs/ca.crt 없음 — bash scripts/gen_dev_certs.sh 먼저" >&2; exit 2; }

cleanup() {
    echo ">>> db-test 정리 (정지·삭제, tmpfs 폐기)"
    docker compose --profile test stop db-test >/dev/null 2>&1
    docker compose --profile test rm -f -v db-test >/dev/null 2>&1
}
trap cleanup EXIT

echo ">>> db-test 기동 (127.0.0.1:${PG_TEST_PORT}, cluster_name=security_db_test)"
docker compose --profile test up -d --wait db-test || { echo "db-test 기동 실패" >&2; exit 3; }

echo ">>> pytest 대상: 테스트 클러스터 localhost:${PG_TEST_PORT} (운영 아님)"
PGHOST=localhost PGPORT="$PG_TEST_PORT" PGUSER=postgres PGPASSWORD="$PG_TEST_PASSWORD" \
PGSSLMODE=verify-full PGSSLROOTCERT="$PROJECT_DIR/deploy/certs/ca.crt" \
    "$PYTHON" -m pytest tests/ -v "$@"
rc=$?
echo ">>> pytest exit=$rc"
exit $rc
