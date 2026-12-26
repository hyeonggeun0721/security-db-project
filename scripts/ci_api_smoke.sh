#!/bin/bash
# =====================================================================
# ci_api_smoke.sh — API 이미지를 실제 컨테이너로 띄워 점검 (2-2B, CI 와 로컬 공용). **테스트 클러스터(db-test)에서만.**
#
#   1) db-test 에 일회용 DB(security_db_apismoke) + 전체 마이그레이션, svc_api·svc_auth 에 일회용 비밀번호
#   2) 일회용 네트워크를 만들어 db-test 를 별칭 `db` 로 붙이고(DB 인증서 SAN 이 db), api 컨테이너는 그 네트워크에만 둔다
#      → 운영 db 가 있는 compose 기본 네트워크에는 닿지 않는다
#   3) compose 와 같은 제약으로 실행: uid 10001, 루트 FS 읽기 전용, cap_drop ALL, no-new-privileges, 127.0.0.1 포트만
#   4) healthy 대기 → HTTPS(개발용 CA 로 검증)·보안 헤더·Host 거부·로그인→조회→로그아웃→토큰 재사용 거부
#   5) docker inspect·컨테이너 로그·pg_stat_activity 에 비밀값(비밀번호·토큰·키)이 없는지
#   끝나면 컨테이너·네트워크·DB·임시 파일을 지우고 role 비밀번호를 NULL 로 되돌린다.
#
# 사용:  PGHOST=localhost PGPORT=5435 PGUSER=postgres PGPASSWORD=… PGSSLMODE=verify-full PGSSLROOTCERT=deploy/certs/ca.crt \
#        bash scripts/ci_api_smoke.sh [이미지]          (기본 security-db/api:2-2; db-test 가 떠 있어야 함)
# =====================================================================
set -euo pipefail
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${1:-security-db/api:2-2}"
DB=security_db_apismoke
NET=security-db-apismoke
NAME=security-db-api-smoke
PORT="${API_SMOKE_PORT:-18443}"
DBTEST="${DBTEST_CONTAINER:-security-db-postgres-test}"
PY="${PYTHON:-python3}"
CA="$PROJECT_DIR/deploy/certs/ca.crt"
export PGDATABASE=postgres

[ "$(psql -X -Atc 'SHOW cluster_name')" = security_db_test ] || { echo "거부: 테스트 클러스터(security_db_test)가 아님" >&2; exit 2; }
docker inspect "$DBTEST" >/dev/null || { echo "db-test 컨테이너($DBTEST)가 없음" >&2; exit 2; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/apismoke.XXXXXX")"
cleanup() {
    set +e
    docker rm -f "$NAME" >/dev/null 2>&1
    docker network disconnect "$NET" "$DBTEST" >/dev/null 2>&1
    docker network rm "$NET" >/dev/null 2>&1
    psql -X -q -c "ALTER ROLE svc_api PASSWORD NULL" -c "ALTER ROLE svc_auth PASSWORD NULL" >/dev/null 2>&1
    psql -X -q -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1
    rm -rf "$TMP" 2>/dev/null || sudo rm -rf "$TMP"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

echo ">>> 1) 일회용 DB + 마이그레이션"
psql -X -q -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" -c "CREATE DATABASE $DB TEMPLATE template0"
psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -c "CREATE EXTENSION IF NOT EXISTS vector"
"$PY" "$PROJECT_DIR/scripts/migrate.py" up --skip-verify --database "$DB" >"$TMP/migrate.log" 2>&1 || { tail -20 "$TMP/migrate.log"; fail "마이그레이션"; }

echo ">>> 2) 일회용 비밀값(화면에 내지 않음)"
rnd() { "$PY" -c 'import secrets;print(secrets.token_urlsafe(24))'; }
API_PW="$(rnd)"; AUTH_PW="$(rnd)"; USER_PW="Smoke-$(rnd)"
psql -X -q -v ON_ERROR_STOP=1 -v a="$API_PW" -v b="$AUTH_PW" <<'SQL'
ALTER ROLE svc_api PASSWORD :'a';
ALTER ROLE svc_auth PASSWORD :'b';
SQL
umask 077
mkdir -p "$TMP/s"
printf 'db:5432:%s:svc_api:%s\ndb:5432:%s:svc_auth:%s\n' "$DB" "$API_PW" "$DB" "$AUTH_PW" > "$TMP/s/pgpass_api"
"$PY" -c 'import base64,secrets;print("1:"+base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="))' > "$TMP/s/api_mfa_key"
"$PY" -c 'import base64,secrets;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())' > "$TMP/s/api_hmac_key"
printf 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' > "$TMP/ext"
openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -keyout "$TMP/s/api_tls_key" -out "$TMP/csr" 2>/dev/null
openssl x509 -req -in "$TMP/csr" -days 2 -CA "$CA" -CAkey "$PROJECT_DIR/deploy/certs/ca.key" -CAserial "$TMP/srl" \
    -CAcreateserial -extfile "$TMP/ext" -out "$TMP/s/api_tls_crt" 2>/dev/null
cp "$CA" "$TMP/s/db_ca_crt"
# 리눅스(CI)에서는 바인드 파일 소유자가 그대로 보인다 → 컨테이너 uid 10001 이 읽게 맞춘다(맥 Docker Desktop 은 불필요)
MFA_K="$(cut -d: -f2 "$TMP/s/api_mfa_key")"; HMAC_K="$(cat "$TMP/s/api_hmac_key")"   # 노출 검사용(chown 전에 읽어 둠)
if [ "$(uname)" = Linux ]; then sudo chown 10001:10001 "$TMP"/s/*; fi

echo ">>> 3) 컨테이너 기동(운영 네트워크와 분리)"
docker network create "$NET" >/dev/null
docker network connect --alias db "$NET" "$DBTEST"
MOUNTS=()
for f in pgpass_api api_mfa_key api_hmac_key api_tls_crt api_tls_key db_ca_crt; do
    MOUNTS+=(-v "$TMP/s/$f:/run/secrets/$f:ro")
done
docker run -d --name "$NAME" --network "$NET" --user 10001:10001 --read-only --tmpfs /tmp:size=16m \
    --cap-drop ALL --security-opt no-new-privileges:true -p "127.0.0.1:$PORT:8443" \
    -e API_DB_NAME="$DB" -e API_ALLOWED_HOSTS="localhost:$PORT" -e API_ORIGIN="https://localhost:$PORT" \
    "${MOUNTS[@]}" "$IMAGE" >/dev/null
for _ in $(seq 1 60); do
    st="$(docker inspect -f '{{.State.Health.Status}}' "$NAME" 2>/dev/null || echo gone)"
    [ "$st" = healthy ] && break
    [ "$st" = gone ] && break
    sleep 2
done
[ "$st" = healthy ] || { docker logs "$NAME" 2>&1 | tail -30; fail "healthy 가 아님($st)"; }
echo "    healthy"

echo ">>> 4) 동작"
B="https://localhost:$PORT"
C=(curl -sS --cacert "$CA" --max-time 20)
[ "$("${C[@]}" "$B/healthz")" = '{"status":"ok"}' ] || fail "/healthz"
H="$("${C[@]}" -D - -o /dev/null "$B/login")"
grep -qi "^content-security-policy:.*frame-ancestors 'none'" <<<"$H" || fail "CSP"
grep -qi '^x-content-type-options: nosniff' <<<"$H" || fail "nosniff"
grep -qi '^referrer-policy: same-origin' <<<"$H" || fail "Referrer-Policy same-origin(no-referrer 면 폼 POST 에 Origin: null)"
grep -qi '^server:' <<<"$H" && fail "server 헤더"
[ "$("${C[@]}" -o /dev/null -w '%{http_code}' -H 'Host: evil.example' "$B/healthz")" = 400 ] || fail "Host 거부"
[ "$("${C[@]}" -o /dev/null -w '%{http_code}' "$B/api/v1/me")" = 401 ] || fail "미로그인 401"
# 시험 사용자(MANAGER): 해시는 컨테이너 안 같은 코드로 — 비밀번호는 표준입력으로만
HASH="$(printf '%s' "$USER_PW" | docker exec -i "$NAME" python -c 'import sys; from app.passwords import hash_password; print(hash_password(sys.stdin.read()))')"
psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -v h="$HASH" <<'SQL'
INSERT INTO app_users (login_name, display_name, password_hash, role) VALUES ('smoke_mgr', '스모크', :'h', 'MANAGER');
SQL
J="$TMP/jar"
CSRF="$("${C[@]}" -c "$J" -b "$J" "$B/api/v1/auth/csrf" | "$PY" -c 'import json,sys;print(json.load(sys.stdin)["csrf_token"])')"
BODY="$(printf '%s' "$USER_PW" | "$PY" -c 'import json,sys;sys.stdout.write(json.dumps({"login":"smoke_mgr","password":sys.stdin.read()}))')"
code="$(printf '%s' "$BODY" | "${C[@]}" -c "$J" -b "$J" -o /dev/null -w '%{http_code}' -H "X-CSRF-Token: $CSRF" \
        -H 'Content-Type: application/json' --data-binary @- "$B/api/v1/auth/login")"
[ "$code" = 200 ] || fail "로그인($code)"
TOKEN="$(awk '$6=="__Host-sid"{print $7}' "$J")"
[ -n "$TOKEN" ] || fail "세션 쿠키"
[ "$("${C[@]}" -b "$J" -o /dev/null -w '%{http_code}' "$B/api/v1/assets")" = 200 ] || fail "자산 조회"
ME_CSRF="$("${C[@]}" -b "$J" "$B/api/v1/auth/csrf" | "$PY" -c 'import json,sys;print(json.load(sys.stdin)["csrf_token"])')"
[ "$("${C[@]}" -b "$J" -c "$J" -o /dev/null -w '%{http_code}' -X POST -H "X-CSRF-Token: $ME_CSRF" "$B/api/v1/auth/logout")" = 200 ] || fail "로그아웃"
[ "$("${C[@]}" -o /dev/null -w '%{http_code}' -H "Cookie: __Host-sid=$TOKEN" "$B/api/v1/me")" = 401 ] || fail "로그아웃 토큰 재사용"
echo "    로그인·조회·로그아웃·재사용 거부 OK"

echo ">>> 5) 비밀값 노출 경로"
[ "$(docker exec "$NAME" id -u)" = 10001 ] || fail "uid"
docker exec "$NAME" sh -c 'touch /app/x 2>/dev/null' && fail "루트 FS 쓰기 가능"
CAPS="$(docker inspect -f '{{json .HostConfig.CapDrop}} {{.HostConfig.ReadonlyRootfs}} {{json .HostConfig.SecurityOpt}}' "$NAME")"
grep -q '"ALL"' <<<"$CAPS" && grep -q true <<<"$CAPS" && grep -q no-new-privileges <<<"$CAPS" || fail "컨테이너 제약: $CAPS"
docker inspect "$NAME" > "$TMP/inspect.json"
docker logs "$NAME" > "$TMP/logs.txt" 2>&1
psql -X -Atd "$DB" -c "SELECT coalesce(query,'') FROM pg_stat_activity WHERE application_name = 'security_db_api'" > "$TMP/psa.txt"
psql -X -Atd "$DB" -c "SELECT coalesce(detail::text,'') FROM auth_events" > "$TMP/events.txt"
for v in "$API_PW" "$AUTH_PW" "$USER_PW" "$TOKEN" "$MFA_K" "$HMAC_K"; do
    for f in inspect.json logs.txt psa.txt events.txt; do
        grep -qF -- "$v" "$TMP/$f" && fail "비밀값이 $f 에 있음"
    done
done
grep -qiE 'traceback|password' "$TMP/logs.txt" && { cat "$TMP/logs.txt"; fail "로그에 예외·password 문구"; }
echo "    inspect·로그·pg_stat_activity·auth_events 에 비밀값 없음"
echo "OK: API 컨테이너 스모크 통과 ($IMAGE)"
