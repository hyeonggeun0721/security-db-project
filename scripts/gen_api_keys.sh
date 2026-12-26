#!/bin/bash
# =====================================================================
# gen_api_keys.sh — API 서버(2-2B)용 인증서·키 파일 준비 (있으면 그대로 둔다)
#
#   deploy/certs/api.crt, api.key   HTTPS 서버 인증서 — 기존 개발용 CA(deploy/certs/ca.*)로 따로 발급.
#                                   SAN: localhost, 127.0.0.1. 맥 키체인에 CA 를 자동 등록하지 않는다.
#   secrets/api_mfa_key             TOTP 비밀키 암호화 키(AES-256-GCM). 형식 "번호:base64url(32바이트)".
#                                   **잃으면 모든 사용자의 2단계 등록을 다시 해야 한다** → 비밀번호 관리자에 따로 보관.
#                                   절대 덮어쓰지 않는다(교체는 새 줄을 맨 위에 추가 — RUN_ORDER.md 「API 서버」).
#   secrets/api_hmac_key            없는 아이디 HMAC·CSRF 토큰용 키(32바이트). 잃어도 다시 만들면 된다(로그인 중 세션의 폼만 새로 고침).
#
#   svc_api·svc_auth 비밀번호(secrets/pgpass_api)는 이 스크립트가 아니라 bootstrap_role_passwords.py 로 만든다 — RUN_ORDER.md.
#   값은 화면에 출력하지 않는다. 파일은 600, 폴더는 700.
#
# 사용:
#   bash scripts/gen_api_keys.sh                 # 없는 것만 만든다
#   bash scripts/gen_api_keys.sh --renew-cert    # 서버 인증서만 다시 발급(키 파일은 그대로) → docker compose restart api
# 환경변수: CERT_DAYS(기본 825 — macOS 가 신뢰하는 최대), OPENSSL
# =====================================================================
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERTS="$PROJECT_DIR/deploy/certs"
SECRETS="$PROJECT_DIR/secrets"
DAYS="${CERT_DAYS:-825}"
OPENSSL="${OPENSSL:-openssl}"
PY="${PYTHON:-python3}"

[ -f "$CERTS/ca.crt" ] && [ -f "$CERTS/ca.key" ] || { echo "개발용 CA 없음 — bash scripts/gen_dev_certs.sh 먼저" >&2; exit 2; }
mkdir -p "$SECRETS"
chmod 700 "$SECRETS" "$CERTS"
umask 077

new_key() {   # $1 = 파일, $2 = 앞에 붙일 문자열("1:" 또는 "")
    local f="$1" prefix="$2"
    if [ -s "$f" ]; then
        echo "있음(그대로): $f"
        return
    fi
    "$PY" -c 'import base64,secrets,sys; sys.stdout.write(sys.argv[1] + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=") + "\n")' "$prefix" > "$f.tmp"
    chmod 600 "$f.tmp"
    mv "$f.tmp" "$f"
    echo "생성: $f (600)"
}

new_key "$SECRETS/api_mfa_key" "1:"
new_key "$SECRETS/api_hmac_key" ""

if [ -f "$CERTS/api.crt" ] && [ "${1:-}" != "--renew-cert" ]; then
    echo "있음(그대로): $CERTS/api.crt  (다시 발급하려면 --renew-cert)"
else
    TMP="$(mktemp -d)"
    trap 'rm -rf "$TMP"' EXIT
    cat > "$TMP/api.ext" <<EOF
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
EOF
    "$OPENSSL" req -newkey rsa:2048 -nodes -sha256 -subj "/CN=localhost" \
        -keyout "$TMP/api.key" -out "$TMP/api.csr" 2>/dev/null
    "$OPENSSL" x509 -req -in "$TMP/api.csr" -sha256 -days "$DAYS" \
        -CA "$CERTS/ca.crt" -CAkey "$CERTS/ca.key" -CAcreateserial -CAserial "$TMP/ca.srl" \
        -extfile "$TMP/api.ext" -out "$TMP/api.crt" 2>/dev/null
    install -m 600 "$TMP/api.key" "$CERTS/api.key"
    install -m 644 "$TMP/api.crt" "$CERTS/api.crt"
    echo "발급: $CERTS/api.crt (+ api.key 600)"
    "$OPENSSL" x509 -in "$CERTS/api.crt" -noout -subject -issuer -enddate -ext subjectAltName
fi
