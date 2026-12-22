#!/bin/bash
# =====================================================================
# gen_dev_certs.sh — 컨테이너 DB(compose.yaml 의 db)용 **개발용 자체 서명** TLS 인증서 생성
#
#   deploy/certs/ca.key, ca.crt          자체 서명 CA (클라이언트는 sslrootcert=ca.crt 로 검증)
#   deploy/certs/server.key, server.crt  서버 인증서 (SAN: localhost, 127.0.0.1, ::1, db)
#
#   - 키 파일은 600. deploy/certs/ 는 .gitignore 대상 — 절대 커밋하지 않는다.
#   - 컨테이너 postgres(uid 999)는 바인드 마운트된 키를 직접 쓰지 않는다. compose.yaml 의
#     시작 명령이 root 단계에서 /var/lib/postgresql/certs 로 복사하며 소유자 postgres·600 을 맞춘다
#     (맥 호스트에서 uid 999 로 chown 하려면 sudo 가 필요하고, 바인드 마운트 소유권은 그대로 보이지 않음).
#   - **개발용이다.** 운영 장비로 옮길 때는 정식 CA 가 발급한 인증서로 교체한다.
#
# 사용:
#   bash scripts/gen_dev_certs.sh            # 없을 때만 생성
#   bash scripts/gen_dev_certs.sh --force    # 다시 생성(기존 파일 덮어씀) → docker compose restart db
# 환경변수: CERT_DAYS(기본 825), OPENSSL(기본 PATH 의 openssl)
# =====================================================================
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$PROJECT_DIR/deploy/certs"
DAYS="${CERT_DAYS:-825}"
OPENSSL="${OPENSSL:-openssl}"

if [ -f "$OUT/server.crt" ] && [ "${1:-}" != "--force" ]; then
    echo "이미 있음: $OUT/server.crt  (다시 만들려면 --force)"
    exit 0
fi

mkdir -p "$OUT"
chmod 700 "$OUT"
umask 077
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/server.ext" <<EOF
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1, IP:::1, DNS:db
EOF

# 1) CA
"$OPENSSL" req -x509 -newkey rsa:4096 -nodes -sha256 -days "$DAYS" \
    -subj "/CN=security_db dev CA" \
    -keyout "$OUT/ca.key" -out "$OUT/ca.crt" 2>/dev/null

# 2) 서버 키 + CSR → CA 서명
"$OPENSSL" req -newkey rsa:2048 -nodes -sha256 \
    -subj "/CN=localhost" \
    -keyout "$OUT/server.key" -out "$TMP/server.csr" 2>/dev/null
"$OPENSSL" x509 -req -in "$TMP/server.csr" -sha256 -days "$DAYS" \
    -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" -CAcreateserial -CAserial "$TMP/ca.srl" \
    -extfile "$TMP/server.ext" -out "$OUT/server.crt" 2>/dev/null

chmod 600 "$OUT/ca.key" "$OUT/server.key"
chmod 644 "$OUT/ca.crt" "$OUT/server.crt"

echo "생성 완료: $OUT"
"$OPENSSL" x509 -in "$OUT/server.crt" -noout -subject -issuer -enddate -ext subjectAltName
