#!/bin/bash
# =====================================================================
# rebuild_pgvector.sh — Homebrew postgresql@15 업그레이드 후 pgvector 재빌드
#
# 왜 필요한가 (2026-12 장애):
#   pgvector 는 Homebrew 포뮬러가 아니라(현 포뮬러는 pg18/19 전용) 소스 빌드로
#   postgresql@15 keg 안에 설치된다. brew 가 keg 를 새 버전으로 바꾸면 vector.so 와
#   extension/vector* 가 같이 사라지고, vector 를 쓰는 모든 쿼리가
#   'could not access file "$libdir/vector"' 로 실패한다.
#
# 하는 일 (0-1 장애 복구 절차 그대로):
#   1) DB 의 extversion 을 읽어 같은 태그(v<extversion>)를 clone — ALTER EXTENSION UPDATE 는 안 함
#   2) PG_SYSROOT="$(xcrun --show-sdk-path)" 로 make / make install
#      (bottle 의 pg_config 가 이 Mac 에 없는 SDK 경로를 sysroot 로 갖고 있어 stdio.h 를 못 찾음)
#   3) SELECT '[1,2,3]'::vector 로 확인
#   4) 빌드 폴더는 끝날 때(성공/실패 무관) 삭제
#
# 사용:
#   bash scripts/rebuild_pgvector.sh            # 기본 DB: $PGDATABASE 또는 security_db
#   PGDATABASE=other_db bash scripts/rebuild_pgvector.sh
#
# 업그레이드 전체 순서는 sql/RUN_ORDER.md 「PostgreSQL 업그레이드 절차」 참고.
# =====================================================================
set -euo pipefail

DB="${PGDATABASE:-security_db}"
PG_PREFIX="/opt/homebrew/opt/postgresql@15"
PG_CONFIG="$PG_PREFIX/bin/pg_config"
PSQL="$PG_PREFIX/bin/psql"
[ -x "$PG_CONFIG" ] || { echo "pg_config 없음: $PG_CONFIG" >&2; exit 1; }

EXTVERSION="$("$PSQL" -d "$DB" -XAtc "SELECT extversion FROM pg_extension WHERE extname='vector'")"
[ -n "$EXTVERSION" ] || { echo "DB '$DB' 에 vector 확장이 없음 — 재빌드 대상 아님" >&2; exit 1; }

SDK="$(xcrun --show-sdk-path)"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pgvector-${EXTVERSION}.XXXXXX")"
trap 'rm -rf "$BUILD_DIR"' EXIT

echo "== $("$PG_CONFIG" --version) / DB=$DB / extversion=$EXTVERSION"
echo "== pkglibdir=$("$PG_CONFIG" --pkglibdir)"
echo "== sysroot=$SDK"
echo "== build dir=$BUILD_DIR"

git clone --quiet --branch "v$EXTVERSION" --depth 1 https://github.com/pgvector/pgvector.git "$BUILD_DIR/src" 2>/dev/null
echo "== commit $(git -C "$BUILD_DIR/src" rev-parse HEAD)"

make -C "$BUILD_DIR/src" PG_CONFIG="$PG_CONFIG" PG_SYSROOT="$SDK" >/dev/null
make -C "$BUILD_DIR/src" install PG_CONFIG="$PG_CONFIG" PG_SYSROOT="$SDK" >/dev/null
echo "== 설치 완료: $(ls "$("$PG_CONFIG" --pkglibdir)" | grep -i '^vector')"

"$PSQL" -d "$DB" -XAtc "SELECT '[1,2,3]'::vector" >/dev/null
echo "== 확인 OK: SELECT '[1,2,3]'::vector 성공 (extversion $("$PSQL" -d "$DB" -XAtc "SELECT extversion FROM pg_extension WHERE extname='vector'"))"
