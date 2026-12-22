# security_db 컨테이너 DB 이미지 — 공식 postgres:15.20 + pgvector 0.8.0 소스 빌드
#
# 왜 자체 이미지인가 (1-2): pgvector 공식 이미지에서 vector 0.8.0 이 든 PG15 태그(0.8.0-pg15)는
# PG 15.14 로 멈춰 있어 15.15~15.20 보안 수정이 빠진다. 운영 DB 의 extversion(0.8.0)은 유지해야 하므로
# 최신 PG 마이너 위에 같은 pgvector 버전을 직접 빌드한다.
#
# 업그레이드(PG 마이너): 아래 PG_IMAGE 의 태그와 digest 를 교체 → docker compose build db → 재기동.
#   절차: sql/RUN_ORDER.md 「컨테이너 DB 이미지 빌드·업그레이드」
ARG PG_IMAGE=postgres:15.20-bookworm@sha256:d779f60c7ab018259d986f11f14f5ab741e76f94d2d8781019d1b946bb4bd4f7

# ---- build: pgvector 컴파일 (빌드 도구는 이 단계에만) ----------------------
FROM ${PG_IMAGE} AS build
ARG PGVECTOR_VERSION=0.8.0
RUN set -eux; \
    # 서버 헤더를 이미지에 설치된 PostgreSQL 과 정확히 같은 패키지 버전으로 고정
    PG_PKG_VERSION="$(dpkg-query -W -f='${Version}' postgresql-15)"; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        build-essential git ca-certificates "postgresql-server-dev-15=${PG_PKG_VERSION}"; \
    git clone --branch "v${PGVECTOR_VERSION}" --depth 1 https://github.com/pgvector/pgvector.git /tmp/pgvector; \
    cd /tmp/pgvector; \
    # OPTFLAGS="" : 빌드 장비 CPU 전용 최적화(-march=native)를 빼서 다른 장비에서도 돌게
    make OPTFLAGS=""; \
    make install DESTDIR=/out; \
    test -f /out/usr/lib/postgresql/15/lib/vector.so; \
    grep -q "default_version = '${PGVECTOR_VERSION}'" /out/usr/share/postgresql/15/extension/vector.control

# ---- final: 공식 이미지 + vector 확장 파일만 -------------------------------
FROM ${PG_IMAGE}
ARG PGVECTOR_VERSION=0.8.0
COPY --from=build /out/usr/lib/postgresql/15/lib/ /usr/lib/postgresql/15/lib/
COPY --from=build /out/usr/share/postgresql/15/extension/ /usr/share/postgresql/15/extension/
LABEL org.opencontainers.image.title="security-db/postgres" \
      org.opencontainers.image.description="postgres 15.20 + pgvector ${PGVECTOR_VERSION} (source build)"
