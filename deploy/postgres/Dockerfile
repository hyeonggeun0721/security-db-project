# security_db 컨테이너 DB 이미지 — 공식 postgres:15.20 + pgvector 0.8.0 소스 빌드
#
# 왜 자체 이미지인가 (1-2): pgvector 공식 이미지에서 vector 0.8.0 이 든 PG15 태그(0.8.0-pg15)는
# PG 15.14 로 멈춰 있어 15.15~15.20 보안 수정이 빠진다. 운영 DB 의 extversion(0.8.0)은 유지해야 하므로
# 최신 PG 마이너 위에 같은 pgvector 버전을 직접 빌드한다.
#
# 1-4: pgBackRest(apt 버전 고정)와 백업 컨테이너용 supercronic(sha256 검증)을 추가. db·db-test·backup 이 같은 이미지.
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

# ---- supercronic: 백업 컨테이너 일정용 (worker 와 같은 버전·sha256) ---------------
ARG TARGETARCH
ARG SUPERCRONIC_VERSION=v0.2.52
ARG SUPERCRONIC_SHA256_AMD64=e618162b8c48b42027460defcfebf68349011c99c65e263a9965623a035be48f
ARG SUPERCRONIC_SHA256_ARM64=24b5a952bd025cb4d49f900b9c68e3d7c525e155296b08457cb9bc6514be2a1d
RUN set -eux; \
    apt-get install -y --no-install-recommends curl; \
    case "${TARGETARCH}" in \
        amd64) SHA="${SUPERCRONIC_SHA256_AMD64}" ;; \
        arm64) SHA="${SUPERCRONIC_SHA256_ARM64}" ;; \
        *) echo "지원하지 않는 아키텍처: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /out/supercronic \
        "https://github.com/aptible/supercronic/releases/download/${SUPERCRONIC_VERSION}/supercronic-linux-${TARGETARCH}"; \
    echo "${SHA}  /out/supercronic" | sha256sum -c -; \
    chmod 755 /out/supercronic

# ---- final: 공식 이미지 + vector 확장 파일만 -------------------------------
FROM ${PG_IMAGE}
ARG PGVECTOR_VERSION=0.8.0
COPY --from=build /out/usr/lib/postgresql/15/lib/ /usr/lib/postgresql/15/lib/
COPY --from=build /out/usr/share/postgresql/15/extension/ /usr/share/postgresql/15/extension/
COPY --from=build /out/supercronic /usr/local/bin/supercronic

# pgBackRest — PGDG 저장소(이미지에 이미 등록됨) 버전 고정. 2.60.2 는 restore·expire 관련 버그 수정 릴리스(2026-12-21)
ARG PGBACKREST_VERSION=2.60.2-1.pgdg12+1
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends "pgbackrest=${PGBACKREST_VERSION}"; \
    rm -rf /var/lib/apt/lists/*; \
    pgbackrest version; \
    # 비밀은 이미지에 없다: 설정은 compose 가 읽기 전용으로, 암호화 키는 시작 시 tmpfs 로 넣는다
    install -d -o postgres -g postgres -m 750 /var/lib/pgbackrest /var/spool/pgbackrest /var/log/pgbackrest; \
    rm -f /etc/pgbackrest.conf /etc/pgbackrest/pgbackrest.conf
LABEL org.opencontainers.image.title="security-db/postgres" \
      org.opencontainers.image.description="postgres 15.20 + pgvector ${PGVECTOR_VERSION} (source build) + pgBackRest"
