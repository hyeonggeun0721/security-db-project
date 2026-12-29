# security_db 컨테이너 DB 이미지 — 공식 postgres:15.20 + pgvector 0.8.0 소스 빌드
#
# 왜 자체 이미지인가 (1-2): pgvector 공식 이미지에서 vector 0.8.0 이 든 PG15 태그(0.8.0-pg15)는
# PG 15.14 로 멈춰 있어 15.15~15.20 보안 수정이 빠진다. 운영 DB 의 extversion(0.8.0)은 유지해야 하므로
# 최신 PG 마이너 위에 같은 pgvector 버전을 직접 빌드한다.
#
# 1-4: pgBackRest(apt 버전 고정)와 백업 컨테이너용 supercronic 을 추가. db·db-test·backup 이 같은 이미지.
# 3-2C: supercronic 은 고정한 소스를 고쳐진 Go 로 직접 빌드, gosu 는 setpriv 를 부르는 셸 스크립트로 바꿈(Go 바이너리 취약점 제거).
#
# 업그레이드(PG 마이너): 아래 PG_IMAGE 의 태그와 digest 를 교체 → docker compose build db → 재기동.
#   절차: sql/RUN_ORDER.md 「컨테이너 DB 이미지 빌드·업그레이드」
ARG PG_IMAGE=postgres:15.20-bookworm@sha256:d779f60c7ab018259d986f11f14f5ab741e76f94d2d8781019d1b946bb4bd4f7

# ---- supercronic: 고정한 소스 커밋을 고쳐진 Go 로 직접 빌드 (3-2C) ------------------------------
# 공식 v0.2.52 바이너리는 Go 1.27.4 로 만들어져 Go 표준 라이브러리 취약점(높음 5건)이 남는다. 같은 소스(태그 v0.2.52 의 커밋)를
# Go 1.27.5 로 빌드한다. 의존성은 go.sum 해시 + sum.golang.org 로 확인(go mod verify). 빌드 도구는 이 단계에만 있다.
# 이 단계는 deploy/postgres/Dockerfile 과 deploy/worker/Dockerfile 에 글자 그대로 같다(tests/test_image_build.py 가 확인).
# 공식 새 판(고쳐진 Go 로 빌드된 것)이 나오면 되돌린다: sql/RUN_ORDER.md 「이미지 고치기 (3-2C)」.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS supercronic
ARG SUPERCRONIC_VERSION=v0.2.52
ARG SUPERCRONIC_COMMIT=f3c366a413c50a240d91f52df125c3d5d2ad2896
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
RUN set -eux; \
    git init -q /src; cd /src; \
    git fetch -q --depth 1 https://github.com/aptible/supercronic.git "${SUPERCRONIC_COMMIT}"; \
    git checkout -q FETCH_HEAD; \
    test "$(git rev-parse HEAD)" = "${SUPERCRONIC_COMMIT}"; \
    go mod download; \
    go mod verify; \
    go build -trimpath -ldflags "-X 'main.Version=${SUPERCRONIC_VERSION}'" -o /out/supercronic .; \
    go version /out/supercronic | grep -q ': go1\.27\.5$'; \
    printf '* * * * * true\n' > /tmp/ct; /out/supercronic -test /tmp/ct; \
    chmod 755 /out/supercronic
# ------------------------------------------------------------------------------------------------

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
COPY --from=supercronic /out/supercronic /usr/local/bin/supercronic
# gosu(Go) → setpriv 를 부르는 작은 셸 스크립트(3-2C). 먼저 지우는 층(whiteout)을 두고 그 위에 스크립트를 넣는다 —
# 같은 경로에 덮어쓰기만 하면 Trivy 가 아래 층의 Go 바이너리를 계속 본다(셸 스크립트는 Go 분석 대상이 아니라 덮어쓴 것으로 치지 않음).
# 바탕 이미지의 아래 층(tar)에는 원래 gosu 파일이 그대로 남지만, 실행되는 파일 시스템에는 없다
RUN rm /usr/local/bin/gosu
COPY --chmod=755 gosu-setpriv.sh /usr/local/bin/gosu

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
