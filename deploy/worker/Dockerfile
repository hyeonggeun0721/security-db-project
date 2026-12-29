# security_db 워커/스케줄러/대시보드 이미지 (1-3, 1-5 대시보드 공용) — python 3.11 + requirements.lock + supercronic
#
# 빌드(저장소 루트가 컨텍스트, .dockerignore 가 secrets/.env/덤프/로그를 막는다):
#   docker compose build scheduler      # dashboard 도 같은 이미지(security-db/worker:<단계>)를 쓴다
# 실행: compose.yaml 의 scheduler — entrypoint 가 secrets 를 /run/app 으로 복사하고 app(비root)으로 supercronic 실행
ARG PY_IMAGE=python:3.11-slim-bookworm@sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254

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

FROM ${PY_IMAGE}

ENV TZ=Asia/Seoul \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HF_HOME=/hfcache \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1

# psql/pg_dump(서버 15.20 과 같은 15.20 — bookworm 기본 저장소) + 시간대
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends postgresql-client-15 tzdata ca-certificates; \
    rm -rf /var/lib/apt/lists/*; \
    pg_dump --version | grep -q ' 15\.\(2[0-9]\|[3-9][0-9]\)'

# supercronic — 위 단계에서 직접 빌드한 것(3-2C)
COPY --from=supercronic /out/supercronic /usr/local/bin/supercronic

# 파이썬 운영 의존성만 (pytest/playwright 같은 dev 의존성 제외). torch 는 CPU 휠(CI 와 같은 방식)
COPY requirements.txt requirements.lock /tmp/req/
RUN set -eux; \
    TORCH_VER="$(grep -E '^torch==' /tmp/req/requirements.lock | cut -d= -f3)"; \
    pip install "torch==${TORCH_VER}" --index-url https://download.pytorch.org/whl/cpu; \
    pip install -r /tmp/req/requirements.txt -c /tmp/req/requirements.lock; \
    # 3-2C: setuptools(안에 옛 wheel·jaraco.context 가 들어 있음)·wheel 은 실행에 쓰지 않는다 — API 이미지처럼 지운다.
    # torch 가 setuptools 를 의존성으로 적어 두었지만 C++ 확장 빌드(torch.utils.cpp_extension)에만 쓴다. 잡·대시보드 import 는 ci_worker_smoke.sh 가 확인
    pip uninstall -y setuptools wheel; \
    ! python -c "import setuptools" 2>/dev/null; \
    rm -rf /tmp/req

# 비root 실행 사용자 + 볼륨 마운트 지점(이름 있는 볼륨이 처음 만들어질 때 이 소유권을 물려받는다)
RUN set -eux; \
    groupadd --system --gid 10001 app; \
    useradd --system --uid 10001 --gid app --home-dir /app --shell /usr/sbin/nologin app; \
    mkdir -p /app/logs /backups /hfcache; \
    chown app:app /app/logs /backups /hfcache

WORKDIR /app
COPY --chown=root:root scripts/ /app/scripts/
COPY --chown=root:root deploy/worker/crontab /app/crontab
COPY --chown=root:root deploy/worker/entrypoint.sh /usr/local/bin/entrypoint.sh
# 권한을 호스트 파일 모드와 무관하게 고정(1-5: 로컬에 600 인 파일이 있으면 app 이 못 읽던 문제 — ci_worker_smoke.sh 가 잡음)
RUN chmod -R u=rwX,go=rX /app/scripts /app/crontab && chmod 755 /usr/local/bin/entrypoint.sh /app/scripts/*.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["supercronic", "-passthrough-logs", "/app/crontab"]
