# security_db 워커/스케줄러/대시보드 이미지 (1-3, 1-5 대시보드 공용) — python 3.11 + requirements.lock + supercronic
#
# 빌드(저장소 루트가 컨텍스트, .dockerignore 가 secrets/.env/덤프/로그를 막는다):
#   docker compose build scheduler      # dashboard 도 같은 이미지(security-db/worker:<단계>)를 쓴다
# 실행: compose.yaml 의 scheduler — entrypoint 가 secrets 를 /run/app 으로 복사하고 app(비root)으로 supercronic 실행
ARG PY_IMAGE=python:3.11-slim-bookworm@sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254
FROM ${PY_IMAGE}

ARG TARGETARCH
ARG SUPERCRONIC_VERSION=v0.2.52
# GitHub 릴리스 자산 digest 와 직접 받은 파일의 sha256 을 대조해 고정(2026-12-22)
ARG SUPERCRONIC_SHA256_AMD64=e618162b8c48b42027460defcfebf68349011c99c65e263a9965623a035be48f
ARG SUPERCRONIC_SHA256_ARM64=24b5a952bd025cb4d49f900b9c68e3d7c525e155296b08457cb9bc6514be2a1d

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

# supercronic — 아키텍처별 바이너리를 받아 sha256 검증
RUN set -eux; \
    case "${TARGETARCH}" in \
        amd64) SHA="${SUPERCRONIC_SHA256_AMD64}" ;; \
        arm64) SHA="${SUPERCRONIC_SHA256_ARM64}" ;; \
        *) echo "지원하지 않는 아키텍처: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    python -c "import urllib.request,sys; urllib.request.urlretrieve(sys.argv[1], '/usr/local/bin/supercronic')" \
        "https://github.com/aptible/supercronic/releases/download/${SUPERCRONIC_VERSION}/supercronic-linux-${TARGETARCH}"; \
    echo "${SHA}  /usr/local/bin/supercronic" | sha256sum -c -; \
    chmod 755 /usr/local/bin/supercronic

# 파이썬 운영 의존성만 (pytest/playwright 같은 dev 의존성 제외). torch 는 CPU 휠(CI 와 같은 방식)
COPY requirements.txt requirements.lock /tmp/req/
RUN set -eux; \
    TORCH_VER="$(grep -E '^torch==' /tmp/req/requirements.lock | cut -d= -f3)"; \
    pip install "torch==${TORCH_VER}" --index-url https://download.pytorch.org/whl/cpu; \
    pip install -r /tmp/req/requirements.txt -c /tmp/req/requirements.lock; \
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
