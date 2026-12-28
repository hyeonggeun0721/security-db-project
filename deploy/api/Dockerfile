# security_db API 서버 이미지 (2-2B) — 워커 이미지(torch·streamlit)를 쓰지 않는 가벼운 전용 이미지
#
# 빌드(저장소 루트가 컨텍스트 — .dockerignore 허용 목록이 secrets/.env/인증서/덤프를 막는다):
#   docker compose build api
# - 의존성은 api/requirements.lock 으로 버전·해시를 고정하고 pip --require-hashes 로 설치한다(해시가 다르면 빌드 실패).
# - 실행 사용자 app(uid 10001), 루트 FS 읽기 전용·cap_drop ALL·no-new-privileges 는 compose.yaml 에서.
# - 비밀(svc_api·svc_auth 비밀번호, TOTP 암호화 키, HMAC 키, TLS 키)은 이미지에 넣지 않고 compose secrets 로만.
ARG PY_IMAGE=python:3.11-slim-bookworm@sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254
FROM ${PY_IMAGE}

ENV TZ=Asia/Seoul \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY api/requirements.lock /tmp/req/requirements.lock
RUN set -eux; \
    pip install --no-deps --require-hashes -r /tmp/req/requirements.lock; \
    pip check; \
    pip uninstall -y setuptools wheel; \
    rm -rf /tmp/req; \
    groupadd --system --gid 10001 app; \
    useradd --system --uid 10001 --gid app --home-dir /app --shell /usr/sbin/nologin app

WORKDIR /app
COPY --chown=root:root api/app/ /app/app/
RUN chmod -R u=rwX,go=rX /app/app && python -m compileall -q /app/app

USER 10001:10001
EXPOSE 8443
# 헬스체크: 컨테이너 안에서 HTTPS 로(인증서 검증은 개발용 CA 로) — Host 는 허용 목록 값
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-m", "app.healthcheck"]
# 2-6C: uvicorn 명령줄 대신 app/serve.py — 요청 받기 시한 10초(느린 연결), 동시 처리 상한은 연결이 아니라 요청 수(main.InFlightLimit)
CMD ["python", "-m", "app.serve"]
