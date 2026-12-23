#!/bin/bash
# =====================================================================
# ci_worker_smoke.sh — 워커 이미지 점검 (1-5, CI 와 로컬 공용). DB·네트워크 없이 이미지 안에서만 확인한다.
#
#   1) supercronic -test 로 crontab 문법 검사: deploy/worker/crontab(이미지 안) + deploy/backup/crontab(읽기 전용 마운트)
#   2) scripts/*.py 전부 바이트코드 컴파일(문법) + 주요 스크립트 import (의존성·모듈 경로 확인)
#      soc_dashboard.py·_shoot_dashboard.py 는 import 하면 바로 실행되므로 컴파일만
#   3) 실행 사용자 app(uid 10001) 존재, 이미지에 비밀값 파일이 없는지(/app/secrets, .env)
#
# 사용:  bash scripts/ci_worker_smoke.sh [이미지]      (기본 compose 의 scheduler 이미지)
# =====================================================================
set -euo pipefail
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${1:-$(cd "$PROJECT_DIR" && docker compose config --format json 2>/dev/null \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["services"]["scheduler"]["image"])')}"
[ -n "$IMAGE" ] || { echo "이미지 이름을 못 찾음" >&2; exit 2; }
echo ">>> 워커 이미지 점검: $IMAGE"

docker run --rm --network none --user app --entrypoint sh \
    -v "$PROJECT_DIR/deploy/backup/crontab:/tmp/backup.crontab:ro" "$IMAGE" -c '
set -eu
echo "--- crontab 문법 (supercronic -test)"
supercronic -test /app/crontab
supercronic -test /tmp/backup.crontab
echo "--- 파이썬 문법 (scripts/*.py 전부)"
python - <<PY
import pathlib, py_compile
files = sorted(pathlib.Path("/app/scripts").glob("*.py"))
for f in files:
    py_compile.compile(str(f), cfile="/tmp/pyc/" + f.name + "c", doraise=True)
print(f"compile OK {len(files)}개")
PY
echo "--- 주요 스크립트 import"
cd /app/scripts && python - <<PY
import importlib
mods = ["alert_notifier", "alert_poller", "healthcheck", "docker_watch", "epss_sync", "nvd_sync", "nvd_watch",
        "generate_synthetic_events", "event_threat_linker", "import_kisa_results", "bootstrap_role_passwords",
        "set_dashboard_password", "migrate"]
for m in mods:
    importlib.import_module(m)
import streamlit, plotly, bcrypt, psycopg2, pandas  # 대시보드 의존성
print(f"import OK {len(mods)}개 + 대시보드 의존성")
PY
echo "--- 실행 사용자 / 비밀값 없음"
test "$(id -u)" = 10001
test ! -e /app/secrets && test ! -e /app/.env && test ! -e /app/deploy/certs
command -v pg_dump >/dev/null && pg_dump --version
echo "OK"
'
