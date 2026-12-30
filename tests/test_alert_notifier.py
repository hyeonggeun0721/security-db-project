"""
alert_notifier.py Discord 채널 (1-3) — 로컬 가짜 HTTP 서버로만 검증한다(실제 Discord 로 보내지 않음).

  - payload: embed 1개, 제목·본문·꼬리말 합 2000자 이내로 자름, 멘션 끔
  - 재시도: 5xx·429 는 재시도(429 는 retry_after), 그 밖의 4xx 는 바로 포기, 네트워크 오류도 재시도
  - 웹훅 URL 은 로그(alerts.log 줄)에 절대 남지 않는다
  - URL 은 환경변수 또는 *_FILE 경로에서 읽는다. 둘 다 없으면 채널을 건너뜀
운영 logs/alerts.log 를 건드리지 않도록 _log 를 가로채고, 재시도 대기는 0 으로 둔다.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import alert_notifier as an  # noqa: E402

SECRET_PATH = "/api/webhooks/123456/pytest-secret-token-should-never-appear-in-logs"


class _Hook:
    """가짜 Discord: 요청 본문을 모으고, 미리 정한 상태코드를 차례로 돌려준다."""

    def __init__(self, statuses):
        self.statuses = list(statuses)
        self.bodies = []
        hook = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                hook.bodies.append(json.loads(self.rfile.read(n)))
                code = hook.statuses.pop(0) if hook.statuses else 204
                body = json.dumps({"retry_after": 0.01}).encode() if code == 429 else b""
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}{SECRET_PATH}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


@pytest.fixture
def logged(monkeypatch):
    lines = []
    monkeypatch.setattr(an, "_log", lines.append)
    monkeypatch.setattr(an, "DISCORD_BACKOFF", 0.0)
    for var in ("DISCORD_WEBHOOK_URL", "DISCORD_WEBHOOK_URL_FILE"):
        monkeypatch.delenv(var, raising=False)
    return lines


def _hook(statuses, monkeypatch):
    h = _Hook(statuses)
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", h.url)
    return h


def test_payload_is_one_embed_within_2000_chars():
    p = an._discord_payload("⚠️ 제목", "가" * 5000, subtitle="backup, extension")
    e = p["embeds"][0]
    assert len(p["embeds"]) == 1 and p["allowed_mentions"] == {"parse": []}
    assert len(e["title"]) + len(e["description"]) + len(e["footer"]["text"]) <= 2000
    assert e["description"].endswith("…")
    assert an._discord_payload("✅ 복구됨", "x")["embeds"][0]["color"] == 0x3BA55D


def test_admin_login_colours():
    """3-4A: 평소 관리자 로그인은 파랑, 제목에 '복구' 가 있어도 복구 코드 로그인은 빨강."""
    c = lambda t, lv: an._discord_payload(t, "x", level=lv)["embeds"][0]["color"]  # noqa: E731
    assert c("관리자 로그인", "info") == 0x3B82F6 and c("관리자 로그인 — 복구 코드", "alert") == 0xD64045 and c("아무 알림", None) == 0xD64045


def test_sends_once_on_success(monkeypatch, logged):
    h = _hook([204], monkeypatch)
    try:
        assert an._discord("t", "m", subtitle="s") is True
        assert len(h.bodies) == 1 and h.bodies[0]["embeds"][0]["description"] == "m"
    finally:
        h.close()


def test_retries_5xx_and_429_then_succeeds(monkeypatch, logged):
    h = _hook([500, 429, 204], monkeypatch)
    try:
        assert an._discord("t", "m") is True
        assert len(h.bodies) == 3
    finally:
        h.close()


def test_gives_up_after_retries(monkeypatch, logged):
    h = _hook([503, 503, 503, 503], monkeypatch)
    try:
        assert an._discord("t", "m") is False
        assert len(h.bodies) == an.DISCORD_RETRIES
    finally:
        h.close()


def test_does_not_retry_client_error(monkeypatch, logged):
    h = _hook([400, 204], monkeypatch)
    try:
        assert an._discord("t", "m") is False
        assert len(h.bodies) == 1
    finally:
        h.close()


def test_network_error_is_retried_and_url_not_logged(monkeypatch, logged):
    # 닫힌 포트 → 연결 거부(RequestException). 예외 문자열엔 URL 이 들어가지만 로그엔 남으면 안 된다
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", f"http://127.0.0.1:9{SECRET_PATH}")
    assert an._discord("t", "m") is False
    assert len(logged) == an.DISCORD_RETRIES
    assert all("pytest-secret-token" not in line and "/api/webhooks" not in line for line in logged)


def test_notify_reads_url_from_file_and_never_logs_it(monkeypatch, logged, tmp_path):
    for ch in ("_macos", "_slack", "_email"):
        monkeypatch.setattr(an, ch, lambda *a, **k: False)
    h = _Hook([204])
    try:
        f = tmp_path / "discord_webhook_url"
        f.write_text(h.url + "\n")
        monkeypatch.setenv("DISCORD_WEBHOOK_URL_FILE", str(f))
        assert an.notify("⚠️ security_db 헬스체크 — FAIL 1건", "[backup] 26h 경과") == ["discord"]
        assert len(h.bodies) == 1
        assert logged and all("pytest-secret-token" not in line for line in logged)
    finally:
        h.close()


def test_channel_skipped_without_url(monkeypatch, logged):
    assert an._discord("t", "m") is False
    monkeypatch.setenv("DISCORD_WEBHOOK_URL_FILE", "/nonexistent/discord_webhook_url")
    assert an._discord("t", "m") is False
    assert logged == []


def test_non_url_value_is_rejected_without_sending_or_logging_it(monkeypatch, logged, tmp_path):
    """파일에 URL 대신 다른 텍스트(예: 실수로 저장한 명령어)가 들어 있으면 보내지 않고, 내용도 로그에 남기지 않는다"""
    f = tmp_path / "discord_webhook_url"
    f.write_text("pbpaste > secrets/discord_webhook_url && chmod 600 secrets/discord_webhook_url")
    monkeypatch.setenv("DISCORD_WEBHOOK_URL_FILE", str(f))
    assert an._discord("t", "m") is False
    assert len(logged) == 1 and "URL 형식이 아님" in logged[0] and "pbpaste" not in logged[0]
