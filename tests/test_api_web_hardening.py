"""
2-6C 보안 점검에서 찾아 고친 것의 회귀 시험(테스트 클러스터에서만).
  C-1 로그 주입: 주소의 줄바꿈·제어 문자가 API 로그에 그대로 찍혀 가짜 줄을 만들 수 있었다 → \\xNN 으로 바꿔 적는다.
  C-2 글자 속 NUL: 조치 내용·로그인 아이디에 NUL(\\u0000)을 넣으면 500 → 400 입력 오류.
  C-3 느린 연결: 헤더를 끝내지 않은 연결 64개로 모든 요청이 503 → 받기 시한(serve.DeadlineH11Protocol) + 처리 중 요청 수 상한.
  C-4 로그인 대량 시도: 비밀번호 해시 경로가 전체 상한을 다 차지 → 해시 경로만 따로 16개.
  C-6 svc_maintenance 가 보존 기간 0 으로 인증 기록·잡 기록을 지울 수 있었다 → V060 하한.
(파일 이름이 test_api_web_* 인 것은 서비스 role 비밀번호를 바꾸는 뒤쪽 모듈보다 먼저 돌게 하려는 것)
"""
import asyncio
import logging
import socket
import ssl
import threading
import time
import uuid

import psycopg2
import pytest

from conftest import _connect
from test_api import adb, client, csrf, env, login_full, mkuser, post  # noqa: F401
from test_api_cases import new_event


# ---------------------------------------------------------------------------
# C-1 로그 주입
# ---------------------------------------------------------------------------
def test_safe_path_escapes_control_characters():
    from app.main import safe_path
    assert safe_path("/x\n2026-12-28 INFO api POST /admin 201") == "/x\\x0a2026-12-28 INFO api POST /admin 201"
    assert safe_path("/a\r\nb\x00c\x1bd\x7f") == "/a\\x0d\\x0ab\\x00c\\x1bd\\x7f"
    assert safe_path("/정상/경로?x=1") == "/정상/경로?x=1"
    assert len(safe_path("/" + "a" * 500)) == 200


def test_request_log_has_no_forged_line(env, caplog):
    _, c = env
    with caplog.at_level(logging.INFO, logger="api"):
        c.get("/x%0aFORGED-LINE 201")
        c.get("/x%0d%0aFORGED2", headers={"Accept": "text/html"})
    msgs = [r.getMessage() for r in caplog.records]
    assert any("\\x0aFORGED-LINE" in m for m in msgs), msgs
    assert not any("\n" in m or "\r" in m for m in msgs)


# ---------------------------------------------------------------------------
# C-2 NUL·범위 밖 값 → 400 (500 아님)
# ---------------------------------------------------------------------------
def test_nul_in_text_is_400_not_500(env, adb):
    app, _ = env
    an = mkuser(adb, app, "ANALYST")
    c = login_full(app, adb, an)
    eid = new_event(adb)
    v = c.get(f"/api/v1/events/{eid}").json()["case"]["version"]
    assert post(c, f"/api/v1/events/{eid}/claim", {"version": v}).status_code == 200
    v = c.get(f"/api/v1/events/{eid}").json()["case"]["version"]
    assert post(c, f"/api/v1/events/{eid}/start", {"version": v}).status_code == 200
    v = c.get(f"/api/v1/events/{eid}").json()["case"]["version"]
    r = post(c, f"/api/v1/events/{eid}/responses", {"version": v, "action_taken": "a\x00b", "request_id": str(uuid.uuid4())})
    assert r.status_code == 400 and r.json()["error"] == "invalid_input", r.text
    anon = client(app)
    r = post(anon, "/api/v1/auth/login", {"login": "a\x00b", "password": "x" * 12})
    assert r.status_code == 400, r.text
    # 화면 쪽도 HTML 오류 화면(400)
    r = anon.post("/login", data={"login": "a\x00b", "password": "x" * 12, "csrf": csrf(anon)},
                  headers={"Accept": "text/html"})
    assert r.status_code == 400


# ---------------------------------------------------------------------------
# C-3·C-4 처리 중 요청 수 상한(연결이 아니라 요청) + 해시 경로 따로
# ---------------------------------------------------------------------------
def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_inflight_limit_counts_requests_and_hash_paths_separately():
    from app.main import InFlightLimit
    gate = asyncio.Event()

    async def app(scope, receive, send):
        await gate.wait()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def call(mw, method, path):
        out = {}

        async def send(m):
            if m["type"] == "http.response.start":
                out["status"] = m["status"]
        await mw({"type": "http", "method": method, "path": path}, None, send)
        return out["status"]

    async def scenario():
        mw = InFlightLimit(app, limit=4, hash_limit=2)
        hold = [asyncio.create_task(call(mw, "POST", "/api/v1/auth/login")) for _ in range(2)]
        await asyncio.sleep(0)
        third_login = await call(mw, "POST", "/login")             # 해시 경로 2개가 차 있음 → 503 바로
        others = [asyncio.create_task(call(mw, "GET", "/api/v1/me")) for _ in range(2)]
        await asyncio.sleep(0)
        over = await call(mw, "GET", "/todo")                       # 전체 4개 다 참 → 503
        gate.set()
        done = await asyncio.gather(*hold, *others)
        after = await call(mw, "POST", "/login")                    # 다 끝난 뒤에는 다시 받음
        return third_login, over, done, after, mw.n, mw.h

    third_login, over, done, after, n, h = _run(scenario())
    assert third_login == 503 and over == 503
    assert done == [200, 200, 200, 200] and after == 200
    assert n == 0 and h == 0


def test_receive_deadline_closes_slow_connection(monkeypatch, tmp_path):
    """헤더를 끝내지 않은 연결은 시한이 지나면 서버가 닫고, 그동안 다른 요청은 정상."""
    import uvicorn
    from app import serve
    monkeypatch.setattr(serve, "RECEIVE_DEADLINE", 0.5)

    async def app(scope, receive, send):
        if scope["type"] != "http":
            return
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
        await send({"type": "http.response.body", "body": b"ok"})

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, http=serve.DeadlineH11Protocol,
                                           log_level="warning", lifespan="off"))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        slow = [socket.create_connection(("127.0.0.1", port)) for _ in range(20)]
        for x in slow:
            x.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n")           # 헤더를 끝내지 않음
        ok = socket.create_connection(("127.0.0.1", port))
        ok.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        assert ok.recv(100).startswith(b"HTTP/1.1 200")
        ok.close()
        time.sleep(1.2)
        closed = 0
        for x in slow:
            x.settimeout(1)
            try:
                closed += x.recv(1) == b""
            except (ConnectionResetError, OSError):
                closed += 1
            x.close()
        assert closed == 20
        # keep-alive 다음 요청도 시한 안에 와야 한다(응답 뒤 다시 잼)
        k = socket.create_connection(("127.0.0.1", port))
        k.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        buf = b""
        while not buf.endswith(b"ok"):
            buf += k.recv(100)
        assert buf.startswith(b"HTTP/1.1 200")
        k.sendall(b"GET / HTTP/1.1\r\n")
        time.sleep(1.2)
        k.settimeout(1)
        try:
            assert k.recv(1) == b""
        except (ConnectionResetError, OSError):
            pass
        k.close()
    finally:
        server.should_exit = True
        th.join(5)


def test_dockerfile_uses_serve_module():
    from conftest import PROJECT_ROOT
    text = (PROJECT_ROOT / "deploy/api/Dockerfile").read_text()
    assert 'CMD ["python", "-m", "app.serve"]' in text
    assert "--limit-concurrency" not in text.split("CMD", 1)[1]


# ---------------------------------------------------------------------------
# C-6 V060 정리 함수 하한(svc_maintenance 가 새도 기록을 바로 지울 수 없음)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("call", ["fn_purge_auth_events(interval '0')", "fn_purge_auth_events(interval '359 days')",
                                  "fn_purge_auth_events(NULL)", "fn_purge_job_runs(interval '0')",
                                  "fn_purge_job_runs(interval '89 days')"])
def test_purge_functions_refuse_short_retention(adb, call):
    from test_api import API_SCRATCH_DB
    c = _connect(API_SCRATCH_DB)
    try:
        with c.cursor() as cur:
            cur.execute("SELECT count(*) FROM auth_events")
            before = cur.fetchone()[0]
            cur.execute("SET LOCAL ROLE svc_maintenance")
            with pytest.raises(psycopg2.errors.InvalidParameterValue):
                cur.execute(f"SELECT {call}")
        c.rollback()
        with c.cursor() as cur:
            cur.execute("SELECT count(*) FROM auth_events")
            assert cur.fetchone()[0] >= before
    finally:
        c.close()


def test_purge_functions_default_still_runs(adb):
    from test_api import API_SCRATCH_DB
    c = _connect(API_SCRATCH_DB)
    try:
        with c.cursor() as cur:
            cur.execute("SET LOCAL ROLE svc_maintenance")
            cur.execute("SELECT fn_purge_auth_events(), fn_purge_job_runs(), fn_purge_auth_events(interval '2 years')")
            assert all(x >= 0 for x in cur.fetchone())
        c.rollback()
    finally:
        c.close()


# ---------------------------------------------------------------------------
# C-8(ZAP): 처리 중 세션이 끊겨 DB 함수가 P0002 를 내면 500 이 아니라 404
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("path,accept,ctype", [("/vulns/1/1", "text/html", "text/html"),
                                               ("/api/v1/events/1", "application/json", "application/json")])
def test_no_data_found_is_404(env, path, accept, ctype):
    import psycopg
    from starlette.requests import Request
    app, _ = env
    handler = app.exception_handlers[psycopg.Error]
    req = Request({"type": "http", "method": "GET", "path": path, "headers": [(b"accept", accept.encode())],
                   "query_string": b"", "app": app})
    resp = asyncio.new_event_loop().run_until_complete(handler(req, psycopg.errors.NoDataFound("not_found")))
    assert resp.status_code == 404 and resp.headers["content-type"].startswith(ctype)
