"""API 서버 진입점 — `uvicorn --factory app.main:create_app`.

미들웨어(바깥 → 안): Host 허용 목록 → 요청 크기 제한 → 보안 헤더·요청 기록.
- 요청 기록: 메서드·경로(쿼리 제외)·상태·시간만. 쿠키·헤더·본문·토큰은 남기지 않는다.
- 오류: DB 오류는 SQLSTATE 와 종류만 기록하고 응답은 일반 문장. 입력 검증 오류는 입력값을 되돌려 주지 않는다.
"""
from __future__ import annotations

import json
import logging
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path

import psycopg
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import config, passwords, security
from .db import Database

log = logging.getLogger("api")
HERE = Path(__file__).parent

CSP = ("default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
       "frame-ancestors 'none'; base-uri 'none'")
_BASE_HEADERS = [
    (b"content-security-policy", CSP.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"same-origin"),   # no-referrer 면 브라우저가 같은 사이트 폼 POST 에도 Origin: null 을 보낸다(2-2 수정)
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
]
_INTERNAL_BODY = json.dumps({"error": "internal", "message": "처리 중 오류가 났습니다."}, ensure_ascii=False).encode()
MAX_IN_FLIGHT = 64          # 동시에 처리하는 요청 수 상한(연결 수가 아님 — serve.py 참고)
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def safe_path(path: str, limit: int = 200) -> str:
    """로그에 넣을 경로. 줄바꿈 같은 제어 문자는 \\xNN 으로 바꿔 가짜 로그 줄을 만들 수 없게 한다(2-6C)."""
    return _CTRL.sub(lambda m: "\\x%02x" % ord(m.group()), path[:limit])


# HSTS 는 보내지 않는다: 브라우저의 HSTS 는 포트와 무관하게 "localhost" 전체에 걸려 http 대시보드(8501)를 막는다.


class HostCheck:
    """허용한 Host(포트 포함, 정확히 일치)만 받는다. 그 외는 400 — 받은 값은 응답·로그에 넣지 않는다."""

    def __init__(self, app, allowed: tuple[str, ...]):
        self.app, self.allowed = app, {h.lower() for h in allowed}

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            host = dict(scope["headers"]).get(b"host", b"").decode("latin-1").lower()
            if host not in self.allowed:
                log.info("거부 host_not_allowed %s %s", scope["method"], safe_path(scope["path"]))
                await _plain(send, 400, b"Bad Request")
                return
        await self.app(scope, receive, send)


# 비밀번호 해시(argon2id)를 돌리는 경로. 이 경로끼리는 따로 낮은 상한을 둬, 로그인 대량 시도가 전체 상한을 다 차지해
# 다른 사용자의 조회까지 503 이 되지 않게 한다(2-6C).
HASH_PATHS = frozenset({"/login", "/api/v1/auth/login", "/api/v1/auth/reauth", "/password", "/api/v1/me/password"})
MAX_HASH_IN_FLIGHT = 16


class InFlightLimit:
    """처리 중인 요청이 상한을 넘으면 503(2-6C). uvicorn 의 limit_concurrency 는 열린 연결까지 세서, 아무것도 안 보내는
    연결 64개로 모든 요청을 막을 수 있었다. 여기서는 실제로 앱에 들어온 요청만 센다. 해시 경로는 따로 16개까지."""

    def __init__(self, app, limit: int, hash_limit: int = MAX_HASH_IN_FLIGHT):
        self.app, self.limit, self.hash_limit, self.n, self.h = app, limit, hash_limit, 0, 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        hashing = scope["method"] == "POST" and scope["path"] in HASH_PATHS
        if self.n >= self.limit or (hashing and self.h >= self.hash_limit):
            await _plain(send, 503, "잠시 뒤에 다시 하세요.".encode())
            return
        self.n += 1
        self.h += hashing
        try:
            await self.app(scope, receive, send)
        finally:
            self.n -= 1
            self.h -= hashing


class BodyTooLarge(Exception):
    pass


class BodyLimit:
    """요청 본문 상한(Content-Length 와 실제 받은 바이트 모두)."""

    def __init__(self, app, limit: int):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        cl = dict(scope["headers"]).get(b"content-length")
        if cl is not None:
            try:
                too_big = int(cl) > self.limit
            except ValueError:
                too_big = True
            if too_big:
                await _plain(send, 413, b"Payload Too Large")
                return
        seen = 0
        started = False

        async def limited_receive():
            nonlocal seen
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > self.limit:
                    raise BodyTooLarge()
            return msg

        async def tracking_send(msg):
            nonlocal started
            if msg["type"] == "http.response.start":
                started = True
            await send(msg)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except BodyTooLarge:
            if not started:
                await _plain(send, 413, b"Payload Too Large")


class SecurityHeadersAndLog:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        t0 = time.monotonic()
        path = scope["path"]
        status = [0]

        async def wrapped(msg):
            if msg["type"] == "http.response.start":
                status[0] = msg["status"]
                headers = [(k, v) for k, v in msg.get("headers", []) if k.lower() not in (b"server", b"cache-control")]
                headers += _BASE_HEADERS
                headers.append((b"cache-control", b"public, max-age=3600" if path.startswith("/static/") else b"no-store"))
                msg = {**msg, "headers": headers}
            await send(msg)

        try:
            await self.app(scope, receive, wrapped)
        except BodyTooLarge:
            raise
        except Exception as exc:  # noqa: BLE001 — 처리되지 않은 예외: 종류·위치만 남기고 일반 500(원문·traceback 없음)
            log.error("처리 오류 종류=%s 위치=%s 경로=%s", type(exc).__name__, _where(exc), safe_path(path))
            if status[0] == 0:
                status[0] = 500
                body = _INTERNAL_BODY
                await send({"type": "http.response.start", "status": 500,
                            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                                        *_BASE_HEADERS, (b"cache-control", b"no-store")]})
                await send({"type": "http.response.body", "body": body})
        finally:
            if path != "/healthz":
                log.info("%s %s %s %dms", scope["method"], safe_path(path), status[0], (time.monotonic() - t0) * 1000)


def _where(exc: BaseException) -> str:
    tb = exc.__traceback__
    while tb is not None and tb.tb_next is not None:
        tb = tb.tb_next
    return f"{Path(tb.tb_frame.f_code.co_filename).name}:{tb.tb_lineno}" if tb else "?"


async def _plain(send, status: int, body: bytes):
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"text/plain; charset=utf-8"), (b"content-length", str(len(body)).encode()),
                            *_BASE_HEADERS, (b"cache-control", b"no-store")]})
    await send({"type": "http.response.body", "body": body})


def _is_api(request: Request) -> bool:
    return request.url.path.startswith("/api/") or request.url.path in ("/healthz", "/openapi.json")


def _error(request: Request, status: int, code: str, message: str):
    wants_html = not _is_api(request) and "text/html" in request.headers.get("accept", "")
    if not wants_html:
        return JSONResponse({"error": code, "message": message}, status_code=status)
    t = request.app.state.templates
    return t.TemplateResponse(request, "error.html", {"title": f"{status}", "message": message, "session": None,
                                                      "csrf": None}, status_code=status)


def create_app(settings: config.Settings | None = None, database: Database | None = None) -> FastAPI:
    settings = settings or config.Settings.from_env()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    keys = security.Keys(config.load_mfa_keys(settings.mfa_key_file), config.load_raw_key(settings.hmac_key_file))
    passwords.set_concurrency(settings.hash_concurrency)
    db = database or Database(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db.open()
        log.info("API 시작 (DB %s:%s/%s, 허용 Host %s)", settings.db_host, settings.db_port, settings.db_name,
                 ",".join(settings.allowed_hosts))
        try:
            yield
        finally:
            db.close()

    app = FastAPI(title="security_db API", version="2-2", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)   # 문서는 관리자만(/docs, /openapi.json)
    app.state.settings, app.state.db, app.state.keys = settings, db, keys
    app.state.templates = Jinja2Templates(directory=str(HERE / "templates"))
    from . import views
    views.setup(app.state.templates)

    from . import pages, pages_admin, pages_work, routes_admin, routes_auth, routes_cases, routes_data, routes_vulns
    app.include_router(routes_auth.router)
    app.include_router(routes_admin.router)
    app.include_router(routes_data.router)
    app.include_router(routes_cases.router)
    app.include_router(routes_vulns.router)
    app.include_router(pages.router)
    app.include_router(pages_work.router)
    app.include_router(pages_admin.router)
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        try:
            with db.auth_tx() as cur:
                cur.execute("SELECT 1 AS ok")
                cur.fetchone()
        except Exception as e:  # noqa: BLE001 — 종류만 남긴다
            log.warning("healthz DB 실패 %s", type(e).__name__)
            return JSONResponse({"status": "db_unavailable"}, status_code=503)
        return {"status": "ok"}

    @app.exception_handler(StarletteHTTPException)
    async def http_exc(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 303 and exc.headers and "Location" in exc.headers:    # 화면: 로그인·2단계로 보냄
            return RedirectResponse(exc.headers["Location"], status_code=303)
        d = exc.detail if isinstance(exc.detail, dict) else {"error": "http_error", "message": str(exc.detail)}
        if exc.status_code == 404 and d.get("error") == "http_error":
            d = {"error": "not_found", "message": "없는 주소입니다."}
        if exc.status_code == 405:
            d = {"error": "method_not_allowed", "message": "허용하지 않는 방법입니다."}
        return _error(request, exc.status_code, d.get("error", "error"), d.get("message", ""))

    @app.exception_handler(RequestValidationError)
    async def validation_exc(request: Request, exc: RequestValidationError):
        fields = [{"loc": [str(x) for x in e.get("loc", ())][:4], "type": e.get("type", "")} for e in exc.errors()[:20]]
        if _is_api(request):
            return JSONResponse({"error": "invalid_input", "message": "입력값이 올바르지 않습니다.", "fields": fields},
                                status_code=422)
        return _error(request, 422, "invalid_input", "입력값이 올바르지 않습니다.")

    @app.exception_handler(psycopg.Error)
    async def db_exc(request: Request, exc: psycopg.Error):
        log.error("DB 오류 sqlstate=%s 종류=%s 경로=%s", getattr(exc, "sqlstate", None), type(exc).__name__,
                  safe_path(request.url.path))
        if isinstance(exc, (psycopg.OperationalError,)) or type(exc).__name__ == "PoolTimeout":
            return _error(request, 503, "unavailable", "잠시 뒤에 다시 하세요.")
        if isinstance(exc, psycopg.errors.NoDataFound):
            # 2-6C(ZAP): 요청 처리 중에 세션이 끊기거나 대상이 사라지면 DB 함수가 P0002 를 낸다 — 500 이 아니라 404
            return _error(request, 404, "not_found", "없거나 볼 수 없는 항목입니다.")
        if isinstance(exc, psycopg.DataError):
            # 2-6C: 넣은 값 자체가 DB 에 들어갈 수 없는 경우(글자 속 NUL, 범위 밖 숫자 등) — 서버 오류가 아니라 입력 오류
            return _error(request, 400, "invalid_input", "입력값이 올바르지 않습니다.")
        return _error(request, 500, "internal", "처리 중 오류가 났습니다.")

    # 바깥 → 안: 처리 중 요청 상한 → HostCheck → BodyLimit → 헤더·기록 → 앱
    app.add_middleware(SecurityHeadersAndLog)
    app.add_middleware(BodyLimit, limit=settings.max_body_bytes)
    app.add_middleware(HostCheck, allowed=settings.allowed_hosts)
    app.add_middleware(InFlightLimit, limit=MAX_IN_FLIGHT)
    return app
