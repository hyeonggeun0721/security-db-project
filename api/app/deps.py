"""요청 의존성: 세션 확인, 권한 단계, CSRF·Origin 검사."""
from __future__ import annotations

import logging

from fastapi import Form, Header, HTTPException, Request

from . import security
from .config import Settings
from .db import Database
from .services import Session, load_session

_UNSET = object()


def settings(request: Request) -> Settings:
    return request.app.state.settings


def db(request: Request) -> Database:
    return request.app.state.db


def keys(request: Request) -> security.Keys:
    return request.app.state.keys


def current_session(request: Request) -> Session | None:
    """쿠키의 세션(요청마다 한 번만 DB 확인). 살아 있지 않으면 None."""
    cached = getattr(request.state, "session", _UNSET)
    if cached is not _UNSET:
        return cached
    s = load_session(request.app.state.db, request.cookies.get(security.SESSION_COOKIE))
    request.state.session = s
    return s


log = logging.getLogger("api")


class ApiError(HTTPException):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(status_code=status, detail={"error": code, "message": message})


def require_session(request: Request) -> Session:
    """살아 있는 세션(2단계 전·임시 비밀번호 상태 포함). 2단계 등록·확인·로그아웃·비밀번호 변경용."""
    s = current_session(request)
    if s is None:
        raise ApiError(401, "login_required", "로그인이 필요합니다.")
    return s


def require_user(request: Request) -> Session:
    """업무에 쓸 수 있는 세션. 2단계 전이면 403 mfa_required, 임시 비밀번호면 403 password_change_required."""
    s = require_session(request)
    if s.needs_mfa:
        raise ApiError(403, "mfa_required", "2단계 인증을 먼저 마치세요.")
    if s.must_change_password:
        raise ApiError(403, "password_change_required", "비밀번호를 먼저 바꾸세요.")
    return s


def require_admin(request: Request) -> Session:
    s = require_user(request)
    if s.role != "ADMIN":
        raise ApiError(403, "forbidden", "권한이 없습니다.")
    return s


# ---------------------------------------------------------------------------
# CSRF: 세션이 있으면 HMAC(서버 키, 세션 토큰), 없으면(로그인 전) __Host-csrf 쿠키 값(이중 제출).
# 쓰기 요청은 모두 토큰(헤더 X-CSRF-Token 또는 폼 csrf)이 맞아야 하고, Origin 이 있으면 우리 주소여야 한다.
# 쿠키는 SameSite=Strict 라 다른 사이트에서 온 요청에는 애초에 실리지 않는다(2중).
# ---------------------------------------------------------------------------
def expected_csrf(request: Request) -> str | None:
    s = current_session(request)
    if s is not None:
        return request.app.state.keys.csrf_for_session(s.token)
    pre = request.cookies.get(security.PRE_CSRF_COOKIE)
    return pre if security.valid_token(pre) else None


def _reject(request: Request, kind: str, message: str):
    # 어떤 검사에서 거부했는지 종류만 남긴다(토큰·Origin 값·쿠키는 남기지 않음)
    from .main import safe_path
    log.warning("거부 %s %s %s", kind, request.method, safe_path(request.url.path))
    raise ApiError(403, kind, message)


def _check(request: Request, supplied: str | None) -> None:
    # Origin 이 있으면 정확히 같아야 한다("null" 포함 다른 값은 거부). 없으면(옛 브라우저·비브라우저) 토큰만으로 판단.
    origin = request.headers.get("origin")
    if origin is not None and origin != request.app.state.settings.origin:
        _reject(request, "bad_origin", "요청 출처가 올바르지 않습니다.")
    if request.headers.get("sec-fetch-site") == "cross-site":
        _reject(request, "bad_origin", "요청 출처가 올바르지 않습니다.")
    if not security.constant_eq(supplied, expected_csrf(request)):
        _reject(request, "csrf", "요청을 확인할 수 없습니다. 페이지를 새로 고친 뒤 다시 하세요.")


def csrf_header(request: Request, x_csrf_token: str | None = Header(default=None, max_length=128)) -> None:
    _check(request, x_csrf_token)


def csrf_form(request: Request, csrf: str | None = Form(default=None, max_length=128)) -> None:
    _check(request, csrf)
