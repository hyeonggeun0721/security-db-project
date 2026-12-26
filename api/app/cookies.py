"""쿠키: __Host- 접두사(Secure·Path=/·Domain 없음 강제), HttpOnly, SameSite=Strict."""
from __future__ import annotations

from fastapi import Request, Response

from . import security

SESSION_MAX_AGE = 8 * 3600        # 서버의 최대 8시간과 같게(실제 만료는 DB 가 판단)


def set_session(response: Response, token: str) -> None:
    response.set_cookie(security.SESSION_COOKIE, token, max_age=SESSION_MAX_AGE, path="/",
                        secure=True, httponly=True, samesite="strict")


def clear_session(response: Response) -> None:
    response.delete_cookie(security.SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")


def ensure_pre_csrf(request: Request, response: Response) -> str:
    """로그인 전 CSRF 값(이중 제출). 이미 있으면 그대로."""
    cur = request.cookies.get(security.PRE_CSRF_COOKIE)
    if security.valid_token(cur):
        return cur
    tok = security.new_token()
    response.set_cookie(security.PRE_CSRF_COOKIE, tok, path="/", secure=True, httponly=True, samesite="strict")
    request.state.pre_csrf = tok
    return tok


def clear_pre_csrf(response: Response) -> None:
    response.delete_cookie(security.PRE_CSRF_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
