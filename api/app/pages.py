"""서버 렌더링 화면: 로그인, 2단계 등록(QR)·확인, 비밀번호 변경, 내 정보(세션 목록·끊기), API 문서(관리자).
업무 화면은 pages_work.py, 사용자 관리는 pages_admin.py(2-5).
JavaScript 를 쓰지 않는다(CSP script-src 없음). 폼은 모두 CSRF 토큰을 싣는다."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from . import cookies, deps, security, services
from .services import Session

router = APIRouter(include_in_schema=False)


def _csrf_value(request: Request) -> str:
    s = deps.current_session(request)
    if s is not None:
        return request.app.state.keys.csrf_for_session(s.token)
    cur = request.cookies.get(security.PRE_CSRF_COOKIE)
    if security.valid_token(cur):
        return cur
    if not getattr(request.state, "pre_csrf", None):
        request.state.pre_csrf = security.new_token()
    return request.state.pre_csrf


def render(request: Request, name: str, ctx: dict | None = None, status: int = 200,
           new_session: str | None = None, clear_session: bool = False) -> Response:
    ctx = dict(ctx or {})
    ctx.setdefault("session", None if clear_session else deps.current_session(request))
    ctx["csrf"] = None if new_session else _csrf_value(request)
    if new_session:
        ctx["csrf"] = request.app.state.keys.csrf_for_session(new_session)
    resp = request.app.state.templates.TemplateResponse(request, name, ctx, status_code=status)
    if new_session:
        cookies.set_session(resp, new_session)
        cookies.clear_pre_csrf(resp)
    elif clear_session:
        cookies.clear_session(resp)
    pre = getattr(request.state, "pre_csrf", None)
    if pre and not new_session:
        resp.set_cookie(security.PRE_CSRF_COOKIE, pre, path="/", secure=True, httponly=True, samesite="strict")
    return resp


def _next_url(s: Session | None) -> str:
    if s is None:
        return "/login"
    if s.needs_mfa:
        return "/mfa"
    if s.must_change_password:
        return "/password"
    return "/todo"


def redirect_to(url: str) -> RedirectResponse:
    return _redirect(url)


def _redirect(url: str, token: str | None = None, clear: bool = False) -> RedirectResponse:
    r = RedirectResponse(url, status_code=303)
    if token:
        cookies.set_session(r, token)
        cookies.clear_pre_csrf(r)
    if clear:
        cookies.clear_session(r)
    return r


@router.get("/")
def root(request: Request):
    return _redirect(_next_url(deps.current_session(request)))


# ---------------------------------------------------------------------------
# 로그인 · 로그아웃
# ---------------------------------------------------------------------------
@router.get("/login")
def login_page(request: Request):
    s = deps.current_session(request)
    if s is not None:
        return _redirect(_next_url(s))
    return render(request, "login.html")


@router.post("/login", dependencies=[Depends(deps.csrf_form)])
def login_submit(request: Request, login: str = Form("", max_length=200), password: str = Form("", max_length=256)):
    db = request.app.state.db
    r = services.login(db, request.app.state.keys, login, password, services.client_addr(request),
                       services.user_agent(request))
    if not r.ok:
        return render(request, "login.html", {"error": r.message, "login": login[:64]}, status=401)
    old = deps.current_session(request)
    if old is not None:
        services.logout(db, old.token, services.client_addr(request))
    return _redirect(_next_url(services.load_session(db, r.token)), token=r.token)


@router.post("/logout", dependencies=[Depends(deps.csrf_form)])
def logout_submit(request: Request):
    s = deps.current_session(request)
    if s is not None:
        services.logout(request.app.state.db, s.token, services.client_addr(request))
    return _redirect("/login", clear=True)


# ---------------------------------------------------------------------------
# 2단계
# ---------------------------------------------------------------------------
def _need_session(request: Request) -> Session | None:
    return deps.current_session(request)


@router.get("/mfa")
def mfa_page(request: Request):
    s = _need_session(request)
    if s is None:
        return _redirect("/login")
    if s.mfa_enabled and not s.mfa_verified:
        return render(request, "mfa_verify.html")
    if not s.mfa_enabled:
        if s.must_change_password and not s.mfa_required:
            return _redirect("/password")
        return render(request, "mfa_start.html")
    return _redirect(_next_url(s))


def _enroll_view(request: Request, s: Session, uri_key_svg: tuple[str, str, str], error: str | None = None,
                 status: int = 200) -> Response:
    uri, manual, svg = uri_key_svg
    return render(request, "mfa_enroll.html", {"qr_svg": svg, "manual_key": manual, "error": error}, status=status)


@router.post("/mfa/enroll", dependencies=[Depends(deps.csrf_form)])
def mfa_enroll(request: Request):
    s = _need_session(request)
    if s is None:
        return _redirect("/login")
    if s.mfa_enabled or (s.must_change_password and not s.mfa_required):
        return _redirect(_next_url(s))
    data = services.mfa_begin(request.app.state.db, request.app.state.keys, s,
                              request.app.state.settings.totp_issuer, services.client_addr(request))
    return _enroll_view(request, s, data)


@router.post("/mfa/enroll/confirm", dependencies=[Depends(deps.csrf_form)])
def mfa_enroll_confirm(request: Request, code: str = Form("", max_length=32)):
    s = _need_session(request)
    if s is None:
        return _redirect("/login")
    if s.mfa_enabled:
        return _redirect(_next_url(s))
    r = services.mfa_verify(request.app.state.db, request.app.state.keys, s, code, services.client_addr(request),
                            enrolling=True)
    if r.ok:
        return render(request, "recovery_codes.html", {"codes": r.recovery_codes,
                                                       "next": _next_url(services.load_session(request.app.state.db, r.token))},
                      new_session=r.token)
    if r.session_ended:
        return render(request, "login.html", {"error": r.message}, status=401, clear_session=True)
    # 같은 비밀키로 다시 보여 준다(등록 중인 암호문을 풀어 QR 재생성)
    with request.app.state.db.auth_tx() as cur:
        cur.execute("SELECT secret_ciphertext FROM fn_auth_mfa_state(%s)", (s.token,))
        row = cur.fetchone()
    if row is None:
        return _redirect("/mfa")
    secret = request.app.state.keys.decrypt_totp(s.user_id, row["secret_ciphertext"])
    uri = security.otpauth_uri(request.app.state.settings.totp_issuer, s.login_name, secret)
    return _enroll_view(request, s, (uri, security.b32(secret), security.qr_svg(uri)), error=r.message, status=400)


@router.post("/mfa/verify", dependencies=[Depends(deps.csrf_form)])
def mfa_verify(request: Request, code: str = Form("", max_length=32)):
    s = _need_session(request)
    if s is None:
        return _redirect("/login")
    if not s.mfa_enabled or s.mfa_verified:
        return _redirect(_next_url(s))
    r = services.mfa_verify(request.app.state.db, request.app.state.keys, s, code, services.client_addr(request))
    return _mfa_outcome(request, r)


@router.post("/mfa/recovery", dependencies=[Depends(deps.csrf_form)])
def mfa_recovery(request: Request, code: str = Form("", max_length=32)):
    s = _need_session(request)
    if s is None:
        return _redirect("/login")
    if not s.mfa_enabled or s.mfa_verified:
        return _redirect(_next_url(s))
    r = services.mfa_recovery(request.app.state.db, s, code, services.client_addr(request))
    return _mfa_outcome(request, r)


def _mfa_outcome(request: Request, r: services.MfaResult) -> Response:
    if r.ok:
        return _redirect(_next_url(services.load_session(request.app.state.db, r.token)), token=r.token)
    if r.session_ended:
        return render(request, "login.html", {"error": r.message}, status=401, clear_session=True)
    return render(request, "mfa_verify.html", {"error": r.message}, status=400)


# ---------------------------------------------------------------------------
# 비밀번호 변경
# ---------------------------------------------------------------------------
@router.get("/password")
def password_page(request: Request):
    s = _need_session(request)
    if s is None:
        return _redirect("/login")
    if s.needs_mfa:
        return _redirect("/mfa")
    return render(request, "password.html")


@router.post("/password", dependencies=[Depends(deps.csrf_form)])
def password_submit(request: Request, current_password: str = Form("", max_length=256),
                    new_password: str = Form("", max_length=256), new_password2: str = Form("", max_length=256)):
    s = _need_session(request)
    if s is None:
        return _redirect("/login")
    if s.needs_mfa:
        return _redirect("/mfa")
    if new_password != new_password2:
        return render(request, "password.html", {"error": "새 비밀번호 두 칸이 다릅니다."}, status=400)
    r = services.change_password(request.app.state.db, s, current_password, new_password, services.client_addr(request))
    if r.ok:
        return _redirect("/me?done=password", token=r.token)
    if r.session_ended:
        return render(request, "login.html", {"error": r.message}, status=401, clear_session=True)
    return render(request, "password.html", {"error": r.message}, status=400)


# ---------------------------------------------------------------------------
# 내 정보 · API 문서(관리자)
# ---------------------------------------------------------------------------
def _my_sessions(request: Request, s: Session) -> list[dict]:
    with request.app.state.db.auth_tx() as cur:
        cur.execute("SELECT session_id, created_at, last_used_at, expires_at, user_agent, is_current "
                    "FROM fn_auth_my_sessions(%s)", (s.token,))
        return cur.fetchall()


@router.get("/me")
def me_page(request: Request, done: str | None = None):
    s = _need_session(request)
    if s is None or not s.authenticated:
        return _redirect(_next_url(s))
    return render(request, "me.html", {"nav": "me", "sessions": _my_sessions(request, s),
                                       "ok": {"revoked": "그 세션을 끊었습니다.",
                                              "password": "비밀번호를 바꿨습니다. 다른 세션은 모두 끊겼습니다."}.get(done or "")})


@router.post("/me/sessions/{session_id}/revoke", dependencies=[Depends(deps.csrf_form)])
def me_revoke(session_id: int, request: Request):
    s = _need_session(request)
    if s is None or not s.authenticated:
        return _redirect(_next_url(s))
    with request.app.state.db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_revoke_my_session(%s, %s, %s) AS ok", (s.token, session_id, services.client_addr(request)))
        ok = cur.fetchone()["ok"]
    if ok and session_id == s.session_id:
        return _redirect("/login", clear=True)
    if not ok:
        return render(request, "me.html", {"nav": "me", "sessions": _my_sessions(request, s),
                                           "error": "그런 세션이 없습니다."}, status=404)
    return _redirect("/me?done=revoked")


@router.get("/docs")
def docs_page(request: Request, s: Session = Depends(deps.require_admin)):
    spec = request.app.openapi()
    ops = []
    for path, methods in spec.get("paths", {}).items():
        for method, op in methods.items():
            params = [p.get("name") + ("" if not p.get("required") else "*") for p in op.get("parameters", [])]
            body = op.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema", {})
            ops.append({"method": method.upper(), "path": path, "summary": op.get("summary", ""),
                        "tags": ", ".join(op.get("tags", [])), "params": ", ".join(params),
                        "body": body.get("$ref", "").rsplit("/", 1)[-1]})
    return render(request, "docs.html", {"ops": ops, "schemas": spec.get("components", {}).get("schemas", {})})


@router.get("/openapi.json")
def openapi_json(request: Request, s: Session = Depends(deps.require_admin)):
    return JSONResponse(request.app.openapi())
