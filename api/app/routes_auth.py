"""JSON: 로그인·2단계·로그아웃·내 정보·비밀번호·내 세션."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field

from . import cookies, deps, security, services
from .deps import ApiError
from .services import Session

router = APIRouter(prefix="/api/v1", tags=["auth"])


class LoginIn(BaseModel):
    login: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=1, max_length=256)


class CodeIn(BaseModel):
    code: str = Field(min_length=1, max_length=32)


class ReauthIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)


class PasswordIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


def _state(request: Request, s: Session) -> dict:
    return {
        "user_id": s.user_id, "login_name": s.login_name, "display_name": s.display_name,
        "role": s.role, "department": s.department,
        "mfa_required": s.mfa_required, "mfa_enabled": s.mfa_enabled, "mfa_verified": s.mfa_verified,
        "must_change_password": s.must_change_password, "authenticated": s.authenticated,
        "expires_at": s.expires_at.isoformat(),
        "csrf_token": request.app.state.keys.csrf_for_session(s.token),
    }


def _after_new_token(request: Request, response: Response, token: str) -> dict:
    cookies.set_session(response, token)
    s = services.load_session(request.app.state.db, token)
    request.state.session = s
    return _state(request, s)


@router.get("/auth/csrf", summary="CSRF 토큰(로그인 전에는 쿠키와 함께 발급)")
def get_csrf(request: Request, response: Response):
    s = deps.current_session(request)
    if s is not None:
        return {"csrf_token": request.app.state.keys.csrf_for_session(s.token)}
    return {"csrf_token": cookies.ensure_pre_csrf(request, response)}


@router.post("/auth/login", summary="로그인(비밀번호)", dependencies=[Depends(deps.csrf_header)])
def login(body: LoginIn, request: Request, response: Response):
    db, keys = request.app.state.db, request.app.state.keys
    r = services.login(db, keys, body.login, body.password, services.client_addr(request), services.user_agent(request))
    if not r.ok:
        raise ApiError(401, "login_failed", r.message)
    old = deps.current_session(request)
    if old is not None:                                   # 같은 브라우저의 이전 세션은 끝낸다
        services.logout(db, old.token, services.client_addr(request))
    cookies.clear_pre_csrf(response)
    return _after_new_token(request, response, r.token)


@router.post("/auth/logout", summary="로그아웃(DB 에서 즉시 폐기)", dependencies=[Depends(deps.csrf_header)])
def logout(request: Request, response: Response, s: Session = Depends(deps.require_session)):
    services.logout(request.app.state.db, s.token, services.client_addr(request))
    cookies.clear_session(response)
    return {"ok": True}


@router.post("/auth/mfa/enroll", summary="2단계 등록 시작(QR·수동 입력 키)", dependencies=[Depends(deps.csrf_header)])
def mfa_enroll(request: Request, s: Session = Depends(deps.require_session)):
    if s.mfa_enabled:
        raise ApiError(409, "mfa_already_enabled", "이미 2단계 인증이 켜져 있습니다.")
    if s.must_change_password and not s.mfa_required:
        raise ApiError(403, "password_change_required", "비밀번호를 먼저 바꾸세요.")
    uri, manual, svg = services.mfa_begin(request.app.state.db, request.app.state.keys, s,
                                          request.app.state.settings.totp_issuer, services.client_addr(request))
    return {"otpauth_uri": uri, "manual_key": manual, "qr_svg": svg}


def _mfa_result(request: Request, response: Response, r: services.MfaResult) -> dict:
    if not r.ok:
        if r.session_ended:
            cookies.clear_session(response)
            raise ApiError(401, "locked", r.message)
        raise ApiError(400, "mfa_failed", r.message)
    out = _after_new_token(request, response, r.token)
    if r.recovery_codes:
        out["recovery_codes"] = r.recovery_codes           # 한 번만 보여 준다(DB 에는 해시만)
    return out


@router.post("/auth/mfa/enroll/confirm", summary="2단계 등록 확인(복구 코드 발급)", dependencies=[Depends(deps.csrf_header)])
def mfa_enroll_confirm(body: CodeIn, request: Request, response: Response, s: Session = Depends(deps.require_session)):
    if s.mfa_enabled:
        raise ApiError(409, "mfa_already_enabled", "이미 2단계 인증이 켜져 있습니다.")
    r = services.mfa_verify(request.app.state.db, request.app.state.keys, s, body.code,
                            services.client_addr(request), enrolling=True)
    return _mfa_result(request, response, r)


@router.post("/auth/mfa/verify", summary="2단계 코드 확인", dependencies=[Depends(deps.csrf_header)])
def mfa_verify(body: CodeIn, request: Request, response: Response, s: Session = Depends(deps.require_session)):
    if not s.mfa_enabled or s.mfa_verified:
        raise ApiError(409, "mfa_not_pending", "2단계 확인이 필요한 상태가 아닙니다.")
    r = services.mfa_verify(request.app.state.db, request.app.state.keys, s, body.code, services.client_addr(request))
    return _mfa_result(request, response, r)


@router.post("/auth/mfa/recovery", summary="복구 코드로 2단계 확인(한 번만)", dependencies=[Depends(deps.csrf_header)])
def mfa_recovery(body: CodeIn, request: Request, response: Response, s: Session = Depends(deps.require_session)):
    if not s.mfa_enabled or s.mfa_verified:
        raise ApiError(409, "mfa_not_pending", "2단계 확인이 필요한 상태가 아닙니다.")
    r = services.mfa_recovery(request.app.state.db, s, body.code, services.client_addr(request))
    return _mfa_result(request, response, r)


@router.get("/me", summary="내 정보")
def me(request: Request, s: Session = Depends(deps.require_session)):
    return _state(request, s)


@router.post("/me/password", summary="비밀번호 변경(다른 세션 모두 끊김)", dependencies=[Depends(deps.csrf_header)])
def change_password(body: PasswordIn, request: Request, response: Response, s: Session = Depends(deps.require_session)):
    if s.needs_mfa:
        raise ApiError(403, "mfa_required", "2단계 인증을 먼저 마치세요.")
    r = services.change_password(request.app.state.db, s, body.current_password, body.new_password,
                                 services.client_addr(request))
    if not r.ok and not r.session_ended:
        raise ApiError(400, "password_rejected", r.message)
    return _mfa_result(request, response, r)


@router.get("/me/sessions", summary="내 세션 목록")
def my_sessions(request: Request, s: Session = Depends(deps.require_user)):
    with request.app.state.db.auth_tx() as cur:
        cur.execute("SELECT session_id, created_at, last_used_at, expires_at, host(client_addr) AS client_addr, "
                    "user_agent, is_current FROM fn_auth_my_sessions(%s)", (s.token,))
        return {"items": cur.fetchall()}


@router.post("/me/sessions/{session_id}/revoke", summary="내 세션 끊기", dependencies=[Depends(deps.csrf_header)])
def revoke_my_session(session_id: int, request: Request, response: Response, s: Session = Depends(deps.require_user)):
    with request.app.state.db.auth_tx() as cur:
        cur.execute("SELECT fn_auth_revoke_my_session(%s, %s, %s) AS ok",
                    (s.token, session_id, services.client_addr(request)))
        ok = cur.fetchone()["ok"]
    if not ok:
        raise ApiError(404, "not_found", "그런 세션이 없습니다.")
    if session_id == s.session_id:
        cookies.clear_session(response)
    return {"ok": True}


@router.post("/auth/reauth", summary="현재 비밀번호 재확인(관리: 사용자 만들기·역할 변경·비밀번호·2단계 초기화 전, 5분 안 1회)",
             dependencies=[Depends(deps.csrf_header)])
def reauth(body: ReauthIn, request: Request, response: Response, s: Session = Depends(deps.require_user)):
    r = services.reauth(request.app.state.db, s, body.password, services.client_addr(request))
    if not r.ok:
        if r.session_ended:
            cookies.clear_session(response)
            raise ApiError(401, "locked", r.message)
        raise ApiError(400, "reauth_failed", r.message)
    return {"ok": True, "valid_seconds": 300, "uses": 1}
