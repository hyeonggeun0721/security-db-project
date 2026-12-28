"""JSON: 사용자 관리(ADMIN). 사용자 만들기·역할 변경·비밀번호 초기화·2단계 초기화는 직전에 현재 비밀번호 재확인(V057,
POST /api/v1/auth/reauth)이 있어야 DB 가 받아 준다. 관리 함수(V051)가 **DB 에서** 유효한 ADMIN 세션인지 다시 확인한다.
임시 비밀번호는 관리자가 정해 넘긴다(서버가 만들어 화면에 띄우지 않는다). 받은 사용자는 첫 로그인 때 바꿔야 한다."""
from __future__ import annotations

from typing import Literal

import psycopg
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from . import deps, passwords
from .deps import ApiError
from .services import Session

router = APIRouter(prefix="/api/v1/admin", tags=["admin"], dependencies=[Depends(deps.require_admin)])

Role = Literal["ADMIN", "ANALYST", "MANAGER", "DEPT_USER"]

# 우리가 정한 제약 이름 → 사용자에게 보여 줄 말(DB 오류 원문·DETAIL 은 내보내지 않는다)
_CONSTRAINT_MSG = {
    "app_users_login_name_format": "아이디는 영문·숫자·._@- 3~64자입니다.",
    "app_users_dept_user_needs_department": "부서 담당자는 부서가 필요합니다.",
    "app_users_display_name_len": "이름은 1~100자입니다.",
    "app_users_role_check": "역할이 올바르지 않습니다.",
    "app_users_staff_unique": "그 직원 번호는 이미 다른 계정에 연결돼 있습니다.",
    "app_users_password_hash_phc": "비밀번호 해시 형식 오류입니다.",
}


REAUTH_MSG = "현재 비밀번호를 다시 확인한 뒤 하세요(POST /api/v1/auth/reauth, 5분 안 1회)."
SELF_MSG = "자기 계정은 여기서 비활성화·역할 변경·비밀번호·2단계 초기화를 할 수 없습니다. 내 정보에서 바꾸세요."


def _primary(e: psycopg.Error) -> str:
    return (e.diag.message_primary or "") if e.diag else ""


class UserCreate(BaseModel):
    login_name: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._@-]{3,64}$")
    display_name: str = Field(min_length=1, max_length=100)
    role: Role
    department: str | None = Field(default=None, max_length=50)
    staff_id: int | None = Field(default=None, ge=1, le=2_000_000_000)
    temporary_password: str = Field(min_length=1, max_length=256)


class UserUpdate(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=100)
    role: Role | None = None
    department: str | None = Field(default=None, max_length=50)
    clear_department: bool = False


class PasswordReset(BaseModel):
    temporary_password: str = Field(min_length=1, max_length=256)


def _call(request: Request, s: Session, sql: str, args: tuple):
    try:
        with request.app.state.db.api_tx(s.token) as cur:
            cur.execute(sql, args)
            return cur.fetchone() if cur.description else None
    except psycopg.errors.InsufficientPrivilege as e:
        if _primary(e) == "reauth_required":
            raise ApiError(403, "reauth_required", REAUTH_MSG) from None
        raise ApiError(403, "forbidden", "권한이 없습니다.") from None
    except psycopg.errors.NoDataFound:
        raise ApiError(404, "not_found", "사용자가 없습니다.") from None
    except psycopg.errors.UniqueViolation as e:
        msg = _CONSTRAINT_MSG.get(e.diag.constraint_name or "", "이미 있는 아이디입니다.")
        raise ApiError(409, "conflict", msg) from None
    except psycopg.errors.ForeignKeyViolation as e:
        # 2-6A: 외래 키가 둘(부서·직원) — 제약 이름으로 나눠 알려 준다
        if (e.diag.constraint_name or "") == "fk_app_users_staff":
            raise ApiError(400, "invalid_staff", "없는 직원 번호입니다.") from None
        raise ApiError(400, "invalid_department", "없는 부서입니다.") from None
    except psycopg.errors.CheckViolation as e:
        name = e.diag.constraint_name
        if _primary(e) == "self_action":
            raise ApiError(409, "self_action", SELF_MSG) from None
        if name is None:                                   # 관리 함수가 직접 거부(마지막 관리자 보호)
            raise ApiError(409, "last_admin", "마지막 관리자는 강등하거나 비활성화할 수 없습니다.") from None
        raise ApiError(400, "invalid_input", _CONSTRAINT_MSG.get(name, "입력값이 규칙에 맞지 않습니다.")) from None


def _temp_password(pw: str, login: str, display: str) -> str:
    err = passwords.policy_error(pw, login, display)
    if err:
        raise ApiError(400, "password_rejected", err)
    return passwords.hash_password(pw)


@router.get("/users", summary="사용자 목록(잠금·2단계·세션 수 포함)")
def list_users(request: Request, s: Session = Depends(deps.require_admin)):
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("""
            SELECT u.user_id, u.login_name, u.display_name, u.role, u.department, u.staff_id, u.is_active,
                   u.must_change_password, u.created_at, u.updated_at,
                   st.locked_until, st.mfa_enabled, st.recovery_codes_left, st.active_sessions
            FROM app_users u JOIN fn_admin_user_status() st ON st.user_id = u.user_id
            ORDER BY u.user_id""")
        return {"items": cur.fetchall()}


@router.post("/users", summary="사용자 만들기(임시 비밀번호 — 첫 로그인 때 변경)", status_code=201,
             dependencies=[Depends(deps.csrf_header)])
def create_user(body: UserCreate, request: Request, s: Session = Depends(deps.require_admin)):
    phc = _temp_password(body.temporary_password, body.login_name, body.display_name)
    row = _call(request, s, "SELECT fn_admin_create_user(%s, %s, %s, %s, %s, %s) AS user_id",
                (body.login_name, body.display_name.strip(), phc, body.role, body.department, body.staff_id))
    return {"user_id": row["user_id"]}


@router.patch("/users/{user_id}", summary="이름·역할·부서 변경(역할·부서가 바뀌면 그 사용자 세션 폐기)",
              dependencies=[Depends(deps.csrf_header)])
def update_user(user_id: int, body: UserUpdate, request: Request, s: Session = Depends(deps.require_admin)):
    _call(request, s, "SELECT fn_admin_update_user(%s, %s, %s, %s, %s)",
          (user_id, body.display_name, body.role, body.department, body.clear_department))
    return {"ok": True}


@router.post("/users/{user_id}/deactivate", summary="비활성화(세션 폐기)", dependencies=[Depends(deps.csrf_header)])
def deactivate(user_id: int, request: Request, s: Session = Depends(deps.require_admin)):
    _call(request, s, "SELECT fn_admin_set_active(%s, false)", (user_id,))
    return {"ok": True}


@router.post("/users/{user_id}/activate", summary="다시 활성화", dependencies=[Depends(deps.csrf_header)])
def activate(user_id: int, request: Request, s: Session = Depends(deps.require_admin)):
    _call(request, s, "SELECT fn_admin_set_active(%s, true)", (user_id,))
    return {"ok": True}


@router.post("/users/{user_id}/reset-password", summary="비밀번호 초기화(임시 비밀번호, 세션 폐기, 잠금 해제)",
             dependencies=[Depends(deps.csrf_header)])
def reset_password(user_id: int, body: PasswordReset, request: Request, s: Session = Depends(deps.require_admin)):
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("SELECT login_name, display_name FROM app_users WHERE user_id = %s", (user_id,))
        u = cur.fetchone()
    if u is None:
        raise ApiError(404, "not_found", "사용자가 없습니다.")
    phc = _temp_password(body.temporary_password, u["login_name"], u["display_name"])
    _call(request, s, "SELECT fn_admin_reset_password(%s, %s)", (user_id, phc))
    return {"ok": True}


@router.post("/users/{user_id}/reset-mfa", summary="2단계 초기화(세션 폐기, 다음 로그인 때 다시 등록)",
             dependencies=[Depends(deps.csrf_header)])
def reset_mfa(user_id: int, request: Request, s: Session = Depends(deps.require_admin)):
    _call(request, s, "SELECT fn_admin_reset_mfa(%s)", (user_id,))
    return {"ok": True}


@router.post("/users/{user_id}/unlock", summary="잠금 해제", dependencies=[Depends(deps.csrf_header)])
def unlock(user_id: int, request: Request, s: Session = Depends(deps.require_admin)):
    _call(request, s, "SELECT fn_admin_unlock(%s)", (user_id,))
    return {"ok": True}
