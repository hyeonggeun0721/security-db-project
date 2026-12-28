"""사용자 관리 화면(ADMIN, 2-5B) — JSON API(routes_admin)와 같은 DB 함수(fn_admin_*)를 부른다.

- 사용자 만들기·역할 변경·비밀번호 초기화·2단계 초기화는 **같은 폼에서 현재 비밀번호를 다시 입력**해야 한다.
  앱이 비밀번호를 확인하면(틀리면 2-2A 규칙대로 실패 횟수에 합산) DB 가 이 세션에 5분짜리 1회 표시를 남기고,
  관리 함수가 그 표시를 쓰고 지운다(V057) — JSON 으로 바로 불러도 재확인 없이는 DB 가 거부한다.
- 임시 비밀번호는 관리자가 입력한다. 화면에 다시 보여 주지 않고(오류 뒤에도 빈 칸), 주소·로그에 남기지 않는다(POST 본문만).
- 자기 자신·마지막 관리자에게 위험한 동작은 DB 가 거부하고, 화면은 버튼 대신 이유를 글로 보여 준다.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from pydantic import ValidationError

from . import cookies, deps, passwords, routes_admin, services, views
from .deps import ApiError
from .pages import redirect_to, render
from .services import Session

router = APIRouter(include_in_schema=False)

ROLES = ("ADMIN", "ANALYST", "MANAGER", "DEPT_USER")
DONE = {"created": "사용자를 만들었습니다. 임시 비밀번호는 따로 안전하게 전하세요(이 화면에는 다시 나오지 않습니다).",
        "updated": "바꿨습니다.", "deactivated": "비활성화했습니다(그 사용자의 세션은 모두 끊겼습니다).",
        "activated": "다시 활성화했습니다.", "unlocked": "잠금을 풀었습니다.",
        "password_reset": "비밀번호를 초기화했습니다. 다음 로그인 때 바꿔야 합니다(세션은 끊겼습니다).",
        "mfa_reset": "2단계 인증을 초기화했습니다. 다음 로그인 때 다시 등록합니다(세션은 끊겼습니다)."}


def _users(request: Request, s: Session) -> list[dict]:
    return routes_admin.list_users(request, s)["items"]


def _departments(request: Request, s: Session) -> list[str]:
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("SELECT dept_name FROM departments ORDER BY dept_name")
        return [r["dept_name"] for r in cur.fetchall()]


def _reauth(request: Request, s: Session, current_password: str):
    """현재 비밀번호 재확인. 실패면 (메시지, 세션 끝남) 을 돌려준다."""
    if not current_password:
        return "현재 비밀번호를 입력하세요.", False
    r = services.reauth(request.app.state.db, s, current_password, services.client_addr(request))
    if r.ok:
        return None, False
    return r.message, r.session_ended


def _ended(request: Request, msg: str):
    resp = render(request, "login.html", {"error": msg}, status=401, clear_session=True)
    cookies.clear_session(resp)
    return resp


@router.get("/admin/users")
def users_page(request: Request, s: Session = Depends(views.page_admin), done: str | None = None):
    return render(request, "admin_users.html", {"nav": "admin", "users": _users(request, s), "ok": DONE.get(done or "")})


def _staff_choices(request: Request, s: Session) -> list[dict]:
    """아직 계정과 연결되지 않은 직원(V058, ADMIN 세션만). 이미 연결된 직원은 고를 수 없으니 빼고 보여 준다."""
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("SELECT staff_id, staff_name, department, staff_role FROM fn_admin_staff_choices() "
                    "WHERE linked_user_id IS NULL")
        return cur.fetchall()


def _new_ctx(request: Request, s: Session, v: dict) -> dict:
    return {"nav": "admin", "departments": _departments(request, s), "staff": _staff_choices(request, s), "v": v}


@router.get("/admin/users/new")
def new_user_page(request: Request, s: Session = Depends(views.page_admin)):
    return render(request, "admin_new.html", _new_ctx(request, s, {}))


@router.post("/admin/users/new", dependencies=[Depends(deps.csrf_form)])
def new_user_submit(request: Request, s: Session = Depends(views.page_admin),
                    login_name: str = Form("", max_length=64), display_name: str = Form("", max_length=100),
                    role: str = Form("", max_length=20), department: str = Form("", max_length=50),
                    staff_id: str = Form("", max_length=12),
                    temporary_password: str = Form("", max_length=256), temporary_password2: str = Form("", max_length=256),
                    current_password: str = Form("", max_length=256)):
    v = {"login_name": login_name, "display_name": display_name, "role": role, "department": department, "staff_id": staff_id}

    def again(msg: str, status: int = 400):
        return render(request, "admin_new.html", {**_new_ctx(request, s, v), "error": msg}, status=status)
    if temporary_password != temporary_password2:
        return again("임시 비밀번호 두 칸이 다릅니다.")
    sid = staff_id.strip()
    if sid and not (sid.isascii() and sid.isdigit() and 0 < int(sid) <= 2_000_000_000):
        return again("직원 연결은 목록에서 고르세요(직원 번호는 숫자입니다).")     # 2-6A: 조용히 빈 값으로 바꾸지 않는다
    try:
        body = routes_admin.UserCreate(login_name=login_name.strip(), display_name=display_name.strip(), role=role,
                                       department=department or None,
                                       staff_id=int(sid) if sid else None,
                                       temporary_password=temporary_password)
    except ValidationError as e:
        field = str(e.errors()[0]["loc"][0]) if e.errors() else ""
        msg = {"login_name": "아이디는 영문·숫자·._@- 3~64자입니다.", "display_name": "이름은 1~100자입니다.",
               "role": "역할을 고르세요.", "temporary_password": "임시 비밀번호를 입력하세요."}.get(field, "입력값을 확인하세요.")
        return again(msg)
    err = passwords.policy_error(body.temporary_password, body.login_name, body.display_name)
    if err:
        return again("임시 비밀번호: " + err)
    msg, ended = _reauth(request, s, current_password)
    if ended:
        return _ended(request, msg)
    if msg:
        return again(msg)
    try:
        row = routes_admin._call(request, s, "SELECT fn_admin_create_user(%s, %s, %s, %s, %s, %s) AS user_id",
                                 (body.login_name, body.display_name, passwords.hash_password(body.temporary_password),
                                  body.role, body.department, body.staff_id))
    except ApiError as e:
        return again(e.detail["message"], e.status_code)
    return redirect_to(f"/admin/users/{row['user_id']}?done=created")


def _user_view(request: Request, s: Session, user_id: int) -> dict:
    u = next((x for x in _users(request, s) if x["user_id"] == user_id), None)
    if u is None:
        raise ApiError(404, "not_found", "사용자가 없습니다.")
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("SELECT is_self, is_last_admin FROM fn_admin_target_flags(%s)", (user_id,))
        flags = cur.fetchone()
    return {"u": u, "flags": flags, "departments": _departments(request, s)}


@router.get("/admin/users/{user_id}")
def user_page(user_id: int, request: Request, s: Session = Depends(views.page_admin), done: str | None = None):
    return render(request, "admin_user.html", {"nav": "admin", **_user_view(request, s, user_id), "ok": DONE.get(done or "")})


def _again(request, s, user_id, msg, status=400, keep=None):
    return render(request, "admin_user.html", {"nav": "admin", **_user_view(request, s, user_id), "error": msg,
                                               "keep": keep or {}}, status=status)


@router.post("/admin/users/{user_id}/edit", dependencies=[Depends(deps.csrf_form)])
def user_edit(user_id: int, request: Request, s: Session = Depends(views.page_admin),
              display_name: str = Form("", max_length=100), role: str = Form("", max_length=20),
              department: str = Form("", max_length=50), current_password: str = Form("", max_length=256)):
    keep = {"display_name": display_name, "role": role, "department": department}
    view = _user_view(request, s, user_id)
    u = view["u"]
    if role not in ROLES:
        return _again(request, s, user_id, "역할을 고르세요.", keep=keep)
    if not display_name.strip() or len(display_name.strip()) > 100:
        return _again(request, s, user_id, "이름은 1~100자입니다.", keep=keep)
    if role != u["role"]:
        if view["flags"]["is_self"]:
            return _again(request, s, user_id, routes_admin.SELF_MSG, 409, keep=keep)
        msg, ended = _reauth(request, s, current_password)
        if ended:
            return _ended(request, msg)
        if msg:
            return _again(request, s, user_id, "역할을 바꾸려면 " + msg if msg.startswith("현재 비밀번호를 입력") else msg,
                          keep=keep)
    try:
        routes_admin._call(request, s, "SELECT fn_admin_update_user(%s, %s, %s, %s, %s)",
                           (user_id, display_name.strip(), role, department or None, not department))
    except ApiError as e:
        return _again(request, s, user_id, e.detail["message"], e.status_code, keep=keep)
    return redirect_to(f"/admin/users/{user_id}?done=updated")


@router.post("/admin/users/{user_id}/active", dependencies=[Depends(deps.csrf_form)])
def user_active(user_id: int, request: Request, s: Session = Depends(views.page_admin),
                active: str = Form(..., pattern="^(0|1)$"), confirmed: str = Form("", max_length=1)):
    if active == "0" and confirmed != "1":
        return render(request, "admin_confirm.html", {"nav": "admin", **_user_view(request, s, user_id),
                                                      "what": "deactivate"})
    try:
        routes_admin._call(request, s, "SELECT fn_admin_set_active(%s, %s)", (user_id, active == "1"))
    except ApiError as e:
        return _again(request, s, user_id, e.detail["message"], e.status_code)
    return redirect_to(f"/admin/users/{user_id}?done={'activated' if active == '1' else 'deactivated'}")


@router.post("/admin/users/{user_id}/unlock", dependencies=[Depends(deps.csrf_form)])
def user_unlock(user_id: int, request: Request, s: Session = Depends(views.page_admin)):
    try:
        routes_admin._call(request, s, "SELECT fn_admin_unlock(%s)", (user_id,))
    except ApiError as e:
        return _again(request, s, user_id, e.detail["message"], e.status_code)
    return redirect_to(f"/admin/users/{user_id}?done=unlocked")


@router.post("/admin/users/{user_id}/reset-password", dependencies=[Depends(deps.csrf_form)])
def user_reset_password(user_id: int, request: Request, s: Session = Depends(views.page_admin),
                        temporary_password: str = Form("", max_length=256),
                        temporary_password2: str = Form("", max_length=256),
                        current_password: str = Form("", max_length=256)):
    view = _user_view(request, s, user_id)
    u = view["u"]
    if view["flags"]["is_self"]:
        return _again(request, s, user_id, routes_admin.SELF_MSG, 409)
    if not temporary_password:
        return _again(request, s, user_id, "임시 비밀번호를 입력하세요.")
    if temporary_password != temporary_password2:
        return _again(request, s, user_id, "임시 비밀번호 두 칸이 다릅니다.")
    err = passwords.policy_error(temporary_password, u["login_name"], u["display_name"])
    if err:
        return _again(request, s, user_id, "임시 비밀번호: " + err)
    msg, ended = _reauth(request, s, current_password)
    if ended:
        return _ended(request, msg)
    if msg:
        return _again(request, s, user_id, msg)
    try:
        routes_admin._call(request, s, "SELECT fn_admin_reset_password(%s, %s)",
                           (user_id, passwords.hash_password(temporary_password)))
    except ApiError as e:
        return _again(request, s, user_id, e.detail["message"], e.status_code)
    return redirect_to(f"/admin/users/{user_id}?done=password_reset")


@router.post("/admin/users/{user_id}/reset-mfa", dependencies=[Depends(deps.csrf_form)])
def user_reset_mfa(user_id: int, request: Request, s: Session = Depends(views.page_admin),
                   current_password: str = Form("", max_length=256)):
    if _user_view(request, s, user_id)["flags"]["is_self"]:
        return _again(request, s, user_id, routes_admin.SELF_MSG, 409)
    msg, ended = _reauth(request, s, current_password)
    if ended:
        return _ended(request, msg)
    if msg:
        return _again(request, s, user_id, msg)
    try:
        routes_admin._call(request, s, "SELECT fn_admin_reset_mfa(%s)", (user_id,))
    except ApiError as e:
        return _again(request, s, user_id, e.detail["message"], e.status_code)
    return redirect_to(f"/admin/users/{user_id}?done=mfa_reset")
