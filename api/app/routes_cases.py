"""JSON: 이벤트 처리 흐름(2-3, V054) — 배정·스스로 맡기·조치 시작·조치 등록·완료 요청·종료 제안·종료·바로 종료·돌려보내기·다시 열기.

규칙은 전부 DB 함수(fn_case_*)가 확인한다(세션 사용자·역할·담당 여부·상태·버전). 여기서는 입력 모양만 보고 DB 의 결정을
상태 코드로 옮긴다: 볼 수 없음 404 / 권한 403 / 지금 상태에서 안 되는 동작 409 invalid_state / 버전이 달라짐 409 version_conflict /
입력값 400. DB 메시지는 우리가 정한 코드 문자열이라 그대로 내보내지 않고 아래 표의 문구로 바꾼다.
모든 쓰기는 버전 번호(version)를 받는다 — 상세 조회의 case.version 을 그대로 보낸다."""
from __future__ import annotations

import uuid
from typing import Literal

import psycopg
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from . import deps
from .deps import ApiError
from .services import Session

router = APIRouter(prefix="/api/v1/events", tags=["cases"])

CloseReason = Literal["FIXED", "FALSE_POSITIVE", "DUPLICATE", "RISK_ACCEPTED"]
ProposeReason = Literal["FALSE_POSITIVE", "DUPLICATE", "RISK_ACCEPTED"]
NOTE_MAX = 2000

# DB 가 돌려주는 코드 → (HTTP, 오류 코드, 문구)
_MESSAGES: dict[str, tuple[int, str, str]] = {
    "not_found": (404, "not_found", "이벤트가 없습니다."),
    "read_only": (403, "forbidden", "조회만 할 수 있는 역할입니다."),
    "reviewer_only": (403, "forbidden", "관리자·분석가만 할 수 있습니다."),
    "not_assignee": (403, "forbidden", "이 건의 담당자만 할 수 있습니다."),
    "risk_accept_admin_only": (403, "forbidden", "위험 수용 종료는 관리자만 할 수 있습니다."),
    "needs_other_reviewer": (403, "forbidden", "높음·긴급 건은 조치했거나 종료를 제안한 사람이 아닌 다른 관리자·분석가가 종료합니다."),
    "state": (409, "invalid_state", "지금 상태에서는 할 수 없는 동작입니다."),
    "no_response": (409, "invalid_state", "완료를 요청하려면 조치를 1건 이상 등록해야 합니다."),
    "high_needs_review": (409, "invalid_state", "높음·긴급 건은 바로 종료할 수 없습니다. 종료를 제안하고 다른 사람의 확인을 받으세요."),
    "dept_response_needs_review": (409, "invalid_state", "부서 담당자가 조치한 건은 확인 절차를 거쳐 종료합니다."),
    "version_conflict": (409, "version_conflict", "다른 사람이 먼저 바꿨습니다. 새로 불러온 뒤 다시 하세요."),
    "assignee_ineligible": (400, "invalid_input", "그 사람은 이 건을 맡을 수 없습니다(활성 관리자·분석가 또는 그 부서 담당자만)."),
    "already_assigned": (400, "invalid_input", "이미 그 사람에게 배정돼 있습니다."),
    "note_required": (400, "invalid_input", "사유를 적어야 합니다."),
    "note_too_long": (400, "invalid_input", f"사유는 {NOTE_MAX}자까지입니다."),
    "action_required": (400, "invalid_input", "조치 내용을 적어야 합니다."),
    "action_too_long": (400, "invalid_input", f"조치 내용은 {NOTE_MAX}자까지입니다."),
    "request_id_required": (400, "invalid_input", "요청 번호(request_id)가 필요합니다."),
    "request_id_reused": (400, "invalid_input", "다른 사람이 쓴 요청 번호입니다."),
    "reason_invalid": (400, "invalid_input", "종료 사유가 올바르지 않습니다."),
    "duplicate_of_required": (400, "invalid_input", "중복이면 원본 이벤트 번호가 필요합니다."),
    "duplicate_of_unexpected": (400, "invalid_input", "원본 이벤트 번호는 중복일 때만 넣습니다."),
    "duplicate_self": (400, "invalid_input", "자기 자신을 원본으로 할 수 없습니다."),
    "duplicate_not_found": (400, "invalid_input", "원본 이벤트가 없습니다."),
    "duplicate_cycle": (400, "invalid_input", "원본을 따라가면 이 이벤트로 돌아옵니다(순환)."),
    # 취약점 위험 수용(2-4)
    "accept_until_required": (400, "invalid_input", "위험 수용은 끝나는 날짜(accept_until)가 필요합니다."),
    "accept_until_past": (400, "invalid_input", "위험 수용 끝 날짜는 내일 이후여야 합니다."),
    "accept_until_too_far": (400, "invalid_input", "위험 수용은 오늘부터 90일 안의 날짜까지만 정할 수 있습니다."),
    "accept_until_unexpected": (400, "invalid_input", "끝 날짜는 위험 수용으로 종료할 때만 넣습니다."),
}
_BY_STATE = {"42501": (403, "forbidden", "권한이 없습니다."), "55000": (409, "invalid_state", "지금 상태에서는 할 수 없는 동작입니다."),
             "22023": (400, "invalid_input", "입력값이 올바르지 않습니다."), "P0002": (404, "not_found", "이벤트가 없습니다."),
             "EV409": (409, "version_conflict", "다른 사람이 먼저 바꿨습니다. 새로 불러온 뒤 다시 하세요.")}


def _db_error(e: psycopg.Error, not_found: str = "이벤트가 없습니다.") -> ApiError | None:
    st = e.sqlstate or ""
    if st not in _BY_STATE:
        return None
    code = (e.diag.message_primary or "") if e.diag else ""
    status, err, msg = _MESSAGES.get(code, _BY_STATE[st])
    if status != _BY_STATE[st][0]:                 # 코드와 분류가 어긋나면 분류를 믿는다
        status, err, msg = _BY_STATE[st]
    if status == 404:
        msg = not_found
    return ApiError(status, err, msg)


def call(request: Request, s: Session, sql: str, args: tuple, not_found: str = "이벤트가 없습니다."):
    try:
        with request.app.state.db.api_tx(s.token) as cur:
            cur.execute(sql, args)
            return cur.fetchone()
    except psycopg.Error as e:
        mapped = _db_error(e, not_found)
        if mapped is None:
            raise
        raise mapped from None


# ---------------------------------------------------------------------------
# 입력
# ---------------------------------------------------------------------------
class Versioned(BaseModel):
    version: int = Field(ge=1, le=2_000_000_000)


class Assign(Versioned):
    assignee_user_id: int = Field(ge=1)
    note: str | None = Field(default=None, max_length=NOTE_MAX)


class Note(Versioned):
    note: str | None = Field(default=None, max_length=NOTE_MAX)


class RequiredNote(Versioned):
    note: str = Field(min_length=1, max_length=NOTE_MAX)


class Respond(Versioned):
    action_taken: str = Field(min_length=1, max_length=NOTE_MAX)
    request_id: uuid.UUID


class Propose(Versioned):
    reason: ProposeReason
    note: str = Field(min_length=1, max_length=NOTE_MAX)
    duplicate_of: int | None = Field(default=None, ge=1)


class CloseNow(Versioned):
    reason: CloseReason
    note: str = Field(min_length=1, max_length=NOTE_MAX)
    duplicate_of: int | None = Field(default=None, ge=1)


class Reopen(Versioned):
    note: str = Field(min_length=1, max_length=NOTE_MAX)
    assignee_user_id: int | None = Field(default=None, ge=1)


W = [Depends(deps.csrf_header)]


def _r(row):
    return row["r"]


@router.post("/{event_id}/assign", summary="배정·재배정(관리자·분석가)", dependencies=W)
def assign(event_id: int, body: Assign, request: Request, s: Session = Depends(deps.require_user)):
    return _r(call(request, s, "SELECT fn_case_assign(%s, %s, %s, %s) AS r",
                   (event_id, body.assignee_user_id, body.version, body.note)))


@router.post("/{event_id}/claim", summary="스스로 맡기(관리자·분석가, 신규 건)", dependencies=W)
def claim(event_id: int, body: Versioned, request: Request, s: Session = Depends(deps.require_user)):
    return _r(call(request, s, "SELECT fn_case_claim(%s, %s) AS r", (event_id, body.version)))


@router.post("/{event_id}/start", summary="조치 시작(담당자)", dependencies=W)
def start(event_id: int, body: Versioned, request: Request, s: Session = Depends(deps.require_user)):
    return _r(call(request, s, "SELECT fn_case_start(%s, %s) AS r", (event_id, body.version)))


@router.post("/{event_id}/responses", summary="조치 등록(담당자) — 같은 request_id 는 한 번만 등록", dependencies=W)
def respond(event_id: int, body: Respond, request: Request, s: Session = Depends(deps.require_user)):
    return _r(call(request, s, "SELECT fn_case_respond(%s, %s, %s, %s) AS r",
                   (event_id, body.action_taken, body.request_id, body.version)))


@router.post("/{event_id}/request-review", summary="완료 요청(담당자, 조치 1건 이상)", dependencies=W)
def request_review(event_id: int, body: Note, request: Request, s: Session = Depends(deps.require_user)):
    return _r(call(request, s, "SELECT fn_case_request_review(%s, %s, %s) AS r", (event_id, body.version, body.note)))


@router.post("/{event_id}/propose-close", summary="종료 제안(관리자·분석가: 오탐·중복·위험 수용)", dependencies=W)
def propose_close(event_id: int, body: Propose, request: Request, s: Session = Depends(deps.require_user)):
    return _r(call(request, s, "SELECT fn_case_propose_close(%s, %s, %s, %s, %s) AS r",
                   (event_id, body.reason, body.note, body.duplicate_of, body.version)))


@router.post("/{event_id}/close", summary="종료(확인 대기 → 종료, 관리자·분석가)", dependencies=W)
def close(event_id: int, body: Note, request: Request, s: Session = Depends(deps.require_user)):
    return _r(call(request, s, "SELECT fn_case_close(%s, %s, %s) AS r", (event_id, body.version, body.note)))


@router.post("/{event_id}/close-now", summary="바로 종료(낮음·보통만, 관리자·분석가)", dependencies=W)
def close_now(event_id: int, body: CloseNow, request: Request, s: Session = Depends(deps.require_user)):
    return _r(call(request, s, "SELECT fn_case_close_now(%s, %s, %s, %s, %s) AS r",
                   (event_id, body.reason, body.note, body.duplicate_of, body.version)))


@router.post("/{event_id}/send-back", summary="돌려보내기(확인 대기 → 조치 중, 사유 필수)", dependencies=W)
def send_back(event_id: int, body: RequiredNote, request: Request, s: Session = Depends(deps.require_user)):
    return _r(call(request, s, "SELECT fn_case_send_back(%s, %s, %s) AS r", (event_id, body.note, body.version)))


@router.post("/{event_id}/reopen", summary="다시 열기(종료 → 신규·배정됨, 사유 필수)", dependencies=W)
def reopen(event_id: int, body: Reopen, request: Request, s: Session = Depends(deps.require_user)):
    return _r(call(request, s, "SELECT fn_case_reopen(%s, %s, %s, %s) AS r",
                   (event_id, body.note, body.assignee_user_id, body.version)))


@router.get("/{event_id}/assignees", summary="배정할 수 있는 사람(관리자·분석가)")
def assignees(event_id: int, request: Request, s: Session = Depends(deps.require_user)):
    try:
        with request.app.state.db.api_tx(s.token) as cur:
            cur.execute("SELECT user_id, display_name, role FROM fn_case_assignable_users(%s)", (event_id,))
            return {"items": cur.fetchall()}
    except psycopg.Error as e:
        mapped = _db_error(e)
        if mapped is None:
            raise
        raise mapped from None


# ---------------------------------------------------------------------------
# 조회용 도우미 (routes_data 가 씀)
# ---------------------------------------------------------------------------
def event_deadline(cur, c) -> dict | None:
    """이벤트 기한(2-4). 기한이 없는 건([SIM]·V055 이전·흐름 밖)은 None — 목록·상세에서 '기한 없음'으로 구분된다."""
    if not c["has_deadline"]:
        return None
    cur.execute("SELECT now() AS now, fn_deadline_due_soon() AS soon")
    t = cur.fetchone()
    closed = c["state"] == "CLOSED"
    return {"due_at": c["due_at"], "cycle_opened_at": c["cycle_opened_at"], "basis_severity": c["due_severity"],
            "overdue": (not closed) and c["due_at"] <= t["now"],
            "due_soon": (not closed) and t["now"] < c["due_at"] <= t["now"] + t["soon"],
            "met": (c["closed_at"] <= c["due_at"]) if closed and c["closed_at"] else None}


def names(cur, ids) -> dict[int, str]:
    ids = sorted({i for i in ids if i is not None})
    if not ids:
        return {}
    cur.execute("SELECT user_id, display_name FROM fn_case_user_names(%s)", (ids,))
    return {r["user_id"]: r["display_name"] for r in cur.fetchall()}


def person(n: dict[int, str], uid):
    return None if uid is None else {"user_id": uid, "display_name": n.get(uid)}


def case_detail(cur, event_id: int) -> dict:
    cur.execute("SELECT state, assignee_user_id, review_kind, proposed_reason, proposed_by, close_reason, duplicate_of, "
                "closed_by, closed_at, legacy, version, updated_at, has_deadline, cycle_opened_at, due_at, due_severity "
                "FROM event_cases WHERE event_id = %s", (event_id,))
    c = cur.fetchone()
    cur.execute("SELECT history_id, occurred_at, actor_user_id, action, from_state, to_state, from_assignee, to_assignee, "
                "reason_code, note, duplicate_of, response_id, severity, due_at, on_time FROM event_case_history "
                "WHERE event_id = %s ORDER BY history_id", (event_id,))
    hist = cur.fetchall()
    cur.execute("SELECT response_id, staff_id, app_user_id, action_taken, action_date, status FROM responses "
                "WHERE event_id = %s ORDER BY action_date, response_id", (event_id,))
    resp = cur.fetchall()
    cur.execute("SELECT fn_case_actions(%s) AS a", (event_id,))
    actions = cur.fetchone()["a"]
    ids = [c["assignee_user_id"], c["proposed_by"], c["closed_by"]] if c else []
    ids += [h[k] for h in hist for k in ("actor_user_id", "from_assignee", "to_assignee")]
    ids += [r["app_user_id"] for r in resp]
    n = names(cur, ids)
    case = None
    if c:
        case = {**{k: c[k] for k in ("state", "review_kind", "proposed_reason", "close_reason", "duplicate_of",
                                      "closed_at", "legacy", "version", "updated_at")},
                "assignee": person(n, c["assignee_user_id"]), "proposed_by": person(n, c["proposed_by"]),
                "closed_by": person(n, c["closed_by"]), "deadline": event_deadline(cur, c)}
    history = [{**{k: h[k] for k in ("history_id", "occurred_at", "action", "from_state", "to_state", "reason_code",
                                       "note", "duplicate_of", "response_id", "severity", "due_at", "on_time")},
                "actor": person(n, h["actor_user_id"]), "from_assignee": person(n, h["from_assignee"]),
                "to_assignee": person(n, h["to_assignee"])} for h in hist]
    responses = [{**{k: r[k] for k in ("response_id", "staff_id", "action_taken", "action_date", "status")},
                  "app_user": person(n, r["app_user_id"])} for r in resp]
    return {"case": case, "history": history, "responses": responses, "allowed_actions": actions}
