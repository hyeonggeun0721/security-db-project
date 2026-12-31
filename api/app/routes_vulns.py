"""JSON: 취약점 처리 흐름(2-4, V055) — 자산 × 취약점 한 건마다 이벤트와 같은 동작 10개 + 처리 기한, 그리고 처리 현황 집계.

규칙은 전부 DB 함수(fn_vcase_*)가 확인한다. 이벤트 흐름과 같은 규칙 함수(fn_flow_rule)를 쓰고, 오류 → HTTP 변환도
routes_cases 의 표를 그대로 쓴다(볼 수 없음 404 / 권한 403 / 상태 409 invalid_state / 버전 409 version_conflict / 입력 400).
취약점 흐름에는 중복 사유가 없고, 위험 수용으로 종료할 때 ADMIN 이 끝 날짜(accept_until: 내일 ~ 90일)를 정한다.
기한은 날짜 단위(KST 그날 끝까지). 집계는 이 사용자가 볼 수 있는 범위(RLS) 안에서만 센다."""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Literal

import psycopg
from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field

from . import deps, routes_data
from .deps import ApiError
from .routes_cases import NOTE_MAX, W, Versioned, _db_error, call, person
from .services import Session

router = APIRouter(prefix="/api/v1", tags=["vulnerability cases"])

MAX_PAGE_SIZE = 100
NOT_FOUND = "취약점이 없습니다."
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
CaseState = Literal["NEW", "ASSIGNED", "IN_PROGRESS", "PENDING_REVIEW", "CLOSED"]
VCloseReason = Literal["FIXED", "FALSE_POSITIVE", "RISK_ACCEPTED"]
VProposeReason = Literal["FALSE_POSITIVE", "RISK_ACCEPTED"]


# ---------------------------------------------------------------------------
# 입력
# ---------------------------------------------------------------------------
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
    reason: VProposeReason
    note: str = Field(min_length=1, max_length=NOTE_MAX)


class Close(Versioned):
    note: str | None = Field(default=None, max_length=NOTE_MAX)
    accept_until: dt.date | None = Field(default=None, description="위험 수용 제안을 종료할 때만 — 끝나는 날(KST, 내일 ~ 90일)")


class CloseNow(Versioned):
    reason: VCloseReason
    note: str = Field(min_length=1, max_length=NOTE_MAX)
    accept_until: dt.date | None = Field(default=None, description="위험 수용일 때만 — 끝나는 날(KST, 내일 ~ 90일)")


class Reopen(Versioned):
    note: str = Field(min_length=1, max_length=NOTE_MAX)
    assignee_user_id: int | None = Field(default=None, ge=1)


def _do(request, s, sql, args):
    return call(request, s, sql, args, not_found=NOT_FOUND)["r"]


P = "/assets/{asset_id}/vulnerabilities/{vuln_id}"


@router.post(P + "/assign", summary="취약점 배정·재배정(관리자·분석가)", dependencies=W)
def assign(asset_id: int, vuln_id: int, body: Assign, request: Request, s: Session = Depends(deps.require_user)):
    return _do(request, s, "SELECT fn_vcase_assign(%s, %s, %s, %s, %s) AS r",
               (asset_id, vuln_id, body.assignee_user_id, body.version, body.note))


@router.post(P + "/claim", summary="취약점 스스로 맡기(관리자·분석가, 신규 건)", dependencies=W)
def claim(asset_id: int, vuln_id: int, body: Versioned, request: Request, s: Session = Depends(deps.require_user)):
    return _do(request, s, "SELECT fn_vcase_claim(%s, %s, %s) AS r", (asset_id, vuln_id, body.version))


@router.post(P + "/start", summary="취약점 조치 시작(담당자)", dependencies=W)
def start(asset_id: int, vuln_id: int, body: Versioned, request: Request, s: Session = Depends(deps.require_user)):
    return _do(request, s, "SELECT fn_vcase_start(%s, %s, %s) AS r", (asset_id, vuln_id, body.version))


@router.post(P + "/responses", summary="취약점 조치 등록(담당자) — 같은 request_id 는 한 번만", dependencies=W)
def respond(asset_id: int, vuln_id: int, body: Respond, request: Request, s: Session = Depends(deps.require_user)):
    return _do(request, s, "SELECT fn_vcase_respond(%s, %s, %s, %s, %s) AS r",
               (asset_id, vuln_id, body.action_taken, body.request_id, body.version))


@router.post(P + "/request-review", summary="취약점 완료 요청(담당자, 조치 1건 이상)", dependencies=W)
def request_review(asset_id: int, vuln_id: int, body: Note, request: Request, s: Session = Depends(deps.require_user)):
    return _do(request, s, "SELECT fn_vcase_request_review(%s, %s, %s, %s) AS r", (asset_id, vuln_id, body.version, body.note))


@router.post(P + "/propose-close", summary="취약점 종료 제안(관리자·분석가: 오탐·위험 수용)", dependencies=W)
def propose_close(asset_id: int, vuln_id: int, body: Propose, request: Request, s: Session = Depends(deps.require_user)):
    return _do(request, s, "SELECT fn_vcase_propose_close(%s, %s, %s, %s, %s) AS r",
               (asset_id, vuln_id, body.reason, body.note, body.version))


@router.post(P + "/close", summary="취약점 종료(확인 대기 → 종료). 위험 수용은 ADMIN 이 끝 날짜와 함께", dependencies=W)
def close(asset_id: int, vuln_id: int, body: Close, request: Request, s: Session = Depends(deps.require_user)):
    return _do(request, s, "SELECT fn_vcase_close(%s, %s, %s, %s, %s) AS r",
               (asset_id, vuln_id, body.version, body.note, body.accept_until))


@router.post(P + "/close-now", summary="취약점 바로 종료(낮음·보통만). 위험 수용은 ADMIN 이 끝 날짜와 함께", dependencies=W)
def close_now(asset_id: int, vuln_id: int, body: CloseNow, request: Request, s: Session = Depends(deps.require_user)):
    return _do(request, s, "SELECT fn_vcase_close_now(%s, %s, %s, %s, %s, %s) AS r",
               (asset_id, vuln_id, body.reason, body.note, body.version, body.accept_until))


@router.post(P + "/send-back", summary="취약점 돌려보내기(확인 대기 → 조치 중, 사유 필수)", dependencies=W)
def send_back(asset_id: int, vuln_id: int, body: RequiredNote, request: Request, s: Session = Depends(deps.require_user)):
    return _do(request, s, "SELECT fn_vcase_send_back(%s, %s, %s, %s) AS r", (asset_id, vuln_id, body.note, body.version))


@router.post(P + "/reopen", summary="취약점 다시 열기(종료 → 신규·배정됨, 사유 필수, 기한 새로)", dependencies=W)
def reopen(asset_id: int, vuln_id: int, body: Reopen, request: Request, s: Session = Depends(deps.require_user)):
    return _do(request, s, "SELECT fn_vcase_reopen(%s, %s, %s, %s, %s) AS r",
               (asset_id, vuln_id, body.note, body.assignee_user_id, body.version))


@router.get(P + "/assignees", summary="취약점 배정 후보(관리자·분석가)")
def assignees(asset_id: int, vuln_id: int, request: Request, s: Session = Depends(deps.require_user)):
    try:
        with request.app.state.db.api_tx(s.token) as cur:
            cur.execute("SELECT user_id, display_name, role FROM fn_vcase_assignable_users(%s, %s)", (asset_id, vuln_id))
            return {"items": cur.fetchall()}
    except psycopg.Error as e:
        mapped = _db_error(e, NOT_FOUND)
        if mapped is None:
            raise
        raise mapped from None


# ---------------------------------------------------------------------------
# 조회
# ---------------------------------------------------------------------------
def _names(cur, ids) -> dict[int, str]:
    ids = sorted({i for i in ids if i is not None})
    if not ids:
        return {}
    cur.execute("SELECT user_id, display_name FROM fn_vcase_user_names(%s)", (ids,))
    return {r["user_id"]: r["display_name"] for r in cur.fetchall()}


_DUE_SQL = ("CASE WHEN c.state <> 'CLOSED' THEN fn_vuln_due_end(c.due_date) <= now() END AS overdue, "
            "CASE WHEN c.state <> 'CLOSED' THEN fn_vuln_due_end(c.due_date) > now() "
            "     AND fn_vuln_due_end(c.due_date) <= now() + fn_deadline_due_soon() END AS due_soon")
_LIST_FROM = ("vuln_cases c JOIN assets a ON a.asset_id = c.asset_id "
              "JOIN fn_api_vulnerabilities() v ON v.vuln_id = c.vuln_id "
              "LEFT JOIN asset_vulnerabilities av ON av.asset_id = c.asset_id AND av.vuln_id = c.vuln_id")
# 3-1: 자산×취약점의 종류 — 실제 점검(scan_runs) 결과면 COLLECTED, 손으로 적은 것이면 EXAMPLE. 거르기도 같은 식으로 한다(3-2)
_VKIND = "CASE WHEN av.scan_run_id IS NULL THEN 'EXAMPLE' ELSE 'COLLECTED' END"
_VKIND_SQL = _VKIND + " AS source_kind"
_AV_JOIN = "LEFT JOIN asset_vulnerabilities av ON av.asset_id = c.asset_id AND av.vuln_id = c.vuln_id"
# 3-2C: 프로그램 이름(언어 패키지가 든 파일 이름, 예: gosu). 경로를 아직 모르는 옛 줄은 '?'. OS 패키지만 있으면 NULL
PROGRAM_SQL = "CASE WHEN f.target_pending THEN '?' ELSE nullif(regexp_replace(f.pkg_target, '^.*/', ''), '') END"
_PROGRAMS = ("(SELECT string_agg(DISTINCT " + PROGRAM_SQL + ", ', ') FROM image_findings f "
             "WHERE f.asset_id = c.asset_id AND f.vuln_id = c.vuln_id) AS programs")
# 화면 개편: 목록에서 무엇의 취약점인지 보이게 패키지 이름도(이미지 점검에서 온 건만, 그 밖은 NULL)
_PACKAGES = ("(SELECT string_agg(DISTINCT f.pkg_name, ', ') FROM image_findings f "
             "WHERE f.asset_id = c.asset_id AND f.vuln_id = c.vuln_id) AS packages")
# 3-2C: 그 자산의 마지막 점검에 나왔는가(seen) · 안 나왔는가(gone) · 점검 결과가 아님(NULL, 예시 등). 같은 도구의 더 나중 점검이 있으면 gone
LAST_SCAN = ("CASE WHEN av.scan_run_id IS NULL THEN NULL "
             "WHEN fn_vcase_missing_since(c.asset_id, av.scan_run_id) IS NULL THEN 'seen' ELSE 'gone' END")
_LIST_SELECT = ("SELECT c.asset_id, a.asset_name, a.department, c.vuln_id, v.cve_id, v.finding_ref, v.source, v.severity, "
                "c.state, c.assignee_user_id, c.due_date, fn_vuln_due_end(c.due_date) AS due_at, c.due_tier, c.due_epss_bump, "
                "c.accepted_until, c.legacy, c.version, c.last_seen_at, c.review_kind, left(v.description, 200) AS summary, " + _PACKAGES + ", " + _PROGRAMS + ", " + LAST_SCAN + " AS last_scan, "
                + _VKIND_SQL + ", " + _DUE_SQL + " FROM " + _LIST_FROM)


def kind_cond(kind: str) -> list[str]:
    """데이터 종류 조건(이벤트의 routes_data.kind_cond 와 같은 규칙, 값은 상수). 취약점에는 합성이 없어 synthetic 은 0건."""
    return [] if kind == "all" else [f"{_VKIND} = '{routes_data.KIND_DB[kind]}'"]


def count_by_kind(cur, cond: str, args) -> dict[str, int]:
    cur.execute(f"SELECT {_VKIND} AS kind, count(*) AS n FROM {_LIST_FROM}{cond} GROUP BY 1", args)
    got = {r["kind"]: r["n"] for r in cur.fetchall()}
    return {k: got.get(v, 0) for k, v in routes_data.KIND_DB.items()}


@router.get("/vulnerability-cases", summary="취약점 처리 건 목록(기한 급한 순)")
def vuln_cases(request: Request, s: Session = Depends(deps.require_user),
               state: Literal["NEW", "ASSIGNED", "IN_PROGRESS", "PENDING_REVIEW", "CLOSED", "OPEN"] | None = Query(
                   None, description="OPEN = 종료 아닌 것 전부"),
               assignee: str | None = Query(None, pattern=r"^(me|none|[1-9][0-9]{0,17})$",
                                            description="me(나) · none(담당자 없음) · 사용자 번호"),
               pending_review: bool = False,
               deadline: Literal["overdue", "due_soon", "urgent"] | None = Query(
                   None, description="overdue(기한 초과) · due_soon(24시간 안) · urgent(초과 또는 24시간 안)"),
               closable: bool = Query(False, description="내가 지금 종료할 수 있는 건만"),
               severity: Severity | None = None,
               source: Literal["NVD", "SCAN", "MANUAL", "TRIVY"] | None = None,
               kind: routes_data.Kind | None = Query(None, description="데이터 종류: real(실제 점검, 기본) · example(예시) · synthetic(없음) · all(전부)"),
               asset_id: int | None = Query(None, ge=1),
               department: str | None = Query(None, max_length=50),
               program: str | None = Query(None, max_length=100, description="이미지 안 프로그램 이름(예: gosu) — 그 프로그램의 패키지가 걸린 건만"),
               q: str | None = Query(None, max_length=100, description="글자 찾기: CVE·점검 번호 · 설명 · 자산 이름 · 패키지 · 프로그램"),
               last_scan: Literal["seen", "gone"] | None = Query(None, description="seen(마지막 점검에 나옴) · gone(안 나옴)"),
               page: int = Query(1, ge=1, le=10_000), page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE)):
    where, args = [], []
    if program:
        where.append(f"EXISTS (SELECT 1 FROM image_findings f WHERE f.asset_id = c.asset_id AND f.vuln_id = c.vuln_id "
                     f"AND {PROGRAM_SQL} = %s)")
        args.append(program)
    q = (q or "").strip()
    if q:
        cols = ["v.cve_id", "v.finding_ref", "v.description", "a.asset_name"]
        where.append("(" + " OR ".join([
            "c.vuln_id::text = %s", *(f"{c} ILIKE %s" for c in cols),
            f"EXISTS (SELECT 1 FROM image_findings f WHERE f.asset_id = c.asset_id AND f.vuln_id = c.vuln_id "
            f"AND (f.pkg_name ILIKE %s OR {PROGRAM_SQL} ILIKE %s))"]) + ")")
        args += [q.lstrip("#"), *[routes_data.like(q)] * (len(cols) + 2)]
    if last_scan is not None:
        where.append(f"({LAST_SCAN}) = %s")
        args.append(last_scan)
    if pending_review:
        if state not in (None, "PENDING_REVIEW"):
            where.append("false")
        state = "PENDING_REVIEW"
    if state == "OPEN":
        where.append("c.state <> 'CLOSED'")
    elif state is not None:
        where.append("c.state = %s")
        args.append(state)
    if assignee == "me":
        where.append("c.assignee_user_id = %s")
        args.append(s.user_id)
    elif assignee == "none":
        where.append("c.assignee_user_id IS NULL")
    elif assignee is not None:
        where.append("c.assignee_user_id = %s")
        args.append(int(assignee))
    if deadline == "overdue":
        where.append("c.state <> 'CLOSED' AND fn_vuln_due_end(c.due_date) <= now()")
    elif deadline == "urgent":
        where.append("c.state <> 'CLOSED' AND fn_vuln_due_end(c.due_date) <= now() + fn_deadline_due_soon()")
    elif deadline == "due_soon":
        where.append("c.state <> 'CLOSED' AND fn_vuln_due_end(c.due_date) > now() "
                     "AND fn_vuln_due_end(c.due_date) <= now() + fn_deadline_due_soon()")
    for col, val in (("v.severity", severity), ("v.source", source), ("c.asset_id", asset_id), ("a.department", department)):
        if val is not None:
            where.append(f"{col} = %s")
            args.append(val)
    if closable:
        where.append("c.state = 'PENDING_REVIEW' AND fn_vcase_can(c.asset_id, c.vuln_id, 'CLOSE')")
    kind = routes_data.resolve_kind(kind, None)
    base = (" WHERE " + " AND ".join(where)) if where else ""
    where = where + kind_cond(kind)
    cond = (" WHERE " + " AND ".join(where)) if where else ""
    limit, offset = page_size, (page - 1) * page_size
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute(f"SELECT count(*) AS n FROM {_LIST_FROM}{cond}", args)
        total = cur.fetchone()["n"]
        cur.execute(f"{_LIST_SELECT}{cond} ORDER BY (c.state = 'CLOSED'), c.due_date NULLS LAST, {routes_data.sev_rank('v.severity')}, c.asset_id, c.vuln_id "
                    "LIMIT %s OFFSET %s", [*args, limit, offset])
        items = cur.fetchall()
        n = _names(cur, [i["assignee_user_id"] for i in items])
        # 같은 조건에서 종류만 다른 건수('예시 N건 숨김' 안내용). 종료 가능 거르기(건마다 규칙 함수)는 세지 않는다
        by_kind = None if closable else count_by_kind(cur, base, args)
    for i in items:
        i["assignee"] = person(n, i.pop("assignee_user_id"))
    return {"page": page, "page_size": page_size, "total": total, "items": items, "kind": kind, "by_kind": by_kind}


@router.get(P, summary="취약점 처리 건 하나 + 상태·담당자·조치·이력·기한·지금 할 수 있는 동작")
def vuln_case(asset_id: int, vuln_id: int, request: Request, s: Session = Depends(deps.require_user)):
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("""
            SELECT av.asset_id, a.asset_name, a.department, av.vuln_id, v.cve_id, v.finding_ref, v.source, v.severity,
                   v.cvss_score, v.description, v.remediation, av.status, av.detected_date, av.observed_detail,
                   av.scan_run_id, """ + _VKIND_SQL + """
            FROM asset_vulnerabilities av JOIN assets a ON a.asset_id = av.asset_id
                 LEFT JOIN fn_api_vulnerabilities() v ON v.vuln_id = av.vuln_id
            WHERE av.asset_id = %s AND av.vuln_id = %s""", (asset_id, vuln_id))
        row = cur.fetchone()
        if row is None:
            raise ApiError(404, "not_found", NOT_FOUND)
        cur.execute("SELECT c.*, " + _DUE_SQL + ", fn_vuln_due_end(c.due_date) AS due_at "
                    "FROM vuln_cases c WHERE c.asset_id = %s AND c.vuln_id = %s", (asset_id, vuln_id))
        c = cur.fetchone()
        cur.execute("SELECT history_id, occurred_at, actor_user_id, action, from_state, to_state, from_assignee, to_assignee, "
                    "reason_code, note, response_id, severity, due_date, on_time, accepted_until FROM vuln_case_history "
                    "WHERE asset_id = %s AND vuln_id = %s ORDER BY history_id", (asset_id, vuln_id))
        hist = cur.fetchall()
        cur.execute("SELECT response_id, app_user_id, action_taken, created_at FROM vuln_case_responses "
                    "WHERE asset_id = %s AND vuln_id = %s ORDER BY created_at, response_id", (asset_id, vuln_id))
        resp = cur.fetchall()
        cur.execute("SELECT fn_vcase_actions(%s, %s) AS a", (asset_id, vuln_id))
        actions = cur.fetchone()["a"]
        cur.execute("SELECT fn_vcase_missing_since(%s, %s) AS m", (asset_id, row["scan_run_id"]))
        missing = cur.fetchone()["m"]
        # 3-2: 이미지 점검이 찾은 것이면 어느 패키지를 어느 버전으로 올리면 되는지
        cur.execute("SELECT f.pkg_type, f.pkg_name, f.pkg_target, f.target_pending, " + PROGRAM_SQL + " AS program, "
                    "f.installed_version, f.fixed_version, f.fix_status, f.severity, f.last_seen_at, "
                    "f.last_scan_run_id = (SELECT i.scan_run_id FROM image_scans i WHERE i.asset_id = f.asset_id "
                    "ORDER BY i.scanned_at DESC LIMIT 1) AS in_last_scan "
                    "FROM image_findings f WHERE f.asset_id = %s AND f.vuln_id = %s ORDER BY f.pkg_type, f.pkg_name, f.pkg_target",
                    (asset_id, vuln_id))
        row["packages"] = cur.fetchall()
        ids = [c["assignee_user_id"], c["proposed_by"], c["closed_by"]]
        ids += [h[k] for h in hist for k in ("actor_user_id", "from_assignee", "to_assignee")]
        ids += [r["app_user_id"] for r in resp]
        n = _names(cur, ids)
    closed = c["state"] == "CLOSED"
    row["scan"] = {"last_scan_run_id": row.pop("scan_run_id"), "last_seen_at": c["last_seen_at"],
                   "not_in_later_scan_since": missing}          # 참고만 — 자동으로 닫지 않는다
    row["case"] = {
        **{k: c[k] for k in ("state", "review_kind", "proposed_reason", "close_reason", "closed_at", "accepted_until",
                             "legacy", "version", "updated_at", "first_seen_on", "cycle_opened_at")},
        "assignee": person(n, c["assignee_user_id"]), "proposed_by": person(n, c["proposed_by"]),
        "closed_by": person(n, c["closed_by"]),
        "deadline": None if c["due_date"] is None else {
            "due_date": c["due_date"], "due_at": c["due_at"], "period_days": c["due_period_days"],
            "basis_severity": c["due_tier"], "epss_bump": c["due_epss_bump"],
            "overdue": c["overdue"], "due_soon": c["due_soon"],
            "met": (dt_kst(c["closed_at"]) <= c["due_date"]) if closed and c["closed_at"] else None},
    }
    row["history"] = [{**{k: h[k] for k in ("history_id", "occurred_at", "action", "from_state", "to_state", "reason_code",
                                             "note", "response_id", "severity", "due_date", "on_time", "accepted_until")},
                       "actor": person(n, h["actor_user_id"]), "from_assignee": person(n, h["from_assignee"]),
                       "to_assignee": person(n, h["to_assignee"])} for h in hist]
    row["responses"] = [{**{k: r[k] for k in ("response_id", "action_taken", "created_at")},
                         "app_user": person(n, r["app_user_id"])} for r in resp]
    row["allowed_actions"] = actions
    return row


def programs(request: Request, s: Session) -> list[str]:
    """거르기용: 볼 수 있는 이미지 발견에 나오는 프로그램 이름들(경로를 아직 모르는 '?' 제외)."""
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("SELECT DISTINCT " + PROGRAM_SQL + " AS p FROM image_findings f WHERE f.pkg_target <> '' ORDER BY 1")
        return [r["p"] for r in cur.fetchall() if r["p"]]


def dt_kst(t: dt.datetime) -> dt.date:
    return t.astimezone(dt.timezone(dt.timedelta(hours=9))).date()


# ---------------------------------------------------------------------------
# 처리 현황 집계 — 볼 수 있는 범위(RLS) 안에서만
# ---------------------------------------------------------------------------
_STATES = ("NEW", "ASSIGNED", "IN_PROGRESS", "PENDING_REVIEW", "CLOSED")


@router.get("/stats/cases", summary="처리 현황: 상태별·부서별 건수, 기한 초과·임박, 기한 준수율(볼 수 있는 범위만)")
def stats(request: Request, s: Session = Depends(deps.require_user),
          kind: routes_data.Kind | None = Query(None, description="데이터 종류(이벤트·취약점 모두): real(기본) · example · synthetic · all"),
          sim: Literal["all", "exclude"] | None = Query(None, description="옛 이름(3-1 전). exclude=real, all=all"),
          days: int | None = Query(None, ge=1, le=3650, description="준수율을 셀 기간(최근 N일 종료분). 없으면 전체")):
    kind = routes_data.resolve_kind(kind, sim)
    ev_sim = "".join(" AND " + c for c in routes_data.kind_cond(kind))
    vu_kind = "".join(" AND " + c for c in kind_cond(kind))
    since = "" if days is None else " AND h.occurred_at >= now() - make_interval(days => %(days)s)"
    q = {"days": days}
    with request.app.state.db.api_tx(s.token) as cur:
        # 이벤트
        cur.execute(f"""
            SELECT a.department, c.state, count(*) AS n,
                   count(*) FILTER (WHERE c.has_deadline AND c.state <> 'CLOSED' AND c.due_at <= now()) AS overdue,
                   count(*) FILTER (WHERE c.has_deadline AND c.state <> 'CLOSED' AND c.due_at > now()
                                    AND c.due_at <= now() + fn_deadline_due_soon()) AS due_soon
            FROM event_cases c JOIN security_events e USING (event_id) JOIN assets a ON a.asset_id = e.asset_id
                 JOIN data_sources ds ON ds.source_code = e.source_code
            WHERE true{ev_sim} GROUP BY 1, 2""", q)
        ev_rows = cur.fetchall()
        cur.execute(f"""
            SELECT count(*) AS closed, count(*) FILTER (WHERE h.on_time) AS on_time
            FROM event_case_history h JOIN security_events e USING (event_id)
                 JOIN data_sources ds ON ds.source_code = e.source_code
            WHERE h.on_time IS NOT NULL{ev_sim}{since}""", q)
        ev_comp = cur.fetchone()
        # 취약점
        cur.execute(f"""
            SELECT a.department, c.state, count(*) AS n,
                   count(*) FILTER (WHERE c.state <> 'CLOSED' AND fn_vuln_due_end(c.due_date) <= now()) AS overdue,
                   count(*) FILTER (WHERE c.state <> 'CLOSED' AND fn_vuln_due_end(c.due_date) > now()
                                    AND fn_vuln_due_end(c.due_date) <= now() + fn_deadline_due_soon()) AS due_soon
            FROM vuln_cases c JOIN assets a ON a.asset_id = c.asset_id {_AV_JOIN}
            WHERE true{vu_kind} GROUP BY 1, 2""")
        vu_rows = cur.fetchall()
        cur.execute(f"""
            SELECT count(*) AS closed, count(*) FILTER (WHERE h.on_time) AS on_time
            FROM vuln_case_history h LEFT JOIN asset_vulnerabilities av ON av.asset_id = h.asset_id AND av.vuln_id = h.vuln_id
            WHERE h.on_time IS NOT NULL{vu_kind}{since}""", q)
        vu_comp = cur.fetchone()
    return {"events": _summary(ev_rows, ev_comp), "vulnerabilities": _summary(vu_rows, vu_comp),
            "compliance_days": days, "kind": kind}


def _summary(rows, comp) -> dict:
    by_state = {st: 0 for st in _STATES}
    depts: dict[str, dict] = {}
    overdue = soon = 0
    for r in rows:
        by_state[r["state"]] += r["n"]
        d = depts.setdefault(r["department"], {"department": r["department"], "total": 0, "open": 0, "overdue": 0, "due_soon": 0})
        d["total"] += r["n"]
        if r["state"] != "CLOSED":
            d["open"] += r["n"]
        d["overdue"] += r["overdue"]
        d["due_soon"] += r["due_soon"]
        overdue += r["overdue"]
        soon += r["due_soon"]
    closed, on_time = comp["closed"], comp["on_time"]
    return {"by_state": by_state, "by_department": sorted(depts.values(), key=lambda x: x["department"]),
            "overdue": overdue, "due_soon": soon,
            "compliance": {"closed_with_deadline": closed, "on_time": on_time,
                           "rate": round(on_time / closed, 4) if closed else None}}
