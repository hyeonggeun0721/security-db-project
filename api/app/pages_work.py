"""업무 화면(2-5B): 할 일 · 이벤트 · 취약점 · 현황. JavaScript 없음(CSP 그대로), 폼은 모두 CSRF 토큰.

- 읽기는 JSON API 와 같은 함수(routes_data·routes_vulns)를 그대로 부르고, 쓰기는 같은 DB 함수(fn_case_* / fn_vcase_*)를 부른다.
  어떤 행이 보이는지·누가 무엇을 할 수 있는지는 DB(RLS·규칙 함수)가 정한다. 화면은 allowed_actions 에 있는 버튼만 그린다.
- 쓰기 뒤에는 303 으로 상세 화면에 돌아간다(새로 고침해도 다시 보내지 않음). 조치 등록은 화면을 그릴 때 만든 요청 번호를
  함께 보내 같은 번호는 한 번만 등록된다(두 번 누르기·뒤로 가기 뒤 다시 보내기).
- 되돌릴 수 없는 동작(종료·바로 종료)은 확인 화면을 한 번 거친다. 버전이 달라졌으면 새로 불러온 상태와 함께 입력한 글을 그대로 돌려준다.
"""
from __future__ import annotations

import datetime as dt
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from fastapi import APIRouter, Depends, Form, Query, Request

from . import deps, routes_cases, routes_data, routes_vulns, views
from .deps import ApiError
from .pages import render, redirect_to
from .services import Session

router = APIRouter(include_in_schema=False)

# 거르기 폼은 '전부'를 빈 값으로 보낸다
Severity = Literal["", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
CaseStateQ = Literal["", "NEW", "ASSIGNED", "IN_PROGRESS", "PENDING_REVIEW", "CLOSED", "OPEN"]
KindQ = Literal["", "real", "example", "synthetic", "all"]
# 옛 sim= 주소(3-1 전)도 오류 없이 받는다 — 모르는 값은 기본(실제만). 길이만 제한
OldSim = Query(None, max_length=10)
PAGE_SIZE = 50
TODO_LIMIT = 15
KIND_LABEL = {"real": "실제만", "example": "예시", "synthetic": "합성", "all": "전부"}

# 이유를 글로 보여 줄 만한 것만(단순 상태 불일치는 DB 함수가 이미 뺌)
_BLOCK_SHOWN = ("read_only", "needs_other_reviewer", "risk_accept_admin_only", "high_needs_review",
                "dept_response_needs_review", "no_response", "not_assignee")


# '담당자만'은 지금 상태에서 그 동작이 실제로 다음 단계일 때만 알린다(확인 대기 건에 '조치 등록은 담당자만' 같은 잡음 없이)
_NEXT_STEP = {"START": ("ASSIGNED",), "RESPOND": ("IN_PROGRESS",), "REQUEST_REVIEW": ("IN_PROGRESS",)}


def _blocked_reasons(rows, state: str | None = None) -> list[str]:
    out, seen = [], set()
    for r in rows:
        if r["code"] not in _BLOCK_SHOWN or r["code"] in seen:
            continue
        if r["code"] == "not_assignee" and state not in _NEXT_STEP.get(r["action"], ()):
            continue
        seen.add(r["code"])
        msg = routes_cases._MESSAGES.get(r["code"], (0, "", ""))[2]
        out.append(f"{views.ACTION.get(r['action'], r['action'])}: {msg}" if r["code"] not in ("read_only", "not_assignee")
                   else msg)
    return out


# ---------------------------------------------------------------------------
# 할 일
# ---------------------------------------------------------------------------
_EV_FROM = routes_data._EVENT_FROM
_EV_SEL = routes_data._EVENT_SELECT
_VU_FROM = routes_vulns._LIST_FROM
_VU_SEL = routes_vulns._LIST_SELECT
_EV_DUE = ("c.has_deadline AND c.state <> 'CLOSED' AND c.due_at <= now() + fn_deadline_due_soon()")
_VU_DUE = ("c.state <> 'CLOSED' AND fn_vuln_due_end(c.due_date) <= now() + fn_deadline_due_soon()")


def _filtered_section(cur, select, frm, where: list[str], args: list, order: str, limit: int = TODO_LIMIT) -> dict:
    """건마다 규칙 함수를 부르는 조건(종료할 수 있는가)은 한 번만 돌리고 개수·앞부분을 같은 결과에서 얻는다."""
    cur.execute(f"{select} WHERE {' AND '.join(where)} ORDER BY {order}", args)
    rows = cur.fetchall()
    return {"total": len(rows), "items": rows[:limit]}


def _section(cur, select, frm, where: list[str], args: list, order: str, limit: int = TODO_LIMIT) -> dict:
    cond = " WHERE " + " AND ".join(where)
    cur.execute(f"SELECT count(*) AS n FROM {frm}{cond}", args)
    n = cur.fetchone()["n"]
    items = []
    if n:
        cur.execute(f"{select}{cond} ORDER BY {order} LIMIT %s", [*args, limit])
        items = cur.fetchall()
    return {"total": n, "items": items}


@router.get("/todo")
def todo(request: Request, s: Session = Depends(views.page_user), kind: KindQ = "", sim: str | None = OldSim):
    t0 = time.monotonic()
    reviewer = s.role in ("ADMIN", "ANALYST")
    kind = routes_data.resolve_kind(kind or None, sim)
    # 3-1(2-6A 규칙 유지): 데이터 종류로 거르는 것은 많이 쌓이는 것(담당자 없음·확인 대기 숫자·기한·열린 건수)만.
    #       나에게 배정된 건과 내가 종료할 확인 대기는 종류와 관계없이 항상 보이고 숫자에 들어간다(목록에 '예시'·'합성' 표시).
    #       취약점도 3-2 부터 같은 규칙(실제 = 이미지·취약점 점검 결과, 예시 = 손으로 적은 것).
    ev_sim = routes_data.kind_cond(kind)
    vu_kind = routes_vulns.kind_cond(kind)
    ev_order = f"c.due_at NULLS LAST, {routes_data.sev_rank('e.severity')}, e.event_id"
    vu_order = f"c.due_date NULLS LAST, {routes_data.sev_rank('v.severity')}, c.asset_id, c.vuln_id"
    sec: dict[str, dict] = {}
    with request.app.state.db.api_tx(s.token) as cur:
        if s.role != "MANAGER":
            sec["ev_mine"] = _section(cur, _EV_SEL, _EV_FROM, ["c.assignee_user_id = %s", "c.state <> 'CLOSED'"],
                                      [s.user_id], ev_order)
            sec["vu_mine"] = _section(cur, _VU_SEL, _VU_FROM, ["c.assignee_user_id = %s", "c.state <> 'CLOSED'"],
                                      [s.user_id], vu_order)
        if reviewer:
            sec["ev_review"] = _filtered_section(cur, _EV_SEL, _EV_FROM, ["c.state = 'PENDING_REVIEW'",
                                                 "fn_case_can(c.event_id, 'CLOSE')"], [], ev_order)
            sec["vu_review"] = _filtered_section(cur, _VU_SEL, _VU_FROM, ["c.state = 'PENDING_REVIEW'",
                                                 "fn_vcase_can(c.asset_id, c.vuln_id, 'CLOSE')"], [], vu_order)
            sec["ev_unassigned"] = _section(cur, _EV_SEL, _EV_FROM, ["c.state = 'NEW'", "c.assignee_user_id IS NULL",
                                            *ev_sim], [], ev_order)
            sec["vu_unassigned"] = _section(cur, _VU_SEL, _VU_FROM, ["c.state = 'NEW'", "c.assignee_user_id IS NULL",
                                            *vu_kind], [], vu_order)
        else:
            # 매니저·부서 담당자: 확인 대기는 숫자만(종료는 관리자·분석가가 함)
            sec["ev_review"] = _section(cur, _EV_SEL, _EV_FROM, ["c.state = 'PENDING_REVIEW'", *ev_sim], [], ev_order,
                                        limit=TODO_LIMIT if s.role == "MANAGER" else 0)
            sec["vu_review"] = _section(cur, _VU_SEL, _VU_FROM, ["c.state = 'PENDING_REVIEW'", *vu_kind], [], vu_order,
                                        limit=TODO_LIMIT if s.role == "MANAGER" else 0)
        sec["ev_due"] = _section(cur, _EV_SEL, _EV_FROM, [_EV_DUE, *ev_sim], [], ev_order)
        sec["vu_due"] = _section(cur, _VU_SEL, _VU_FROM, [_VU_DUE, *vu_kind], [], vu_order)
        cur.execute(f"SELECT ds.kind, count(*) AS n FROM {_EV_FROM} WHERE c.state <> 'CLOSED' GROUP BY 1")
        got = {r["kind"]: r["n"] for r in cur.fetchall()}
        by_kind = {k: got.get(v, 0) for k, v in routes_data.KIND_DB.items()}
        vu_by_kind = routes_vulns.count_by_kind(cur, " WHERE c.state <> 'CLOSED'", None)
        n_ev = routes_cases.names(cur, [i["assignee_user_id"] for k, v in sec.items() if k.startswith("ev") for i in v["items"]])
        n_vu = routes_vulns._names(cur, [i["assignee_user_id"] for k, v in sec.items() if k.startswith("vu") for i in v["items"]])
        _quick_actions(cur, sec)
    for k, v in sec.items():
        names = n_ev if k.startswith("ev") else n_vu
        for i in v["items"]:
            i["assignee_name"] = names.get(i["assignee_user_id"])
    panes = _todo_panes(sec, s.role, reviewer)
    ev_open = sum(by_kind.values()) if kind == "all" else by_kind[kind]
    vu_open = sum(vu_by_kind.values()) if kind == "all" else vu_by_kind[kind]
    return render(request, "todo.html", {"nav": "todo", "sec": sec, "kind": kind, "kinds": KIND_LABEL, "reviewer": reviewer,
                                         "by_kind": by_kind, "ev_open": ev_open, "vu_open": vu_open, "vu_by_kind": vu_by_kind,
                                         "links": _todo_links(kind, reviewer), "panes": panes,
                                         "first": next((p["key"] for p in panes if p["pane"] and p["total"]), panes[0]["key"]),
                                         "elapsed_ms": int((time.monotonic() - t0) * 1000)})


def _quick_actions(cur, sec: dict) -> None:
    """할 일 줄마다 '바로 하기' 하나. 할 수 있는지는 DB 규칙 함수(fn_case_can·fn_vcase_can)에 묻는다 — 화면은 답대로 그리기만."""
    order = ("CLAIM", "START", "CLOSE", "RESPOND")
    ev = {i["event_id"]: i for k, v in sec.items() if k.startswith("ev") for i in v["items"]}
    vu = {(i["asset_id"], i["vuln_id"]): i for k, v in sec.items() if k.startswith("vu") for i in v["items"]}
    can_ev, can_vu = {}, {}
    if ev:
        cur.execute("SELECT x AS id, a FROM unnest(%s::int[]) x CROSS JOIN unnest(%s::text[]) a WHERE fn_case_can(x, a)",
                    (list(ev), list(order)))
        for r in cur.fetchall():
            can_ev.setdefault(r["id"], set()).add(r["a"])
    if vu:
        cur.execute("SELECT x.a AS asset_id, x.v AS vuln_id, t.act FROM unnest(%s::int[], %s::int[]) AS x(a, v) "
                    "CROSS JOIN unnest(%s::text[]) AS t(act) WHERE fn_vcase_can(x.a, x.v, t.act)",
                    ([k[0] for k in vu], [k[1] for k in vu], list(order)))
        for r in cur.fetchall():
            can_vu.setdefault((r["asset_id"], r["vuln_id"]), set()).add(r["act"])
    for k, v in sec.items():                     # 같은 건이 두 칸에 있으면 행이 따로라 칸마다 붙인다
        for i in v["items"]:
            got = can_ev.get(i["event_id"], ()) if k.startswith("ev") else can_vu.get((i["asset_id"], i["vuln_id"]), ())
            i["quick"] = next((a for a in order if a in got), None)


_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _todo_panes(sec: dict, role: str, reviewer: bool) -> list[dict]:
    """할 일의 칸(숫자 하나 = 목록 하나). 이벤트와 취약점을 한 목록에 급한 순으로 섞는다(건수 제한은 각각 TODO_LIMIT)."""
    out = []
    for key, sid in (("due", "h-due"), ("mine", "h-mine"), ("review", "h-review"), ("unassigned", "h-unassigned")):
        ev, vu = sec.get("ev_" + key), sec.get("vu_" + key)
        if ev is None:
            continue
        rows = [{**i, "what": w} for w, x in (("event", ev), ("vuln", vu)) for i in x["items"]]
        rows.sort(key=lambda i: (i["due_at"] is None, i["due_at"].timestamp() if i["due_at"] else 0, _SEV_ORDER.get(i["severity"], 4)))
        out.append({"key": key, "sid": sid, "ev": ev, "vu": vu, "total": ev["total"] + vu["total"], "rows": rows,
                    # 부서 담당자의 확인 대기는 숫자만(종료는 관리자·분석가가 함)
                    "pane": not (key == "review" and role == "DEPT_USER")})
    return out


def _todo_links(kind: str, reviewer: bool) -> dict[str, tuple[str, str]]:
    """할 일의 숫자·'모두 보기'가 여는 목록(2-6A). 숫자와 **같은 조건**이어야 한다 — 시험이 개수를 맞춰 본다.
    데이터 종류는 지금 고른 것(kind)을 그대로 넘기고, 종류와 관계없이 세는 칸(내 담당·내가 종료할 확인 대기)은 kind=all."""
    return {
        "mine": ("/events?state=OPEN&assignee=me&kind=all&sort=due", "/vulns?state=OPEN&assignee=me&kind=all"),
        "review": (("/events?state=PENDING_REVIEW&closable=1&kind=all&sort=due", "/vulns?state=PENDING_REVIEW&closable=1&kind=all")
                   if reviewer else (f"/events?state=PENDING_REVIEW&kind={kind}&sort=due", f"/vulns?state=PENDING_REVIEW&kind={kind}")),
        "due": (f"/events?state=OPEN&deadline=urgent&kind={kind}&sort=due", f"/vulns?state=OPEN&deadline=urgent&kind={kind}"),
        "unassigned": (f"/events?state=NEW&assignee=none&kind={kind}&sort=due", f"/vulns?state=NEW&assignee=none&kind={kind}"),
        "open": (f"/events?state=OPEN&kind={kind}", f"/vulns?state=OPEN&kind={kind}"),
    }


# ---------------------------------------------------------------------------
# 목록
# ---------------------------------------------------------------------------
def _departments(request: Request, s: Session) -> list[str]:
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("SELECT DISTINCT a.department FROM assets a ORDER BY 1")
        return [r["department"] for r in cur.fetchall()]


def _assets(request: Request, s: Session) -> list[dict]:
    """자산 고르기 목록(볼 수 있는 자산만 — RLS)."""
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("SELECT a.asset_id, a.asset_name FROM assets a ORDER BY a.asset_name, a.asset_id")
        return cur.fetchall()


_DUE_LABEL = {"urgent": "초과·임박", "overdue": "기한 초과", "due_soon": "임박(24시간)", "any": "기한 있음", "none": "기한 없음"}


def _quick_views(base: str, params: dict, s: Session) -> list[dict]:
    """자주 쓰는 조건 묶음(링크). 데이터 종류는 지금 고른 것을 그대로 둔다."""
    reviewer = s.role in ("ADMIN", "ANALYST")
    ev = base == "/events"
    due = {"sort": "due"} if ev else {}
    views_ = [("열린 것 전부", {"state": "OPEN"}), ("급한 것", {"state": "OPEN", "deadline": "urgent", **due})]
    if s.role != "MANAGER":
        views_.append(("내 담당", {"state": "OPEN", "assignee": "me", **due}))
    views_.append(("담당자 없음", {"state": "OPEN", "assignee": "none"}))
    if not reviewer:
        views_.append(("확인 대기", {"state": "PENDING_REVIEW"}))
    elif ev:
        views_.append(("내가 종료할 것", {"state": "PENDING_REVIEW", "closable": "1", **due}))
    else:
        views_ += [("내가 종료할 것", {"state": "PENDING_REVIEW", "closable": "1"}),
                   ("고쳐져서 종료할 것", {"state": "PENDING_REVIEW", "closable": "1", "last_scan": "gone"})]
    views_.append(("종료됨", {"state": "CLOSED"}))
    now = {k: v for k, v in params.items() if v and k not in ("kind", "sort")}
    return [{"label": t, "url": base + views.qs({**p, "kind": params["kind"]}),
             "on": {k: v for k, v in p.items() if k != "sort"} == now} for t, p in views_]


def _applied(base: str, params: dict, assets: list[dict]) -> list[dict]:
    """지금 걸린 조건마다 '이것만 빼기' 링크."""
    asset = {str(a["asset_id"]): a["asset_name"] for a in assets}
    who = {"me": "나", "none": "담당자 없음"}
    show = {
        "q": lambda v: f"찾기: {v}", "state": lambda v: f"상태: {views.STATE[v]}",
        "severity": lambda v: f"심각도: {views.SEVERITY_PLAIN[v]}", "assignee": lambda v: f"담당: {who.get(v, '사용자 #' + v)}",
        "deadline": lambda v: f"기한: {_DUE_LABEL[v]}", "department": lambda v: f"부서: {v}",
        "asset_id": lambda v: f"자산: {asset.get(v, '#' + v)}", "image": lambda v: f"이미지: {asset.get(v, '#' + v)}",
        "program": lambda v: f"프로그램: {v}", "last_scan": lambda v: "마지막 점검: " + {"seen": "나옴", "gone": "안 나옴"}[v],
        "closable": lambda v: "내가 지금 종료할 수 있는 것",
    }
    return [{"label": f(params[k]), "url": base + views.qs(params, **{k: ""})} for k, f in show.items() if params.get(k)]


def _assignee_q(v: str | None) -> str | None:
    return v if v else None


@router.get("/events")
def events_page(request: Request, s: Session = Depends(views.page_user),
                state: CaseStateQ | None = "OPEN", severity: Severity | None = None,
                assignee: str | None = Query(None, pattern=r"^(|me|none|[1-9][0-9]{0,17})$"),
                deadline: Literal["", "overdue", "due_soon", "urgent", "none", "any"] | None = None,
                department: str | None = Query(None, max_length=50),
                asset_id: str | None = Query(None, pattern=r"^([1-9][0-9]{0,8})?$"),
                kind: KindQ = "", sim: str | None = OldSim,
                closable: Literal["", "1"] = "", sort: Literal["", "recent", "due"] = "",
                q: str = Query("", max_length=100), select: Literal["", "all"] | None = None,
                page: int = Query(1, ge=1, le=10_000)):
    kind = routes_data.resolve_kind(kind or None, sim)
    params = {"state": state, "severity": severity, "assignee": assignee, "deadline": deadline,
              "department": department, "asset_id": asset_id, "kind": kind, "closable": closable, "sort": sort, "q": q.strip()}
    assets = _assets(request, s)
    out = routes_data.events(request, s, severity=severity or None, status=None, asset_id=int(asset_id) if asset_id else None,
                             event_type=None, since=None, until=None, kind=kind, sim=None, case_state=state or None,
                             department=department or None, assignee=_assignee_q(assignee), pending_review=False,
                             deadline=deadline or None, closable=closable == "1", q=q, sort=sort or "recent",
                             page=page, page_size=PAGE_SIZE)
    pages = max(1, -(-out["total"] // PAGE_SIZE))
    return render(request, "events.html", {"nav": "events", "out": out, "f": params, "pages": pages, "kinds": KIND_LABEL,
                                           "departments": _departments(request, s), "qs": views.qs, "assets": assets,
                                           "quick": _quick_views("/events", params, s), "applied": _applied("/events", params, assets),
                                           "select_all": select == "all",
                                           "picked": sum(1 for i in out["items"] if i["case_state"] not in (None, "CLOSED")) if select == "all" else 0,
                                           **_bulk_view(request, s, out["items"], EVENT_BULK)})


@router.get("/vulns")
def vulns_page(request: Request, s: Session = Depends(views.page_user),
               state: CaseStateQ | None = "OPEN", severity: Severity | None = None,
               assignee: str | None = Query(None, pattern=r"^(|me|none|[1-9][0-9]{0,17})$"),
               deadline: Literal["", "overdue", "due_soon", "urgent"] | None = None,
               department: str | None = Query(None, max_length=50),
               asset_id: str | None = Query(None, pattern=r"^([1-9][0-9]{0,8})?$"),
               image: str | None = Query(None, pattern=r"^([1-9][0-9]{0,8})?$"),
               program: str | None = Query(None, max_length=100),
               last_scan: Literal["", "seen", "gone"] | None = None,
               kind: KindQ = "", closable: Literal["", "1"] = "", q: str = Query("", max_length=100), page: int = Query(1, ge=1, le=10_000),
               select: Literal["", "all"] | None = None):
    kind = routes_data.resolve_kind(kind or None, None)
    params = {"state": state, "severity": severity, "assignee": assignee, "deadline": deadline,
              "department": department, "asset_id": asset_id, "image": image, "program": program, "last_scan": last_scan,
              "kind": kind, "closable": closable, "q": q.strip()}
    assets = _assets(request, s)
    aid = image or asset_id
    out = routes_vulns.vuln_cases(request, s, state=state or None, assignee=_assignee_q(assignee), pending_review=False,
                                  deadline=deadline or None, severity=severity or None, source=None,
                                  asset_id=int(aid) if aid else None, department=department or None, kind=kind,
                                  closable=closable == "1", q=q, program=program or None, last_scan=last_scan or None,
                                  page=page, page_size=PAGE_SIZE)
    pages = max(1, -(-out["total"] // PAGE_SIZE))
    return render(request, "vulns.html", {"nav": "vulns", "out": out, "f": params, "pages": pages, "kinds": KIND_LABEL,
                                          "departments": _departments(request, s), "qs": views.qs, "assets": assets,
                                          "quick": _quick_views("/vulns", params, s), "applied": _applied("/vulns", params, assets),
                                          "images": routes_data.latest_image_scans(request, s),
                                          "programs": routes_vulns.programs(request, s),
                                          # 3-2C: '이 화면 모두 고르기' — 보기만 바뀐다(체크된 채로 보여 줄 뿐, 처리는 버튼으로만). 종료된 건은 고르지 않는다
                                          "select_all": select == "all",
                                          "picked": sum(1 for i in out["items"] if i["state"] != "CLOSED") if select == "all" else 0,
                                          **_bulk_view(request, s, out["items"], VULN_BULK)})


# ---------------------------------------------------------------------------
# 묶음 처리(3-2C 취약점, 화면 개편에서 이벤트도). 건마다 지금 있는 DB 함수(fn_vcase_*·fn_case_*)를 그대로, 각각 따로 부른다
# (규칙을 건너뛰는 새 길 없음). 한 건이 실패해도 나머지는 처리하고 결과 화면에 실패한 건과 이유를 보인다.
# 오탐·위험 수용·중복은 건마다 이유가 달라 묶지 않는다.
# ---------------------------------------------------------------------------
BULK_MAX = 50
BulkAction = Literal["NONE", "CLAIM", "ASSIGN", "START", "RESPOND", "REQUEST_REVIEW", "CLOSE"]
BULK_BY_ROLE = {"ADMIN": ("CLAIM", "ASSIGN", "START", "RESPOND", "REQUEST_REVIEW", "CLOSE"),
                "ANALYST": ("CLAIM", "ASSIGN", "START", "RESPOND", "REQUEST_REVIEW", "CLOSE"),
                "DEPT_USER": ("START", "RESPOND", "REQUEST_REVIEW")}
_BULK_NS = uuid.UUID("6f1c2a52-3c2d-4b8e-9a51-2c0e6d3b7f10")     # 묶음 요청 번호 → 건마다 조치 요청 번호(같은 묶음을 다시 보내도 한 번만)


def _close_exclusion(r: dict | None) -> str | None:
    """취약점 묶음 종료에서 빼는 이유. None 이면 종료 대상(조치 완료로 확인 요청됐고 마지막 점검에서 안 나온 건)."""
    if r is None:
        return "없거나 볼 수 없는 건입니다."
    if r["state"] != "PENDING_REVIEW":
        return "확인 대기가 아닙니다."
    if r["review_kind"] != "COMPLETION":
        return "오탐·위험 수용 제안은 건마다 하나씩 종료합니다."
    if r["last_scan"] is None:
        return "점검 결과가 아닌 건(예시 등)은 하나씩 종료합니다."
    if r["last_scan"] == "seen":
        return "마지막 점검에 아직 나옵니다. 다시 점검해 사라진 것을 확인한 뒤 종료하세요."
    return None


def _event_close_exclusion(r: dict | None) -> str | None:
    """이벤트 묶음 종료에서 빼는 이유(취약점과 같은 규칙, 점검 조건만 없음)."""
    if r is None:
        return "없거나 볼 수 없는 건입니다."
    if r["state"] != "PENDING_REVIEW":
        return "확인 대기가 아닙니다."
    if r["review_kind"] != "COMPLETION":
        return "오탐·중복·위험 수용 제안은 건마다 하나씩 종료합니다."
    return None


def _bulk_label(r: dict | None, a: int, v: int) -> str:
    return f"{r['cve_id'] or r['finding_ref'] or ('#' + str(v))} · {r['asset_name']}" if r else f"자산 #{a} · 취약점 #{v}"


def _event_bulk_label(r: dict | None, eid: int) -> str:
    return f"#{eid} {r['event_type']} · {r['asset_name']}" if r else f"이벤트 #{eid}"


@dataclass(frozen=True)
class _Bulk:
    """이벤트·취약점 묶음 처리에서 서로 다른 것만."""
    nav: str                    # 메뉴 이름이자 목록 주소(/events · /vulns)
    fn: str                     # DB 함수 앞부분
    keys: tuple[str, ...]       # 건을 가리키는 열(고르기 값 = 열들:버전)
    label: Callable
    exclusion: Callable
    close_extra: tuple = ()     # 종료 함수의 나머지 인자(취약점: 위험 수용 끝 날짜 — 묶음에서는 늘 없음)

    @property
    def base(self) -> str:
        return "/" + self.nav


EVENT_BULK = _Bulk("events", "fn_case", ("event_id",), _event_bulk_label, _event_close_exclusion)
VULN_BULK = _Bulk("vulns", "fn_vcase", ("asset_id", "vuln_id"), _bulk_label, _close_exclusion, (None,))


def _bulk_view(request: Request, s: Session, items: list[dict], b: _Bulk) -> dict:
    """목록 화면의 묶음 처리 칸: 이 역할이 할 수 있는 동작, 배정 후보(목록에 나온 부서마다 한 건씩 물어 합침), 묶음 요청 번호."""
    actions = BULK_BY_ROLE.get(s.role, ())
    cands: dict[int, dict] = {}
    if "ASSIGN" in actions and items:
        seen = set()
        marks = ", ".join(["%s"] * len(b.keys))
        with request.app.state.db.api_tx(s.token) as cur:
            for i in items:
                st = i["case_state"] if b is EVENT_BULK else i["state"]
                if i["department"] in seen or st in (None, "CLOSED"):
                    continue
                seen.add(i["department"])
                cur.execute(f"SELECT user_id, display_name, role FROM {b.fn}_assignable_users({marks})", [i[k] for k in b.keys])
                for u in cur.fetchall():
                    cands.setdefault(u["user_id"], u)
    return {"bulk_actions": actions, "bulk_assignable": sorted(cands.values(), key=lambda u: (u["role"], u["display_name"])),
            "batch_id": str(uuid.uuid4()), "bulk_max": BULK_MAX}


def _picks(pick: list[str], b: _Bulk) -> list[tuple[tuple[int, ...], int]]:
    """고르기 값 → [(건, 버전)]. 같은 건은 한 번만."""
    out: dict[tuple[int, ...], int] = {}
    for p in pick:
        parts = p.split(":")
        if len(parts) != len(b.keys) + 1 or not all(x.isdigit() and 0 < len(x) <= 10 for x in parts):
            raise _Bad("고른 값이 올바르지 않습니다. 목록을 새로 고친 뒤 다시 고르세요.")
        *k, ver = (int(x) for x in parts)
        out.setdefault(tuple(k), ver)
    if not out:
        raise _Bad("처리할 건을 하나 이상 고르세요.")
    if len(out) > BULK_MAX:
        raise _Bad(f"한 번에 {BULK_MAX}건까지 처리할 수 있습니다({len(out)}건 고름).")
    return list(out.items())


def _bulk_rows(request: Request, s: Session, keys: list[tuple[int, ...]], b: _Bulk) -> dict[tuple[int, ...], dict]:
    """고른 건의 지금 상태(볼 수 있는 것만 — 볼 수 없는 건은 빠진다)."""
    if b is EVENT_BULK:
        sql = ("SELECT e.event_id, e.event_type, e.severity, a.asset_name, c.state, c.review_kind FROM security_events e "
               "JOIN assets a ON a.asset_id = e.asset_id JOIN event_cases c ON c.event_id = e.event_id")
    else:
        sql = _VU_SEL
    cond = " OR ".join("(" + " AND ".join(f"c.{k} = %s" for k in b.keys) + ")" for _ in keys)
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute(f"{sql} WHERE {cond}", [x for k in keys for x in k])
        return {tuple(r[k] for k in b.keys): r for r in cur.fetchall()}


def _bulk_call(b: _Bulk, action: str, k: tuple, ver: int, assignee: int | None, text: str | None, note: str | None,
               batch: uuid.UUID | None) -> tuple[str, tuple]:
    if action == "ASSIGN":
        name, args = "assign", (*k, assignee, ver, note)
    elif action == "CLAIM":
        name, args = "claim", (*k, ver)
    elif action == "START":
        name, args = "start", (*k, ver)
    elif action == "RESPOND":
        name, args = "respond", (*k, text, uuid.uuid5(_BULK_NS, ":".join(map(str, (batch, *k)))), ver)
    elif action == "REQUEST_REVIEW":
        name, args = "request_review", (*k, ver, note)
    else:
        name, args = "close", (*k, ver, note, *b.close_extra)
    return f"SELECT {b.fn}_{name}({', '.join(['%s'] * len(args))}) AS r", args


def _bulk(request: Request, s: Session, b: _Bulk, action: str, pick: list[str], assignee_user_id: str, note: str,
          action_taken: str, batch_id: str, confirmed: str, back: str):
    back = back if (back == b.base or back.startswith(b.base + "?")) and "//" not in back else b.base
    ctx = {"nav": b.nav, "action": action, "back": back}
    try:
        if action == "NONE":                                     # 고르기 칸에서 Enter(_bulk.html)
            raise _Bad("처리한 것은 없습니다. 목록으로 돌아가 아래 띠의 버튼(맡기·조치 시작 등)을 눌러 주세요.")
        if action not in BULK_BY_ROLE.get(s.role, ()):
            raise ApiError(403, "forbidden", "이 역할은 이 묶음 처리를 할 수 없습니다.")
        keys = _picks(pick, b)
        assignee = _int(assignee_user_id, "담당자", True) if action == "ASSIGN" else None
        text = _txt(action_taken)
        if action == "RESPOND" and not text:
            raise _Bad("한 일을 적으세요(고른 건 모두에 같은 내용이 등록됩니다).")
        batch = _uuid(batch_id) if action == "RESPOND" else None
    except (_Bad, ApiError) as e:
        status, msg = (400, str(e)) if isinstance(e, _Bad) else (e.status_code, e.detail["message"])
        return render(request, "bulk_result.html", {**ctx, "error": msg, "ok_items": [], "failed": [], "excluded": []}, status=status)
    rows = _bulk_rows(request, s, [k for k, _ in keys], b)
    excluded, todo = [], keys
    if action == "CLOSE":
        todo = []
        for k, ver in keys:
            why = b.exclusion(rows.get(k))
            (excluded.append((b.label(rows.get(k), *k), why)) if why else todo.append((k, ver)))
        if confirmed != "1":
            items = [{"pick": ":".join(map(str, (*k, ver))), "label": b.label(rows.get(k), *k), "severity": rows[k]["severity"]}
                     for k, ver in todo]
            return render(request, "bulk_confirm.html", {**ctx, "todo": items, "excluded": excluded, "note": note})
    ok, failed = [], []
    t0 = time.monotonic()
    for k, ver in todo:
        sql, args = _bulk_call(b, action, k, ver, assignee, text, _txt(note), batch)
        name = b.label(rows.get(k), *k)
        try:
            r = routes_cases.call(request, s, sql, args, not_found="없거나 볼 수 없는 건입니다.")["r"]
            ok.append((name, "이미 등록돼 있어 다시 넣지 않음" if r.get("replayed") else ""))
        except ApiError as e:
            msg = e.detail["message"]
            if e.detail.get("error") == "version_conflict":
                msg = "목록을 본 뒤 상태가 바뀌었습니다(다른 사람이 먼저 처리했거나 두 번 보냄). 새로 고친 뒤 다시 하세요."
            failed.append((name, msg))
    return render(request, "bulk_result.html", {**ctx, "ok_items": ok, "failed": failed, "excluded": excluded,
                                                "elapsed": time.monotonic() - t0})


@router.post("/events/bulk", dependencies=[Depends(deps.csrf_form)])
def events_bulk(request: Request, s: Session = Depends(views.page_user),
                action: BulkAction = Form(...), pick: list[str] = Form([], max_length=BULK_MAX * 4),
                assignee_user_id: str = Form("", max_length=20), note: str = Form("", max_length=4000),
                action_taken: str = Form("", max_length=4000), batch_id: str = Form("", max_length=40),
                confirmed: str = Form("", max_length=1), back: str = Form("", max_length=2000)):
    return _bulk(request, s, EVENT_BULK, action, pick, assignee_user_id, note, action_taken, batch_id, confirmed, back)


@router.post("/vulns/bulk", dependencies=[Depends(deps.csrf_form)])
def vulns_bulk(request: Request, s: Session = Depends(views.page_user),
               action: BulkAction = Form(...), pick: list[str] = Form([], max_length=BULK_MAX * 4),
               assignee_user_id: str = Form("", max_length=20), note: str = Form("", max_length=4000),
               action_taken: str = Form("", max_length=4000), batch_id: str = Form("", max_length=40),
               confirmed: str = Form("", max_length=1), back: str = Form("", max_length=2000)):
    return _bulk(request, s, VULN_BULK, action, pick, assignee_user_id, note, action_taken, batch_id, confirmed, back)


@router.get("/unfixed")
def unfixed_page(request: Request, s: Session = Depends(views.page_user),
                 asset_id: str | None = Query(None, pattern=r"^([1-9][0-9]{0,8})?$"),
                 severity: Literal["", "HIGH", "CRITICAL"] = "", page: int = Query(1, ge=1, le=10_000)):
    """수정본 없는 취약점(3-2): 처리 건이 아니라 보기만 한다 — 버튼·기한 없음."""
    out = routes_data.unfixed_findings(request, s, asset_id=int(asset_id) if asset_id else None, severity=severity or None,
                                       page=page, page_size=PAGE_SIZE)
    return render(request, "unfixed.html", {"nav": "vulns", "out": out, "scans": routes_data.latest_image_scans(request, s),
                                            "f": {"asset_id": asset_id, "severity": severity},
                                            "pages": max(1, -(-out["total"] // PAGE_SIZE)), "qs": views.qs})


# ---------------------------------------------------------------------------
# 상세 + 동작
# ---------------------------------------------------------------------------
def _event_view(request: Request, s: Session, event_id: int) -> dict:
    d = routes_data.event(event_id, request, s)
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("SELECT action, code FROM fn_case_blocked(%s)", (event_id,))
        blocked = cur.fetchall()
        assignable = []
        if {"ASSIGN", "REOPEN"} & set(d["allowed_actions"] or []):
            cur.execute("SELECT user_id, display_name, role FROM fn_case_assignable_users(%s)", (event_id,))
            assignable = cur.fetchall()
        cur.execute(routes_data._ASSET_SELECT + " WHERE a.asset_id = %s", (d["asset_id"],))
        asset = cur.fetchone()
    st = d["case"]["state"] if d.get("case") else None
    return {"d": d, "asset": asset, "blocked": _blocked_reasons(blocked, st), "assignable": assignable}


def _vuln_view(request: Request, s: Session, asset_id: int, vuln_id: int) -> dict:
    d = routes_vulns.vuln_case(asset_id, vuln_id, request, s)
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("SELECT action, code FROM fn_vcase_blocked(%s, %s)", (asset_id, vuln_id))
        blocked = cur.fetchall()
        assignable = []
        if {"ASSIGN", "REOPEN"} & set(d["allowed_actions"] or []):
            cur.execute("SELECT user_id, display_name, role FROM fn_vcase_assignable_users(%s, %s)", (asset_id, vuln_id))
            assignable = cur.fetchall()
    today = views.today_kst()
    return {"d": d, "blocked": _blocked_reasons(blocked, d["case"]["state"]), "assignable": assignable,
            "accept_min": today + dt.timedelta(days=1), "accept_max": today + dt.timedelta(days=90)}


def _done_msg(done: str | None) -> str | None:
    if done in CHAIN:
        return "·".join(views.ACTION[a] for a in CHAIN[done]) + " 처리했습니다."
    return f"{views.ACTION[done]} 처리했습니다." if done in views.ACTION else None


@router.get("/events/{event_id}")
def event_page(event_id: int, request: Request, s: Session = Depends(views.page_user), done: str | None = None):
    v = _event_view(request, s, event_id)
    return render(request, "event.html", {"nav": "events", **v, "ok": _done_msg(done), "keep": {},
                                          "request_id": str(uuid.uuid4())})


@router.get("/vulns/{asset_id}/{vuln_id}")
def vuln_page(asset_id: int, vuln_id: int, request: Request, s: Session = Depends(views.page_user), done: str | None = None):
    v = _vuln_view(request, s, asset_id, vuln_id)
    return render(request, "vuln.html", {"nav": "vulns", **v, "ok": _done_msg(done), "keep": {},
                                         "request_id": str(uuid.uuid4())})


class _Bad(Exception):
    pass


def _int(v: str | None, name: str, required: bool = False) -> int | None:
    v = (v or "").strip()
    if not v:
        if required:
            raise _Bad(f"{name}을(를) 고르세요.")
        return None
    if not v.isdigit() or len(v) > 10:
        raise _Bad(f"{name} 값이 올바르지 않습니다.")
    return int(v)


def _txt(v: str | None) -> str | None:
    v = (v or "").strip()
    return v or None


# 화면 개편: 버튼 하나로 두 동작을 차례로(있는 DB 함수 두 개를 그대로, 트랜잭션은 따로 — 규칙·이력은 하나씩 할 때와 같다)
CHAIN = {"CLAIM_START": ("CLAIM", "START"), "RESPOND_REVIEW": ("RESPOND", "REQUEST_REVIEW")}
Action = Literal["CLAIM_START", "RESPOND_REVIEW", "ASSIGN", "CLAIM", "START", "RESPOND", "REQUEST_REVIEW", "PROPOSE_CLOSE", "CLOSE", "CLOSE_NOW",
                 "SEND_BACK", "REOPEN"]
CONFIRM = ("CLOSE", "CLOSE_NOW")


def _form_keep(action, note, action_taken, reason, duplicate_of, assignee_user_id, accept_until, request_id) -> dict:
    return {"action": action, "note": note or "", "action_taken": action_taken or "", "reason": reason or "",
            "duplicate_of": duplicate_of or "", "assignee_user_id": assignee_user_id or "",
            "accept_until": accept_until or "", "request_id": request_id or ""}


def _event_sql(event_id: int, a: str, f: dict) -> tuple[str, tuple]:
    ver, note = f["version"], _txt(f["note"])
    if a == "ASSIGN":
        return "SELECT fn_case_assign(%s, %s, %s, %s) AS r", (event_id, _int(f["assignee_user_id"], "담당자", True), ver, note)
    if a == "CLAIM":
        return "SELECT fn_case_claim(%s, %s) AS r", (event_id, ver)
    if a == "START":
        return "SELECT fn_case_start(%s, %s) AS r", (event_id, ver)
    if a == "RESPOND":
        return "SELECT fn_case_respond(%s, %s, %s, %s) AS r", (event_id, _txt(f["action_taken"]), _uuid(f["request_id"]), ver)
    if a == "REQUEST_REVIEW":
        return "SELECT fn_case_request_review(%s, %s, %s) AS r", (event_id, ver, note)
    if a == "PROPOSE_CLOSE":
        return ("SELECT fn_case_propose_close(%s, %s, %s, %s, %s) AS r",
                (event_id, _reason(f["reason"], ("FALSE_POSITIVE", "DUPLICATE", "RISK_ACCEPTED")), note,
                 _int(f["duplicate_of"], "원본 이벤트 번호"), ver))
    if a == "CLOSE":
        return "SELECT fn_case_close(%s, %s, %s) AS r", (event_id, ver, note)
    if a == "CLOSE_NOW":
        return ("SELECT fn_case_close_now(%s, %s, %s, %s, %s) AS r",
                (event_id, _reason(f["reason"], ("FIXED", "FALSE_POSITIVE", "DUPLICATE", "RISK_ACCEPTED")), note,
                 _int(f["duplicate_of"], "원본 이벤트 번호"), ver))
    if a == "SEND_BACK":
        return "SELECT fn_case_send_back(%s, %s, %s) AS r", (event_id, note, ver)
    return "SELECT fn_case_reopen(%s, %s, %s, %s) AS r", (event_id, note, _int(f["assignee_user_id"], "담당자"), ver)


def _vuln_sql(asset_id: int, vuln_id: int, a: str, f: dict, proposed_reason: str | None) -> tuple[str, tuple]:
    ver, note, k = f["version"], _txt(f["note"]), (asset_id, vuln_id)
    if a == "ASSIGN":
        return "SELECT fn_vcase_assign(%s, %s, %s, %s, %s) AS r", (*k, _int(f["assignee_user_id"], "담당자", True), ver, note)
    if a == "CLAIM":
        return "SELECT fn_vcase_claim(%s, %s, %s) AS r", (*k, ver)
    if a == "START":
        return "SELECT fn_vcase_start(%s, %s, %s) AS r", (*k, ver)
    if a == "RESPOND":
        return "SELECT fn_vcase_respond(%s, %s, %s, %s, %s) AS r", (*k, _txt(f["action_taken"]), _uuid(f["request_id"]), ver)
    if a == "REQUEST_REVIEW":
        return "SELECT fn_vcase_request_review(%s, %s, %s, %s) AS r", (*k, ver, note)
    if a == "PROPOSE_CLOSE":
        return ("SELECT fn_vcase_propose_close(%s, %s, %s, %s, %s) AS r",
                (*k, _reason(f["reason"], ("FALSE_POSITIVE", "RISK_ACCEPTED")), note, ver))
    if a == "CLOSE":
        until = _date(f["accept_until"]) if proposed_reason == "RISK_ACCEPTED" else None
        return "SELECT fn_vcase_close(%s, %s, %s, %s, %s) AS r", (*k, ver, note, until)
    if a == "CLOSE_NOW":
        reason = _reason(f["reason"], ("FIXED", "FALSE_POSITIVE", "RISK_ACCEPTED"))
        until = _date(f["accept_until"]) if reason == "RISK_ACCEPTED" else None
        return "SELECT fn_vcase_close_now(%s, %s, %s, %s, %s, %s) AS r", (*k, reason, note, ver, until)
    if a == "SEND_BACK":
        return "SELECT fn_vcase_send_back(%s, %s, %s, %s) AS r", (*k, note, ver)
    return "SELECT fn_vcase_reopen(%s, %s, %s, %s, %s) AS r", (*k, note, _int(f["assignee_user_id"], "담당자"), ver)


class _Half(Exception):
    """이어 하기에서 앞 동작은 됐고 뒤 동작이 막힘."""

    def __init__(self, first: str, second: str, err: ApiError):
        super().__init__(f"{views.ACTION[first]}까지는 처리했습니다. {views.ACTION[second]}은 하지 못했습니다: {err.detail['message']}")
        self.status = err.status_code


def _run_chain(request: Request, s: Session, action: str, f: dict, build, not_found: str) -> None:
    """앞 동작이 돌려준 버전으로 뒤 동작을 부른다. 앞이 실패하면 아무것도 바뀌지 않고, 뒤만 실패하면 _Half."""
    first, second = CHAIN[action]
    r = routes_cases.call(request, s, *build(first, f), not_found=not_found)["r"]
    if r.get("replayed") and r["state"] != "IN_PROGRESS":       # 두 번 누름: 첫 요청이 이미 끝까지 했다
        return
    try:
        routes_cases.call(request, s, *build(second, {**f, "version": r["version"]}), not_found=not_found)
    except ApiError as e:
        raise _Half(first, second, e) from None


def _uuid(v: str | None) -> uuid.UUID:
    try:
        return uuid.UUID((v or "").strip())
    except ValueError:
        raise _Bad("요청 번호가 올바르지 않습니다. 화면을 새로 고친 뒤 다시 하세요.") from None


def _reason(v: str | None, allowed: tuple[str, ...]) -> str:
    if v not in allowed:
        raise _Bad("사유를 고르세요.")
    return v


def _date(v: str | None) -> dt.date | None:
    v = (v or "").strip()
    if not v:
        return None
    try:
        return dt.date.fromisoformat(v)
    except ValueError:
        raise _Bad("날짜 형식이 올바르지 않습니다(YYYY-MM-DD).") from None


def _form(version, note, action_taken, reason, duplicate_of, assignee_user_id, accept_until, request_id) -> dict:
    return {"version": version, "note": note, "action_taken": action_taken, "reason": reason, "duplicate_of": duplicate_of,
            "assignee_user_id": assignee_user_id, "accept_until": accept_until, "request_id": request_id}


@router.post("/events/{event_id}/act", dependencies=[Depends(deps.csrf_form)])
def event_act(event_id: int, request: Request, s: Session = Depends(views.page_user),
              action: Action = Form(...), version: int = Form(..., ge=1, le=2_000_000_000),
              note: str = Form("", max_length=4000), action_taken: str = Form("", max_length=4000),
              reason: str = Form("", max_length=30), duplicate_of: str = Form("", max_length=12),
              assignee_user_id: str = Form("", max_length=20), accept_until: str = Form("", max_length=12),
              request_id: str = Form("", max_length=40), confirmed: str = Form("", max_length=1)):
    f = _form(version, note, action_taken, reason, duplicate_of, assignee_user_id, accept_until, request_id)
    keep = _form_keep(action, note, action_taken, reason, duplicate_of, assignee_user_id, accept_until, request_id)
    try:
        if action in CHAIN:
            _run_chain(request, s, action, f, lambda a, x: _event_sql(event_id, a, x), "이벤트가 없습니다.")
            return redirect_to(f"/events/{event_id}?done={action}")
        sql, args = _event_sql(event_id, action, f)
        if action in CONFIRM and confirmed != "1":
            v = _event_view(request, s, event_id)
            return render(request, "confirm.html", {"nav": "events", "kind": "event", "action": action, "f": f, **v,
                                                    "back": f"/events/{event_id}", "post": f"/events/{event_id}/act"})
        routes_cases.call(request, s, sql, args)
    except _Half as e:
        return render(request, "event.html", {"nav": "events", **_event_view(request, s, event_id), "error": str(e), "keep": {},
                                              "request_id": str(uuid.uuid4())}, status=e.status)
    except (_Bad, ApiError) as e:
        status, msg = (400, str(e)) if isinstance(e, _Bad) else (e.status_code, e.detail["message"])
        if isinstance(e, ApiError) and e.detail.get("error") == "version_conflict":
            msg += " 아래는 방금 새로 불러온 상태입니다. 입력한 내용은 그대로 두었습니다."
        if status == 404:
            raise
        v = _event_view(request, s, event_id)
        return render(request, "event.html", {"nav": "events", **v, "error": msg, "keep": keep,
                                              "request_id": request_id or str(uuid.uuid4())}, status=status)
    return redirect_to(f"/events/{event_id}?done={action}")


@router.post("/vulns/{asset_id}/{vuln_id}/act", dependencies=[Depends(deps.csrf_form)])
def vuln_act(asset_id: int, vuln_id: int, request: Request, s: Session = Depends(views.page_user),
             action: Action = Form(...), version: int = Form(..., ge=1, le=2_000_000_000),
             note: str = Form("", max_length=4000), action_taken: str = Form("", max_length=4000),
             reason: str = Form("", max_length=30), assignee_user_id: str = Form("", max_length=20),
             accept_until: str = Form("", max_length=12), request_id: str = Form("", max_length=40),
             confirmed: str = Form("", max_length=1), proposed_reason: str = Form("", max_length=30)):
    f = _form(version, note, action_taken, reason, "", assignee_user_id, accept_until, request_id)
    keep = _form_keep(action, note, action_taken, reason, "", assignee_user_id, accept_until, request_id)
    try:
        if action in CHAIN:
            _run_chain(request, s, action, f, lambda a, x: _vuln_sql(asset_id, vuln_id, a, x, None), routes_vulns.NOT_FOUND)
            return redirect_to(f"/vulns/{asset_id}/{vuln_id}?done={action}")
        if action == "CLOSE":     # 위험 수용 제안인지는 화면 값이 아니라 지금 DB 상태로 판단
            with request.app.state.db.api_tx(s.token) as cur:
                cur.execute("SELECT proposed_reason FROM vuln_cases WHERE asset_id = %s AND vuln_id = %s", (asset_id, vuln_id))
                row = cur.fetchone()
            proposed_reason = row["proposed_reason"] if row else None
        sql, args = _vuln_sql(asset_id, vuln_id, action, f, proposed_reason)
        if action in CONFIRM and confirmed != "1":
            v = _vuln_view(request, s, asset_id, vuln_id)
            sc = v["d"]["scan"]       # 3-2C: 점검에서 온 건이 마지막 점검에 아직 나오면 경고(막지는 않음)
            v["still_in_scan"] = bool(sc["last_scan_run_id"]) and not sc["not_in_later_scan_since"]
            return render(request, "confirm.html", {"nav": "vulns", "kind": "vuln", "action": action, "f": f, **v,
                                                    "back": f"/vulns/{asset_id}/{vuln_id}",
                                                    "post": f"/vulns/{asset_id}/{vuln_id}/act"})
        routes_cases.call(request, s, sql, args, not_found=routes_vulns.NOT_FOUND)
    except _Half as e:
        return render(request, "vuln.html", {"nav": "vulns", **_vuln_view(request, s, asset_id, vuln_id), "error": str(e), "keep": {},
                                              "request_id": str(uuid.uuid4())}, status=e.status)
    except (_Bad, ApiError) as e:
        status, msg = (400, str(e)) if isinstance(e, _Bad) else (e.status_code, e.detail["message"])
        if isinstance(e, ApiError) and e.detail.get("error") == "version_conflict":
            msg += " 아래는 방금 새로 불러온 상태입니다. 입력한 내용은 그대로 두었습니다."
        if status == 404:
            raise
        v = _vuln_view(request, s, asset_id, vuln_id)
        return render(request, "vuln.html", {"nav": "vulns", **v, "error": msg, "keep": keep,
                                             "request_id": request_id or str(uuid.uuid4())}, status=status)
    return redirect_to(f"/vulns/{asset_id}/{vuln_id}?done={action}")


# ---------------------------------------------------------------------------
# 현황
# ---------------------------------------------------------------------------
@router.get("/stats")
def stats_page(request: Request, s: Session = Depends(views.page_user), kind: KindQ = "", sim: str | None = OldSim,
               days: Literal["", "30", "90", "365"] | None = None):
    kind = routes_data.resolve_kind(kind or None, sim)
    data = routes_vulns.stats(request, s, kind=kind, sim=None, days=int(days) if days else None)
    return render(request, "stats.html", {"nav": "stats", "data": data, "kind": kind, "kinds": KIND_LABEL, "days": days or "",
                                          "linux_logs": routes_data.linux_logs(request, s)["items"],
                                          "states": routes_vulns._STATES})
