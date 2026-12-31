"""JSON: 자산·이벤트·취약점 **조회**(이벤트 처리 쓰기는 routes_cases.py, 취약점 처리·기한 집계는 routes_vulns.py). 어떤 행이 보이는지는 DB 의 RLS(svc_api 정책)가 정한다 —
여기서는 부서 조건을 붙이지 않는다. 자산 IP 는 fn_api_asset_ip()(부서 담당자에게는 NULL), 취약점 기준 정보는
fn_api_vulnerabilities()(V053, 부서 담당자에게는 자기 자산과 연결된 것만).
SQL 문장은 고정 조각만 이어 붙이고 값은 모두 바인드 파라미터로 넘긴다."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request

from . import deps, routes_cases
from .deps import ApiError
from .services import Session

router = APIRouter(prefix="/api/v1", tags=["data"])

MAX_PAGE_SIZE = 100
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


# 데이터 종류(3-1, V061 data_sources.kind). 화면·JSON 이 같은 규칙을 쓴다 — 기본은 '실제만'(수집한 것).
Kind = Literal["real", "example", "synthetic", "all"]
KIND_DB = {"real": "COLLECTED", "example": "EXAMPLE", "synthetic": "SYNTHETIC"}
# 옛 sim= 주소(2-5~2-7) → 종류. 화면: hide/show/only, JSON: exclude/all/only. 모르는 값은 기본(실제만)
_SIM_TO_KIND = {"hide": "real", "exclude": "real", "show": "all", "all": "all", "only": "synthetic"}


def resolve_kind(kind: str | None, sim: str | None) -> str:
    if kind:
        return kind
    return _SIM_TO_KIND.get(sim or "", "real")


def kind_cond(kind: str, alias: str = "ds") -> list[str]:
    """종류 조건(고정 문자열만 — 값은 KIND_DB 의 상수)."""
    return [] if kind == "all" else [f"{alias}.kind = '{KIND_DB[kind]}'"]


def sev_rank(col: str) -> str:
    """등급을 긴급 → 높음 → 보통 → 낮음 순으로 세우는 정렬 식(2-6A). 글자 순(DESC)이면 MEDIUM·LOW·HIGH·CRITICAL 이 된다.
    col 은 코드 안의 고정 열 이름만 넣는다(사용자 입력 아님)."""
    return f"CASE {col} WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END"


def like(q: str) -> str:
    """글자 찾기용 ILIKE 값: 사용자가 넣은 % _ \\ 는 글자 그대로 찾는다."""
    return "%" + re.sub(r"([\\%_])", r"\\\1", q) + "%"


def _page(page: int, page_size: int) -> tuple[int, int]:
    return page_size, (page - 1) * page_size


def _list(request: Request, s: Session, select: str, count_from: str, where: list[str], args: list,
          order: str, page: int, page_size: int) -> dict:
    cond = (" WHERE " + " AND ".join(where)) if where else ""
    limit, offset = _page(page, page_size)
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute(f"SELECT count(*) AS n FROM {count_from}{cond}", args)
        total = cur.fetchone()["n"]
        cur.execute(f"{select}{cond} ORDER BY {order} LIMIT %s OFFSET %s", [*args, limit, offset])
        items = cur.fetchall()
    return {"page": page, "page_size": page_size, "total": total, "items": items}


@router.get("/departments", summary="부서 목록")
def departments(request: Request, s: Session = Depends(deps.require_user)):
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("SELECT dept_name, dept_description FROM departments ORDER BY dept_name")
        return {"items": cur.fetchall()}


_ASSET_SELECT = ("SELECT a.asset_id, a.asset_name, a.asset_type, a.department, a.importance_level, a.created_at, "
                 "host(fn_api_asset_ip(a.asset_id)) AS ip_address FROM assets a")


@router.get("/assets", summary="자산 목록")
def assets(request: Request, s: Session = Depends(deps.require_user),
           department: str | None = Query(None, max_length=50),
           asset_type: Literal["SERVER", "NETWORK", "APPLICATION", "DATABASE", "ENDPOINT", "CONTAINER_IMAGE"] | None = None,
           page: int = Query(1, ge=1, le=10_000), page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE)):
    where, args = [], []
    if department is not None:
        where.append("a.department = %s")
        args.append(department)
    if asset_type is not None:
        where.append("a.asset_type = %s")
        args.append(asset_type)
    return _list(request, s, _ASSET_SELECT, "assets a", where, args, "a.asset_id", page, page_size)


def latest_image_scans(request: Request, s: Session, asset_id: int | None = None) -> list[dict]:
    """이미지마다 마지막 점검 하나(3-2). 처음 이후로 고친 버전이 나온 적 없는 것(unfixed)과, 전에는 나왔지만 마지막 점검에
    안 나온 것(unfixed_not_in_last_scan)을 함께 센다. 볼 수 있는 자산만(RLS)."""
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("""
            WITH last AS (SELECT DISTINCT ON (asset_id) * FROM image_scans
                          WHERE %(a)s::int IS NULL OR asset_id = %(a)s ORDER BY asset_id, scanned_at DESC)
            SELECT l.asset_id, l.image_name, l.image_ref, l.image_digest, l.scanned_at, l.vuln_db_updated_at, l.trivy_version,
                   l.os_name, l.os_eosl, l.cnt_findings AS findings, l.cnt_critical AS critical, l.cnt_high AS high,
                   l.cnt_fixable AS fixable, f.unfixed, f.unfixed_critical, f.unfixed_not_in_last_scan
            FROM last l CROSS JOIN LATERAL (
                 SELECT count(DISTINCT vuln_ref) FILTER (WHERE last_scan_run_id = l.scan_run_id) AS unfixed,
                        count(DISTINCT vuln_ref) FILTER (WHERE last_scan_run_id = l.scan_run_id AND severity = 'CRITICAL') AS unfixed_critical,
                        count(DISTINCT vuln_ref) FILTER (WHERE last_scan_run_id <> l.scan_run_id) AS unfixed_not_in_last_scan
                 FROM image_findings WHERE asset_id = l.asset_id AND vuln_id IS NULL) f
            ORDER BY l.image_name""", {"a": asset_id})
        return cur.fetchall()


@router.get("/image-scans", summary="컨테이너 이미지마다 마지막 점검(시각·digest·취약점 DB 날짜·건수)")
def image_scans(request: Request, s: Session = Depends(deps.require_user)):
    return {"items": latest_image_scans(request, s)}


@router.get("/image-findings/unfixed", summary="수정본 없는 취약점(마지막 점검 기준) — 처리 건이 아니라 보기만 한다")
def unfixed_findings(request: Request, s: Session = Depends(deps.require_user),
                     asset_id: int | None = Query(None, ge=1), severity: Literal["HIGH", "CRITICAL"] | None = None,
                     page: int = Query(1, ge=1, le=10_000), page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE)):
    where, args = ["f.vuln_id IS NULL",
                   "f.last_scan_run_id = (SELECT i.scan_run_id FROM image_scans i WHERE i.asset_id = f.asset_id "
                   "ORDER BY i.scanned_at DESC LIMIT 1)"], []
    for col, val in (("f.asset_id", asset_id), ("f.severity", severity)):
        if val is not None:
            where.append(f"{col} = %s")
            args.append(val)
    # 한 줄 = 이미지 × 취약점 번호(처리 건을 세는 단위와 같게). 패키지는 묶어서 보여 준다
    group = (f"(SELECT f.asset_id, f.vuln_ref, min({sev_rank('f.severity')}) AS sev_no, max(f.cvss_score) AS cvss_score, "
             "max(f.title) AS title, min(f.published_date) AS published_date, min(f.first_seen_at) AS first_seen_at, "
             "string_agg(DISTINCT f.fix_status, ', ') AS fix_status, "
             "json_agg(json_build_object('type', f.pkg_type, 'name', f.pkg_name, 'installed', f.installed_version, "
             "'target', f.pkg_target, 'program', CASE WHEN f.target_pending THEN '?' ELSE nullif(regexp_replace(f.pkg_target, '^.*/', ''), '') END) "
             "ORDER BY f.pkg_type, f.pkg_name, f.pkg_target) AS packages "
             f"FROM image_findings f WHERE {' AND '.join(where)} GROUP BY f.asset_id, f.vuln_ref) g JOIN assets a ON a.asset_id = g.asset_id")
    return _list(request, s, "SELECT g.asset_id, a.asset_name, a.department, g.vuln_ref, "
                 "CASE g.sev_no WHEN 0 THEN 'CRITICAL' ELSE 'HIGH' END AS severity, g.cvss_score, g.title, g.published_date, "
                 "g.first_seen_at, g.fix_status, g.packages FROM " + group, group, [], args,
                 "g.sev_no, g.published_date DESC NULLS LAST, a.asset_name, g.vuln_ref", page, page_size)


@router.get("/assets/{asset_id}", summary="자산 하나")
def asset(asset_id: int, request: Request, s: Session = Depends(deps.require_user)):
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute(_ASSET_SELECT + " WHERE a.asset_id = %s", (asset_id,))
        row = cur.fetchone()
    if row is None:                                    # 없는 것과 볼 수 없는 것을 구별하지 않는다
        raise ApiError(404, "not_found", "자산이 없습니다.")
    if row["asset_type"] == "CONTAINER_IMAGE":         # 3-2: 마지막 점검(시각·digest·취약점 DB 날짜·건수)
        row["image_scan"] = next(iter(latest_image_scans(request, s, asset_id)), None)
    return row


@router.get("/assets/{asset_id}/vulnerabilities", summary="자산의 취약점")
def asset_vulnerabilities(asset_id: int, request: Request, s: Session = Depends(deps.require_user)):
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("SELECT 1 FROM assets WHERE asset_id = %s", (asset_id,))
        if cur.fetchone() is None:
            raise ApiError(404, "not_found", "자산이 없습니다.")
        cur.execute("""
            SELECT av.vuln_id, av.detected_date, av.status, av.observed_detail,
                   v.cve_id, v.finding_ref, v.source, v.severity, v.cvss_score, v.description, v.remediation,
                   c.state AS case_state, c.version AS case_version,
                   CASE WHEN c.state <> 'CLOSED' THEN c.due_date END AS due_date,
                   c.state <> 'CLOSED' AND fn_vuln_due_end(c.due_date) <= now() AS overdue, c.accepted_until
            FROM asset_vulnerabilities av LEFT JOIN fn_api_vulnerabilities() v ON v.vuln_id = av.vuln_id
                 LEFT JOIN vuln_cases c ON c.asset_id = av.asset_id AND c.vuln_id = av.vuln_id
            WHERE av.asset_id = %s ORDER BY v.cvss_score DESC NULLS LAST, av.vuln_id""", (asset_id,))
        return {"items": cur.fetchall()}


_EVENT_FROM = ("security_events e JOIN assets a ON a.asset_id = e.asset_id "
               "JOIN data_sources ds ON ds.source_code = e.source_code "
               "LEFT JOIN event_cases c ON c.event_id = e.event_id "
               "LEFT JOIN linux_auth_events le ON le.event_id = e.event_id")
_EVENT_SELECT = ("SELECT e.event_id, e.asset_id, a.asset_name, a.department, e.vuln_id, e.event_type, e.severity, "
                 "e.detected_at, e.status, e.description, e.source_code, ds.kind AS source_kind, "
                 # 3-4: lab = 실습용 자산(회사 사고가 아님), time_uncertain = 서버 시계가 멈췄거나 바뀌어 시각이 확실하지 않음
                 "a.is_lab AS lab, coalesce(le.time_uncertain, false) AS time_uncertain, c.state AS case_state, c.assignee_user_id, c.version AS case_version, "
                 # 기한(2-4): 기한이 없는 건은 has_deadline=false, due_at·overdue·due_soon 은 null
                 "c.has_deadline, CASE WHEN c.has_deadline THEN c.due_at END AS due_at, "
                 "CASE WHEN c.has_deadline THEN c.state <> 'CLOSED' AND c.due_at <= now() END AS overdue, "
                 "CASE WHEN c.has_deadline THEN c.state <> 'CLOSED' AND c.due_at > now() "
                 "     AND c.due_at <= now() + fn_deadline_due_soon() END AS due_soon "
                 "FROM " + _EVENT_FROM)
_DEADLINE_COLS = ("has_deadline", "due_at", "overdue", "due_soon")
CaseState = Literal["NEW", "ASSIGNED", "IN_PROGRESS", "PENDING_REVIEW", "CLOSED", "OPEN"]   # OPEN = 종료 아닌 것 전부


@router.get("/events", summary="이벤트 목록(최신순)")
def events(request: Request, s: Session = Depends(deps.require_user),
           severity: Severity | None = None,
           status: Literal["OPEN", "IN_PROGRESS", "RESOLVED"] | None = None,
           asset_id: int | None = Query(None, ge=1),
           event_type: str | None = Query(None, max_length=30),
           since: datetime | None = None, until: datetime | None = None,
           kind: Kind | None = Query(None, description="데이터 종류: real(수집한 실제, 기본) · example(예시) · synthetic(합성) · all(전부)"),
           sim: Literal["all", "exclude", "only"] | None = Query(None, description="옛 이름(3-1 전). exclude=real, all=all, only=synthetic"),
           case_state: CaseState | None = None,
           department: str | None = Query(None, max_length=50),
           assignee: str | None = Query(None, pattern=r"^(me|none|[1-9][0-9]{0,17})$",
                                        description="me(나) · none(담당자 없음) · 사용자 번호"),
           pending_review: bool = False,
           deadline: Literal["overdue", "due_soon", "urgent", "none", "any"] | None = Query(
               None, description="overdue(기한 초과) · due_soon(24시간 안) · urgent(초과 또는 24시간 안) · none(기한 없음) · any(기한 있음)"),
           closable: bool = Query(False, description="내가 지금 종료할 수 있는 건만(확인 대기 중 규칙상 내가 종료 가능)"),
           q: str | None = Query(None, max_length=100, description="글자 찾기: 번호(#12 또는 12) · 내용 · 종류 · 자산 이름"),
           sort: Literal["recent", "due"] = Query("recent", description="recent(최신순) · due(기한 급한 순, 같으면 긴급 먼저)"),
           page: int = Query(1, ge=1, le=10_000), page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE)):
    where, args = [], []
    if deadline == "overdue":
        where.append("c.has_deadline AND c.state <> 'CLOSED' AND c.due_at <= now()")
    elif deadline == "due_soon":
        where.append("c.has_deadline AND c.state <> 'CLOSED' AND c.due_at > now() AND c.due_at <= now() + fn_deadline_due_soon()")
    elif deadline == "urgent":
        where.append("c.has_deadline AND c.state <> 'CLOSED' AND c.due_at <= now() + fn_deadline_due_soon()")
    elif deadline == "none":
        where.append("NOT coalesce(c.has_deadline, false)")
    elif deadline == "any":
        where.append("c.has_deadline")
    if pending_review:
        case_state = "PENDING_REVIEW" if case_state in (None, "PENDING_REVIEW") else "__none__"
    if case_state == "__none__":
        where.append("false")
    elif case_state == "OPEN":
        where.append("c.state <> 'CLOSED'")
    elif case_state is not None:
        where.append("c.state = %s")
        args.append(case_state)
    if assignee == "me":
        where.append("c.assignee_user_id = %s")
        args.append(s.user_id)
    elif assignee == "none":
        where.append("c.assignee_user_id IS NULL")
    elif assignee is not None:
        where.append("c.assignee_user_id = %s")
        args.append(int(assignee))
    for col, val in (("e.severity", severity), ("e.status", status), ("e.asset_id", asset_id), ("e.event_type", event_type),
                     ("a.department", department)):
        if val is not None:
            where.append(f"{col} = %s")
            args.append(val)
    q = (q or "").strip()
    if q:
        cols = ["e.description", "e.event_type", "a.asset_name"]
        where.append("(" + " OR ".join(["e.event_id::text = %s", *(f"{c} ILIKE %s" for c in cols)]) + ")")
        args += [q.lstrip("#"), *[like(q)] * len(cols)]
    if since is not None:
        where.append("e.detected_at >= %s")
        args.append(since)
    if until is not None:
        where.append("e.detected_at < %s")
        args.append(until)
    if closable:
        where.append("c.state = 'PENDING_REVIEW' AND fn_case_can(c.event_id, 'CLOSE')")
    kind = resolve_kind(kind, sim)
    order = (f"c.due_at NULLS LAST, {sev_rank('e.severity')}, e.event_id" if sort == "due"
             else f"e.detected_at DESC, {sev_rank('e.severity')}, e.event_id DESC")
    out = _list(request, s, _EVENT_SELECT, _EVENT_FROM, where + kind_cond(kind), args, order, page, page_size)
    out["kind"] = kind
    # 같은 조건에서 종류만 다른 건수(빈 화면 안내·'예시 N건 숨김' 표시용). 종료 가능 거르기(건마다 규칙 함수)는 세지 않는다
    out["by_kind"] = None
    if not closable:
        with request.app.state.db.api_tx(s.token) as cur:
            cond = (" WHERE " + " AND ".join(where)) if where else ""
            cur.execute(f"SELECT ds.kind, count(*) AS n FROM {_EVENT_FROM}{cond} GROUP BY 1", args)
            got = {r["kind"]: r["n"] for r in cur.fetchall()}
        out["by_kind"] = {k: got.get(v, 0) for k, v in KIND_DB.items()}
    if out["items"]:
        with request.app.state.db.api_tx(s.token) as cur:
            n = routes_cases.names(cur, [i["assignee_user_id"] for i in out["items"]])
        for i in out["items"]:
            i["assignee"] = routes_cases.person(n, i.pop("assignee_user_id"))
    return out


@router.get("/events/{event_id}", summary="이벤트 하나 + 처리 상태·담당자·조치·이력·지금 할 수 있는 동작")
def event(event_id: int, request: Request, s: Session = Depends(deps.require_user)):
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute(_EVENT_SELECT + " WHERE e.event_id = %s", (event_id,))
        row = cur.fetchone()
        if row is None:
            raise ApiError(404, "not_found", "이벤트가 없습니다.")
        for k in ("case_state", "assignee_user_id", "case_version", *_DEADLINE_COLS):   # 상세는 case.deadline 에
            row.pop(k)
        row.update(routes_cases.case_detail(cur, event_id))
        row["log"] = _log_evidence(cur, event_id)
    return row


LOG_LINES_SHOWN = 200


def _log_evidence(cur, event_id: int) -> dict | None:
    """로그 규칙이 만든 이벤트의 근거(3-4): 언제부터 언제까지, 몇 번, 어떤 줄. 시각은 서버가 적은 원래 값이고 추정 범위는 따로 준다."""
    cur.execute("SELECT host, rule, parent_event_id, time_uncertain, first_at, last_at, earliest_at, latest_at, n_lines "
                "FROM linux_auth_events WHERE event_id = %s", (event_id,))
    log = cur.fetchone()
    if log is None:
        return None
    cur.execute("SELECT count(*) AS n FROM linux_auth_event_lines WHERE event_id = %s", (event_id,))
    log["lines_kept"] = cur.fetchone()["n"]
    cur.execute("SELECT * FROM (SELECT l.line_id, l.logged_at, l.received_at, l.earliest_at, l.latest_at, l.time_uncertain, l.kind, l.unknown_user, "
                "host(l.addr) AS addr, l.account, l.target, l.program, l.group_name, l.exe_confirmed, x.counted "
                "FROM linux_auth_event_lines x JOIN linux_auth_lines l ON l.line_id = x.line_id WHERE x.event_id = %s "
                "ORDER BY l.line_id DESC LIMIT %s) t ORDER BY line_id", (event_id, LOG_LINES_SHOWN))
    log["lines"] = cur.fetchall()
    return log


CLOCK_WARN_SEC = 60


@router.get("/linux-logs", summary="리눅스 로그 수집 상태(마지막 수집·꺼짐·실패·빠진 구간·시계 차이)")
def linux_logs(request: Request, s: Session = Depends(deps.require_user)):
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("SELECT s.host, g.asset_id, g.is_lab AS lab, s.status, s.status_reason, s.status_since, s.last_attempt_at, s.last_ok_at, "
                    "s.started_at, s.behind, s.clock_offset_sec, abs(s.clock_offset_sec) > %s AS clock_off, "
                    "(SELECT coalesce(sum(c.n_forged), 0) FROM linux_log_collections c WHERE c.host = s.host AND c.received_at > now() - interval '1 day') AS forged_24h, "
                    "(SELECT coalesce(sum(c.n_dropped), 0) FROM linux_log_collections c WHERE c.host = s.host AND c.received_at > now() - interval '1 day') AS dropped_24h "
                    "FROM linux_log_state s JOIN linux_log_sources g ON g.host = s.host ORDER BY s.host", (CLOCK_WARN_SEC,))
        items = cur.fetchall()
        for i in items:
            cur.execute("SELECT detected_at, from_at, to_at, reason FROM linux_log_gaps WHERE host = %s ORDER BY gap_id DESC LIMIT 5", (i["host"],))
            i["gaps"] = cur.fetchall()
    return {"items": items}


@router.get("/vulnerabilities", summary="취약점 기준 정보(+ 내가 볼 수 있는 자산 중 열린 수)")
def vulnerabilities(request: Request, s: Session = Depends(deps.require_user),
                    severity: Severity | None = None,
                    source: Literal["NVD", "SCAN", "MANUAL", "TRIVY"] | None = None,
                    page: int = Query(1, ge=1, le=10_000), page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE)):
    where, args = [], []
    if severity is not None:
        where.append("v.severity = %s")
        args.append(severity)
    if source is not None:
        where.append("v.source = %s")
        args.append(source)
    select = ("SELECT v.vuln_id, v.cve_id, v.finding_ref, v.source, v.severity, v.cvss_score, v.published_date, "
              "v.description, v.remediation, v.attack_tactic, v.attack_technique, v.attack_technique_name, "
              "(SELECT count(*) FROM asset_vulnerabilities av WHERE av.vuln_id = v.vuln_id AND av.status = 'OPEN') "
              "AS open_on_my_assets FROM fn_api_vulnerabilities() v")
    return _list(request, s, select, "fn_api_vulnerabilities() v", where, args,
                 "v.cvss_score DESC NULLS LAST, v.vuln_id", page, page_size)
