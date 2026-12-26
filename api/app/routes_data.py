"""JSON: 자산·이벤트·취약점 **조회**(쓰기는 2-3·2-4). 어떤 행이 보이는지는 DB 의 RLS(svc_api 정책)가 정한다 —
여기서는 부서 조건을 붙이지 않는다. 자산 IP 는 fn_api_asset_ip()(부서 담당자에게는 NULL), 취약점 기준 정보는
fn_api_vulnerabilities()(V053, 부서 담당자에게는 자기 자산과 연결된 것만).
SQL 문장은 고정 조각만 이어 붙이고 값은 모두 바인드 파라미터로 넘긴다."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request

from . import deps
from .deps import ApiError
from .services import Session

router = APIRouter(prefix="/api/v1", tags=["data"])

MAX_PAGE_SIZE = 100
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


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
           asset_type: Literal["SERVER", "NETWORK", "APPLICATION", "DATABASE", "ENDPOINT"] | None = None,
           page: int = Query(1, ge=1, le=10_000), page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE)):
    where, args = [], []
    if department is not None:
        where.append("a.department = %s")
        args.append(department)
    if asset_type is not None:
        where.append("a.asset_type = %s")
        args.append(asset_type)
    return _list(request, s, _ASSET_SELECT, "assets a", where, args, "a.asset_id", page, page_size)


@router.get("/assets/{asset_id}", summary="자산 하나")
def asset(asset_id: int, request: Request, s: Session = Depends(deps.require_user)):
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute(_ASSET_SELECT + " WHERE a.asset_id = %s", (asset_id,))
        row = cur.fetchone()
    if row is None:                                    # 없는 것과 볼 수 없는 것을 구별하지 않는다
        raise ApiError(404, "not_found", "자산이 없습니다.")
    return row


@router.get("/assets/{asset_id}/vulnerabilities", summary="자산의 취약점")
def asset_vulnerabilities(asset_id: int, request: Request, s: Session = Depends(deps.require_user)):
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute("SELECT 1 FROM assets WHERE asset_id = %s", (asset_id,))
        if cur.fetchone() is None:
            raise ApiError(404, "not_found", "자산이 없습니다.")
        cur.execute("""
            SELECT av.vuln_id, av.detected_date, av.status, av.observed_detail,
                   v.cve_id, v.finding_ref, v.source, v.severity, v.cvss_score, v.description, v.remediation
            FROM asset_vulnerabilities av LEFT JOIN fn_api_vulnerabilities() v ON v.vuln_id = av.vuln_id
            WHERE av.asset_id = %s ORDER BY v.cvss_score DESC NULLS LAST, av.vuln_id""", (asset_id,))
        return {"items": cur.fetchall()}


_EVENT_SELECT = ("SELECT e.event_id, e.asset_id, a.asset_name, a.department, e.vuln_id, e.event_type, e.severity, "
                 "e.detected_at, e.status, e.description FROM security_events e JOIN assets a ON a.asset_id = e.asset_id")


@router.get("/events", summary="이벤트 목록(최신순)")
def events(request: Request, s: Session = Depends(deps.require_user),
           severity: Severity | None = None,
           status: Literal["OPEN", "IN_PROGRESS", "RESOLVED"] | None = None,
           asset_id: int | None = Query(None, ge=1),
           event_type: str | None = Query(None, max_length=30),
           since: datetime | None = None, until: datetime | None = None,
           sim: Literal["all", "exclude", "only"] = "all",
           page: int = Query(1, ge=1, le=10_000), page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE)):
    where, args = [], []
    for col, val in (("e.severity", severity), ("e.status", status), ("e.asset_id", asset_id), ("e.event_type", event_type)):
        if val is not None:
            where.append(f"{col} = %s")
            args.append(val)
    if since is not None:
        where.append("e.detected_at >= %s")
        args.append(since)
    if until is not None:
        where.append("e.detected_at < %s")
        args.append(until)
    if sim == "exclude":
        where.append("coalesce(e.description, '') NOT LIKE '[SIM]%%'")
    elif sim == "only":
        where.append("e.description LIKE '[SIM]%%'")
    return _list(request, s, _EVENT_SELECT, "security_events e JOIN assets a ON a.asset_id = e.asset_id",
                 where, args, "e.detected_at DESC, e.event_id DESC", page, page_size)


@router.get("/events/{event_id}", summary="이벤트 하나 + 조치 기록")
def event(event_id: int, request: Request, s: Session = Depends(deps.require_user)):
    with request.app.state.db.api_tx(s.token) as cur:
        cur.execute(_EVENT_SELECT + " WHERE e.event_id = %s", (event_id,))
        row = cur.fetchone()
        if row is None:
            raise ApiError(404, "not_found", "이벤트가 없습니다.")
        cur.execute("SELECT response_id, staff_id, action_taken, action_date, status FROM responses "
                    "WHERE event_id = %s ORDER BY action_date, response_id", (event_id,))
        row["responses"] = cur.fetchall()
    return row


@router.get("/vulnerabilities", summary="취약점 기준 정보(+ 내가 볼 수 있는 자산 중 열린 수)")
def vulnerabilities(request: Request, s: Session = Depends(deps.require_user),
                    severity: Severity | None = None,
                    source: Literal["NVD", "SCAN", "MANUAL"] | None = None,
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
