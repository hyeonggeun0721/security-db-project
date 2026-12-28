"""
3-2 V062 예시 취약점 12건의 CVE 번호 떼기 — 스크래치 DB 에서만.
이미 V062 가 적용된 스크래치 DB 를 트랜잭션 안에서 V061 상태로 되돌린 뒤(보관 표로) V062 본문을 다시 돌려 앞뒤를 비교한다.
"""
import re

import psycopg2
import pytest

from conftest import PROJECT_ROOT
from test_event_cases_db import user

OLD = {"EXAMPLE-01": "CVE-2025-0001", "EXAMPLE-05": "CVE-2025-0210", "EXAMPLE-12": "CVE-2025-0491"}


def body():
    """V062 본문(검증절·BEGIN/COMMIT 제외 — 시험 트랜잭션 안에서 돌린다)."""
    text = (PROJECT_ROOT / "sql" / "V062__example_vuln_ids.sql").read_text(encoding="utf-8").split("-- @migrate:verify")[0]
    text = re.sub(r"^(BEGIN|COMMIT);$", "", text, flags=re.M)
    return text


def undo(cur):
    """보관 표로 V061 상태를 되살린다 — 되돌릴 수 있음의 확인이기도 하다."""
    cur.execute("UPDATE vulnerabilities v SET cve_id = a.old_cve_id, finding_ref = NULL, source = a.old_source "
                "FROM example_vuln_cve_archive a WHERE a.vuln_id = v.vuln_id")
    assert cur.rowcount == 12
    cur.execute("INSERT INTO nvd_cve_details SELECT (jsonb_populate_record(NULL::nvd_cve_details, a.nvd_detail)).* "
                "FROM example_vuln_cve_archive a WHERE a.nvd_detail IS NOT NULL")
    cur.execute("DROP TABLE example_vuln_cve_archive")


def rerun(cur):
    cur.execute("DROP TABLE IF EXISTS _v062_map, _v062_before, _v062_after")
    cur.execute(body())


CASES = ("SELECT v.vuln_id, c.asset_id, v.severity, v.cvss_score, c.state, c.assignee_user_id, c.close_reason, c.accepted_until, "
         "c.due_date, c.due_period_days, c.due_tier, c.due_epss_bump, c.cycle_opened_at, c.version, av.status, av.detected_date "
         "FROM vuln_cases c JOIN vulnerabilities v USING (vuln_id) JOIN asset_vulnerabilities av USING (asset_id, vuln_id) "
         "ORDER BY 1, 2")
HIST = "SELECT * FROM vuln_case_history ORDER BY history_id"


def rows(cur, sql):
    cur.execute(sql)
    return cur.fetchall()


def test_twelve_examples_have_no_cve(su):
    cur = su.cursor()
    cur.execute("SELECT finding_ref, cve_id, source FROM vulnerabilities WHERE finding_ref LIKE 'EXAMPLE-%' ORDER BY 1")
    got = cur.fetchall()
    assert [r[0] for r in got] == [f"EXAMPLE-{i:02d}" for i in range(1, 13)]
    assert all(r[1] is None and r[2] == "MANUAL" for r in got)
    cur.execute("SELECT finding_ref, old_cve_id FROM example_vuln_cve_archive")
    arch = dict(cur.fetchall())
    assert len(arch) == 12 and {k: arch[k] for k in OLD} == OLD


def test_cases_deadlines_history_unchanged_and_nvd_archived(su):
    """처리 중·종료·위험 수용·EPSS 로 앞당겨진 건이 섞여 있어도 상태·기한·이력이 그대로."""
    cur = su.cursor()
    undo(cur)
    uid, _ = user(cur, "ANALYST")
    # 예시 하나에 EPSS 상위 → 기한이 줄어든다(트리거). 나머지는 처리 상태를 섞는다
    cur.execute("INSERT INTO nvd_cve_details (cve_id, nvd_status, nvd_cvss_score, nvd_severity, epss_score, epss_percentile) "
                "SELECT cve_id, 'SYNCED', 5.0, 'MEDIUM', 0.9, 0.99 FROM vulnerabilities WHERE cve_id LIKE 'CVE-2025-0%%' "
                "ON CONFLICT (cve_id) DO UPDATE SET epss_percentile = 0.99")
    cur.execute("SELECT c.asset_id, c.vuln_id FROM vuln_cases c JOIN vulnerabilities v USING (vuln_id) "
                "WHERE v.cve_id IS NOT NULL AND c.state = 'NEW' ORDER BY 1, 2 LIMIT 2")
    a, b = cur.fetchall()
    cur.execute("UPDATE vuln_cases SET state = 'ASSIGNED', assignee_user_id = %s WHERE (asset_id, vuln_id) = (%s, %s)", (uid, *a))
    cur.execute("UPDATE vuln_cases SET state = 'CLOSED', close_reason = 'RISK_ACCEPTED', accepted_until = current_date + 20, "
                "closed_by = %s, closed_at = now() WHERE (asset_id, vuln_id) = (%s, %s)", (uid, *b))
    # 실제 CVE 를 예시 자산에 붙인 건(운영 46·47 과 같은 모양)
    cur.execute("INSERT INTO vulnerabilities (cve_id, description, cvss_score, severity) VALUES ('CVE-2021-44228', 'x', 10.0, 'CRITICAL') "
                "RETURNING vuln_id")
    real = cur.fetchone()[0]
    cur.execute("INSERT INTO asset_vulnerabilities (asset_id, vuln_id) VALUES (%s, %s)", (a[0], real))
    cur.execute("INSERT INTO nvd_cve_details (cve_id, epss_percentile) VALUES ('CVE-2021-44228', 0.999)")

    before, hist = rows(cur, CASES), rows(cur, HIST)
    assert any(r[11] for r in before), "EPSS 로 앞당겨진 건이 시험에 있어야 한다"
    rerun(cur)
    assert rows(cur, CASES) == before
    assert rows(cur, HIST) == hist
    cur.execute("SELECT cve_id, finding_ref FROM vulnerabilities WHERE vuln_id = %s", (real,))
    assert cur.fetchone() == ("CVE-2021-44228", None)
    # 동기화 대상·뷰에서 빠지고, 받아 둔 값은 보관 표에만
    cur.execute("SELECT cve_id FROM vulnerabilities WHERE cve_id LIKE 'CVE-2025-0%%'")
    assert cur.fetchall() == []
    cur.execute("SELECT cve_id FROM nvd_cve_details")
    assert cur.fetchall() == [("CVE-2021-44228",)]
    cur.execute("SELECT count(*) FROM vw_cvss_nvd_mismatch WHERE cve_id LIKE 'CVE-2025-0%%'")
    assert cur.fetchone()[0] == 0
    cur.execute("SELECT count(*) FROM example_vuln_cve_archive WHERE (nvd_detail ->> 'epss_percentile')::numeric = 0.99")
    assert cur.fetchone()[0] == 12


@pytest.mark.parametrize("change", [
    "UPDATE vulnerabilities SET description = description || ' (수정)' WHERE cve_id = 'CVE-2025-0333'",
    "UPDATE vulnerabilities SET cve_id = 'CVE-2025-90333' WHERE cve_id = 'CVE-2025-0333'",
    "UPDATE vulnerabilities SET finding_ref = 'EXAMPLE-77' WHERE vuln_id = (SELECT max(vuln_id) FROM vulnerabilities)",
])
def test_stops_when_data_differs(su, change):
    cur = su.cursor()
    undo(cur)
    cur.execute(change)
    with pytest.raises(psycopg2.errors.RaiseException, match="V062"):
        rerun(cur)


def test_archive_is_not_readable_by_services(su):
    # svc_backup 은 백업(pg_dump)용으로 모든 표를 읽는 계정이라 예외
    cur = su.cursor()
    cur.execute("SELECT r.rolname FROM pg_roles r WHERE NOT r.rolsuper AND r.rolname <> 'svc_backup' AND r.rolname NOT LIKE 'pg\\_%' "
                "AND has_any_column_privilege(r.rolname, 'example_vuln_cve_archive', 'SELECT, INSERT, UPDATE')")
    assert cur.fetchall() == []


def test_mismatch_view_names_vulns_without_cve(su):
    cur = su.cursor()
    cur.execute("UPDATE vulnerabilities SET cvss_score = 1.0 WHERE finding_ref = 'EXAMPLE-01'")
    cur.execute("SELECT ref_code FROM vw_cvss_severity_mismatch WHERE source_table = 'vulnerabilities'")
    assert ("EXAMPLE-01",) in cur.fetchall()
