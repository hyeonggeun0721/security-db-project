"""
3-2 V063 이미지 점검 가져오기 — 스크래치 DB 에서만. fn_image_scan_import 를 svc_image_scan 으로 부르고 rollback 한다.
"""
import copy
import datetime as dt
import json
import time

import psycopg2
import pytest

from conftest import _connect
from test_event_cases_db import user
from test_service_roles import INSUFFICIENT_PRIVILEGE, assert_denied
from test_vuln_cases_db import kst_today, vcall, vcase, vhistory, vset_state

API, WORKER, PG = "security-db/api", "security-db/worker", "security-db/postgres"
UTC = dt.timezone.utc


def ts(days=0.0, minutes=0):
    return (dt.datetime.now(UTC) - dt.timedelta(days=days, minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def f(id="CVE-2099-0001", pkg="openssl", inst="1.0", fixed="1.1", sev="HIGH", **kw):
    return {"id": id, "pkg_type": "debian", "pkg_name": pkg, "installed": inst, "fixed": fixed, "severity": sev,
            "severity_source": "debian", "status": "fixed" if fixed else "affected", "cvss": 7.5, "title": f"{id} 제목",
            "published": "2099-01-02", **kw}


def img(findings=(), image=API, at=None, **kw):
    return {"image": image, "ref": f"{image}:2-2", "digest": "sha256:" + "a" * 64, "trivy_version": "0.77.0",
            "db_updated_at": ts(0.2), "scanned_at": at or ts(minutes=1), "os_name": "debian 12.5", "os_eosl": False,
            "os_packages": 100, "lang_packages": 5, "findings": list(findings), **kw}


def imp(cur, *images, confirm=(), batch=None):
    """svc_image_scan 으로 가져오기. (결과) 또는 (오류 코드, 문장)"""
    cur.execute("SAVEPOINT imp")
    cur.execute("SET LOCAL ROLE svc_image_scan")
    try:
        cur.execute("SELECT fn_image_scan_import(%s::jsonb, %s)",
                    (json.dumps(batch if batch is not None else {"format": 1, "images": list(images)}), list(confirm)))
        out = cur.fetchone()[0]
    except psycopg2.Error as e:
        cur.execute("ROLLBACK TO SAVEPOINT imp")
        return (e.pgcode, e.diag.message_primary)
    cur.execute("RESET ROLE")
    return out


def one(cur, sql, args=None):
    cur.execute(sql, args)
    r = cur.fetchone()
    return r[0] if r and len(r) == 1 else r


def key(cur, ref, image=API):
    return one(cur, "SELECT t.asset_id, v.vuln_id FROM image_scan_targets t, vulnerabilities v "
                    "WHERE t.image_name = %s AND coalesce(v.cve_id, v.finding_ref) = %s", (image, ref))


COUNTS = ("SELECT (SELECT count(*) FROM assets), (SELECT count(*) FROM scan_runs), (SELECT count(*) FROM image_scans), "
          "(SELECT count(*) FROM image_findings), (SELECT count(*) FROM vulnerabilities), (SELECT count(*) FROM asset_vulnerabilities), "
          "(SELECT count(*) FROM vuln_cases), (SELECT count(*) FROM vuln_case_history), (SELECT count(*) FROM audit_log)")


# ---------------------------------------------------------------------------
# 저장 모양
# ---------------------------------------------------------------------------
def test_first_import_creates_assets_cases_and_metadata(su):
    cur = su.cursor()
    out = imp(cur, img([f(), f("CVE-2099-0002", "zlib", fixed=None, sev="CRITICAL")]), img([f()], PG), img([], WORKER))
    assert out["new_cases"] == 2 and [i["image"] for i in out["images"]] == [API, PG, WORKER]
    cur.execute("SELECT a.asset_name, a.asset_type, a.department, a.source_code FROM assets a JOIN image_scan_targets t USING (asset_id) ORDER BY 1")
    assert cur.fetchall() == [(API, "CONTAINER_IMAGE", "개발팀", "trivy_image_scan"),
                              (PG, "CONTAINER_IMAGE", "인프라팀", "trivy_image_scan"),
                              (WORKER, "CONTAINER_IMAGE", "개발팀", "trivy_image_scan")]
    row = one(cur, "SELECT image_ref, image_digest, trivy_version, cnt_findings, cnt_critical, cnt_high, cnt_fixable, cnt_unfixed "
                   "FROM image_scans WHERE image_name = %s", (API,))
    assert row == (f"{API}:2-2", "sha256:" + "a" * 64, "0.77.0", 2, 1, 1, 1, 1)
    c = vcase(cur, key(cur, "CVE-2099-0001"))
    assert (c["state"], c["av_status"], c["due_date"]) == ("NEW", "OPEN", kst_today(cur) + dt.timedelta(days=30))
    # 수정본 없는 것은 발견 목록에만 — 취약점 기준 정보·처리 건을 만들지 않는다
    assert one(cur, "SELECT count(*) FROM vulnerabilities WHERE cve_id = 'CVE-2099-0002'") == 0
    assert one(cur, "SELECT vuln_id FROM image_findings WHERE vuln_ref = 'CVE-2099-0002'") is None


def test_same_asset_when_tag_and_digest_change(su):
    cur = su.cursor()
    imp(cur, img([f()], at=ts(2)))
    aid = key(cur, "CVE-2099-0001")[0]
    imp(cur, img([f()], ref=f"{API}:3-0", digest="sha256:" + "b" * 64))
    assert one(cur, "SELECT count(*), min(asset_id), max(asset_id) FROM image_scans WHERE image_name = %s", (API,)) == (2, aid, aid)


def test_importing_twice_changes_nothing(su):
    cur = su.cursor()
    batch = [img([f(), f("GHSA-aaaa-bbbb-cccc", "pip", pkg_type="python-pkg")]), img([f()], PG)]
    imp(cur, *batch)
    before = one(cur, COUNTS)
    cur.execute("SELECT * FROM vuln_cases ORDER BY 1, 2")
    cases = cur.fetchall()
    out = imp(cur, *batch)
    assert {i["result"] for i in out["images"]} == {"unchanged"} and out["new_cases"] == 0
    assert one(cur, COUNTS) == before
    cur.execute("SELECT * FROM vuln_cases ORDER BY 1, 2")
    assert cur.fetchall() == cases


def test_packages_of_one_vuln_share_one_case_in_fixed_order(su):
    """패키지 여러 개 → 처리 건 하나. 순서가 달라도 관측값 글자가 같다."""
    cur = su.cursor()
    fs = [f(pkg="libssl3"), f(pkg="openssl", fixed=None), f(pkg="Zed"), f(pkg="openssl", inst="0.9")]
    out = imp(cur, img(fs, at=ts(1)))
    assert out["new_cases"] == 1
    k = key(cur, "CVE-2099-0001")
    detail = one(cur, "SELECT observed_detail FROM asset_vulnerabilities WHERE (asset_id, vuln_id) = (%s, %s)", k)
    assert detail == "debian Zed 1.0\ndebian libssl3 1.0\ndebian openssl 0.9, 1.0"
    imp(cur, img(fs[::-1]))
    assert one(cur, "SELECT observed_detail FROM asset_vulnerabilities WHERE (asset_id, vuln_id) = (%s, %s)", k) == detail


def test_non_cve_id_and_existing_cve_not_overwritten(su):
    cur = su.cursor()
    cur.execute("INSERT INTO vulnerabilities (cve_id, description, cvss_score, severity, published_date) "
                "VALUES ('CVE-2099-0009', '원래 설명', 5.5, 'MEDIUM', '2098-01-01') RETURNING vuln_id")
    vid = cur.fetchone()[0]
    imp(cur, img([f("CVE-2099-0009", sev="CRITICAL", cvss=9.9), f("GHSA-aaaa-bbbb-cccc", "pip")]))
    assert one(cur, "SELECT description, cvss_score::float, severity, published_date::text, source FROM vulnerabilities WHERE vuln_id = %s",
               (vid,)) == ("원래 설명", 5.5, "MEDIUM", "2098-01-01", "NVD")
    assert key(cur, "CVE-2099-0009")[1] == vid and vcase(cur, key(cur, "CVE-2099-0009"))["state"] == "NEW"
    assert one(cur, "SELECT cve_id, finding_ref, source FROM vulnerabilities WHERE finding_ref = 'GHSA-aaaa-bbbb-cccc'") == \
        (None, "GHSA-aaaa-bbbb-cccc", "TRIVY")


def test_severity_follows_highest_current_image_for_rows_we_made(su):
    cur = su.cursor()
    imp(cur, img([f(sev="HIGH")], at=ts(2)), img([f(sev="HIGH")], PG, at=ts(2)))
    k = key(cur, "CVE-2099-0001")
    imp(cur, img([f(sev="CRITICAL", cvss=9.8)], PG, at=ts(1)))
    assert one(cur, "SELECT severity, cvss_score::float FROM vulnerabilities WHERE vuln_id = %s", (k[1],)) == ("CRITICAL", 9.8)
    assert vcase(cur, k)["due_date"] == kst_today(cur) + dt.timedelta(days=7)          # V055: 올라가면 줄어든다
    imp(cur, img([f(sev="HIGH")], PG))
    assert one(cur, "SELECT severity FROM vulnerabilities WHERE vuln_id = %s", (k[1],)) == "HIGH"
    assert vcase(cur, k)["due_date"] == kst_today(cur) + dt.timedelta(days=7)          # 내려가도 늘지 않는다


# ---------------------------------------------------------------------------
# 수정본 없음 → 생김, 사라짐·다시 나옴, 오탐
# ---------------------------------------------------------------------------
def test_unfixed_becomes_case_when_fix_appears(su):
    cur = su.cursor()
    assert imp(cur, img([f(fixed=None)], at=ts(20)))["new_cases"] == 0
    assert imp(cur, img([f(fixed="1.1")]))["new_cases"] == 1
    c = vcase(cur, key(cur, "CVE-2099-0001"))
    assert c["due_date"] == kst_today(cur) + dt.timedelta(days=30)                    # 처음 발견(20일 전)이 아니라 지금부터
    first, fix = one(cur, "SELECT first_seen_at < now() - interval '19 days', fix_first_seen_at > now() - interval '1 day' FROM image_findings")
    assert first and fix


def test_case_stays_tracked_when_fix_info_disappears_or_package_renamed(su):
    cur = su.cursor()
    imp(cur, img([f()], at=ts(2)))
    imp(cur, img([f(pkg="openssl-t64", fixed=None)]))
    k = key(cur, "CVE-2099-0001")
    assert vcase(cur, k)["last_scan_run_id"] == one(cur, "SELECT max(scan_run_id) FROM image_scans")
    assert one(cur, "SELECT count(*) FROM vuln_cases WHERE vuln_id = %s", (k[1],)) == 1


def missing_since(cur, tok, k):
    run = one(cur, "SELECT scan_run_id FROM asset_vulnerabilities WHERE (asset_id, vuln_id) = (%s, %s)", k)
    cur.execute("SET LOCAL ROLE svc_api")
    cur.execute("SELECT set_config('app.session', %s, true)", (tok,))
    out = one(cur, "SELECT fn_vcase_missing_since(%s, %s)", (k[0], run))
    cur.execute("RESET ROLE")
    return out


def test_disappeared_is_not_closed_and_rejected_scan_does_not_count(su):
    cur = su.cursor()
    _, tok = user(cur, "ANALYST")
    imp(cur, img([f(), f("CVE-2099-0002")], at=ts(3)))
    k = key(cur, "CVE-2099-0001")
    bad = imp(cur, img([f("CVE-2099-0002")], os_packages=0))                          # 실패한 점검
    assert bad[0] == "22023" and missing_since(cur, tok, k) is None
    out = imp(cur, img([f("CVE-2099-0002")], at=ts(1)))
    assert out["images"][0]["open_not_in_scan"] == 1
    assert vcase(cur, k)["state"] == "NEW" and missing_since(cur, tok, k) is not None
    imp(cur, img([f(), f("CVE-2099-0002")]))                                           # 다시 나옴(처리 중) → 기한 그대로
    assert missing_since(cur, tok, k) is None and vcase(cur, k)["state"] == "NEW"


def test_fixed_then_found_again_reopens(su):
    cur = su.cursor()
    uid, _ = user(cur, "ANALYST")
    imp(cur, img([f()], at=ts(2)))
    k = key(cur, "CVE-2099-0001")
    vset_state(cur, k, "CLOSED", closer=uid, reason="FIXED")
    imp(cur, img([f()]))
    assert vcase(cur, k)["state"] == "NEW" and vhistory(cur, k)[-1][4] == "redetected_after_fix"


def test_false_positive_kept_until_installed_version_changes(su):
    cur = su.cursor()
    uid, tok = user(cur, "ADMIN")
    imp(cur, img([f(), f(pkg="libssl3")], at=ts(3)))
    k = key(cur, "CVE-2099-0001")
    detail = one(cur, "SELECT observed_detail FROM asset_vulnerabilities WHERE (asset_id, vuln_id) = (%s, %s)", k)
    vset_state(cur, k, "CLOSED", closer=uid, reason="FALSE_POSITIVE")
    cur.execute("UPDATE vuln_cases SET closed_observed_detail = %s WHERE (asset_id, vuln_id) = (%s, %s)", (detail, *k))
    imp(cur, img([f(pkg="libssl3", fixed="1.1.2"), f(fixed="1.1.1")], at=ts(2)))       # 순서·고친 버전 글자만 바뀜
    assert vcase(cur, k)["state"] == "CLOSED" and vhistory(cur, k)[-1][4] == "false_positive_kept"
    imp(cur, img([f(inst="1.0.5"), f(pkg="libssl3")]))                                  # 설치된 버전이 바뀜
    assert vcase(cur, k)["state"] == "NEW" and vhistory(cur, k)[-1][4] == "redetected_detail_changed"


# ---------------------------------------------------------------------------
# 거부 — 하나라도 거부되면 아무것도 안 남는다
# ---------------------------------------------------------------------------
BAD = {
    "예상하지 않은 이미지": lambda: img([f()], "other/app"),
    "태그가 이름과 다름": lambda: img([f()], ref="security-db/apix:1"),
    "digest": lambda: img([f()], digest="abc"),
    "OS 를 알아보지 못함": lambda: img([f()], os_name=None),
    "결과가 비었음": lambda: img([f()], os_packages=0),
    "취약점 DB 가 너무 오래됨": lambda: img([f()], db_updated_at=ts(8)),
    "미래": lambda: img([f()], at=ts(-1)),
    "시각 형식": lambda: img([f()], at="2026-01-01 00:00:00"),
    "findings": lambda: img([]) | {"findings": {"a": 1}},
    "installed 가 없음": lambda: img([f(inst="")]),
    "등급": lambda: img([f(sev="LOW")]),
    "번호 형식": lambda: img([f("CVE-20-1")]),
    "번호 형식이": lambda: img([f("EXAMPLE-01")]),
    "너무 김": lambda: img([f(pkg="x" * 201)]),
    "CVSS": lambda: img([f(cvss=11)]),
    "title 형식": lambda: img([f(title={"a": 1})]),
}


@pytest.mark.parametrize("why", BAD)
def test_rejects_and_leaves_nothing(su, why):
    cur = su.cursor()
    before = one(cur, COUNTS)
    code, msg = imp(cur, img([f()], PG), img([f()], WORKER), BAD[why]())               # 앞 두 이미지는 멀쩡하다
    assert code == "22023" and why in msg
    assert one(cur, COUNTS) == before


@pytest.mark.parametrize("batch", [None, [], {"format": 2, "images": []}, {"format": 1, "images": []}, {"format": 1}])
def test_rejects_wrong_shape(su, batch):
    code, msg = imp(su.cursor(), batch=batch if batch is not None else "x")
    assert code == "22023" and "형식이 다름" in msg


def test_rejects_same_image_twice_older_and_changed_same_time(su):
    cur = su.cursor()
    assert "두 번" in imp(cur, img([f()]), img([f()]))[1]
    at = ts(1)
    imp(cur, img([f()], at=at))
    assert "오래된 결과" in imp(cur, img([f()], at=ts(2)))[1]
    assert "내용이 다름" in imp(cur, img([f("CVE-2099-0002")], at=at))[1]


def test_sudden_zero_needs_confirmation(su):
    cur = su.cursor()
    imp(cur, img([f(f"CVE-2099-{i:04d}") for i in range(10)], at=ts(2)), img([f()], PG, at=ts(2)))
    code, msg = imp(cur, img([]))
    assert code == "22023" and "갑자기 0건" in msg
    assert imp(cur, img([]), confirm=[PG])[0] == "22023"                               # 다른 이미지를 확인한 것은 소용없다
    assert imp(cur, img([], PG))["images"][0]["result"] == "imported"                  # 원래 적었으면(1건) 확인 없이
    out = imp(cur, img([]), confirm=[API])
    assert out["images"][0]["open_cases"] == 10 and out["images"][0]["open_not_in_scan"] == 10


def test_failure_in_the_middle_leaves_nothing(su):
    """발견 목록까지 쓴 뒤 처리 건을 만들다 실패해도 전부 되돌아간다."""
    cur = su.cursor()
    cur.execute("CREATE FUNCTION pg_temp.boom() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
                "IF (SELECT count(*) FROM vuln_cases WHERE last_scan_run_id IS NOT NULL) >= 2 THEN RAISE EXCEPTION 'boom'; END IF; RETURN NULL; END $$")
    cur.execute("CREATE TRIGGER zz_boom AFTER INSERT ON asset_vulnerabilities FOR EACH ROW EXECUTE FUNCTION pg_temp.boom()")
    before = one(cur, COUNTS)
    assert imp(cur, img([f(f"CVE-2099-{i:04d}") for i in range(5)]))[1] == "boom"
    assert one(cur, COUNTS) == before


def test_outside_text_is_cleaned_and_cut(su):
    cur = su.cursor()
    imp(cur, img([f(title="a\x07b\u202ec\u200b\n<script>" + "가" * 500, fixed="1.1\r\n")]))
    title, fixed = one(cur, "SELECT title, fixed_version FROM image_findings")
    assert title.startswith("a b c <script>") and len(title) == 300 and fixed == "1.1"


# ---------------------------------------------------------------------------
# 권한
# ---------------------------------------------------------------------------
def test_svc_image_scan_can_only_run_the_import(su):
    cur = su.cursor()
    assert one(cur, "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolcanlogin FROM pg_roles WHERE rolname = 'svc_image_scan'") == \
        (False, False, False, False, True)
    cur.execute("SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' "
                "AND c.relkind IN ('r','v','m','p') AND has_any_column_privilege('svc_image_scan', c.oid, 'SELECT, INSERT, UPDATE')")
    assert cur.fetchall() == []
    cur.execute("SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' "
                "AND p.proname LIKE 'fn\\_%image%' AND has_function_privilege('svc_image_scan', p.oid, 'EXECUTE')")
    assert cur.fetchall() == [("fn_image_scan_import",)]


@pytest.mark.parametrize("sql", [
    "SELECT 1 FROM image_findings", "INSERT INTO image_scan_targets VALUES ('x', '개발팀', 1)",
    "UPDATE vuln_cases SET state = 'CLOSED'", "DELETE FROM asset_vulnerabilities", "UPDATE vulnerabilities SET severity = 'LOW'",
    "INSERT INTO assets (asset_name, asset_type, source_code) VALUES ('x', 'CONTAINER_IMAGE', 'trivy_image_scan')",
    "SELECT fn_image_scan_rows('x', '[]')", "SELECT fn_audit_chain_lock_now()",
])
def test_svc_image_scan_denied(su, sql):
    assert_denied(su, "svc_image_scan", sql)


@pytest.mark.parametrize("role", ["svc_api", "svc_kisa_import", "svc_event_ingest", "security_admin", "svc_healthcheck"])
def test_others_cannot_import(su, role):
    cur = su.cursor()
    cur.execute(f"SET LOCAL ROLE {role}")
    with pytest.raises(psycopg2.errors.InsufficientPrivilege) as e:
        cur.execute("SELECT fn_image_scan_import('{}'::jsonb)")
    assert e.value.pgcode == INSUFFICIENT_PRIVILEGE


def test_rls_other_department_sees_nothing(su):
    cur = su.cursor()
    imp(cur, img([f(), f("CVE-2099-0002", fixed=None)]), img([f()], PG))
    for role, dept, images in (("DEPT_USER", "개발팀", [API]), ("DEPT_USER", "인프라팀", [PG]), ("DEPT_USER", "영업팀", []),
                               ("ANALYST", None, [API, PG])):
        _, tok = user(cur, role, dept)
        cur.execute("SET LOCAL ROLE svc_api")
        cur.execute("SELECT set_config('app.session', %s, true)", (tok,))
        cur.execute("SELECT image_name FROM image_scans ORDER BY 1")
        assert [r[0] for r in cur.fetchall()] == images
        cur.execute("SELECT count(DISTINCT asset_id) FROM image_findings")
        assert cur.fetchone()[0] == len(images)
        cur.execute("RESET ROLE")


# ---------------------------------------------------------------------------
# 다른 처리를 막는 시간 — 진짜 연결 둘로 잰다
# ---------------------------------------------------------------------------
def test_large_import_blocks_others_briefly(lock_scratch_db, capsys):
    """이미지 3개 × 300건(처리 건 450)을 넣는 동안, 다른 연결이 감사 체인 잠금을 기다린 가장 긴 시간."""
    import threading
    imgs = [img([f(f"CVE-2098-{i:05d}", fixed="2" if i % 2 else None) for i in range(300)], n) for n in (API, WORKER, PG)]
    waits, stop, ready = [], threading.Event(), threading.Event()

    def other():
        c = _connect(lock_scratch_db)
        c.autocommit = True
        with c.cursor() as k:
            while not stop.is_set():
                t0 = time.monotonic()
                k.execute("UPDATE deadline_settings SET value = value")               # 감사 대상 쓰기 = 체인 잠금
                waits.append(time.monotonic() - t0)
                ready.set()
                time.sleep(0.005)
        c.close()

    th = threading.Thread(target=other)
    th.start()
    assert ready.wait(10)
    conn = _connect(lock_scratch_db)
    try:
        with conn.cursor() as cur:
            t0 = time.monotonic()
            out = imp(cur, *copy.deepcopy(imgs))
            conn.commit()
            took = time.monotonic() - t0
            time.sleep(0.05)
    finally:
        stop.set()
        th.join(30)
        conn.close()
    assert out["new_cases"] == 450
    with capsys.disabled():
        print(f"\n[이미지 점검 가져오기] 900줄·처리 건 450: {took:.2f}초, 다른 쓰기가 기다린 최대 {max(waits):.2f}초")
    assert max(waits) < 5
