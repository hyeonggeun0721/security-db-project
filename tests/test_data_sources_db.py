"""
3-1 V061 데이터 출처 — 수집(실제) / 예시 / 합성.
  - 출처 없이 넣으면 실패(기본값 없음), 넣은 뒤 출처를 바꾸면 실패(superuser 포함)
  - 넣는 계정은 자기 출처로만(svc_event_ingest = 합성 + '[SIM]', svc_kisa_import = KISA 점검 자산)
  - 출처 목록은 바꾸거나 지울 수 없음
  - 마이그레이션 시드(손으로 쓴 예시)는 예시로, 처리 기한 없음
"""
import psycopg2
import pytest

from test_service_roles import assert_denied, run_as


def _asset_et(cur):
    cur.execute("SELECT min(asset_id) FROM assets")
    a = cur.fetchone()[0]
    cur.execute("SELECT min(event_type_name) FROM event_types")
    return a, cur.fetchone()[0]


def test_insert_without_source_fails_even_for_superuser(su):
    cur = su.cursor()
    a, et = _asset_et(cur)
    with pytest.raises(psycopg2.errors.NotNullViolation):
        cur.execute("INSERT INTO security_events (asset_id, event_type, severity, description) VALUES (%s, %s, 'LOW', 'x')",
                    (a, et))
    su.rollback()
    with pytest.raises(psycopg2.errors.NotNullViolation):
        cur.execute("INSERT INTO assets (asset_name, asset_type, department, importance_level) "
                    "SELECT 'pytest-no-src', 'SERVER', department, importance_level FROM assets LIMIT 1")
    su.rollback()
    cur.execute("SELECT column_default FROM information_schema.columns WHERE table_name IN ('security_events', 'assets') "
                "AND column_name = 'source_code'")
    assert [r[0] for r in cur.fetchall()] == [None, None]


def test_source_cannot_change_after_insert(su):
    cur = su.cursor()
    cur.execute("SELECT min(event_id) FROM security_events")
    eid = cur.fetchone()[0]
    for tbl, key, val in (("security_events", "event_id", eid),
                          ("assets", "asset_id", None)):
        if val is None:
            cur.execute("SELECT min(asset_id) FROM assets")
            val = cur.fetchone()[0]
        with pytest.raises(psycopg2.errors.InsufficientPrivilege) as ei:
            cur.execute(f"UPDATE {tbl} SET source_code = 'kisa_u_scan' WHERE {key} = %s", (val,))
        assert "바꿀 수 없습니다" in str(ei.value)
        su.rollback()
    # 같은 값으로 두는 UPDATE(다른 열 수정)는 그대로 된다
    cur.execute("UPDATE security_events SET source_code = source_code, status = status WHERE event_id = %s", (eid,))
    su.rollback()


def test_data_sources_list_is_frozen(su):
    cur = su.cursor()
    for st in ("UPDATE data_sources SET kind = 'COLLECTED' WHERE source_code = 'example_seed'",
               "UPDATE data_sources SET writer_role = 'svc_api' WHERE source_code = 'kisa_u_scan'",
               "DELETE FROM data_sources WHERE source_code = 'example_seed'",
               "TRUNCATE data_sources CASCADE"):
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute(st)
        su.rollback()
    for role in ("svc_api", "svc_event_ingest", "svc_kisa_import", "security_admin"):
        assert_denied(su, role, "INSERT INTO data_sources (source_code, kind, label, description) "
                                "VALUES ('fake_real', 'COLLECTED', 'x', 'x')")


def _ev(src, desc="[SIM] pytest 출처"):
    return ("INSERT INTO security_events (asset_id, event_type, severity, description, detected_at, source_code) "
            "SELECT min(asset_id), (SELECT min(event_type_name) FROM event_types), 'LOW', "
            f"'{desc}', now(), '{src}' FROM assets")


@pytest.mark.parametrize("role,src,desc", [
    ("svc_event_ingest", "kisa_u_scan", "[SIM] x"),          # 남의 출처
    ("svc_event_ingest", "example_seed", "[SIM] x"),         # 예시로 위장
    ("svc_event_ingest", "pytest_collected", "[SIM] x"),     # 수집으로 위장
    ("security_admin", "synthetic_generator", "[SIM] x"),    # 사람 계정은 어느 출처로도 못 넣음
    ("security_admin", "example_seed", "x"),
    ("security_analyst", "synthetic_generator", "[SIM] x"),
])
def test_event_writer_only_own_source(su, role, src, desc):
    with pytest.raises(psycopg2.errors.InsufficientPrivilege):
        run_as(su, role, _ev(src, desc))


def test_svc_event_ingest_needs_both_synthetic_source_and_sim_text(su):
    run_as(su, "svc_event_ingest", _ev("synthetic_generator"))           # 통과(예외 없음)
    with pytest.raises(psycopg2.errors.InsufficientPrivilege) as ei:
        run_as(su, "svc_event_ingest", _ev("synthetic_generator", "태그 없는 설명"))
    assert "row-level security" in str(ei.value).lower()


@pytest.mark.parametrize("src,ok", [("kisa_u_scan", True), ("example_seed", False), ("synthetic_generator", False)])
def test_kisa_import_asset_only_own_source(su, src, ok):
    cur = su.cursor()
    cur.execute("SELECT department, importance_level FROM assets LIMIT 1")
    dept, imp = cur.fetchone()
    su.rollback()
    st = ("INSERT INTO assets (asset_name, asset_type, ip_address, department, importance_level, source_code) "
          f"VALUES ('pytest-src-{src}', 'SERVER', NULL, '{dept}', {imp}, '{src}') RETURNING asset_id")
    if ok:
        assert run_as(su, "svc_kisa_import", st)
    else:
        assert_denied(su, "svc_kisa_import", st)
    assert_denied(su, "security_admin", st)                    # 사람 계정은 자산도 못 넣음(writer 아님)


def test_seed_rows_are_examples_without_deadline(su):
    """마이그레이션 시드(V001·V009·V034)는 예시. 자산 14개도 예시. 예시·합성에는 처리 기한이 없다."""
    cur = su.cursor()
    cur.execute("SELECT count(*), count(*) FILTER (WHERE description LIKE '[SIM]%%') FROM security_events "
                "WHERE source_code = 'example_seed'")
    assert cur.fetchone() == (42, 0)
    cur.execute("SELECT source_code, count(*) FROM assets WHERE asset_name NOT LIKE 'pytest%%' GROUP BY 1")
    assert dict(cur.fetchall()).get("example_seed") == 14
    cur.execute("SELECT count(*) FROM event_cases c JOIN security_events e USING (event_id) "
                "JOIN data_sources s USING (source_code) WHERE s.kind <> 'COLLECTED' AND c.has_deadline")
    assert cur.fetchone()[0] == 0
    # 손으로 적은 자산×취약점은 scan_run_id 가 없다 → 화면에서 '예시'
    cur.execute("SELECT count(*) FROM asset_vulnerabilities WHERE scan_run_id IS NULL")
    assert cur.fetchone()[0] > 0


def test_example_and_synthetic_get_no_deadline_collected_does(su):
    cur = su.cursor()
    out = {}
    for src, desc in (("example_seed", "예시"), ("synthetic_generator", "[SIM] 합성"), ("pytest_collected", "[SIM] 글자만")):
        cur.execute(_ev(src, desc).replace("'LOW'", "'CRITICAL'") + " RETURNING event_id")
        eid = cur.fetchone()[0]
        cur.execute("SELECT has_deadline FROM event_cases WHERE event_id = %s", (eid,))
        out[src] = cur.fetchone()[0]
    su.rollback()
    assert out == {"example_seed": False, "synthetic_generator": False, "pytest_collected": True}
