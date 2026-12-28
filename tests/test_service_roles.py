"""
V039 잡별 최소권한 서비스 role — 스크래치 DB(테스트 전용 클러스터)에서만 돈다.

각 role 로 SET LOCAL ROLE 한 뒤
  - 그 잡의 스크립트가 실제로 쓰는 SQL(같은 형태: upsert·RETURNING·ON CONFLICT)은 성공하고
  - 다른 테이블 쓰기 / DELETE / DDL / 감사로그 수정 / role 생성은 InsufficientPrivilege(42501)로 거부되는지
확인한다. 모든 작업은 rollback 되어 데이터가 남지 않는다.
"""
import psycopg2
import psycopg2.errors
import pytest
from psycopg2 import sql

INSUFFICIENT_PRIVILEGE = "42501"

SERVICE_ROLES = [
    "svc_threatlink", "svc_alertpoll", "svc_epss", "svc_nvd", "svc_healthcheck",
    "svc_auditverify", "svc_maintenance", "svc_kisa_import",
]


def run_as(conn, role, statements):
    """role 로 문장들을 실행하고 마지막 결과(있으면)를 돌려준다. 끝나면 항상 rollback."""
    cur = conn.cursor()
    try:
        cur.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))
        result = None
        for st in ([statements] if isinstance(statements, str) else statements):
            cur.execute(st)
            if cur.description:
                result = cur.fetchall()
        return result
    finally:
        cur.close()
        conn.rollback()


def assert_denied(conn, role, statement):
    with pytest.raises(psycopg2.errors.InsufficientPrivilege) as ei:
        run_as(conn, role, statement)
    assert ei.value.pgcode == INSUFFICIENT_PRIVILEGE


# ---------------------------------------------------------------------------
# role 속성
# ---------------------------------------------------------------------------
def test_v039_service_roles_are_plain_login_roles(su):
    cur = su.cursor()
    cur.execute(
        "SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolcanlogin "
        "FROM pg_roles WHERE rolname = ANY(%s) ORDER BY 1", (SERVICE_ROLES,))
    rows = cur.fetchall()
    assert [r[0] for r in rows] == sorted(SERVICE_ROLES)
    for name, sup, cdb, crole, repl, bypass, login in rows:
        assert (sup, cdb, crole, repl, bypass, login) == (False, False, False, False, False, True), name


def test_only_postgres_is_superuser(su):
    cur = su.cursor()
    cur.execute("SELECT array_agg(rolname ORDER BY rolname) FROM pg_roles WHERE rolsuper")
    assert cur.fetchone()[0] == ["postgres"]


# ---------------------------------------------------------------------------
# 허용: 각 잡이 실제로 쓰는 작업
# ---------------------------------------------------------------------------
def test_svc_threatlink_can_embed_and_insert_matches(su):
    run_as(su, "svc_threatlink", [
        "SELECT event_id, description FROM security_events WHERE description IS NOT NULL AND embedding IS NULL",
        "UPDATE security_events SET embedding = embedding WHERE event_id = (SELECT min(event_id) FROM security_events)",
        "SELECT report_id, title FROM threat_reports WHERE embedding IS NOT NULL",
        # 3-1: THREAT_REPORT 대상에서 합성을 출처로 뺀다(event_threat_linker.link_threat_reports)
        "SELECT e.event_id FROM security_events e WHERE e.embedding IS NOT NULL AND NOT EXISTS (SELECT 1 FROM data_sources s "
        "WHERE s.source_code = e.source_code AND s.kind = 'SYNTHETIC')",
        "INSERT INTO event_threat_matches (event_id, match_type, matched_report_id, matched_event_id, similarity) "
        "SELECT min(event_id), 'PAST_EVENT', NULL, max(event_id), 0.9 FROM security_events "
        "ON CONFLICT (event_id, match_type, COALESCE(matched_report_id,-1), COALESCE(matched_event_id,-1)) DO NOTHING",
    ])


def test_v040_svc_threatlink_real_cast_and_cosine_operator(su):
    """V040: 실제 linker 형태 — psycopg2 float 리스트(ARRAY[…] numeric[]) → ::vector 캐스트, <=> 정렬.
    (1-2 실제 실행에서 array_to_vector / cosine_distance EXECUTE 거부로 실패했던 경로)"""
    cur = su.cursor()
    cur.execute("SELECT min(event_id), (SELECT vector_dims(embedding) FROM threat_reports "
                "WHERE embedding IS NOT NULL LIMIT 1) FROM security_events")
    event_id, dims = cur.fetchone()
    su.rollback()
    dims = dims or 768
    vec = [0.01 * (i % 7) for i in range(dims)]
    cur = su.cursor()
    try:
        cur.execute("SET LOCAL ROLE svc_threatlink")
        cur.execute("UPDATE security_events SET embedding = %s::vector WHERE event_id = %s", (vec, event_id))
        cur.execute("SELECT report_id, 1 - (embedding <=> (SELECT embedding FROM security_events WHERE event_id = %s)) "
                    "FROM threat_reports WHERE embedding IS NOT NULL "
                    "ORDER BY embedding <=> (SELECT embedding FROM security_events WHERE event_id = %s) LIMIT 3",
                    (event_id, event_id))
        cur.fetchall()
    finally:
        cur.close()
        su.rollback()


def test_v040_cosine_operator_still_denied_for_other_service_roles(su):
    assert_denied(su, "svc_alertpoll", "SELECT '[1,2,3]'::vector <=> '[1,2,4]'::vector")


def test_svc_alertpoll_reads_events_and_records_alerts(su):
    rows = run_as(su, "svc_alertpoll", [
        "SELECT e.event_id, e.event_type, e.severity, e.detected_at, e.status, coalesce(e.description,''), a.asset_name, s.kind "
        "FROM security_events e JOIN assets a ON a.asset_id = e.asset_id "
        "JOIN data_sources s ON s.source_code = e.source_code LIMIT 1",
        "SELECT audit_id, problem FROM fn_verify_audit_chain()",
        "INSERT INTO alert_log (alert_type, ref_key, severity, summary, is_synthetic, payload) "
        "VALUES ('CRITICAL_EVENT', 'pytest-svc', 'CRITICAL', 's', false, '{}') "
        "ON CONFLICT (alert_type, ref_key) DO NOTHING RETURNING alert_id",
    ])
    assert rows and rows[0][0] is not None


def test_svc_epss_upserts_epss_columns(su):
    run_as(su, "svc_epss", [
        "INSERT INTO nvd_cve_details (cve_id, nvd_status, epss_score, epss_percentile, epss_model_date, epss_updated_at) "
        "SELECT cve_id, 'PENDING', 0.1, 0.2, current_date, now() FROM vulnerabilities WHERE cve_id IS NOT NULL LIMIT 1 "
        "ON CONFLICT (cve_id) DO UPDATE SET epss_score = EXCLUDED.epss_score, epss_percentile = EXCLUDED.epss_percentile, "
        "epss_model_date = EXCLUDED.epss_model_date, epss_updated_at = EXCLUDED.epss_updated_at",
        "SELECT count(*) FROM vw_priority_vulnerabilities",
    ])


def test_svc_nvd_upserts_nvd_columns_and_watch_candidates(su):
    run_as(su, "svc_nvd", [
        "INSERT INTO nvd_cve_details (cve_id, nvd_cvss_score, nvd_severity, nvd_status, synced_at) "
        "SELECT cve_id, 5.0, 'MEDIUM', 'SYNCED', now() FROM vulnerabilities WHERE cve_id IS NOT NULL LIMIT 1 "
        "ON CONFLICT (cve_id) DO UPDATE SET nvd_cvss_score = EXCLUDED.nvd_cvss_score, synced_at = EXCLUDED.synced_at",
        "SELECT count(*) FROM vw_cvss_nvd_mismatch",
        "INSERT INTO nvd_watch_candidates (cve_id, matched_keywords, already_in_vulnerabilities, synced_at) "
        "VALUES ('CVE-2099-0001', ARRAY['pytest'], false, now()) "
        "ON CONFLICT (cve_id) DO UPDATE SET synced_at = EXCLUDED.synced_at",
    ])


def test_svc_healthcheck_reads_freshness_and_records_health(su):
    run_as(su, "svc_healthcheck", [
        # 3-1 fresh_match: 임베딩 안 된 채 오래 남은 이벤트
        "SELECT count(*) FILTER (WHERE ingested_at < now()), now() - min(ingested_at), count(*) "
        "FROM security_events WHERE description IS NOT NULL AND embedding IS NULL",
        "SELECT max(epss_model_date) FROM nvd_cve_details",
        "SELECT count(*) FROM fn_verify_audit_chain()",
        "INSERT INTO alert_log (alert_type, ref_key, severity, summary, channels, payload) "
        "VALUES ('HEALTH', 'pytest:svc', 'HIGH', 's', '{}', '{}') "
        "ON CONFLICT (alert_type, ref_key) DO NOTHING RETURNING alert_id",
    ])


def test_svc_auditverify_verifies_chain(su):
    rows = run_as(su, "svc_auditverify", ["SELECT count(*) FROM fn_verify_audit_chain()",
                                         "SELECT count(*) FROM audit_log"])
    assert rows[0][0] >= 0


def test_svc_maintenance_runs_maintenance_functions(su):
    run_as(su, "svc_maintenance", ["SELECT fn_refresh_risk_score()",
                                   "SELECT fn_archive_audit_log(interval '100 years')"])


def test_svc_kisa_import_upserts_scan_results(su):
    cur = su.cursor()
    cur.execute("SELECT department, importance_level FROM assets LIMIT 1")
    dept, importance = cur.fetchone()
    su.rollback()
    rows = run_as(su, "svc_kisa_import", [
        "SELECT asset_id FROM assets WHERE asset_name = 'pytest-kisa-host'",
        sql.SQL("INSERT INTO assets (asset_name, asset_type, ip_address, department, importance_level, source_code) "
                "VALUES ('pytest-kisa-host', 'SERVER', NULL, {}, {}, 'kisa_u_scan') RETURNING asset_id").format(
                    sql.Literal(dept), sql.Literal(importance)),
        "INSERT INTO vulnerabilities (cve_id, description, cvss_score, severity, published_date, source, finding_ref, remediation) "
        "VALUES (NULL, 'pytest', 5.0, 'MEDIUM', NULL, 'SCAN', 'KISA-U-99', 'r') "
        "ON CONFLICT (finding_ref) WHERE finding_ref IS NOT NULL DO UPDATE SET description = EXCLUDED.description "
        "RETURNING vuln_id, (xmax = 0) AS inserted",
    ])
    assert rows and rows[0][0] is not None


# ---------------------------------------------------------------------------
# 거부: 자기 일 밖의 작업
# ---------------------------------------------------------------------------
DENIED = [
    ("svc_threatlink", "UPDATE security_events SET severity = severity"),
    ("svc_threatlink", "DELETE FROM event_threat_matches"),
    ("svc_threatlink", "INSERT INTO alert_log (alert_type, ref_key, summary) VALUES ('HEALTH', 'x', 's')"),
    ("svc_alertpoll", "UPDATE alert_log SET summary = summary"),
    ("svc_alertpoll", "DELETE FROM alert_log"),
    ("svc_alertpoll", "INSERT INTO audit_log (table_name, row_pk, operation) VALUES ('x', '1', 'INSERT')"),
    ("svc_epss", "UPDATE nvd_cve_details SET nvd_description = nvd_description"),
    ("svc_epss", "DELETE FROM nvd_cve_details"),
    ("svc_epss", "SELECT count(*) FROM security_events"),
    ("svc_nvd", "UPDATE vulnerabilities SET cvss_score = cvss_score"),
    ("svc_nvd", "SELECT count(*) FROM security_events"),
    ("svc_healthcheck", "SELECT * FROM security_events"),
    ("svc_healthcheck", "UPDATE alert_log SET channels = channels"),
    ("svc_auditverify", "INSERT INTO alert_log (alert_type, ref_key, summary) VALUES ('HEALTH', 'x', 's')"),
    ("svc_auditverify", "SELECT count(*) FROM security_events"),
    ("svc_maintenance", "SELECT count(*) FROM assets"),
    ("svc_maintenance", "REFRESH MATERIALIZED VIEW mv_asset_risk_score"),
    ("svc_kisa_import", "SELECT count(*) FROM responses"),
    ("svc_kisa_import", "DELETE FROM vulnerabilities"),
    ("svc_kisa_import", "UPDATE assets SET ip_address = ip_address"),
]


@pytest.mark.parametrize("role,statement", DENIED, ids=[f"{r}:{s[:40]}" for r, s in DENIED])
def test_v039_service_role_denied_outside_its_job(su, role, statement):
    assert_denied(su, role, statement)


@pytest.mark.parametrize("role", SERVICE_ROLES)
@pytest.mark.parametrize("statement", [
    "CREATE TABLE public.pytest_ddl_probe (x int)",
    "CREATE ROLE pytest_role_probe",
    "UPDATE audit_log SET changed_by = 'tampered'",
    "DELETE FROM audit_log",
    "TRUNCATE audit_log",
], ids=["ddl", "create-role", "audit-update", "audit-delete", "audit-truncate"])
def test_v039_service_roles_cannot_ddl_create_role_or_touch_audit_log(su, role, statement):
    assert_denied(su, role, statement)


# ---------------------------------------------------------------------------
# V041 — job_runs 기록 role / 백업 role (1-3)
# ---------------------------------------------------------------------------
def test_v041_svc_jobmon_records_and_reads_job_runs_only(su):
    rows = run_as(su, "svc_jobmon", [
        "INSERT INTO job_runs (job, started_at, finished_at, exit_code, host, message) "
        "VALUES ('pytest', now(), now(), 0, 'h', 'm') RETURNING run_id",
    ])
    assert rows and rows[0][0] is not None
    run_as(su, "svc_jobmon", "SELECT job, exit_code FROM job_runs")
    for st in ("UPDATE job_runs SET exit_code = 0", "DELETE FROM job_runs",
               "SELECT count(*) FROM security_events", "SELECT fn_purge_job_runs()"):
        assert_denied(su, "svc_jobmon", st)


def test_v041_svc_backup_reads_everything_but_cannot_write(su):
    cur = su.cursor()
    cur.execute("SELECT rolsuper, rolbypassrls, pg_has_role('svc_backup', 'pg_read_all_data', 'MEMBER') "
                "FROM pg_roles WHERE rolname = 'svc_backup'")
    assert cur.fetchone() == (False, True, True)
    su.rollback()
    run_as(su, "svc_backup", ["SELECT count(*) FROM audit_log", "SELECT count(*) FROM security_events",
                              "SELECT count(*) FROM responses", "SELECT count(*) FROM job_runs"])
    for st in ("DELETE FROM job_runs", "UPDATE assets SET asset_name = asset_name",
               "CREATE TABLE public.pytest_backup_probe (x int)", "TRUNCATE audit_log"):
        assert_denied(su, "svc_backup", st)


def test_v041_svc_healthcheck_reads_job_runs_but_cannot_write(su):
    run_as(su, "svc_healthcheck",
           "SELECT job, max(finished_at) FROM job_runs WHERE exit_code = 0 GROUP BY job")
    assert_denied(su, "svc_healthcheck",
                  "INSERT INTO job_runs (job, started_at, finished_at, exit_code) VALUES ('x', now(), now(), 0)")


# ---------------------------------------------------------------------------
# V042 — pgBackRest 전용 role (1-4)
# ---------------------------------------------------------------------------
def test_v042_svc_pgbackrest_has_backup_functions_only(su):
    cur = su.cursor()
    cur.execute("SELECT rolsuper, rolreplication, rolbypassrls, "
                "pg_has_role('svc_pgbackrest', 'pg_read_all_settings', 'MEMBER'), "
                "pg_has_role('svc_pgbackrest', 'pg_read_all_data', 'MEMBER') "
                "FROM pg_roles WHERE rolname = 'svc_pgbackrest'")
    assert cur.fetchone() == (False, False, False, True, False)
    for fn in ("pg_backup_start(text, boolean)", "pg_backup_stop(boolean)",
               "pg_switch_wal()", "pg_create_restore_point(text)"):
        cur.execute("SELECT has_function_privilege('svc_pgbackrest', %s, 'EXECUTE')", (fn,))
        assert cur.fetchone()[0] is True, fn
    su.rollback()
    run_as(su, "svc_pgbackrest", "SELECT current_setting('data_directory'), current_setting('archive_command')")
    for st in ("SELECT count(*) FROM audit_log", "SELECT count(*) FROM security_events",
               "SELECT rolpassword FROM pg_authid", "SELECT pg_read_binary_file('global/pg_control')",
               "SELECT pg_reload_conf()", "CREATE TABLE public.pytest_pgbr_probe (x int)"):
        assert_denied(su, "svc_pgbackrest", st)


# ---------------------------------------------------------------------------
# V043 — 대시보드 전용 읽기 전용 role (1-5)
# ---------------------------------------------------------------------------
# soc_dashboard.py 가 실제로 내는 쿼리와 같은 형태(합성 데이터 필터 포함)
DASHBOARD_QUERIES = [
    # 3-1: 합성은 설명 글자가 아니라 출처 종류로 가린다(soc_dashboard._SYN_SRC/_SYN_EV)
    "SELECT count(*) FROM security_events WHERE source_code IN (SELECT source_code FROM data_sources WHERE kind = 'SYNTHETIC')",
    "SELECT count(*) FROM responses WHERE event_id IN (SELECT event_id FROM security_events WHERE source_code IN "
    "(SELECT source_code FROM data_sources WHERE kind = 'SYNTHETIC'))",
    "SELECT count(*) FROM security_events e WHERE status='OPEN' AND e.source_code NOT IN "
    "(SELECT source_code FROM data_sources WHERE kind = 'SYNTHETIC')",
    "SELECT count(*) FROM vw_asset_risk_score WHERE risk_label='CRITICAL'",
    "SELECT count(*) FROM audit_log WHERE NOT (table_name='security_events' AND row_pk::int IN "
    "(SELECT event_id FROM security_events WHERE source_code IN (SELECT source_code FROM data_sources WHERE kind = 'SYNTHETIC'))) "
    "AND NOT (table_name='responses' AND row_pk::int IN (SELECT response_id FROM responses WHERE event_id IN "
    "(SELECT event_id FROM security_events WHERE source_code IN (SELECT source_code FROM data_sources WHERE kind = 'SYNTHETIC'))))",
    "SELECT severity, count(*) FROM security_events GROUP BY severity",
    "SELECT COALESCE(v.attack_tactic, '(미매핑)'), count(*) FROM security_events e "
    "LEFT JOIN vulnerabilities v ON v.vuln_id = e.vuln_id GROUP BY 1",
    "SELECT asset_name, department, importance_level, open_vuln_count, max_open_cvss, risk_score, risk_label "
    "FROM vw_asset_risk_score",
    "SELECT date_trunc('day', detected_at)::date, count(*) FROM security_events GROUP BY 1",
    "SELECT * FROM vw_cvss_severity_mismatch",
    "SELECT * FROM vw_cvss_nvd_mismatch",
    "SELECT * FROM vw_priority_vulnerabilities",
    "SELECT changed_at, table_name, operation, row_pk, changed_by FROM audit_log "
    "ORDER BY changed_at DESC, audit_id DESC LIMIT 20",
    "SELECT tr.report_id, tr.title, tr.related_event_id, left(coalesce(e.description,''), 55), e.detected_at, "
    "EXISTS (SELECT 1 FROM event_threat_matches m WHERE m.match_type = 'THREAT_REPORT' "
    "AND m.event_id = tr.related_event_id AND m.matched_report_id = tr.report_id) "
    "FROM threat_reports tr LEFT JOIN security_events e ON e.event_id = tr.related_event_id "
    "WHERE tr.related_event_id IS NOT NULL",
    "SELECT m.event_id, e.detected_at, e.severity, m.matched_report_title, m.matched_event_description, m.similarity "
    "FROM vw_event_threat_matches m JOIN security_events e ON e.event_id = m.event_id "
    "WHERE m.match_type = 'PAST_EVENT' ORDER BY m.similarity DESC LIMIT 15",
    "SELECT cve_id, matched_keywords, nvd_cvss_score, nvd_severity, nvd_published_date::date, review_status "
    "FROM nvd_watch_candidates",
]


def test_v043_svc_dashboard_is_read_only_login_role(su):
    cur = su.cursor()
    cur.execute("SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolcanlogin, "
                "'default_transaction_read_only=on' = ANY(rolconfig) FROM pg_roles WHERE rolname = 'svc_dashboard'")
    assert cur.fetchone() == (False, False, False, False, False, True, True)
    cur.execute("SELECT count(*) FROM information_schema.role_table_grants "
                "WHERE grantee = 'svc_dashboard' AND privilege_type <> 'SELECT'")
    assert cur.fetchone()[0] == 0
    cur.execute("SELECT count(*) FROM information_schema.role_column_grants "
                "WHERE grantee = 'svc_dashboard' AND privilege_type <> 'SELECT'")
    assert cur.fetchone()[0] == 0
    su.rollback()


@pytest.mark.parametrize("query", DASHBOARD_QUERIES, ids=range(len(DASHBOARD_QUERIES)))
def test_v043_svc_dashboard_runs_every_dashboard_query(su, query):
    run_as(su, "svc_dashboard", query)


@pytest.mark.parametrize("statement", [
    "SELECT * FROM security_events LIMIT 1",              # 임베딩·원본 컬럼
    "SELECT row_hash, old_data FROM audit_log LIMIT 1",   # 해시·변경값
    "SELECT count(*) FROM assets",
    "SELECT count(*) FROM alert_log",
    "SELECT count(*) FROM job_runs",
    "SELECT count(*) FROM staff",
    "UPDATE security_events SET status = status",
    "INSERT INTO audit_log (table_name, row_pk, operation) VALUES ('x', '1', 'INSERT')",
    "DELETE FROM responses",
    "UPDATE nvd_watch_candidates SET review_status = review_status",
    "CREATE TABLE public.pytest_dash_probe (x int)",
    "CREATE ROLE pytest_dash_role_probe",
])
def test_v043_svc_dashboard_denied_outside_dashboard(su, statement):
    assert_denied(su, "svc_dashboard", statement)


# ---------------------------------------------------------------------------
# V044 — 새 테이블 자동 권한 제거 + job_runs 권한 정리 (1-5B 준비)
# ---------------------------------------------------------------------------
HUMAN_ROLES = ("security_admin", "security_manager", "security_analyst")


def test_v044_no_human_default_privileges_for_tables_or_sequences(su):
    cur = su.cursor()
    cur.execute("SELECT count(*) FROM pg_default_acl a, aclexplode(a.defaclacl) e "
                "WHERE a.defaclobjtype IN ('r', 'S') AND pg_get_userbyid(e.grantee) = ANY(%s)", (list(HUMAN_ROLES),))
    assert cur.fetchone()[0] == 0
    su.rollback()


def test_v044_job_runs_human_roles(su):
    run_as(su, "security_admin", "SELECT count(*) FROM job_runs")
    for st in ("INSERT INTO job_runs (job, started_at, finished_at, exit_code) VALUES ('x', now(), now(), 0)",
               "UPDATE job_runs SET exit_code = exit_code", "DELETE FROM job_runs", "TRUNCATE job_runs",
               "SELECT nextval('job_runs_run_id_seq')"):
        assert_denied(su, "security_admin", st)
    for role in ("security_manager", "security_analyst"):
        assert_denied(su, role, "SELECT count(*) FROM job_runs")
    # V041 서비스 role 권한은 그대로
    run_as(su, "svc_jobmon",
           "INSERT INTO job_runs (job, started_at, finished_at, exit_code) VALUES ('pytest', now(), now(), 0)")
    run_as(su, "svc_healthcheck", "SELECT job, max(finished_at) FROM job_runs WHERE exit_code = 0 GROUP BY job")


def test_v044_new_table_gets_no_human_privileges(su):
    cur = su.cursor()
    try:
        cur.execute("CREATE TABLE public.pytest_v044_probe (id serial PRIMARY KEY, x int)")
        for role in HUMAN_ROLES:
            cur.execute("SELECT has_table_privilege(%s, 'public.pytest_v044_probe', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'),"
                        " has_sequence_privilege(%s, 'public.pytest_v044_probe_id_seq', 'USAGE,SELECT,UPDATE')",
                        (role, role))
            assert cur.fetchone() == (False, False), role
    finally:
        cur.close()
        su.rollback()


def test_v044_existing_table_privileges_unchanged(su):
    # 대표 권한 — V004 등이 준 기존 테이블 권한은 V044 이후에도 그대로
    run_as(su, "security_admin", "UPDATE assets SET asset_name = asset_name")
    run_as(su, "security_manager", "SELECT count(*) FROM security_events")
    run_as(su, "security_analyst", "UPDATE responses SET action_taken = action_taken WHERE false")
