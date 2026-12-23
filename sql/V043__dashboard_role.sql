-- =========================================================
-- V043) 대시보드 전용 읽기 전용 role svc_dashboard (1-5)
--
-- 배경: SOC 대시보드(scripts/soc_dashboard.py)를 컨테이너(dashboard)로 옮기면서, 사람용 role 인 security_manager
--   (V004: 전사 SELECT + audit_log INSERT) 대신 대시보드가 **실제로 읽는 것만** SELECT 할 수 있는 서비스 role 을 둔다.
--   security_manager 는 사람용이라 바꾸지 않는다.
--
--   대시보드가 읽는 것 (soc_dashboard.py 의 쿼리 전수 — sql/RUN_ORDER.md 「서비스 role 권한 표」)
--     테이블(컬럼 단위)  security_events(event_id, vuln_id, severity, status, detected_at, description)
--                        responses(response_id, action_taken)            — 합성 데이터 필터·건수
--                        vulnerabilities(vuln_id, attack_tactic)          — ATT&CK 전술 분포
--                        audit_log(audit_id, changed_at, table_name, operation, row_pk, changed_by)
--                                                                         — 해시·old/new 값은 안 읽는다
--                        threat_reports(report_id, title, related_event_id)
--                        event_threat_matches(event_id, match_type, matched_report_id)
--                        nvd_watch_candidates(cve_id, matched_keywords, nvd_cvss_score, nvd_severity,
--                                             nvd_published_date, review_status)
--     뷰(전체)           vw_asset_risk_score, vw_cvss_severity_mismatch, vw_cvss_nvd_mismatch,
--                        vw_priority_vulnerabilities, vw_event_threat_matches
--                        (뷰는 소유자 권한으로 실행 — security_invoker 아님. 밑 테이블 권한은 따로 주지 않는다)
--
-- 원칙은 V039/V042 와 같다:
--   - LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS. 비밀번호는 넣지 않는다
--     (bootstrap_role_passwords.py --service-roles).
--   - 쓰기 GRANT 는 하나도 없다 + role 기본값 default_transaction_read_only = on (이중 잠금).
--   - RLS 테이블(security_events, responses)은 BYPASSRLS 대신 SELECT 전용 정책(전사 조회).
--   - 없을 때만 CREATE + 속성은 매번 ALTER(같은 클러스터 다른 DB 재적용 안전). 검증은 SET ROLE + ROLLBACK.
-- 재실행 안전: 존재 확인 / 정책 DROP IF EXISTS 후 생성 / 멱등 GRANT.
-- =========================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_dashboard') THEN
        CREATE ROLE svc_dashboard;
    END IF;
END $$;
ALTER ROLE svc_dashboard WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT;
ALTER ROLE svc_dashboard CONNECTION LIMIT 5;                 -- Streamlit 은 연결 하나를 캐시, 재시작·재접속 여유
ALTER ROLE svc_dashboard SET statement_timeout = '30s';
ALTER ROLE svc_dashboard SET idle_in_transaction_session_timeout = '5min';
ALTER ROLE svc_dashboard SET default_transaction_read_only = on;

-- ---------- 테이블 (컬럼 단위 SELECT 만) ----------
GRANT SELECT (event_id, vuln_id, severity, status, detected_at, description) ON security_events TO svc_dashboard;
GRANT SELECT (response_id, action_taken)                                    ON responses       TO svc_dashboard;
GRANT SELECT (vuln_id, attack_tactic)                                       ON vulnerabilities TO svc_dashboard;
GRANT SELECT (audit_id, changed_at, table_name, operation, row_pk, changed_by) ON audit_log     TO svc_dashboard;
GRANT SELECT (report_id, title, related_event_id)                           ON threat_reports  TO svc_dashboard;
GRANT SELECT (event_id, match_type, matched_report_id)                      ON event_threat_matches TO svc_dashboard;
GRANT SELECT (cve_id, matched_keywords, nvd_cvss_score, nvd_severity, nvd_published_date, review_status)
      ON nvd_watch_candidates TO svc_dashboard;

-- ---------- 뷰 ----------
GRANT SELECT ON vw_asset_risk_score, vw_cvss_severity_mismatch, vw_cvss_nvd_mismatch,
                vw_priority_vulnerabilities, vw_event_threat_matches TO svc_dashboard;
-- 뷰 안에서 부르는 함수의 EXECUTE 는 뷰 소유자가 아니라 조회하는 role 기준으로 검사된다
-- (vw_cvss_severity_mismatch → fn_cvss_band·fn_severity_rank, vw_cvss_nvd_mismatch → fn_severity_rank.
--  둘 다 IMMUTABLE 계산 함수. 처음 적용 때 검증절이 잡음 — pg_depend 로 뷰 5개의 함수 의존을 전수 확인)
GRANT EXECUTE ON FUNCTION fn_cvss_band(numeric)   TO svc_dashboard;
GRANT EXECUTE ON FUNCTION fn_severity_rank(text)  TO svc_dashboard;

-- ---------- RLS (SELECT 전용, 전사 조회) ----------
DROP POLICY IF EXISTS p_events_svc_dashboard ON security_events;
CREATE POLICY p_events_svc_dashboard ON security_events FOR SELECT TO svc_dashboard USING (true);
DROP POLICY IF EXISTS p_responses_svc_dashboard ON responses;
CREATE POLICY p_responses_svc_dashboard ON responses FOR SELECT TO svc_dashboard USING (true);

COMMENT ON ROLE svc_dashboard IS
    'V043 SOC 대시보드 전용(읽기 전용, 컬럼 단위 SELECT + 뷰 5개). 비밀번호는 secrets/pgpass → secrets/pgpass_dashboard';

COMMIT;

-- @migrate:verify
-- =========================================================
-- 검증 — SET ROLE + BEGIN..ROLLBACK 로만 (서브셸·DB 이름 하드코딩 없음, 데이터 안 남김)
-- =========================================================
\echo ''
\echo '################ svc_dashboard 속성 ################'
SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolcanlogin, rolconnlimit, rolconfig
FROM pg_roles WHERE rolname = 'svc_dashboard';

\echo ''
\echo '################ svc_dashboard 쓰기 권한(테이블·컬럼) — 0 이어야 함 ################'
SELECT (SELECT count(*) FROM information_schema.role_table_grants
         WHERE grantee = 'svc_dashboard' AND privilege_type <> 'SELECT')
     + (SELECT count(*) FROM information_schema.role_column_grants
         WHERE grantee = 'svc_dashboard' AND privilege_type <> 'SELECT') AS write_grants;

\echo ''
\echo '################ [TEST] 허용·거부 (OK/FAIL) ################'
CREATE TEMP TABLE v043_check (role text, what text, expect text, got text);
GRANT INSERT ON v043_check TO PUBLIC;

CREATE OR REPLACE FUNCTION pg_temp.v043_try(p_role text, p_what text, p_expect text, p_sql text)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE v_got text;
BEGIN
    BEGIN
        EXECUTE format('SET LOCAL ROLE %I', p_role);
        EXECUTE p_sql;
        v_got := 'ALLOW';
        RAISE EXCEPTION 'v043_rollback';
    EXCEPTION
        WHEN insufficient_privilege THEN v_got := 'DENY';
        WHEN raise_exception THEN
            IF SQLERRM <> 'v043_rollback' THEN v_got := 'ERR: ' || SQLERRM; END IF;
        WHEN OTHERS THEN v_got := 'ERR: ' || SQLSTATE || ' ' || SQLERRM;
    END;
    RESET ROLE;
    INSERT INTO v043_check VALUES (p_role, p_what, p_expect, v_got);
END $$;

BEGIN;
SELECT pg_temp.v043_try('svc_dashboard', '요약: OPEN 이벤트 수', 'ALLOW',
  'SELECT count(*) FROM security_events WHERE status = ''OPEN'' AND coalesce(description,'''') NOT LIKE ''[SIM]%''');
SELECT pg_temp.v043_try('svc_dashboard', 'ATT&CK 전술 분포', 'ALLOW',
  'SELECT v.attack_tactic, count(*) FROM security_events e LEFT JOIN vulnerabilities v ON v.vuln_id = e.vuln_id GROUP BY 1');
SELECT pg_temp.v043_try('svc_dashboard', '합성 대응 수', 'ALLOW',
  'SELECT count(*) FROM responses WHERE action_taken LIKE ''[SIM]%''');
SELECT pg_temp.v043_try('svc_dashboard', '감사로그 최근 20건', 'ALLOW',
  'SELECT changed_at, table_name, operation, row_pk, changed_by FROM audit_log ORDER BY changed_at DESC, audit_id DESC LIMIT 20');
SELECT pg_temp.v043_try('svc_dashboard', '뷰 5개', 'ALLOW',
  'SELECT (SELECT count(*) FROM vw_asset_risk_score) + (SELECT count(*) FROM vw_cvss_severity_mismatch)
        + (SELECT count(*) FROM vw_cvss_nvd_mismatch) + (SELECT count(*) FROM vw_priority_vulnerabilities)
        + (SELECT count(*) FROM vw_event_threat_matches)');
SELECT pg_temp.v043_try('svc_dashboard', '수동 연결 정답 쌍', 'ALLOW',
  'SELECT tr.report_id, tr.title FROM threat_reports tr WHERE tr.related_event_id IS NOT NULL
     AND EXISTS (SELECT 1 FROM event_threat_matches m WHERE m.event_id = tr.related_event_id
                 AND m.matched_report_id = tr.report_id AND m.match_type = ''THREAT_REPORT'')');
SELECT pg_temp.v043_try('svc_dashboard', 'NVD 워치 후보', 'ALLOW',
  'SELECT cve_id, review_status FROM nvd_watch_candidates');
-- 거부돼야 하는 것
SELECT pg_temp.v043_try('svc_dashboard', 'security_events 전체 컬럼(임베딩·원본)', 'DENY', 'SELECT * FROM security_events LIMIT 1');
SELECT pg_temp.v043_try('svc_dashboard', 'audit_log 해시·변경값', 'DENY', 'SELECT row_hash FROM audit_log LIMIT 1');
SELECT pg_temp.v043_try('svc_dashboard', 'assets 직접 조회', 'DENY', 'SELECT count(*) FROM assets');
SELECT pg_temp.v043_try('svc_dashboard', 'alert_log 조회', 'DENY', 'SELECT count(*) FROM alert_log');
SELECT pg_temp.v043_try('svc_dashboard', 'job_runs 조회', 'DENY', 'SELECT count(*) FROM job_runs');
SELECT pg_temp.v043_try('svc_dashboard', 'security_events UPDATE', 'DENY', 'UPDATE security_events SET status = status');
SELECT pg_temp.v043_try('svc_dashboard', 'audit_log INSERT', 'DENY',
  'INSERT INTO audit_log (table_name, row_pk, operation) VALUES (''x'', ''1'', ''INSERT'')');
SELECT pg_temp.v043_try('svc_dashboard', 'responses DELETE', 'DENY', 'DELETE FROM responses');
SELECT pg_temp.v043_try('svc_dashboard', 'nvd_watch_candidates UPDATE', 'DENY',
  'UPDATE nvd_watch_candidates SET review_status = review_status');
SELECT pg_temp.v043_try('svc_dashboard', 'CREATE TABLE (DDL)', 'DENY', 'CREATE TABLE v043_ddl_probe (x int)');
SELECT pg_temp.v043_try('svc_dashboard', 'CREATE ROLE', 'DENY', 'CREATE ROLE v043_role_probe');
COMMIT;

SELECT role, what, expect, got, CASE WHEN expect = got THEN 'OK' ELSE 'FAIL' END AS result
FROM v043_check ORDER BY what;
SELECT count(*) FILTER (WHERE expect <> got) AS fail_count, count(*) AS total FROM v043_check;
