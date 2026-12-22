-- =========================================================
-- V039) 잡별 최소권한 서비스 role (1-2)
--
-- 배경: launchd 잡·스크립트 대부분이 OS 사용자 summer(SUPERUSER)로 접속해 RLS 를 우회하고 모든 권한을
--   가졌다. 잡마다 LOGIN 전용 role 을 두고, 코드에서 실제로 쓰는 객체·작업만 GRANT 한다.
--   (권한 조사표: sql/RUN_ORDER.md 「서비스 role 권한 표」)
--
--   role               잡/스크립트                                    주요 권한
--   svc_threatlink     event_threat_linker.py (threatlink)            security_events 임베딩 UPDATE, 매칭 INSERT
--   svc_alertpoll      alert_poller.py (alertpoll, auditverify 알림)  이벤트·자산 읽기, alert_log 기록, 해시체인 검증
--   svc_epss           epss_sync.py (epsssync)                        nvd_cve_details EPSS 컬럼 upsert
--   svc_nvd            nvd_sync.py, nvd_watch.py                      nvd_cve_details NVD 컬럼 / nvd_watch_candidates upsert
--   svc_healthcheck    healthcheck.py (healthcheck)                   신선도·해시체인 읽기, alert_log HEALTH 기록
--   svc_auditverify    verify_audit_chain.sh (auditverify)            해시체인 검증(읽기)만
--   svc_maintenance    정비: fn_archive_audit_log, fn_refresh_risk_score   두 함수 EXECUTE 만
--   svc_kisa_import    import_kisa_results.py                         assets/scan_runs/vulnerabilities/asset_vulnerabilities upsert
--   (기존) svc_event_ingest = synth(V029), security_manager = 대시보드(V004) — 변경 없음
--
-- 원칙:
--   - LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS. **비밀번호는 넣지 않는다**
--     (scripts/bootstrap_role_passwords.py --service-roles 로 설정, secrets/pgpass 에 저장).
--   - RLS 테이블(security_events, assets)은 BYPASSRLS 대신 role 별 정책을 추가한다.
--   - 정비 함수 두 개는 이미 SECURITY DEFINER + search_path 고정(V021/V022)이라 래퍼 없이 EXECUTE 만 준다.
--   - 연결 제한·statement_timeout·idle_in_transaction_session_timeout 은 V026 방식.
--   - role 은 클러스터 전체 객체: 같은 클러스터의 다른 DB(예: pytest 스크래치 DB)에 다시 적용돼도 실패하지
--     않게 "없을 때만 생성" + 속성은 매번 ALTER 로 맞춘다. GRANT/정책은 DB 마다 적용된다.
-- 재실행 안전: role 존재 확인, 정책 DROP IF EXISTS 후 생성, GRANT 는 멱등.
-- =========================================================

BEGIN;

-- ---------- 1) role (없을 때만) + 공통 속성 ----------
DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['svc_threatlink','svc_alertpoll','svc_epss','svc_nvd',
                             'svc_healthcheck','svc_auditverify','svc_maintenance','svc_kisa_import']
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('CREATE ROLE %I', r);
        END IF;
        EXECUTE format('ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT', r);
    END LOOP;
END $$;

-- 연결 제한 / 시간 제한 (V026 방식: 잡은 동시에 1~2개만 붙는다)
ALTER ROLE svc_threatlink   CONNECTION LIMIT 2;
ALTER ROLE svc_alertpoll    CONNECTION LIMIT 2;
ALTER ROLE svc_epss         CONNECTION LIMIT 2;
ALTER ROLE svc_nvd          CONNECTION LIMIT 2;
ALTER ROLE svc_healthcheck  CONNECTION LIMIT 2;
ALTER ROLE svc_auditverify  CONNECTION LIMIT 2;
ALTER ROLE svc_maintenance  CONNECTION LIMIT 1;
ALTER ROLE svc_kisa_import  CONNECTION LIMIT 2;

ALTER ROLE svc_threatlink   SET statement_timeout = '60s';
ALTER ROLE svc_alertpoll    SET statement_timeout = '30s';
ALTER ROLE svc_epss         SET statement_timeout = '30s';
ALTER ROLE svc_nvd          SET statement_timeout = '60s';
ALTER ROLE svc_healthcheck  SET statement_timeout = '60s';
ALTER ROLE svc_auditverify  SET statement_timeout = '120s';   -- 해시체인 전수 검증은 audit_log 와 함께 커진다
ALTER ROLE svc_maintenance  SET statement_timeout = '10min';  -- 감사로그 이관·매트뷰 갱신
ALTER ROLE svc_kisa_import  SET statement_timeout = '60s';

ALTER ROLE svc_threatlink   SET idle_in_transaction_session_timeout = '5min';
ALTER ROLE svc_alertpoll    SET idle_in_transaction_session_timeout = '5min';
ALTER ROLE svc_epss         SET idle_in_transaction_session_timeout = '5min';
ALTER ROLE svc_nvd          SET idle_in_transaction_session_timeout = '5min';
ALTER ROLE svc_healthcheck  SET idle_in_transaction_session_timeout = '5min';
ALTER ROLE svc_auditverify  SET idle_in_transaction_session_timeout = '5min';
ALTER ROLE svc_maintenance  SET idle_in_transaction_session_timeout = '5min';
ALTER ROLE svc_kisa_import  SET idle_in_transaction_session_timeout = '5min';

-- ---------- 2) svc_threatlink — event_threat_linker.py ----------
GRANT SELECT (event_id, description, embedding) ON security_events TO svc_threatlink;
GRANT UPDATE (embedding)                        ON security_events TO svc_threatlink;
GRANT SELECT (report_id, title, embedding)      ON threat_reports  TO svc_threatlink;
GRANT SELECT ON event_threat_matches TO svc_threatlink;          -- NOT EXISTS 확인 + ON CONFLICT 중재
GRANT INSERT (event_id, match_type, matched_report_id, matched_event_id, similarity)
      ON event_threat_matches TO svc_threatlink;
GRANT USAGE ON SEQUENCE event_threat_matches_match_id_seq TO svc_threatlink;

-- ---------- 3) svc_alertpoll — alert_poller.py (auditverify 의 손상 알림 호출 포함) ----------
GRANT SELECT (event_id, asset_id, event_type, severity, detected_at, status, description)
      ON security_events TO svc_alertpoll;
GRANT SELECT (asset_id, asset_name) ON assets TO svc_alertpoll;
GRANT SELECT ON alert_log TO svc_alertpoll;                       -- 중복 확인(NOT EXISTS) + ON CONFLICT/RETURNING
GRANT INSERT (alert_type, ref_key, severity, summary, is_synthetic, payload) ON alert_log TO svc_alertpoll;
GRANT UPDATE (channels) ON alert_log TO svc_alertpoll;
GRANT USAGE ON SEQUENCE alert_log_alert_id_seq TO svc_alertpoll;
GRANT SELECT ON audit_log TO svc_alertpoll;                       -- fn_verify_audit_chain() 은 SECURITY INVOKER
GRANT EXECUTE ON FUNCTION fn_verify_audit_chain() TO svc_alertpoll;

-- ---------- 4) svc_epss — epss_sync.py ----------
GRANT SELECT (cve_id) ON vulnerabilities TO svc_epss;
GRANT SELECT ON nvd_cve_details TO svc_epss;                      -- ON CONFLICT 중재 + 통계
GRANT INSERT (cve_id, nvd_status, epss_score, epss_percentile, epss_model_date, epss_updated_at)
      ON nvd_cve_details TO svc_epss;
GRANT UPDATE (epss_score, epss_percentile, epss_model_date, epss_updated_at) ON nvd_cve_details TO svc_epss;
GRANT SELECT ON vw_priority_vulnerabilities TO svc_epss;           -- 뷰는 소유자 권한으로 실행(invoker 아님)

-- ---------- 5) svc_nvd — nvd_sync.py, nvd_watch.py ----------
GRANT SELECT (cve_id) ON vulnerabilities TO svc_nvd;
GRANT SELECT ON nvd_cve_details TO svc_nvd;
GRANT INSERT (cve_id, nvd_cvss_score, nvd_severity, nvd_cvss_version, nvd_vector_string, nvd_description,
              nvd_published_date, nvd_last_modified, nvd_reference_urls, nvd_status, synced_at)
      ON nvd_cve_details TO svc_nvd;
GRANT UPDATE (nvd_cvss_score, nvd_severity, nvd_cvss_version, nvd_vector_string, nvd_description,
              nvd_published_date, nvd_last_modified, nvd_reference_urls, nvd_status, synced_at)
      ON nvd_cve_details TO svc_nvd;
GRANT SELECT ON vw_cvss_nvd_mismatch TO svc_nvd;
GRANT SELECT ON nvd_watch_candidates TO svc_nvd;
GRANT INSERT (cve_id, matched_keywords, nvd_cvss_score, nvd_severity, nvd_description, nvd_published_date,
              nvd_reference_urls, already_in_vulnerabilities, synced_at)
      ON nvd_watch_candidates TO svc_nvd;
GRANT UPDATE (matched_keywords, nvd_cvss_score, nvd_severity, nvd_description, nvd_published_date,
              nvd_reference_urls, already_in_vulnerabilities, synced_at)
      ON nvd_watch_candidates TO svc_nvd;

-- ---------- 6) svc_healthcheck — healthcheck.py ----------
GRANT SELECT (description, detected_at) ON security_events TO svc_healthcheck;
GRANT SELECT (matched_at) ON event_threat_matches TO svc_healthcheck;
GRANT SELECT (epss_model_date) ON nvd_cve_details TO svc_healthcheck;
GRANT SELECT ON audit_log TO svc_healthcheck;                     -- fn_verify_audit_chain() (INVOKER)
GRANT EXECUTE ON FUNCTION fn_verify_audit_chain() TO svc_healthcheck;
GRANT SELECT (alert_id, alert_type, ref_key) ON alert_log TO svc_healthcheck;   -- ON CONFLICT 중재 + RETURNING
GRANT INSERT (alert_type, ref_key, severity, summary, channels, payload) ON alert_log TO svc_healthcheck;
GRANT USAGE ON SEQUENCE alert_log_alert_id_seq TO svc_healthcheck;

-- ---------- 7) svc_auditverify — verify_audit_chain.sh ----------
GRANT SELECT ON audit_log TO svc_auditverify;
GRANT EXECUTE ON FUNCTION fn_verify_audit_chain() TO svc_auditverify;

-- ---------- 8) svc_maintenance — 정비 함수 (이미 SECURITY DEFINER + search_path 고정) ----------
GRANT EXECUTE ON FUNCTION fn_archive_audit_log(interval) TO svc_maintenance;
GRANT EXECUTE ON FUNCTION fn_refresh_risk_score()        TO svc_maintenance;

-- ---------- 9) svc_kisa_import — import_kisa_results.py ----------
GRANT SELECT (asset_id, asset_name) ON assets TO svc_kisa_import;
GRANT INSERT (asset_name, asset_type, ip_address, department, importance_level) ON assets TO svc_kisa_import;
GRANT USAGE ON SEQUENCE assets_asset_id_seq TO svc_kisa_import;
GRANT SELECT ON scan_runs TO svc_kisa_import;
GRANT INSERT (tool, target_asset_id, target_hostname, target_platform, target_distro, scanned_as_root,
              scanned_at, total_checks, cnt_good, cnt_vuln, cnt_na, report_path) ON scan_runs TO svc_kisa_import;
GRANT UPDATE (target_asset_id, cnt_good, cnt_vuln, cnt_na, report_path, imported_at) ON scan_runs TO svc_kisa_import;
GRANT USAGE ON SEQUENCE scan_runs_scan_run_id_seq TO svc_kisa_import;
GRANT SELECT ON vulnerabilities TO svc_kisa_import;               -- ON CONFLICT 중재 + RETURNING(xmax 포함)
GRANT INSERT (cve_id, description, cvss_score, severity, published_date, source, finding_ref, remediation)
      ON vulnerabilities TO svc_kisa_import;
GRANT UPDATE (description, cvss_score, severity, remediation, source) ON vulnerabilities TO svc_kisa_import;
GRANT USAGE ON SEQUENCE vulnerabilities_vuln_id_seq TO svc_kisa_import;
GRANT SELECT ON asset_vulnerabilities TO svc_kisa_import;         -- CASE 에서 기존 status 를 읽음
GRANT INSERT (asset_id, vuln_id, detected_date, status, scan_run_id, observed_detail)
      ON asset_vulnerabilities TO svc_kisa_import;
GRANT UPDATE (status, detected_date, scan_run_id, observed_detail) ON asset_vulnerabilities TO svc_kisa_import;

-- ---------- 10) RLS 정책 (BYPASSRLS 없이 필요한 행만) ----------
-- security_events: 잡들은 부서 구분 없이 전체 이벤트를 다룬다. 볼 수 있는 컬럼은 위 컬럼 GRANT 로 제한.
DROP POLICY IF EXISTS p_events_svc_threatlink ON security_events;
CREATE POLICY p_events_svc_threatlink ON security_events
    FOR ALL TO svc_threatlink USING (true) WITH CHECK (true);     -- 실제 쓰기는 UPDATE(embedding) GRANT 로만 가능
DROP POLICY IF EXISTS p_events_svc_readers ON security_events;
CREATE POLICY p_events_svc_readers ON security_events
    FOR SELECT TO svc_alertpoll, svc_healthcheck USING (true);
-- assets: 알림 문구용 자산명 조회, KISA 대상 자산 조회·등록
DROP POLICY IF EXISTS p_assets_svc_readers ON assets;
CREATE POLICY p_assets_svc_readers ON assets
    FOR SELECT TO svc_alertpoll, svc_kisa_import USING (true);
DROP POLICY IF EXISTS p_assets_svc_kisa_insert ON assets;
CREATE POLICY p_assets_svc_kisa_insert ON assets
    FOR INSERT TO svc_kisa_import WITH CHECK (true);

COMMENT ON ROLE svc_threatlink  IS 'V039 잡 전용: event_threat_linker.py. 비밀번호는 secrets/pgpass (bootstrap_role_passwords.py --service-roles)';
COMMENT ON ROLE svc_alertpoll   IS 'V039 잡 전용: alert_poller.py. 비밀번호는 secrets/pgpass';
COMMENT ON ROLE svc_epss        IS 'V039 잡 전용: epss_sync.py. 비밀번호는 secrets/pgpass';
COMMENT ON ROLE svc_nvd         IS 'V039 잡 전용: nvd_sync.py, nvd_watch.py. 비밀번호는 secrets/pgpass';
COMMENT ON ROLE svc_healthcheck IS 'V039 잡 전용: healthcheck.py. 비밀번호는 secrets/pgpass';
COMMENT ON ROLE svc_auditverify IS 'V039 잡 전용: verify_audit_chain.sh. 비밀번호는 secrets/pgpass';
COMMENT ON ROLE svc_maintenance IS 'V039 잡 전용: fn_archive_audit_log / fn_refresh_risk_score. 비밀번호는 secrets/pgpass';
COMMENT ON ROLE svc_kisa_import IS 'V039 잡 전용: import_kisa_results.py. 비밀번호는 secrets/pgpass';

COMMIT;

-- @migrate:verify
-- =========================================================
-- 검증 — SET ROLE + BEGIN..ROLLBACK 로만 (서브셸·DB 이름 하드코딩 없음, 데이터 안 남김)
-- 각 줄: 기대(ALLOW/DENY) 와 실제가 같으면 OK
-- =========================================================
\echo ''
\echo '################ 서비스 role 속성 ################'
SELECT r.rolname, r.rolsuper, r.rolcreatedb, r.rolcreaterole, r.rolbypassrls, r.rolcanlogin, r.rolconnlimit,
       (a.rolpassword IS NOT NULL) AS has_password, r.rolconfig
FROM pg_roles r JOIN pg_authid a ON a.oid = r.oid
WHERE r.rolname LIKE 'svc\_%' ORDER BY 1;

\echo ''
\echo '################ [TEST] 허용 작업은 되고 그 밖은 거부 (OK/FAIL) ################'
CREATE TEMP TABLE v039_check (role text, what text, expect text, got text);
GRANT INSERT ON v039_check TO PUBLIC;

CREATE OR REPLACE FUNCTION pg_temp.v039_try(p_role text, p_what text, p_expect text, p_sql text)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE v_got text;
BEGIN
    BEGIN
        EXECUTE format('SET LOCAL ROLE %I', p_role);
        EXECUTE p_sql;
        v_got := 'ALLOW';
        RAISE EXCEPTION 'v039_rollback';                         -- 허용돼도 변경은 되돌린다
    EXCEPTION
        WHEN insufficient_privilege THEN v_got := 'DENY';
        WHEN raise_exception THEN
            IF SQLERRM <> 'v039_rollback' THEN v_got := 'ERR: ' || SQLERRM; END IF;
        WHEN OTHERS THEN v_got := 'ERR: ' || SQLSTATE || ' ' || SQLERRM;
    END;
    RESET ROLE;
    INSERT INTO v039_check VALUES (p_role, p_what, p_expect, v_got);
END $$;

BEGIN;
SELECT pg_temp.v039_try('svc_threatlink', 'security_events 임베딩 UPDATE', 'ALLOW',
  'UPDATE security_events SET embedding = embedding WHERE event_id = (SELECT min(event_id) FROM security_events)');
SELECT pg_temp.v039_try('svc_threatlink', 'security_events severity UPDATE', 'DENY',
  'UPDATE security_events SET severity = severity');
SELECT pg_temp.v039_try('svc_threatlink', 'security_events DELETE', 'DENY', 'DELETE FROM security_events');
SELECT pg_temp.v039_try('svc_alertpoll', 'CRITICAL 이벤트 + 자산명 조회', 'ALLOW',
  'SELECT e.event_id, a.asset_name FROM security_events e JOIN assets a ON a.asset_id = e.asset_id LIMIT 1');
SELECT pg_temp.v039_try('svc_alertpoll', '해시체인 검증', 'ALLOW', 'SELECT count(*) FROM fn_verify_audit_chain()');
SELECT pg_temp.v039_try('svc_alertpoll', 'audit_log 직접 INSERT', 'DENY',
  'INSERT INTO audit_log (table_name, row_pk, operation) VALUES (''x'', ''1'', ''INSERT'')');
SELECT pg_temp.v039_try('svc_epss', 'nvd_cve_details EPSS UPDATE', 'ALLOW',
  'UPDATE nvd_cve_details SET epss_score = epss_score');
SELECT pg_temp.v039_try('svc_epss', 'nvd_cve_details NVD 컬럼 UPDATE', 'DENY',
  'UPDATE nvd_cve_details SET nvd_description = nvd_description');
SELECT pg_temp.v039_try('svc_nvd', 'nvd_watch_candidates 조회', 'ALLOW', 'SELECT count(*) FROM nvd_watch_candidates');
SELECT pg_temp.v039_try('svc_nvd', 'security_events 조회', 'DENY', 'SELECT count(*) FROM security_events');
SELECT pg_temp.v039_try('svc_healthcheck', '신선도 조회', 'ALLOW',
  'SELECT max(detected_at) FROM security_events WHERE description LIKE ''[SIM]%''');
SELECT pg_temp.v039_try('svc_healthcheck', 'security_events 전체 컬럼 조회', 'DENY', 'SELECT * FROM security_events LIMIT 1');
SELECT pg_temp.v039_try('svc_auditverify', '해시체인 검증', 'ALLOW', 'SELECT count(*) FROM fn_verify_audit_chain()');
SELECT pg_temp.v039_try('svc_auditverify', 'alert_log INSERT', 'DENY',
  'INSERT INTO alert_log (alert_type, ref_key, summary) VALUES (''HEALTH'', ''v039'', ''x'')');
SELECT pg_temp.v039_try('svc_maintenance', '매트뷰 갱신 함수', 'ALLOW', 'SELECT fn_refresh_risk_score()');
SELECT pg_temp.v039_try('svc_maintenance', 'assets 조회', 'DENY', 'SELECT count(*) FROM assets');
SELECT pg_temp.v039_try('svc_kisa_import', 'scan_runs 조회', 'ALLOW', 'SELECT count(*) FROM scan_runs');
SELECT pg_temp.v039_try('svc_kisa_import', 'responses 조회', 'DENY', 'SELECT count(*) FROM responses');
SELECT pg_temp.v039_try('svc_threatlink', 'CREATE TABLE (DDL)', 'DENY', 'CREATE TABLE v039_ddl_probe (x int)');
SELECT pg_temp.v039_try('svc_alertpoll', 'CREATE ROLE', 'DENY', 'CREATE ROLE v039_role_probe');
COMMIT;

SELECT role, what, expect, got, CASE WHEN expect = got THEN 'OK' ELSE 'FAIL' END AS result
FROM v039_check ORDER BY role, what;
SELECT count(*) FILTER (WHERE expect <> got) AS fail_count, count(*) AS total FROM v039_check;
