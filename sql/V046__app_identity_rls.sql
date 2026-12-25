-- =========================================================
-- V046) 세션 토큰 → 앱 사용자 확인 + svc_api RLS (2-1)
--
-- 사용자 확인 (2-0 원칙: 권한은 DB 가 마지막으로 막는다)
--   API 는 트랜잭션마다 `SELECT set_config('app.session', <토큰 원문>, true)` 만 한다(true = 트랜잭션 끝에 사라짐).
--   DB 함수 fn_app_session_user() 가 sha256(토큰) 으로 app_sessions 를 찾아 (user_id, role, department) 를 돌려준다.
--   사용자 번호·역할·부서를 설정값으로 직접 받지 않는다 — SQL 주입 하나로 다른 사람이 될 수 없게.
--   아무도 아님(행 0개): 토큰 없음·빈 값·틀림 / 만료(expires_at <= now()) / 폐기(revoked_at) / 비활성 계정 /
--                         ADMIN·ANALYST 인데 2단계 인증 미완료(mfa_verified_at IS NULL).
--   (MANAGER·DEPT_USER 가 2단계 인증을 켠 경우의 필수 여부는 2단계 인증 정보가 생기는 2-2 에서 이 함수에 더한다)
--   now() 는 트랜잭션 시작 시각 — 한 트랜잭션 안에서는 같은 판정.
--
-- svc_api RLS (조회만 — 쓰기 정책은 2-3·2-4)
--   보이는 자산 = fn_app_visible_asset_ids(): ADMIN·ANALYST·MANAGER 는 전체, DEPT_USER 는 자기 부서 자산, 그 외 없음.
--   assets · security_events · asset_vulnerabilities : asset_id IN (SELECT fn_app_visible_asset_ids())
--   responses                                         : 그 이벤트가 보이는 경우만(security_events 를 같은 조건으로)
--   `IN (SELECT 함수())` 는 쿼리당 1번 계산되는 해시 집합 — 행마다 함수를 부르지 않는다(기존 dept_* 정책의
--   fn_asset_department(asset_id)·fn_event_department(event_id) 는 행마다 부름).
--
-- 자산 IP (V024: 부서 담당자에게 IP 비노출)
--   svc_api 는 role 이 하나라 컬럼 GRANT 로 역할별 구분이 안 된다. 그래서 svc_api 에는 assets.ip_address 를 **아예 주지 않고**,
--   IP 는 fn_api_asset_ip(asset_id) 로만 — ADMIN·ANALYST·MANAGER 에게만 값을, 그 외엔 NULL 을 돌려준다.
--   이유: (1) API 코드가 실수로 ip_address 를 SELECT 해도 DB 가 거부한다(뷰 + CASE 방식은 svc_api 가 원본 컬럼을
--   읽을 수 있어야 해서 그 실수를 못 막는다). (2) 판단이 사용자 확인과 같은 함수 안에 있어 우회할 설정값이 없다.
--
-- svc_api 컬럼: assets(ip_address 제외) · security_events(embedding 제외) · responses · asset_vulnerabilities · departments.
--   security_invoker 가 아닌 뷰·매트뷰는 주지 않는다.
-- asset_vulnerabilities 는 이번에 RLS 를 켠다 — 기존 접근 role 마다 지금과 같은 범위의 정책을 함께 만든다
--   (security_admin 전체, security_analyst·security_manager 조회, svc_kisa_import 조회·삽입·수정. 소유자 postgres·
--    BYPASSRLS 인 svc_backup 과 SECURITY DEFINER 함수·소유자 권한 뷰는 영향 없음).
-- 재실행 안전: CREATE OR REPLACE / DROP POLICY IF EXISTS / 멱등 GRANT.
-- =========================================================

BEGIN;

-- ---------- 사용자 확인 ----------
CREATE OR REPLACE FUNCTION fn_app_session_user()
RETURNS TABLE (user_id bigint, role text, department text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT u.user_id, u.role, u.department::text
    FROM app_sessions s
    JOIN app_users u ON u.user_id = s.user_id
    WHERE s.token_hash = sha256(convert_to(NULLIF(current_setting('app.session', true), ''), 'UTF8'))
      AND s.revoked_at IS NULL
      AND s.expires_at > now()
      AND u.is_active
      AND (u.role NOT IN ('ADMIN', 'ANALYST') OR s.mfa_verified_at IS NOT NULL)
$$;
COMMENT ON FUNCTION fn_app_session_user() IS
    'V046 app.session(토큰 원문, 트랜잭션 로컬) → sha256 → 유효한 세션의 앱 사용자. 무효면 0행';

CREATE OR REPLACE FUNCTION fn_app_user_id() RETURNS bigint
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT user_id FROM fn_app_session_user() $$;
CREATE OR REPLACE FUNCTION fn_app_role() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT role FROM fn_app_session_user() $$;
CREATE OR REPLACE FUNCTION fn_app_department() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT department FROM fn_app_session_user() $$;

-- 보이는 자산 (소유자 권한 — assets RLS 와 무관하게 규칙 하나로 계산)
CREATE OR REPLACE FUNCTION fn_app_visible_asset_ids()
RETURNS SETOF integer
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT a.asset_id
    FROM fn_app_session_user() u
    JOIN assets a ON u.role IN ('ADMIN', 'ANALYST', 'MANAGER')
                  OR (u.role = 'DEPT_USER' AND a.department::text = u.department)
$$;
COMMENT ON FUNCTION fn_app_visible_asset_ids() IS
    'V046 현재 앱 사용자가 볼 수 있는 asset_id 집합(ADMIN·ANALYST·MANAGER 전체, DEPT_USER 자기 부서, 그 외 없음)';

-- 자산 IP — 부서 담당자·무효 세션에는 NULL
CREATE OR REPLACE FUNCTION fn_api_asset_ip(p_asset_id integer)
RETURNS inet
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT a.ip_address
    FROM fn_app_session_user() u
    JOIN assets a ON a.asset_id = p_asset_id
    WHERE u.role IN ('ADMIN', 'ANALYST', 'MANAGER')
$$;
COMMENT ON FUNCTION fn_api_asset_ip(integer) IS
    'V046 svc_api 용 자산 IP. ADMIN·ANALYST·MANAGER 에게만 값, 그 외(DEPT_USER·무효 세션) NULL — V024 규칙';

REVOKE EXECUTE ON FUNCTION fn_app_session_user(), fn_app_user_id(), fn_app_role(), fn_app_department(),
                           fn_app_visible_asset_ids(), fn_api_asset_ip(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_app_session_user(), fn_app_user_id(), fn_app_role(), fn_app_department(),
                          fn_app_visible_asset_ids(), fn_api_asset_ip(integer) TO svc_api;

-- ---------- svc_api 컬럼 권한 ----------
GRANT SELECT (asset_id, asset_name, asset_type, department, importance_level, created_at) ON assets TO svc_api;
GRANT SELECT (event_id, asset_id, vuln_id, event_type, severity, detected_at, status, description)
      ON security_events TO svc_api;
GRANT SELECT (response_id, event_id, staff_id, action_taken, action_date, status) ON responses TO svc_api;
GRANT SELECT (asset_id, vuln_id, detected_date, status, scan_run_id, observed_detail) ON asset_vulnerabilities TO svc_api;
GRANT SELECT (dept_name, dept_description) ON departments TO svc_api;

-- ---------- asset_vulnerabilities RLS 켜기 (기존 role 범위 그대로) ----------
ALTER TABLE asset_vulnerabilities ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_asset_vulns_rbac_admin ON asset_vulnerabilities;
CREATE POLICY p_asset_vulns_rbac_admin ON asset_vulnerabilities
    TO security_admin USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS p_asset_vulns_rbac_read ON asset_vulnerabilities;
CREATE POLICY p_asset_vulns_rbac_read ON asset_vulnerabilities FOR SELECT
    TO security_analyst, security_manager USING (true);
DROP POLICY IF EXISTS p_asset_vulns_svc_kisa_select ON asset_vulnerabilities;
CREATE POLICY p_asset_vulns_svc_kisa_select ON asset_vulnerabilities FOR SELECT
    TO svc_kisa_import USING (true);
DROP POLICY IF EXISTS p_asset_vulns_svc_kisa_insert ON asset_vulnerabilities;
CREATE POLICY p_asset_vulns_svc_kisa_insert ON asset_vulnerabilities FOR INSERT
    TO svc_kisa_import WITH CHECK (true);
DROP POLICY IF EXISTS p_asset_vulns_svc_kisa_update ON asset_vulnerabilities;
CREATE POLICY p_asset_vulns_svc_kisa_update ON asset_vulnerabilities FOR UPDATE
    TO svc_kisa_import USING (true) WITH CHECK (true);

-- ---------- svc_api 조회 정책 ----------
DROP POLICY IF EXISTS p_assets_svc_api ON assets;
CREATE POLICY p_assets_svc_api ON assets FOR SELECT TO svc_api
    USING (asset_id IN (SELECT fn_app_visible_asset_ids()));
DROP POLICY IF EXISTS p_events_svc_api ON security_events;
CREATE POLICY p_events_svc_api ON security_events FOR SELECT TO svc_api
    USING (asset_id IN (SELECT fn_app_visible_asset_ids()));
DROP POLICY IF EXISTS p_asset_vulns_svc_api ON asset_vulnerabilities;
CREATE POLICY p_asset_vulns_svc_api ON asset_vulnerabilities FOR SELECT TO svc_api
    USING (asset_id IN (SELECT fn_app_visible_asset_ids()));
DROP POLICY IF EXISTS p_responses_svc_api ON responses;
CREATE POLICY p_responses_svc_api ON responses FOR SELECT TO svc_api
    USING (event_id IN (SELECT e.event_id FROM security_events e
                        WHERE e.asset_id IN (SELECT fn_app_visible_asset_ids())));

COMMIT;

-- @migrate:verify
\echo ''
\echo '################ 토큰 없이 svc_api 로 조회 (기대: 0 0 0 0) ################'
BEGIN;
SET LOCAL ROLE svc_api;
SELECT (SELECT count(*) FROM assets) AS assets, (SELECT count(*) FROM security_events) AS events,
       (SELECT count(*) FROM responses) AS responses, (SELECT count(*) FROM asset_vulnerabilities) AS asset_vulns;
ROLLBACK;

\echo '################ svc_api 로 IP·embedding 직접 조회 (기대: ERROR permission denied) ################'
BEGIN;
SET LOCAL ROLE svc_api;
SELECT ip_address FROM assets LIMIT 1;
ROLLBACK;
BEGIN;
SET LOCAL ROLE svc_api;
SELECT embedding FROM security_events LIMIT 1;
ROLLBACK;

\echo '################ asset_vulnerabilities RLS 켠 뒤 기존 role 건수 (기대: 셋 다 전체 건수와 같음) ################'
SELECT count(*) AS total FROM asset_vulnerabilities;
BEGIN; SET LOCAL ROLE security_analyst; SELECT 'security_analyst' AS role, count(*) FROM asset_vulnerabilities; ROLLBACK;
BEGIN; SET LOCAL ROLE security_manager; SELECT 'security_manager' AS role, count(*) FROM asset_vulnerabilities; ROLLBACK;
BEGIN; SET LOCAL ROLE svc_kisa_import;  SELECT 'svc_kisa_import'  AS role, count(*) FROM asset_vulnerabilities; ROLLBACK;
