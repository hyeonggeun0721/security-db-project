-- =====================================================================
-- V058: 2-6A 새 사용자 화면의 '직원 연결' 고르기 — 관리자에게만 직원 이름·부서·연결 여부를 보여 준다
-- =====================================================================
-- 목적: 직원 번호(staff_id)를 외워 넣는 대신 아직 계정과 연결되지 않은 직원을 이름으로 고르게 한다(지시서 2-6 A5).
-- - staff 는 svc_api 가 직접 읽지 못한다(그대로 둠). 이 함수만 ADMIN 세션에서 staff 를 읽어 돌려준다.
-- - 돌려주는 것: 번호·이름·부서·직책·이미 연결된 계정 번호(없으면 NULL). 연락처 같은 다른 정보는 staff 에 없다.
-- - 읽기만 한다(STABLE). 관리 잠금은 잡지 않는다.
-- =====================================================================

CREATE OR REPLACE FUNCTION fn_admin_staff_choices()
RETURNS TABLE(staff_id integer, staff_name text, department text, staff_role text, linked_user_id bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM fn_app_session_user() u WHERE u.role = 'ADMIN') THEN
        RAISE EXCEPTION '관리자만' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY
        SELECT s.staff_id, s.staff_name::text, s.department::text, s.role::text, u.user_id
        FROM staff s LEFT JOIN app_users u ON u.staff_id = s.staff_id
        ORDER BY s.staff_name, s.staff_id;
END $$;
COMMENT ON FUNCTION fn_admin_staff_choices() IS 'V058 새 사용자·사용자 수정 화면의 직원 고르기(ADMIN 세션만)';
REVOKE EXECUTE ON FUNCTION fn_admin_staff_choices() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_admin_staff_choices() TO svc_api;

-- @migrate:verify
\echo '################ 직원 고르기 함수 권한 (기대: api t, auth f, dashboard f) ################'
SELECT has_function_privilege('svc_api', 'fn_admin_staff_choices()', 'EXECUTE') AS api,
       has_function_privilege('svc_auth', 'fn_admin_staff_choices()', 'EXECUTE') AS auth,
       has_function_privilege('svc_dashboard', 'fn_admin_staff_choices()', 'EXECUTE') AS dashboard;
\echo '################ svc_api 의 staff 직접 읽기 (기대: f) ################'
SELECT has_table_privilege('svc_api', 'staff', 'SELECT') AS api_staff;
