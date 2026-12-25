-- =========================================================
-- V051) 사용자 관리 함수 (2-2A) — 유효한 ADMIN 세션을 **DB 함수가** 확인
--
--   fn_admin_create_user      생성(must_change_password = true — 첫 로그인 때 직접 바꾸게)
--   fn_admin_update_user      표시 이름·역할·부서 변경
--   fn_admin_set_active       비활성화 / 다시 활성화 (계정은 지우지 않는다)
--   fn_admin_reset_password   비밀번호 초기화(임시 비밀번호, must_change_password = true, 잠금 해제)
--   fn_admin_reset_mfa        2단계 초기화(비밀키·복구 코드 삭제 — ADMIN·ANALYST 는 다음 로그인 때 다시 등록)
--   fn_admin_unlock           잠금 해제
--   fn_admin_user_status      목록 화면용 잠금·2단계·세션 수
--
--   - 호출 role 은 svc_api(관리 화면도 업무 요청과 같은 연결). 각 함수는 fn_app_session_user() 로 현재 앱 사용자가
--     **유효한 ADMIN 세션**(만료·미사용·2단계·임시 비밀번호까지 통과)인지 확인하고, 아니면 insufficient_privilege.
--   - 비밀번호 해시는 API 가 argon2id 로 만들어 넘긴다(svc_api 는 해시를 읽을 수 없고 이 함수로 쓰기만).
--   - **마지막 관리자 보호**: 바꾼 뒤 활성 ADMIN 이 0명이 되는 비활성화·강등은 거부. 동시에 두 관리자가 서로를 내리는
--     경우를 막으려고 관리 함수는 advisory lock(45170051)으로 한 번에 하나씩.
--   - **세션 폐기**: 역할·부서 변경, 비밀번호 초기화, 비활성화, 2단계 초기화 → 그 사용자의 세션 전부 폐기.
--   - app_users 변경은 감사 로그(V047 트리거, app_user_id = 관리자)와 auth_events(actor_user_id = 관리자)에 함께 남는다.
-- 재실행 안전: CREATE OR REPLACE / 멱등 GRANT·REVOKE.
-- =========================================================

BEGIN;

CREATE OR REPLACE FUNCTION fn_admin_require()
RETURNS bigint
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_admin bigint;
BEGIN
    SELECT u.user_id INTO v_admin FROM fn_app_session_user() u WHERE u.role = 'ADMIN';
    IF v_admin IS NULL THEN
        RAISE EXCEPTION '관리자만 할 수 있습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    PERFORM pg_advisory_xact_lock(45170051);
    RETURN v_admin;
END $$;

CREATE OR REPLACE FUNCTION fn_admin_revoke_sessions(p_user_id bigint)
RETURNS integer
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE n integer;
BEGIN
    UPDATE app_sessions SET revoked_at = now() WHERE user_id = p_user_id AND revoked_at IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END $$;

-- 이 사용자를 (비활성화하거나 ADMIN 이 아니게 하면) 활성 ADMIN 이 0명이 되는가
CREATE OR REPLACE FUNCTION fn_admin_is_last_admin(p_user_id bigint)
RETURNS boolean
LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (SELECT 1 FROM app_users WHERE user_id = p_user_id AND role = 'ADMIN' AND is_active)
       AND NOT EXISTS (SELECT 1 FROM app_users WHERE role = 'ADMIN' AND is_active AND user_id <> p_user_id)
$$;

REVOKE EXECUTE ON FUNCTION fn_admin_require(), fn_admin_revoke_sessions(bigint), fn_admin_is_last_admin(bigint) FROM PUBLIC;

-- ---------- 생성 ----------
CREATE OR REPLACE FUNCTION fn_admin_create_user(p_login text, p_display text, p_password_hash text,
                                                p_role text, p_department text, p_staff_id integer)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_admin bigint := fn_admin_require();
    v_id bigint;
BEGIN
    INSERT INTO app_users (login_name, display_name, password_hash, role, department, staff_id, must_change_password)
    VALUES (p_login, p_display, p_password_hash, p_role, p_department, p_staff_id, true)
    RETURNING user_id INTO v_id;
    PERFORM fn_auth_event('USER_CREATE', v_id, v_admin, NULL, NULL,
                          jsonb_build_object('role', p_role, 'department', p_department));
    RETURN v_id;
END $$;

-- ---------- 변경 (NULL 인자는 그대로 둠. 부서를 지우려면 p_clear_department) ----------
CREATE OR REPLACE FUNCTION fn_admin_update_user(p_user_id bigint, p_display text, p_role text, p_department text,
                                                p_clear_department boolean DEFAULT false)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_admin bigint := fn_admin_require();
    o app_users;
    v_role text;
    v_dept text;
BEGIN
    SELECT * INTO o FROM app_users WHERE user_id = p_user_id FOR UPDATE;
    IF o.user_id IS NULL THEN
        RAISE EXCEPTION '사용자가 없습니다' USING ERRCODE = 'no_data_found';
    END IF;
    v_role := coalesce(p_role, o.role);
    v_dept := CASE WHEN p_clear_department THEN NULL ELSE coalesce(p_department, o.department::text) END;
    IF o.role = 'ADMIN' AND v_role <> 'ADMIN' AND fn_admin_is_last_admin(p_user_id) THEN
        RAISE EXCEPTION '마지막 관리자는 강등할 수 없습니다' USING ERRCODE = 'check_violation';
    END IF;
    UPDATE app_users SET display_name = coalesce(p_display, o.display_name), role = v_role, department = v_dept
    WHERE user_id = p_user_id;
    IF v_role IS DISTINCT FROM o.role OR v_dept IS DISTINCT FROM o.department::text THEN
        PERFORM fn_admin_revoke_sessions(p_user_id);
    END IF;
    PERFORM fn_auth_event('USER_UPDATE', p_user_id, v_admin, NULL, NULL,
        jsonb_strip_nulls(jsonb_build_object(
            'role',       CASE WHEN v_role IS DISTINCT FROM o.role THEN jsonb_build_array(o.role, v_role) END,
            'department', CASE WHEN v_dept IS DISTINCT FROM o.department::text THEN jsonb_build_array(o.department, v_dept) END,
            'display_name_changed', CASE WHEN p_display IS DISTINCT FROM NULL AND p_display <> o.display_name THEN true END)));
END $$;

-- ---------- 비활성화 / 활성화 ----------
CREATE OR REPLACE FUNCTION fn_admin_set_active(p_user_id bigint, p_active boolean)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_admin bigint := fn_admin_require();
BEGIN
    IF NOT EXISTS (SELECT 1 FROM app_users WHERE user_id = p_user_id) THEN
        RAISE EXCEPTION '사용자가 없습니다' USING ERRCODE = 'no_data_found';
    END IF;
    IF NOT p_active AND fn_admin_is_last_admin(p_user_id) THEN
        RAISE EXCEPTION '마지막 관리자는 비활성화할 수 없습니다' USING ERRCODE = 'check_violation';
    END IF;
    UPDATE app_users SET is_active = p_active WHERE user_id = p_user_id AND is_active IS DISTINCT FROM p_active;
    IF NOT p_active THEN
        PERFORM fn_admin_revoke_sessions(p_user_id);
    END IF;
    PERFORM fn_auth_event(CASE WHEN p_active THEN 'USER_ACTIVATE' ELSE 'USER_DEACTIVATE' END, p_user_id, v_admin, NULL, NULL, NULL);
END $$;

-- ---------- 비밀번호 초기화 ----------
CREATE OR REPLACE FUNCTION fn_admin_reset_password(p_user_id bigint, p_password_hash text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_admin bigint := fn_admin_require();
BEGIN
    UPDATE app_users SET password_hash = p_password_hash, must_change_password = true WHERE user_id = p_user_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION '사용자가 없습니다' USING ERRCODE = 'no_data_found';
    END IF;
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = NULL WHERE user_id = p_user_id;
    PERFORM fn_admin_revoke_sessions(p_user_id);
    PERFORM fn_auth_event('PASSWORD_RESET', p_user_id, v_admin, NULL, NULL, NULL);
END $$;

-- ---------- 2단계 초기화 ----------
CREATE OR REPLACE FUNCTION fn_admin_reset_mfa(p_user_id bigint)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_admin bigint := fn_admin_require();
BEGIN
    IF NOT EXISTS (SELECT 1 FROM app_users WHERE user_id = p_user_id) THEN
        RAISE EXCEPTION '사용자가 없습니다' USING ERRCODE = 'no_data_found';
    END IF;
    DELETE FROM app_user_recovery_codes WHERE user_id = p_user_id;
    DELETE FROM app_user_mfa WHERE user_id = p_user_id;
    PERFORM fn_admin_revoke_sessions(p_user_id);
    PERFORM fn_auth_event('MFA_RESET', p_user_id, v_admin, NULL, NULL, NULL);
END $$;

-- ---------- 잠금 해제 ----------
CREATE OR REPLACE FUNCTION fn_admin_unlock(p_user_id bigint)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_admin bigint := fn_admin_require();
BEGIN
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = NULL WHERE user_id = p_user_id;
    PERFORM fn_auth_event('UNLOCK', p_user_id, v_admin, NULL, NULL, NULL);
END $$;

-- ---------- 목록 화면용 상태 ----------
CREATE OR REPLACE FUNCTION fn_admin_user_status()
RETURNS TABLE (user_id bigint, locked_until timestamptz, mfa_enabled boolean, recovery_codes_left bigint, active_sessions bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM fn_app_session_user() u WHERE u.role = 'ADMIN') THEN
        RAISE EXCEPTION '관리자만 할 수 있습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY
    SELECT u.user_id,
           CASE WHEN l.locked_until > now() THEN l.locked_until END,
           EXISTS (SELECT 1 FROM app_user_mfa m WHERE m.user_id = u.user_id AND m.enabled_at IS NOT NULL),
           (SELECT count(*) FROM app_user_recovery_codes c WHERE c.user_id = u.user_id AND c.used_at IS NULL),
           (SELECT count(*) FROM app_sessions s WHERE s.user_id = u.user_id AND s.revoked_at IS NULL
                AND s.expires_at > now() AND s.last_used_at > now() - interval '30 minutes')
    FROM app_users u LEFT JOIN app_login_state l ON l.user_id = u.user_id
    ORDER BY u.user_id;
END $$;

REVOKE EXECUTE ON FUNCTION
    fn_admin_create_user(text, text, text, text, text, integer),
    fn_admin_update_user(bigint, text, text, text, boolean),
    fn_admin_set_active(bigint, boolean), fn_admin_reset_password(bigint, text),
    fn_admin_reset_mfa(bigint), fn_admin_unlock(bigint), fn_admin_user_status()
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    fn_admin_create_user(text, text, text, text, text, integer),
    fn_admin_update_user(bigint, text, text, text, boolean),
    fn_admin_set_active(bigint, boolean), fn_admin_reset_password(bigint, text),
    fn_admin_reset_mfa(bigint), fn_admin_unlock(bigint), fn_admin_user_status()
TO svc_api;

COMMIT;

-- @migrate:verify
\echo ''
\echo '################ 세션 없이 관리 함수 (기대: ERROR 관리자만) ################'
BEGIN;
SET LOCAL ROLE svc_api;
SELECT fn_admin_unlock(1);
ROLLBACK;
\echo '################ 관리 함수 EXECUTE (기대: svc_api 만 t) ################'
SELECT r AS role, has_function_privilege(r, 'fn_admin_create_user(text, text, text, text, text, integer)', 'EXECUTE') AS can_create
FROM unnest(ARRAY['svc_api', 'svc_auth', 'security_admin', 'dept_dev']) r;
