-- =====================================================================
-- V057: 2-5B 사용자 관리 재확인 — 사용자 만들기·역할 변경·비밀번호 초기화·2단계 초기화는 **현재 비밀번호를 다시 확인한 직후**에만
-- =====================================================================
-- 목적: 로그인된 화면을 잠깐 빌린 사람이 관리자를 만들거나 다른 계정을 넘겨받지 못하게(지시서 2-5 B6).
-- - 비밀번호 확인은 API(argon2)가 하고, 맞으면 svc_auth 의 fn_auth_reauth_ok() 가 **이 세션에** 재확인 시각을 남긴다.
-- - 위 4가지 관리 함수는 이 세션의 재확인이 5분 안이면 그 표시를 **지우고(한 번만)** 진행, 없으면 42501 'reauth_required'.
--   → JSON API 로 바로 불러도 재확인 없이는 DB 가 거부한다(화면과 같은 규칙).
-- - 틀린 비밀번호는 기존 fn_auth_reauth_failed()(2-2A: 계정 실패 횟수에 합산, 5회면 잠금·세션 종료).
-- - 자기 자신에게 위험한 관리 동작은 DB 가 거부(409 'self_action'): 자기 비활성화·자기 역할 변경·관리자 경로로 자기 비밀번호·2단계 초기화.
--   (자기 비밀번호·2단계는 '내 정보' 화면에서 바꾼다.) 마지막 관리자 보호(V051)는 그대로.
-- =====================================================================

ALTER TABLE app_sessions ADD COLUMN IF NOT EXISTS reauth_at timestamptz;
ALTER TABLE app_sessions DROP CONSTRAINT IF EXISTS app_sessions_reauth_after_created;
ALTER TABLE app_sessions ADD CONSTRAINT app_sessions_reauth_after_created CHECK (reauth_at IS NULL OR reauth_at >= created_at);
COMMENT ON COLUMN app_sessions.reauth_at IS 'V057 현재 비밀번호 재확인 시각(관리 동작 1번에 쓰고 지움, 5분 유효)';

ALTER TABLE auth_events DROP CONSTRAINT IF EXISTS auth_events_type_check;
ALTER TABLE auth_events ADD CONSTRAINT auth_events_type_check CHECK (event_type IN (
    'LOGIN_OK', 'LOGIN_FAIL', 'LOCKED', 'LOGOUT', 'SESSION_REVOKE',
    'MFA_ENROLL_BEGIN', 'MFA_ENROLL', 'MFA_OK', 'MFA_FAIL', 'RECOVERY_USED', 'PASSWORD_CHANGE', 'PASSWORD_CHECK_FAIL',
    'USER_CREATE', 'USER_UPDATE', 'USER_DEACTIVATE', 'USER_ACTIVATE', 'PASSWORD_RESET', 'MFA_RESET', 'UNLOCK',
    'REAUTH_OK'));

-- 재확인 성공(svc_auth): 살아 있고 잠기지 않은 세션에만. 실패 횟수는 0 으로(비밀번호 변경 성공과 같은 규칙)
CREATE OR REPLACE FUNCTION fn_auth_reauth_ok(p_token text, p_addr inet)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE s app_sessions;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL OR fn_auth_lock_held(s.user_id) THEN
        RETURN false;
    END IF;
    UPDATE app_sessions SET reauth_at = now() WHERE session_id = s.session_id;
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL WHERE user_id = s.user_id AND locked_until IS NULL;
    PERFORM fn_auth_event('REAUTH_OK', s.user_id, s.user_id, p_addr, s.session_id, NULL);
    RETURN true;
END $$;
REVOKE EXECUTE ON FUNCTION fn_auth_reauth_ok(text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_auth_reauth_ok(text, inet) TO svc_auth;

-- 관리 함수 안에서: 이 요청의 세션에 5분 안의 재확인이 있으면 지우고 통과, 없으면 거부
CREATE OR REPLACE FUNCTION fn_admin_consume_reauth()
RETURNS void
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    UPDATE app_sessions SET reauth_at = NULL
    WHERE token_hash = fn_auth_token_hash(coalesce(current_setting('app.session', true), ''))
      AND revoked_at IS NULL AND reauth_at IS NOT NULL AND reauth_at > now() - interval '5 minutes';
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'insufficient_privilege', MESSAGE = 'reauth_required';
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION fn_admin_consume_reauth() FROM PUBLIC;

CREATE OR REPLACE FUNCTION fn_admin_self_action() RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$ BEGIN RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'self_action'; END $$;
REVOKE EXECUTE ON FUNCTION fn_admin_self_action() FROM PUBLIC;

-- ---------- 사용자 만들기: 재확인 ----------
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
    PERFORM fn_admin_consume_reauth();
    INSERT INTO app_users (login_name, display_name, password_hash, role, department, staff_id, must_change_password)
    VALUES (p_login, p_display, p_password_hash, p_role, p_department, p_staff_id, true)
    RETURNING user_id INTO v_id;
    PERFORM fn_auth_event('USER_CREATE', v_id, v_admin, NULL, NULL,
                          jsonb_build_object('role', p_role, 'department', p_department));
    RETURN v_id;
END $$;

-- ---------- 변경: 역할이 바뀌면 재확인, 자기 역할은 못 바꿈 ----------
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
    IF v_role IS DISTINCT FROM o.role THEN
        IF p_user_id = v_admin THEN PERFORM fn_admin_self_action(); END IF;
        IF o.role = 'ADMIN' AND fn_admin_is_last_admin(p_user_id) THEN
            RAISE EXCEPTION '마지막 관리자는 강등할 수 없습니다' USING ERRCODE = 'check_violation';
        END IF;
        PERFORM fn_admin_consume_reauth();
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

-- ---------- 비활성화: 자기 자신은 안 됨 ----------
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
    IF NOT p_active AND p_user_id = v_admin THEN PERFORM fn_admin_self_action(); END IF;
    IF NOT p_active AND fn_admin_is_last_admin(p_user_id) THEN
        RAISE EXCEPTION '마지막 관리자는 비활성화할 수 없습니다' USING ERRCODE = 'check_violation';
    END IF;
    UPDATE app_users SET is_active = p_active WHERE user_id = p_user_id AND is_active IS DISTINCT FROM p_active;
    IF NOT p_active THEN
        PERFORM fn_admin_revoke_sessions(p_user_id);
    END IF;
    PERFORM fn_auth_event(CASE WHEN p_active THEN 'USER_ACTIVATE' ELSE 'USER_DEACTIVATE' END, p_user_id, v_admin, NULL, NULL, NULL);
END $$;

-- ---------- 비밀번호 초기화: 재확인, 자기 자신은 '내 정보'에서 ----------
CREATE OR REPLACE FUNCTION fn_admin_reset_password(p_user_id bigint, p_password_hash text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_admin bigint := fn_admin_require();
BEGIN
    IF p_user_id = v_admin THEN PERFORM fn_admin_self_action(); END IF;
    IF NOT EXISTS (SELECT 1 FROM app_users WHERE user_id = p_user_id) THEN
        RAISE EXCEPTION '사용자가 없습니다' USING ERRCODE = 'no_data_found';
    END IF;
    PERFORM fn_admin_consume_reauth();
    UPDATE app_users SET password_hash = p_password_hash, must_change_password = true WHERE user_id = p_user_id;
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = NULL WHERE user_id = p_user_id;
    PERFORM fn_admin_revoke_sessions(p_user_id);
    PERFORM fn_auth_event('PASSWORD_RESET', p_user_id, v_admin, NULL, NULL, NULL);
END $$;

-- ---------- 2단계 초기화: 재확인, 자기 자신은 안 됨 ----------
CREATE OR REPLACE FUNCTION fn_admin_reset_mfa(p_user_id bigint)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_admin bigint := fn_admin_require();
BEGIN
    IF p_user_id = v_admin THEN PERFORM fn_admin_self_action(); END IF;
    IF NOT EXISTS (SELECT 1 FROM app_users WHERE user_id = p_user_id) THEN
        RAISE EXCEPTION '사용자가 없습니다' USING ERRCODE = 'no_data_found';
    END IF;
    PERFORM fn_admin_consume_reauth();
    DELETE FROM app_user_recovery_codes WHERE user_id = p_user_id;
    DELETE FROM app_user_mfa WHERE user_id = p_user_id;
    PERFORM fn_admin_revoke_sessions(p_user_id);
    PERFORM fn_auth_event('MFA_RESET', p_user_id, v_admin, NULL, NULL, NULL);
END $$;

-- =====================================================================
-- 화면용: 지금 못 하는 동작과 그 이유(규칙 함수 그대로 — 화면이 따로 판단하지 않게)
-- 반환: (action, code) — code 는 fn_flow_rule 의 'F:…'/'S:…' 에서 앞 두 글자를 뗀 것. 단순 상태 불일치('state')는 뺀다.
-- =====================================================================
CREATE OR REPLACE FUNCTION fn_case_blocked(p_event integer) RETURNS TABLE (action text, code text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE u record; c event_cases; v_sev text; a text; r text;
BEGIN
    SELECT s.user_id, s.role INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN RETURN; END IF;
    SELECT e.severity INTO v_sev FROM security_events e
    WHERE e.event_id = p_event AND e.asset_id IN (SELECT fn_app_visible_asset_ids());
    IF v_sev IS NULL THEN RETURN; END IF;
    SELECT * INTO c FROM event_cases WHERE event_id = p_event;
    FOREACH a IN ARRAY ARRAY['ASSIGN', 'CLAIM', 'START', 'RESPOND', 'REQUEST_REVIEW', 'PROPOSE_CLOSE', 'CLOSE',
                             'CLOSE_NOW', 'SEND_BACK', 'REOPEN'] LOOP
        r := fn_case_rule(a, c, v_sev, u.user_id, u.role);
        IF r IS NOT NULL AND r <> 'S:state' THEN action := a; code := substr(r, 3); RETURN NEXT; END IF;
    END LOOP;
END $$;

CREATE OR REPLACE FUNCTION fn_vcase_blocked(p_asset integer, p_vuln integer) RETURNS TABLE (action text, code text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE u record; c vuln_cases; v_sev text; a text; r text;
BEGIN
    SELECT s.user_id, s.role INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN RETURN; END IF;
    SELECT v.severity INTO v_sev FROM asset_vulnerabilities av JOIN vulnerabilities v ON v.vuln_id = av.vuln_id
    WHERE av.asset_id = p_asset AND av.vuln_id = p_vuln AND av.asset_id IN (SELECT fn_app_visible_asset_ids());
    IF v_sev IS NULL THEN RETURN; END IF;
    SELECT * INTO c FROM vuln_cases WHERE asset_id = p_asset AND vuln_id = p_vuln;
    FOREACH a IN ARRAY ARRAY['ASSIGN', 'CLAIM', 'START', 'RESPOND', 'REQUEST_REVIEW', 'PROPOSE_CLOSE', 'CLOSE',
                             'CLOSE_NOW', 'SEND_BACK', 'REOPEN'] LOOP
        r := fn_vcase_rule(a, c, v_sev, u.user_id, u.role);
        IF r IS NOT NULL AND r <> 'S:state' THEN action := a; code := substr(r, 3); RETURN NEXT; END IF;
    END LOOP;
END $$;
REVOKE EXECUTE ON FUNCTION fn_case_blocked(integer), fn_vcase_blocked(integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_case_blocked(integer), fn_vcase_blocked(integer, integer) TO svc_api;

-- 화면용: 한 동작만 판단. COST 를 크게 둬서 플래너가 싼 조건(상태)으로 먼저 거른 행에만 부르게 한다(할 일 목록의 '내가 종료할 수 있는 확인 대기'를 건마다 동작 10개 다 보지 않게). 규칙은 fn_case_rule 그대로
CREATE OR REPLACE FUNCTION fn_case_can(p_event integer, p_action text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER COST 1000 SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE u record; c event_cases; v_sev text;
BEGIN
    SELECT s.user_id, s.role INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN RETURN false; END IF;
    SELECT e.severity INTO v_sev FROM security_events e
    WHERE e.event_id = p_event AND e.asset_id IN (SELECT fn_app_visible_asset_ids());
    IF v_sev IS NULL THEN RETURN false; END IF;
    SELECT * INTO c FROM event_cases WHERE event_id = p_event;
    RETURN fn_case_rule(p_action, c, v_sev, u.user_id, u.role) IS NULL;
END $$;

CREATE OR REPLACE FUNCTION fn_vcase_can(p_asset integer, p_vuln integer, p_action text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER COST 1000 SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE u record; c vuln_cases; v_sev text;
BEGIN
    SELECT s.user_id, s.role INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN RETURN false; END IF;
    SELECT v.severity INTO v_sev FROM asset_vulnerabilities av JOIN vulnerabilities v ON v.vuln_id = av.vuln_id
    WHERE av.asset_id = p_asset AND av.vuln_id = p_vuln AND av.asset_id IN (SELECT fn_app_visible_asset_ids());
    IF v_sev IS NULL THEN RETURN false; END IF;
    SELECT * INTO c FROM vuln_cases WHERE asset_id = p_asset AND vuln_id = p_vuln;
    RETURN fn_vcase_rule(p_action, c, v_sev, u.user_id, u.role) IS NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_case_can(integer, text), fn_vcase_can(integer, integer, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_case_can(integer, text), fn_vcase_can(integer, integer, text) TO svc_api;

-- 화면용: 이 관리자가 대상 계정에 대해 알아야 할 것(자기 자신·마지막 관리자) — 버튼 대신 이유를 보여 주려고
CREATE OR REPLACE FUNCTION fn_admin_target_flags(p_user_id bigint)
RETURNS TABLE (is_self boolean, is_last_admin boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_me bigint;
BEGIN
    SELECT s.user_id INTO v_me FROM fn_app_session_user() s WHERE s.role = 'ADMIN';
    IF v_me IS NULL THEN
        RAISE EXCEPTION '관리자만' USING ERRCODE = 'insufficient_privilege';
    END IF;
    is_self := p_user_id = v_me;
    is_last_admin := fn_admin_is_last_admin(p_user_id);
    RETURN NEXT;
END $$;
REVOKE EXECUTE ON FUNCTION fn_admin_target_flags(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_admin_target_flags(bigint) TO svc_api;

-- @migrate:verify
\echo '################ 재확인 함수 권한 (기대: svc_auth t, svc_api f) ################'
SELECT has_function_privilege('svc_auth', 'fn_auth_reauth_ok(text, inet)', 'EXECUTE') AS auth,
       has_function_privilege('svc_api', 'fn_auth_reauth_ok(text, inet)', 'EXECUTE') AS api,
       has_function_privilege('svc_api', 'fn_admin_consume_reauth()', 'EXECUTE') AS api_consume;
\echo '################ 관리 함수에 재확인 (기대: 4) ################'
SELECT count(*) FROM pg_proc WHERE proname IN ('fn_admin_create_user', 'fn_admin_update_user', 'fn_admin_reset_password', 'fn_admin_reset_mfa')
   AND prosrc LIKE '%fn_admin_consume_reauth()%';
\echo '################ 재확인을 쓰는 위치: 사용자 추가 전·역할 바뀔 때 (기대: t t) ################'
SELECT position('fn_admin_consume_reauth()' in p1.prosrc) < position('INSERT INTO app_users' in p1.prosrc) AS create_before_insert,
       p2.prosrc LIKE '%IF v_role IS DISTINCT FROM o.role THEN%fn_admin_consume_reauth()%' AS update_on_role_change
FROM pg_proc p1, pg_proc p2 WHERE p1.proname = 'fn_admin_create_user' AND p2.proname = 'fn_admin_update_user';
\echo '################ 화면용 함수 권한 (기대: t t t t t) ################'
SELECT has_function_privilege('svc_api', 'fn_case_blocked(integer)', 'EXECUTE') AS cb,
       has_function_privilege('svc_api', 'fn_vcase_blocked(integer, integer)', 'EXECUTE') AS vb,
       has_function_privilege('svc_api', 'fn_case_can(integer, text)', 'EXECUTE') AS cc,
       has_function_privilege('svc_api', 'fn_vcase_can(integer, integer, text)', 'EXECUTE') AS vc,
       has_function_privilege('svc_api', 'fn_admin_target_flags(bigint)', 'EXECUTE') AS tf;
\echo '################ 남아 있는 재확인 표시 (기대: 0) ################'
SELECT count(*) FROM app_sessions WHERE reauth_at IS NOT NULL;
\echo '################ 해시체인 (기대 0) ################'
SELECT count(*) FROM fn_verify_audit_chain();
