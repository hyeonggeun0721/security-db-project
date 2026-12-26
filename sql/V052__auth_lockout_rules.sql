-- =========================================================
-- V052) 잠금 규칙 보완 (2-2A 보완) — V050 은 적용됨(불변)이라 함수를 여기서 바꾼다
--
-- 1) 2단계 코드 무제한 시도 차단 (결함)
--    V050 의 fn_auth_login_succeeded() 는 비밀번호만 맞으면 failed_count 를 0 으로 했다. 비밀번호를 아는 공격자가
--    "코드 4번 틀림 → 다시 로그인 → 4번 틀림" 을 반복하면 5회 잠금에 걸리지 않고 6자리 코드를 계속 맞혀 볼 수 있었다
--    (db-test 재현: tests/test_auth_db.py::test_v052_mfa_guessing_across_relogins_locks 가 V051 스키마에서 실패).
--    → 2단계가 필요한 사용자(fn_auth_mfa_required)는 **2단계까지 끝났을 때만** 0. 필요 없는 사용자는 지금처럼 비밀번호 성공 때 0.
--      비밀번호·코드·재사용 코드·복구 코드·세션 안 비밀번호 확인 실패는 모두 한 계정 횟수(15분 안 5회 → 15분 잠금).
-- 2) 잠금 때 기존 로그인 유지 (사용자 결정 2026-12-26)
--    V050 은 잠기면 그 사용자의 세션을 전부 폐기했다 — 아이디만 아는 사람이 5번 틀려 다른 사용자를 쫓아낼 수 있었다.
--    → 잠금은 **새 로그인만** 막는다. 폐기하는 것은
--        (a) 인증을 끝내지 않은 세션: 2단계 대기(필요한데 mfa_verified_at 없음), 임시 비밀번호 상태(must_change_password)
--        (b) 실패가 일어난 그 세션: 세션 안에서 현재 비밀번호 확인을 5회 틀린 경우(훔친 세션으로 비밀번호를 맞혀 보는 경우)
--    → 잠긴 동안 거부: 2단계 완료(fn_auth_mfa_complete), 복구 코드(fn_auth_recovery_complete), 비밀번호 변경.
--      기존 세션이 남아 있어도 이 경로로 2단계·비밀번호를 맞혀 볼 수 없다. 잠긴 동안의 시도는 기록만(잠금 연장 없음 — V050 과 같음).
-- 3) 새 함수 fn_auth_reauth_failed(token, addr) — 세션 안 현재 비밀번호 확인 실패(API 가 argon2 로 확인한 뒤 부른다).
--    새 기록 종류 PASSWORD_CHECK_FAIL. 주소별 실패 수(기록만)에도 넣는다.
-- 4) 비밀번호 변경에 성공하면 횟수 0(현재 비밀번호를 맞혔고, 2단계가 필요한 사용자는 2단계를 마친 세션만 바꿀 수 있다).
-- 재실행 안전: CREATE OR REPLACE / 제약·인덱스 DROP … IF EXISTS 후 생성 / 멱등 GRANT·REVOKE.
-- =========================================================

BEGIN;

-- ---------- 기록 종류 ----------
ALTER TABLE auth_events DROP CONSTRAINT IF EXISTS auth_events_type_check;
ALTER TABLE auth_events ADD CONSTRAINT auth_events_type_check CHECK (event_type IN (
    'LOGIN_OK', 'LOGIN_FAIL', 'LOCKED', 'LOGOUT', 'SESSION_REVOKE',
    'MFA_ENROLL_BEGIN', 'MFA_ENROLL', 'MFA_OK', 'MFA_FAIL', 'RECOVERY_USED', 'PASSWORD_CHANGE', 'PASSWORD_CHECK_FAIL',
    'USER_CREATE', 'USER_UPDATE', 'USER_DEACTIVATE', 'USER_ACTIVATE', 'PASSWORD_RESET', 'MFA_RESET', 'UNLOCK'));

DROP INDEX IF EXISTS idx_auth_events_addr_fail;
CREATE INDEX idx_auth_events_addr_fail ON auth_events (client_addr, occurred_at)
    WHERE event_type IN ('LOGIN_FAIL', 'MFA_FAIL', 'PASSWORD_CHECK_FAIL');

-- ---------- 내부 도우미 ----------
-- 잠금 행을 잡고(같은 사용자의 실패·성공을 한 줄로 세움) 지금 잠겨 있는지
CREATE OR REPLACE FUNCTION fn_auth_lock_held(p_user_id bigint)
RETURNS boolean
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v timestamptz;
BEGIN
    INSERT INTO app_login_state (user_id) VALUES (p_user_id) ON CONFLICT (user_id) DO NOTHING;
    SELECT locked_until INTO v FROM app_login_state WHERE user_id = p_user_id FOR UPDATE;
    RETURN v IS NOT NULL AND v > now();
END $$;

-- 실패 1회 기록 + 잠금 판정(V050 과 같은 규칙). 잠기면 **인증 미완료 세션과 실패가 일어난 세션만** 폐기.
CREATE OR REPLACE FUNCTION fn_auth_register_failure(p_user_id bigint, p_type text, p_addr inet, p_session bigint)
RETURNS timestamptz
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    st app_login_state;
    n  integer;
BEGIN
    INSERT INTO app_login_state (user_id) VALUES (p_user_id) ON CONFLICT (user_id) DO NOTHING;
    SELECT * INTO st FROM app_login_state WHERE user_id = p_user_id FOR UPDATE;

    IF st.locked_until IS NOT NULL AND st.locked_until > now() THEN
        PERFORM fn_auth_event(p_type, p_user_id, NULL, p_addr, p_session, jsonb_build_object('locked', true));
        RETURN st.locked_until;                    -- 잠긴 동안의 시도는 기록만(잠금을 늘리지 않음)
    END IF;

    IF st.window_started_at IS NULL OR st.window_started_at < now() - interval '15 minutes' THEN
        st.failed_count := 1;
        st.window_started_at := now();
    ELSE
        st.failed_count := st.failed_count + 1;
    END IF;
    PERFORM fn_auth_event(p_type, p_user_id, NULL, p_addr, p_session, jsonb_build_object('count', st.failed_count));

    IF st.failed_count >= 5 THEN
        UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = now() + interval '15 minutes'
        WHERE user_id = p_user_id;
        UPDATE app_sessions s SET revoked_at = now()
        FROM app_users u
        WHERE u.user_id = s.user_id AND s.user_id = p_user_id AND s.revoked_at IS NULL
          AND (s.session_id = p_session                                         -- 실패가 일어난 세션
               OR u.must_change_password                                        -- 임시 비밀번호 상태
               OR (s.mfa_verified_at IS NULL AND fn_auth_mfa_required(p_user_id)));   -- 2단계 대기
        GET DIAGNOSTICS n = ROW_COUNT;
        PERFORM fn_auth_event('LOCKED', p_user_id, NULL, p_addr, p_session,
                              jsonb_build_object('minutes', 15, 'revoked_sessions', n));
        RETURN now() + interval '15 minutes';
    END IF;

    UPDATE app_login_state SET failed_count = st.failed_count, window_started_at = st.window_started_at, locked_until = NULL
    WHERE user_id = p_user_id;
    RETURN NULL;
END $$;

REVOKE EXECUTE ON FUNCTION fn_auth_lock_held(bigint), fn_auth_register_failure(bigint, text, inet, bigint) FROM PUBLIC;

-- ---------- 로그인 흐름 ----------
-- 비밀번호 맞음 → 세션 발급. 횟수 0 은 2단계가 필요 없는 사용자만(필요한 사용자는 2단계 완료 때).
CREATE OR REPLACE FUNCTION fn_auth_login_succeeded(p_user_id bigint, p_token text, p_addr inet, p_ua text)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_id bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM app_users WHERE user_id = p_user_id AND is_active) THEN
        RAISE EXCEPTION '로그인할 수 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF fn_auth_lock_held(p_user_id) THEN
        RAISE EXCEPTION '로그인할 수 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT fn_auth_mfa_required(p_user_id) THEN
        UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = NULL WHERE user_id = p_user_id;
    END IF;
    v_id := fn_auth_issue_session(p_user_id, p_token, now() + interval '8 hours', NULL, p_addr, p_ua);
    PERFORM fn_auth_event('LOGIN_OK', p_user_id, NULL, p_addr, v_id, NULL);
    RETURN v_id;
END $$;

-- 코드 확인 성공(API 가 맞춘 step). 잠겨 있으면 거부(기록만, NULL). 그 밖은 V050 과 같음.
CREATE OR REPLACE FUNCTION fn_auth_mfa_complete(p_token text, p_step bigint, p_new_token text,
                                                p_recovery_codes text[], p_addr inet)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    s  app_sessions;
    m  app_user_mfa;
    v_new bigint;
    v_enroll boolean;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF fn_auth_lock_held(s.user_id) THEN
        PERFORM fn_auth_register_failure(s.user_id, 'MFA_FAIL', p_addr, s.session_id);   -- 잠긴 동안: 기록만
        RETURN NULL;
    END IF;
    SELECT * INTO m FROM app_user_mfa WHERE user_id = s.user_id FOR UPDATE;
    IF m.user_id IS NULL THEN
        RAISE EXCEPTION '2단계 인증이 등록되지 않았습니다' USING ERRCODE = 'no_data_found';
    END IF;
    IF p_step IS NULL OR p_step < 0 OR (m.last_used_step IS NOT NULL AND p_step <= m.last_used_step) THEN
        PERFORM fn_auth_register_failure(s.user_id, 'MFA_FAIL', p_addr, s.session_id);
        RETURN NULL;
    END IF;
    v_enroll := m.enabled_at IS NULL;
    IF v_enroll THEN
        IF p_recovery_codes IS NULL OR cardinality(p_recovery_codes) < 8 THEN
            RAISE EXCEPTION '복구 코드가 필요합니다' USING ERRCODE = 'invalid_parameter_value';
        END IF;
        UPDATE app_user_mfa SET enabled_at = now(), last_used_step = p_step WHERE user_id = s.user_id;
        DELETE FROM app_user_recovery_codes WHERE user_id = s.user_id;
        INSERT INTO app_user_recovery_codes (user_id, code_hash)
        SELECT s.user_id, sha256(convert_to(c, 'UTF8')) FROM unnest(p_recovery_codes) c;
    ELSE
        UPDATE app_user_mfa SET last_used_step = p_step WHERE user_id = s.user_id;
    END IF;
    UPDATE app_sessions SET revoked_at = now() WHERE session_id = s.session_id;
    v_new := fn_auth_issue_session(s.user_id, p_new_token, s.expires_at, now(), p_addr, s.user_agent);
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL WHERE user_id = s.user_id;
    PERFORM fn_auth_event(CASE WHEN v_enroll THEN 'MFA_ENROLL' ELSE 'MFA_OK' END, s.user_id, NULL, p_addr, v_new, NULL);
    RETURN v_new;
END $$;

-- 복구 코드로 2단계 완료(한 번만). 잠겨 있으면 거부(코드는 쓰지 않음, 기록만).
CREATE OR REPLACE FUNCTION fn_auth_recovery_complete(p_token text, p_code text, p_new_token text, p_addr inet)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    s  app_sessions;
    v_code bigint;
    v_new bigint;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF fn_auth_lock_held(s.user_id) THEN
        PERFORM fn_auth_register_failure(s.user_id, 'MFA_FAIL', p_addr, s.session_id);   -- 잠긴 동안: 기록만
        RETURN NULL;
    END IF;
    UPDATE app_user_recovery_codes SET used_at = now()
    WHERE user_id = s.user_id AND used_at IS NULL AND code_hash = sha256(convert_to(coalesce(p_code, ''), 'UTF8'))
      AND EXISTS (SELECT 1 FROM app_user_mfa m WHERE m.user_id = s.user_id AND m.enabled_at IS NOT NULL)
    RETURNING code_id INTO v_code;
    IF v_code IS NULL THEN
        PERFORM fn_auth_register_failure(s.user_id, 'MFA_FAIL', p_addr, s.session_id);
        RETURN NULL;
    END IF;
    UPDATE app_sessions SET revoked_at = now() WHERE session_id = s.session_id;
    v_new := fn_auth_issue_session(s.user_id, p_new_token, s.expires_at, now(), p_addr, s.user_agent);
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL WHERE user_id = s.user_id;
    PERFORM fn_auth_event('RECOVERY_USED', s.user_id, NULL, p_addr, v_new,
                          jsonb_build_object('remaining', (SELECT count(*) FROM app_user_recovery_codes
                                                           WHERE user_id = s.user_id AND used_at IS NULL)));
    RETURN v_new;
END $$;

-- 세션 안에서 현재 비밀번호 확인 실패(비밀번호 변경 등). 잠긴 시각 또는 NULL. 5회째면 이 세션도 폐기.
CREATE OR REPLACE FUNCTION fn_auth_reauth_failed(p_token text, p_addr inet)
RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE s app_sessions;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN fn_auth_register_failure(s.user_id, 'PASSWORD_CHECK_FAIL', p_addr, s.session_id);
END $$;

-- 비밀번호 변경: 잠긴 동안 거부. 성공하면 횟수 0. 그 밖은 V050 과 같음.
CREATE OR REPLACE FUNCTION fn_auth_change_password(p_token text, p_new_hash text, p_new_token text, p_addr inet)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    s app_sessions;
    v_new bigint;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL OR (s.mfa_verified_at IS NULL AND fn_auth_mfa_required(s.user_id)) THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF fn_auth_lock_held(s.user_id) THEN
        RAISE EXCEPTION '잠긴 계정은 비밀번호를 바꿀 수 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    UPDATE app_users SET password_hash = p_new_hash, must_change_password = false WHERE user_id = s.user_id;
    UPDATE app_sessions SET revoked_at = now() WHERE user_id = s.user_id AND revoked_at IS NULL;
    v_new := fn_auth_issue_session(s.user_id, p_new_token, s.expires_at, s.mfa_verified_at, p_addr, s.user_agent);
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL WHERE user_id = s.user_id;
    PERFORM fn_auth_event('PASSWORD_CHANGE', s.user_id, s.user_id, p_addr, v_new, NULL);
    RETURN v_new;
END $$;

-- 접속 주소별 실패 수(기록만 — 잠금에는 쓰지 않음)
CREATE OR REPLACE FUNCTION fn_auth_addr_failures(p_addr inet, p_window interval DEFAULT '15 minutes')
RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT count(*) FROM auth_events
    WHERE client_addr = p_addr AND event_type IN ('LOGIN_FAIL', 'MFA_FAIL', 'PASSWORD_CHECK_FAIL')
      AND occurred_at > now() - p_window
$$;

REVOKE EXECUTE ON FUNCTION fn_auth_reauth_failed(text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_auth_reauth_failed(text, inet) TO svc_auth;

COMMIT;

-- @migrate:verify
\echo ''
\echo '################ fn_auth_reauth_failed EXECUTE (기대: svc_auth t, svc_api f, security_admin f) ################'
SELECT r AS role, has_function_privilege(r, 'fn_auth_reauth_failed(text, inet)', 'EXECUTE') AS can_exec
FROM unnest(ARRAY['svc_auth', 'svc_api', 'security_admin']) r;

\echo '################ 내부 도우미 EXECUTE (기대: 0개 행) ################'
SELECT r, f FROM unnest(ARRAY['svc_auth', 'svc_api']) r,
     unnest(ARRAY['fn_auth_lock_held(bigint)', 'fn_auth_register_failure(bigint, text, inet, bigint)']) f
WHERE has_function_privilege(r, f, 'EXECUTE');

\echo '################ 재현: 코드 4회 → 재로그인 → 1회 (기대: locked t, 인증 세션 유지 t, 대기 세션 끊김 t) ################'
BEGIN;
DO $$
DECLARE
    v_uid bigint; v_full text := repeat('f', 43); v_pend text; v_lock timestamptz; i int;
BEGIN
    INSERT INTO app_users (login_name, display_name, password_hash, role)
    VALUES ('v052_verify_' || txid_current(), 'v052', '$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2g', 'ANALYST')
    RETURNING user_id INTO v_uid;
    INSERT INTO app_user_mfa (user_id, secret_ciphertext, enabled_at, last_used_step) VALUES (v_uid, decode(repeat('01', 60), 'hex'), now(), 1);
    PERFORM fn_auth_issue_session(v_uid, v_full, now() + interval '8 hours', now(), NULL, NULL);   -- 인증을 끝낸 세션
    v_pend := repeat('a', 43);
    PERFORM fn_auth_login_succeeded(v_uid, v_pend, NULL, NULL);
    FOR i IN 1..4 LOOP PERFORM fn_auth_mfa_failed(v_pend, NULL); END LOOP;
    v_pend := repeat('b', 43);
    PERFORM fn_auth_login_succeeded(v_uid, v_pend, NULL, NULL);
    v_lock := fn_auth_mfa_failed(v_pend, NULL);
    PERFORM set_config('v052.verify', format('locked %s / full_alive %s / pending_revoked %s', v_lock IS NOT NULL,
        (fn_auth_live_session(v_full)).session_id IS NOT NULL, (fn_auth_live_session(v_pend)).session_id IS NULL), true);
END $$;
SELECT current_setting('v052.verify') AS result;
ROLLBACK;
