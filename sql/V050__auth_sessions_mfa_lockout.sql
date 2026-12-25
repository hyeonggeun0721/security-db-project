-- =========================================================
-- V050) 로그인 DB (2-2A): 세션 만료 · 2단계 인증 · 로그인 실패 잠금 · 인증 기록
--
-- 사용자 결정(2026-12-26)
--   세션: 미사용 30분, 최대 8시간. 로그인 5회 실패 → 15분 잠금(저절로 풀림, 관리자가 먼저 풀 수 있음 — V051).
--   2단계 인증: ADMIN·ANALYST 필수, MANAGER·DEPT_USER 선택 — **켰으면 그때부터 필수**.
--   접속 주소별 실패: **기록만**(잠금은 계정별만). API 컨테이너에서는 모든 요청이 Docker 게이트웨이 주소 하나로 보여
--     주소별 잠금이 곧 전원 잠금이 되기 때문(외부 공개·프록시를 둘 때 다시 정한다). 세는 함수 fn_auth_addr_failures().
--
-- 1) 세션: fn_app_session_user() 가 **DB 에서** 미사용 30분(last_used_at)과 최대 8시간(CHECK)을 강제한다.
--    last_used_at 갱신은 fn_auth_touch() — 1분 넘게 지났을 때만 UPDATE(요청마다 쓰지 않음).
--    2단계 인증 필요 = role ∈ {ADMIN, ANALYST} 또는 켠 사용자(app_user_mfa.enabled_at). 미완료 세션은 업무상 "아무도 아님".
--    must_change_password(관리자가 만든·초기화한 비밀번호) 인 동안도 업무상 "아무도 아님" — 비밀번호 변경만 가능.
-- 2) 2단계 인증(TOTP)
--    app_user_mfa.secret_ciphertext: API 가 secrets/ 의 키로 암호화한 값만 저장(DB 는 평문 비밀키를 모른다 — TOTP 계산은 API).
--    재사용 차단: API 가 맞춘 시간 단계(step)를 넘기면 DB 가 last_used_step 보다 **큰 경우만** 받는다(같은 코드·이전 코드 거부).
--    복구 코드: sha256 해시만(app_user_recovery_codes), 한 번 쓰면 used_at. 원문은 등록 때 사용자에게 한 번만 보여 준다(API).
--    2단계 실패도 계정 실패 횟수에 들어간다(6자리 코드 무차별 대입 방지).
-- 3) 잠금: app_login_state — 15분 안의 실패 5회 → locked_until = now()+15분, 잠기면 그 사용자의 세션 전부 폐기.
--    성공하면 횟수 0. 잠긴 동안의 시도는 기록만 하고 잠금을 늘리지 않는다.
-- 4) 인증 기록 auth_events (추가만 가능 — 수정·삭제·TRUNCATE 는 정리 함수 안에서만)
--    LOGIN_OK·LOGIN_FAIL·LOCKED·LOGOUT·MFA_ENROLL_BEGIN·MFA_ENROLL·MFA_OK·MFA_FAIL·RECOVERY_USED·PASSWORD_CHANGE·
--    SESSION_REVOKE (+ V051 의 사용자 관리 이벤트). **없는 아이디는 원문 대신 login_hmac**(API 가 secrets 키로 만든
--    HMAC-SHA256 32바이트)만 — 비밀번호를 아이디 칸에 넣은 경우에도 원문이 남지 않는다. 같은 문자열의 반복 시도는 같은 값으로 묶인다.
--    보존: **1년**(audit_log 와 같음). 정리: fn_purge_auth_events() — 1년 지난 인증 기록 + 만료·폐기 30일 지난 세션 삭제.
--    잡 연결은 2-2B(스케줄러 이미지 재빌드 때). 그 전에는 쌓이기만 한다(첫 삭제 대상은 2027-12).
-- 5) 함수: 로그인 흐름은 전부 SECURITY DEFINER 함수(svc_auth 만 EXECUTE). 토큰은 **함수 인자(바인드 파라미터)** 로만 받고
--    DB 가 sha256 을 계산한다. svc_auth 의 app_sessions 직접 권한(V045 의 조회·생성·수정)은 회수 — 함수로만.
-- 재실행 안전: IF NOT EXISTS / CREATE OR REPLACE / DROP … IF EXISTS / 멱등 GRANT·REVOKE.
-- =========================================================

BEGIN;

-- ---------- 컬럼 ----------
ALTER TABLE app_users ADD COLUMN IF NOT EXISTS must_change_password boolean NOT NULL DEFAULT false;
ALTER TABLE app_sessions ADD COLUMN IF NOT EXISTS client_addr inet;
ALTER TABLE app_sessions ADD COLUMN IF NOT EXISTS user_agent text;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'app_sessions_max_8h') THEN
        ALTER TABLE app_sessions ADD CONSTRAINT app_sessions_max_8h CHECK (expires_at <= created_at + interval '8 hours');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'app_sessions_user_agent_len') THEN
        ALTER TABLE app_sessions ADD CONSTRAINT app_sessions_user_agent_len CHECK (user_agent IS NULL OR length(user_agent) <= 200);
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_app_sessions_expires ON app_sessions (expires_at);
GRANT SELECT (must_change_password) ON app_users TO svc_api;

-- ---------- 2단계 인증 ----------
CREATE TABLE IF NOT EXISTS app_user_mfa (
    user_id           bigint PRIMARY KEY,
    secret_ciphertext bytea       NOT NULL,
    enabled_at        timestamptz,                 -- NULL = 등록 중(아직 확인 안 함)
    last_used_step    bigint,                      -- 마지막으로 받은 TOTP 시간 단계(재사용 차단)
    created_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT app_user_mfa_ciphertext_len CHECK (octet_length(secret_ciphertext) BETWEEN 28 AND 512),
    CONSTRAINT app_user_mfa_step_nonneg CHECK (last_used_step IS NULL OR last_used_step >= 0),
    CONSTRAINT fk_app_user_mfa_user FOREIGN KEY (user_id) REFERENCES app_users(user_id) ON UPDATE CASCADE ON DELETE RESTRICT
);
COMMENT ON TABLE app_user_mfa IS 'V050 TOTP. 비밀키는 API 가 secrets 키로 암호화한 값만. enabled_at 이 있으면 역할과 무관하게 2단계 필수';

CREATE TABLE IF NOT EXISTS app_user_recovery_codes (
    code_id    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id    bigint      NOT NULL,
    code_hash  bytea       NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    used_at    timestamptz,
    CONSTRAINT app_user_recovery_codes_sha256 CHECK (octet_length(code_hash) = 32),
    CONSTRAINT app_user_recovery_codes_unique UNIQUE (code_hash),
    CONSTRAINT fk_app_user_recovery_codes_user FOREIGN KEY (user_id) REFERENCES app_users(user_id)
        ON UPDATE CASCADE ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_app_user_recovery_codes_user ON app_user_recovery_codes (user_id);
COMMENT ON TABLE app_user_recovery_codes IS 'V050 일회용 복구 코드 — sha256 해시만. 원문은 등록 때 한 번만 사용자에게';

-- ---------- 잠금 상태 (감사 대상 아님 — 실패마다 감사 행이 생기지 않게 app_users 와 분리) ----------
CREATE TABLE IF NOT EXISTS app_login_state (
    user_id           bigint PRIMARY KEY,
    failed_count      integer     NOT NULL DEFAULT 0,
    window_started_at timestamptz,
    locked_until      timestamptz,
    CONSTRAINT app_login_state_count_nonneg CHECK (failed_count >= 0),
    CONSTRAINT fk_app_login_state_user FOREIGN KEY (user_id) REFERENCES app_users(user_id) ON UPDATE CASCADE ON DELETE RESTRICT
);

-- ---------- 인증 기록 ----------
CREATE TABLE IF NOT EXISTS auth_events (
    event_id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at   timestamptz NOT NULL DEFAULT now(),
    event_type    text        NOT NULL,
    user_id       bigint,                          -- 대상 사용자(없는 아이디면 NULL)
    actor_user_id bigint,                          -- 관리 작업을 한 사용자(V051)
    login_hmac    bytea,                           -- 없는 아이디: HMAC-SHA256(서버 키, 소문자 아이디). 원문 저장 안 함
    client_addr   inet,
    session_id    bigint,                          -- FK 없음(세션 정리 뒤에도 기록은 남는다)
    detail        jsonb,
    CONSTRAINT auth_events_type_check CHECK (event_type IN (
        'LOGIN_OK', 'LOGIN_FAIL', 'LOCKED', 'LOGOUT', 'SESSION_REVOKE',
        'MFA_ENROLL_BEGIN', 'MFA_ENROLL', 'MFA_OK', 'MFA_FAIL', 'RECOVERY_USED', 'PASSWORD_CHANGE',
        'USER_CREATE', 'USER_UPDATE', 'USER_DEACTIVATE', 'USER_ACTIVATE', 'PASSWORD_RESET', 'MFA_RESET', 'UNLOCK')),
    CONSTRAINT auth_events_login_hmac_len CHECK (login_hmac IS NULL OR octet_length(login_hmac) = 32),
    CONSTRAINT auth_events_detail_len CHECK (detail IS NULL OR octet_length(detail::text) <= 2000),
    CONSTRAINT fk_auth_events_user  FOREIGN KEY (user_id)       REFERENCES app_users(user_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_auth_events_actor FOREIGN KEY (actor_user_id) REFERENCES app_users(user_id) ON UPDATE CASCADE ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_auth_events_time ON auth_events (occurred_at);
CREATE INDEX IF NOT EXISTS idx_auth_events_user_time ON auth_events (user_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_auth_events_addr_fail ON auth_events (client_addr, occurred_at) WHERE event_type IN ('LOGIN_FAIL', 'MFA_FAIL');
COMMENT ON TABLE auth_events IS 'V050 인증 기록(추가만). 보존 1년 — fn_purge_auth_events(). 없는 아이디는 login_hmac 만';

CREATE OR REPLACE FUNCTION fn_auth_events_block_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('auth_events.maintenance', true) = 'on' THEN
        RETURN OLD;                                -- 정리 함수 안에서만
    END IF;
    RAISE EXCEPTION 'auth_events 는 추가만 가능합니다: % 불가 (정리 함수만 예외)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END $$;
REVOKE EXECUTE ON FUNCTION fn_auth_events_block_mutation() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_auth_events_no_update ON auth_events;
CREATE TRIGGER trg_auth_events_no_update BEFORE UPDATE OR DELETE ON auth_events
    FOR EACH ROW EXECUTE FUNCTION fn_auth_events_block_mutation();
DROP TRIGGER IF EXISTS trg_auth_events_no_truncate ON auth_events;
CREATE TRIGGER trg_auth_events_no_truncate BEFORE TRUNCATE ON auth_events
    FOR EACH STATEMENT EXECUTE FUNCTION fn_auth_events_block_mutation();

REVOKE ALL ON app_user_mfa, app_user_recovery_codes, app_login_state, auth_events FROM PUBLIC;
-- svc_auth 의 app_sessions 직접 쓰기는 함수로 대체(V045 에서 준 것 회수)
REVOKE ALL ON app_sessions FROM svc_auth;

-- ---------- 내부 도우미 (EXECUTE 는 아무에게도 주지 않는다 — 아래 SECURITY DEFINER 함수 안에서만) ----------
CREATE OR REPLACE FUNCTION fn_auth_token_hash(p_token text)
RETURNS bytea
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT sha256(convert_to(NULLIF(p_token, ''), 'UTF8')) $$;

CREATE OR REPLACE FUNCTION fn_auth_mfa_required(p_user_id bigint)
RETURNS boolean
LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (SELECT 1 FROM app_users u WHERE u.user_id = p_user_id AND u.role IN ('ADMIN', 'ANALYST'))
        OR EXISTS (SELECT 1 FROM app_user_mfa m WHERE m.user_id = p_user_id AND m.enabled_at IS NOT NULL)
$$;

-- 살아 있는 세션(2단계 완료 여부와 무관): 폐기·만료·미사용 30분·비활성 계정이 아님
CREATE OR REPLACE FUNCTION fn_auth_live_session(p_token text)
RETURNS app_sessions
LANGUAGE sql STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT s.*
    FROM app_sessions s JOIN app_users u ON u.user_id = s.user_id
    WHERE s.token_hash = fn_auth_token_hash(p_token)
      AND s.revoked_at IS NULL
      AND s.expires_at > now()
      AND s.last_used_at > now() - interval '30 minutes'
      AND u.is_active
$$;

CREATE OR REPLACE FUNCTION fn_auth_event(p_type text, p_user bigint, p_actor bigint, p_addr inet,
                                         p_session bigint, p_detail jsonb, p_login_hmac bytea DEFAULT NULL)
RETURNS void
LANGUAGE sql VOLATILE
SET search_path = pg_catalog, public, pg_temp
AS $$
    INSERT INTO auth_events (event_type, user_id, actor_user_id, client_addr, session_id, detail, login_hmac)
    VALUES (p_type, p_user, p_actor, p_addr, p_session, p_detail, p_login_hmac)
$$;

-- 실패 1회 기록 + 잠금 판정. 잠긴 시각을 돌려준다(아니면 NULL). 잠기면 그 사용자의 세션 전부 폐기.
CREATE OR REPLACE FUNCTION fn_auth_register_failure(p_user_id bigint, p_type text, p_addr inet, p_session bigint)
RETURNS timestamptz
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    st app_login_state;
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
        UPDATE app_sessions SET revoked_at = now() WHERE user_id = p_user_id AND revoked_at IS NULL;
        PERFORM fn_auth_event('LOCKED', p_user_id, NULL, p_addr, p_session, jsonb_build_object('minutes', 15));
        RETURN now() + interval '15 minutes';
    END IF;

    UPDATE app_login_state SET failed_count = st.failed_count, window_started_at = st.window_started_at, locked_until = NULL
    WHERE user_id = p_user_id;
    RETURN NULL;
END $$;

-- 세션 새로 발급(로그인·2단계 완료·비밀번호 변경 때 — 세션 고정 방지). 최대 8시간은 처음 로그인 기준으로 이어 간다.
CREATE OR REPLACE FUNCTION fn_auth_issue_session(p_user_id bigint, p_token text, p_expires timestamptz,
                                                 p_mfa_verified timestamptz, p_addr inet, p_ua text)
RETURNS bigint
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_id bigint;
BEGIN
    IF p_token IS NULL OR length(p_token) < 43 THEN          -- 256비트 난수(base64url 43자) 이상만
        RAISE EXCEPTION '세션 토큰이 너무 짧습니다' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    INSERT INTO app_sessions (token_hash, user_id, created_at, last_used_at, expires_at, mfa_verified_at, client_addr, user_agent)
    VALUES (fn_auth_token_hash(p_token), p_user_id, now(), now(), p_expires,
            CASE WHEN p_mfa_verified IS NULL THEN NULL ELSE now() END, p_addr, left(p_ua, 200))
    RETURNING session_id INTO v_id;
    RETURN v_id;
END $$;

REVOKE EXECUTE ON FUNCTION fn_auth_token_hash(text), fn_auth_mfa_required(bigint), fn_auth_live_session(text),
    fn_auth_event(text, bigint, bigint, inet, bigint, jsonb, bytea), fn_auth_register_failure(bigint, text, inet, bigint),
    fn_auth_issue_session(bigint, text, timestamptz, timestamptz, inet, text) FROM PUBLIC;

-- ---------- 업무용 사용자 확인 (V046 의 것을 강화) ----------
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
      AND s.last_used_at > now() - interval '30 minutes'          -- 미사용 30분 (V050)
      AND u.is_active
      AND NOT u.must_change_password                              -- 임시 비밀번호인 동안은 업무 불가 (V050)
      AND (s.mfa_verified_at IS NOT NULL
           OR NOT (u.role IN ('ADMIN', 'ANALYST')
                   OR EXISTS (SELECT 1 FROM app_user_mfa m WHERE m.user_id = u.user_id AND m.enabled_at IS NOT NULL)))
$$;

-- ---------- 로그인 흐름 (svc_auth) ----------
-- 아이디로 찾기. 없는 아이디면 0행(API 는 같은 시간을 쓰도록 가짜 해시로 검증을 흉내 낸다)
CREATE OR REPLACE FUNCTION fn_auth_lookup(p_login text)
RETURNS TABLE (user_id bigint, password_hash text, is_active boolean, locked_until timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT u.user_id, u.password_hash, u.is_active,
           CASE WHEN l.locked_until > now() THEN l.locked_until END
    FROM app_users u LEFT JOIN app_login_state l ON l.user_id = u.user_id
    WHERE lower(u.login_name) = lower(p_login)
$$;

-- 비밀번호 틀림(또는 없는 아이디: p_user_id NULL + p_login_hmac)
CREATE OR REPLACE FUNCTION fn_auth_login_failed(p_user_id bigint, p_login_hmac bytea, p_addr inet)
RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF p_user_id IS NULL OR NOT EXISTS (SELECT 1 FROM app_users WHERE user_id = p_user_id) THEN
        PERFORM fn_auth_event('LOGIN_FAIL', NULL, NULL, p_addr, NULL, jsonb_build_object('unknown_login', true), p_login_hmac);
        RETURN NULL;
    END IF;
    RETURN fn_auth_register_failure(p_user_id, 'LOGIN_FAIL', p_addr, NULL);
END $$;

-- 비밀번호 맞음 → 세션 발급(2단계 미완료 상태). 잠김·비활성이면 거부.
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
    IF EXISTS (SELECT 1 FROM app_login_state WHERE user_id = p_user_id AND locked_until > now()) THEN
        RAISE EXCEPTION '로그인할 수 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = NULL WHERE user_id = p_user_id;
    v_id := fn_auth_issue_session(p_user_id, p_token, now() + interval '8 hours', NULL, p_addr, p_ua);
    PERFORM fn_auth_event('LOGIN_OK', p_user_id, NULL, p_addr, v_id, NULL);
    RETURN v_id;
END $$;

-- 세션 상태(2단계 전 화면용). 살아 있는 세션이 아니면 0행.
CREATE OR REPLACE FUNCTION fn_auth_session_state(p_token text)
RETURNS TABLE (session_id bigint, user_id bigint, login_name text, display_name text, role text, department text,
               mfa_required boolean, mfa_enabled boolean, mfa_pending boolean, mfa_verified boolean,
               must_change_password boolean, created_at timestamptz, expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT s.session_id, u.user_id, u.login_name, u.display_name, u.role, u.department::text,
           fn_auth_mfa_required(u.user_id),
           EXISTS (SELECT 1 FROM app_user_mfa m WHERE m.user_id = u.user_id AND m.enabled_at IS NOT NULL),
           EXISTS (SELECT 1 FROM app_user_mfa m WHERE m.user_id = u.user_id AND m.enabled_at IS NULL),
           s.mfa_verified_at IS NOT NULL,
           u.must_change_password, s.created_at, s.expires_at
    FROM fn_auth_live_session(p_token) s JOIN app_users u ON u.user_id = s.user_id
$$;

-- 마지막 사용 갱신(1분 넘었을 때만). 살아 있는 세션이면 true.
CREATE OR REPLACE FUNCTION fn_auth_touch(p_token text)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE s app_sessions;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RETURN false;
    END IF;
    IF s.last_used_at < now() - interval '1 minute' THEN
        UPDATE app_sessions SET last_used_at = now() WHERE session_id = s.session_id;
    END IF;
    RETURN true;
END $$;

CREATE OR REPLACE FUNCTION fn_auth_logout(p_token text, p_addr inet)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE s app_sessions;
BEGIN
    SELECT * INTO s FROM app_sessions WHERE token_hash = fn_auth_token_hash(p_token) AND revoked_at IS NULL;
    IF s.session_id IS NULL THEN
        RETURN false;
    END IF;
    UPDATE app_sessions SET revoked_at = now() WHERE session_id = s.session_id;
    PERFORM fn_auth_event('LOGOUT', s.user_id, NULL, p_addr, s.session_id, NULL);
    RETURN true;
END $$;

-- ---------- 2단계 인증 (svc_auth) ----------
CREATE OR REPLACE FUNCTION fn_auth_mfa_state(p_token text)
RETURNS TABLE (secret_ciphertext bytea, enabled boolean, last_used_step bigint)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT m.secret_ciphertext, m.enabled_at IS NOT NULL, m.last_used_step
    FROM fn_auth_live_session(p_token) s JOIN app_user_mfa m ON m.user_id = s.user_id
$$;

-- 등록 시작: 아직 켜지지 않은 경우에만(켠 뒤 바꾸려면 관리자 초기화 — V051)
CREATE OR REPLACE FUNCTION fn_auth_mfa_begin(p_token text, p_ciphertext bytea, p_addr inet)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE s app_sessions;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF EXISTS (SELECT 1 FROM app_user_mfa WHERE user_id = s.user_id AND enabled_at IS NOT NULL) THEN
        RAISE EXCEPTION '이미 2단계 인증이 켜져 있습니다' USING ERRCODE = 'unique_violation';
    END IF;
    INSERT INTO app_user_mfa (user_id, secret_ciphertext, enabled_at, last_used_step)
    VALUES (s.user_id, p_ciphertext, NULL, NULL)
    ON CONFLICT (user_id) DO UPDATE SET secret_ciphertext = EXCLUDED.secret_ciphertext, created_at = now(), last_used_step = NULL;
    PERFORM fn_auth_event('MFA_ENROLL_BEGIN', s.user_id, NULL, p_addr, s.session_id, NULL);
END $$;

-- 코드 확인 성공(API 가 맞춘 step) → 재사용 검사 → (등록 중이면 켜고 복구 코드 저장) → 세션 새로 발급(2단계 완료).
-- 재사용이면 NULL(실패 1회로 셈).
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
    SELECT * INTO m FROM app_user_mfa WHERE user_id = s.user_id FOR UPDATE;
    IF m.user_id IS NULL THEN
        RAISE EXCEPTION '2단계 인증이 등록되지 않았습니다' USING ERRCODE = 'no_data_found';
    END IF;
    IF p_step IS NULL OR p_step < 0 OR (m.last_used_step IS NOT NULL AND p_step <= m.last_used_step) THEN
        -- 같은 코드·이전 코드 재사용 → 실패 1회(기록·잠금 판정). 예외 대신 NULL — 기록이 롤백되지 않게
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

-- 복구 코드로 2단계 완료(한 번만). 틀리면 실패 횟수에 넣고 NULL.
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

-- 코드 틀림 → 실패 횟수(5회면 잠금·세션 폐기). 잠긴 시각 또는 NULL.
CREATE OR REPLACE FUNCTION fn_auth_mfa_failed(p_token text, p_addr inet)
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
    RETURN fn_auth_register_failure(s.user_id, 'MFA_FAIL', p_addr, s.session_id);
END $$;

-- ---------- 비밀번호 변경 · 내 세션 (svc_auth) ----------
-- 현재 비밀번호 확인은 API(argon2) 가 한 뒤 부른다. 2단계가 필요한 사용자는 완료된 세션이어야 한다.
-- 그 사용자의 세션을 전부 폐기하고 새 세션 하나를 발급(2단계 완료 상태·최대 시각은 이어 감).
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
    UPDATE app_users SET password_hash = p_new_hash, must_change_password = false WHERE user_id = s.user_id;
    UPDATE app_sessions SET revoked_at = now() WHERE user_id = s.user_id AND revoked_at IS NULL;
    v_new := fn_auth_issue_session(s.user_id, p_new_token, s.expires_at, s.mfa_verified_at, p_addr, s.user_agent);
    PERFORM fn_auth_event('PASSWORD_CHANGE', s.user_id, s.user_id, p_addr, v_new, NULL);
    RETURN v_new;
END $$;

CREATE OR REPLACE FUNCTION fn_auth_my_sessions(p_token text)
RETURNS TABLE (session_id bigint, created_at timestamptz, last_used_at timestamptz, expires_at timestamptz,
               client_addr inet, user_agent text, is_current boolean)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT a.session_id, a.created_at, a.last_used_at, a.expires_at, a.client_addr, a.user_agent,
           a.session_id = me.session_id
    FROM fn_auth_live_session(p_token) me
    JOIN app_sessions a ON a.user_id = me.user_id
    WHERE a.revoked_at IS NULL AND a.expires_at > now() AND a.last_used_at > now() - interval '30 minutes'
    ORDER BY a.created_at DESC
$$;

CREATE OR REPLACE FUNCTION fn_auth_revoke_my_session(p_token text, p_session_id bigint, p_addr inet)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    me app_sessions;
    n  integer;
BEGIN
    me := fn_auth_live_session(p_token);
    IF me.session_id IS NULL THEN
        RETURN false;
    END IF;
    UPDATE app_sessions SET revoked_at = now()
    WHERE session_id = p_session_id AND user_id = me.user_id AND revoked_at IS NULL;   -- 남의 세션 번호는 0행
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n = 1 THEN
        PERFORM fn_auth_event('SESSION_REVOKE', me.user_id, me.user_id, p_addr, p_session_id, NULL);
    END IF;
    RETURN n = 1;
END $$;

-- 접속 주소별 실패 수(기록만 — 잠금에는 쓰지 않음. 사용자 결정 2026-12-26)
CREATE OR REPLACE FUNCTION fn_auth_addr_failures(p_addr inet, p_window interval DEFAULT '15 minutes')
RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT count(*) FROM auth_events
    WHERE client_addr = p_addr AND event_type IN ('LOGIN_FAIL', 'MFA_FAIL') AND occurred_at > now() - p_window
$$;

-- ---------- 정리 (보존 1년) ----------
CREATE OR REPLACE FUNCTION fn_purge_auth_events(p_retention interval DEFAULT '1 year')
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE n bigint; m bigint;
BEGIN
    PERFORM set_config('auth_events.maintenance', 'on', true);
    DELETE FROM auth_events WHERE occurred_at < now() - p_retention;
    GET DIAGNOSTICS n = ROW_COUNT;
    PERFORM set_config('auth_events.maintenance', 'off', true);
    DELETE FROM app_sessions WHERE coalesce(revoked_at, expires_at) < now() - interval '30 days';
    GET DIAGNOSTICS m = ROW_COUNT;
    RETURN n + m;
END $$;

-- ---------- 권한 ----------
REVOKE EXECUTE ON FUNCTION
    fn_auth_lookup(text), fn_auth_login_failed(bigint, bytea, inet), fn_auth_login_succeeded(bigint, text, inet, text),
    fn_auth_session_state(text), fn_auth_touch(text), fn_auth_logout(text, inet),
    fn_auth_mfa_state(text), fn_auth_mfa_begin(text, bytea, inet), fn_auth_mfa_complete(text, bigint, text, text[], inet),
    fn_auth_recovery_complete(text, text, text, inet), fn_auth_mfa_failed(text, inet),
    fn_auth_change_password(text, text, text, inet), fn_auth_my_sessions(text), fn_auth_revoke_my_session(text, bigint, inet),
    fn_auth_addr_failures(inet, interval), fn_purge_auth_events(interval)
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    fn_auth_lookup(text), fn_auth_login_failed(bigint, bytea, inet), fn_auth_login_succeeded(bigint, text, inet, text),
    fn_auth_session_state(text), fn_auth_touch(text), fn_auth_logout(text, inet),
    fn_auth_mfa_state(text), fn_auth_mfa_begin(text, bytea, inet), fn_auth_mfa_complete(text, bigint, text, text[], inet),
    fn_auth_recovery_complete(text, text, text, inet), fn_auth_mfa_failed(text, inet),
    fn_auth_change_password(text, text, text, inet), fn_auth_my_sessions(text), fn_auth_revoke_my_session(text, bigint, inet),
    fn_auth_addr_failures(inet, interval)
TO svc_auth;
GRANT EXECUTE ON FUNCTION fn_purge_auth_events(interval) TO svc_maintenance;

COMMIT;

-- @migrate:verify
\echo ''
\echo '################ 로그인 함수는 svc_auth 만 (기대: svc_auth t, svc_api f, security_admin f) ################'
SELECT r AS role, has_function_privilege(r, 'fn_auth_login_succeeded(bigint, text, inet, text)', 'EXECUTE') AS can_issue
FROM unnest(ARRAY['svc_auth', 'svc_api', 'security_admin']) r;

\echo '################ 새 테이블 직접 접근 (기대: 전부 f) ################'
SELECT t, r, has_table_privilege(r, t, 'SELECT,INSERT,UPDATE,DELETE') AS any_priv
FROM unnest(ARRAY['app_user_mfa', 'app_user_recovery_codes', 'app_login_state', 'auth_events']) t,
     unnest(ARRAY['svc_api', 'svc_auth', 'security_admin']) r
WHERE has_table_privilege(r, t, 'SELECT,INSERT,UPDATE,DELETE');
\echo '(0개 행이면 정상)'

\echo '################ auth_events 수정 (기대: ERROR 추가만 가능) ################'
BEGIN;
UPDATE auth_events SET detail = NULL;
TRUNCATE auth_events;
ROLLBACK;
