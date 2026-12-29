-- =====================================================================
-- V065: 3-3A 로그인 구조 — 비밀번호와 2단계 코드를 **DB 가 직접** 확인한다 (2-6 R-1)
-- =====================================================================
-- 전에는 API 만 확인하고 DB 함수는 "확인됐다"는 말을 믿었다. 이제 DB 가 근거를 받아 스스로 판단하고, 말만 믿는 함수는 없앤다.
--
-- 1) 비밀번호
--    API 가 argon2id 를 계산해 그 **결과값**(32바이트)을 보내고, DB 는 sha256(결과값) 만 저장·비교한다.
--    password_hash = '$argon2id-sha256$v=19$m=65536,t=3,p=4$<소금값>$<sha256(결과값)>'  (base64, 채움 문자 없음)
--    옛 '$argon2id$…$<결과값>' 은 여기서 그 자리에서 바꾼다 — 비밀번호를 다시 정할 필요가 없다. 옛 형식은 제약이 거부한다.
--    소금값은 fn_auth_password_params() 로만. 없는 아이디에는 DB 안의 난수 키로 만든 **항상 같은** 가짜 소금값.
--    계산 조건은 모두 같아야 한다(제약이 강제) — 조건으로 있는 아이디를 알아낼 수 없고, 약한 조건으로 바꿀 수도 없다.
-- 2) 2단계 코드
--    app_user_mfa.secret_sha256 = sha256(비밀키). API 가 푼 비밀키와 코드를 함께 보내면 DB 가 비밀키가 맞는지 보고
--    RFC 6238 코드를 직접 계산한다(앞뒤 1단계, 재사용 차단). 확인값이 없는 계정은 통과하지 못한다
--    (기존 등록자는 맥에서 scripts/fill_mfa_verifier.py 로 한 번 채운다). HMAC-SHA1 은 pgcrypto(전용 스키마 secdb_crypto).
-- 3) 두 단계(시도 → 결과) — svc_auth 를 쥔 사람은 **트랜잭션도 마음대로** 할 수 있다
--    결과를 알려 준 트랜잭션을 되돌리면 실패 기록·횟수도 사라져 잠금 없이 계속 맞혀 볼 수 있다. 그래서
--      ① …_begin  : 시도를 적는다. 맞았는지는 알려 주지 않는다(시도 번호만).
--      ② …_finish·…_complete·change_password : **①이 커밋된 뒤 다른 트랜잭션에서만** 결과를 알려 주고 기록·잠금을 처리한다.
--    ②를 되돌리거나 부르지 않으면 시도가 남아 한도(5회)에 들어가고, 60초 뒤 실패로 정리된다(다음 시도 때 또는 loginwatch, V066).
--    시각은 clock_timestamp() — 오래 열어 둔 트랜잭션의 now() 로 잠금을 과거에 걸게 하지 못한다. READ COMMITTED 만 받는다.
-- 4) 잠금 순서: (감사 체인) → app_users → app_login_state → app_auth_attempts → 나머지
--
-- 없앤 함수: fn_auth_lookup, fn_auth_login_failed, fn_auth_login_succeeded, fn_auth_mfa_failed, fn_auth_reauth_failed,
--            fn_auth_reauth_ok, 그리고 옛 모양의 fn_auth_mfa_begin / mfa_complete / recovery_complete / change_password / mfa_state
-- 막지 못하는 것: API 컨테이너 전체가 뚫린 경우(그때 로그인하는 사람의 비밀번호를 볼 수 있음).
-- 한 트랜잭션 — 중간에 실패하면 전부 되돌아간다. 세션·복구 코드는 건드리지 않는다.
-- =====================================================================

\set VERBOSITY terse
BEGIN;
-- 제약 위반의 DETAIL(행 전체)이 서버 로그·화면에 나오지 않게
SET LOCAL log_error_verbosity = terse;
SELECT fn_audit_chain_lock_now();

-- ---------------------------------------------------------------------
-- 0) pgcrypto — 전용 스키마. 서비스 role 은 스키마도 함수도 쓸 수 없다(아래 SECURITY DEFINER 함수 안에서만)
-- ---------------------------------------------------------------------
CREATE SCHEMA IF NOT EXISTS secdb_crypto;
REVOKE ALL ON SCHEMA secdb_crypto FROM PUBLIC;
CREATE EXTENSION IF NOT EXISTS pgcrypto SCHEMA secdb_crypto;
DO $$
BEGIN
    IF (SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'pgcrypto')
       IS DISTINCT FROM 'secdb_crypto' THEN
        RAISE EXCEPTION 'pgcrypto 가 이미 다른 스키마에 있습니다 — 확인 후 다시 하세요';
    END IF;
END $$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA secdb_crypto FROM PUBLIC;

-- ---------------------------------------------------------------------
-- 1) 저장 형식
-- ---------------------------------------------------------------------
-- 가짜 소금값을 만드는 난수 키(이 DB 에서만, 아무 서비스 role 도 읽지 못함)
CREATE TABLE IF NOT EXISTS app_auth_secret (
    only_row      boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    fake_salt_key bytea NOT NULL CHECK (octet_length(fake_salt_key) = 32)
);
REVOKE ALL ON app_auth_secret FROM PUBLIC;
INSERT INTO app_auth_secret (fake_salt_key) VALUES (secdb_crypto.gen_random_bytes(32)) ON CONFLICT DO NOTHING;
COMMENT ON TABLE app_auth_secret IS 'V065 없는 아이디에 돌려줄 가짜 소금값의 키. 함수만 읽는다';

DO $$
DECLARE n integer;
BEGIN
    SELECT count(*) INTO n FROM app_users
    WHERE password_hash !~ '^\$argon2id\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$'
      AND password_hash !~ '^\$argon2id-sha256\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$';
    IF n > 0 THEN
        RAISE EXCEPTION '비밀번호 해시 형식이 예상과 다른 사용자 %명 — 아무것도 바꾸지 않았습니다', n;
    END IF;
END $$;

ALTER TABLE app_users DROP CONSTRAINT app_users_password_hash_phc;
-- 옛 결과값 → sha256(결과값). (감사 로그에는 password_hash_changed 만 남는다 — V047)
UPDATE app_users
SET password_hash = '$argon2id-sha256$v=19$m=65536,t=3,p=4$' || split_part(password_hash, '$', 5) || '$'
                    || rtrim(encode(sha256(decode(split_part(password_hash, '$', 6) || '=', 'base64')), 'base64'), '=')
WHERE password_hash LIKE '$argon2id$%';
ALTER TABLE app_users ADD CONSTRAINT app_users_password_hash_phc
    CHECK (password_hash ~ '^\$argon2id-sha256\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$');
COMMENT ON COLUMN app_users.password_hash IS
    'V065 $argon2id-sha256$…$소금값$sha256(argon2id 결과값). 결과값 자체는 저장하지 않는다. 서비스 role 은 읽을 수 없다';

ALTER TABLE app_user_mfa ADD COLUMN IF NOT EXISTS secret_sha256 bytea;
ALTER TABLE app_user_mfa DROP CONSTRAINT IF EXISTS app_user_mfa_secret_sha256_len;
ALTER TABLE app_user_mfa ADD CONSTRAINT app_user_mfa_secret_sha256_len CHECK (octet_length(secret_sha256) = 32);
COMMENT ON COLUMN app_user_mfa.secret_sha256 IS 'V065 sha256(TOTP 비밀키) — DB 가 비밀키를 확인하는 값. NULL 이면 2단계를 통과할 수 없다(scripts/fill_mfa_verifier.py)';

-- 시각 기본값: 트랜잭션 시작이 아니라 실제 시각(오래 연 트랜잭션이 기록을 과거로 적지 못하게)
ALTER TABLE auth_events ALTER COLUMN occurred_at SET DEFAULT clock_timestamp();

-- svc_auth 의 표 직접 조회를 모두 없앤다 — 함수만으로 충분하다
REVOKE ALL ON app_users FROM svc_auth;
DROP POLICY IF EXISTS p_app_users_svc_auth ON app_users;

-- ---------------------------------------------------------------------
-- 2) 시도 기록
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS app_auth_attempts (
    attempt_id  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind        text        NOT NULL CHECK (kind IN ('LOGIN', 'PASSWORD', 'MFA', 'RECOVERY')),
    user_id     bigint      REFERENCES app_users(user_id) ON UPDATE CASCADE ON DELETE RESTRICT,   -- NULL = 없는 아이디
    session_id  bigint,
    client_addr inet,
    login_hmac  bytea       CHECK (login_hmac IS NULL OR octet_length(login_hmac) = 32),
    matched     boolean     NOT NULL,               -- 맞았는가 — 결과 단계 전에는 누구에게도 알려 주지 않는다
    matched_ref bigint      NOT NULL DEFAULT -1,    -- 2단계: 맞은 시간 단계 / 복구 코드: 코드 번호
    cred_ref    bytea       NOT NULL,               -- 그때의 확인값 표시(그 사이 비밀번호·비밀키가 바뀌었으면 무효)
    refused     boolean     NOT NULL,               -- 시작할 때 이미 잠김이거나 한도를 채움
    begun_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
    begun_xid   xid8        NOT NULL DEFAULT pg_current_xact_id()
);
CREATE INDEX IF NOT EXISTS idx_app_auth_attempts_user ON app_auth_attempts (user_id, begun_at);
REVOKE ALL ON app_auth_attempts FROM PUBLIC;
COMMENT ON TABLE app_auth_attempts IS 'V065 결과를 아직 알려 주지 않은 확인 시도. 결과 단계에서 지우고, 60초가 지나면 실패로 정리한다. 함수만 쓴다';

-- ---------------------------------------------------------------------
-- 3) 내부 도우미 (EXECUTE 는 아무에게도 주지 않는다)
-- ---------------------------------------------------------------------
-- 걸린 시간으로 앞부분이 얼마나 맞았는지 알 수 없게: 매번 새 난수를 섞은 해시끼리 비교
CREATE FUNCTION fn_auth_same(a bytea, b bytea) RETURNS boolean
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE k bytea := secdb_crypto.gen_random_bytes(32);
BEGIN
    RETURN (sha256(k || coalesce(a, ''::bytea)) = sha256(k || coalesce(b, ''::bytea))) AND a IS NOT NULL AND b IS NOT NULL;
END $$;

-- RFC 6238(HMAC-SHA1). p_step = 시각 / 30초
CREATE FUNCTION fn_auth_totp_at(p_secret bytea, p_step bigint, p_digits integer DEFAULT 6) RETURNS text
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    mac bytea := secdb_crypto.hmac(int8send(p_step), p_secret, 'sha1');
    o   integer := get_byte(mac, 19) & 15;
    v   bigint;
BEGIN
    v := ((get_byte(mac, o) & 127)::bigint << 24) | (get_byte(mac, o + 1) << 16) | (get_byte(mac, o + 2) << 8) | get_byte(mac, o + 3);
    RETURN lpad((v % (10::numeric ^ p_digits)::bigint)::text, p_digits, '0');
END $$;

-- 앞뒤 1단계 안에서 맞은 시간 단계(없으면 -1). 늘 셋 다 계산한다
CREATE FUNCTION fn_auth_totp_step(p_secret bytea, p_code text) RETURNS bigint
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    t bigint := floor(extract(epoch FROM clock_timestamp()) / 30)::bigint;
    s bigint;
    found_step bigint := -1;
BEGIN
    FOR s IN t - 1 .. t + 1 LOOP
        IF fn_auth_same(convert_to(fn_auth_totp_at(p_secret, s), 'UTF8'), convert_to(p_code, 'UTF8')) THEN
            found_step := s;
        END IF;
    END LOOP;
    RETURN found_step;
END $$;

CREATE FUNCTION fn_auth_require_read_committed() RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION '이 함수는 READ COMMITTED 에서만 씁니다' USING ERRCODE = 'invalid_transaction_state';
    END IF;
END $$;

CREATE FUNCTION fn_auth_fail_type(p_kind text) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT CASE p_kind WHEN 'LOGIN' THEN 'LOGIN_FAIL' WHEN 'PASSWORD' THEN 'PASSWORD_CHECK_FAIL' ELSE 'MFA_FAIL' END $$;

-- 지금의 확인값 표시. 시도 뒤 비밀번호·비밀키가 바뀌었는지 본다
CREATE FUNCTION fn_auth_cred_ref(p_kind text, p_user bigint) RETURNS bytea
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT coalesce(CASE
        WHEN p_kind IN ('LOGIN', 'PASSWORD') THEN (SELECT sha256(convert_to(password_hash, 'UTF8')) FROM app_users WHERE user_id = p_user)
        ELSE (SELECT coalesce(secret_sha256, ''::bytea) || int8send((extract(epoch FROM created_at) * 1000000)::bigint)
              FROM app_user_mfa WHERE user_id = p_user) END, ''::bytea)
$$;

-- V052 와 같은 규칙, 시각만 clock_timestamp()
CREATE OR REPLACE FUNCTION fn_auth_lock_held(p_user_id bigint)
RETURNS boolean
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v timestamptz;
BEGIN
    INSERT INTO app_login_state (user_id) VALUES (p_user_id) ON CONFLICT (user_id) DO NOTHING;
    SELECT locked_until INTO v FROM app_login_state WHERE user_id = p_user_id FOR UPDATE;
    RETURN v IS NOT NULL AND v > clock_timestamp();
END $$;

CREATE OR REPLACE FUNCTION fn_auth_register_failure(p_user_id bigint, p_type text, p_addr inet, p_session bigint)
RETURNS timestamptz
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    st    app_login_state;
    n     integer;
    v_now timestamptz;
BEGIN
    INSERT INTO app_login_state (user_id) VALUES (p_user_id) ON CONFLICT (user_id) DO NOTHING;
    SELECT * INTO st FROM app_login_state WHERE user_id = p_user_id FOR UPDATE;
    v_now := clock_timestamp();

    IF st.locked_until IS NOT NULL AND st.locked_until > v_now THEN
        PERFORM fn_auth_event(p_type, p_user_id, NULL, p_addr, p_session, jsonb_build_object('locked', true));
        RETURN st.locked_until;                    -- 잠긴 동안의 시도는 기록만(잠금을 늘리지 않음)
    END IF;

    IF st.window_started_at IS NULL OR st.window_started_at < v_now - interval '15 minutes' THEN
        st.failed_count := 1;
        st.window_started_at := v_now;
    ELSE
        st.failed_count := st.failed_count + 1;
    END IF;
    PERFORM fn_auth_event(p_type, p_user_id, NULL, p_addr, p_session, jsonb_build_object('count', st.failed_count));

    IF st.failed_count >= 5 THEN
        UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = v_now + interval '15 minutes'
        WHERE user_id = p_user_id;
        UPDATE app_sessions s SET revoked_at = greatest(v_now, s.created_at)
        FROM app_users u
        WHERE u.user_id = s.user_id AND s.user_id = p_user_id AND s.revoked_at IS NULL
          AND (s.session_id = p_session                                         -- 실패가 일어난 세션
               OR u.must_change_password                                        -- 임시 비밀번호 상태
               OR (s.mfa_verified_at IS NULL AND fn_auth_mfa_required(p_user_id)));   -- 2단계 대기
        GET DIAGNOSTICS n = ROW_COUNT;
        PERFORM fn_auth_event('LOCKED', p_user_id, NULL, p_addr, p_session,
                              jsonb_build_object('minutes', 15, 'revoked_sessions', n));
        RETURN v_now + interval '15 minutes';
    END IF;

    UPDATE app_login_state SET failed_count = st.failed_count, window_started_at = st.window_started_at, locked_until = NULL
    WHERE user_id = p_user_id;
    RETURN NULL;
END $$;

-- 결과를 받지 않고 남은 시도를 실패로 정리(이 사용자, p_age 보다 오래된 것)
CREATE FUNCTION fn_auth_settle_user(p_user_id bigint, p_age interval DEFAULT '60 seconds') RETURNS integer
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE a app_auth_attempts; n integer := 0;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM app_auth_attempts WHERE user_id = p_user_id AND begun_at <= clock_timestamp() - p_age) THEN
        RETURN 0;
    END IF;
    PERFORM fn_auth_lock_held(p_user_id);
    FOR a IN SELECT * FROM app_auth_attempts WHERE user_id = p_user_id AND begun_at <= clock_timestamp() - p_age
             ORDER BY begun_at, attempt_id FOR UPDATE LOOP
        DELETE FROM app_auth_attempts WHERE attempt_id = a.attempt_id;
        PERFORM fn_auth_register_failure(p_user_id, fn_auth_fail_type(a.kind), a.client_addr, a.session_id);
        n := n + 1;
    END LOOP;
    RETURN n;
END $$;

-- 모두 정리(loginwatch 가 5분마다 부른다 — V066). 다른 트랜잭션이 잡고 있는 사용자는 건너뛰고 다음에
CREATE FUNCTION fn_auth_settle_attempts() RETURNS integer
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE a app_auth_attempts; u bigint; n integer := 0;
BEGIN
    FOR a IN SELECT * FROM app_auth_attempts WHERE user_id IS NULL AND begun_at <= clock_timestamp() - interval '60 seconds'
             ORDER BY begun_at FOR UPDATE SKIP LOCKED LOOP
        DELETE FROM app_auth_attempts WHERE attempt_id = a.attempt_id;
        PERFORM fn_auth_event('LOGIN_FAIL', NULL, NULL, a.client_addr, NULL, jsonb_build_object('unknown_login', true), a.login_hmac);
        n := n + 1;
    END LOOP;
    FOR u IN SELECT DISTINCT user_id FROM app_auth_attempts
             WHERE user_id IS NOT NULL AND begun_at <= clock_timestamp() - interval '60 seconds' ORDER BY 1 LOOP
        PERFORM 1 FROM app_login_state WHERE user_id = u FOR UPDATE SKIP LOCKED;
        IF FOUND THEN
            n := n + fn_auth_settle_user(u);
        END IF;
    END LOOP;
    RETURN n;
END $$;

-- 시도 적기. 맞았는지에 따라 달라지는 것은 저장하는 값뿐이다(쓰는 표·행 수·오류가 같다)
CREATE FUNCTION fn_auth_attempt_open(p_kind text, p_user bigint, p_session bigint, p_matched boolean, p_ref bigint,
                                     p_cred bytea, p_login_hmac bytea, p_addr inet) RETURNS uuid
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_id      uuid;
    v_refused boolean := false;
    v_used    integer;
BEGIN
    IF p_user IS NOT NULL THEN
        PERFORM 1 FROM app_users WHERE user_id = p_user FOR KEY SHARE;       -- 잠금 순서: app_users 먼저
        PERFORM fn_auth_settle_user(p_user);
        v_refused := fn_auth_lock_held(p_user);
        SELECT CASE WHEN window_started_at >= clock_timestamp() - interval '15 minutes' THEN failed_count ELSE 0 END
          INTO v_used FROM app_login_state WHERE user_id = p_user;
        -- 아직 결과를 받지 않은 시도도 실패로 보고 센다
        SELECT coalesce(v_used, 0) + count(*) INTO v_used FROM app_auth_attempts WHERE user_id = p_user AND NOT refused;
        v_refused := v_refused OR v_used >= 5;
    END IF;
    INSERT INTO app_auth_attempts (kind, user_id, session_id, client_addr, login_hmac, matched, matched_ref, cred_ref, refused)
    VALUES (p_kind, p_user, p_session, p_addr, CASE WHEN p_user IS NULL THEN p_login_hmac END,
            coalesce(p_matched, false), coalesce(p_ref, -1), coalesce(p_cred, ''::bytea), v_refused)
    RETURNING attempt_id INTO v_id;
    RETURN v_id;
END $$;

-- 결과 단계의 공통 부분: 커밋된 시도인지 확인 → 잠금 → 시도 지우기 → 판단. 아니면 실패를 적고 matched = false
CREATE FUNCTION fn_auth_attempt_take(p_attempt uuid, p_kind text, p_session bigint) RETURNS app_auth_attempts
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    a        app_auth_attempts;
    v_active boolean;
    v_locked boolean;
BEGIN
    PERFORM fn_auth_require_read_committed();
    SELECT * INTO a FROM app_auth_attempts WHERE attempt_id = p_attempt;
    IF a.attempt_id IS NULL OR a.kind <> p_kind OR a.session_id IS DISTINCT FROM p_session THEN
        RAISE EXCEPTION '확인 시도가 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF a.begun_xid = pg_current_xact_id() THEN
        RAISE EXCEPTION '시도를 먼저 커밋해야 결과를 받을 수 있습니다' USING ERRCODE = 'invalid_transaction_state';
    END IF;
    IF a.user_id IS NOT NULL THEN
        SELECT is_active INTO v_active FROM app_users WHERE user_id = a.user_id FOR NO KEY UPDATE;
        v_locked := fn_auth_lock_held(a.user_id);
    END IF;
    DELETE FROM app_auth_attempts WHERE attempt_id = p_attempt RETURNING * INTO a;
    IF a.attempt_id IS NULL THEN                                             -- 그 사이 다른 쪽이 썼다(한 번만)
        RAISE EXCEPTION '확인 시도가 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF a.user_id IS NULL THEN
        a.matched := false;
        PERFORM fn_auth_event('LOGIN_FAIL', NULL, NULL, a.client_addr, NULL, jsonb_build_object('unknown_login', true), a.login_hmac);
        RETURN a;
    END IF;
    a.matched := a.matched AND v_active AND NOT v_locked AND NOT a.refused
                 AND a.begun_at > clock_timestamp() - interval '60 seconds'
                 AND a.cred_ref = fn_auth_cred_ref(a.kind, a.user_id);
    -- 2단계: 이미 쓴 시간 단계·복구 코드는 실패
    IF a.matched AND a.kind = 'MFA' THEN
        a.matched := EXISTS (SELECT 1 FROM app_user_mfa m WHERE m.user_id = a.user_id AND m.secret_sha256 IS NOT NULL
                             AND a.matched_ref >= 0 AND (m.last_used_step IS NULL OR a.matched_ref > m.last_used_step));
    ELSIF a.matched AND a.kind = 'RECOVERY' THEN
        a.matched := EXISTS (SELECT 1 FROM app_user_recovery_codes c WHERE c.code_id = a.matched_ref AND c.user_id = a.user_id
                             AND c.used_at IS NULL);
    END IF;
    IF NOT a.matched THEN
        PERFORM fn_auth_register_failure(a.user_id, fn_auth_fail_type(a.kind), a.client_addr, a.session_id);
    END IF;
    RETURN a;
END $$;

-- 비밀번호 결과값 비교. 없는 사용자도 같은 계산을 한다
CREATE FUNCTION fn_auth_password_same(p_user bigint, p_proof bytea) RETURNS boolean
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v text;
BEGIN
    SELECT split_part(password_hash, '$', 6) INTO v FROM app_users WHERE user_id = p_user;
    RETURN fn_auth_same(sha256(coalesce(p_proof, ''::bytea)), decode(coalesce(v, repeat('A', 43)) || '=', 'base64'))
           AND v IS NOT NULL AND coalesce(octet_length(p_proof), 0) = 32;
END $$;

REVOKE EXECUTE ON FUNCTION fn_auth_same(bytea, bytea), fn_auth_totp_at(bytea, bigint, integer), fn_auth_totp_step(bytea, text),
    fn_auth_require_read_committed(), fn_auth_fail_type(text), fn_auth_cred_ref(text, bigint),
    fn_auth_settle_user(bigint, interval), fn_auth_settle_attempts(),
    fn_auth_attempt_open(text, bigint, bigint, boolean, bigint, bytea, bytea, inet),
    fn_auth_attempt_take(uuid, text, bigint), fn_auth_password_same(bigint, bytea) FROM PUBLIC;

-- ---------------------------------------------------------------------
-- 4) 말만 믿던 함수 없애기
-- ---------------------------------------------------------------------
DROP FUNCTION fn_auth_lookup(text), fn_auth_login_failed(bigint, bytea, inet), fn_auth_login_succeeded(bigint, text, inet, text),
    fn_auth_mfa_failed(text, inet), fn_auth_reauth_failed(text, inet), fn_auth_reauth_ok(text, inet),
    fn_auth_mfa_state(text), fn_auth_mfa_begin(text, bytea, inet), fn_auth_mfa_complete(text, bigint, text, text[], inet),
    fn_auth_recovery_complete(text, text, text, inet), fn_auth_change_password(text, text, text, inet);

-- ---------------------------------------------------------------------
-- 5) 로그인 (svc_auth)
-- ---------------------------------------------------------------------
-- 계산에 필요한 소금값과 조건만. 없는 아이디도 늘 한 줄, 같은 모양
CREATE FUNCTION fn_auth_password_params(p_login text)
RETURNS TABLE (salt bytea, memory_kib integer, time_cost integer, parallelism integer, hash_len integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT coalesce((SELECT decode(split_part(u.password_hash, '$', 5) || '==', 'base64') FROM app_users u
                     WHERE lower(u.login_name) = lower(p_login)),
                    substring(sha256(k.fake_salt_key || convert_to(lower(coalesce(p_login, '')), 'UTF8')) FROM 1 FOR 16)),
           65536, 3, 4, 32
    FROM app_auth_secret k
$$;

CREATE FUNCTION fn_auth_login_begin(p_login text, p_proof bytea, p_login_hmac bytea, p_addr inet) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_user bigint; v_cred bytea;
BEGIN
    PERFORM fn_auth_require_read_committed();
    SELECT user_id INTO v_user FROM app_users WHERE lower(login_name) = lower(p_login);
    v_cred := fn_auth_cred_ref('LOGIN', v_user);
    RETURN fn_auth_attempt_open('LOGIN', v_user, NULL, fn_auth_password_same(v_user, p_proof), NULL, v_cred, p_login_hmac, p_addr);
END $$;

-- 맞으면 세션 번호, 아니면 NULL(이유는 알려 주지 않는다). 횟수 0 은 2단계가 필요 없는 사용자만(V052)
CREATE FUNCTION fn_auth_login_finish(p_attempt uuid, p_new_token text, p_ua text) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE a app_auth_attempts; v_id bigint;
BEGIN
    a := fn_auth_attempt_take(p_attempt, 'LOGIN', NULL);
    IF NOT a.matched THEN
        RETURN NULL;
    END IF;
    IF NOT fn_auth_mfa_required(a.user_id) THEN
        UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = NULL WHERE user_id = a.user_id;
    END IF;
    v_id := fn_auth_issue_session(a.user_id, p_new_token, now() + interval '8 hours', NULL, a.client_addr, p_ua);
    PERFORM fn_auth_event('LOGIN_OK', a.user_id, NULL, a.client_addr, v_id, NULL);
    RETURN v_id;
END $$;

-- ---------------------------------------------------------------------
-- 6) 세션 안에서 현재 비밀번호 확인 → 재확인 표시 또는 비밀번호 변경 (svc_auth)
-- ---------------------------------------------------------------------
CREATE FUNCTION fn_auth_password_begin(p_token text, p_proof bytea, p_addr inet) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE s app_sessions; v_cred bytea;
BEGIN
    PERFORM fn_auth_require_read_committed();
    s := fn_auth_live_session(p_token);
    -- 2단계 대기 세션은 거부: 받아 주면 맞는 비밀번호로 실패 횟수를 지워 2단계 코드를 잠금 없이 계속 맞혀 볼 수 있다
    IF s.session_id IS NULL OR (s.mfa_verified_at IS NULL AND fn_auth_mfa_required(s.user_id)) THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    v_cred := fn_auth_cred_ref('PASSWORD', s.user_id);
    RETURN fn_auth_attempt_open('PASSWORD', s.user_id, s.session_id, fn_auth_password_same(s.user_id, p_proof), NULL, v_cred, NULL, p_addr);
END $$;

-- 관리 동작 앞의 재확인(V057: 5분, 1회)
CREATE FUNCTION fn_auth_reauth_finish(p_token text, p_attempt uuid) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE s app_sessions; a app_auth_attempts;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL OR (s.mfa_verified_at IS NULL AND fn_auth_mfa_required(s.user_id)) THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    a := fn_auth_attempt_take(p_attempt, 'PASSWORD', s.session_id);
    IF NOT a.matched THEN
        RETURN false;
    END IF;
    UPDATE app_sessions SET reauth_at = greatest(now(), created_at) WHERE session_id = s.session_id;
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL WHERE user_id = s.user_id;
    PERFORM fn_auth_event('REAUTH_OK', s.user_id, s.user_id, a.client_addr, s.session_id, NULL);
    RETURN true;
END $$;

-- 새 비밀번호는 저장 형식(sha256(결과값))으로 받는다. 틀렸거나 잠겼으면 NULL
CREATE FUNCTION fn_auth_change_password(p_token text, p_attempt uuid, p_new_hash text, p_new_token text) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE s app_sessions; a app_auth_attempts; v_new bigint;
BEGIN
    PERFORM fn_audit_chain_lock_now();                    -- 관리 함수(V056)와 같은 순서: 감사 체인 → 행
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL OR (s.mfa_verified_at IS NULL AND fn_auth_mfa_required(s.user_id)) THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF p_new_hash IS NULL OR p_new_hash !~ '^\$argon2id-sha256\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$' THEN
        RAISE EXCEPTION '새 비밀번호 형식이 맞지 않습니다' USING ERRCODE = 'invalid_parameter_value';   -- 제약 위반의 DETAIL(행 전체)이 나오지 않게 먼저
    END IF;
    a := fn_auth_attempt_take(p_attempt, 'PASSWORD', s.session_id);
    IF NOT a.matched THEN
        RETURN NULL;
    END IF;
    UPDATE app_users SET password_hash = p_new_hash, must_change_password = false WHERE user_id = s.user_id;
    UPDATE app_sessions SET revoked_at = greatest(now(), created_at) WHERE user_id = s.user_id AND revoked_at IS NULL;
    v_new := fn_auth_issue_session(s.user_id, p_new_token, s.expires_at, s.mfa_verified_at, a.client_addr, s.user_agent);
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL WHERE user_id = s.user_id;
    PERFORM fn_auth_event('PASSWORD_CHANGE', s.user_id, s.user_id, a.client_addr, v_new, NULL);
    RETURN v_new;
END $$;

-- 화면 문구용: 이 세션의 계정이 지금 잠겨 있는가
CREATE FUNCTION fn_auth_session_locked(p_token text) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (SELECT 1 FROM fn_auth_live_session(p_token) s JOIN app_login_state l ON l.user_id = s.user_id
                   WHERE l.locked_until > clock_timestamp())
$$;

-- ---------------------------------------------------------------------
-- 7) 2단계 (svc_auth)
-- ---------------------------------------------------------------------
-- ready = 확인값이 있는가(없으면 관리자가 fill_mfa_verifier.py 를 돌려야 한다)
CREATE FUNCTION fn_auth_mfa_state(p_token text) RETURNS TABLE (secret_ciphertext bytea, enabled boolean, ready boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT m.secret_ciphertext, m.enabled_at IS NOT NULL, m.secret_sha256 IS NOT NULL
    FROM fn_auth_live_session(p_token) s JOIN app_user_mfa m ON m.user_id = s.user_id
$$;

-- 등록 시작: 암호문과 sha256(비밀키). 켜진 것은 덮어쓸 수 없다(동시에 켜져도 — ON CONFLICT 의 WHERE)
CREATE FUNCTION fn_auth_mfa_begin(p_token text, p_ciphertext bytea, p_secret_sha256 bytea, p_addr inet) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE s app_sessions;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF p_secret_sha256 IS NULL THEN
        RAISE EXCEPTION '비밀키 확인값이 필요합니다' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    INSERT INTO app_user_mfa (user_id, secret_ciphertext, secret_sha256, enabled_at, last_used_step, created_at)
    VALUES (s.user_id, p_ciphertext, p_secret_sha256, NULL, NULL, clock_timestamp())
    ON CONFLICT (user_id) DO UPDATE SET secret_ciphertext = EXCLUDED.secret_ciphertext, secret_sha256 = EXCLUDED.secret_sha256,
                                        created_at = EXCLUDED.created_at, last_used_step = NULL
        WHERE app_user_mfa.enabled_at IS NULL;
    IF NOT FOUND THEN
        RAISE EXCEPTION '이미 2단계 인증이 켜져 있습니다' USING ERRCODE = 'unique_violation';
    END IF;
    PERFORM fn_auth_event('MFA_ENROLL_BEGIN', s.user_id, NULL, p_addr, s.session_id, NULL);
END $$;

-- 비밀키가 맞는지 + 코드를 직접 계산
CREATE FUNCTION fn_auth_mfa_code_begin(p_token text, p_secret bytea, p_code text, p_addr inet) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE s app_sessions; v_ref bytea; v_cred bytea; v_secret_ok boolean; v_step bigint;
BEGIN
    PERFORM fn_auth_require_read_committed();
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT secret_sha256 INTO v_ref FROM app_user_mfa WHERE user_id = s.user_id;
    v_cred := fn_auth_cred_ref('MFA', s.user_id);
    v_secret_ok := fn_auth_same(sha256(p_secret), v_ref);                    -- 확인값이 없으면(NULL) false
    v_step := fn_auth_totp_step(coalesce(p_secret, ''::bytea), coalesce(p_code, ''));
    RETURN fn_auth_attempt_open('MFA', s.user_id, s.session_id, v_secret_ok AND v_step >= 0, v_step, v_cred, NULL, p_addr);
END $$;

CREATE FUNCTION fn_auth_mfa_complete(p_token text, p_attempt uuid, p_new_token text, p_recovery_codes text[]) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE s app_sessions; a app_auth_attempts; v_new bigint; v_enroll boolean;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- 등록 확인에 복구 코드가 없으면 결과를 보기 전에 거부
    SELECT enabled_at IS NULL INTO v_enroll FROM app_user_mfa WHERE user_id = s.user_id;
    IF v_enroll AND coalesce(cardinality(p_recovery_codes), 0) < 8 THEN
        RAISE EXCEPTION '복구 코드가 필요합니다' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    a := fn_auth_attempt_take(p_attempt, 'MFA', s.session_id);
    IF NOT a.matched THEN
        RETURN NULL;
    END IF;
    IF v_enroll THEN
        UPDATE app_user_mfa SET enabled_at = now(), last_used_step = a.matched_ref WHERE user_id = s.user_id AND enabled_at IS NULL;
        IF NOT FOUND THEN                                                    -- 그 사이 다른 세션이 켰다
            RAISE EXCEPTION '2단계 상태가 바뀌었습니다' USING ERRCODE = 'insufficient_privilege';
        END IF;
        DELETE FROM app_user_recovery_codes WHERE user_id = s.user_id;
        INSERT INTO app_user_recovery_codes (user_id, code_hash)
        SELECT s.user_id, sha256(convert_to(c, 'UTF8')) FROM unnest(p_recovery_codes) c;
    ELSE
        UPDATE app_user_mfa SET last_used_step = a.matched_ref WHERE user_id = s.user_id;
    END IF;
    UPDATE app_sessions SET revoked_at = greatest(now(), created_at) WHERE session_id = s.session_id;
    v_new := fn_auth_issue_session(s.user_id, p_new_token, s.expires_at, now(), a.client_addr, s.user_agent);
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL WHERE user_id = s.user_id;
    PERFORM fn_auth_event(CASE WHEN v_enroll THEN 'MFA_ENROLL' ELSE 'MFA_OK' END, s.user_id, NULL, a.client_addr, v_new, NULL);
    RETURN v_new;
END $$;

-- 복구 코드(한 번만). 확인값(secret_sha256)이 없어도 쓸 수 있다
CREATE FUNCTION fn_auth_recovery_begin(p_token text, p_code text, p_addr inet) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE s app_sessions; v_code bigint; v_cred bytea;
BEGIN
    PERFORM fn_auth_require_read_committed();
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    v_cred := fn_auth_cred_ref('RECOVERY', s.user_id);
    SELECT max(c.code_id) INTO v_code
    FROM app_user_recovery_codes c JOIN app_user_mfa m ON m.user_id = c.user_id AND m.enabled_at IS NOT NULL
    WHERE c.user_id = s.user_id AND c.used_at IS NULL AND fn_auth_same(c.code_hash, sha256(convert_to(coalesce(p_code, ''), 'UTF8')));
    RETURN fn_auth_attempt_open('RECOVERY', s.user_id, s.session_id, v_code IS NOT NULL, v_code, v_cred, NULL, p_addr);
END $$;

CREATE FUNCTION fn_auth_recovery_complete(p_token text, p_attempt uuid, p_new_token text) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE s app_sessions; a app_auth_attempts; v_new bigint;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    a := fn_auth_attempt_take(p_attempt, 'RECOVERY', s.session_id);
    IF NOT a.matched THEN
        RETURN NULL;
    END IF;
    UPDATE app_user_recovery_codes SET used_at = greatest(now(), created_at) WHERE code_id = a.matched_ref;
    UPDATE app_sessions SET revoked_at = greatest(now(), created_at) WHERE session_id = s.session_id;
    v_new := fn_auth_issue_session(s.user_id, p_new_token, s.expires_at, now(), a.client_addr, s.user_agent);
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL WHERE user_id = s.user_id;
    PERFORM fn_auth_event('RECOVERY_USED', s.user_id, NULL, a.client_addr, v_new,
                          jsonb_build_object('remaining', (SELECT count(*) FROM app_user_recovery_codes
                                                           WHERE user_id = s.user_id AND used_at IS NULL)));
    RETURN v_new;
END $$;

-- ---------------------------------------------------------------------
-- 8) 관리 함수: 잠금을 풀기 전에 남은 시도를 정리(그러지 않으면 풀자마자 다시 잠긴다). 그 밖은 V051·V057 과 같음
-- ---------------------------------------------------------------------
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
    PERFORM fn_auth_settle_user(p_user_id, interval '0');
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = NULL WHERE user_id = p_user_id;
    PERFORM fn_admin_revoke_sessions(p_user_id);
    PERFORM fn_auth_event('PASSWORD_RESET', p_user_id, v_admin, NULL, NULL, NULL);
END $$;

CREATE OR REPLACE FUNCTION fn_admin_unlock(p_user_id bigint)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_admin bigint := fn_admin_require();
BEGIN
    PERFORM fn_auth_settle_user(p_user_id, interval '0');
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = NULL WHERE user_id = p_user_id;
    PERFORM fn_auth_event('UNLOCK', p_user_id, v_admin, NULL, NULL, NULL);
END $$;

-- ---------------------------------------------------------------------
-- 9) 권한
-- ---------------------------------------------------------------------
REVOKE EXECUTE ON FUNCTION fn_auth_password_params(text), fn_auth_login_begin(text, bytea, bytea, inet),
    fn_auth_login_finish(uuid, text, text), fn_auth_password_begin(text, bytea, inet), fn_auth_reauth_finish(text, uuid),
    fn_auth_change_password(text, uuid, text, text), fn_auth_session_locked(text), fn_auth_mfa_state(text),
    fn_auth_mfa_begin(text, bytea, bytea, inet), fn_auth_mfa_code_begin(text, bytea, text, inet),
    fn_auth_mfa_complete(text, uuid, text, text[]), fn_auth_recovery_begin(text, text, inet),
    fn_auth_recovery_complete(text, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_auth_password_params(text), fn_auth_login_begin(text, bytea, bytea, inet),
    fn_auth_login_finish(uuid, text, text), fn_auth_password_begin(text, bytea, inet), fn_auth_reauth_finish(text, uuid),
    fn_auth_change_password(text, uuid, text, text), fn_auth_session_locked(text), fn_auth_mfa_state(text),
    fn_auth_mfa_begin(text, bytea, bytea, inet), fn_auth_mfa_code_begin(text, bytea, text, inet),
    fn_auth_mfa_complete(text, uuid, text, text[]), fn_auth_recovery_begin(text, text, inet),
    fn_auth_recovery_complete(text, uuid, text) TO svc_auth;

-- 플래너 통계(pg_statistic)에 남은 옛 결과값을 새 값으로 바꾼다. 지워진 행 자리는 적용 뒤 VACUUM FULL 로(RUN_ORDER 3-3)
ANALYZE app_users;

COMMIT;
\set VERBOSITY default

-- @migrate:verify
\echo '################ 옛 형식 해시 (기대: 0) · 2단계 확인값이 없는 등록자 수(채우기 스크립트 대상) ################'
SELECT count(*) FILTER (WHERE password_hash LIKE '$argon2id$%') AS old_format,
       (SELECT count(*) FROM app_user_mfa WHERE secret_sha256 IS NULL) AS mfa_without_verifier
FROM app_users;
\echo '################ svc_auth·svc_api 의 확인값 열 (기대: f f f f) ################'
SELECT has_column_privilege('svc_auth', 'app_users', 'password_hash', 'SELECT') AS auth_hash,
       has_column_privilege('svc_api', 'app_users', 'password_hash', 'SELECT') AS api_hash,
       has_table_privilege('svc_auth', 'app_auth_attempts', 'SELECT') AS auth_attempts,
       has_schema_privilege('svc_auth', 'secdb_crypto', 'USAGE') AS auth_crypto;
\echo '################ RFC 6238 시험값 (기대: 94287082 07081804 14050471 89005924 69279037 65353130) ################'
SELECT string_agg(fn_auth_totp_at(convert_to('12345678901234567890', 'UTF8'), t / 30, 8), ' ' ORDER BY t)
FROM unnest(ARRAY[59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000]::bigint[]) t;
\echo '################ 해시체인 (기대 0) ################'
SELECT count(*) FROM fn_verify_audit_chain();
