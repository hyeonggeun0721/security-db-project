-- =====================================================================
-- V059: 2-6B 로그인 이상 알림 — 로그인 실패가 몰리거나 관리자 계정이 잠기면 Discord 로 알린다(로그인을 막지는 않는다)
-- =====================================================================
-- 사용자 결정(2026-12-28):
--   (1) 15분 안에 전체 로그인 실패가 20회를 넘으면  (2) 관리자 계정이 잠기면  → 알림.
-- 규칙(지시서 2-6 B2):
--   - 전용 role svc_loginwatch 가 함수 2개(fn_login_alert_claim / fn_login_alert_mark)만 부른다. 표 직접 권한 없음.
--   - 같은 상황은 한 번만: 실패 몰림은 '몰린 상태'가 이어지는 동안 1번(login_alert_state), 관리자 잠김은 같은 계정이
--     1시간 안에 다시 잠기면 같은 상황. **끝났다는 알림은 보내지 않는다.**
--   - 늦게 돌아도 지난 일을 새 일처럼 보내지 않는다: 언제나 '지금부터 15분 전'까지만 본다(잠자다 깨어난 뒤 옛 기록 무시).
--     보내지 못한 알림도 15분이 지나면 다시 보내지 않는다.
--   - 알림에는 아이디 원문·비밀번호·토큰·주소를 넣지 않는다 — 건수, 계정 수, 사용자 번호만.
-- 로그인 실패 = auth_events 의 LOGIN_FAIL(아이디·비밀번호 틀림, 없는 아이디 포함) + MFA_FAIL(2단계 코드 틀림).
-- =====================================================================

ALTER TABLE alert_log DROP CONSTRAINT IF EXISTS alert_log_alert_type_check;
ALTER TABLE alert_log ADD CONSTRAINT alert_log_alert_type_check
    CHECK (alert_type IN ('CRITICAL_EVENT', 'AUDIT_CHAIN', 'HEALTH', 'DEADLINE_DIGEST', 'LOGIN_ANOMALY'));

-- 알림 기준(감사되는 설정 표가 아니라 상수 — 바꾸려면 새 마이그레이션)
CREATE OR REPLACE FUNCTION fn_login_alert_window() RETURNS interval
LANGUAGE sql IMMUTABLE AS $$ SELECT interval '15 minutes' $$;
CREATE OR REPLACE FUNCTION fn_login_alert_threshold() RETURNS integer
LANGUAGE sql IMMUTABLE AS $$ SELECT 20 $$;

-- '몰린 상태'가 이어지는지 기억(끝난 것은 알리지 않고 표시만 내린다)
CREATE TABLE IF NOT EXISTS login_alert_state (
    kind        text PRIMARY KEY CHECK (kind IN ('burst')),
    active      boolean NOT NULL DEFAULT false,
    since       timestamptz,
    checked_at  timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE login_alert_state IS 'V059 로그인 이상 알림 상태(몰림이 이어지는 동안 다시 알리지 않게). 함수만 쓴다';
REVOKE ALL ON login_alert_state FROM PUBLIC;
INSERT INTO login_alert_state (kind) VALUES ('burst') ON CONFLICT DO NOTHING;

-- 새 상황을 찾아 alert_log 에 '보낼 것'(channels '{}')으로 적고, 아직 못 보낸 15분 안의 것과 함께 돌려준다
CREATE OR REPLACE FUNCTION fn_login_alert_claim()
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_win   interval := fn_login_alert_window();
    v_from  timestamptz := now() - v_win;
    v_fail  integer; v_users integer; v_unknown integer; v_mfa integer;
    v_state login_alert_state%ROWTYPE;
    r       record;
    v_new   integer := 0;
BEGIN
    -- 동시에 두 번 돌아도 한 번만(잡 잠금이 있지만 DB 에서도)
    PERFORM pg_advisory_xact_lock(45170059);

    -- (1) 실패 몰림
    SELECT count(*), count(DISTINCT user_id), count(*) FILTER (WHERE user_id IS NULL),
           count(*) FILTER (WHERE event_type = 'MFA_FAIL')
      INTO v_fail, v_users, v_unknown, v_mfa
      FROM auth_events
     WHERE event_type IN ('LOGIN_FAIL', 'MFA_FAIL') AND occurred_at > v_from AND occurred_at <= now();
    SELECT * INTO v_state FROM login_alert_state WHERE kind = 'burst' FOR UPDATE;
    IF v_fail > fn_login_alert_threshold() THEN
        IF NOT v_state.active THEN
            INSERT INTO alert_log (alert_type, ref_key, severity, summary, payload)
            VALUES ('LOGIN_ANOMALY', 'burst:' || to_char(clock_timestamp() AT TIME ZONE 'Asia/Seoul', 'YYYY-MM-DD"T"HH24:MI:SS.US'), 'HIGH',
                    format('최근 %s분 동안 로그인 실패 %s회(기준 %s회 초과) — 있는 계정 %s개, 없는 아이디 %s회, 2단계 코드 실패 %s회',
                           extract(epoch FROM v_win)::int / 60, v_fail, fn_login_alert_threshold(), v_users, v_unknown, v_mfa),
                    jsonb_build_object('kind', 'burst', 'failures', v_fail, 'accounts', v_users, 'unknown_login', v_unknown,
                                       'mfa_failures', v_mfa, 'window_minutes', extract(epoch FROM v_win)::int / 60))
            ON CONFLICT (alert_type, ref_key) DO NOTHING;
            v_new := v_new + 1;
            UPDATE login_alert_state SET active = true, since = now(), checked_at = now() WHERE kind = 'burst';
        ELSE
            UPDATE login_alert_state SET checked_at = now() WHERE kind = 'burst';
        END IF;
    ELSE
        -- 끝남: 알리지 않고 표시만 내린다
        UPDATE login_alert_state SET active = false, since = NULL, checked_at = now() WHERE kind = 'burst';
    END IF;

    -- (2) 관리자 잠김 — 지금 관리자인 계정의 LOCKED 기록. 같은 계정이 그 앞 1시간 안에도 잠겼으면 같은 상황
    FOR r IN
        SELECT ev.event_id, ev.user_id, ev.occurred_at
          FROM auth_events ev JOIN app_users u ON u.user_id = ev.user_id
         WHERE ev.event_type = 'LOCKED' AND u.role = 'ADMIN' AND ev.occurred_at > v_from AND ev.occurred_at <= now()
           AND NOT EXISTS (SELECT 1 FROM auth_events p
                            WHERE p.user_id = ev.user_id AND p.event_type = 'LOCKED'
                              AND p.occurred_at >= ev.occurred_at - interval '1 hour'
                              AND (p.occurred_at < ev.occurred_at OR (p.occurred_at = ev.occurred_at AND p.event_id < ev.event_id)))
         ORDER BY ev.occurred_at, ev.event_id
    LOOP
        INSERT INTO alert_log (alert_type, ref_key, severity, summary, payload)
        VALUES ('LOGIN_ANOMALY', 'admin_locked:' || r.event_id, 'HIGH',
                format('관리자 계정 하나(사용자 번호 #%s)가 로그인 실패로 잠겼습니다(%s). 본인이 아니면 사용자 관리에서 확인하세요.',
                       r.user_id, to_char(r.occurred_at AT TIME ZONE 'Asia/Seoul', 'MM-DD HH24:MI')),
                jsonb_build_object('kind', 'admin_locked', 'user_id', r.user_id))
        ON CONFLICT (alert_type, ref_key) DO NOTHING;
        IF FOUND THEN v_new := v_new + 1; END IF;
    END LOOP;

    -- 보낼 것: 아직 못 보낸 것 중 15분 안에 만든 것만(늦게 돌아도 옛 알림을 새것처럼 보내지 않음)
    RETURN jsonb_build_object(
        'new', v_new,
        'failures', v_fail,
        'burst_active', (SELECT active FROM login_alert_state WHERE kind = 'burst'),
        'send', coalesce((SELECT jsonb_agg(jsonb_build_object('alert_id', alert_id, 'ref_key', ref_key, 'summary', summary,
                                                              'kind', payload ->> 'kind') ORDER BY alert_id)
                            FROM alert_log
                           WHERE alert_type = 'LOGIN_ANOMALY' AND channels = '{}' AND created_at > v_from), '[]'));
END $$;
COMMENT ON FUNCTION fn_login_alert_claim() IS 'V059 로그인 이상(15분 실패 20회 초과·관리자 잠김) 찾기 + 보낼 목록. svc_loginwatch';

CREATE OR REPLACE FUNCTION fn_login_alert_mark(p_alert_id bigint, p_channels text[])
RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    UPDATE alert_log SET channels = coalesce(p_channels, '{}')
    WHERE alert_id = p_alert_id AND alert_type = 'LOGIN_ANOMALY' AND channels = '{}'
$$;

REVOKE EXECUTE ON FUNCTION fn_login_alert_claim(), fn_login_alert_mark(bigint, text[]) FROM PUBLIC;

-- 전용 role: 함수 2개만
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_loginwatch') THEN
        CREATE ROLE svc_loginwatch;
    END IF;
END $$;
ALTER ROLE svc_loginwatch WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT;
ALTER ROLE svc_loginwatch CONNECTION LIMIT 2;
ALTER ROLE svc_loginwatch SET statement_timeout = '30s';
ALTER ROLE svc_loginwatch SET idle_in_transaction_session_timeout = '5min';
GRANT EXECUTE ON FUNCTION fn_login_alert_claim(), fn_login_alert_mark(bigint, text[]) TO svc_loginwatch;
-- 잡 실행 기록(run_job.sh 가 job_runs 에 남김)은 다른 잡처럼 svc_jobmon 경로로 — 여기서는 주지 않는다

-- @migrate:verify
\echo '################ svc_loginwatch (기대: login t, super f, bypassrls f, claim t, mark t, auth_events f, alert_log f, app_users f) ################'
SELECT r.rolcanlogin AS login, r.rolsuper AS super, r.rolbypassrls AS bypassrls,
       has_function_privilege('svc_loginwatch', 'fn_login_alert_claim()', 'EXECUTE') AS claim,
       has_function_privilege('svc_loginwatch', 'fn_login_alert_mark(bigint, text[])', 'EXECUTE') AS mark,
       has_table_privilege('svc_loginwatch', 'auth_events', 'SELECT') AS auth_events,
       has_table_privilege('svc_loginwatch', 'alert_log', 'SELECT') AS alert_log,
       has_table_privilege('svc_loginwatch', 'app_users', 'SELECT') AS app_users
FROM pg_roles r WHERE r.rolname = 'svc_loginwatch';
\echo '################ 다른 서비스 role 은 못 부름 (기대: f f) ################'
SELECT has_function_privilege('svc_api', 'fn_login_alert_claim()', 'EXECUTE') AS api,
       has_function_privilege('svc_auth', 'fn_login_alert_claim()', 'EXECUTE') AS auth;
\echo '################ 상태 행 (기대: burst) ################'
SELECT kind FROM login_alert_state;
