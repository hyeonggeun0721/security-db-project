-- =====================================================================
-- V066: 3-3A 관리자 로그인 알림 — 2단계까지 끝난 관리자 로그인마다 Discord 로 한 번
-- =====================================================================
-- 사용자 결정(2026-12-29): 시각과 사용자 번호만 보낸다(아이디·주소 없음).
-- - 지금의 잡 loginwatch(5분, svc_loginwatch)에 더한다. 그래서 로그인 뒤 **최대 5분쯤** 늦게 도착한다.
-- - 복구 코드로 들어온 경우와 2단계를 새로 등록한 경우는 다르게 적는다. 비밀번호만 맞고 2단계를 못 마친 것은 알리지 않는다.
-- - 같은 로그인은 한 번: ref_key = 인증 기록 번호(alert_log 의 UNIQUE).
-- - 되돌아보는 시간은 40분(다른 알림은 15분). 로그인 트랜잭션을 열어 두고 늦게 커밋하면 기록 시각이 이미 옛날이라 15분으로는
--   놓칠 수 있다. 새 세션은 30분 안에 쓰지 않으면 끝나므로 30분 + 잡 주기를 덮으면 쓸 수 있는 세션은 모두 알린다.
--   (스케줄러가 40분 넘게 멈췄다 켜지면 그 사이 로그인은 알리지 않는다 — auth_events 에는 남아 있다)
-- - V065 의 버려진 확인 시도도 이 잡이 실패로 정리한다.
-- =====================================================================

BEGIN;

ALTER TABLE alert_log DROP CONSTRAINT IF EXISTS alert_log_alert_type_check;
ALTER TABLE alert_log ADD CONSTRAINT alert_log_alert_type_check
    CHECK (alert_type IN ('CRITICAL_EVENT', 'AUDIT_CHAIN', 'HEALTH', 'DEADLINE_DIGEST', 'LOGIN_ANOMALY', 'ADMIN_LOGIN'));

CREATE OR REPLACE FUNCTION fn_admin_login_alert_window() RETURNS interval
LANGUAGE sql IMMUTABLE AS $$ SELECT interval '40 minutes' $$;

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

    -- (0) 결과를 받지 않고 버린 확인 시도(V065)를 실패로 정리 — 아래 (1)(2)가 이것도 센다
    PERFORM fn_auth_settle_attempts();

    -- (1) 실패 몰림
    SELECT count(*), count(DISTINCT user_id), count(*) FILTER (WHERE user_id IS NULL),
           count(*) FILTER (WHERE event_type = 'MFA_FAIL')
      INTO v_fail, v_users, v_unknown, v_mfa
      FROM auth_events
     WHERE event_type IN ('LOGIN_FAIL', 'MFA_FAIL') AND occurred_at > v_from AND occurred_at <= clock_timestamp();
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
         WHERE ev.event_type = 'LOCKED' AND u.role = 'ADMIN' AND ev.occurred_at > v_from AND ev.occurred_at <= clock_timestamp()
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

    -- (3) 관리자 로그인 — 2단계까지 끝난 로그인마다 한 번(ref_key 가 인증 기록 번호라 두 번 만들어지지 않는다)
    FOR r IN
        SELECT ev.event_id, ev.user_id, ev.occurred_at,
               CASE ev.event_type WHEN 'MFA_OK' THEN 'admin_login' WHEN 'RECOVERY_USED' THEN 'admin_login_recovery'
                                  ELSE 'admin_login_enroll' END AS kind
          FROM auth_events ev JOIN app_users u ON u.user_id = ev.user_id
         WHERE ev.event_type IN ('MFA_OK', 'RECOVERY_USED', 'MFA_ENROLL') AND u.role = 'ADMIN'
           AND ev.occurred_at > now() - fn_admin_login_alert_window()
         ORDER BY ev.occurred_at, ev.event_id
    LOOP
        INSERT INTO alert_log (alert_type, ref_key, severity, summary, payload)
        VALUES ('ADMIN_LOGIN', 'admin_login:' || r.event_id, CASE r.kind WHEN 'admin_login' THEN 'LOW' ELSE 'HIGH' END,
                format(CASE r.kind WHEN 'admin_login' THEN '관리자(사용자 번호 #%s)가 로그인했습니다(%s).'
                                   WHEN 'admin_login_recovery' THEN '관리자(사용자 번호 #%s)가 복구 코드로 로그인했습니다(%s).'
                                   ELSE '관리자(사용자 번호 #%s)가 2단계 인증을 새로 등록하고 로그인했습니다(%s).' END,
                       r.user_id, to_char(r.occurred_at AT TIME ZONE 'Asia/Seoul', 'MM-DD HH24:MI')),
                jsonb_build_object('kind', r.kind, 'user_id', r.user_id))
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
                           WHERE alert_type IN ('LOGIN_ANOMALY', 'ADMIN_LOGIN') AND channels = '{}' AND created_at > v_from), '[]'));
END $$;
COMMENT ON FUNCTION fn_login_alert_claim() IS 'V066 로그인 이상(15분 실패 20회 초과·관리자 잠김)·관리자 로그인 찾기 + 보낼 목록. svc_loginwatch';

CREATE OR REPLACE FUNCTION fn_login_alert_mark(p_alert_id bigint, p_channels text[])
RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    UPDATE alert_log SET channels = coalesce(p_channels, '{}')
    WHERE alert_id = p_alert_id AND alert_type IN ('LOGIN_ANOMALY', 'ADMIN_LOGIN') AND channels = '{}'
$$;
-- EXECUTE 권한은 CREATE OR REPLACE 가 그대로 둔다(svc_loginwatch 만)

COMMIT;

-- @migrate:verify
\echo '################ 알림 함수 권한 (기대: t t f f) ################'
SELECT has_function_privilege('svc_loginwatch', 'fn_login_alert_claim()', 'EXECUTE') AS watch_claim,
       has_function_privilege('svc_loginwatch', 'fn_login_alert_mark(bigint, text[])', 'EXECUTE') AS watch_mark,
       has_function_privilege('svc_api', 'fn_login_alert_claim()', 'EXECUTE') AS api,
       has_function_privilege('svc_auth', 'fn_login_alert_claim()', 'EXECUTE') AS auth;
