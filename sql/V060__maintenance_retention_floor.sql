-- =====================================================================
-- V060: 2-6C 보안 점검 — 정리 함수의 보존 기간 하한
-- =====================================================================
-- 찾은 것(점검 C-6): svc_maintenance 비밀번호가 새면, 정리 함수에 보존 기간 0 을 넘겨
--   fn_purge_auth_events(interval '0')  → 인증 기록(로그인 성공·실패·잠김·관리 동작) 전부 삭제
--   fn_purge_job_runs(interval '0')     → 잡 실행 기록 전부 삭제(healthcheck 가 잡이 멈춘 것을 모름)
-- 을 바로 할 수 있었다(일회용 DB 에서 재현: 인증 기록 94건 삭제). 침입 흔적을 지우는 데 쓸 수 있다.
-- 고침: 함수 안에서 하한을 강제한다 — 정리 잡이 실제로 쓰는 값(기본값)과 같다. 잡 동작은 바뀌지 않는다.
--   인증 기록 1년(V050 보존 정책), 잡 실행 기록 90일(V041).
-- fn_archive_audit_log 는 지우지 않고 audit_log_archive 로 옮기며 해시 체인도 같이 옮기므로(V047) 그대로 둔다.
-- =====================================================================

BEGIN;

CREATE OR REPLACE FUNCTION fn_purge_auth_events(p_retention interval DEFAULT '1 year')
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE n bigint; m bigint;
BEGIN
    IF p_retention IS NULL OR p_retention < interval '1 year' THEN
        RAISE EXCEPTION '인증 기록 보존 기간은 1년 이상이어야 합니다(받은 값 %)', p_retention
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM set_config('auth_events.maintenance', 'on', true);
    DELETE FROM auth_events WHERE occurred_at < now() - p_retention;
    GET DIAGNOSTICS n = ROW_COUNT;
    PERFORM set_config('auth_events.maintenance', 'off', true);
    DELETE FROM app_sessions WHERE coalesce(revoked_at, expires_at) < now() - interval '30 days';
    GET DIAGNOSTICS m = ROW_COUNT;
    RETURN n + m;
END $$;

CREATE OR REPLACE FUNCTION fn_purge_job_runs(p_retention interval DEFAULT interval '90 days')
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_deleted bigint;
BEGIN
    IF p_retention IS NULL OR p_retention < interval '90 days' THEN
        RAISE EXCEPTION '잡 실행 기록 보존 기간은 90일 이상이어야 합니다(받은 값 %)', p_retention
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    DELETE FROM job_runs WHERE finished_at < now() - p_retention;
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END $$;

-- 권한은 CREATE OR REPLACE 가 그대로 둔다(svc_maintenance 만 EXECUTE). 확인은 아래.

COMMIT;

-- @migrate:verify
-- 검증은 한 트랜잭션 안에서 하고 끝에 되돌린다(하한이 동작하지 않더라도 실제로 지우지 않게).
BEGIN;
\echo '################ 하한 (기대: auth_short=거부, jobs_short=거부, 기본값 실행 가능) ################'
DO $$
DECLARE r text;
BEGIN
    BEGIN
        PERFORM fn_purge_auth_events(interval '0');
        r := '허용(문제)';
    EXCEPTION WHEN invalid_parameter_value THEN r := '거부';
    END;
    RAISE NOTICE 'auth_short=%', r;
    BEGIN
        PERFORM fn_purge_job_runs(interval '1 day');
        r := '허용(문제)';
    EXCEPTION WHEN invalid_parameter_value THEN r := '거부';
    END;
    RAISE NOTICE 'jobs_short=%', r;
    IF r <> '거부' THEN RAISE EXCEPTION 'V060 하한이 동작하지 않음'; END IF;
END $$;
\echo '################ 권한 (기대: maint t t, api f f, auth f f, PUBLIC 없음) ################'
SELECT has_function_privilege('svc_maintenance', 'fn_purge_auth_events(interval)', 'EXECUTE') AS maint_auth,
       has_function_privilege('svc_maintenance', 'fn_purge_job_runs(interval)', 'EXECUTE') AS maint_jobs,
       has_function_privilege('svc_api', 'fn_purge_auth_events(interval)', 'EXECUTE') AS api_auth,
       has_function_privilege('svc_api', 'fn_purge_job_runs(interval)', 'EXECUTE') AS api_jobs,
       has_function_privilege('svc_auth', 'fn_purge_auth_events(interval)', 'EXECUTE') AS auth_auth,
       has_function_privilege('svc_auth', 'fn_purge_job_runs(interval)', 'EXECUTE') AS auth_jobs;
ROLLBACK;
