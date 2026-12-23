-- =========================================================
-- V042) pgBackRest 전용 role svc_pgbackrest (1-4)
--
-- 배경: 백업 컨테이너(backup)의 pgBackRest 가 superuser 없이 백업·check 를 하도록 최소 권한 role 을 둔다.
--   pgBackRest 사용자 가이드의 superuser 아닌 백업 계정 요건(PostgreSQL 15):
--     - 백업 시작·종료      pg_backup_start(text, boolean), pg_backup_stop(boolean)
--     - WAL 전환·복원 지점  pg_switch_wal(), pg_create_restore_point(text)   (check / archive 확인)
--     - 설정 조회           pg_read_all_settings 멤버 (data_directory, archive_command 등)
--   데이터 파일은 백업 컨테이너가 pgdata 볼륨을 읽기 전용으로 마운트해 직접 읽는다 — DB role 에 테이블 읽기 권한은
--   필요 없다(그래서 svc_backup 과 달리 pg_read_all_data·BYPASSRLS 없음).
--   접속은 유닉스 소켓(local scram)만 — backup 컨테이너는 네트워크가 없다.
--
-- 원칙은 V039/V041 과 같다(비밀번호 없음, 없을 때만 CREATE + 매번 ALTER, 검증은 SET ROLE + ROLLBACK).
-- 재실행 안전: 존재 확인 / 멱등 GRANT.
-- =========================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_pgbackrest') THEN
        CREATE ROLE svc_pgbackrest;
    END IF;
END $$;
ALTER ROLE svc_pgbackrest WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT;
ALTER ROLE svc_pgbackrest CONNECTION LIMIT 3;       -- backup/check 가 여러 세션을 쓸 수 있음
ALTER ROLE svc_pgbackrest SET idle_in_transaction_session_timeout = '30min';

GRANT pg_read_all_settings TO svc_pgbackrest;
GRANT EXECUTE ON FUNCTION pg_backup_start(text, boolean)  TO svc_pgbackrest;
GRANT EXECUTE ON FUNCTION pg_backup_stop(boolean)         TO svc_pgbackrest;
GRANT EXECUTE ON FUNCTION pg_switch_wal()                 TO svc_pgbackrest;
GRANT EXECUTE ON FUNCTION pg_create_restore_point(text)   TO svc_pgbackrest;

COMMENT ON ROLE svc_pgbackrest IS
    'V042 pgBackRest 전용(백업 시작·종료, WAL 전환, 설정 조회). 테이블 권한 없음. 비밀번호는 secrets/pgpass_backup';

COMMIT;

-- @migrate:verify
-- =========================================================
-- 검증 — 함수 권한은 has_function_privilege 로, 나머지는 SET ROLE + BEGIN..ROLLBACK 로 (서브셸·DB 이름 하드코딩 없음)
-- (pg_backup_start 를 실제로 부르면 체크포인트가 돈다 — 검증절에서는 부르지 않고 권한만 본다)
-- =========================================================
\echo ''
\echo '################ svc_pgbackrest 속성 / 함수 권한 ################'
SELECT rolname, rolsuper, rolreplication, rolbypassrls, rolcanlogin, rolconnlimit,
       pg_has_role(rolname, 'pg_read_all_settings', 'MEMBER') AS read_settings,
       pg_has_role(rolname, 'pg_read_all_data', 'MEMBER')     AS read_all_data
FROM pg_roles WHERE rolname = 'svc_pgbackrest';
SELECT f AS function, has_function_privilege('svc_pgbackrest', f, 'EXECUTE') AS can_execute
FROM unnest(ARRAY['pg_backup_start(text, boolean)', 'pg_backup_stop(boolean)', 'pg_switch_wal()',
                  'pg_create_restore_point(text)', 'pg_terminate_backend(integer, bigint)',
                  'pg_reload_conf()', 'pg_read_binary_file(text)']) AS f;

\echo ''
\echo '################ [TEST] 허용·거부 (OK/FAIL) ################'
CREATE TEMP TABLE v042_check (role text, what text, expect text, got text);

CREATE OR REPLACE FUNCTION pg_temp.v042_try(p_role text, p_what text, p_expect text, p_sql text)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE v_got text;
BEGIN
    BEGIN
        EXECUTE format('SET LOCAL ROLE %I', p_role);
        EXECUTE p_sql;
        v_got := 'ALLOW';
        RAISE EXCEPTION 'v042_rollback';
    EXCEPTION
        WHEN insufficient_privilege THEN v_got := 'DENY';
        WHEN raise_exception THEN
            IF SQLERRM <> 'v042_rollback' THEN v_got := 'ERR: ' || SQLERRM; END IF;
        WHEN OTHERS THEN v_got := 'ERR: ' || SQLSTATE || ' ' || SQLERRM;
    END;
    RESET ROLE;
    INSERT INTO v042_check VALUES (p_role, p_what, p_expect, v_got);
END $$;

BEGIN;
SELECT pg_temp.v042_try('svc_pgbackrest', 'data_directory 조회', 'ALLOW', 'SELECT current_setting(''data_directory'')');
SELECT pg_temp.v042_try('svc_pgbackrest', 'archive_command 조회', 'ALLOW', 'SELECT current_setting(''archive_command'')');
SELECT pg_temp.v042_try('svc_pgbackrest', 'audit_log 조회', 'DENY', 'SELECT count(*) FROM audit_log');
SELECT pg_temp.v042_try('svc_pgbackrest', 'security_events 조회', 'DENY', 'SELECT count(*) FROM security_events');
SELECT pg_temp.v042_try('svc_pgbackrest', 'pg_authid 조회(비밀번호 해시)', 'DENY', 'SELECT rolpassword FROM pg_authid LIMIT 1');
SELECT pg_temp.v042_try('svc_pgbackrest', '파일 직접 읽기 pg_read_binary_file', 'DENY', 'SELECT pg_read_binary_file(''global/pg_control'')');
SELECT pg_temp.v042_try('svc_pgbackrest', '설정 재적재 pg_reload_conf', 'DENY', 'SELECT pg_reload_conf()');
SELECT pg_temp.v042_try('svc_pgbackrest', 'CREATE TABLE (DDL)', 'DENY', 'CREATE TABLE v042_ddl_probe (x int)');
SELECT pg_temp.v042_try('svc_pgbackrest', 'CREATE ROLE', 'DENY', 'CREATE ROLE v042_role_probe');
COMMIT;

SELECT role, what, expect, got, CASE WHEN expect = got THEN 'OK' ELSE 'FAIL' END AS result
FROM v042_check ORDER BY what;
SELECT count(*) FILTER (WHERE expect <> got) AS fail_count, count(*) AS total FROM v042_check;
