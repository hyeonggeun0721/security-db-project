-- =========================================================
-- V041) 잡 실행 기록 job_runs + 기록 전용 role svc_jobmon + 백업 전용 role svc_backup (1-3)
--
-- 배경: 스케줄러 컨테이너(supercronic)가 잡을 돌린다. launchd 의 "마지막 종료코드" 같은 상태가 없으므로
--   scripts/run_job.sh 가 잡마다 결과 1행을 job_runs 에 남기고, healthcheck.py(container 모드)가 그걸 읽어
--   "주기 × 2 + 여유" 안에 성공했는지, 최근 실패가 있는지 본다.
--
--   job_runs     : (job, started_at, finished_at, exit_code, host, message). 보존 90일 —
--                  fn_purge_job_runs() 를 svc_maintenance 가 매일 실행. 인덱스 (job, finished_at DESC).
--   svc_jobmon   : 기록 전용. job_runs INSERT + 자기 기록 조회용 SELECT 만. UPDATE/DELETE 없음.
--   svc_backup   : pg_dump 전용(1-4 pgBackRest 전까지 임시). 쓰기 권한 없음.
--                  pg_read_all_data(모든 테이블·시퀀스 SELECT) + BYPASSRLS — pg_dump 는 row_security=off 로
--                  돌아 RLS 가 걸린 테이블(security_events/responses/assets)을 읽으려면 우회가 필요하다.
--                  superuser 가 아니라 DDL·쓰기·role 관리는 불가.
--   svc_healthcheck : job_runs SELECT(조회 컬럼만) 추가.
--
-- 원칙은 V039 와 같다(비밀번호 없음, 없을 때만 CREATE + 매번 ALTER, 연결/시간 제한, 검증은 SET ROLE + ROLLBACK).
-- 재실행 안전: IF NOT EXISTS / CREATE OR REPLACE / 멱등 GRANT.
-- =========================================================

BEGIN;

-- ---------- 1) job_runs ----------
CREATE TABLE IF NOT EXISTS job_runs (
    run_id      BIGSERIAL PRIMARY KEY,
    job         TEXT        NOT NULL CHECK (job ~ '^[a-z][a-z0-9_]{0,40}$'),
    started_at  TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ NOT NULL,
    exit_code   INTEGER     NOT NULL,
    host        TEXT,
    message     TEXT        CHECK (message IS NULL OR length(message) <= 2000),
    CONSTRAINT chk_job_runs_time CHECK (finished_at >= started_at)
);
CREATE INDEX IF NOT EXISTS idx_job_runs_job_finished ON job_runs (job, finished_at DESC);

COMMENT ON TABLE job_runs IS
    '스케줄러 잡 실행 기록(scripts/run_job.sh 가 svc_jobmon 으로 1행씩). 보존 90일(fn_purge_job_runs). healthcheck container 모드가 읽음';

-- 보존: 90일 지난 기록 삭제. svc_maintenance 만 실행(SECURITY DEFINER + search_path 고정 — V021/V022 방식)
CREATE OR REPLACE FUNCTION fn_purge_job_runs(p_retention interval DEFAULT interval '90 days')
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_deleted bigint;
BEGIN
    DELETE FROM job_runs WHERE finished_at < now() - p_retention;
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END $$;
REVOKE ALL ON FUNCTION fn_purge_job_runs(interval) FROM PUBLIC;

-- ---------- 2) role ----------
DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['svc_jobmon', 'svc_backup']
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('CREATE ROLE %I', r);
        END IF;
    END LOOP;
END $$;
ALTER ROLE svc_jobmon WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT;
ALTER ROLE svc_backup WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS INHERIT;

ALTER ROLE svc_jobmon CONNECTION LIMIT 3;          -- 잡이 겹쳐 끝날 수 있음(2분 잡 + 일일 잡)
ALTER ROLE svc_backup CONNECTION LIMIT 2;          -- pg_dump + pg_dumpall
ALTER ROLE svc_jobmon SET statement_timeout = '10s';
ALTER ROLE svc_jobmon SET idle_in_transaction_session_timeout = '1min';
ALTER ROLE svc_backup SET idle_in_transaction_session_timeout = '30min';   -- pg_dump 는 한 트랜잭션에서 오래 읽음

GRANT pg_read_all_data TO svc_backup;

-- ---------- 3) 권한 ----------
GRANT SELECT ON job_runs TO svc_jobmon;
GRANT INSERT (job, started_at, finished_at, exit_code, host, message) ON job_runs TO svc_jobmon;
GRANT USAGE ON SEQUENCE job_runs_run_id_seq TO svc_jobmon;

GRANT SELECT (job, started_at, finished_at, exit_code, message) ON job_runs TO svc_healthcheck;
GRANT EXECUTE ON FUNCTION fn_purge_job_runs(interval) TO svc_maintenance;

COMMENT ON ROLE svc_jobmon IS 'V041 잡 실행 기록 전용(job_runs INSERT/SELECT). 비밀번호는 secrets/pgpass';
COMMENT ON ROLE svc_backup IS 'V041 pg_dump 전용(pg_read_all_data + BYPASSRLS, 쓰기 없음). 1-4 pgBackRest 전까지 임시. 비밀번호는 secrets/pgpass';

COMMIT;

-- @migrate:verify
-- =========================================================
-- 검증 — SET ROLE + BEGIN..ROLLBACK (서브셸·DB 이름 하드코딩 없음)
-- =========================================================
\echo ''
\echo '################ job_runs / role 속성 ################'
\d job_runs
SELECT r.rolname, r.rolsuper, r.rolbypassrls, r.rolcanlogin, r.rolconnlimit, r.rolconfig,
       pg_has_role(r.rolname, 'pg_read_all_data', 'MEMBER') AS read_all
FROM pg_roles r WHERE r.rolname IN ('svc_jobmon', 'svc_backup') ORDER BY 1;

\echo ''
\echo '################ [TEST] 허용·거부 (OK/FAIL) ################'
CREATE TEMP TABLE v041_check (role text, what text, expect text, got text);

CREATE OR REPLACE FUNCTION pg_temp.v041_try(p_role text, p_what text, p_expect text, p_sql text)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE v_got text;
BEGIN
    BEGIN
        EXECUTE format('SET LOCAL ROLE %I', p_role);
        EXECUTE p_sql;
        v_got := 'ALLOW';
        RAISE EXCEPTION 'v041_rollback';
    EXCEPTION
        WHEN insufficient_privilege THEN v_got := 'DENY';
        WHEN raise_exception THEN
            IF SQLERRM <> 'v041_rollback' THEN v_got := 'ERR: ' || SQLERRM; END IF;
        WHEN OTHERS THEN v_got := 'ERR: ' || SQLSTATE || ' ' || SQLERRM;
    END;
    RESET ROLE;
    INSERT INTO v041_check VALUES (p_role, p_what, p_expect, v_got);
END $$;

BEGIN;
SELECT pg_temp.v041_try('svc_jobmon', 'job_runs INSERT', 'ALLOW',
  'INSERT INTO job_runs (job, started_at, finished_at, exit_code, host, message) VALUES (''v041'', now(), now(), 0, ''h'', ''m'')');
SELECT pg_temp.v041_try('svc_jobmon', 'job_runs 조회', 'ALLOW', 'SELECT count(*) FROM job_runs');
SELECT pg_temp.v041_try('svc_jobmon', 'job_runs UPDATE', 'DENY', 'UPDATE job_runs SET exit_code = 0');
SELECT pg_temp.v041_try('svc_jobmon', 'job_runs DELETE', 'DENY', 'DELETE FROM job_runs');
SELECT pg_temp.v041_try('svc_jobmon', 'security_events 조회', 'DENY', 'SELECT count(*) FROM security_events');
SELECT pg_temp.v041_try('svc_backup', 'audit_log 전체 조회', 'ALLOW', 'SELECT count(*) FROM audit_log');
SELECT pg_temp.v041_try('svc_backup', 'security_events 조회(RLS 테이블)', 'ALLOW', 'SELECT count(*) FROM security_events');
SELECT pg_temp.v041_try('svc_backup', 'security_events INSERT', 'DENY',
  'INSERT INTO security_events (asset_id, event_type, severity, detected_at) SELECT asset_id, event_type, severity, now() FROM security_events LIMIT 1');
SELECT pg_temp.v041_try('svc_backup', 'job_runs DELETE', 'DENY', 'DELETE FROM job_runs');
SELECT pg_temp.v041_try('svc_backup', 'CREATE TABLE (DDL)', 'DENY', 'CREATE TABLE v041_ddl_probe (x int)');
SELECT pg_temp.v041_try('svc_healthcheck', 'job_runs 최근 성공 조회', 'ALLOW',
  'SELECT job, max(finished_at) FROM job_runs WHERE exit_code = 0 GROUP BY job');
SELECT pg_temp.v041_try('svc_healthcheck', 'job_runs INSERT', 'DENY',
  'INSERT INTO job_runs (job, started_at, finished_at, exit_code) VALUES (''x'', now(), now(), 0)');
SELECT pg_temp.v041_try('svc_maintenance', 'fn_purge_job_runs', 'ALLOW', 'SELECT fn_purge_job_runs()');
SELECT pg_temp.v041_try('svc_jobmon', 'fn_purge_job_runs', 'DENY', 'SELECT fn_purge_job_runs()');
COMMIT;

SELECT role, what, expect, got, CASE WHEN expect = got THEN 'OK' ELSE 'FAIL' END AS result
FROM v041_check ORDER BY role, what;
SELECT count(*) FILTER (WHERE expect <> got) AS fail_count, count(*) AS total FROM v041_check;
