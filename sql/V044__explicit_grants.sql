-- =========================================================
-- V044) 새 테이블 자동 권한 제거 + job_runs 권한 정리 (1-5B 준비)
--
-- 배경 (1-5A 전환 예행연습에서 발견): V004 의 ALTER DEFAULT PRIVILEGES 는 **그 문장을 실행한 role** 에 묶인다.
--   Homebrew 는 summer 가 마이그레이션을 적용해 summer 가 만든 새 테이블마다 security_admin(ALL)·security_manager·
--   security_analyst(SELECT)가 자동으로 붙었고, 컨테이너는 postgres 가 V041 을 적용해 붙지 않았다
--   → job_runs 권한이 두 DB 에서 달랐다.
-- 결정(사용자, 2026-12-23): **새 테이블에 사람용 role 권한을 자동으로 주지 않는다. 마이그레이션마다 명시적으로 GRANT 한다.**
--
--   1) pg_default_acl 에서 사람용 role 3개(security_admin·security_manager·security_analyst)의 테이블(r)·시퀀스(S)
--      기본 권한을 없앤다. 기본 권한의 주인 role 은 하드코딩하지 않고 pg_default_acl 에서 읽는다
--      (Homebrew = summer, db-test·새 클러스터 = postgres, 컨테이너 = 복원된 summer 항목).
--      함수(f) 기본 권한은 건드리지 않는다(V022. 참고: V022 의 스키마 단위 REVOKE 는 PG15 에서 항목을 남기지 않는다 — V022 주석).
--   2) job_runs: security_admin 은 SELECT 만, security_manager·security_analyst 는 없음. 시퀀스의 사람용 권한은 없앰.
--      V041 의 서비스 role 권한(svc_jobmon INSERT·SELECT, svc_healthcheck 컬럼 SELECT, 시퀀스 USAGE)은 그대로.
--   3) 이미 있는 다른 테이블의 권한은 바꾸지 않는다(적용 전후 relacl 비교로 확인 — PROJECT_LOG 1-5B 준비).
--
-- 앞으로의 규칙: 새 테이블·시퀀스를 만드는 마이그레이션은 필요한 role 에만 직접 GRANT 한다(RUN_ORDER.md 「마이그레이션 작성 방법」).
-- 재실행 안전: 없는 기본 권한·권한의 REVOKE 는 아무 일도 하지 않는다.
-- =========================================================

BEGIN;

-- ---------- 1) 사람용 role 의 테이블·시퀀스 기본 권한 제거 (주인 role·스키마는 pg_default_acl 에서) ----------
DO $$
DECLARE
    d record;
BEGIN
    FOR d IN
        SELECT DISTINCT pg_get_userbyid(a.defaclrole) AS owner_role,
               a.defaclnamespace,
               CASE a.defaclobjtype WHEN 'r' THEN 'TABLES' ELSE 'SEQUENCES' END AS objs,
               pg_get_userbyid(e.grantee) AS grantee
        FROM pg_default_acl a, aclexplode(a.defaclacl) e
        WHERE a.defaclobjtype IN ('r', 'S')
          AND e.grantee IN (SELECT oid FROM pg_roles
                            WHERE rolname IN ('security_admin', 'security_manager', 'security_analyst'))
    LOOP
        IF d.defaclnamespace = 0 THEN
            EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I REVOKE ALL ON %s FROM %I',
                           d.owner_role, d.objs, d.grantee);
        ELSE
            EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA %I REVOKE ALL ON %s FROM %I',
                           d.owner_role, d.defaclnamespace::regnamespace::text, d.objs, d.grantee);
        END IF;
        RAISE NOTICE 'V044: 기본 권한 제거 — FOR ROLE % % → %', d.owner_role, d.objs, d.grantee;
    END LOOP;
END $$;

-- ---------- 2) job_runs (V041) ----------
REVOKE ALL ON job_runs FROM security_admin, security_manager, security_analyst;
GRANT SELECT ON job_runs TO security_admin;                           -- 관리자는 잡 실행 기록 조회만
REVOKE ALL ON SEQUENCE job_runs_run_id_seq FROM security_admin, security_manager, security_analyst;

COMMIT;

-- @migrate:verify
-- =========================================================
-- 검증 — SET ROLE + BEGIN..ROLLBACK 로만 (데이터·임시 테이블 안 남김)
-- =========================================================
\echo ''
\echo '################ 사람용 role 의 테이블·시퀀스 기본 권한 — 0 이어야 함 / 함수 기본 권한은 그대로 ################'
SELECT count(*) FILTER (WHERE a.defaclobjtype IN ('r', 'S')) AS human_table_seq_defaults,
       (SELECT count(*) FROM pg_default_acl WHERE defaclobjtype = 'f') AS function_defaults
FROM pg_default_acl a, aclexplode(a.defaclacl) e
WHERE e.grantee IN (SELECT oid FROM pg_roles WHERE rolname IN ('security_admin', 'security_manager', 'security_analyst'));

\echo ''
\echo '################ job_runs / 시퀀스 ACL ################'
SELECT relname, relacl FROM pg_class WHERE relname IN ('job_runs', 'job_runs_run_id_seq') ORDER BY 1;

\echo ''
\echo '################ [TEST] 허용·거부 (OK/FAIL) ################'
CREATE TEMP TABLE v044_check (role text, what text, expect text, got text);
GRANT INSERT ON v044_check TO PUBLIC;

CREATE OR REPLACE FUNCTION pg_temp.v044_try(p_role text, p_what text, p_expect text, p_sql text)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE v_got text;
BEGIN
    BEGIN
        EXECUTE format('SET LOCAL ROLE %I', p_role);
        EXECUTE p_sql;
        v_got := 'ALLOW';
        RAISE EXCEPTION 'v044_rollback';
    EXCEPTION
        WHEN insufficient_privilege THEN v_got := 'DENY';
        WHEN raise_exception THEN
            IF SQLERRM <> 'v044_rollback' THEN v_got := 'ERR: ' || SQLERRM; END IF;
        WHEN OTHERS THEN v_got := 'ERR: ' || SQLSTATE || ' ' || SQLERRM;
    END;
    RESET ROLE;
    INSERT INTO v044_check VALUES (p_role, p_what, p_expect, v_got);
END $$;

BEGIN;
SELECT pg_temp.v044_try('security_admin', 'job_runs 조회', 'ALLOW', 'SELECT count(*) FROM job_runs');
SELECT pg_temp.v044_try('security_admin', 'job_runs INSERT', 'DENY',
  'INSERT INTO job_runs (job, started_at, finished_at, exit_code) VALUES (''v044'', now(), now(), 0)');
SELECT pg_temp.v044_try('security_admin', 'job_runs DELETE', 'DENY', 'DELETE FROM job_runs');
SELECT pg_temp.v044_try('security_admin', 'job_runs TRUNCATE', 'DENY', 'TRUNCATE job_runs');
SELECT pg_temp.v044_try('security_admin', 'job_runs 시퀀스 nextval', 'DENY', 'SELECT nextval(''job_runs_run_id_seq'')');
SELECT pg_temp.v044_try('security_manager', 'job_runs 조회', 'DENY', 'SELECT count(*) FROM job_runs');
SELECT pg_temp.v044_try('security_analyst', 'job_runs 조회', 'DENY', 'SELECT count(*) FROM job_runs');
SELECT pg_temp.v044_try('svc_jobmon', 'job_runs 기록(V041 유지)', 'ALLOW',
  'INSERT INTO job_runs (job, started_at, finished_at, exit_code) VALUES (''v044'', now(), now(), 0)');
SELECT pg_temp.v044_try('svc_healthcheck', 'job_runs 잡 상태 조회(V041 유지)', 'ALLOW',
  'SELECT job, max(finished_at) FROM job_runs WHERE exit_code = 0 GROUP BY job');
-- 기존 테이블 권한은 그대로(대표 3개)
SELECT pg_temp.v044_try('security_admin', 'assets 수정(기존 권한 유지)', 'ALLOW', 'UPDATE assets SET asset_name = asset_name');
SELECT pg_temp.v044_try('security_manager', 'security_events 조회(기존 유지)', 'ALLOW', 'SELECT count(*) FROM security_events');
SELECT pg_temp.v044_try('security_analyst', 'responses 조회(기존 유지)', 'ALLOW', 'SELECT count(*) FROM responses');
COMMIT;

-- 새 테이블을 만들어도 사람용 role 권한이 붙지 않는다 (이 마이그레이션을 적용한 role 이 만든 경우).
-- 하위 트랜잭션 안에서 만들고 예외로 되돌린다 — 판정 결과는 변수로 들고 나온다.
DO $$
DECLARE
    r text;
    res text[] := '{}';
BEGIN
    BEGIN
        CREATE TABLE public.v044_probe (id serial PRIMARY KEY, x int);
        FOREACH r IN ARRAY ARRAY['security_admin', 'security_manager', 'security_analyst'] LOOP
            res := res || (r || '=' || CASE
                WHEN has_table_privilege(r, 'public.v044_probe', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
                  OR has_sequence_privilege(r, 'public.v044_probe_id_seq', 'USAGE,SELECT,UPDATE')
                THEN 'GRANTED' ELSE 'NONE' END);
        END LOOP;
        RAISE EXCEPTION 'v044_rollback';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM <> 'v044_rollback' THEN RAISE; END IF;
    END;
    INSERT INTO v044_check
    SELECT split_part(x, '=', 1), '새 테이블 v044_probe 자동 권한', 'NONE', split_part(x, '=', 2) FROM unnest(res) x;
END $$;

SELECT role, what, expect, got, CASE WHEN expect = got THEN 'OK' ELSE 'FAIL' END AS result
FROM v044_check ORDER BY role, what;
SELECT count(*) FILTER (WHERE expect <> got) AS fail_count, count(*) AS total FROM v044_check;
