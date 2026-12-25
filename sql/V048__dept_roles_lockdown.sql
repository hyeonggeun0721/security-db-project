-- =========================================================
-- V048) 부서용 DB role 차단 (2-2A) — 설정값 우회 제거 + 직접 로그인 끔
--
-- 배경(2-1 에서 확인): fn_current_dept() 와 p_assets_dept_scope 가 세션 설정값 app.department 를 role 의 매핑보다 먼저 썼다.
--   dept_* role 로 접속한 사람이 `SET app.department = '인프라팀'` 하면 다른 부서가 보였다(db-test: dept_dev 14 → 16건).
-- 사용자 결정(2026-12-26): 설정값 우회를 막고 직접 로그인도 끈다. role 과 권한은 남긴다(2단계 API 가 사람 접속을 대신함).
--
--   1) fn_current_dept(): rls_role_department 매핑만. app.department 는 더 이상 보지 않는다.
--   2) p_assets_dept_scope: 같은 기준으로 다시 만든다. (SELECT fn_current_dept()) — 쿼리당 1번 계산.
--      p_events_dept_scope·p_responses_dept_scope 는 fn_current_dept() 를 부르므로 정의는 그대로 두고 함수만 바뀐다.
--   3) dept_infra·dept_dev·dept_sales → NOLOGIN. SET ROLE(시험·관리자 점검)은 계속 된다.
-- 재실행 안전: CREATE OR REPLACE / DROP POLICY IF EXISTS / ALTER ROLE 멱등.
-- =========================================================

BEGIN;

CREATE OR REPLACE FUNCTION fn_current_dept()
RETURNS text
LANGUAGE sql
STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT r.department::text FROM rls_role_department r WHERE r.role_name = current_user;
$$;
COMMENT ON FUNCTION fn_current_dept() IS
    'V048 현재 DB role 의 부서(rls_role_department 매핑만). app.department 설정값은 보지 않는다';

DROP POLICY IF EXISTS p_assets_dept_scope ON assets;
CREATE POLICY p_assets_dept_scope ON assets FOR SELECT
    TO dept_infra, dept_dev, dept_sales
    USING (department::text = (SELECT fn_current_dept()));

ALTER ROLE dept_infra NOLOGIN;
ALTER ROLE dept_dev   NOLOGIN;
ALTER ROLE dept_sales NOLOGIN;
-- (COMMENT ON ROLE 은 바꾸지 않는다 — V037 의 로테이션 기록 코멘트를 덮어쓰지 않게)

COMMIT;

-- @migrate:verify
\echo ''
\echo '################ 부서 role 로그인 (기대: 셋 다 f) ################'
SELECT rolname, rolcanlogin FROM pg_roles WHERE rolname LIKE 'dept\_%' ORDER BY 1;

\echo '################ dept_dev 설정값 우회 (기대: 두 숫자가 같고, 보이는 부서는 개발팀 하나) ################'
BEGIN;
SET LOCAL ROLE dept_dev;
SELECT count(*) AS own FROM security_events;
SELECT set_config('app.department', '인프라팀', true);
SELECT count(*) AS with_setting FROM security_events;
SELECT string_agg(DISTINCT department, ',') AS asset_depts FROM assets;
ROLLBACK;
