-- =========================================================
-- V049) app_users 조회 제한 (2-2A)
--
-- 배경: V045 에서 svc_api 는 password_hash 를 뺀 app_users 컬럼을 **행 제한 없이** 읽었다 — 세션이 없어도 전원의 이름·역할이 보였다.
--   app_users 에 RLS 를 켜고 role 별 정책을 둔다:
--     svc_api   유효한 세션이 없으면 0건.
--               ADMIN·ANALYST·MANAGER: 전체(관리·배정 화면). DEPT_USER: **자기 행만**(업무에 필요한 최소 — 2-3 에서
--               배정 담당자 이름이 필요하면 이름만 돌려주는 함수를 따로 만든다).
--     svc_auth  로그인 확인용 — 전체(로그인 전이라 세션이 없다). 업무 테이블 권한은 없다.
--   소유자(postgres)·SECURITY DEFINER 함수(사용자 관리·감사 트리거·FK 검사)는 RLS 를 거치지 않는다.
-- 재실행 안전: ENABLE 멱등 / DROP POLICY IF EXISTS.
-- =========================================================

BEGIN;

ALTER TABLE app_users ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_app_users_svc_api ON app_users;
CREATE POLICY p_app_users_svc_api ON app_users FOR SELECT TO svc_api
    USING ((SELECT fn_app_role()) IN ('ADMIN', 'ANALYST', 'MANAGER')
           OR user_id = (SELECT fn_app_user_id()));

DROP POLICY IF EXISTS p_app_users_svc_auth ON app_users;
CREATE POLICY p_app_users_svc_auth ON app_users FOR SELECT TO svc_auth
    USING (true);

COMMIT;

-- @migrate:verify
\echo ''
\echo '################ 세션 없는 svc_api 의 app_users (기대: 0) ################'
BEGIN;
SET LOCAL ROLE svc_api;
SELECT count(*) AS users_visible FROM app_users;
ROLLBACK;
