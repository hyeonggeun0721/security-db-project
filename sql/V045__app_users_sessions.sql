-- =========================================================
-- V045) 2단계 사용자·세션 테이블 + 접속 role svc_api · svc_auth (2-1)
--
-- 배경: 2단계는 FastAPI 서버(2-2)가 사람(앱 사용자)을 로그인시키고, DB 는 그 사람 기준으로 행을 거른다(V046).
--   이 파일은 **테이블과 role 만** 만든다. 2단계 인증 비밀키·로그인 실패 기록은 2-2 에서 만든다.
--
--   app_users    앱 사용자. 지우지 않고 is_active=false 로 비활성화(조치 기록·감사 로그가 사람을 가리켜야 함 → FK RESTRICT).
--                role: ADMIN / ANALYST / MANAGER / DEPT_USER. DEPT_USER 는 department 필수(CHECK + FK departments).
--                staff 연결은 선택, 한 직원당 한 계정(UNIQUE). login_name 은 대소문자 구분 없이 유일(lower() 유일 인덱스).
--                password_hash 는 PHC 문자열($알고리즘$…)만 — 평문이 실수로 들어가지 않게 형식 CHECK.
--   app_sessions 세션 토큰의 **SHA-256 해시(32바이트)만** 저장. 토큰 원문은 DB 어디에도 저장하지 않는다.
--                만료·폐기 시각, 2단계 인증 완료 시각(mfa_verified_at).
--
--   svc_api  업무 데이터용(V046 RLS). app_users 는 password_hash 를 뺀 컬럼만, app_sessions 는 권한 없음.
--   svc_auth 로그인·세션용. app_users 조회(해시 포함) + app_sessions 조회·생성·수정. 업무 테이블 권한 없음.
--   둘 다 이번에는 **비밀번호 없음(PASSWORD NULL)** → scram 인증이 불가능해 접속할 수 없다. 2-2 에서 secret 파일로 설정.
--
-- 비밀값이 로그에 남지 않게 (두 role 의 role 기본값 — superuser 전용 설정이라 이 마이그레이션에서만 바꿀 수 있다):
--   log_min_error_statement = panic       오류가 나도 SQL 원문(토큰·해시가 들어 있을 수 있음)을 서버 로그에 남기지 않음
--   log_error_verbosity = terse           DETAIL("Failing row contains (… 해시 …)") 을 서버 로그에 남기지 않음
--   log_parameter_max_length(_on_error)=0 바인드 파라미터 값을 로그에 남기지 않음
--   log_statement = none, log_min_duration_statement = -1
--   (클라이언트가 받는 오류 DETAIL 은 막을 수 없다 — API 가 DB 오류 상세를 로그·응답에 넣지 않아야 한다: RUN_ORDER 「사용자·권한 구조」)
--
-- 권한 규칙(V044 이후): 새 테이블은 필요한 role 에만 명시적 GRANT. 사람용 role(security_*·dept_*)에는 주지 않는다.
-- 재실행 안전: IF NOT EXISTS / 존재 확인 / 멱등 GRANT.
-- =========================================================

BEGIN;

-- ---------- role ----------
DO $$
DECLARE r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['svc_api', 'svc_auth'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('CREATE ROLE %I', r);
        END IF;
        EXECUTE format('ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT PASSWORD NULL', r);
        EXECUTE format('ALTER ROLE %I CONNECTION LIMIT 20', r);
        EXECUTE format('ALTER ROLE %I SET statement_timeout = %L', r, '30s');
        EXECUTE format('ALTER ROLE %I SET idle_in_transaction_session_timeout = %L', r, '1min');
        EXECUTE format('ALTER ROLE %I SET log_min_error_statement = %L', r, 'panic');
        EXECUTE format('ALTER ROLE %I SET log_error_verbosity = %L', r, 'terse');
        EXECUTE format('ALTER ROLE %I SET log_parameter_max_length = 0', r);
        EXECUTE format('ALTER ROLE %I SET log_parameter_max_length_on_error = 0', r);
        EXECUTE format('ALTER ROLE %I SET log_statement = %L', r, 'none');
        EXECUTE format('ALTER ROLE %I SET log_min_duration_statement = -1', r);
    END LOOP;
END $$;
COMMENT ON ROLE svc_api  IS 'V045 API 업무 데이터용(V046 RLS 로 앱 사용자 기준 조회). 2-1 에선 비밀번호 없음(접속 불가)';
COMMENT ON ROLE svc_auth IS 'V045 API 로그인·세션용(app_users·app_sessions 만). 2-1 에선 비밀번호 없음(접속 불가)';

-- ---------- app_users ----------
CREATE TABLE IF NOT EXISTS app_users (
    user_id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    login_name    text        NOT NULL,
    display_name  text        NOT NULL,
    password_hash text        NOT NULL,
    role          text        NOT NULL,
    department    varchar(50),
    staff_id      integer,
    is_active     boolean     NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT app_users_login_name_format  CHECK (login_name ~ '^[A-Za-z0-9._@-]{3,64}$'),
    CONSTRAINT app_users_display_name_len   CHECK (length(btrim(display_name)) BETWEEN 1 AND 100),
    CONSTRAINT app_users_password_hash_phc  CHECK (password_hash ~ '^\$[a-z0-9-]+\$' AND length(password_hash) BETWEEN 40 AND 512),
    CONSTRAINT app_users_role_check         CHECK (role IN ('ADMIN', 'ANALYST', 'MANAGER', 'DEPT_USER')),
    CONSTRAINT app_users_dept_user_needs_department CHECK (role <> 'DEPT_USER' OR department IS NOT NULL),
    CONSTRAINT app_users_updated_after_created CHECK (updated_at >= created_at),
    CONSTRAINT fk_app_users_department FOREIGN KEY (department) REFERENCES departments(dept_name)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_app_users_staff FOREIGN KEY (staff_id) REFERENCES staff(staff_id)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT app_users_staff_unique UNIQUE (staff_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS app_users_login_name_lower_uq ON app_users (lower(login_name));
COMMENT ON TABLE app_users IS 'V045 앱 사용자(2단계). 삭제 대신 is_active=false. password_hash 는 감사 로그에 남지 않는다(V047)';
COMMENT ON COLUMN app_users.password_hash IS 'PHC 문자열($알고리즘$…). svc_api 는 읽을 수 없다. 감사 로그엔 "바뀌었다"는 사실만';

-- updated_at 자동 갱신 (호출자가 넣은 값 무시)
CREATE OR REPLACE FUNCTION fn_app_users_touch()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    NEW.updated_at := now();
    NEW.created_at := OLD.created_at;          -- 생성 시각은 바꿀 수 없다
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION fn_app_users_touch() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_app_users_touch ON app_users;
CREATE TRIGGER trg_app_users_touch BEFORE UPDATE ON app_users
    FOR EACH ROW EXECUTE FUNCTION fn_app_users_touch();

-- ---------- app_sessions ----------
CREATE TABLE IF NOT EXISTS app_sessions (
    session_id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    token_hash      bytea       NOT NULL,
    user_id         bigint      NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_used_at    timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    revoked_at      timestamptz,
    mfa_verified_at timestamptz,
    CONSTRAINT app_sessions_token_hash_sha256 CHECK (octet_length(token_hash) = 32),
    CONSTRAINT app_sessions_token_hash_unique UNIQUE (token_hash),
    CONSTRAINT app_sessions_expires_after_created CHECK (expires_at > created_at),
    CONSTRAINT app_sessions_revoked_after_created CHECK (revoked_at IS NULL OR revoked_at >= created_at),
    CONSTRAINT app_sessions_mfa_after_created     CHECK (mfa_verified_at IS NULL OR mfa_verified_at >= created_at),
    CONSTRAINT fk_app_sessions_user FOREIGN KEY (user_id) REFERENCES app_users(user_id)
        ON UPDATE CASCADE ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_app_sessions_user_id ON app_sessions (user_id);
COMMENT ON TABLE app_sessions IS 'V045 로그인 세션. 토큰 원문은 저장하지 않고 sha256(토큰) 32바이트만. 무효화 = revoked_at';

-- ---------- 권한 (명시적으로만) ----------
REVOKE ALL ON app_users, app_sessions FROM PUBLIC;

GRANT SELECT (user_id, login_name, display_name, role, department, staff_id, is_active, created_at, updated_at)
      ON app_users TO svc_api;                                          -- password_hash 제외

GRANT SELECT ON app_users TO svc_auth;                                  -- 로그인 확인(해시 포함). 사용자 관리 쓰기는 2-2
GRANT SELECT, INSERT, UPDATE ON app_sessions TO svc_auth;               -- 세션 생성·마지막 사용·폐기·2단계 완료. DELETE 없음

COMMIT;

-- @migrate:verify
\echo ''
\echo '################ V045 role 속성 (기대: 둘 다 login=t, 비밀번호 없음, superuser/bypassrls=f, 소속 role 없음) ################'
SELECT r.rolname, r.rolcanlogin AS login, r.rolsuper AS su, r.rolbypassrls AS byp,
       (SELECT a.rolpassword IS NULL FROM pg_authid a WHERE a.rolname = r.rolname) AS no_password,
       (SELECT count(*) FROM pg_auth_members m WHERE m.member = r.oid) AS member_of
FROM pg_roles r WHERE r.rolname IN ('svc_api', 'svc_auth') ORDER BY 1;

\echo '################ svc_api: 해시·세션 접근 (기대: f f t) ################'
SELECT has_column_privilege('svc_api', 'app_users', 'password_hash', 'SELECT') AS api_hash,
       has_table_privilege('svc_api', 'app_sessions', 'SELECT')                 AS api_sessions,
       has_column_privilege('svc_api', 'app_users', 'login_name', 'SELECT')     AS api_login_name;

\echo '################ 제약: DEPT_USER 부서 없음 → 거부 (기대: ERROR app_users_dept_user_needs_department) ################'
BEGIN;
INSERT INTO app_users (login_name, display_name, password_hash, role)
VALUES ('verify_dept', '검증', '$argon2id$v=19$m=65536,t=3,p=4$xxxxxxxxxxxxxxxxxxxxxx$yyyyyyyyyyyy', 'DEPT_USER');
ROLLBACK;
