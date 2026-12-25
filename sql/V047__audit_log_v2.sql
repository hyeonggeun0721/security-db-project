-- =========================================================
-- V047) 감사 로그 보강 (2-1): 앱 사용자 기록 · 동시 수정 직렬화 · 직접 쓰기 제거 · 보관 테이블 보호
--
-- 1) 앱 사용자 기록 + 해시 형식 버전
--    audit_log.app_user_id = fn_app_user_id()(V046, 유효한 세션이 있을 때만). changed_by(DB role)는 그대로.
--    hash_version: 기존 행 1(그대로 — 고치지 않는다), 새 행 2.
--      v1 = sha256(prev|table|pk|op|old|new|actor|changed_at::text)                  — V023 그대로
--      v2 = sha256(prev|table|pk|op|old|new|actor|changed_at(UTC 고정 표기)|app_user_id|v2)
--      v1 의 changed_at::text 는 세션 TimeZone 에 따라 글자가 달라진다(검증 세션의 TimeZone 이 다르면 옛 행이 불일치로 보임 —
--      PROJECT_LOG 에 기록, v1 은 바꾸지 않음). v2 는 UTC 고정 표기라 TimeZone 과 무관. 'v2' 를 넣어 버전을 1 로 바꿔치기하면 불일치.
--    fn_audit_hash() 하나를 트리거·검증이 같이 쓴다.
--
-- 2) 보관(archive)도 같은 체인 — 사용자 결정(2026-12-26): "보관 테이블이 해시를 갖고, 하나의 체인으로 검증"
--    audit_log_archive 에 prev_hash·row_hash·app_user_id·hash_version 추가, fn_archive_audit_log() 가 그대로 옮긴다.
--    fn_verify_audit_chain() 은 archive + audit_log 를 audit_id 순으로 genesis 부터 하나의 체인으로 검증한다.
--    (기존: 보관이 한 번이라도 일어나면 남은 첫 행의 prev_hash 가 genesis 와 달라 매일 1건 FAIL, 보관된 행은 검증 불가)
--
-- 3) 동시 수정 — 트랜잭션 advisory lock
--    기존 트리거는 잠금 없이 "마지막 row_hash" 를 읽어, 겹치는 두 트랜잭션이 같은 prev_hash 를 쓸 수 있었다(db-test 재현).
--    이제 감사 대상 테이블의 쓰기 문장은 **문장 시작(BEFORE STATEMENT)** 에 pg_advisory_xact_lock(AUDIT_CHAIN_LOCK) 을 잡고
--    커밋·롤백까지 쥔다. 행 잠금보다 먼저 잡아 "A 행 잠금 → 체인 잠금 대기 / 체인 잠금 → A 행 대기" 교착을 피한다.
--    마지막 행은 잠금 뒤 새 스냅샷으로 읽는다(READ COMMITTED). REPEATABLE READ 이상에서는 스냅샷이 잠금 전 것이라
--    앞 트랜잭션의 행을 못 보고 체인이 갈라질 수 있어 **감사 대상 쓰기를 거부**한다(오류, 기존 잡은 모두 READ COMMITTED).
--    잠금 키: 4517_0047 (bigint 하나, 이 DB 의 다른 advisory lock 사용 없음).
--
-- 4) 직접 INSERT 제거 — 트리거 fn_audit_row_change 는 SECURITY DEFINER(소유자 postgres) 라 쓰는 role 에 INSERT 가 필요 없다.
--    security_admin·security_analyst·security_manager·dept_infra·dept_dev·dept_sales 의 audit_log INSERT 회수.
--
-- 5) audit_log_archive 보호 (사용자 요청 2026-12-26): audit_log 와 같은 수준
--    사람용 role 의 INSERT·TRIGGER·REFERENCES 회수(SELECT 는 유지). 트리거로 UPDATE·DELETE·TRUNCATE 항상 거부,
--    INSERT 는 보관 함수(fn_archive_audit_log, SECURITY DEFINER)가 트랜잭션 로컬로 켠 표시가 있을 때만.
--    표시(audit_log.maintenance)는 설정값이라 누구나 켤 수 있다 — 막는 것은 권한(INSERT 는 소유자만)이고, 트리거는 소유자
--    실수까지 막는 2차 방어다(audit_log 의 V014 방식과 같음). superuser 는 트리거를 끌 수 있어 막을 수 없다.
--
-- 6) app_users 변경도 같은 감사 로그에 — password_hash 는 빼고, 바뀌면 "password_hash_changed": true 만 남긴다.
--    app_sessions 는 감사 대상이 아니다(요청마다 last_used_at 이 바뀌는 운영 데이터).
-- 재실행 안전: ADD COLUMN IF NOT EXISTS / CREATE OR REPLACE / DROP TRIGGER IF EXISTS / 멱등 REVOKE·GRANT.
-- =========================================================

BEGIN;

-- ---------- 1) 컬럼 ----------
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS app_user_id bigint;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS hash_version smallint NOT NULL DEFAULT 1;   -- 기존 행 = 1 (고치지 않음)
ALTER TABLE audit_log ALTER COLUMN hash_version SET DEFAULT 2;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'audit_log_hash_version_check') THEN
        ALTER TABLE audit_log ADD CONSTRAINT audit_log_hash_version_check CHECK (hash_version IN (1, 2));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_audit_log_app_user') THEN
        ALTER TABLE audit_log ADD CONSTRAINT fk_audit_log_app_user FOREIGN KEY (app_user_id)
            REFERENCES app_users(user_id) ON UPDATE RESTRICT ON DELETE RESTRICT;
    END IF;
END $$;

ALTER TABLE audit_log_archive ADD COLUMN IF NOT EXISTS prev_hash text;
ALTER TABLE audit_log_archive ADD COLUMN IF NOT EXISTS row_hash text;
ALTER TABLE audit_log_archive ADD COLUMN IF NOT EXISTS app_user_id bigint;
ALTER TABLE audit_log_archive ADD COLUMN IF NOT EXISTS hash_version smallint NOT NULL DEFAULT 1;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'audit_log_archive_hash_version_check') THEN
        ALTER TABLE audit_log_archive ADD CONSTRAINT audit_log_archive_hash_version_check CHECK (hash_version IN (1, 2));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_audit_log_archive_app_user') THEN
        ALTER TABLE audit_log_archive ADD CONSTRAINT fk_audit_log_archive_app_user FOREIGN KEY (app_user_id)
            REFERENCES app_users(user_id) ON UPDATE RESTRICT ON DELETE RESTRICT;
    END IF;
END $$;

-- ---------- 해시 계산 (트리거·검증 공용) ----------
CREATE OR REPLACE FUNCTION fn_audit_hash(
    p_version smallint, p_prev text, p_table text, p_row_pk text, p_op text,
    p_old jsonb, p_new jsonb, p_actor text, p_changed_at timestamptz, p_app_user_id bigint)
RETURNS text
LANGUAGE sql
STABLE                                   -- v1 의 timestamptz::text 가 세션 TimeZone 에 따름
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT encode(sha256(convert_to(
        CASE p_version
        WHEN 1 THEN
               p_prev
            || '|' || p_table
            || '|' || COALESCE(p_row_pk, '')
            || '|' || p_op
            || '|' || COALESCE(p_old::text, '')
            || '|' || COALESCE(p_new::text, '')
            || '|' || p_actor
            || '|' || p_changed_at::text
        WHEN 2 THEN
               p_prev
            || '|' || p_table
            || '|' || COALESCE(p_row_pk, '')
            || '|' || p_op
            || '|' || COALESCE(p_old::text, '')
            || '|' || COALESCE(p_new::text, '')
            || '|' || p_actor
            || '|' || to_char(p_changed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
            || '|' || COALESCE(p_app_user_id::text, '')
            || '|v2'
        END, 'UTF8')), 'hex')
$$;
REVOKE EXECUTE ON FUNCTION fn_audit_hash(smallint, text, text, text, text, jsonb, jsonb, text, timestamptz, bigint) FROM PUBLIC;

-- ---------- 3) 체인 잠금 (문장 시작) ----------
CREATE OR REPLACE FUNCTION fn_audit_chain_lock()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(45170047);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_audit_chain_lock() FROM PUBLIC;

-- ---------- 감사 트리거 (v2) ----------
CREATE OR REPLACE FUNCTION fn_audit_row_change()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_row_pk     TEXT;
    v_old        JSONB := NULL;
    v_new        JSONB := NULL;
    v_changed_at TIMESTAMPTZ := now();   -- 원본 DEFAULT now() 의미 유지
    v_actor      TEXT := session_user;
    v_app_user   BIGINT;
    v_prev       TEXT;
    v_hash       TEXT;
BEGIN
    -- 스냅샷이 잠금보다 먼저 잡히는 격리 수준에서는 체인이 갈라질 수 있다 → 거부 (V047 머리말 3)
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION '감사 대상 테이블(%)은 READ COMMITTED 트랜잭션에서만 쓸 수 있습니다 (현재 %)',
            TG_TABLE_NAME, current_setting('transaction_isolation')
            USING ERRCODE = 'feature_not_supported';
    END IF;

    IF (TG_OP = 'DELETE') THEN
        v_old := to_jsonb(OLD);
    ELSIF (TG_OP = 'INSERT') THEN
        v_new := to_jsonb(NEW);
    ELSE  -- UPDATE
        v_old := to_jsonb(OLD);
        v_new := to_jsonb(NEW);
    END IF;

    -- app_users: 비밀번호 해시는 남기지 않는다. 바뀌었다는 사실만.
    IF TG_TABLE_NAME = 'app_users' THEN
        IF TG_OP = 'UPDATE' AND (v_old ->> 'password_hash') IS DISTINCT FROM (v_new ->> 'password_hash') THEN
            v_new := (v_new - 'password_hash') || jsonb_build_object('password_hash_changed', true);
        ELSE
            v_new := v_new - 'password_hash';
        END IF;
        v_old := v_old - 'password_hash';
    END IF;

    v_row_pk := CASE TG_TABLE_NAME
        WHEN 'security_events' THEN COALESCE(v_new ->> 'event_id',    v_old ->> 'event_id')
        WHEN 'responses'       THEN COALESCE(v_new ->> 'response_id', v_old ->> 'response_id')
        WHEN 'app_users'       THEN COALESCE(v_new ->> 'user_id',     v_old ->> 'user_id')
        ELSE NULL
    END;

    v_app_user := fn_app_user_id();       -- 유효한 앱 세션이 없으면 NULL (잡·사람용 role 직접 접속)

    -- 체인 잠금 (문장 트리거가 이미 잡았으면 재진입 — 같은 트랜잭션이라 즉시 통과). 잡은 뒤 새 스냅샷으로 마지막 행을 읽는다.
    PERFORM pg_advisory_xact_lock(45170047);
    SELECT row_hash INTO v_prev FROM audit_log ORDER BY audit_id DESC LIMIT 1;
    IF v_prev IS NULL THEN               -- audit_log 가 비었으면(전부 보관됨) 보관 테이블의 마지막 행에 잇는다
        SELECT row_hash INTO v_prev FROM audit_log_archive ORDER BY audit_id DESC LIMIT 1;
    END IF;
    v_prev := COALESCE(v_prev, repeat('0', 64));

    v_hash := fn_audit_hash(2::smallint, v_prev, TG_TABLE_NAME, v_row_pk, TG_OP, v_old, v_new,
                            v_actor, v_changed_at, v_app_user);

    INSERT INTO audit_log (table_name, row_pk, operation, old_data, new_data,
                           changed_by, changed_at, prev_hash, row_hash, app_user_id, hash_version)
    VALUES (TG_TABLE_NAME, v_row_pk, TG_OP, v_old, v_new,
            v_actor, v_changed_at, v_prev, v_hash, v_app_user, 2);

    IF (TG_OP = 'DELETE') THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;
REVOKE EXECUTE ON FUNCTION fn_audit_row_change() FROM PUBLIC;

-- 문장 잠금 트리거 + app_users 감사 트리거
DROP TRIGGER IF EXISTS trg_audit_lock_security_events ON security_events;
CREATE TRIGGER trg_audit_lock_security_events BEFORE INSERT OR UPDATE OR DELETE ON security_events
    FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_chain_lock();
DROP TRIGGER IF EXISTS trg_audit_lock_responses ON responses;
CREATE TRIGGER trg_audit_lock_responses BEFORE INSERT OR UPDATE OR DELETE ON responses
    FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_chain_lock();
DROP TRIGGER IF EXISTS trg_audit_lock_app_users ON app_users;
CREATE TRIGGER trg_audit_lock_app_users BEFORE INSERT OR UPDATE OR DELETE ON app_users
    FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_chain_lock();
DROP TRIGGER IF EXISTS trg_audit_app_users ON app_users;
CREATE TRIGGER trg_audit_app_users AFTER INSERT OR UPDATE OR DELETE ON app_users
    FOR EACH ROW EXECUTE FUNCTION fn_audit_row_change();

-- ---------- 2) 검증: archive + audit_log 하나의 체인 ----------
CREATE OR REPLACE FUNCTION fn_verify_audit_chain()
RETURNS TABLE(audit_id bigint, problem text, expected_hash text, stored_hash text)
LANGUAGE plpgsql
STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    r      RECORD;
    v_prev TEXT := repeat('0', 64);   -- genesis
    v_calc TEXT;
BEGIN
    FOR r IN
        SELECT a.audit_id, a.table_name, a.row_pk, a.operation, a.old_data, a.new_data, a.changed_by, a.changed_at,
               a.prev_hash, a.row_hash, a.app_user_id, a.hash_version
        FROM audit_log_archive a
        UNION ALL
        SELECT l.audit_id, l.table_name, l.row_pk, l.operation, l.old_data, l.new_data, l.changed_by, l.changed_at,
               l.prev_hash, l.row_hash, l.app_user_id, l.hash_version
        FROM audit_log l
        ORDER BY 1
    LOOP
        v_calc := fn_audit_hash(r.hash_version, v_prev, r.table_name, r.row_pk, r.operation,
                                r.old_data, r.new_data, r.changed_by, r.changed_at, r.app_user_id);

        IF r.prev_hash IS DISTINCT FROM v_prev THEN
            audit_id := r.audit_id;
            problem  := 'prev_hash 링크 끊김 (직전 행이 삭제/삽입/재정렬됨)';
            expected_hash := v_prev; stored_hash := r.prev_hash;
            RETURN NEXT;
        END IF;

        IF r.row_hash IS DISTINCT FROM v_calc THEN
            audit_id := r.audit_id;
            problem  := 'row_hash 불일치 (이 행 내용이 조작됨)';
            expected_hash := v_calc; stored_hash := r.row_hash;
            RETURN NEXT;
        END IF;

        -- 다음 반복의 prev 비교 기준은 "저장된" row_hash (조작 지점을 정확히 1행으로 국한)
        v_prev := r.row_hash;
    END LOOP;
END $$;
-- (CREATE OR REPLACE 라 기존 EXECUTE 권한 유지: security_*·svc_alertpoll·svc_healthcheck·svc_auditverify)
-- 검증 함수는 SECURITY INVOKER — archive 도 읽으므로 기존 검증 role 에 archive 해시 컬럼 조회를 준다
GRANT EXECUTE ON FUNCTION fn_audit_hash(smallint, text, text, text, text, jsonb, jsonb, text, timestamptz, bigint)
      TO security_admin, security_manager, security_analyst, svc_alertpoll, svc_healthcheck, svc_auditverify;
GRANT SELECT ON audit_log_archive TO security_analyst, svc_alertpoll, svc_healthcheck, svc_auditverify;

-- ---------- 보관 함수: 해시·사용자·버전까지 옮김 + 체인 잠금 ----------
CREATE OR REPLACE FUNCTION fn_archive_audit_log(p_retention interval DEFAULT '1 year'::interval)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_cutoff timestamptz := now() - p_retention;
    v_moved  bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(45170047);                   -- 새 감사 행과 겹치지 않게
    -- 변경 차단 트리거(audit_log·audit_log_archive)를 이 트랜잭션에 한해 예외 처리
    PERFORM set_config('audit_log.maintenance', 'on', true);   -- true = SET LOCAL

    WITH cte AS (
        DELETE FROM audit_log
        WHERE changed_at < v_cutoff
        RETURNING audit_id, table_name, row_pk, operation, old_data, new_data, changed_by, changed_at,
                  prev_hash, row_hash, app_user_id, hash_version
    )
    INSERT INTO audit_log_archive
        (audit_id, table_name, row_pk, operation, old_data, new_data, changed_by, changed_at,
         prev_hash, row_hash, app_user_id, hash_version)
    SELECT audit_id, table_name, row_pk, operation, old_data, new_data, changed_by, changed_at,
           prev_hash, row_hash, app_user_id, hash_version
    FROM cte;

    GET DIAGNOSTICS v_moved = ROW_COUNT;
    PERFORM set_config('audit_log.maintenance', 'off', true);
    RETURN v_moved;
END;
$$;

-- ---------- 5) audit_log_archive 보호 ----------
CREATE OR REPLACE FUNCTION fn_audit_archive_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'INSERT' AND current_setting('audit_log.maintenance', true) = 'on' THEN
        RETURN NEW;                       -- 보관 함수 안에서만
    END IF;
    RAISE EXCEPTION 'audit_log_archive 는 보관 함수(fn_archive_audit_log)만 쓸 수 있습니다: % 불가', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END $$;
REVOKE EXECUTE ON FUNCTION fn_audit_archive_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_audit_archive_guard ON audit_log_archive;
CREATE TRIGGER trg_audit_archive_guard BEFORE INSERT OR UPDATE OR DELETE ON audit_log_archive
    FOR EACH ROW EXECUTE FUNCTION fn_audit_archive_guard();
DROP TRIGGER IF EXISTS trg_audit_archive_no_truncate ON audit_log_archive;
CREATE TRIGGER trg_audit_archive_no_truncate BEFORE TRUNCATE ON audit_log_archive
    FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_archive_guard();

-- ---------- 4)·5) 직접 쓰기 권한 회수 ----------
REVOKE INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES ON audit_log
    FROM PUBLIC, security_admin, security_analyst, security_manager, dept_infra, dept_dev, dept_sales;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES ON audit_log_archive
    FROM PUBLIC, security_admin, security_analyst, security_manager, dept_infra, dept_dev, dept_sales;
REVOKE ALL ON SEQUENCE audit_log_audit_id_seq FROM PUBLIC, security_admin, security_analyst, security_manager,
                                                   dept_infra, dept_dev, dept_sales;

COMMIT;

-- @migrate:verify
\echo ''
\echo '################ 체인 검증 (기대: 0 행) ################'
SELECT * FROM fn_verify_audit_chain();

\echo '################ 사람용 role 의 audit_log·archive 쓰기 권한 (기대: 0) ################'
SELECT count(*) AS write_grants
FROM (VALUES ('security_admin'), ('security_analyst'), ('security_manager'), ('dept_infra'), ('dept_dev'), ('dept_sales')) r(n),
     (VALUES ('audit_log'), ('audit_log_archive')) t(tbl)
WHERE has_table_privilege(r.n, t.tbl, 'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER');

\echo '################ 감사 대상 수정은 계속 기록됨 + v2 (기대: ver=2 changed_by=postgres, 이어서 0 행) ################'
BEGIN;
SET LOCAL ROLE security_admin;
UPDATE security_events SET status = status WHERE event_id = (SELECT min(event_id) FROM security_events);
RESET ROLE;
SELECT hash_version AS ver, changed_by FROM audit_log ORDER BY audit_id DESC LIMIT 1;
SELECT * FROM fn_verify_audit_chain();
ROLLBACK;

\echo '################ archive 직접 수정 (기대: ERROR 보관 함수만) ################'
BEGIN;
INSERT INTO audit_log_archive (audit_id, table_name, operation) VALUES (-1, 'x', 'INSERT');
ROLLBACK;
