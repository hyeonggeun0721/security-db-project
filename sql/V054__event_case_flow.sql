-- =====================================================================
-- V054__event_case_flow.sql — 2-3 이벤트 처리 흐름 (배정·조치·확인·종료)
--
-- 1) event_cases: 이벤트당 한 건. 상태 5단계 NEW(신규) → ASSIGNED(배정됨) → IN_PROGRESS(조치 중)
--    → PENDING_REVIEW(확인 대기) → CLOSED(종료). 종료 사유 FIXED(조치 완료)·FALSE_POSITIVE(오탐)·DUPLICATE(중복)·RISK_ACCEPTED(위험 수용).
--    security_events.status(OPEN/IN_PROGRESS/RESOLVED)는 그대로 두고 DB 가 맞춘다:
--      NEW=OPEN, ASSIGNED·IN_PROGRESS·PENDING_REVIEW=IN_PROGRESS, CLOSED=RESOLVED.
--      - event_cases 의 상태가 바뀌면 트리거가 security_events.status 를 고친다.
--      - security_events.status 를 직접 다른 값으로 바꾸면 거부(처리 상태와 어긋나는 값).
--      - security_events 가 들어오면 트리거가 event_cases 를 만든다(합성 이벤트 생성기 포함).
--    흐름 밖에서 정해진 상태(지금 있는 이벤트, 스크립트가 처음부터 IN_PROGRESS·RESOLVED 로 넣는 이벤트)는
--    legacy = true 로 표시하고 지어내지 않는다: OPEN→NEW, IN_PROGRESS→IN_PROGRESS(담당자 없음), RESOLVED→CLOSED(사유 없음).
--    legacy 건도 흐름의 동작(배정·종료 제안·바로 종료·다시 열기)으로 이어 갈 수 있고, 그 순간 legacy = false.
-- 2) 상태 변경은 fn_case_*(SECURITY DEFINER, svc_api 만 EXECUTE) 로만. 함수가 세션 사용자·역할·담당 여부·현재 상태·버전을 확인한다.
--    오류: 볼 수 없음 P0002 'not_found' / 권한 42501 / 상태 55000 / 입력 22023 / 버전 충돌 'EV409'. 메시지는 코드 문자열(API 가 문구로 바꿈).
-- 3) event_case_history: 추가만. 부서 담당자도 자기 부서 건의 이력을 읽는다(actor_role 컬럼은 svc_api 에 주지 않음).
--    event_cases 변경은 감사 로그에도(실제 앱 사용자 = audit_log.app_user_id).
-- 4) responses: app_user_id 추가, staff_id 는 NULL 가능, 둘 중 하나는 필수(가짜 직원 행 없음). client_request_id 로 재전송 1번만.
-- 5) 동시 변경: event_cases.version — 모든 동작이 기대 버전을 받아 다르면 'EV409'.
-- 6) 담당자가 비활성화·역할 변경·부서 이동으로 더는 맡을 수 없으면(자산 부서 이동·이벤트 자산 변경 포함)
--    배정됨·조치 중 건을 신규로 되돌리고 이력(AUTO_UNASSIGN)에 남긴다. 확인 대기 건은 그대로 두고 돌려보낼 때 신규로.
-- 7) 이름: fn_case_user_names() 는 표시 이름만. 부서 담당자는 자기 부서 건에 나오는 사람의 이름만 받는다.
-- =====================================================================
BEGIN;

-- ---------------------------------------------------------------------
-- responses: 앱 사용자 조치
-- ---------------------------------------------------------------------
ALTER TABLE responses ADD COLUMN IF NOT EXISTS app_user_id bigint;
ALTER TABLE responses ADD COLUMN IF NOT EXISTS client_request_id uuid;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_responses_app_user') THEN
        ALTER TABLE responses ADD CONSTRAINT fk_responses_app_user FOREIGN KEY (app_user_id)
            REFERENCES app_users(user_id) ON UPDATE RESTRICT ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'responses_actor_present') THEN
        ALTER TABLE responses ADD CONSTRAINT responses_actor_present CHECK (staff_id IS NOT NULL OR app_user_id IS NOT NULL);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'responses_app_action_len') THEN
        ALTER TABLE responses ADD CONSTRAINT responses_app_action_len
            CHECK (app_user_id IS NULL OR char_length(btrim(action_taken)) BETWEEN 1 AND 2000);
    END IF;
END $$;
ALTER TABLE responses ALTER COLUMN staff_id DROP NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS responses_client_request_uq ON responses (event_id, client_request_id)
    WHERE client_request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_responses_app_user ON responses (app_user_id) WHERE app_user_id IS NOT NULL;
GRANT SELECT (app_user_id) ON responses TO svc_api;
COMMENT ON COLUMN responses.app_user_id IS 'V054 조치를 등록한 앱 사용자(staff_id 와 둘 중 하나는 필수)';
COMMENT ON COLUMN responses.client_request_id IS 'V054 API 요청 번호 — 같은 이벤트에 같은 번호면 다시 넣지 않음(재전송)';

-- ---------------------------------------------------------------------
-- event_cases
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS event_cases (
    event_id          integer     PRIMARY KEY,
    state             text        NOT NULL,
    assignee_user_id  bigint,
    review_kind       text,                       -- PENDING_REVIEW 일 때: COMPLETION(완료 요청) / CLOSE_PROPOSAL(종료 제안)
    proposed_reason   text,                       -- 종료 제안 사유
    proposed_by       bigint,
    close_reason      text,
    duplicate_of      integer,                    -- 사유가 DUPLICATE 일 때 원본
    closed_by         bigint,
    closed_at         timestamptz,
    work_started_at   timestamptz,                -- 마지막으로 조치 중이 된 시각(완료 요청의 '조치 1건 이상' 기준)
    legacy            boolean     NOT NULL DEFAULT false,
    version           integer     NOT NULL DEFAULT 1,
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_event_cases_event FOREIGN KEY (event_id) REFERENCES security_events(event_id)
        ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT fk_event_cases_assignee FOREIGN KEY (assignee_user_id) REFERENCES app_users(user_id) ON DELETE RESTRICT,
    CONSTRAINT fk_event_cases_proposed_by FOREIGN KEY (proposed_by) REFERENCES app_users(user_id) ON DELETE RESTRICT,
    CONSTRAINT fk_event_cases_closed_by FOREIGN KEY (closed_by) REFERENCES app_users(user_id) ON DELETE RESTRICT,
    CONSTRAINT fk_event_cases_duplicate_of FOREIGN KEY (duplicate_of) REFERENCES security_events(event_id)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT event_cases_state_check CHECK (state IN ('NEW', 'ASSIGNED', 'IN_PROGRESS', 'PENDING_REVIEW', 'CLOSED')),
    CONSTRAINT event_cases_reason_check CHECK (close_reason IN ('FIXED', 'FALSE_POSITIVE', 'DUPLICATE', 'RISK_ACCEPTED')),
    CONSTRAINT event_cases_proposed_reason_check CHECK (proposed_reason IN ('FALSE_POSITIVE', 'DUPLICATE', 'RISK_ACCEPTED')),
    CONSTRAINT event_cases_review_kind_check CHECK (review_kind IN ('COMPLETION', 'CLOSE_PROPOSAL')),
    CONSTRAINT event_cases_version_pos CHECK (version >= 1),
    -- 상태별 모양
    CONSTRAINT event_cases_new_no_assignee CHECK (state <> 'NEW' OR assignee_user_id IS NULL),
    CONSTRAINT event_cases_assigned_has_assignee CHECK (state <> 'ASSIGNED' OR assignee_user_id IS NOT NULL),
    CONSTRAINT event_cases_working_has_assignee CHECK (state <> 'IN_PROGRESS' OR assignee_user_id IS NOT NULL OR legacy),
    CONSTRAINT event_cases_review_shape CHECK (
        (state = 'PENDING_REVIEW' AND review_kind IS NOT NULL
             AND (review_kind = 'COMPLETION') = (proposed_reason IS NULL)
             AND (review_kind = 'COMPLETION' OR proposed_by IS NOT NULL))
        OR (state <> 'PENDING_REVIEW' AND review_kind IS NULL AND proposed_reason IS NULL AND proposed_by IS NULL)),
    CONSTRAINT event_cases_closed_shape CHECK (
        (state = 'CLOSED' AND ((close_reason IS NOT NULL AND closed_by IS NOT NULL AND closed_at IS NOT NULL) OR legacy))
        OR (state <> 'CLOSED' AND close_reason IS NULL AND closed_by IS NULL AND closed_at IS NULL)),
    CONSTRAINT event_cases_duplicate_shape CHECK (
        (duplicate_of IS NOT NULL) = ('DUPLICATE' IN (coalesce(close_reason, ''), coalesce(proposed_reason, '')))),
    CONSTRAINT event_cases_duplicate_not_self CHECK (duplicate_of IS NULL OR duplicate_of <> event_id),
    CONSTRAINT event_cases_legacy_shape CHECK (NOT legacy OR state IN ('IN_PROGRESS', 'CLOSED') AND assignee_user_id IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_event_cases_state ON event_cases (state);
CREATE INDEX IF NOT EXISTS idx_event_cases_assignee ON event_cases (assignee_user_id) WHERE assignee_user_id IS NOT NULL;
COMMENT ON TABLE event_cases IS 'V054 이벤트 처리 상태(이벤트당 한 건). 바꾸는 것은 fn_case_* 함수만. security_events.status 는 이 표를 따른다';
COMMENT ON COLUMN event_cases.legacy IS 'V054 흐름 밖에서 정해진 상태(기존 이벤트·스크립트 입력) — 담당자·종료 사유를 지어내지 않고 비워 둠';

-- 지금 있는 이벤트 (담당자·사유는 비워 둔다)
INSERT INTO event_cases (event_id, state, legacy, updated_at)
SELECT e.event_id,
       CASE e.status WHEN 'OPEN' THEN 'NEW' WHEN 'IN_PROGRESS' THEN 'IN_PROGRESS' ELSE 'CLOSED' END,
       e.status <> 'OPEN',
       e.detected_at
FROM security_events e
ON CONFLICT (event_id) DO NOTHING;

-- ---------------------------------------------------------------------
-- 처리 이력 (추가만)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS event_case_history (
    history_id     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id       integer     NOT NULL,
    occurred_at    timestamptz NOT NULL DEFAULT now(),
    actor_user_id  bigint,                         -- NULL = 시스템(담당자 자동 해제)
    actor_role     text,                           -- 그 순간의 역할(규칙 판단용, svc_api 에 주지 않음)
    action         text        NOT NULL,
    from_state     text,
    to_state       text        NOT NULL,
    from_assignee  bigint,
    to_assignee    bigint,
    reason_code    text,
    note           text,
    duplicate_of   integer,
    response_id    integer,
    severity       text        NOT NULL,           -- 그 순간의 등급
    CONSTRAINT fk_case_history_event FOREIGN KEY (event_id) REFERENCES security_events(event_id)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_case_history_actor FOREIGN KEY (actor_user_id) REFERENCES app_users(user_id) ON DELETE RESTRICT,
    CONSTRAINT case_history_action_check CHECK (action IN ('ASSIGN', 'CLAIM', 'START', 'RESPOND', 'REQUEST_REVIEW',
        'PROPOSE_CLOSE', 'CLOSE', 'CLOSE_NOW', 'SEND_BACK', 'REOPEN', 'AUTO_UNASSIGN')),
    CONSTRAINT case_history_note_len CHECK (note IS NULL OR char_length(note) <= 2000)
);
CREATE INDEX IF NOT EXISTS idx_case_history_event ON event_case_history (event_id, history_id);
CREATE INDEX IF NOT EXISTS idx_case_history_actor ON event_case_history (event_id, actor_user_id);
COMMENT ON TABLE event_case_history IS 'V054 처리 이력(추가만). 누가·언제·무엇을·왜. 부서 담당자도 자기 부서 건은 읽음';

CREATE OR REPLACE FUNCTION fn_case_history_block_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'event_case_history 는 추가만 가능합니다: % 불가', TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;
DROP TRIGGER IF EXISTS trg_case_history_no_update ON event_case_history;
CREATE TRIGGER trg_case_history_no_update BEFORE UPDATE OR DELETE ON event_case_history
    FOR EACH ROW EXECUTE FUNCTION fn_case_history_block_mutation();
DROP TRIGGER IF EXISTS trg_case_history_no_truncate ON event_case_history;
CREATE TRIGGER trg_case_history_no_truncate BEFORE TRUNCATE ON event_case_history
    FOR EACH STATEMENT EXECUTE FUNCTION fn_case_history_block_mutation();

-- ---------------------------------------------------------------------
-- 두 상태 값 맞추기
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_case_event_status(p_state text) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog
AS $$ SELECT CASE p_state WHEN 'NEW' THEN 'OPEN' WHEN 'CLOSED' THEN 'RESOLVED' ELSE 'IN_PROGRESS' END $$;

-- 이벤트가 들어오면 처리 건을 만든다(합성 생성기 svc_event_ingest 포함 — 소유자 권한)
CREATE OR REPLACE FUNCTION fn_case_on_event_insert()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    INSERT INTO event_cases (event_id, state, legacy)
    VALUES (NEW.event_id,
            CASE NEW.status WHEN 'OPEN' THEN 'NEW' WHEN 'IN_PROGRESS' THEN 'IN_PROGRESS' ELSE 'CLOSED' END,
            NEW.status <> 'OPEN');
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_case_on_event_insert() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_case_on_event_insert ON security_events;
CREATE TRIGGER trg_case_on_event_insert AFTER INSERT ON security_events
    FOR EACH ROW EXECUTE FUNCTION fn_case_on_event_insert();

-- security_events.status 를 처리 상태와 다른 값으로 바꾸지 못하게
CREATE OR REPLACE FUNCTION fn_case_guard_event_status()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_state text;
BEGIN
    IF NEW.status IS NOT DISTINCT FROM OLD.status THEN
        RETURN NEW;
    END IF;
    SELECT state INTO v_state FROM event_cases WHERE event_id = NEW.event_id;
    IF v_state IS NULL OR fn_case_event_status(v_state) <> NEW.status THEN
        RAISE EXCEPTION 'security_events.status 는 처리 상태(event_cases.state=%)를 따릅니다 — 상태는 fn_case_* 로 바꾸세요', v_state
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION fn_case_guard_event_status() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_case_guard_event_status ON security_events;
CREATE TRIGGER trg_case_guard_event_status BEFORE UPDATE OF status ON security_events
    FOR EACH ROW EXECUTE FUNCTION fn_case_guard_event_status();

-- 처리 상태가 바뀌면 security_events.status 를 따라 바꾼다(감사 로그에 실제 앱 사용자로 남음)
CREATE OR REPLACE FUNCTION fn_case_sync_event_status()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF fn_case_event_status(NEW.state) IS DISTINCT FROM fn_case_event_status(OLD.state)
       OR EXISTS (SELECT 1 FROM security_events WHERE event_id = NEW.event_id
                  AND status IS DISTINCT FROM fn_case_event_status(NEW.state)) THEN
        UPDATE security_events SET status = fn_case_event_status(NEW.state)
        WHERE event_id = NEW.event_id AND status IS DISTINCT FROM fn_case_event_status(NEW.state);
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_case_sync_event_status() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_case_sync_event_status ON event_cases;
CREATE TRIGGER trg_case_sync_event_status AFTER UPDATE OF state ON event_cases
    FOR EACH ROW EXECUTE FUNCTION fn_case_sync_event_status();

-- 처리 건은 이벤트와 함께만 지워진다
CREATE OR REPLACE FUNCTION fn_case_block_delete()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM security_events WHERE event_id = OLD.event_id) THEN
        RAISE EXCEPTION 'event_cases 는 이벤트가 있는 동안 지울 수 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END $$;
DROP TRIGGER IF EXISTS trg_case_block_delete ON event_cases;
CREATE TRIGGER trg_case_block_delete BEFORE DELETE ON event_cases
    FOR EACH ROW EXECUTE FUNCTION fn_case_block_delete();

-- 감사: event_cases 변경(상태가 IN_PROGRESS 안에서만 바뀌어 security_events 가 그대로인 경우까지)
-- (fn_audit_row_change 에 event_cases 의 행 번호(event_id)만 추가 — 나머지는 V047 그대로)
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
        WHEN 'event_cases'     THEN COALESCE(v_new ->> 'event_id',    v_old ->> 'event_id')     -- V054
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

DROP TRIGGER IF EXISTS trg_audit_lock_event_cases ON event_cases;
CREATE TRIGGER trg_audit_lock_event_cases BEFORE UPDATE OR DELETE ON event_cases
    FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_chain_lock();
DROP TRIGGER IF EXISTS trg_audit_event_cases ON event_cases;
CREATE TRIGGER trg_audit_event_cases AFTER UPDATE OR DELETE ON event_cases
    FOR EACH ROW EXECUTE FUNCTION fn_audit_row_change();

-- ---------------------------------------------------------------------
-- 규칙 도우미 (내부 — EXECUTE 는 아무에게도 주지 않음)
-- ---------------------------------------------------------------------
-- 이 사용자가 이 이벤트를 맡을 수 있는가: 활성 ADMIN·ANALYST, 또는 그 자산 부서의 활성 DEPT_USER
CREATE OR REPLACE FUNCTION fn_case_eligible(p_user bigint, p_event integer) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM app_users u, security_events e JOIN assets a ON a.asset_id = e.asset_id
        WHERE u.user_id = p_user AND e.event_id = p_event AND u.is_active
          AND (u.role IN ('ADMIN', 'ANALYST') OR (u.role = 'DEPT_USER' AND u.department = a.department::text)))
$$;

-- HIGH·CRITICAL 종료를 할 수 없는 사람: 이 건에 조치를 등록했거나 완료를 요청했거나 종료를 제안한 적이 있는 사람(지금까지 전부)
CREATE OR REPLACE FUNCTION fn_case_is_actor(p_user bigint, p_event integer) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (SELECT 1 FROM event_case_history h
                   WHERE h.event_id = p_event AND h.actor_user_id = p_user
                     AND h.action IN ('RESPOND', 'REQUEST_REVIEW', 'PROPOSE_CLOSE'))
        OR EXISTS (SELECT 1 FROM responses r WHERE r.event_id = p_event AND r.app_user_id = p_user)
$$;

-- DEPT_USER 가 조치를 등록한 적이 있는가(그 순간의 역할 기준) → 바로 종료 불가, 확인 절차
CREATE OR REPLACE FUNCTION fn_case_dept_responded(p_event integer) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (SELECT 1 FROM event_case_history h
                   WHERE h.event_id = p_event AND h.action = 'RESPOND' AND h.actor_role = 'DEPT_USER')
$$;

-- 중복 원본 확인: 있음·자기 자신 아님·원본을 따라가도 이 이벤트로 돌아오지 않음
CREATE OR REPLACE FUNCTION fn_case_duplicate_ok(p_event integer, p_original integer) RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_cur integer := p_original; v_n integer := 0;
BEGIN
    IF p_original IS NULL THEN RETURN 'duplicate_of_required'; END IF;
    IF p_original = p_event THEN RETURN 'duplicate_self'; END IF;
    IF NOT EXISTS (SELECT 1 FROM security_events WHERE event_id = p_original) THEN RETURN 'duplicate_not_found'; END IF;
    LOOP
        SELECT duplicate_of INTO v_cur FROM event_cases WHERE event_id = v_cur;
        EXIT WHEN v_cur IS NULL;
        IF v_cur = p_event THEN RETURN 'duplicate_cycle'; END IF;
        v_n := v_n + 1;
        IF v_n > 1000 THEN RETURN 'duplicate_cycle'; END IF;
    END LOOP;
    RETURN NULL;
END $$;

-- 동작 판정. NULL = 허용, 아니면 '분류:코드' (F 권한 / S 상태). 입력값 검사는 fn_case_apply 에서.
CREATE OR REPLACE FUNCTION fn_case_rule(p_action text, c event_cases, p_severity text, p_user bigint, p_role text)
RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_reviewer boolean := p_role IN ('ADMIN', 'ANALYST');
    v_assignee boolean := c.assignee_user_id IS NOT NULL AND c.assignee_user_id = p_user;
    v_reason   text;
BEGIN
    IF p_role = 'MANAGER' THEN RETURN 'F:read_only'; END IF;
    CASE p_action
    WHEN 'ASSIGN' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF c.state NOT IN ('NEW', 'ASSIGNED', 'IN_PROGRESS') THEN RETURN 'S:state'; END IF;
    WHEN 'CLAIM' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF c.state <> 'NEW' THEN RETURN 'S:state'; END IF;
    WHEN 'START' THEN
        IF c.state <> 'ASSIGNED' THEN RETURN CASE WHEN v_assignee THEN 'S:state' ELSE 'F:not_assignee' END; END IF;
        IF NOT v_assignee THEN RETURN 'F:not_assignee'; END IF;
    WHEN 'RESPOND', 'REQUEST_REVIEW' THEN
        IF c.state <> 'IN_PROGRESS' THEN RETURN CASE WHEN v_assignee THEN 'S:state' ELSE 'F:not_assignee' END; END IF;
        IF NOT v_assignee THEN RETURN 'F:not_assignee'; END IF;
        IF p_action = 'REQUEST_REVIEW' AND NOT EXISTS (
               SELECT 1 FROM responses r WHERE r.event_id = c.event_id AND r.app_user_id = p_user
                 AND r.action_date >= coalesce(c.work_started_at, '-infinity')) THEN
            RETURN 'S:no_response';
        END IF;
    WHEN 'PROPOSE_CLOSE' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF c.state NOT IN ('NEW', 'ASSIGNED', 'IN_PROGRESS') THEN RETURN 'S:state'; END IF;
    WHEN 'CLOSE' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF c.state <> 'PENDING_REVIEW' THEN RETURN 'S:state'; END IF;
        v_reason := CASE c.review_kind WHEN 'COMPLETION' THEN 'FIXED' ELSE c.proposed_reason END;
        IF v_reason = 'RISK_ACCEPTED' AND p_role <> 'ADMIN' THEN RETURN 'F:risk_accept_admin_only'; END IF;
        IF p_severity IN ('HIGH', 'CRITICAL') AND fn_case_is_actor(p_user, c.event_id) THEN
            RETURN 'F:needs_other_reviewer';
        END IF;
    WHEN 'CLOSE_NOW' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF c.state NOT IN ('NEW', 'ASSIGNED', 'IN_PROGRESS') THEN RETURN 'S:state'; END IF;
        IF p_severity NOT IN ('LOW', 'MEDIUM') THEN RETURN 'S:high_needs_review'; END IF;
        IF fn_case_dept_responded(c.event_id) THEN RETURN 'S:dept_response_needs_review'; END IF;
    WHEN 'SEND_BACK' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF c.state <> 'PENDING_REVIEW' THEN RETURN 'S:state'; END IF;
    WHEN 'REOPEN' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF c.state <> 'CLOSED' THEN RETURN 'S:state'; END IF;
    ELSE
        RETURN 'S:unknown_action';
    END CASE;
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION fn_case_raise(p_rule text) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF p_rule LIKE 'F:%' THEN
        RAISE EXCEPTION USING ERRCODE = 'insufficient_privilege', MESSAGE = substr(p_rule, 3);
    END IF;
    RAISE EXCEPTION USING ERRCODE = 'object_not_in_prerequisite_state', MESSAGE = substr(p_rule, 3);
END $$;

CREATE OR REPLACE FUNCTION fn_case_bad_input(p_code text) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$ BEGIN RAISE EXCEPTION USING ERRCODE = 'invalid_parameter_value', MESSAGE = p_code; END $$;

CREATE OR REPLACE FUNCTION fn_case_note(p_note text, p_required boolean) RETURNS text
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v text := nullif(btrim(coalesce(p_note, '')), '');
BEGIN
    IF v IS NULL AND p_required THEN PERFORM fn_case_bad_input('note_required'); END IF;
    IF v IS NOT NULL AND char_length(v) > 2000 THEN PERFORM fn_case_bad_input('note_too_long'); END IF;
    RETURN v;
END $$;

-- ---------------------------------------------------------------------
-- 모든 동작이 지나가는 한 곳
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_case_apply(
    p_action text, p_event integer, p_version integer,
    p_assignee bigint DEFAULT NULL, p_reason text DEFAULT NULL, p_note text DEFAULT NULL,
    p_duplicate_of integer DEFAULT NULL, p_text text DEFAULT NULL, p_request_id uuid DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    u        record;
    c        event_cases;
    n        event_cases;
    v_sev    text;
    v_rule   text;
    v_note   text;
    v_resp   integer;
    v_dup    text;
    v_reason text;
    v_ext    jsonb := '{}';
BEGIN
    SELECT s.user_id, s.role, s.department INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'no_data_found', MESSAGE = 'not_found';
    END IF;
    -- 볼 수 없는 이벤트는 없는 것과 같다
    SELECT e.severity INTO v_sev FROM security_events e
    WHERE e.event_id = p_event AND e.asset_id IN (SELECT fn_app_visible_asset_ids())
    FOR NO KEY UPDATE OF e;            -- 이벤트 → 처리 건 순서로 잠근다(상태 동기화가 이벤트 행을 고치므로 공유 잠금이면 교착)
    IF v_sev IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'no_data_found', MESSAGE = 'not_found';
    END IF;
    SELECT * INTO c FROM event_cases WHERE event_id = p_event FOR UPDATE;

    -- 재전송: 같은 요청 번호의 조치가 이미 있으면 그대로 돌려준다(버전 검사 전)
    IF p_action = 'RESPOND' AND p_request_id IS NOT NULL THEN
        SELECT r.response_id INTO v_resp FROM responses r
        WHERE r.event_id = p_event AND r.client_request_id = p_request_id;
        IF v_resp IS NOT NULL THEN
            IF NOT EXISTS (SELECT 1 FROM responses r WHERE r.response_id = v_resp AND r.app_user_id = u.user_id) THEN
                PERFORM fn_case_bad_input('request_id_reused');
            END IF;
            RETURN jsonb_build_object('version', c.version, 'state', c.state, 'response_id', v_resp, 'replayed', true);
        END IF;
    END IF;

    v_rule := fn_case_rule(p_action, c, v_sev, u.user_id, u.role);
    IF v_rule IS NOT NULL THEN PERFORM fn_case_raise(v_rule); END IF;
    IF p_version IS NULL OR p_version <> c.version THEN
        RAISE EXCEPTION USING ERRCODE = 'EV409', MESSAGE = 'version_conflict';
    END IF;

    n := c;
    n.version := c.version + 1;
    n.updated_at := now();
    n.legacy := false;

    CASE p_action
    WHEN 'ASSIGN' THEN
        IF p_assignee IS NULL OR NOT fn_case_eligible(p_assignee, p_event) THEN PERFORM fn_case_bad_input('assignee_ineligible'); END IF;
        IF p_assignee = c.assignee_user_id AND c.state = 'ASSIGNED' THEN PERFORM fn_case_bad_input('already_assigned'); END IF;
        v_note := fn_case_note(p_note, false);
        n.state := 'ASSIGNED'; n.assignee_user_id := p_assignee; n.work_started_at := NULL;
    WHEN 'CLAIM' THEN
        n.state := 'ASSIGNED'; n.assignee_user_id := u.user_id; n.work_started_at := NULL;
    WHEN 'START' THEN
        n.state := 'IN_PROGRESS'; n.work_started_at := now();
    WHEN 'RESPOND' THEN
        IF p_request_id IS NULL THEN PERFORM fn_case_bad_input('request_id_required'); END IF;
        IF nullif(btrim(coalesce(p_text, '')), '') IS NULL THEN PERFORM fn_case_bad_input('action_required'); END IF;
        IF char_length(btrim(p_text)) > 2000 THEN PERFORM fn_case_bad_input('action_too_long'); END IF;
        INSERT INTO responses (event_id, staff_id, app_user_id, action_taken, action_date, status, client_request_id)
        VALUES (p_event, NULL, u.user_id, btrim(p_text), now(), 'COMPLETED', p_request_id)
        RETURNING response_id INTO v_resp;
        v_ext := jsonb_build_object('response_id', v_resp);
    WHEN 'REQUEST_REVIEW' THEN
        v_note := fn_case_note(p_note, false);
        n.state := 'PENDING_REVIEW'; n.review_kind := 'COMPLETION';
    WHEN 'PROPOSE_CLOSE', 'CLOSE_NOW' THEN
        IF p_action = 'PROPOSE_CLOSE' AND p_reason NOT IN ('FALSE_POSITIVE', 'DUPLICATE', 'RISK_ACCEPTED') OR p_reason IS NULL THEN
            PERFORM fn_case_bad_input('reason_invalid');
        END IF;
        IF p_reason NOT IN ('FIXED', 'FALSE_POSITIVE', 'DUPLICATE', 'RISK_ACCEPTED') THEN PERFORM fn_case_bad_input('reason_invalid'); END IF;
        IF p_action = 'CLOSE_NOW' AND p_reason = 'RISK_ACCEPTED' AND u.role <> 'ADMIN' THEN
            PERFORM fn_case_raise('F:risk_accept_admin_only');
        END IF;
        IF p_reason = 'DUPLICATE' THEN
            v_dup := fn_case_duplicate_ok(p_event, p_duplicate_of);
            IF v_dup IS NOT NULL THEN PERFORM fn_case_bad_input(v_dup); END IF;
        ELSIF p_duplicate_of IS NOT NULL THEN
            PERFORM fn_case_bad_input('duplicate_of_unexpected');
        END IF;
        v_note := fn_case_note(p_note, true);
        n.duplicate_of := CASE WHEN p_reason = 'DUPLICATE' THEN p_duplicate_of END;
        IF p_action = 'PROPOSE_CLOSE' THEN
            n.state := 'PENDING_REVIEW'; n.review_kind := 'CLOSE_PROPOSAL'; n.proposed_reason := p_reason; n.proposed_by := u.user_id;
        ELSE
            n.state := 'CLOSED'; n.close_reason := p_reason; n.closed_by := u.user_id; n.closed_at := now();
        END IF;
        v_reason := p_reason;
    WHEN 'CLOSE' THEN
        v_reason := CASE c.review_kind WHEN 'COMPLETION' THEN 'FIXED' ELSE c.proposed_reason END;
        IF v_reason = 'DUPLICATE' THEN                      -- 제안 뒤 원본 쪽이 바뀌었을 수 있다
            v_dup := fn_case_duplicate_ok(p_event, c.duplicate_of);
            IF v_dup IS NOT NULL THEN PERFORM fn_case_bad_input(v_dup); END IF;
        END IF;
        v_note := fn_case_note(p_note, false);
        n.state := 'CLOSED'; n.close_reason := v_reason; n.closed_by := u.user_id; n.closed_at := now();
        n.review_kind := NULL; n.proposed_reason := NULL; n.proposed_by := NULL;
    WHEN 'SEND_BACK' THEN
        v_note := fn_case_note(p_note, true);
        n.review_kind := NULL; n.proposed_reason := NULL; n.proposed_by := NULL; n.duplicate_of := NULL;
        IF c.assignee_user_id IS NOT NULL AND fn_case_eligible(c.assignee_user_id, p_event) THEN
            n.state := 'IN_PROGRESS'; n.work_started_at := now();
        ELSE
            n.state := 'NEW'; n.assignee_user_id := NULL; n.work_started_at := NULL;
        END IF;
    WHEN 'REOPEN' THEN
        v_note := fn_case_note(p_note, true);
        IF p_assignee IS NOT NULL AND NOT fn_case_eligible(p_assignee, p_event) THEN PERFORM fn_case_bad_input('assignee_ineligible'); END IF;
        n.close_reason := NULL; n.closed_by := NULL; n.closed_at := NULL; n.duplicate_of := NULL; n.work_started_at := NULL;
        n.assignee_user_id := p_assignee;
        n.state := CASE WHEN p_assignee IS NULL THEN 'NEW' ELSE 'ASSIGNED' END;
    END CASE;

    UPDATE event_cases SET state = n.state, assignee_user_id = n.assignee_user_id, review_kind = n.review_kind,
           proposed_reason = n.proposed_reason, proposed_by = n.proposed_by, close_reason = n.close_reason,
           duplicate_of = n.duplicate_of, closed_by = n.closed_by, closed_at = n.closed_at,
           work_started_at = n.work_started_at, legacy = n.legacy, version = n.version, updated_at = n.updated_at
    WHERE event_id = p_event;

    INSERT INTO event_case_history (event_id, actor_user_id, actor_role, action, from_state, to_state,
                                    from_assignee, to_assignee, reason_code, note, duplicate_of, response_id, severity)
    VALUES (p_event, u.user_id, u.role, p_action, c.state, n.state, c.assignee_user_id, n.assignee_user_id,
            v_reason, v_note, CASE WHEN v_reason = 'DUPLICATE' THEN n.duplicate_of END, v_resp, v_sev);

    RETURN jsonb_build_object('version', n.version, 'state', n.state) || v_ext;
END $$;
REVOKE EXECUTE ON FUNCTION fn_case_apply(text, integer, integer, bigint, text, text, integer, text, uuid) FROM PUBLIC;

-- ---------------------------------------------------------------------
-- svc_api 가 부르는 동작 (각 동작 = 함수 하나)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_case_assign(p_event integer, p_assignee bigint, p_version integer, p_note text DEFAULT NULL)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_case_apply('ASSIGN', p_event, p_version, p_assignee => p_assignee, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_case_claim(p_event integer, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_case_apply('CLAIM', p_event, p_version) $$;
CREATE OR REPLACE FUNCTION fn_case_start(p_event integer, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_case_apply('START', p_event, p_version) $$;
CREATE OR REPLACE FUNCTION fn_case_respond(p_event integer, p_action text, p_request_id uuid, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_case_apply('RESPOND', p_event, p_version, p_text => p_action, p_request_id => p_request_id) $$;
CREATE OR REPLACE FUNCTION fn_case_request_review(p_event integer, p_version integer, p_note text DEFAULT NULL)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_case_apply('REQUEST_REVIEW', p_event, p_version, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_case_propose_close(p_event integer, p_reason text, p_note text, p_duplicate_of integer,
                                                 p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_case_apply('PROPOSE_CLOSE', p_event, p_version, p_reason => p_reason, p_note => p_note,
                           p_duplicate_of => p_duplicate_of) $$;
CREATE OR REPLACE FUNCTION fn_case_close(p_event integer, p_version integer, p_note text DEFAULT NULL)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_case_apply('CLOSE', p_event, p_version, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_case_close_now(p_event integer, p_reason text, p_note text, p_duplicate_of integer,
                                             p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_case_apply('CLOSE_NOW', p_event, p_version, p_reason => p_reason, p_note => p_note,
                           p_duplicate_of => p_duplicate_of) $$;
CREATE OR REPLACE FUNCTION fn_case_send_back(p_event integer, p_note text, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_case_apply('SEND_BACK', p_event, p_version, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_case_reopen(p_event integer, p_note text, p_assignee bigint, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_case_apply('REOPEN', p_event, p_version, p_assignee => p_assignee, p_note => p_note) $$;

-- 지금 이 사용자가 할 수 있는 동작(입력값과 무관한 규칙만). 볼 수 없거나 세션이 없으면 빈 배열
CREATE OR REPLACE FUNCTION fn_case_actions(p_event integer) RETURNS text[]
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE u record; c event_cases; v_sev text; a text; out text[] := '{}';
BEGIN
    SELECT s.user_id, s.role INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN RETURN out; END IF;
    SELECT e.severity INTO v_sev FROM security_events e
    WHERE e.event_id = p_event AND e.asset_id IN (SELECT fn_app_visible_asset_ids());
    IF v_sev IS NULL THEN RETURN out; END IF;
    SELECT * INTO c FROM event_cases WHERE event_id = p_event;
    FOREACH a IN ARRAY ARRAY['ASSIGN', 'CLAIM', 'START', 'RESPOND', 'REQUEST_REVIEW', 'PROPOSE_CLOSE', 'CLOSE',
                             'CLOSE_NOW', 'SEND_BACK', 'REOPEN'] LOOP
        IF fn_case_rule(a, c, v_sev, u.user_id, u.role) IS NULL THEN out := out || a; END IF;
    END LOOP;
    RETURN out;
END $$;

-- 표시 이름만. ADMIN·ANALYST·MANAGER 는 요청한 사람 전부, 부서 담당자는 자기 자신과 자기 부서 건에 나오는 사람만
CREATE OR REPLACE FUNCTION fn_case_user_names(p_ids bigint[])
RETURNS TABLE (user_id bigint, display_name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
    WITH me AS (SELECT s.user_id, s.role FROM fn_app_session_user() s),
         vis AS (SELECT e.event_id FROM security_events e WHERE e.asset_id IN (SELECT fn_app_visible_asset_ids()))
    SELECT u.user_id, u.display_name
    FROM app_users u, me
    WHERE u.user_id = ANY (p_ids)
      AND (me.role IN ('ADMIN', 'ANALYST', 'MANAGER')
           OR u.user_id = me.user_id
           OR EXISTS (SELECT 1 FROM event_cases c JOIN vis USING (event_id)
                      WHERE u.user_id IN (c.assignee_user_id, c.proposed_by, c.closed_by))
           OR EXISTS (SELECT 1 FROM event_case_history h JOIN vis USING (event_id)
                      WHERE u.user_id IN (h.actor_user_id, h.from_assignee, h.to_assignee))
           OR EXISTS (SELECT 1 FROM responses r JOIN vis USING (event_id) WHERE r.app_user_id = u.user_id))
$$;

-- 배정할 수 있는 사람(ADMIN·ANALYST 만 부를 수 있음): 활성 ADMIN·ANALYST + 그 자산 부서의 활성 DEPT_USER
CREATE OR REPLACE FUNCTION fn_case_assignable_users(p_event integer)
RETURNS TABLE (user_id bigint, display_name text, role text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_role text := fn_app_role();
BEGIN
    IF v_role IS NULL OR NOT EXISTS (SELECT 1 FROM security_events e WHERE e.event_id = p_event
                                     AND e.asset_id IN (SELECT fn_app_visible_asset_ids())) THEN
        RAISE EXCEPTION USING ERRCODE = 'no_data_found', MESSAGE = 'not_found';
    END IF;
    IF v_role NOT IN ('ADMIN', 'ANALYST') THEN
        RAISE EXCEPTION USING ERRCODE = 'insufficient_privilege', MESSAGE = 'reviewer_only';
    END IF;
    RETURN QUERY
    SELECT u.user_id, u.display_name, u.role FROM app_users u
    WHERE fn_case_eligible(u.user_id, p_event) ORDER BY u.role, u.display_name, u.user_id;
END $$;

-- ---------------------------------------------------------------------
-- 사람·자산이 바뀌어 담당자가 더는 맡을 수 없으면 배정됨·조치 중 건을 신규로
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_case_release_ineligible(p_events integer[], p_reason text)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE r record; n integer := 0;
BEGIN
    -- fn_case_apply 와 같은 순서(이벤트 → 처리 건)로 잠근다
    PERFORM 1 FROM security_events WHERE event_id = ANY (p_events) ORDER BY event_id FOR NO KEY UPDATE;
    PERFORM 1 FROM event_cases WHERE event_id = ANY (p_events) ORDER BY event_id FOR UPDATE;
    FOR r IN SELECT c.event_id, c.state, c.assignee_user_id, e.severity
             FROM event_cases c JOIN security_events e USING (event_id)
             WHERE c.event_id = ANY (p_events) AND c.state IN ('ASSIGNED', 'IN_PROGRESS')
               AND c.assignee_user_id IS NOT NULL AND NOT fn_case_eligible(c.assignee_user_id, c.event_id)
             ORDER BY c.event_id
             FOR UPDATE OF c
    LOOP
        UPDATE event_cases SET state = 'NEW', assignee_user_id = NULL, work_started_at = NULL,
               version = version + 1, updated_at = now()
        WHERE event_id = r.event_id;
        INSERT INTO event_case_history (event_id, actor_user_id, actor_role, action, from_state, to_state,
                                        from_assignee, to_assignee, reason_code, severity)
        VALUES (r.event_id, NULL, NULL, 'AUTO_UNASSIGN', r.state, 'NEW', r.assignee_user_id, NULL, p_reason, r.severity);
        n := n + 1;
    END LOOP;
    RETURN n;
END $$;
REVOKE EXECUTE ON FUNCTION fn_case_release_ineligible(integer[], text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION fn_case_on_user_change()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF NEW.is_active IS DISTINCT FROM OLD.is_active OR NEW.role IS DISTINCT FROM OLD.role
       OR NEW.department IS DISTINCT FROM OLD.department THEN
        PERFORM fn_case_release_ineligible(
            ARRAY(SELECT event_id FROM event_cases WHERE assignee_user_id = NEW.user_id),
            CASE WHEN NOT NEW.is_active THEN 'assignee_deactivated'
                 WHEN NEW.role IS DISTINCT FROM OLD.role THEN 'assignee_role_changed'
                 ELSE 'assignee_department_changed' END);
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_case_on_user_change() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_case_on_user_change ON app_users;
CREATE TRIGGER trg_case_on_user_change AFTER UPDATE OF is_active, role, department ON app_users
    FOR EACH ROW EXECUTE FUNCTION fn_case_on_user_change();

CREATE OR REPLACE FUNCTION fn_case_on_asset_change()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF NEW.department IS DISTINCT FROM OLD.department THEN
        PERFORM fn_case_release_ineligible(
            ARRAY(SELECT c.event_id FROM event_cases c JOIN security_events e USING (event_id)
                  WHERE e.asset_id = NEW.asset_id AND c.assignee_user_id IS NOT NULL),
            'asset_department_changed');
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_case_on_asset_change() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_case_on_asset_change ON assets;
CREATE TRIGGER trg_case_on_asset_change AFTER UPDATE OF department ON assets
    FOR EACH ROW EXECUTE FUNCTION fn_case_on_asset_change();

CREATE OR REPLACE FUNCTION fn_case_on_event_asset_change()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF NEW.asset_id IS DISTINCT FROM OLD.asset_id THEN
        PERFORM fn_case_release_ineligible(ARRAY[NEW.event_id], 'event_asset_changed');
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_case_on_event_asset_change() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_case_on_event_asset_change ON security_events;
CREATE TRIGGER trg_case_on_event_asset_change AFTER UPDATE OF asset_id ON security_events
    FOR EACH ROW EXECUTE FUNCTION fn_case_on_event_asset_change();

-- ---------------------------------------------------------------------
-- 권한 · RLS
-- ---------------------------------------------------------------------
REVOKE EXECUTE ON FUNCTION fn_case_eligible(bigint, integer), fn_case_is_actor(bigint, integer),
    fn_case_dept_responded(integer), fn_case_duplicate_ok(integer, integer),
    fn_case_rule(text, event_cases, text, bigint, text), fn_case_raise(text), fn_case_bad_input(text),
    fn_case_note(text, boolean) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION fn_case_assign(integer, bigint, integer, text), fn_case_claim(integer, integer),
    fn_case_start(integer, integer), fn_case_respond(integer, text, uuid, integer),
    fn_case_request_review(integer, integer, text), fn_case_propose_close(integer, text, text, integer, integer),
    fn_case_close(integer, integer, text), fn_case_close_now(integer, text, text, integer, integer),
    fn_case_send_back(integer, text, integer), fn_case_reopen(integer, text, bigint, integer),
    fn_case_actions(integer), fn_case_user_names(bigint[]), fn_case_assignable_users(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_case_assign(integer, bigint, integer, text), fn_case_claim(integer, integer),
    fn_case_start(integer, integer), fn_case_respond(integer, text, uuid, integer),
    fn_case_request_review(integer, integer, text), fn_case_propose_close(integer, text, text, integer, integer),
    fn_case_close(integer, integer, text), fn_case_close_now(integer, text, text, integer, integer),
    fn_case_send_back(integer, text, integer), fn_case_reopen(integer, text, bigint, integer),
    fn_case_actions(integer), fn_case_user_names(bigint[]), fn_case_assignable_users(integer) TO svc_api;

ALTER TABLE event_cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE event_case_history ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_event_cases_svc_api ON event_cases;
CREATE POLICY p_event_cases_svc_api ON event_cases FOR SELECT TO svc_api
    USING (event_id IN (SELECT e.event_id FROM security_events e));          -- svc_api 의 security_events RLS 를 그대로 따름
DROP POLICY IF EXISTS p_event_cases_rbac ON event_cases;
CREATE POLICY p_event_cases_rbac ON event_cases FOR SELECT TO security_admin, security_analyst, security_manager
    USING (true);
DROP POLICY IF EXISTS p_case_history_svc_api ON event_case_history;
CREATE POLICY p_case_history_svc_api ON event_case_history FOR SELECT TO svc_api
    USING (event_id IN (SELECT e.event_id FROM security_events e));
DROP POLICY IF EXISTS p_case_history_rbac ON event_case_history;
CREATE POLICY p_case_history_rbac ON event_case_history FOR SELECT TO security_admin, security_analyst, security_manager
    USING (true);

GRANT SELECT ON event_cases TO svc_api, security_admin, security_analyst, security_manager;
GRANT SELECT (history_id, event_id, occurred_at, actor_user_id, action, from_state, to_state, from_assignee,
              to_assignee, reason_code, note, duplicate_of, response_id, severity) ON event_case_history TO svc_api;
GRANT SELECT ON event_case_history TO security_admin, security_analyst, security_manager;

COMMIT;

-- @migrate:verify
\echo '################ 두 상태 값 (기대: mismatch 0, missing 0) ################'
SELECT count(*) FILTER (WHERE fn_case_event_status(c.state) <> e.status) AS mismatch,
       (SELECT count(*) FROM security_events e2 WHERE NOT EXISTS (SELECT 1 FROM event_cases c2 WHERE c2.event_id = e2.event_id)) AS missing
FROM security_events e JOIN event_cases c USING (event_id);
\echo '################ 처리 상태 분포 (legacy = 흐름 밖에서 정해진 것) ################'
SELECT state, legacy, count(*) FROM event_cases GROUP BY 1, 2 ORDER BY 1, 2;
\echo '################ EXECUTE (기대: svc_api t, svc_auth f, svc_dashboard f, svc_event_ingest f) ################'
SELECT r AS role, has_function_privilege(r, 'fn_case_close(integer, integer, text)', 'EXECUTE') AS can_close,
       has_function_privilege(r, 'fn_case_apply(text, integer, integer, bigint, text, text, integer, text, uuid)', 'EXECUTE') AS can_apply
FROM unnest(ARRAY['svc_api', 'svc_auth', 'svc_dashboard', 'svc_event_ingest']) r;
\echo '################ svc_api 직접 쓰기 (기대: 전부 f) ################'
SELECT has_table_privilege('svc_api', 'event_cases', 'UPDATE') AS cases_update,
       has_table_privilege('svc_api', 'event_case_history', 'INSERT') AS history_insert,
       has_table_privilege('svc_api', 'responses', 'INSERT') AS responses_insert,
       has_column_privilege('svc_api', 'security_events', 'status', 'UPDATE') AS status_update,
       has_column_privilege('svc_api', 'event_case_history', 'actor_role', 'SELECT') AS sees_actor_role;
