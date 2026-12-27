-- =====================================================================
-- V055__vuln_case_flow_deadlines.sql — 2-4 취약점 처리 흐름 + 처리 기한(취약점·이벤트) + 기한 잡
--
-- 1) 규칙 공통화: 2-3 의 fn_case_rule 본문을 순수 함수 fn_flow_rule 로 옮기고 fn_case_rule 은 그것을 부르는 얇은 함수로 바꾼다
--    (서명·반환 코드·검사 순서는 그대로 — tests/test_event_cases_db.py 의 4역할 × 10동작 × 5상태 표로 확인).
--    취약점 흐름(fn_vcase_rule)도 같은 fn_flow_rule 을 부른다. fn_case_apply(이벤트 동작 본체)는 바꾸지 않는다.
--    fn_case_raise / fn_case_bad_input / fn_case_note 는 그대로 함께 쓴다.
-- 2) vuln_cases: 자산 × 취약점마다 한 건. 상태 5단계·담당자·버전·이력은 이벤트와 같다. 종료 사유는 FIXED·FALSE_POSITIVE·RISK_ACCEPTED.
--    asset_vulnerabilities.status 는 DB 가 맞춘다: 종료(FIXED)=PATCHED, 종료(RISK_ACCEPTED)=ACCEPTED_RISK,
--    종료(FALSE_POSITIVE)=FALSE_POSITIVE(새 값), 그 밖=OPEN. 위험 점수·대시보드는 지금처럼 OPEN 만 센다.
--    - 상태를 처리 상태와 다르게 바꾸면 거부. 새 점검 회차(scan_run_id 변경)로 들어온 갱신은 상태를 무시하고 재발견 규칙을 따른다.
--    - 재발견(새 회차에서 또 발견): 조치 완료 → 다시 열기(새 회차·새 기한) / 오탐 → 유지하고 이력만, 관측값이 달라졌으면 다시 열기 /
--      위험 수용 → 유지하고 이력만 / 처리 중 → 그대로(기한 그대로). 마지막 발견 시각만 갱신.
--    - 최초 발견(first_seen_on)·이번 회차 시작(cycle_opened_at)·마지막 발견(last_seen_at)을 따로 둔다. detected_date 는 예전처럼
--      "마지막으로 발견된 날"이라 기한 계산에 쓰지 않는다.
-- 3) 처리 기한: deadline_policy(기간)·deadline_settings(EPSS 기준 등) 두 표에만 값을 둔다(바꾸면 감사 로그). API 로 바꾸는 기능 없음.
--    - 취약점: 날짜 단위(KST 그날 끝까지). 기간 = 등급(vulnerabilities.severity), EPSS 백분위 ≥ 0.95 면 한 등급 위(CRITICAL 은 그대로).
--    - 이벤트: 시각 단위. [SIM] 이벤트·V055 이전 이벤트(단, V054 뒤에 들어온 실제 이벤트는 그 시각부터)·흐름 밖(legacy)으로 들어온 이벤트는 기한 없음.
--    - 시작 = 이번 회차가 열린 시각. 다시 열면 새로. 배정·재배정·돌려보내기로는 그대로. 확인 대기 중에도 흐른다.
--    - 등급·EPSS 가 바뀌어 더 짧은 기간이 되면 min(지금 기한, 바뀐 날 + 짧은 기간) — 늘어나지는 않는다. 실제로 줄었을 때만 이력.
--    - 종료하면 기한 안에 끝냈는지(on_time)를 이력에 남긴다.
-- 4) 위험 수용(취약점): 종료(확인) 또는 바로 종료 때 ADMIN 이 날짜(내일 ~ 90일)를 정한다. 그날이 지나면 잡이 다시 연다 —
--    새 회차는 만료 시각(다음 날 00:00 KST)부터 센다(잡이 늦게 돌아도 같은 결과). V055 이전 위험 수용은 적용일 + 90일(사용자 결정 2026-12-28).
-- 5) 잡 role svc_deadline: fn_deadline_refresh(위험 수용 만료 + 기한 재확인), fn_deadline_digest_claim/mark(하루 1건 요약 — alert_log 로 중복 방지)만 EXECUTE.
-- 6) 사람이 바뀔 때(비활성화·역할·부서, 자산 부서) 취약점 건도 신규로 되돌리고 이력(AUTO_UNASSIGN).
-- =====================================================================
BEGIN;

-- ---------------------------------------------------------------------
-- 0. 기한 기준 (한 곳)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS deadline_policy (
    kind      text     NOT NULL,                 -- VULN / EVENT
    severity  text     NOT NULL,
    period    interval NOT NULL,
    CONSTRAINT deadline_policy_pk PRIMARY KEY (kind, severity),
    CONSTRAINT deadline_policy_kind_check CHECK (kind IN ('VULN', 'EVENT')),
    CONSTRAINT deadline_policy_sev_check CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    CONSTRAINT deadline_policy_positive CHECK (period > interval '0'),
    -- 취약점은 날짜 단위 — 정수 일만
    CONSTRAINT deadline_policy_vuln_days CHECK (kind <> 'VULN' OR (period = make_interval(days => extract(day FROM period)::int)))
);
COMMENT ON TABLE deadline_policy IS 'V055 처리 기한 기간(취약점: 일, 이벤트: 시간). 값은 여기에만. 바꾸면 감사 로그';
INSERT INTO deadline_policy (kind, severity, period) VALUES
    ('VULN', 'CRITICAL', interval '7 days'), ('VULN', 'HIGH', interval '30 days'),
    ('VULN', 'MEDIUM', interval '90 days'), ('VULN', 'LOW', interval '180 days'),
    ('EVENT', 'CRITICAL', interval '1 day'), ('EVENT', 'HIGH', interval '3 days'),
    ('EVENT', 'MEDIUM', interval '7 days'), ('EVENT', 'LOW', interval '14 days')
ON CONFLICT (kind, severity) DO NOTHING;

CREATE TABLE IF NOT EXISTS deadline_settings (
    name   text    PRIMARY KEY,
    value  numeric NOT NULL,
    CONSTRAINT deadline_settings_name_check CHECK (name IN ('vuln_epss_bump_percentile', 'risk_accept_max_days', 'due_soon_hours'))
);
COMMENT ON TABLE deadline_settings IS 'V055 기한 계산 기준값(EPSS 경계·위험 수용 최대 일수·임박 시간). 바꾸면 감사 로그';
INSERT INTO deadline_settings (name, value) VALUES
    ('vuln_epss_bump_percentile', 0.95), ('risk_accept_max_days', 90), ('due_soon_hours', 24)
ON CONFLICT (name) DO NOTHING;

GRANT SELECT ON deadline_policy, deadline_settings TO security_admin, security_analyst, security_manager;

CREATE OR REPLACE FUNCTION fn_deadline_setting(p_name text) RETURNS numeric
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT value FROM deadline_settings WHERE name = p_name $$;

CREATE OR REPLACE FUNCTION fn_deadline_period(p_kind text, p_severity text) RETURNS interval
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT period FROM deadline_policy WHERE kind = p_kind AND severity = p_severity $$;

-- KST 날짜 / 취약점 기한 날짜의 끝(다음 날 00:00 KST)
CREATE OR REPLACE FUNCTION fn_kst_date(p_at timestamptz) RETURNS date
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog
AS $$ SELECT (p_at AT TIME ZONE 'Asia/Seoul')::date $$;
CREATE OR REPLACE FUNCTION fn_vuln_due_end(p_due date) RETURNS timestamptz
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog
AS $$ SELECT ((p_due + 1)::timestamp AT TIME ZONE 'Asia/Seoul') $$;

-- 취약점 기간 등급: 우리 등급, EPSS 백분위 ≥ 기준이면 한 등급 위(CRITICAL 은 그대로). EPSS 가 없으면 등급만.
CREATE OR REPLACE FUNCTION fn_vuln_tier(p_severity text, p_epss numeric) RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT CASE WHEN p_epss IS NOT NULL AND p_epss >= fn_deadline_setting('vuln_epss_bump_percentile')
                THEN CASE p_severity WHEN 'LOW' THEN 'MEDIUM' WHEN 'MEDIUM' THEN 'HIGH' ELSE 'CRITICAL' END
                ELSE p_severity END
$$;

-- 취약점 하나의 (등급, EPSS) — EPSS 는 CVE 가 있고 NVD 상세에 값이 있을 때만
CREATE OR REPLACE FUNCTION fn_vuln_risk(p_vuln integer, OUT severity text, OUT epss numeric)
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT v.severity::text, n.epss_percentile
    FROM vulnerabilities v LEFT JOIN nvd_cve_details n ON n.cve_id = v.cve_id
    WHERE v.vuln_id = p_vuln
$$;

-- ---------------------------------------------------------------------
-- 1. 규칙 공통화 — fn_flow_rule (순수 판단). 2-3 의 fn_case_rule 본문과 같은 순서·같은 코드
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_flow_rule(p_action text, p_state text, p_assignee bigint, p_review_kind text,
                                        p_proposed_reason text, p_severity text, p_user bigint, p_role text,
                                        p_is_actor boolean, p_dept_responded boolean, p_has_new_response boolean)
RETURNS text
LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_reviewer boolean := p_role IN ('ADMIN', 'ANALYST');
    v_assignee boolean := p_assignee IS NOT NULL AND p_assignee = p_user;
    v_reason   text;
BEGIN
    IF p_role = 'MANAGER' THEN RETURN 'F:read_only'; END IF;
    CASE p_action
    WHEN 'ASSIGN' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF p_state NOT IN ('NEW', 'ASSIGNED', 'IN_PROGRESS') THEN RETURN 'S:state'; END IF;
    WHEN 'CLAIM' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF p_state <> 'NEW' THEN RETURN 'S:state'; END IF;
    WHEN 'START' THEN
        IF p_state <> 'ASSIGNED' THEN RETURN CASE WHEN v_assignee THEN 'S:state' ELSE 'F:not_assignee' END; END IF;
        IF NOT v_assignee THEN RETURN 'F:not_assignee'; END IF;
    WHEN 'RESPOND', 'REQUEST_REVIEW' THEN
        IF p_state <> 'IN_PROGRESS' THEN RETURN CASE WHEN v_assignee THEN 'S:state' ELSE 'F:not_assignee' END; END IF;
        IF NOT v_assignee THEN RETURN 'F:not_assignee'; END IF;
        IF p_action = 'REQUEST_REVIEW' AND NOT p_has_new_response THEN
            RETURN 'S:no_response';
        END IF;
    WHEN 'PROPOSE_CLOSE' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF p_state NOT IN ('NEW', 'ASSIGNED', 'IN_PROGRESS') THEN RETURN 'S:state'; END IF;
    WHEN 'CLOSE' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF p_state <> 'PENDING_REVIEW' THEN RETURN 'S:state'; END IF;
        v_reason := CASE p_review_kind WHEN 'COMPLETION' THEN 'FIXED' ELSE p_proposed_reason END;
        IF v_reason = 'RISK_ACCEPTED' AND p_role <> 'ADMIN' THEN RETURN 'F:risk_accept_admin_only'; END IF;
        IF p_severity IN ('HIGH', 'CRITICAL') AND p_is_actor THEN
            RETURN 'F:needs_other_reviewer';
        END IF;
    WHEN 'CLOSE_NOW' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF p_state NOT IN ('NEW', 'ASSIGNED', 'IN_PROGRESS') THEN RETURN 'S:state'; END IF;
        IF p_severity NOT IN ('LOW', 'MEDIUM') THEN RETURN 'S:high_needs_review'; END IF;
        IF p_dept_responded THEN RETURN 'S:dept_response_needs_review'; END IF;
    WHEN 'SEND_BACK' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF p_state <> 'PENDING_REVIEW' THEN RETURN 'S:state'; END IF;
    WHEN 'REOPEN' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF p_state <> 'CLOSED' THEN RETURN 'S:state'; END IF;
    ELSE
        RETURN 'S:unknown_action';
    END CASE;
    RETURN NULL;
END $$;

-- 이벤트: 서명 그대로. 이 건에 필요한 사실만(그 동작일 때만) 구해서 넘긴다 — 2-3 과 같은 판단
CREATE OR REPLACE FUNCTION fn_case_rule(p_action text, c event_cases, p_severity text, p_user bigint, p_role text)
RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RETURN fn_flow_rule(p_action, c.state, c.assignee_user_id, c.review_kind, c.proposed_reason, p_severity, p_user, p_role,
        CASE WHEN p_action = 'CLOSE' AND p_severity IN ('HIGH', 'CRITICAL') THEN fn_case_is_actor(p_user, c.event_id) ELSE false END,
        CASE WHEN p_action = 'CLOSE_NOW' THEN fn_case_dept_responded(c.event_id) ELSE false END,
        CASE WHEN p_action = 'REQUEST_REVIEW' THEN EXISTS (
                 SELECT 1 FROM responses r WHERE r.event_id = c.event_id AND r.app_user_id = p_user
                   AND r.action_date >= coalesce(c.work_started_at, '-infinity'))
             ELSE true END);
END $$;

-- ---------------------------------------------------------------------
-- 2. asset_vulnerabilities.status 에 오탐 값
-- ---------------------------------------------------------------------
ALTER TABLE asset_vulnerabilities DROP CONSTRAINT IF EXISTS asset_vulnerabilities_status_check;
ALTER TABLE asset_vulnerabilities ADD CONSTRAINT asset_vulnerabilities_status_check
    CHECK (status IN ('OPEN', 'PATCHED', 'ACCEPTED_RISK', 'FALSE_POSITIVE'));
COMMENT ON COLUMN asset_vulnerabilities.status IS
    'V055 처리 상태(vuln_cases)를 따른다: 종료(조치 완료)=PATCHED, 종료(위험 수용)=ACCEPTED_RISK, 종료(오탐)=FALSE_POSITIVE, 그 밖=OPEN';
COMMENT ON COLUMN asset_vulnerabilities.detected_date IS
    '마지막으로 발견된 날(점검마다 갱신). 최초 발견·기한 시작은 vuln_cases.first_seen_on·cycle_opened_at';

CREATE OR REPLACE FUNCTION fn_vcase_av_status(p_state text, p_reason text) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog
AS $$ SELECT CASE WHEN p_state <> 'CLOSED' THEN 'OPEN'
                  WHEN p_reason = 'FIXED' THEN 'PATCHED'
                  WHEN p_reason = 'RISK_ACCEPTED' THEN 'ACCEPTED_RISK'
                  ELSE 'FALSE_POSITIVE' END $$;

-- ---------------------------------------------------------------------
-- 3. vuln_cases / 이력 / 조치
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS vuln_cases (
    asset_id          integer     NOT NULL,
    vuln_id           integer     NOT NULL,
    state             text        NOT NULL,
    assignee_user_id  bigint,
    review_kind       text,
    proposed_reason   text,
    proposed_by       bigint,
    close_reason      text,
    closed_by         bigint,
    closed_at         timestamptz,
    accepted_until    date,                        -- 위험 수용 마지막 날(KST). 다음 날 00:00 에 만료
    closed_observed_detail text,                   -- 종료할 때의 관측값(오탐 재발견 비교용)
    work_started_at   timestamptz,
    legacy            boolean     NOT NULL DEFAULT false,
    version           integer     NOT NULL DEFAULT 1,
    updated_at        timestamptz NOT NULL DEFAULT now(),
    first_seen_on     date        NOT NULL,        -- 최초 발견(V055 이전 건은 그때의 detected_date)
    cycle_opened_at   timestamptz,                 -- 이번 회차 시작 = 기한 시작
    due_date          date,                        -- 기한(KST 그날 끝까지)
    due_period_days   integer,
    due_tier          text,                        -- 기간을 정한 등급(EPSS 로 올라간 등급 포함)
    due_epss_bump     boolean,
    last_seen_at      timestamptz,                 -- 마지막 점검에서 발견된 시각
    last_scan_run_id  integer,
    CONSTRAINT vuln_cases_pk PRIMARY KEY (asset_id, vuln_id),
    CONSTRAINT fk_vuln_cases_av FOREIGN KEY (asset_id, vuln_id) REFERENCES asset_vulnerabilities(asset_id, vuln_id)
        ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT fk_vuln_cases_assignee FOREIGN KEY (assignee_user_id) REFERENCES app_users(user_id) ON DELETE RESTRICT,
    CONSTRAINT fk_vuln_cases_proposed_by FOREIGN KEY (proposed_by) REFERENCES app_users(user_id) ON DELETE RESTRICT,
    CONSTRAINT fk_vuln_cases_closed_by FOREIGN KEY (closed_by) REFERENCES app_users(user_id) ON DELETE RESTRICT,
    CONSTRAINT vuln_cases_state_check CHECK (state IN ('NEW', 'ASSIGNED', 'IN_PROGRESS', 'PENDING_REVIEW', 'CLOSED')),
    CONSTRAINT vuln_cases_reason_check CHECK (close_reason IN ('FIXED', 'FALSE_POSITIVE', 'RISK_ACCEPTED')),
    CONSTRAINT vuln_cases_proposed_reason_check CHECK (proposed_reason IN ('FALSE_POSITIVE', 'RISK_ACCEPTED')),
    CONSTRAINT vuln_cases_review_kind_check CHECK (review_kind IN ('COMPLETION', 'CLOSE_PROPOSAL')),
    CONSTRAINT vuln_cases_version_pos CHECK (version >= 1),
    CONSTRAINT vuln_cases_new_no_assignee CHECK (state <> 'NEW' OR assignee_user_id IS NULL),
    CONSTRAINT vuln_cases_assigned_has_assignee CHECK (state NOT IN ('ASSIGNED', 'IN_PROGRESS') OR assignee_user_id IS NOT NULL),
    CONSTRAINT vuln_cases_review_shape CHECK (
        (state = 'PENDING_REVIEW' AND review_kind IS NOT NULL
             AND (review_kind = 'COMPLETION') = (proposed_reason IS NULL)
             AND (review_kind = 'COMPLETION' OR proposed_by IS NOT NULL))
        OR (state <> 'PENDING_REVIEW' AND review_kind IS NULL AND proposed_reason IS NULL AND proposed_by IS NULL)),
    CONSTRAINT vuln_cases_closed_shape CHECK (
        (state = 'CLOSED' AND close_reason IS NOT NULL AND ((closed_by IS NOT NULL AND closed_at IS NOT NULL) OR legacy))
        OR (state <> 'CLOSED' AND close_reason IS NULL AND closed_by IS NULL AND closed_at IS NULL)),
    CONSTRAINT vuln_cases_accept_shape CHECK ((accepted_until IS NOT NULL) = (state = 'CLOSED' AND close_reason = 'RISK_ACCEPTED')),
    CONSTRAINT vuln_cases_open_has_due CHECK (state = 'CLOSED' OR (due_date IS NOT NULL AND cycle_opened_at IS NOT NULL)),
    CONSTRAINT vuln_cases_legacy_shape CHECK (NOT legacy OR (state = 'CLOSED' AND assignee_user_id IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_vuln_cases_state ON vuln_cases (state);
CREATE INDEX IF NOT EXISTS idx_vuln_cases_assignee ON vuln_cases (assignee_user_id) WHERE assignee_user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_vuln_cases_vuln ON vuln_cases (vuln_id);
CREATE INDEX IF NOT EXISTS idx_vuln_cases_due ON vuln_cases (due_date) WHERE state <> 'CLOSED';
COMMENT ON TABLE vuln_cases IS 'V055 취약점 처리 상태(자산 × 취약점 한 건). 바꾸는 것은 fn_vcase_* 함수·재발견·만료뿐. asset_vulnerabilities.status 는 이 표를 따른다';

CREATE TABLE IF NOT EXISTS vuln_case_history (
    history_id     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    asset_id       integer     NOT NULL,
    vuln_id        integer     NOT NULL,
    occurred_at    timestamptz NOT NULL DEFAULT now(),
    actor_user_id  bigint,                         -- NULL = 시스템(재발견·만료·자동 해제·기한 변경)
    actor_role     text,
    action         text        NOT NULL,
    from_state     text,
    to_state       text        NOT NULL,
    from_assignee  bigint,
    to_assignee    bigint,
    reason_code    text,
    note           text,
    response_id    bigint,
    severity       text        NOT NULL,
    due_date       date,                           -- 그 순간(동작 뒤)의 기한
    on_time        boolean,                        -- 종료일 때: 기한 안에 끝냈는가
    accepted_until date,
    CONSTRAINT fk_vcase_history_av FOREIGN KEY (asset_id, vuln_id) REFERENCES asset_vulnerabilities(asset_id, vuln_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_vcase_history_actor FOREIGN KEY (actor_user_id) REFERENCES app_users(user_id) ON DELETE RESTRICT,
    CONSTRAINT vcase_history_action_check CHECK (action IN ('ASSIGN', 'CLAIM', 'START', 'RESPOND', 'REQUEST_REVIEW',
        'PROPOSE_CLOSE', 'CLOSE', 'CLOSE_NOW', 'SEND_BACK', 'REOPEN', 'AUTO_UNASSIGN', 'AUTO_REOPEN', 'REDETECTED',
        'DEADLINE_SHORTENED', 'LEGACY_EXPIRY_SET')),
    CONSTRAINT vcase_history_note_len CHECK (note IS NULL OR char_length(note) <= 2000)
);
CREATE INDEX IF NOT EXISTS idx_vcase_history_key ON vuln_case_history (asset_id, vuln_id, history_id);
CREATE INDEX IF NOT EXISTS idx_vcase_history_closed ON vuln_case_history (occurred_at) WHERE on_time IS NOT NULL;
COMMENT ON TABLE vuln_case_history IS 'V055 취약점 처리 이력(추가만). 부서 담당자도 자기 부서 자산 건은 읽음';

CREATE TABLE IF NOT EXISTS vuln_case_responses (
    response_id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    asset_id          integer     NOT NULL,
    vuln_id           integer     NOT NULL,
    app_user_id       bigint      NOT NULL,
    action_taken      text        NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    client_request_id uuid        NOT NULL,
    CONSTRAINT fk_vcase_resp_av FOREIGN KEY (asset_id, vuln_id) REFERENCES asset_vulnerabilities(asset_id, vuln_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_vcase_resp_user FOREIGN KEY (app_user_id) REFERENCES app_users(user_id) ON DELETE RESTRICT,
    CONSTRAINT vcase_resp_len CHECK (char_length(btrim(action_taken)) BETWEEN 1 AND 2000),
    CONSTRAINT vcase_resp_request_uq UNIQUE (asset_id, vuln_id, client_request_id)
);
COMMENT ON TABLE vuln_case_responses IS 'V055 취약점 조치 기록(추가만). 같은 요청 번호는 한 번만';

CREATE OR REPLACE FUNCTION fn_block_mutation_append_only()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION '% 는 추가만 가능합니다: % 불가', TG_TABLE_NAME, TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;
DROP TRIGGER IF EXISTS trg_vcase_history_no_update ON vuln_case_history;
CREATE TRIGGER trg_vcase_history_no_update BEFORE UPDATE OR DELETE ON vuln_case_history
    FOR EACH ROW EXECUTE FUNCTION fn_block_mutation_append_only();
DROP TRIGGER IF EXISTS trg_vcase_history_no_truncate ON vuln_case_history;
CREATE TRIGGER trg_vcase_history_no_truncate BEFORE TRUNCATE ON vuln_case_history
    FOR EACH STATEMENT EXECUTE FUNCTION fn_block_mutation_append_only();
DROP TRIGGER IF EXISTS trg_vcase_resp_no_update ON vuln_case_responses;
CREATE TRIGGER trg_vcase_resp_no_update BEFORE UPDATE OR DELETE ON vuln_case_responses
    FOR EACH ROW EXECUTE FUNCTION fn_block_mutation_append_only();
DROP TRIGGER IF EXISTS trg_vcase_resp_no_truncate ON vuln_case_responses;
CREATE TRIGGER trg_vcase_resp_no_truncate BEFORE TRUNCATE ON vuln_case_responses
    FOR EACH STATEMENT EXECUTE FUNCTION fn_block_mutation_append_only();

-- 기한 계산(새 회차): 시작 시각 → (기한, 기간, 등급, EPSS 로 올라갔나)
CREATE OR REPLACE FUNCTION fn_vcase_due(p_vuln integer, p_start timestamptz,
    OUT due_date date, OUT period_days integer, OUT tier text, OUT epss_bump boolean)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE r record;
BEGIN
    SELECT * INTO r FROM fn_vuln_risk(p_vuln);
    tier := fn_vuln_tier(r.severity, r.epss);
    epss_bump := tier IS DISTINCT FROM r.severity;
    period_days := extract(day FROM fn_deadline_period('VULN', tier))::int;
    due_date := fn_kst_date(p_start) + period_days;
END $$;

-- 처리 건이 열릴 때(새로 들어옴·다시 열림) 회차·기한을 정한다
CREATE OR REPLACE FUNCTION fn_vcase_cycle()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE d record;
BEGIN
    IF NEW.state = 'CLOSED' THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'INSERT' OR OLD.state = 'CLOSED' THEN
        IF TG_OP = 'INSERT' OR NEW.cycle_opened_at IS NOT DISTINCT FROM OLD.cycle_opened_at THEN
            NEW.cycle_opened_at := coalesce(CASE WHEN TG_OP = 'INSERT' THEN NEW.cycle_opened_at END, now());
        END IF;
        SELECT * INTO d FROM fn_vcase_due(NEW.vuln_id, NEW.cycle_opened_at);
        NEW.due_date := d.due_date; NEW.due_period_days := d.period_days; NEW.due_tier := d.tier; NEW.due_epss_bump := d.epss_bump;
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS trg_vcase_cycle ON vuln_cases;
CREATE TRIGGER trg_vcase_cycle BEFORE INSERT OR UPDATE OF state ON vuln_cases
    FOR EACH ROW EXECUTE FUNCTION fn_vcase_cycle();

-- 지금 있는 자산 × 취약점. OPEN 은 적용 시각부터 새 기한(과거 발견일 아님). 종료 건은 사유를 상태에서 읽고 담당자·종료자는 비워 둔다
INSERT INTO vuln_cases (asset_id, vuln_id, state, close_reason, accepted_until, closed_observed_detail, legacy,
                        first_seen_on, last_scan_run_id, cycle_opened_at)
SELECT av.asset_id, av.vuln_id,
       CASE av.status WHEN 'OPEN' THEN 'NEW' ELSE 'CLOSED' END,
       CASE av.status WHEN 'PATCHED' THEN 'FIXED' WHEN 'ACCEPTED_RISK' THEN 'RISK_ACCEPTED'
                      WHEN 'FALSE_POSITIVE' THEN 'FALSE_POSITIVE' END,
       CASE WHEN av.status = 'ACCEPTED_RISK' THEN fn_kst_date(now()) + fn_deadline_setting('risk_accept_max_days')::int END,
       CASE WHEN av.status <> 'OPEN' THEN av.observed_detail END,
       av.status <> 'OPEN',
       av.detected_date, av.scan_run_id,
       CASE WHEN av.status = 'OPEN' THEN now() END
FROM asset_vulnerabilities av
ON CONFLICT (asset_id, vuln_id) DO NOTHING;

INSERT INTO vuln_case_history (asset_id, vuln_id, actor_user_id, actor_role, action, from_state, to_state,
                               reason_code, note, severity, accepted_until)
SELECT c.asset_id, c.vuln_id, NULL, NULL, 'LEGACY_EXPIRY_SET', 'CLOSED', 'CLOSED', 'legacy_acceptance_default_expiry',
       'V055 이전 위험 수용 — 만료일 기록이 없어 적용일 + 90일로 정함(사용자 결정 2026-12-28)', v.severity, c.accepted_until
FROM vuln_cases c JOIN vulnerabilities v USING (vuln_id)
WHERE c.legacy AND c.close_reason = 'RISK_ACCEPTED'
  AND NOT EXISTS (SELECT 1 FROM vuln_case_history h WHERE h.asset_id = c.asset_id AND h.vuln_id = c.vuln_id
                   AND h.action = 'LEGACY_EXPIRY_SET');

-- ---------------------------------------------------------------------
-- 4. asset_vulnerabilities ↔ vuln_cases 맞추기 + 재발견
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_vcase_on_av_insert()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    INSERT INTO vuln_cases (asset_id, vuln_id, state, close_reason, accepted_until, closed_observed_detail, legacy,
                            first_seen_on, last_seen_at, last_scan_run_id)
    VALUES (NEW.asset_id, NEW.vuln_id,
            CASE NEW.status WHEN 'OPEN' THEN 'NEW' ELSE 'CLOSED' END,
            CASE NEW.status WHEN 'PATCHED' THEN 'FIXED' WHEN 'ACCEPTED_RISK' THEN 'RISK_ACCEPTED'
                            WHEN 'FALSE_POSITIVE' THEN 'FALSE_POSITIVE' END,
            -- 흐름 밖에서 처음부터 위험 수용으로 넣은 것도 최대 기간 뒤 재검토
            CASE WHEN NEW.status = 'ACCEPTED_RISK' THEN fn_kst_date(now()) + fn_deadline_setting('risk_accept_max_days')::int END,
            CASE WHEN NEW.status <> 'OPEN' THEN NEW.observed_detail END,
            NEW.status <> 'OPEN',
            fn_kst_date(now()), CASE WHEN NEW.scan_run_id IS NOT NULL THEN now() END, NEW.scan_run_id);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_vcase_on_av_insert() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_vcase_on_av_insert ON asset_vulnerabilities;
CREATE TRIGGER trg_vcase_on_av_insert AFTER INSERT ON asset_vulnerabilities
    FOR EACH ROW EXECUTE FUNCTION fn_vcase_on_av_insert();

-- 상태를 처리 상태와 다르게 바꾸지 못하게. 새 점검 회차의 갱신이면 상태 값은 무시(재발견 규칙이 정함)
CREATE OR REPLACE FUNCTION fn_vcase_guard_av()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE c record;
BEGIN
    IF NEW.scan_run_id IS NOT NULL AND NEW.scan_run_id IS DISTINCT FROM OLD.scan_run_id THEN
        NEW.status := OLD.status;
        RETURN NEW;
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        SELECT state, close_reason INTO c FROM vuln_cases WHERE asset_id = OLD.asset_id AND vuln_id = OLD.vuln_id;
        IF NOT FOUND OR fn_vcase_av_status(c.state, c.close_reason) <> NEW.status THEN
            RAISE EXCEPTION 'asset_vulnerabilities.status 는 처리 상태(vuln_cases)를 따릅니다 — 상태는 fn_vcase_* 로 바꾸세요'
                USING ERRCODE = 'object_not_in_prerequisite_state';
        END IF;
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION fn_vcase_guard_av() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_vcase_guard_av ON asset_vulnerabilities;
CREATE TRIGGER trg_vcase_guard_av BEFORE UPDATE ON asset_vulnerabilities
    FOR EACH ROW EXECUTE FUNCTION fn_vcase_guard_av();

-- 처리 상태가 바뀌면 asset_vulnerabilities.status 를 따라 바꾼다
CREATE OR REPLACE FUNCTION fn_vcase_sync_av()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    UPDATE asset_vulnerabilities SET status = fn_vcase_av_status(NEW.state, NEW.close_reason)
    WHERE asset_id = NEW.asset_id AND vuln_id = NEW.vuln_id
      AND status IS DISTINCT FROM fn_vcase_av_status(NEW.state, NEW.close_reason);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_vcase_sync_av() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_vcase_sync_av ON vuln_cases;
CREATE TRIGGER trg_vcase_sync_av AFTER UPDATE OF state, close_reason ON vuln_cases
    FOR EACH ROW EXECUTE FUNCTION fn_vcase_sync_av();

CREATE OR REPLACE FUNCTION fn_vcase_block_delete()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM asset_vulnerabilities WHERE asset_id = OLD.asset_id AND vuln_id = OLD.vuln_id) THEN
        RAISE EXCEPTION 'vuln_cases 는 자산 × 취약점이 있는 동안 지울 수 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END $$;
DROP TRIGGER IF EXISTS trg_vcase_block_delete ON vuln_cases;
CREATE TRIGGER trg_vcase_block_delete BEFORE DELETE ON vuln_cases
    FOR EACH ROW EXECUTE FUNCTION fn_vcase_block_delete();

-- 재발견 — 새 점검 회차(scan_run_id 변경)에서 또 나왔을 때
CREATE OR REPLACE FUNCTION fn_vcase_on_observation()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE c vuln_cases; v_sev text; v_reopen text; v_keep text; v_due date;
BEGIN
    IF NEW.scan_run_id IS NULL OR NEW.scan_run_id IS NOT DISTINCT FROM OLD.scan_run_id THEN
        RETURN NULL;
    END IF;
    SELECT * INTO c FROM vuln_cases WHERE asset_id = NEW.asset_id AND vuln_id = NEW.vuln_id FOR UPDATE;
    SELECT severity INTO v_sev FROM vulnerabilities WHERE vuln_id = NEW.vuln_id;
    IF c.state = 'CLOSED' THEN
        IF c.close_reason = 'FIXED' THEN
            v_reopen := 'redetected_after_fix';
        ELSIF c.close_reason = 'FALSE_POSITIVE' THEN
            IF NEW.observed_detail IS DISTINCT FROM c.closed_observed_detail THEN
                v_reopen := 'redetected_detail_changed';
            ELSE
                v_keep := 'false_positive_kept';
            END IF;
        ELSE
            v_keep := 'risk_accepted_kept';
        END IF;
    END IF;

    IF v_reopen IS NOT NULL THEN
        UPDATE vuln_cases SET state = 'NEW', assignee_user_id = NULL, close_reason = NULL, closed_by = NULL, closed_at = NULL,
               accepted_until = NULL, closed_observed_detail = NULL, work_started_at = NULL, legacy = false,
               version = version + 1, updated_at = now(), last_seen_at = now(), last_scan_run_id = NEW.scan_run_id
        WHERE asset_id = NEW.asset_id AND vuln_id = NEW.vuln_id
        RETURNING due_date INTO v_due;
        INSERT INTO vuln_case_history (asset_id, vuln_id, action, from_state, to_state, from_assignee, reason_code, note,
                                       severity, due_date)
        VALUES (NEW.asset_id, NEW.vuln_id, 'AUTO_REOPEN', 'CLOSED', 'NEW', c.assignee_user_id, v_reopen,
                '점검 회차 ' || NEW.scan_run_id || ' 에서 다시 발견', v_sev, v_due);
    ELSE
        UPDATE vuln_cases SET last_seen_at = now(), last_scan_run_id = NEW.scan_run_id
        WHERE asset_id = NEW.asset_id AND vuln_id = NEW.vuln_id;
        IF v_keep IS NOT NULL THEN
            INSERT INTO vuln_case_history (asset_id, vuln_id, action, from_state, to_state, reason_code, note, severity,
                                           due_date, accepted_until)
            VALUES (NEW.asset_id, NEW.vuln_id, 'REDETECTED', 'CLOSED', 'CLOSED', v_keep,
                    '점검 회차 ' || NEW.scan_run_id || ' 에서 다시 발견 — 상태 유지', v_sev, c.due_date, c.accepted_until);
        END IF;
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_vcase_on_observation() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_vcase_on_observation ON asset_vulnerabilities;
CREATE TRIGGER trg_vcase_on_observation AFTER UPDATE OF scan_run_id ON asset_vulnerabilities
    FOR EACH ROW EXECUTE FUNCTION fn_vcase_on_observation();

-- ---------------------------------------------------------------------
-- 5. 기한 줄이기(등급·EPSS 변경) — 열린 건만, 줄어들기만
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_vcase_shrink(p_asset integer, p_vuln integer, p_reason text, p_day date)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE c vuln_cases; r record; v_tier text; v_days integer; v_new date;
BEGIN
    SELECT * INTO c FROM vuln_cases WHERE asset_id = p_asset AND vuln_id = p_vuln FOR UPDATE;
    IF NOT FOUND OR c.state = 'CLOSED' THEN RETURN false; END IF;
    SELECT * INTO r FROM fn_vuln_risk(p_vuln);
    v_tier := fn_vuln_tier(r.severity, r.epss);
    v_days := extract(day FROM fn_deadline_period('VULN', v_tier))::int;
    IF v_days >= c.due_period_days THEN RETURN false; END IF;
    v_new := least(c.due_date, p_day + v_days);
    UPDATE vuln_cases SET due_period_days = v_days, due_tier = v_tier, due_epss_bump = (v_tier IS DISTINCT FROM r.severity),
           due_date = v_new
    WHERE asset_id = p_asset AND vuln_id = p_vuln;
    IF v_new < c.due_date THEN
        INSERT INTO vuln_case_history (asset_id, vuln_id, action, from_state, to_state, reason_code, note, severity, due_date)
        VALUES (p_asset, p_vuln, 'DEADLINE_SHORTENED', c.state, c.state, p_reason,
                format('기간 %s일(%s) → %s일(%s%s), 기한 %s → %s', c.due_period_days, c.due_tier, v_days, v_tier,
                       CASE WHEN v_tier IS DISTINCT FROM r.severity THEN ', EPSS 상위' ELSE '' END, c.due_date, v_new),
                r.severity, v_new);
        RETURN true;
    END IF;
    RETURN false;
END $$;
REVOKE EXECUTE ON FUNCTION fn_vcase_shrink(integer, integer, text, date) FROM PUBLIC;

-- 등급이 바뀌면(KISA 가져오기·NVD 정리 등) 그 취약점의 열린 건들
CREATE OR REPLACE FUNCTION fn_vcase_on_vuln_change()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE k record;
BEGIN
    IF NEW.severity IS NOT DISTINCT FROM OLD.severity AND NEW.cve_id IS NOT DISTINCT FROM OLD.cve_id THEN
        RETURN NULL;
    END IF;
    -- 잠금 순서: 자산×취약점 → 처리 건 (fn_vcase_apply 와 같게)
    FOR k IN SELECT av.asset_id, av.vuln_id FROM asset_vulnerabilities av
             WHERE av.vuln_id = NEW.vuln_id ORDER BY av.asset_id FOR NO KEY UPDATE OF av LOOP
        PERFORM fn_vcase_shrink(k.asset_id, k.vuln_id,
                                CASE WHEN NEW.severity IS DISTINCT FROM OLD.severity THEN 'severity_changed' ELSE 'cve_changed' END,
                                fn_kst_date(now()));
    END LOOP;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_vcase_on_vuln_change() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_vcase_on_vuln_change ON vulnerabilities;
CREATE TRIGGER trg_vcase_on_vuln_change AFTER UPDATE OF severity, cve_id ON vulnerabilities
    FOR EACH ROW EXECUTE FUNCTION fn_vcase_on_vuln_change();

-- EPSS 가 바뀌면(epss 잡) 그 CVE 의 열린 건들. 경계 근처에서 오르내려도 줄어들 때만 기록되므로 매일 쌓이지 않는다
CREATE OR REPLACE FUNCTION fn_vcase_on_epss_change()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE k record;
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.epss_percentile IS NOT DISTINCT FROM OLD.epss_percentile THEN
        RETURN NULL;
    END IF;
    FOR k IN SELECT av.asset_id, av.vuln_id FROM asset_vulnerabilities av JOIN vulnerabilities v ON v.vuln_id = av.vuln_id
             WHERE v.cve_id = NEW.cve_id ORDER BY av.asset_id, av.vuln_id FOR NO KEY UPDATE OF av LOOP
        PERFORM fn_vcase_shrink(k.asset_id, k.vuln_id, 'epss_changed', fn_kst_date(now()));
    END LOOP;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_vcase_on_epss_change() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_vcase_on_epss_change ON nvd_cve_details;
CREATE TRIGGER trg_vcase_on_epss_change AFTER INSERT OR UPDATE OF epss_percentile ON nvd_cve_details
    FOR EACH ROW EXECUTE FUNCTION fn_vcase_on_epss_change();

-- ---------------------------------------------------------------------
-- 6. 취약점 흐름 규칙·동작
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_vcase_eligible(p_user bigint, p_asset integer) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM app_users u, assets a
        WHERE u.user_id = p_user AND a.asset_id = p_asset AND u.is_active
          AND (u.role IN ('ADMIN', 'ANALYST') OR (u.role = 'DEPT_USER' AND u.department = a.department::text)))
$$;

CREATE OR REPLACE FUNCTION fn_vcase_is_actor(p_user bigint, p_asset integer, p_vuln integer) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (SELECT 1 FROM vuln_case_history h
                   WHERE h.asset_id = p_asset AND h.vuln_id = p_vuln AND h.actor_user_id = p_user
                     AND h.action IN ('RESPOND', 'REQUEST_REVIEW', 'PROPOSE_CLOSE'))
        OR EXISTS (SELECT 1 FROM vuln_case_responses r WHERE r.asset_id = p_asset AND r.vuln_id = p_vuln AND r.app_user_id = p_user)
$$;

CREATE OR REPLACE FUNCTION fn_vcase_dept_responded(p_asset integer, p_vuln integer) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (SELECT 1 FROM vuln_case_history h
                   WHERE h.asset_id = p_asset AND h.vuln_id = p_vuln AND h.action = 'RESPOND' AND h.actor_role = 'DEPT_USER')
$$;

CREATE OR REPLACE FUNCTION fn_vcase_rule(p_action text, c vuln_cases, p_severity text, p_user bigint, p_role text)
RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RETURN fn_flow_rule(p_action, c.state, c.assignee_user_id, c.review_kind, c.proposed_reason, p_severity, p_user, p_role,
        CASE WHEN p_action = 'CLOSE' AND p_severity IN ('HIGH', 'CRITICAL') THEN fn_vcase_is_actor(p_user, c.asset_id, c.vuln_id) ELSE false END,
        CASE WHEN p_action = 'CLOSE_NOW' THEN fn_vcase_dept_responded(c.asset_id, c.vuln_id) ELSE false END,
        CASE WHEN p_action = 'REQUEST_REVIEW' THEN EXISTS (
                 SELECT 1 FROM vuln_case_responses r WHERE r.asset_id = c.asset_id AND r.vuln_id = c.vuln_id
                   AND r.app_user_id = p_user AND r.created_at >= coalesce(c.work_started_at, '-infinity'))
             ELSE true END);
END $$;

-- 위험 수용 날짜: 오늘(KST) 다음 날 ~ 오늘 + 최대 일수
CREATE OR REPLACE FUNCTION fn_vcase_accept_until(p_until date) RETURNS date
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_today date := fn_kst_date(now());
BEGIN
    IF p_until IS NULL THEN PERFORM fn_case_bad_input('accept_until_required'); END IF;
    IF p_until <= v_today THEN PERFORM fn_case_bad_input('accept_until_past'); END IF;
    IF p_until > v_today + fn_deadline_setting('risk_accept_max_days')::int THEN PERFORM fn_case_bad_input('accept_until_too_far'); END IF;
    RETURN p_until;
END $$;

CREATE OR REPLACE FUNCTION fn_vcase_apply(
    p_action text, p_asset integer, p_vuln integer, p_version integer,
    p_assignee bigint DEFAULT NULL, p_reason text DEFAULT NULL, p_note text DEFAULT NULL,
    p_text text DEFAULT NULL, p_request_id uuid DEFAULT NULL, p_accept_until date DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    u        record;
    c        vuln_cases;
    n        vuln_cases;
    v_sev    text;
    v_detail text;
    v_rule   text;
    v_note   text;
    v_resp   bigint;
    v_reason text;
    v_until  date;
    v_on_time boolean;
    v_ext    jsonb := '{}';
BEGIN
    SELECT s.user_id, s.role, s.department INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'no_data_found', MESSAGE = 'not_found';
    END IF;
    -- 볼 수 없는 건은 없는 것과 같다. 자산×취약점 → 처리 건 순서로 잠근다(상태 동기화가 asset_vulnerabilities 를 고친다)
    SELECT av.observed_detail, v.severity INTO v_detail, v_sev
    FROM asset_vulnerabilities av JOIN vulnerabilities v ON v.vuln_id = av.vuln_id
    WHERE av.asset_id = p_asset AND av.vuln_id = p_vuln AND av.asset_id IN (SELECT fn_app_visible_asset_ids())
    FOR NO KEY UPDATE OF av;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'no_data_found', MESSAGE = 'not_found';
    END IF;
    SELECT * INTO c FROM vuln_cases WHERE asset_id = p_asset AND vuln_id = p_vuln FOR UPDATE;

    IF p_action = 'RESPOND' AND p_request_id IS NOT NULL THEN
        SELECT r.response_id INTO v_resp FROM vuln_case_responses r
        WHERE r.asset_id = p_asset AND r.vuln_id = p_vuln AND r.client_request_id = p_request_id;
        IF v_resp IS NOT NULL THEN
            IF NOT EXISTS (SELECT 1 FROM vuln_case_responses r WHERE r.response_id = v_resp AND r.app_user_id = u.user_id) THEN
                PERFORM fn_case_bad_input('request_id_reused');
            END IF;
            RETURN jsonb_build_object('version', c.version, 'state', c.state, 'response_id', v_resp, 'replayed', true);
        END IF;
    END IF;

    v_rule := fn_vcase_rule(p_action, c, v_sev, u.user_id, u.role);
    IF v_rule IS NOT NULL THEN PERFORM fn_case_raise(v_rule); END IF;
    IF p_version IS NULL OR p_version <> c.version THEN
        RAISE EXCEPTION USING ERRCODE = 'EV409', MESSAGE = 'version_conflict';
    END IF;
    IF p_accept_until IS NOT NULL AND p_action NOT IN ('CLOSE', 'CLOSE_NOW') THEN
        PERFORM fn_case_bad_input('accept_until_unexpected');
    END IF;

    n := c;
    n.version := c.version + 1;
    n.updated_at := now();
    n.legacy := false;

    CASE p_action
    WHEN 'ASSIGN' THEN
        IF p_assignee IS NULL OR NOT fn_vcase_eligible(p_assignee, p_asset) THEN PERFORM fn_case_bad_input('assignee_ineligible'); END IF;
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
        INSERT INTO vuln_case_responses (asset_id, vuln_id, app_user_id, action_taken, client_request_id)
        VALUES (p_asset, p_vuln, u.user_id, btrim(p_text), p_request_id)
        RETURNING response_id INTO v_resp;
        v_ext := jsonb_build_object('response_id', v_resp);
    WHEN 'REQUEST_REVIEW' THEN
        v_note := fn_case_note(p_note, false);
        n.state := 'PENDING_REVIEW'; n.review_kind := 'COMPLETION';
    WHEN 'PROPOSE_CLOSE', 'CLOSE_NOW' THEN
        IF p_reason IS NULL
           OR (p_action = 'PROPOSE_CLOSE' AND p_reason NOT IN ('FALSE_POSITIVE', 'RISK_ACCEPTED'))
           OR p_reason NOT IN ('FIXED', 'FALSE_POSITIVE', 'RISK_ACCEPTED') THEN
            PERFORM fn_case_bad_input('reason_invalid');
        END IF;
        IF p_action = 'CLOSE_NOW' AND p_reason = 'RISK_ACCEPTED' AND u.role <> 'ADMIN' THEN
            PERFORM fn_case_raise('F:risk_accept_admin_only');
        END IF;
        IF p_action = 'CLOSE_NOW' AND p_reason = 'RISK_ACCEPTED' THEN
            v_until := fn_vcase_accept_until(p_accept_until);
        ELSIF p_accept_until IS NOT NULL THEN
            PERFORM fn_case_bad_input('accept_until_unexpected');
        END IF;
        v_note := fn_case_note(p_note, true);
        IF p_action = 'PROPOSE_CLOSE' THEN
            n.state := 'PENDING_REVIEW'; n.review_kind := 'CLOSE_PROPOSAL'; n.proposed_reason := p_reason; n.proposed_by := u.user_id;
        ELSE
            n.state := 'CLOSED'; n.close_reason := p_reason; n.closed_by := u.user_id; n.closed_at := now();
            n.accepted_until := v_until; n.closed_observed_detail := v_detail;
        END IF;
        v_reason := p_reason;
    WHEN 'CLOSE' THEN
        v_reason := CASE c.review_kind WHEN 'COMPLETION' THEN 'FIXED' ELSE c.proposed_reason END;
        IF v_reason = 'RISK_ACCEPTED' THEN
            v_until := fn_vcase_accept_until(p_accept_until);
        ELSIF p_accept_until IS NOT NULL THEN
            PERFORM fn_case_bad_input('accept_until_unexpected');
        END IF;
        v_note := fn_case_note(p_note, false);
        n.state := 'CLOSED'; n.close_reason := v_reason; n.closed_by := u.user_id; n.closed_at := now();
        n.accepted_until := v_until; n.closed_observed_detail := v_detail;
        n.review_kind := NULL; n.proposed_reason := NULL; n.proposed_by := NULL;
    WHEN 'SEND_BACK' THEN
        v_note := fn_case_note(p_note, true);
        n.review_kind := NULL; n.proposed_reason := NULL; n.proposed_by := NULL;
        IF c.assignee_user_id IS NOT NULL AND fn_vcase_eligible(c.assignee_user_id, p_asset) THEN
            n.state := 'IN_PROGRESS'; n.work_started_at := now();
        ELSE
            n.state := 'NEW'; n.assignee_user_id := NULL; n.work_started_at := NULL;
        END IF;
    WHEN 'REOPEN' THEN
        v_note := fn_case_note(p_note, true);
        IF p_assignee IS NOT NULL AND NOT fn_vcase_eligible(p_assignee, p_asset) THEN PERFORM fn_case_bad_input('assignee_ineligible'); END IF;
        n.close_reason := NULL; n.closed_by := NULL; n.closed_at := NULL; n.work_started_at := NULL;
        n.accepted_until := NULL; n.closed_observed_detail := NULL;
        n.assignee_user_id := p_assignee;
        n.state := CASE WHEN p_assignee IS NULL THEN 'NEW' ELSE 'ASSIGNED' END;
    END CASE;

    UPDATE vuln_cases SET state = n.state, assignee_user_id = n.assignee_user_id, review_kind = n.review_kind,
           proposed_reason = n.proposed_reason, proposed_by = n.proposed_by, close_reason = n.close_reason,
           closed_by = n.closed_by, closed_at = n.closed_at, accepted_until = n.accepted_until,
           closed_observed_detail = n.closed_observed_detail, work_started_at = n.work_started_at,
           legacy = n.legacy, version = n.version, updated_at = n.updated_at
    WHERE asset_id = p_asset AND vuln_id = p_vuln
    RETURNING * INTO n;                                   -- 다시 열기면 트리거가 새 회차·기한을 정했다

    IF n.state = 'CLOSED' AND c.state <> 'CLOSED' THEN
        v_on_time := CASE WHEN c.due_date IS NOT NULL THEN fn_kst_date(n.closed_at) <= c.due_date END;
    END IF;
    INSERT INTO vuln_case_history (asset_id, vuln_id, actor_user_id, actor_role, action, from_state, to_state,
                                   from_assignee, to_assignee, reason_code, note, response_id, severity,
                                   due_date, on_time, accepted_until)
    VALUES (p_asset, p_vuln, u.user_id, u.role, p_action, c.state, n.state, c.assignee_user_id, n.assignee_user_id,
            v_reason, v_note, v_resp, v_sev, CASE WHEN n.state = 'CLOSED' THEN c.due_date ELSE n.due_date END,
            v_on_time, n.accepted_until);

    RETURN jsonb_build_object('version', n.version, 'state', n.state) || v_ext;
END $$;
REVOKE EXECUTE ON FUNCTION fn_vcase_apply(text, integer, integer, integer, bigint, text, text, text, uuid, date) FROM PUBLIC;

CREATE OR REPLACE FUNCTION fn_vcase_assign(p_asset integer, p_vuln integer, p_assignee bigint, p_version integer, p_note text DEFAULT NULL)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_vcase_apply('ASSIGN', p_asset, p_vuln, p_version, p_assignee => p_assignee, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_vcase_claim(p_asset integer, p_vuln integer, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_vcase_apply('CLAIM', p_asset, p_vuln, p_version) $$;
CREATE OR REPLACE FUNCTION fn_vcase_start(p_asset integer, p_vuln integer, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_vcase_apply('START', p_asset, p_vuln, p_version) $$;
CREATE OR REPLACE FUNCTION fn_vcase_respond(p_asset integer, p_vuln integer, p_action text, p_request_id uuid, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_vcase_apply('RESPOND', p_asset, p_vuln, p_version, p_text => p_action, p_request_id => p_request_id) $$;
CREATE OR REPLACE FUNCTION fn_vcase_request_review(p_asset integer, p_vuln integer, p_version integer, p_note text DEFAULT NULL)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_vcase_apply('REQUEST_REVIEW', p_asset, p_vuln, p_version, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_vcase_propose_close(p_asset integer, p_vuln integer, p_reason text, p_note text, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_vcase_apply('PROPOSE_CLOSE', p_asset, p_vuln, p_version, p_reason => p_reason, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_vcase_close(p_asset integer, p_vuln integer, p_version integer, p_note text DEFAULT NULL,
                                          p_accept_until date DEFAULT NULL)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_vcase_apply('CLOSE', p_asset, p_vuln, p_version, p_note => p_note, p_accept_until => p_accept_until) $$;
CREATE OR REPLACE FUNCTION fn_vcase_close_now(p_asset integer, p_vuln integer, p_reason text, p_note text, p_version integer,
                                              p_accept_until date DEFAULT NULL)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_vcase_apply('CLOSE_NOW', p_asset, p_vuln, p_version, p_reason => p_reason, p_note => p_note,
                            p_accept_until => p_accept_until) $$;
CREATE OR REPLACE FUNCTION fn_vcase_send_back(p_asset integer, p_vuln integer, p_note text, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_vcase_apply('SEND_BACK', p_asset, p_vuln, p_version, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_vcase_reopen(p_asset integer, p_vuln integer, p_note text, p_assignee bigint, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_vcase_apply('REOPEN', p_asset, p_vuln, p_version, p_assignee => p_assignee, p_note => p_note) $$;

CREATE OR REPLACE FUNCTION fn_vcase_actions(p_asset integer, p_vuln integer) RETURNS text[]
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE u record; c vuln_cases; v_sev text; a text; out text[] := '{}';
BEGIN
    SELECT s.user_id, s.role INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN RETURN out; END IF;
    SELECT v.severity INTO v_sev FROM asset_vulnerabilities av JOIN vulnerabilities v ON v.vuln_id = av.vuln_id
    WHERE av.asset_id = p_asset AND av.vuln_id = p_vuln AND av.asset_id IN (SELECT fn_app_visible_asset_ids());
    IF v_sev IS NULL THEN RETURN out; END IF;
    SELECT * INTO c FROM vuln_cases WHERE asset_id = p_asset AND vuln_id = p_vuln;
    FOREACH a IN ARRAY ARRAY['ASSIGN', 'CLAIM', 'START', 'RESPOND', 'REQUEST_REVIEW', 'PROPOSE_CLOSE', 'CLOSE',
                             'CLOSE_NOW', 'SEND_BACK', 'REOPEN'] LOOP
        IF fn_vcase_rule(a, c, v_sev, u.user_id, u.role) IS NULL THEN out := out || a; END IF;
    END LOOP;
    RETURN out;
END $$;

-- 표시 이름만. 부서 담당자는 자기 자신과 자기 부서 자산의 취약점 건에 나오는 사람만
CREATE OR REPLACE FUNCTION fn_vcase_user_names(p_ids bigint[])
RETURNS TABLE (user_id bigint, display_name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
    WITH me AS (SELECT s.user_id, s.role FROM fn_app_session_user() s),
         vis AS (SELECT fn_app_visible_asset_ids() AS asset_id)
    SELECT u.user_id, u.display_name
    FROM app_users u, me
    WHERE u.user_id = ANY (p_ids)
      AND (me.role IN ('ADMIN', 'ANALYST', 'MANAGER')
           OR u.user_id = me.user_id
           OR EXISTS (SELECT 1 FROM vuln_cases c JOIN vis USING (asset_id)
                      WHERE u.user_id IN (c.assignee_user_id, c.proposed_by, c.closed_by))
           OR EXISTS (SELECT 1 FROM vuln_case_history h JOIN vis USING (asset_id)
                      WHERE u.user_id IN (h.actor_user_id, h.from_assignee, h.to_assignee))
           OR EXISTS (SELECT 1 FROM vuln_case_responses r JOIN vis USING (asset_id) WHERE r.app_user_id = u.user_id))
$$;

CREATE OR REPLACE FUNCTION fn_vcase_assignable_users(p_asset integer, p_vuln integer)
RETURNS TABLE (user_id bigint, display_name text, role text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_role text := fn_app_role();
BEGIN
    IF v_role IS NULL OR NOT EXISTS (SELECT 1 FROM asset_vulnerabilities av WHERE av.asset_id = p_asset AND av.vuln_id = p_vuln
                                     AND av.asset_id IN (SELECT fn_app_visible_asset_ids())) THEN
        RAISE EXCEPTION USING ERRCODE = 'no_data_found', MESSAGE = 'not_found';
    END IF;
    IF v_role NOT IN ('ADMIN', 'ANALYST') THEN
        RAISE EXCEPTION USING ERRCODE = 'insufficient_privilege', MESSAGE = 'reviewer_only';
    END IF;
    RETURN QUERY
    SELECT u.user_id, u.display_name, u.role FROM app_users u
    WHERE fn_vcase_eligible(u.user_id, p_asset) ORDER BY u.role, u.display_name, u.user_id;
END $$;

-- 점검에서 더는 나오지 않는가(참고만): 이 자산의 같은 도구 점검이 마지막 발견 회차 뒤에 또 있었는데 이 항목은 없었다 → 그 점검 시각
CREATE OR REPLACE FUNCTION fn_vcase_missing_since(p_asset integer, p_scan_run integer) RETURNS timestamptz
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT min(s2.scanned_at)
    FROM scan_runs s JOIN scan_runs s2 ON s2.tool = s.tool AND s2.target_asset_id = s.target_asset_id AND s2.scanned_at > s.scanned_at
    WHERE s.scan_run_id = p_scan_run AND s.target_asset_id = p_asset
      AND p_asset IN (SELECT fn_app_visible_asset_ids())
$$;

-- ---------------------------------------------------------------------
-- 7. 담당자 자격이 사라지면 취약점 건도 신규로
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_vcase_release_ineligible(p_user bigint, p_asset integer, p_reason text)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE r record; n integer := 0;
BEGIN
    PERFORM 1 FROM asset_vulnerabilities av
    WHERE EXISTS (SELECT 1 FROM vuln_cases c WHERE c.asset_id = av.asset_id AND c.vuln_id = av.vuln_id
                  AND (p_user IS NULL OR c.assignee_user_id = p_user) AND (p_asset IS NULL OR c.asset_id = p_asset)
                  AND c.assignee_user_id IS NOT NULL)
    ORDER BY av.asset_id, av.vuln_id FOR NO KEY UPDATE;
    FOR r IN SELECT c.asset_id, c.vuln_id, c.state, c.assignee_user_id, v.severity, c.due_date
             FROM vuln_cases c JOIN vulnerabilities v ON v.vuln_id = c.vuln_id
             WHERE (p_user IS NULL OR c.assignee_user_id = p_user) AND (p_asset IS NULL OR c.asset_id = p_asset)
               AND c.state IN ('ASSIGNED', 'IN_PROGRESS') AND c.assignee_user_id IS NOT NULL
               AND NOT fn_vcase_eligible(c.assignee_user_id, c.asset_id)
             ORDER BY c.asset_id, c.vuln_id
             FOR UPDATE OF c
    LOOP
        UPDATE vuln_cases SET state = 'NEW', assignee_user_id = NULL, work_started_at = NULL,
               version = version + 1, updated_at = now()
        WHERE asset_id = r.asset_id AND vuln_id = r.vuln_id;
        INSERT INTO vuln_case_history (asset_id, vuln_id, action, from_state, to_state, from_assignee, reason_code, severity, due_date)
        VALUES (r.asset_id, r.vuln_id, 'AUTO_UNASSIGN', r.state, 'NEW', r.assignee_user_id, p_reason, r.severity, r.due_date);
        n := n + 1;
    END LOOP;
    RETURN n;
END $$;
REVOKE EXECUTE ON FUNCTION fn_vcase_release_ineligible(bigint, integer, text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION fn_vcase_on_user_change()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF NEW.is_active IS DISTINCT FROM OLD.is_active OR NEW.role IS DISTINCT FROM OLD.role
       OR NEW.department IS DISTINCT FROM OLD.department THEN
        PERFORM fn_vcase_release_ineligible(NEW.user_id, NULL,
            CASE WHEN NOT NEW.is_active THEN 'assignee_deactivated'
                 WHEN NEW.role IS DISTINCT FROM OLD.role THEN 'assignee_role_changed'
                 ELSE 'assignee_department_changed' END);
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_vcase_on_user_change() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_vcase_on_user_change ON app_users;
CREATE TRIGGER trg_vcase_on_user_change AFTER UPDATE OF is_active, role, department ON app_users
    FOR EACH ROW EXECUTE FUNCTION fn_vcase_on_user_change();

CREATE OR REPLACE FUNCTION fn_vcase_on_asset_change()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF NEW.department IS DISTINCT FROM OLD.department THEN
        PERFORM fn_vcase_release_ineligible(NULL, NEW.asset_id, 'asset_department_changed');
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_vcase_on_asset_change() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_vcase_on_asset_change ON assets;
CREATE TRIGGER trg_vcase_on_asset_change AFTER UPDATE OF department ON assets
    FOR EACH ROW EXECUTE FUNCTION fn_vcase_on_asset_change();

-- ---------------------------------------------------------------------
-- 8. 이벤트 기한 (event_cases 에 컬럼 추가 — 2-3 함수는 그대로, 트리거로만)
-- ---------------------------------------------------------------------
ALTER TABLE event_cases ADD COLUMN IF NOT EXISTS has_deadline boolean NOT NULL DEFAULT false;
ALTER TABLE event_cases ADD COLUMN IF NOT EXISTS cycle_opened_at timestamptz;
ALTER TABLE event_cases ADD COLUMN IF NOT EXISTS due_at timestamptz;
ALTER TABLE event_cases ADD COLUMN IF NOT EXISTS due_period interval;
ALTER TABLE event_cases ADD COLUMN IF NOT EXISTS due_severity text;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'event_cases_deadline_shape') THEN
        ALTER TABLE event_cases ADD CONSTRAINT event_cases_deadline_shape
            CHECK (NOT has_deadline OR (due_at IS NOT NULL AND cycle_opened_at IS NOT NULL AND due_period IS NOT NULL));
    END IF;
END $$;
COMMENT ON COLUMN event_cases.has_deadline IS 'V055 기한 대상(실제 이벤트, 흐름으로 들어온 것). [SIM]·V055 이전·legacy 는 false';

ALTER TABLE event_case_history ADD COLUMN IF NOT EXISTS due_at timestamptz;
ALTER TABLE event_case_history ADD COLUMN IF NOT EXISTS on_time boolean;
ALTER TABLE event_case_history DROP CONSTRAINT IF EXISTS case_history_action_check;
ALTER TABLE event_case_history ADD CONSTRAINT case_history_action_check CHECK (action IN ('ASSIGN', 'CLAIM', 'START', 'RESPOND',
    'REQUEST_REVIEW', 'PROPOSE_CLOSE', 'CLOSE', 'CLOSE_NOW', 'SEND_BACK', 'REOPEN', 'AUTO_UNASSIGN', 'DEADLINE_SHORTENED'));
CREATE INDEX IF NOT EXISTS idx_case_history_closed ON event_case_history (occurred_at) WHERE on_time IS NOT NULL;

-- 새 처리 건: 실제 이벤트([SIM] 아님)가 신규로 들어오면 기한을 단다(시작 = 지금)
CREATE OR REPLACE FUNCTION fn_case_deadline_on_insert()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_sev text; v_desc text;
BEGIN
    IF NEW.state <> 'NEW' OR NEW.legacy THEN RETURN NEW; END IF;
    SELECT severity, description INTO v_sev, v_desc FROM security_events WHERE event_id = NEW.event_id;
    IF coalesce(v_desc, '') LIKE '[SIM]%' THEN RETURN NEW; END IF;
    NEW.has_deadline := true;
    NEW.cycle_opened_at := now();
    NEW.due_period := fn_deadline_period('EVENT', v_sev);
    NEW.due_severity := v_sev;
    NEW.due_at := NEW.cycle_opened_at + NEW.due_period;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS trg_case_deadline_on_insert ON event_cases;
CREATE TRIGGER trg_case_deadline_on_insert BEFORE INSERT ON event_cases
    FOR EACH ROW EXECUTE FUNCTION fn_case_deadline_on_insert();

-- 다시 열리면 새 회차(기한 대상인 건만)
CREATE OR REPLACE FUNCTION fn_case_deadline_on_reopen()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_sev text;
BEGIN
    IF NEW.has_deadline AND OLD.state = 'CLOSED' AND NEW.state <> 'CLOSED' THEN
        SELECT severity INTO v_sev FROM security_events WHERE event_id = NEW.event_id;
        NEW.cycle_opened_at := now();
        NEW.due_period := fn_deadline_period('EVENT', v_sev);
        NEW.due_severity := v_sev;
        NEW.due_at := NEW.cycle_opened_at + NEW.due_period;
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS trg_case_deadline_on_reopen ON event_cases;
CREATE TRIGGER trg_case_deadline_on_reopen BEFORE UPDATE OF state ON event_cases
    FOR EACH ROW EXECUTE FUNCTION fn_case_deadline_on_reopen();

-- 종료 이력에 그 회차의 기한과 기한 안에 끝냈는지를 적는다(fn_case_apply 는 처리 건을 먼저 고치고 이력을 넣는다)
CREATE OR REPLACE FUNCTION fn_case_history_deadline()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE c record;
BEGIN
    SELECT has_deadline, due_at, closed_at INTO c FROM event_cases WHERE event_id = NEW.event_id;
    IF c.has_deadline THEN
        NEW.due_at := coalesce(NEW.due_at, c.due_at);
        IF NEW.action IN ('CLOSE', 'CLOSE_NOW') THEN
            NEW.on_time := c.closed_at <= c.due_at;
        END IF;
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS trg_case_history_deadline ON event_case_history;
CREATE TRIGGER trg_case_history_deadline BEFORE INSERT ON event_case_history
    FOR EACH ROW EXECUTE FUNCTION fn_case_history_deadline();

-- 이벤트 등급이 바뀌어 더 짧은 기간이 되면 줄인다(열린 건만)
CREATE OR REPLACE FUNCTION fn_case_deadline_on_severity()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE c event_cases; v_period interval; v_new timestamptz;
BEGIN
    IF NEW.severity IS NOT DISTINCT FROM OLD.severity THEN RETURN NULL; END IF;
    SELECT * INTO c FROM event_cases WHERE event_id = NEW.event_id FOR UPDATE;
    IF NOT FOUND OR NOT c.has_deadline OR c.state = 'CLOSED' THEN RETURN NULL; END IF;
    v_period := fn_deadline_period('EVENT', NEW.severity);
    IF v_period >= c.due_period THEN RETURN NULL; END IF;
    v_new := least(c.due_at, now() + v_period);
    UPDATE event_cases SET due_period = v_period, due_severity = NEW.severity, due_at = v_new WHERE event_id = NEW.event_id;
    IF v_new < c.due_at THEN
        INSERT INTO event_case_history (event_id, action, from_state, to_state, reason_code, note, severity, due_at)
        VALUES (NEW.event_id, 'DEADLINE_SHORTENED', c.state, c.state, 'severity_changed',
                format('%s → %s, 기한 %s → %s', OLD.severity, NEW.severity,
                       to_char(c.due_at AT TIME ZONE 'Asia/Seoul', 'YYYY-MM-DD HH24:MI'),
                       to_char(v_new AT TIME ZONE 'Asia/Seoul', 'YYYY-MM-DD HH24:MI')),
                NEW.severity, v_new);
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION fn_case_deadline_on_severity() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_case_deadline_on_severity ON security_events;
CREATE TRIGGER trg_case_deadline_on_severity AFTER UPDATE OF severity ON security_events
    FOR EACH ROW EXECUTE FUNCTION fn_case_deadline_on_severity();

-- V054 뒤 · V055 전에 들어온 실제 이벤트(흐름 안, 아직 열린 것)는 들어온 시각부터
UPDATE event_cases c SET has_deadline = true, cycle_opened_at = ins.at, due_period = fn_deadline_period('EVENT', e.severity),
       due_severity = e.severity, due_at = ins.at + fn_deadline_period('EVENT', e.severity)
FROM security_events e,
     LATERAL (SELECT min(a.changed_at) AS at FROM audit_log a
              WHERE a.table_name = 'security_events' AND a.operation = 'INSERT' AND a.row_pk = e.event_id::text) ins
WHERE e.event_id = c.event_id AND NOT c.has_deadline AND NOT c.legacy AND c.state <> 'CLOSED'
  AND coalesce(e.description, '') NOT LIKE '[SIM]%'
  AND ins.at >= (SELECT applied_at FROM schema_migrations WHERE version = '054');

-- ---------------------------------------------------------------------
-- 9. 감사: 처리 건·기한 기준 변경
-- ---------------------------------------------------------------------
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
        WHEN 'vuln_cases'      THEN COALESCE(v_new ->> 'asset_id', v_old ->> 'asset_id') || ':'
                                    || COALESCE(v_new ->> 'vuln_id', v_old ->> 'vuln_id')       -- V055
        WHEN 'deadline_policy' THEN COALESCE(v_new ->> 'kind', v_old ->> 'kind') || ':'
                                    || COALESCE(v_new ->> 'severity', v_old ->> 'severity')     -- V055
        WHEN 'deadline_settings' THEN COALESCE(v_new ->> 'name', v_old ->> 'name')              -- V055
        ELSE NULL
    END;

    v_app_user := fn_app_user_id();       -- 유효한 앱 세션이 없으면 NULL (잡·사람용 role 직접 접속)

    PERFORM pg_advisory_xact_lock(45170047);
    SELECT row_hash INTO v_prev FROM audit_log ORDER BY audit_id DESC LIMIT 1;
    IF v_prev IS NULL THEN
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

DROP TRIGGER IF EXISTS trg_audit_lock_vuln_cases ON vuln_cases;
CREATE TRIGGER trg_audit_lock_vuln_cases BEFORE UPDATE OR DELETE ON vuln_cases
    FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_chain_lock();
DROP TRIGGER IF EXISTS trg_audit_vuln_cases ON vuln_cases;
CREATE TRIGGER trg_audit_vuln_cases AFTER UPDATE OR DELETE ON vuln_cases
    FOR EACH ROW EXECUTE FUNCTION fn_audit_row_change();
DROP TRIGGER IF EXISTS trg_audit_lock_deadline_policy ON deadline_policy;
CREATE TRIGGER trg_audit_lock_deadline_policy BEFORE INSERT OR UPDATE OR DELETE ON deadline_policy
    FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_chain_lock();
DROP TRIGGER IF EXISTS trg_audit_deadline_policy ON deadline_policy;
CREATE TRIGGER trg_audit_deadline_policy AFTER INSERT OR UPDATE OR DELETE ON deadline_policy
    FOR EACH ROW EXECUTE FUNCTION fn_audit_row_change();
DROP TRIGGER IF EXISTS trg_audit_lock_deadline_settings ON deadline_settings;
CREATE TRIGGER trg_audit_lock_deadline_settings BEFORE INSERT OR UPDATE OR DELETE ON deadline_settings
    FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_chain_lock();
DROP TRIGGER IF EXISTS trg_audit_deadline_settings ON deadline_settings;
CREATE TRIGGER trg_audit_deadline_settings AFTER INSERT OR UPDATE OR DELETE ON deadline_settings
    FOR EACH ROW EXECUTE FUNCTION fn_audit_row_change();
-- 기한 기준은 비우지 못하게(TRUNCATE 는 행 트리거가 없어 감사에 남지 않는다)
DROP TRIGGER IF EXISTS trg_deadline_policy_no_truncate ON deadline_policy;
CREATE TRIGGER trg_deadline_policy_no_truncate BEFORE TRUNCATE ON deadline_policy
    FOR EACH STATEMENT EXECUTE FUNCTION fn_block_mutation_append_only();
DROP TRIGGER IF EXISTS trg_deadline_settings_no_truncate ON deadline_settings;
CREATE TRIGGER trg_deadline_settings_no_truncate BEFORE TRUNCATE ON deadline_settings
    FOR EACH STATEMENT EXECUTE FUNCTION fn_block_mutation_append_only();

-- ---------------------------------------------------------------------
-- 10. 잡: 위험 수용 만료 + 기한 재확인 / 하루 1건 요약
-- ---------------------------------------------------------------------
ALTER TABLE alert_log DROP CONSTRAINT IF EXISTS alert_log_alert_type_check;
ALTER TABLE alert_log ADD CONSTRAINT alert_log_alert_type_check
    CHECK (alert_type IN ('CRITICAL_EVENT', 'AUDIT_CHAIN', 'HEALTH', 'DEADLINE_DIGEST'));

-- 위험 수용 만료: 마지막 날이 지난(KST) 건을 다시 연다. 새 회차는 만료 시각부터(잡이 늦게 돌아도 같음). p_now 는 시험용
CREATE OR REPLACE FUNCTION fn_vcase_expire_acceptances(p_now timestamptz DEFAULT now())
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE r record; n integer := 0; v_due date;
BEGIN
    FOR r IN SELECT av.asset_id, av.vuln_id FROM asset_vulnerabilities av JOIN vuln_cases c USING (asset_id, vuln_id)
             WHERE c.state = 'CLOSED' AND c.close_reason = 'RISK_ACCEPTED' AND c.accepted_until < fn_kst_date(p_now)
             ORDER BY av.asset_id, av.vuln_id FOR NO KEY UPDATE OF av
    LOOP
        UPDATE vuln_cases c SET state = 'NEW', assignee_user_id = NULL, close_reason = NULL, closed_by = NULL, closed_at = NULL,
               accepted_until = NULL, closed_observed_detail = NULL, work_started_at = NULL, legacy = false,
               cycle_opened_at = fn_vuln_due_end(c.accepted_until), version = version + 1, updated_at = now()
        WHERE c.asset_id = r.asset_id AND c.vuln_id = r.vuln_id AND c.state = 'CLOSED' AND c.close_reason = 'RISK_ACCEPTED'
          AND c.accepted_until < fn_kst_date(p_now)
        RETURNING due_date INTO v_due;
        IF FOUND THEN
            INSERT INTO vuln_case_history (asset_id, vuln_id, action, from_state, to_state, reason_code, note, severity, due_date)
            SELECT r.asset_id, r.vuln_id, 'AUTO_REOPEN', 'CLOSED', 'NEW', 'risk_acceptance_expired',
                   '위험 수용 기간이 끝나 재검토', v.severity, v_due
            FROM vulnerabilities v WHERE v.vuln_id = r.vuln_id;
            n := n + 1;
        END IF;
    END LOOP;
    RETURN n;
END $$;
REVOKE EXECUTE ON FUNCTION fn_vcase_expire_acceptances(timestamptz) FROM PUBLIC;

CREATE OR REPLACE FUNCTION fn_deadline_refresh()
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE k record; v_expired integer; v_shrunk integer := 0;
BEGIN
    v_expired := fn_vcase_expire_acceptances(now());
    FOR k IN SELECT av.asset_id, av.vuln_id FROM asset_vulnerabilities av JOIN vuln_cases c USING (asset_id, vuln_id)
             WHERE c.state <> 'CLOSED' ORDER BY av.asset_id, av.vuln_id FOR NO KEY UPDATE OF av LOOP
        IF fn_vcase_shrink(k.asset_id, k.vuln_id, 'recheck', fn_kst_date(now())) THEN v_shrunk := v_shrunk + 1; END IF;
    END LOOP;
    RETURN jsonb_build_object('expired', v_expired, 'shortened', v_shrunk);
END $$;

-- 오늘 요약을 맡는다. 이미 보냈으면 already_sent, 해당 없으면 nothing(alert_log 를 남기지 않는다).
-- 맡았지만 어느 채널로도 못 보낸 기록(channels = '{}')은 다시 맡을 수 있다 — 발송 실패 뒤 재시도. 같은 잡은 동시에 하나만 돈다(run_job.sh 잠금).
CREATE OR REPLACE FUNCTION fn_deadline_digest_claim(p_limit integer DEFAULT 5)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_key  text := 'digest:' || fn_kst_date(now());
    v_soon interval := make_interval(hours => fn_deadline_setting('due_soon_hours')::int);
    v_cnt  jsonb;
    v_top  jsonb;
    v_id   bigint;
    v_sum  text;
BEGIN
    IF EXISTS (SELECT 1 FROM alert_log WHERE alert_type = 'DEADLINE_DIGEST' AND ref_key = v_key AND channels <> '{}') THEN
        RETURN jsonb_build_object('status', 'already_sent', 'ref_key', v_key);
    END IF;
    WITH items AS (
        SELECT 'EVENT' AS kind, '이벤트 #' || e.event_id AS ref, a.asset_name, e.severity::text AS severity, c.due_at AS due
        FROM event_cases c JOIN security_events e USING (event_id) JOIN assets a ON a.asset_id = e.asset_id
        WHERE c.has_deadline AND c.state <> 'CLOSED' AND c.due_at <= now() + v_soon
        UNION ALL
        SELECT 'VULN', coalesce(v.cve_id, v.finding_ref, '취약점 #' || v.vuln_id), a.asset_name, coalesce(c.due_tier, v.severity),
               fn_vuln_due_end(c.due_date)
        FROM vuln_cases c JOIN vulnerabilities v ON v.vuln_id = c.vuln_id JOIN assets a ON a.asset_id = c.asset_id
        WHERE c.state <> 'CLOSED' AND fn_vuln_due_end(c.due_date) <= now() + v_soon
    )
    SELECT jsonb_build_object(
               'event_overdue', count(*) FILTER (WHERE kind = 'EVENT' AND due <= now()),
               'event_soon',    count(*) FILTER (WHERE kind = 'EVENT' AND due > now()),
               'vuln_overdue',  count(*) FILTER (WHERE kind = 'VULN' AND due <= now()),
               'vuln_soon',     count(*) FILTER (WHERE kind = 'VULN' AND due > now())),
           coalesce((SELECT jsonb_agg(t ORDER BY t.due, t.ref) FROM (
                SELECT kind, ref, asset_name, severity, due, due <= now() AS overdue FROM items
                ORDER BY due, CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END, ref
                LIMIT greatest(p_limit, 0)) t), '[]')
    INTO v_cnt, v_top
    FROM items;
    IF (v_cnt ->> 'event_overdue')::int + (v_cnt ->> 'event_soon')::int + (v_cnt ->> 'vuln_overdue')::int
       + (v_cnt ->> 'vuln_soon')::int = 0 THEN
        RETURN jsonb_build_object('status', 'nothing', 'ref_key', v_key);
    END IF;
    v_sum := format('기한 초과 %s건(이벤트 %s · 취약점 %s), 24시간 안 %s건(이벤트 %s · 취약점 %s)',
                    (v_cnt ->> 'event_overdue')::int + (v_cnt ->> 'vuln_overdue')::int, v_cnt ->> 'event_overdue', v_cnt ->> 'vuln_overdue',
                    (v_cnt ->> 'event_soon')::int + (v_cnt ->> 'vuln_soon')::int, v_cnt ->> 'event_soon', v_cnt ->> 'vuln_soon');
    INSERT INTO alert_log (alert_type, ref_key, severity, summary, is_synthetic, payload)
    VALUES ('DEADLINE_DIGEST', v_key,
            CASE WHEN (v_cnt ->> 'event_overdue')::int + (v_cnt ->> 'vuln_overdue')::int > 0 THEN 'HIGH' ELSE 'MEDIUM' END,
            v_sum, false, jsonb_build_object('counts', v_cnt, 'top', v_top))
    ON CONFLICT (alert_type, ref_key) DO UPDATE SET summary = EXCLUDED.summary, severity = EXCLUDED.severity,
           payload = EXCLUDED.payload
        WHERE alert_log.channels = '{}'
    RETURNING alert_id INTO v_id;
    IF v_id IS NULL THEN
        RETURN jsonb_build_object('status', 'already_sent', 'ref_key', v_key);
    END IF;
    RETURN jsonb_build_object('status', 'claimed', 'alert_id', v_id, 'ref_key', v_key, 'summary', v_sum,
                              'counts', v_cnt, 'top', v_top);
END $$;

CREATE OR REPLACE FUNCTION fn_deadline_digest_mark(p_alert_id bigint, p_channels text[])
RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
    UPDATE alert_log SET channels = coalesce(p_channels, '{}')
    WHERE alert_id = p_alert_id AND alert_type = 'DEADLINE_DIGEST' AND channels = '{}'
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_deadline') THEN
        CREATE ROLE svc_deadline;
    END IF;
END $$;
ALTER ROLE svc_deadline WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT;
ALTER ROLE svc_deadline CONNECTION LIMIT 2;
ALTER ROLE svc_deadline SET statement_timeout = '60s';
ALTER ROLE svc_deadline SET idle_in_transaction_session_timeout = '5min';

REVOKE EXECUTE ON FUNCTION fn_deadline_refresh(), fn_deadline_digest_claim(integer), fn_deadline_digest_mark(bigint, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_deadline_refresh(), fn_deadline_digest_claim(integer), fn_deadline_digest_mark(bigint, text[]) TO svc_deadline;

-- ---------------------------------------------------------------------
-- 11. 권한 · RLS
-- ---------------------------------------------------------------------
REVOKE EXECUTE ON FUNCTION fn_flow_rule(text, text, bigint, text, text, text, bigint, text, boolean, boolean, boolean),
    fn_vcase_rule(text, vuln_cases, text, bigint, text), fn_vcase_eligible(bigint, integer),
    fn_vcase_is_actor(bigint, integer, integer), fn_vcase_dept_responded(integer, integer),
    fn_vcase_accept_until(date), fn_vcase_due(integer, timestamptz), fn_vcase_cycle(),
    fn_vuln_tier(text, numeric), fn_vuln_risk(integer), fn_deadline_period(text, text), fn_deadline_setting(text),
    fn_case_deadline_on_insert(), fn_case_deadline_on_reopen(), fn_case_history_deadline(),
    fn_vcase_block_delete(), fn_block_mutation_append_only() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION fn_vcase_assign(integer, integer, bigint, integer, text), fn_vcase_claim(integer, integer, integer),
    fn_vcase_start(integer, integer, integer), fn_vcase_respond(integer, integer, text, uuid, integer),
    fn_vcase_request_review(integer, integer, integer, text), fn_vcase_propose_close(integer, integer, text, text, integer),
    fn_vcase_close(integer, integer, integer, text, date), fn_vcase_close_now(integer, integer, text, text, integer, date),
    fn_vcase_send_back(integer, integer, text, integer), fn_vcase_reopen(integer, integer, text, bigint, integer),
    fn_vcase_actions(integer, integer), fn_vcase_user_names(bigint[]), fn_vcase_assignable_users(integer, integer),
    fn_vcase_missing_since(integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_vcase_assign(integer, integer, bigint, integer, text), fn_vcase_claim(integer, integer, integer),
    fn_vcase_start(integer, integer, integer), fn_vcase_respond(integer, integer, text, uuid, integer),
    fn_vcase_request_review(integer, integer, integer, text), fn_vcase_propose_close(integer, integer, text, text, integer),
    fn_vcase_close(integer, integer, integer, text, date), fn_vcase_close_now(integer, integer, text, text, integer, date),
    fn_vcase_send_back(integer, integer, text, integer), fn_vcase_reopen(integer, integer, text, bigint, integer),
    fn_vcase_actions(integer, integer), fn_vcase_user_names(bigint[]), fn_vcase_assignable_users(integer, integer),
    fn_vcase_missing_since(integer, integer) TO svc_api;
-- 날짜 계산 도우미(값만 다룸)는 누구나
GRANT EXECUTE ON FUNCTION fn_kst_date(timestamptz), fn_vuln_due_end(date), fn_vcase_av_status(text, text) TO PUBLIC;
-- 임박 기준 시간은 API 도 읽는다(값 하나)
CREATE OR REPLACE FUNCTION fn_deadline_due_soon() RETURNS interval
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT make_interval(hours => fn_deadline_setting('due_soon_hours')::int) $$;
REVOKE EXECUTE ON FUNCTION fn_deadline_due_soon() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_deadline_due_soon() TO svc_api;

ALTER TABLE vuln_cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE vuln_case_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE vuln_case_responses ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_vuln_cases_svc_api ON vuln_cases;
CREATE POLICY p_vuln_cases_svc_api ON vuln_cases FOR SELECT TO svc_api
    USING (asset_id IN (SELECT fn_app_visible_asset_ids()));
DROP POLICY IF EXISTS p_vuln_cases_rbac ON vuln_cases;
CREATE POLICY p_vuln_cases_rbac ON vuln_cases FOR SELECT TO security_admin, security_analyst, security_manager USING (true);
DROP POLICY IF EXISTS p_vcase_history_svc_api ON vuln_case_history;
CREATE POLICY p_vcase_history_svc_api ON vuln_case_history FOR SELECT TO svc_api
    USING (asset_id IN (SELECT fn_app_visible_asset_ids()));
DROP POLICY IF EXISTS p_vcase_history_rbac ON vuln_case_history;
CREATE POLICY p_vcase_history_rbac ON vuln_case_history FOR SELECT TO security_admin, security_analyst, security_manager USING (true);
DROP POLICY IF EXISTS p_vcase_resp_svc_api ON vuln_case_responses;
CREATE POLICY p_vcase_resp_svc_api ON vuln_case_responses FOR SELECT TO svc_api
    USING (asset_id IN (SELECT fn_app_visible_asset_ids()));
DROP POLICY IF EXISTS p_vcase_resp_rbac ON vuln_case_responses;
CREATE POLICY p_vcase_resp_rbac ON vuln_case_responses FOR SELECT TO security_admin, security_analyst, security_manager USING (true);

GRANT SELECT ON vuln_cases, vuln_case_responses TO svc_api, security_admin, security_analyst, security_manager;
GRANT SELECT (history_id, asset_id, vuln_id, occurred_at, actor_user_id, action, from_state, to_state, from_assignee,
              to_assignee, reason_code, note, response_id, severity, due_date, on_time, accepted_until)
      ON vuln_case_history TO svc_api;
GRANT SELECT ON vuln_case_history TO security_admin, security_analyst, security_manager;
GRANT SELECT (due_at, on_time) ON event_case_history TO svc_api;
-- svc_api 가 목록에서 마지막 발견 회차를 보이려면
GRANT SELECT (scan_run_id) ON asset_vulnerabilities TO svc_api;

COMMIT;

-- @migrate:verify
\echo '################ 두 상태 값 (기대: mismatch 0, missing 0) ################'
SELECT count(*) FILTER (WHERE fn_vcase_av_status(c.state, c.close_reason) <> av.status) AS mismatch,
       (SELECT count(*) FROM asset_vulnerabilities a2 WHERE NOT EXISTS
            (SELECT 1 FROM vuln_cases c2 WHERE c2.asset_id = a2.asset_id AND c2.vuln_id = a2.vuln_id)) AS missing
FROM asset_vulnerabilities av JOIN vuln_cases c USING (asset_id, vuln_id);
\echo '################ 취약점 처리 상태 분포 ################'
SELECT state, close_reason, legacy, count(*), min(due_date), max(due_date), min(accepted_until), max(accepted_until)
FROM vuln_cases GROUP BY 1, 2, 3 ORDER BY 1, 2, 3;
\echo '################ 이벤트 기한 대상 (기대: 운영 0 — V054 뒤 실제 이벤트 없음) ################'
SELECT count(*) FILTER (WHERE has_deadline) AS with_deadline, count(*) AS total FROM event_cases;
\echo '################ 이벤트 상태 불일치 (기대 0) ################'
SELECT count(*) FROM security_events e JOIN event_cases c USING (event_id) WHERE fn_case_event_status(c.state) <> e.status;
\echo '################ EXECUTE (기대: svc_api t f, svc_deadline f t, svc_dashboard f f) ################'
SELECT r AS role, has_function_privilege(r, 'fn_vcase_close(integer, integer, integer, text, date)', 'EXECUTE') AS can_close,
       has_function_privilege(r, 'fn_deadline_refresh()', 'EXECUTE') AS can_refresh
FROM unnest(ARRAY['svc_api', 'svc_deadline', 'svc_dashboard']) r;
\echo '################ svc_api 직접 쓰기 (기대: 전부 f) ################'
SELECT has_table_privilege('svc_api', 'vuln_cases', 'UPDATE') AS cases_update,
       has_table_privilege('svc_api', 'vuln_case_history', 'INSERT') AS history_insert,
       has_table_privilege('svc_api', 'vuln_case_responses', 'INSERT') AS resp_insert,
       has_column_privilege('svc_api', 'asset_vulnerabilities', 'status', 'UPDATE') AS status_update,
       has_column_privilege('svc_api', 'vuln_case_history', 'actor_role', 'SELECT') AS sees_actor_role;
\echo '################ 해시체인 (기대 0) ################'
SELECT count(*) FROM fn_verify_audit_chain();
