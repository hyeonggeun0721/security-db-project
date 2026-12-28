-- =====================================================================
-- V056: 2-5A 보완 — (1) 종료 확인 규칙을 '이번에 열린 뒤' 기준으로 (2) 감사 체인 잠금 → 대상 행 → 처리 건 순서로 통일
-- =====================================================================
-- (1) 사용자 결정(2026-12-28): HIGH·CRITICAL 의 "조치했거나 종료를 제안한 사람"과 "부서 담당자가 조치한 건은 확인 절차"는
--     과거 전부가 아니라 **이번 회차(마지막 다시 열기 뒤)**만 본다. 이벤트·취약점 모두.
--     - 회차 경계 = 그 건의 이력 중 마지막 다시 열기(REOPEN, 취약점은 AUTO_REOPEN 포함)의 history_id.
--       history_id 는 처리 건 행을 잠근 채 차례로 붙으므로 시각이 같아도(같은 트랜잭션) 앞뒤가 정해진다.
--     - 재배정·돌려보내기·재발견 유지(REDETECTED)·기한 줄임은 경계가 아니다.
--     - 다시 열기는 종료된 건에만 되므로(규칙 표) 혼자 조치하고 혼자 닫는 길은 생기지 않는다:
--       새 회차에서 완료 요청·종료 제안을 하면 그 사람이 다시 '이번 회차 조치자'가 된다.
--     - 첫 회차(다시 열린 적 없음)는 2-3·2-4 와 똑같다(이력이 없는 옛 조치 기록 responses 도 그대로 본다).
-- (2) 교착: 감사 트리거는 행을 잠근 '뒤에' 체인 잠금(45170047)을 잡는다. 처리 동작 함수는 행 → 처리 건 → (UPDATE 때) 체인.
--     사용자 비활성화·threatlink·KISA 가져오기·기한 잡은 행 하나 → 체인 → 다음 행 순서라 같은 건에서 겹치면 서로 기다렸다(db-test 재현 4건).
--     감사 대상 표의 UPDATE·INSERT 는 이미 문장 트리거(trg_audit_lock_*, V047~)로 체인을 먼저 잡는다. 남은 구멍 두 가지:
--       - SELECT … FOR UPDATE 로 먼저 행을 잠그는 함수(처리 동작 20개 입구, 만료·기한 잡, 관리 함수 입구) → 함수 첫 줄에서 체인 잠금
--       - 감사 대상은 아니지만 그 표로 이어지는 표 4개(asset_vulnerabilities·vulnerabilities·nvd_cve_details·assets) → 같은 문장 트리거
--     체인 잠금은 원래 감사 행을 쓰는 순간부터 트랜잭션 끝까지 쥐던 것이라, 조금 일찍 잡는 것 말고 직렬화 범위는 그대로다.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. 회차 기준 확인 규칙
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_case_cycle_floor(p_event integer) RETURNS bigint
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT coalesce(max(h.history_id), 0) FROM event_case_history h WHERE h.event_id = p_event AND h.action = 'REOPEN' $$;

CREATE OR REPLACE FUNCTION fn_vcase_cycle_floor(p_asset integer, p_vuln integer) RETURNS bigint
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT coalesce(max(h.history_id), 0) FROM vuln_case_history h
      WHERE h.asset_id = p_asset AND h.vuln_id = p_vuln AND h.action IN ('REOPEN', 'AUTO_REOPEN') $$;

-- 이 사람이 이번 회차에 조치·완료 요청·종료 제안을 했는가(서명 그대로 — fn_case_rule 이 부른다)
CREATE OR REPLACE FUNCTION fn_case_is_actor(p_user bigint, p_event integer) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    WITH f AS (SELECT fn_case_cycle_floor(p_event) AS floor_id)
    SELECT EXISTS (SELECT 1 FROM event_case_history h, f
                   WHERE h.event_id = p_event AND h.actor_user_id = p_user AND h.history_id > f.floor_id
                     AND h.action IN ('RESPOND', 'REQUEST_REVIEW', 'PROPOSE_CLOSE'))
        OR EXISTS (SELECT 1 FROM responses r, f
                   WHERE f.floor_id = 0 AND r.event_id = p_event AND r.app_user_id = p_user)
$$;

CREATE OR REPLACE FUNCTION fn_case_dept_responded(p_event integer) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (SELECT 1 FROM event_case_history h
                   WHERE h.event_id = p_event AND h.action = 'RESPOND' AND h.actor_role = 'DEPT_USER'
                     AND h.history_id > fn_case_cycle_floor(p_event))
$$;

CREATE OR REPLACE FUNCTION fn_vcase_is_actor(p_user bigint, p_asset integer, p_vuln integer) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    WITH f AS (SELECT fn_vcase_cycle_floor(p_asset, p_vuln) AS floor_id)
    SELECT EXISTS (SELECT 1 FROM vuln_case_history h, f
                   WHERE h.asset_id = p_asset AND h.vuln_id = p_vuln AND h.actor_user_id = p_user AND h.history_id > f.floor_id
                     AND h.action IN ('RESPOND', 'REQUEST_REVIEW', 'PROPOSE_CLOSE'))
        OR EXISTS (SELECT 1 FROM vuln_case_responses r, f
                   WHERE f.floor_id = 0 AND r.asset_id = p_asset AND r.vuln_id = p_vuln AND r.app_user_id = p_user)
$$;

CREATE OR REPLACE FUNCTION fn_vcase_dept_responded(p_asset integer, p_vuln integer) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (SELECT 1 FROM vuln_case_history h
                   WHERE h.asset_id = p_asset AND h.vuln_id = p_vuln AND h.action = 'RESPOND' AND h.actor_role = 'DEPT_USER'
                     AND h.history_id > fn_vcase_cycle_floor(p_asset, p_vuln))
$$;
REVOKE EXECUTE ON FUNCTION fn_case_cycle_floor(integer), fn_vcase_cycle_floor(integer, integer) FROM PUBLIC;

-- ---------------------------------------------------------------------
-- 2. 잠금 순서: 체인 잠금 → 대상 행 → 처리 건
-- ---------------------------------------------------------------------
-- 함수 안에서 부르는 체인 잠금(트리거용 fn_audit_chain_lock() 은 V047 의 트리거 함수라 직접 부를 수 없다)
CREATE OR REPLACE FUNCTION fn_audit_chain_lock_now() RETURNS void
LANGUAGE sql VOLATILE SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT pg_advisory_xact_lock(45170047) $$;
REVOKE EXECUTE ON FUNCTION fn_audit_chain_lock_now() FROM PUBLIC;
COMMENT ON FUNCTION fn_audit_chain_lock_now() IS 'V056 감사 해시체인 잠금(트랜잭션 끝까지). 행을 SELECT … FOR UPDATE 로 잠그기 전에 부른다';

-- 감사 대상 7개 표에는 이미 문장 트리거 trg_audit_lock_*(V047·V054·V055)가 있다.
-- 감사 대상은 아니지만 그 표로 이어지는 표 4개에도 같은 트리거: 이 표의 행을 잠근 뒤에 체인을 기다리지 않게
--   asset_vulnerabilities → vuln_cases(재발견), vulnerabilities·nvd_cve_details → vuln_cases(기한 줄임), assets → 처리 건(자동 해제)
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['asset_vulnerabilities', 'vulnerabilities', 'nvd_cve_details', 'assets'] LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS %I ON %I', 'trg_audit_lock_' || t, t);
        EXECUTE format('CREATE TRIGGER %I BEFORE INSERT OR UPDATE OR DELETE ON %I '
                       'FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_chain_lock()', 'trg_audit_lock_' || t, t);
    END LOOP;
END $$;

-- 처리 동작 입구(이벤트 10 · 취약점 10): 행을 SELECT … FOR UPDATE 로 잠그기 전에. 본문은 V054·V055 그대로
CREATE OR REPLACE FUNCTION fn_case_assign(p_event integer, p_assignee bigint, p_version integer, p_note text DEFAULT NULL)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('ASSIGN', p_event, p_version, p_assignee => p_assignee, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_case_claim(p_event integer, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('CLAIM', p_event, p_version) $$;
CREATE OR REPLACE FUNCTION fn_case_start(p_event integer, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('START', p_event, p_version) $$;
CREATE OR REPLACE FUNCTION fn_case_respond(p_event integer, p_action text, p_request_id uuid, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('RESPOND', p_event, p_version, p_text => p_action, p_request_id => p_request_id) $$;
CREATE OR REPLACE FUNCTION fn_case_request_review(p_event integer, p_version integer, p_note text DEFAULT NULL)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('REQUEST_REVIEW', p_event, p_version, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_case_propose_close(p_event integer, p_reason text, p_note text, p_duplicate_of integer,
                                                 p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('PROPOSE_CLOSE', p_event, p_version, p_reason => p_reason, p_note => p_note,
                           p_duplicate_of => p_duplicate_of) $$;
CREATE OR REPLACE FUNCTION fn_case_close(p_event integer, p_version integer, p_note text DEFAULT NULL)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('CLOSE', p_event, p_version, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_case_close_now(p_event integer, p_reason text, p_note text, p_duplicate_of integer,
                                             p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('CLOSE_NOW', p_event, p_version, p_reason => p_reason, p_note => p_note,
                           p_duplicate_of => p_duplicate_of) $$;
CREATE OR REPLACE FUNCTION fn_case_send_back(p_event integer, p_note text, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('SEND_BACK', p_event, p_version, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_case_reopen(p_event integer, p_note text, p_assignee bigint, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('REOPEN', p_event, p_version, p_assignee => p_assignee, p_note => p_note) $$;

CREATE OR REPLACE FUNCTION fn_vcase_assign(p_asset integer, p_vuln integer, p_assignee bigint, p_version integer, p_note text DEFAULT NULL)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('ASSIGN', p_asset, p_vuln, p_version, p_assignee => p_assignee, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_vcase_claim(p_asset integer, p_vuln integer, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('CLAIM', p_asset, p_vuln, p_version) $$;
CREATE OR REPLACE FUNCTION fn_vcase_start(p_asset integer, p_vuln integer, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('START', p_asset, p_vuln, p_version) $$;
CREATE OR REPLACE FUNCTION fn_vcase_respond(p_asset integer, p_vuln integer, p_action text, p_request_id uuid, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('RESPOND', p_asset, p_vuln, p_version, p_text => p_action, p_request_id => p_request_id) $$;
CREATE OR REPLACE FUNCTION fn_vcase_request_review(p_asset integer, p_vuln integer, p_version integer, p_note text DEFAULT NULL)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('REQUEST_REVIEW', p_asset, p_vuln, p_version, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_vcase_propose_close(p_asset integer, p_vuln integer, p_reason text, p_note text, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('PROPOSE_CLOSE', p_asset, p_vuln, p_version, p_reason => p_reason, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_vcase_close(p_asset integer, p_vuln integer, p_version integer, p_note text DEFAULT NULL,
                                          p_accept_until date DEFAULT NULL)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('CLOSE', p_asset, p_vuln, p_version, p_note => p_note, p_accept_until => p_accept_until) $$;
CREATE OR REPLACE FUNCTION fn_vcase_close_now(p_asset integer, p_vuln integer, p_reason text, p_note text, p_version integer,
                                              p_accept_until date DEFAULT NULL)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('CLOSE_NOW', p_asset, p_vuln, p_version, p_reason => p_reason, p_note => p_note,
                            p_accept_until => p_accept_until) $$;
CREATE OR REPLACE FUNCTION fn_vcase_send_back(p_asset integer, p_vuln integer, p_note text, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('SEND_BACK', p_asset, p_vuln, p_version, p_note => p_note) $$;
CREATE OR REPLACE FUNCTION fn_vcase_reopen(p_asset integer, p_vuln integer, p_note text, p_assignee bigint, p_version integer)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('REOPEN', p_asset, p_vuln, p_version, p_assignee => p_assignee, p_note => p_note) $$;

-- 위험 수용 만료·기한 잡: 행 잠금 반복 전에. 본문은 V055 그대로
CREATE OR REPLACE FUNCTION fn_vcase_expire_acceptances(p_now timestamptz DEFAULT now())
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE r record; n integer := 0; v_due date;
BEGIN
    PERFORM fn_audit_chain_lock_now();                 -- V056: 체인 잠금 → 행 순서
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
    PERFORM fn_audit_chain_lock_now();                 -- V056
    v_expired := fn_vcase_expire_acceptances(now());
    FOR k IN SELECT av.asset_id, av.vuln_id FROM asset_vulnerabilities av JOIN vuln_cases c USING (asset_id, vuln_id)
             WHERE c.state <> 'CLOSED' ORDER BY av.asset_id, av.vuln_id FOR NO KEY UPDATE OF av LOOP
        IF fn_vcase_shrink(k.asset_id, k.vuln_id, 'recheck', fn_kst_date(now())) THEN v_shrunk := v_shrunk + 1; END IF;
    END LOOP;
    RETURN jsonb_build_object('expired', v_expired, 'shortened', v_shrunk);
END $$;

-- 관리 함수 입구(V051 본문 + 체인 잠금): 관리 잠금(45170051) → 체인 → 사용자 행(SELECT … FOR UPDATE)
CREATE OR REPLACE FUNCTION fn_admin_require()
RETURNS bigint
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_admin bigint;
BEGIN
    SELECT u.user_id INTO v_admin FROM fn_app_session_user() u WHERE u.role = 'ADMIN';
    IF v_admin IS NULL THEN
        RAISE EXCEPTION '관리자만 할 수 있습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    PERFORM pg_advisory_xact_lock(45170051);
    PERFORM fn_audit_chain_lock_now();                 -- V056: 관리 잠금 → 체인 잠금 → 사용자 행
    RETURN v_admin;
END $$;

-- @migrate:verify
\echo '################ 체인 잠금 문장 트리거 (기대: 11 — 감사 7 + 이어지는 표 4) ################'
SELECT count(*) FROM pg_trigger WHERE tgname LIKE 'trg\_audit\_lock\_%' AND NOT tgisinternal;
\echo '################ 입구 함수에 체인 잠금 (기대: 20 / 1 / 1 / 1) ################'
SELECT count(*) FILTER (WHERE p.proname ~ '^fn_v?case_(assign|claim|start|respond|request_review|propose_close|close|close_now|send_back|reopen)$'
                          AND p.prosrc LIKE '%fn_audit_chain_lock_now()%') AS apply_wrappers,
       count(*) FILTER (WHERE p.proname = 'fn_vcase_expire_acceptances' AND p.prosrc LIKE '%fn_audit_chain_lock_now()%') AS expire,
       count(*) FILTER (WHERE p.proname = 'fn_deadline_refresh' AND p.prosrc LIKE '%fn_audit_chain_lock_now()%') AS refresh,
       count(*) FILTER (WHERE p.proname = 'fn_admin_require' AND p.prosrc LIKE '%fn_audit_chain_lock_now()%') AS admin
FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public';
\echo '################ EXECUTE (기대: svc_api f f, svc_kisa_import f) ################'
SELECT has_function_privilege('svc_api', 'fn_audit_chain_lock_now()', 'EXECUTE') AS api_lock,
       has_function_privilege('svc_api', 'fn_case_cycle_floor(integer)', 'EXECUTE') AS api_floor,
       has_function_privilege('svc_kisa_import', 'fn_audit_chain_lock_now()', 'EXECUTE') AS kisa_lock;
\echo '################ 다시 열린 적 있는 건 (회차 규칙이 달라지는 건 수) ################'
SELECT (SELECT count(DISTINCT event_id) FROM event_case_history WHERE action = 'REOPEN') AS events,
       (SELECT count(*) FROM (SELECT DISTINCT asset_id, vuln_id FROM vuln_case_history WHERE action IN ('REOPEN', 'AUTO_REOPEN')) x) AS vulns;
\echo '################ 해시체인 (기대 0) ################'
SELECT count(*) FROM fn_verify_audit_chain();
