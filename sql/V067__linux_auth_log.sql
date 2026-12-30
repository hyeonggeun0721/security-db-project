-- =====================================================================
-- V067: 3-4A 리눅스 로그인 로그 — 저장, 가져오기, 규칙 4개
-- =====================================================================
-- 맥의 수집기(scripts/collect_linux_log.py)가 실습 VM edr-victim 의 로그를 SSH 로 읽고, 필요한 칸만 골라 여기로 넣는다.
-- 계정 svc_linux_log 는 함수 3개(begin · import · report)만 부를 수 있고 표에는 아무 권한이 없다(V063 svc_image_scan 과 같은 방식).
--
-- 한 트랜잭션: 줄 넣기 + 커서 옮기기 + 이벤트 만들기. 중간에 끊기면 전부 없던 일이고 다음에 같은 커서부터 다시 읽는다.
--
-- 시각(사용자 결정 2026-12-30): 원래 시각(logged_at)은 고치지 않는다. 받은 시각과 추정 범위(earliest_at ~ latest_at)를 따로 둔다.
--   맥이 잠들면 VM 의 벽시계와 monotonic 이 함께 멈추고, 재부팅하면 벽시계가 갑자기 맞는다 → 벽시계 차이 하나를 더하면 8시간 틀린다.
--   그래서 monotonic(부팅 뒤 지난 시간)만 쓴다. 멈춘 시간은 monotonic 에 안 잡히므로 실제로 지난 시간은 늘 그 이상이다:
--     가장 이른 때 = 앞 수집 시각 + (줄의 mono − 앞 수집 때 mono)
--     가장 늦은 때 = 이번 수집 시각 − (이번 수집 때 mono − 줄의 mono)
--   멈춘 적이 없으면 둘이 같고(몇 초 안), 멈췄으면 그 시간만큼 벌어진다. 켜진 채 벽시계를 맞춰도 mono 는 그대로라 영향이 없다.
--   부팅이 바뀌었으면: 옛 부팅의 줄은 새 부팅이 시작된 때보다 늦을 수 없고, 새 부팅의 줄은 옛 부팅의 마지막 줄보다 이를 수 없다.
-- 규칙은 now() 에서 거꾸로 자르지 않고 줄 사이 간격(범위)으로 본다: 확실히 안 / 애매 / 확실히 밖. 애매하면 '시각 불확실'로 만든다.
--
-- 처음 수집할 때 이미 쌓여 있던 줄은 baseline = true 로 저장만 한다(사용자 결정 2026-12-30). 규칙은 이 줄을 전혀 보지 않으므로
-- 시작 전 실패와 시작 뒤 실패가 이어서 세어지지 않는다.
-- =====================================================================

BEGIN;

-- ---------------------------------------------------------------------
-- 1) 계정 · 출처 · 실습 표시
-- ---------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_linux_log') THEN
        CREATE ROLE svc_linux_log;
    END IF;
END $$;
ALTER ROLE svc_linux_log WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT;
ALTER ROLE svc_linux_log CONNECTION LIMIT 2;
ALTER ROLE svc_linux_log SET statement_timeout = '60s';
ALTER ROLE svc_linux_log SET idle_in_transaction_session_timeout = '1min';
COMMENT ON ROLE svc_linux_log IS 'V067 잡 전용: collect_linux_log.py. fn_linux_log_begin/import/report 실행만. 비밀번호는 secrets/pgpass';

INSERT INTO data_sources (source_code, kind, writer_role, label, description) VALUES
    ('linux_auth_log', 'COLLECTED', 'svc_linux_log', '리눅스 로그인 로그',
     '실습 VM 의 로그인·sudo·su·계정 변경 로그에서 규칙으로 만든 이벤트. 넣기는 fn_linux_log_import() 로만');

ALTER TABLE assets ADD COLUMN is_lab boolean NOT NULL DEFAULT false;
COMMENT ON COLUMN assets.is_lab IS 'V067 실습용 자산. 이 자산의 이벤트에는 화면·JSON·알림에 [실습] 을 붙인다(실제로 수집했지만 회사 사고가 아님)';
GRANT SELECT (is_lab) ON assets TO svc_api, svc_alertpoll, dept_infra, dept_dev, dept_sales;

-- ---------------------------------------------------------------------
-- 2) 표
-- ---------------------------------------------------------------------
CREATE TABLE linux_log_sources (
    host             text PRIMARY KEY CHECK (host ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    department       varchar(50) NOT NULL REFERENCES departments (dept_name) ON UPDATE CASCADE,
    importance_level smallint NOT NULL CHECK (importance_level BETWEEN 1 AND 5),
    is_lab           boolean NOT NULL,
    asset_id         integer UNIQUE REFERENCES assets (asset_id)
);
COMMENT ON TABLE linux_log_sources IS 'V067 로그를 받는 서버(이 밖의 이름은 거부). 자산은 첫 가져오기 때 만들어지고 asset_id 가 채워진다';
INSERT INTO linux_log_sources (host, department, importance_level, is_lab) VALUES ('edr-victim', '인프라팀', 3, true);

CREATE TABLE linux_log_collections (
    collection_id    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host             text NOT NULL REFERENCES linux_log_sources (host),
    received_at      timestamptz NOT NULL DEFAULT now(),
    mac_before       timestamptz NOT NULL,          -- 접속하기 직전
    mac_after        timestamptz NOT NULL,          -- 첫 줄(VM 시각)을 받은 직후
    vm_now           timestamptz NOT NULL,
    clock_offset_sec numeric(12,1) NOT NULL,        -- VM − 맥. 음수면 VM 이 느림
    boot_id          text NOT NULL,
    mono_now         bigint,                        -- 그때의 monotonic(마이크로초). 구할 수 없으면 NULL
    cursor_found     boolean,                       -- NULL = 커서 없이 읽음
    truncated        boolean NOT NULL,
    baseline         boolean NOT NULL,
    n_lines          integer NOT NULL,              -- 받은 줄 = stored + ignored + own + forged + dropped + seen
    n_stored         integer NOT NULL DEFAULT 0,
    n_ignored        integer NOT NULL,              -- 쓰지 않는 종류(같은 일의 두 번째 줄 등)
    n_own            integer NOT NULL,              -- 수집기 자신의 접속
    n_forged         integer NOT NULL,              -- 일반 사용자가 꾸민 줄(내용은 저장하지 않음)
    n_dropped        integer NOT NULL,              -- 모양이 이상해 버린 줄
    n_seen           integer NOT NULL DEFAULT 0     -- 전에 이미 받은 줄(커서를 잃고 처음부터 다시 읽을 때)
);
CREATE INDEX idx_linux_collections_received ON linux_log_collections (received_at);
COMMENT ON TABLE linux_log_collections IS 'V067 성공한 수집 1회(5분마다). 받을 때마다 잰 시계 차이와 줄 수';

CREATE TABLE linux_log_state (
    host             text PRIMARY KEY REFERENCES linux_log_sources (host),
    cursor           text,
    last_sha256      text,                          -- 마지막으로 넣은 묶음(같은 묶음을 또 보내면 unchanged)
    started_at       timestamptz,                   -- 수집을 시작한 때. 이보다 앞의 줄은 baseline
    start_boot       text,
    start_mono       bigint,
    baseline_done    boolean NOT NULL DEFAULT false,
    ref_at           timestamptz,                   -- 끝까지 다 읽은 마지막 수집(추정 범위의 앞쪽 기준)
    ref_boot         text,
    ref_mono         bigint,
    last_collection_id bigint REFERENCES linux_log_collections (collection_id) ON DELETE SET NULL,
    last_ok_at       timestamptz,
    clock_offset_sec numeric(12,1),
    behind           boolean NOT NULL DEFAULT false, -- 한 번에 다 못 읽어 뒤에 더 있음
    last_attempt_at  timestamptz,
    status           text NOT NULL DEFAULT 'NEVER' CHECK (status IN ('NEVER', 'OK', 'OFF', 'ERROR')),
    status_reason    text CHECK (status_reason ~ '^[a-z0-9_]{1,40}$'),
    status_since     timestamptz
);
COMMENT ON TABLE linux_log_state IS 'V067 서버마다 수집 상태. OFF = VM 이 꺼져 있음(고장 아님), ERROR = 켜져 있는데 못 읽음';
INSERT INTO linux_log_state (host) SELECT host FROM linux_log_sources;

CREATE TABLE linux_log_seqs (
    host     text NOT NULL REFERENCES linux_log_sources (host),
    seq_id   text NOT NULL CHECK (seq_id ~ '^[0-9a-f]{32}$'),
    max_seq  numeric(20,0) NOT NULL,
    PRIMARY KEY (host, seq_id)
);
COMMENT ON TABLE linux_log_seqs IS 'V067 journald 일련번호를 어디까지 받았는지. 커서를 잃고 처음부터 다시 읽어도(오래된 줄을 우리가 이미 지웠어도) 같은 줄을 또 넣지 않는다';

CREATE TABLE linux_log_gaps (
    gap_id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host         text NOT NULL REFERENCES linux_log_sources (host),
    detected_at  timestamptz NOT NULL DEFAULT now(),
    from_at      timestamptz,                       -- 마지막으로 다 읽은 때
    to_at        timestamptz,                       -- 다시 읽힌 첫 줄(가장 늦게 잡아). 없으면 NULL
    reason       text NOT NULL CHECK (reason IN ('CURSOR_LOST'))
);
COMMENT ON TABLE linux_log_gaps IS 'V067 로그가 지워지거나 돌려져 못 받은 줄이 있을 수 있는 구간';

CREATE TABLE linux_auth_lines (
    line_id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,      -- 크기 순서 = 로그에 적힌 순서
    host           text NOT NULL REFERENCES linux_log_sources (host),
    collection_id  bigint NOT NULL REFERENCES linux_log_collections (collection_id),
    seq_id         text NOT NULL,
    seq            numeric(20,0) NOT NULL,
    boot_id        text NOT NULL,
    mono_usec      bigint NOT NULL,
    logged_at      timestamptz NOT NULL,            -- VM 이 적은 원래 시각(고치지 않음)
    received_at    timestamptz NOT NULL DEFAULT now(),
    earliest_at    timestamptz,                     -- 추정 범위. baseline 줄의 earliest_at 은 NULL(앞 수집이 없음)
    latest_at      timestamptz NOT NULL,
    time_uncertain boolean NOT NULL,                -- 범위가 1분보다 넓음
    kind           text NOT NULL CHECK (kind IN ('SSH_FAIL', 'SSH_OK', 'LOCAL_PW_FAIL', 'SUDO_FAIL', 'SU_FAIL', 'SUDO_RUN', 'SU_OK',
                                                 'ACCOUNT_NEW', 'ACCOUNT_DEL', 'GROUP_ADD', 'GROUP_DEL')),
    unknown_user   boolean NOT NULL DEFAULT false,
    addr           inet,
    account        text CHECK (length(account) <= 64),      -- 행동한 계정(SSH 는 로그인하려던 계정)
    target         text CHECK (length(target) <= 64),       -- su·sudo 의 대상 계정
    actor_gid      bigint,
    program        text CHECK (length(program) <= 200),     -- sudo 로 실행한 프로그램 경로(인자는 저장하지 않음)
    group_name     text CHECK (length(group_name) <= 64),
    exe_confirmed  boolean NOT NULL,                -- false = 금방 끝난 프로그램이라 _EXE 가 비었음(확인 안 됨)
    baseline       boolean NOT NULL,
    UNIQUE (host, seq_id, seq),
    CONSTRAINT linux_line_unknown_user_no_name CHECK (NOT unknown_user OR account IS NULL)
);
CREATE INDEX idx_linux_lines_collection ON linux_auth_lines (collection_id);
CREATE INDEX idx_linux_lines_received ON linux_auth_lines (received_at);
CREATE INDEX idx_linux_lines_gid ON linux_auth_lines (host, actor_gid, line_id) WHERE kind IN ('SUDO_FAIL', 'SU_FAIL');
COMMENT ON TABLE linux_auth_lines IS 'V067 정리한 로그 줄. 없는 아이디·명령 인자는 저장하지 않는다. LOCAL_PW_FAIL = unix_chkpwd 의 비밀번호 틀림(sudo·su 몫만)';

CREATE TABLE linux_auth_events (
    event_id        integer PRIMARY KEY REFERENCES security_events (event_id) ON DELETE CASCADE,
    host            text NOT NULL REFERENCES linux_log_sources (host),
    rule            text NOT NULL CHECK (rule IN ('SSH_BURST', 'SSH_SUCCESS', 'LOCAL_PW', 'ACCOUNT_NEW', 'ADMIN_GROUP')),
    key             text NOT NULL,
    parent_event_id integer REFERENCES security_events (event_id) ON DELETE SET NULL,   -- SSH_SUCCESS: 앞선 실패 이벤트
    time_uncertain  boolean NOT NULL,
    first_at        timestamptz NOT NULL,           -- 원래 시각
    last_at         timestamptz NOT NULL,
    earliest_at     timestamptz,                    -- 추정 범위(첫 줄의 가장 이른 때 ~ 마지막 줄의 가장 늦은 때)
    latest_at       timestamptz NOT NULL,
    n_lines         integer NOT NULL DEFAULT 0      -- 센 줄(함께 이어 둔 참고 줄은 빼고). 줄을 지운 뒤에도 남는다
);
COMMENT ON TABLE linux_auth_events IS 'V067 로그 규칙이 만든 이벤트의 근거 요약';

CREATE TABLE linux_auth_event_lines (
    event_id integer NOT NULL REFERENCES linux_auth_events (event_id) ON DELETE CASCADE,
    line_id  bigint NOT NULL REFERENCES linux_auth_lines (line_id) ON DELETE CASCADE,
    counted  boolean NOT NULL,                      -- false = 같은 실패를 다르게 적은 참고 줄(sudo·su 가 남긴 줄)
    PRIMARY KEY (event_id, line_id)
);
CREATE INDEX idx_linux_event_lines_line ON linux_auth_event_lines (line_id);

-- 규칙이 지금 어디까지 셌는지. 묶음이 어떻게 나뉘어 와도 같은 결과가 나오게 줄 하나마다 이 상태만 보고 정한다
CREATE TABLE linux_auth_streaks (
    host             text NOT NULL REFERENCES linux_log_sources (host),
    rule             text NOT NULL,
    key              text NOT NULL,
    recent           jsonb NOT NULL DEFAULT '[]',   -- 마지막 (기준 횟수 − 1)줄: [{id, b, m, lo, hi}]
    last_line        jsonb,
    qualified        boolean NOT NULL DEFAULT false,
    uncertain        boolean NOT NULL DEFAULT false,
    event_id         integer REFERENCES security_events (event_id) ON DELETE SET NULL,
    success_event_id integer REFERENCES security_events (event_id) ON DELETE SET NULL,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (host, rule, key)
);

-- ---------------------------------------------------------------------
-- 3) 규칙 기준값 — 여기 한곳에만 있다
-- ---------------------------------------------------------------------
CREATE FUNCTION fn_linux_rule(p_rule text, OUT threshold integer, OUT win interval, OUT quiet interval,
                              OUT event_type text, OUT severity text)
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT r.t, r.w, r.q, r.e, r.s FROM (VALUES
        ('SSH_BURST',   5, interval '10 minutes', interval '30 minutes', '무차별대입시도', 'MEDIUM'),    -- 규칙 1
        ('SSH_SUCCESS', 1, interval '30 minutes', interval '30 minutes', '침입시도',       'CRITICAL'),  -- 규칙 2: win = 마지막 실패 뒤
        ('LOCAL_PW',    3, interval '10 minutes', interval '30 minutes', '권한상승시도',   'MEDIUM'),    -- 규칙 3
        ('ACCOUNT_NEW', 1, interval '10 minutes', interval '30 minutes', '정책위반',       'MEDIUM'),    -- 규칙 4
        ('ADMIN_GROUP', 1, interval '10 minutes', interval '30 minutes', '권한상승시도',   'HIGH')       -- 규칙 4(등급은 아래 함수)
    ) r(rule, t, w, q, e, s) WHERE r.rule = p_rule
$$;

-- 관리자 그룹과 등급(사용자 결정 2026-12-30). 관리자 그룹이 아니면 NULL
CREATE FUNCTION fn_linux_admin_group(p_group text) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT CASE WHEN p_group IN ('sudo', 'lxd', 'docker') THEN 'HIGH' WHEN p_group = 'adm' THEN 'MEDIUM' END $$;

-- 두 줄 사이가 p_limit 안인가: 1 확실히 안, 0 애매함, -1 확실히 밖. 줄 = {b: 부팅, m: mono, lo, hi}, a 가 먼저 적힌 줄
CREATE FUNCTION fn_linux_within(a jsonb, b jsonb, p_limit interval) RETURNS integer
LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    c_slack constant interval := '5 seconds';       -- 접속하는 데 걸린 시간만큼의 오차. 이보다 좁은 범위는 확실한 것으로 본다
    v_min interval; v_max interval;
BEGIN
    v_min := greatest(interval '0', (b ->> 'lo')::timestamptz - (a ->> 'hi')::timestamptz);
    IF a ->> 'b' = b ->> 'b' THEN
        v_min := greatest(v_min, ((b ->> 'm')::bigint - (a ->> 'm')::bigint) * interval '1 microsecond');
    END IF;
    v_max := greatest(v_min, (b ->> 'hi')::timestamptz - (a ->> 'lo')::timestamptz);
    IF v_min > p_limit THEN RETURN -1; END IF;
    IF v_max <= p_limit OR v_max - v_min <= c_slack THEN RETURN 1; END IF;
    RETURN 0;
END $$;

CREATE FUNCTION fn_linux_log_reject(p_why text) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$ BEGIN RAISE EXCEPTION '리눅스 로그 묶음을 거부합니다: %', p_why USING ERRCODE = 'invalid_parameter_value'; END $$;

CREATE FUNCTION fn_linux_addr(p text) RETURNS inet
LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF p IS NULL OR p !~ '^[0-9a-fA-F.:]{2,45}$' THEN RETURN NULL; END IF;
    RETURN p::inet;
EXCEPTION WHEN invalid_text_representation THEN RETURN NULL;
END $$;

-- ---------------------------------------------------------------------
-- 4) 이벤트 하나 만들기 (안에서만)
-- ---------------------------------------------------------------------
CREATE FUNCTION fn_linux_event_new(p_host text, p_rule text, p_key text, p_severity text, p_desc text, p_line_id bigint,
                                   p_first_line bigint, p_parent integer, p_uncertain boolean) RETURNS integer
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_event integer; v_asset integer; l linux_auth_lines; f linux_auth_lines; s record;
BEGIN
    PERFORM fn_audit_chain_lock_now();              -- V056: 체인 잠금 → 행. 이벤트를 만들 때만 잡아 다른 처리를 오래 막지 않는다
    SELECT asset_id INTO v_asset FROM linux_log_sources WHERE host = p_host;
    SELECT * INTO l FROM linux_auth_lines WHERE line_id = p_line_id;
    SELECT * INTO f FROM linux_auth_lines WHERE line_id = p_first_line;
    SELECT * INTO s FROM fn_linux_rule(p_rule);
    -- detected_at 은 원래 시각. 다만 VM 시계가 빨라 앞날이면 지금으로 둔다 — 조치 시각이 탐지보다 앞설 수 없다는 규칙(V028)에
    -- 걸려 조치 등록이 막힌다. 고치지 않은 시각은 linux_auth_events·linux_auth_lines 에 있고 화면은 그것을 보여 준다
    INSERT INTO security_events (asset_id, event_type, severity, status, description, detected_at, source_code)
    VALUES (v_asset, s.event_type, coalesce(p_severity, s.severity), 'OPEN', p_desc, least(l.logged_at, now()), 'linux_auth_log')
    RETURNING event_id INTO v_event;
    INSERT INTO linux_auth_events (event_id, host, rule, key, parent_event_id, time_uncertain, first_at, last_at, earliest_at, latest_at)
    VALUES (v_event, p_host, p_rule, p_key, p_parent, p_uncertain OR l.time_uncertain, f.logged_at, l.logged_at, f.earliest_at, l.latest_at);
    RETURN v_event;
END $$;

-- ---------------------------------------------------------------------
-- 5) 규칙 — 이번 수집의 줄을 (규칙, 열쇠, 순서)대로 하나씩
-- ---------------------------------------------------------------------
CREATE FUNCTION fn_linux_rules_apply(p_collection bigint) RETURNS integer
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
#variable_conflict use_column
DECLARE
    r record; c record; ok record;
    st linux_auth_streaks; v_have boolean := false;
    v_open boolean; v_ok_open boolean;                          -- 지금 이벤트의 처리 건이 아직 열려 있는가
    v_j jsonb; v_gap integer; v_w integer; v_new integer := 0; v_ids bigint[]; v_desc text; v_sev text;
    e_ids integer[] := '{}'; l_ids bigint[] := '{}'; l_cnt boolean[] := '{}';       -- 이벤트에 이을 줄(끝에 한 번에)
BEGIN
    SELECT * INTO ok FROM fn_linux_rule('SSH_SUCCESS');
    FOR r IN
        SELECT x.* FROM (
            SELECT l.line_id, l.host, l.kind, l.addr, l.account, l.group_name, l.actor_gid,
                   jsonb_build_object('id', l.line_id, 'b', l.boot_id, 'm', l.mono_usec, 'lo', l.earliest_at, 'hi', l.latest_at) AS j,
                   CASE WHEN l.kind IN ('SSH_FAIL', 'SSH_OK') AND l.addr IS NOT NULL THEN 'SSH_BURST'
                        WHEN l.kind IN ('LOCAL_PW_FAIL', 'SUDO_FAIL', 'SU_FAIL') AND l.actor_gid IS NOT NULL THEN 'LOCAL_PW'
                        WHEN l.kind = 'ACCOUNT_NEW' THEN 'ACCOUNT_NEW'
                        WHEN l.kind = 'GROUP_ADD' AND fn_linux_admin_group(l.group_name) IS NOT NULL THEN 'ADMIN_GROUP' END AS rule,
                   CASE WHEN l.kind IN ('SSH_FAIL', 'SSH_OK') THEN host(l.addr)
                        WHEN l.kind IN ('LOCAL_PW_FAIL', 'SUDO_FAIL', 'SU_FAIL') THEN l.actor_gid::text
                        WHEN l.kind = 'ACCOUNT_NEW' THEN l.account
                        ELSE l.account || ':' || l.group_name END AS key
            FROM linux_auth_lines l WHERE l.collection_id = p_collection AND NOT l.baseline) x
        WHERE x.rule IS NOT NULL AND x.key IS NOT NULL
        ORDER BY x.rule, x.key, x.line_id
    LOOP
        IF NOT v_have OR (st.rule, st.key) IS DISTINCT FROM (r.rule, r.key) THEN
            IF v_have THEN
                INSERT INTO linux_auth_streaks SELECT st.* ON CONFLICT (host, rule, key) DO UPDATE SET recent = EXCLUDED.recent,
                    last_line = EXCLUDED.last_line, qualified = EXCLUDED.qualified, uncertain = EXCLUDED.uncertain,
                    event_id = EXCLUDED.event_id, success_event_id = EXCLUDED.success_event_id, updated_at = now();
            END IF;
            SELECT * INTO st FROM linux_auth_streaks s WHERE s.host = r.host AND s.rule = r.rule AND s.key = r.key;
            IF NOT FOUND THEN
                st := ROW(r.host, r.rule, r.key, '[]'::jsonb, NULL, false, false, NULL, NULL, now())::linux_auth_streaks;
            END IF;
            v_have := true;
            SELECT * INTO c FROM fn_linux_rule(r.rule);
            v_open := EXISTS (SELECT 1 FROM event_cases k WHERE k.event_id = st.event_id AND k.state <> 'CLOSED');
            v_ok_open := EXISTS (SELECT 1 FROM event_cases k WHERE k.event_id = st.success_event_id AND k.state <> 'CLOSED');
        END IF;
        v_j := r.j;

        -- 참고 줄(sudo·su 가 스스로 남긴 줄): 세지 않는다. 같은 실패가 unix_chkpwd 줄로 이미 세어졌다
        IF r.kind IN ('SUDO_FAIL', 'SU_FAIL') THEN
            IF st.qualified AND v_open AND fn_linux_within(st.last_line, v_j, c.quiet) >= 0 THEN
                e_ids := e_ids || st.event_id; l_ids := l_ids || r.line_id; l_cnt := l_cnt || false;
            END IF;
            CONTINUE;
        END IF;

        -- 규칙 2: 규칙 1에 걸린 주소가 마지막 실패 뒤 30분 안에 성공
        IF r.kind = 'SSH_OK' THEN
            IF st.qualified THEN
                v_gap := fn_linux_within(st.last_line, v_j, ok.win);
                IF v_gap >= 0 THEN
                    IF NOT v_ok_open THEN
                        st.success_event_id := fn_linux_event_new(r.host, 'SSH_SUCCESS', r.key, NULL,
                            format('로그인 실패가 이어진 주소 %s 에서 마지막 실패 뒤 30분 안에 로그인에 성공했습니다.', r.key),
                            r.line_id, r.line_id, st.event_id, v_gap = 0 OR st.uncertain);
                        v_ok_open := true; v_new := v_new + 1;
                    END IF;
                    e_ids := e_ids || st.success_event_id; l_ids := l_ids || r.line_id; l_cnt := l_cnt || true;
                END IF;
            END IF;
            CONTINUE;
        END IF;

        -- 여기부터 세는 줄(실패·계정 생성·그룹 추가). 30분 조용했으면 앞의 것은 끝났다
        v_gap := 1;
        IF st.last_line IS NOT NULL THEN
            v_gap := fn_linux_within(st.last_line, v_j, c.quiet);
            IF v_gap < 0 THEN
                st.recent := '[]'; st.qualified := false; st.uncertain := false; st.event_id := NULL; st.success_event_id := NULL;
                v_open := false; v_ok_open := false;
            END IF;
        END IF;

        v_ids := NULL;
        IF st.qualified AND v_open THEN
            v_ids := ARRAY[r.line_id];
        ELSE
            IF st.qualified THEN                                 -- 이어지는 중인데 건이 이미 종료됨 → 새 이벤트
                v_w := CASE WHEN v_gap = 0 THEN 0 ELSE 1 END;
                v_ids := ARRAY[r.line_id];
            ELSIF jsonb_array_length(st.recent) >= c.threshold - 1 THEN
                v_w := CASE WHEN c.threshold = 1 THEN 1 ELSE fn_linux_within(st.recent -> 0, v_j, c.win) END;
                IF v_w >= 0 THEN
                    SELECT coalesce(array_agg((q ->> 'id')::bigint ORDER BY (q ->> 'id')::bigint), '{}') || r.line_id INTO v_ids
                    FROM jsonb_array_elements(st.recent) q;
                END IF;
            END IF;
            IF v_ids IS NOT NULL THEN
                v_sev := NULL;
                CASE r.rule
                    WHEN 'SSH_BURST' THEN
                        v_desc := format('주소 %s 에서 로그인 실패가 10분 안에 5회 이상 이어졌습니다.', r.key);
                    WHEN 'LOCAL_PW' THEN
                        v_desc := format('한 계정(그룹 번호 %s)의 sudo·su 비밀번호 실패가 10분 안에 3회 이상 이어졌습니다.', r.key);
                    WHEN 'ACCOUNT_NEW' THEN
                        v_desc := format('새 계정 %s 이(가) 만들어졌습니다.', r.account);
                    ELSE
                        v_sev := fn_linux_admin_group(r.group_name);
                        v_desc := format('계정 %s 이(가) 관리자 권한이 있는 그룹 %s 에 추가됐습니다.', r.account, r.group_name);
                END CASE;
                st.event_id := fn_linux_event_new(r.host, r.rule, r.key, v_sev, v_desc, r.line_id, v_ids[1], NULL, v_w = 0);
                st.qualified := true; st.uncertain := v_w = 0; v_open := true; v_new := v_new + 1;
                st.success_event_id := NULL; v_ok_open := false;
                IF r.rule = 'LOCAL_PW' THEN                      -- 앞서 지나간 참고 줄도 잇는다
                    SELECT e_ids || coalesce(array_agg(st.event_id), '{}'), l_ids || coalesce(array_agg(l.line_id), '{}'),
                           l_cnt || coalesce(array_agg(false), '{}')
                      INTO e_ids, l_ids, l_cnt
                      FROM linux_auth_lines l
                     WHERE l.host = r.host AND l.actor_gid = r.actor_gid AND l.kind IN ('SUDO_FAIL', 'SU_FAIL') AND NOT l.baseline
                       AND l.line_id > v_ids[1] AND l.line_id < r.line_id;
                END IF;
            END IF;
        END IF;
        IF v_ids IS NOT NULL THEN
            e_ids := e_ids || array_fill(st.event_id, ARRAY[cardinality(v_ids)]);
            l_ids := l_ids || v_ids;
            l_cnt := l_cnt || array_fill(true, ARRAY[cardinality(v_ids)]);
        END IF;

        st.last_line := v_j;
        IF c.threshold > 1 THEN
            st.recent := st.recent || v_j;
            IF jsonb_array_length(st.recent) > c.threshold - 1 THEN st.recent := st.recent - 0; END IF;
        END IF;
    END LOOP;
    IF v_have THEN
        INSERT INTO linux_auth_streaks SELECT st.* ON CONFLICT (host, rule, key) DO UPDATE SET recent = EXCLUDED.recent,
            last_line = EXCLUDED.last_line, qualified = EXCLUDED.qualified, uncertain = EXCLUDED.uncertain,
            event_id = EXCLUDED.event_id, success_event_id = EXCLUDED.success_event_id, updated_at = now();
    END IF;

    WITH added AS (
        INSERT INTO linux_auth_event_lines (event_id, line_id, counted)
        SELECT * FROM unnest(e_ids, l_ids, l_cnt) ON CONFLICT DO NOTHING RETURNING event_id, line_id, counted),
    g AS (
        SELECT a.event_id, count(*) AS n, max(a.line_id) AS last_id FROM added a WHERE a.counted GROUP BY a.event_id)
    UPDATE linux_auth_events e SET n_lines = e.n_lines + g.n, last_at = l.logged_at, latest_at = l.latest_at
    FROM g JOIN linux_auth_lines l ON l.line_id = g.last_id WHERE e.event_id = g.event_id;
    RETURN v_new;
END $$;

-- ---------------------------------------------------------------------
-- 6) 수집기가 부르는 함수 3개
-- ---------------------------------------------------------------------
CREATE FUNCTION fn_linux_log_begin(p_host text) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v jsonb;
BEGIN
    SELECT jsonb_build_object('cursor', s.cursor, 'started', s.started_at IS NOT NULL) INTO v FROM linux_log_state s WHERE s.host = p_host;
    IF v IS NULL THEN PERFORM fn_linux_log_reject('등록하지 않은 서버'); END IF;
    RETURN v;
END $$;
COMMENT ON FUNCTION fn_linux_log_begin(text) IS 'V067 수집 시작: 어디까지 받았는지(커서). svc_linux_log 전용';

-- p: {format:1, host, mac_before, mac_after(ISO), vm_now_usec, boot_id, mono_now(null 가능), cursor_in, cursor_found, truncated, cursor_out,
--     n_lines, n_ignored, n_own, n_forged, n_dropped, seq_max:{일련번호 묶음: 가장 큰 번호}, lines:[{seq_id, seq, boot, mono, wall, kind, …}]}
CREATE FUNCTION fn_linux_log_import(p jsonb) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
#variable_conflict use_column
DECLARE
    c_max_lines constant integer := 5000;           -- logread 의 한 번 상한과 같다
    c_wide constant interval := '1 minute';         -- 추정 범위가 이보다 넓으면 '시각 불확실'
    c_cursor constant text := '^s=[0-9a-f]{32};i=[0-9a-f]{1,16};b=[0-9a-f]{32};m=[0-9a-f]{1,16};t=[0-9a-f]{1,16};x=[0-9a-f]{1,16}$';
    st linux_log_state; v_host text := p ->> 'host'; k text; v_sha text; v_coll bigint; v_asset integer;
    v_before timestamptz; v_after timestamptz; v_vm timestamptz; v_boot text := p ->> 'boot_id'; v_mono bigint;
    v_first boolean; v_base boolean; v_trunc boolean; v_stored integer; v_seen integer; v_sent integer; v_new integer := 0;
    v_ref_at timestamptz; v_ref_boot text; v_ref_mono bigint; v_old_end timestamptz; v_live_from bigint; v_to timestamptz;
    c_iso constant text := '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?(Z|[+-]\d\d:\d\d)$';
BEGIN
    -- (가) 겉모양
    IF jsonb_typeof(p) IS DISTINCT FROM 'object' OR p -> 'format' IS DISTINCT FROM '1'::jsonb
       OR jsonb_typeof(p -> 'lines') IS DISTINCT FROM 'array' OR jsonb_typeof(p -> 'seq_max') IS DISTINCT FROM 'object' THEN
        PERFORM fn_linux_log_reject('형식이 다름');
    END IF;
    IF jsonb_array_length(p -> 'lines') > c_max_lines THEN PERFORM fn_linux_log_reject('줄이 너무 많음'); END IF;
    FOREACH k IN ARRAY ARRAY['n_lines', 'n_ignored', 'n_own', 'n_forged', 'n_dropped'] LOOP
        IF jsonb_typeof(p -> k) IS DISTINCT FROM 'number' OR p ->> k !~ '^\d{1,6}$' THEN PERFORM fn_linux_log_reject(k || ' 형식'); END IF;
    END LOOP;
    IF coalesce(p ->> 'mac_before', '') !~ c_iso OR coalesce(p ->> 'mac_after', '') !~ c_iso
       OR coalesce(p ->> 'vm_now_usec', '') !~ '^\d{15,16}$' OR coalesce(v_boot, '') !~ '^[0-9a-f]{32}$'
       OR coalesce(p ->> 'mono_now', '0') !~ '^\d{1,16}$' OR jsonb_typeof(p -> 'truncated') IS DISTINCT FROM 'boolean'
       OR coalesce(jsonb_typeof(p -> 'cursor_found'), 'null') NOT IN ('boolean', 'null')
       OR (p ->> 'cursor_out' IS NOT NULL AND p ->> 'cursor_out' !~ c_cursor) THEN
        PERFORM fn_linux_log_reject('머리 값의 형식이 다름');
    END IF;
    IF EXISTS (SELECT 1 FROM jsonb_each_text(p -> 'seq_max') q WHERE q.key !~ '^[0-9a-f]{32}$' OR coalesce(q.value, '') !~ '^\d{1,20}$') THEN
        PERFORM fn_linux_log_reject('일련번호 형식이 다름');
    END IF;
    v_before := (p ->> 'mac_before')::timestamptz; v_after := (p ->> 'mac_after')::timestamptz;
    v_mono := (p ->> 'mono_now')::bigint; v_trunc := (p ->> 'truncated')::boolean;
    v_vm := timestamptz 'epoch' + (p ->> 'vm_now_usec')::bigint * interval '1 microsecond';
    IF v_after < v_before OR v_after - v_before > interval '2 minutes' OR abs(extract(epoch FROM v_after - clock_timestamp())) > 600 THEN
        PERFORM fn_linux_log_reject('맥의 시각이 맞지 않음(DB 시각과 10분 넘게 차이 나거나 접속이 너무 오래 걸림)');
    END IF;

    -- (나) 서버마다 한 번에 하나
    SELECT * INTO st FROM linux_log_state s WHERE s.host = v_host FOR UPDATE;
    IF NOT FOUND THEN PERFORM fn_linux_log_reject('등록하지 않은 서버'); END IF;
    v_sha := encode(sha256(convert_to(p::text, 'UTF8')), 'hex');
    IF st.last_sha256 = v_sha THEN
        RETURN jsonb_build_object('result', 'unchanged', 'stored', 0, 'events', 0);
    END IF;
    IF p ->> 'cursor_in' IS DISTINCT FROM st.cursor THEN
        PERFORM fn_linux_log_reject('이어 읽은 자리가 지금 저장된 자리와 다름(다른 실행이 먼저 넣음)');
    END IF;
    IF (st.cursor IS NULL) <> (p ->> 'cursor_found' IS NULL) THEN PERFORM fn_linux_log_reject('cursor_found 가 맞지 않음'); END IF;
    v_first := st.started_at IS NULL;
    IF (p ->> 'n_lines')::int = 0 AND v_first THEN
        PERFORM fn_linux_log_reject('처음 읽는데 0줄 — 로그가 없는 것이 아니라 저널을 못 읽은 것일 수 있음');
    END IF;
    IF (p ->> 'n_lines')::int > 0 AND p ->> 'cursor_out' IS NULL THEN PERFORM fn_linux_log_reject('줄이 있는데 새 자리가 없음'); END IF;

    -- (다) 자산(처음 한 번) · 시작점
    SELECT asset_id INTO v_asset FROM linux_log_sources WHERE host = v_host;
    IF v_asset IS NULL THEN
        PERFORM fn_audit_chain_lock_now();
        INSERT INTO assets (asset_name, asset_type, ip_address, department, importance_level, source_code, is_lab)
        SELECT g.host, 'SERVER', NULL, g.department, g.importance_level, 'linux_auth_log', g.is_lab FROM linux_log_sources g WHERE g.host = v_host
        RETURNING asset_id INTO v_asset;
        UPDATE linux_log_sources SET asset_id = v_asset WHERE host = v_host;
    END IF;
    IF v_first THEN
        st.started_at := v_after; st.start_boot := v_boot; st.start_mono := v_mono;
        st.ref_at := v_before; st.ref_boot := v_boot; st.ref_mono := v_mono;
    END IF;
    v_base := NOT st.baseline_done;
    v_ref_at := st.ref_at; v_ref_boot := st.ref_boot; v_ref_mono := st.ref_mono;

    INSERT INTO linux_log_collections (host, mac_before, mac_after, vm_now, clock_offset_sec, boot_id, mono_now, cursor_found, truncated,
                                       baseline, n_lines, n_ignored, n_own, n_forged, n_dropped)
    VALUES (v_host, v_before, v_after, v_vm, round(extract(epoch FROM v_vm - v_after), 1), v_boot, v_mono, (p ->> 'cursor_found')::boolean,
            v_trunc, v_base, (p ->> 'n_lines')::int, (p ->> 'n_ignored')::int, (p ->> 'n_own')::int, (p ->> 'n_forged')::int, (p ->> 'n_dropped')::int)
    RETURNING collection_id INTO v_coll;

    -- (라) 줄. 모양이 이상한 줄은 그 줄만 버린다(한 줄 때문에 다음부터 계속 못 받는 일이 없게)
    -- 다시 읽은 줄(전에 받은 번호 이하)은 뺀다. 순서는 일련번호로 — 묶음 안에서 순서가 바뀌어 와도 같다
    WITH raw AS (
        SELECT q.ord, q.x ->> 'seq_id' AS seq_id, (q.x ->> 'seq')::numeric AS seq, q.x ->> 'boot' AS boot, (q.x ->> 'mono')::bigint AS mono,
               timestamptz 'epoch' + (q.x ->> 'wall')::bigint * interval '1 microsecond' AS wall, q.x ->> 'kind' AS kind,
               coalesce((q.x ->> 'unknown_user')::boolean, false) AS unk, fn_linux_addr(q.x ->> 'addr') AS addr,
               fn_ext_text(q.x ->> 'account', 64) AS account, fn_ext_text(q.x ->> 'target', 64) AS target, (q.x ->> 'gid')::bigint AS gid,
               fn_ext_text(q.x ->> 'program', 200) AS program, fn_ext_text(q.x ->> 'group', 64) AS grp,
               coalesce((q.x ->> 'exe_confirmed')::boolean, false) AS exe
        FROM jsonb_array_elements(p -> 'lines') WITH ORDINALITY q(x, ord)
        WHERE CASE WHEN jsonb_typeof(q.x) = 'object' THEN
                   coalesce(q.x ->> 'seq_id', '') ~ '^[0-9a-f]{32}$' AND coalesce(q.x ->> 'seq', '') ~ '^\d{1,20}$'
                   AND coalesce(q.x ->> 'boot', '') ~ '^[0-9a-f]{32}$' AND coalesce(q.x ->> 'mono', '') ~ '^\d{1,16}$'
                   AND coalesce(q.x ->> 'wall', '') ~ '^\d{15,16}$' AND coalesce(q.x ->> 'gid', '0') ~ '^\d{1,10}$'
                   AND coalesce(q.x ->> 'unknown_user', 'false') IN ('true', 'false')
                   AND coalesce(q.x ->> 'exe_confirmed', 'false') IN ('true', 'false')
                   AND NOT (coalesce(q.x ->> 'unknown_user', 'false') = 'true' AND q.x ->> 'account' IS NOT NULL)
                   AND coalesce(q.x ->> 'kind', '') IN ('SSH_FAIL', 'SSH_OK', 'LOCAL_PW_FAIL', 'SUDO_FAIL', 'SU_FAIL', 'SUDO_RUN', 'SU_OK',
                                                        'ACCOUNT_NEW', 'ACCOUNT_DEL', 'GROUP_ADD', 'GROUP_DEL') ELSE false END),
    fresh AS (
        SELECT DISTINCT ON (r.seq_id, r.seq) r.* FROM raw r LEFT JOIN linux_log_seqs s ON s.host = v_host AND s.seq_id = r.seq_id
        WHERE s.max_seq IS NULL OR r.seq > s.max_seq ORDER BY r.seq_id, r.seq, r.ord),
    m AS (
        SELECT f.*, min(f.ord) OVER (PARTITION BY f.seq_id) AS seq_ord, max(f.mono) OVER (PARTITION BY f.boot) AS boot_end,
               max(f.mono) FILTER (WHERE f.boot = v_ref_boot) OVER () AS ref_boot_end
        FROM fresh f),
    t AS (
        SELECT m.*,
            CASE WHEN v_ref_mono IS NULL THEN v_ref_at
                 WHEN m.boot = v_ref_boot THEN v_ref_at + (m.mono - v_ref_mono) * interval '1 microsecond'
                 ELSE v_ref_at + (greatest(coalesce(m.ref_boot_end, v_ref_mono) - v_ref_mono, 0) + m.mono) * interval '1 microsecond' END AS lo,
            CASE WHEN v_mono IS NULL THEN v_after
                 WHEN m.boot = v_boot THEN v_after - (v_mono - m.mono) * interval '1 microsecond'
                 ELSE v_after - (v_mono + m.boot_end - m.mono) * interval '1 microsecond' END AS hi
        FROM m),
    ins AS (
        INSERT INTO linux_auth_lines (host, collection_id, seq_id, seq, boot_id, mono_usec, logged_at, earliest_at, latest_at, time_uncertain,
                                      kind, unknown_user, addr, account, target, actor_gid, program, group_name, exe_confirmed, baseline)
        SELECT v_host, v_coll, t.seq_id, t.seq, t.boot, t.mono, t.wall,
               CASE WHEN b.base THEN NULL ELSE least(t.lo, t.hi) END, greatest(t.lo, t.hi),
               NOT b.base AND greatest(t.lo, t.hi) - least(t.lo, t.hi) > c_wide,
               t.kind, t.unk, t.addr, t.account, t.target, t.gid, t.program, t.grp, t.exe, b.base
        FROM t CROSS JOIN LATERAL (SELECT v_base AND NOT coalesce(NOT v_first AND t.boot = st.start_boot AND t.mono > st.start_mono, false) AS base) b
        ORDER BY t.seq_ord, t.seq
        ON CONFLICT (host, seq_id, seq) DO NOTHING RETURNING 1)
    SELECT (SELECT count(*) FROM ins), (SELECT count(*) FROM raw) - (SELECT count(*) FROM fresh), (SELECT count(*) FROM raw)
      INTO v_stored, v_seen, v_sent;
    UPDATE linux_log_collections SET n_stored = v_stored, n_seen = v_seen,
           n_dropped = n_dropped + jsonb_array_length(p -> 'lines') - v_sent WHERE collection_id = v_coll;

    -- (마) 빠진 구간
    IF (p ->> 'cursor_found')::boolean IS FALSE THEN
        SELECT l.latest_at INTO v_to FROM linux_auth_lines l WHERE l.collection_id = v_coll ORDER BY l.line_id LIMIT 1;
        INSERT INTO linux_log_gaps (host, from_at, to_at, reason) VALUES (v_host, v_ref_at, v_to, 'CURSOR_LOST');
    END IF;

    -- (바) 규칙
    v_new := fn_linux_rules_apply(v_coll);

    -- (사) 자리 옮기기. 커서를 잃었는데 읽힌 줄도 없으면 커서를 비워 다음에 처음부터 읽는다(같은 빠진 구간을 되풀이해 적지 않게)
    INSERT INTO linux_log_seqs AS s (host, seq_id, max_seq) SELECT v_host, q.key, q.value::numeric FROM jsonb_each_text(p -> 'seq_max') q
    ON CONFLICT (host, seq_id) DO UPDATE SET max_seq = greatest(s.max_seq, EXCLUDED.max_seq);
    UPDATE linux_log_state s SET
        cursor = coalesce(p ->> 'cursor_out', CASE WHEN (p ->> 'cursor_found')::boolean IS FALSE THEN NULL ELSE s.cursor END),
        last_sha256 = v_sha, started_at = st.started_at, start_boot = st.start_boot, start_mono = st.start_mono,
        baseline_done = s.baseline_done OR NOT v_trunc,
        ref_at = CASE WHEN v_trunc THEN st.ref_at ELSE v_before END, ref_boot = CASE WHEN v_trunc THEN st.ref_boot ELSE v_boot END,
        ref_mono = CASE WHEN v_trunc THEN st.ref_mono ELSE v_mono END,
        last_collection_id = v_coll, last_ok_at = now(), last_attempt_at = now(), behind = v_trunc,
        clock_offset_sec = round(extract(epoch FROM v_vm - v_after), 1),
        status = 'OK', status_reason = NULL, status_since = CASE WHEN s.status = 'OK' THEN s.status_since ELSE now() END
    WHERE s.host = v_host;
    RETURN jsonb_build_object('result', 'imported', 'stored', v_stored, 'seen', v_seen, 'baseline', v_base, 'events', v_new);
END $$;
COMMENT ON FUNCTION fn_linux_log_import(jsonb) IS 'V067 로그 묶음 넣기 + 커서 옮기기 + 규칙(한 트랜잭션). svc_linux_log 전용';

CREATE FUNCTION fn_linux_log_report(p_host text, p_status text, p_reason text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF p_status NOT IN ('OFF', 'ERROR') OR p_status IS NULL OR coalesce(p_reason, '') !~ '^[a-z0-9_]{1,40}$' THEN
        PERFORM fn_linux_log_reject('상태 값이 다름');
    END IF;
    UPDATE linux_log_state SET status_since = CASE WHEN status = p_status THEN status_since ELSE now() END,
           status = p_status, status_reason = p_reason, last_attempt_at = now() WHERE host = p_host;
    IF NOT FOUND THEN PERFORM fn_linux_log_reject('등록하지 않은 서버'); END IF;
END $$;
COMMENT ON FUNCTION fn_linux_log_report(text, text, text) IS 'V067 못 읽은 이유 남기기: OFF(VM 꺼짐, 고장 아님) · ERROR(켜져 있는데 못 읽음). 커서는 그대로. svc_linux_log 전용';

-- ---------------------------------------------------------------------
-- 7) 권한 — 넣기는 함수로만, 읽기는 볼 수 있는 자산만
-- ---------------------------------------------------------------------
REVOKE EXECUTE ON FUNCTION fn_linux_rule(text), fn_linux_admin_group(text), fn_linux_within(jsonb, jsonb, interval), fn_linux_log_reject(text),
    fn_linux_addr(text), fn_linux_event_new(text, text, text, text, text, bigint, bigint, integer, boolean), fn_linux_rules_apply(bigint),
    fn_linux_log_begin(text), fn_linux_log_import(jsonb), fn_linux_log_report(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_linux_log_begin(text), fn_linux_log_import(jsonb), fn_linux_log_report(text, text, text) TO svc_linux_log;

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['linux_log_sources', 'linux_log_collections', 'linux_log_state', 'linux_log_seqs', 'linux_log_gaps',
                             'linux_auth_lines', 'linux_auth_events', 'linux_auth_event_lines', 'linux_auth_streaks'] LOOP
        EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    END LOOP;
    FOREACH t IN ARRAY ARRAY['linux_log_sources', 'linux_log_collections', 'linux_log_gaps', 'linux_auth_lines', 'linux_auth_events',
                             'linux_auth_event_lines'] LOOP
        EXECUTE format('CREATE POLICY p_%s_rbac ON %I FOR SELECT TO security_admin, security_analyst, security_manager USING (true)', t, t);
        EXECUTE format('GRANT SELECT ON %I TO security_admin, security_analyst, security_manager', t);
    END LOOP;
END $$;

CREATE POLICY p_linux_sources_api ON linux_log_sources FOR SELECT TO svc_api
    USING (asset_id IN (SELECT fn_app_visible_asset_ids() AS fn_app_visible_asset_ids));
CREATE POLICY p_linux_state_api ON linux_log_state FOR SELECT TO svc_api USING (host IN (SELECT s.host FROM linux_log_sources s));
CREATE POLICY p_linux_collections_api ON linux_log_collections FOR SELECT TO svc_api USING (host IN (SELECT s.host FROM linux_log_sources s));
CREATE POLICY p_linux_gaps_api ON linux_log_gaps FOR SELECT TO svc_api USING (host IN (SELECT s.host FROM linux_log_sources s));
CREATE POLICY p_linux_lines_api ON linux_auth_lines FOR SELECT TO svc_api USING (host IN (SELECT s.host FROM linux_log_sources s));
CREATE POLICY p_linux_events_api ON linux_auth_events FOR SELECT TO svc_api USING (host IN (SELECT s.host FROM linux_log_sources s));
CREATE POLICY p_linux_event_lines_api ON linux_auth_event_lines FOR SELECT TO svc_api
    USING (event_id IN (SELECT e.event_id FROM linux_auth_events e));
GRANT SELECT ON linux_log_sources, linux_log_gaps, linux_auth_lines, linux_auth_events, linux_auth_event_lines TO svc_api;
GRANT SELECT (collection_id, host, received_at, clock_offset_sec, truncated, baseline, n_lines, n_stored, n_ignored, n_own, n_forged, n_dropped, n_seen)
    ON linux_log_collections TO svc_api;
GRANT SELECT (host, started_at, last_collection_id, last_ok_at, clock_offset_sec, behind, last_attempt_at, status, status_reason, status_since)
    ON linux_log_state TO svc_api, svc_healthcheck;
CREATE POLICY p_linux_state_health ON linux_log_state FOR SELECT TO svc_healthcheck USING (true);
-- 알림(규칙 2): 규칙·불확실 표시만
CREATE POLICY p_linux_events_alert ON linux_auth_events FOR SELECT TO svc_alertpoll USING (true);
GRANT SELECT (event_id, rule, time_uncertain) ON linux_auth_events TO svc_alertpoll;
GRANT SELECT (ingested_at) ON security_events TO svc_alertpoll;

-- ---------------------------------------------------------------------
-- 8) 보존 — 90일(하한, V060 방식). 근거가 된 줄은 그 처리 건이 열려 있거나 종료한 지 90일이 안 됐으면 남긴다
-- ---------------------------------------------------------------------
CREATE FUNCTION fn_purge_linux_log(p_retention interval DEFAULT interval '90 days') RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE n bigint; v_cut timestamptz;
BEGIN
    IF p_retention IS NULL OR p_retention < interval '90 days' THEN
        RAISE EXCEPTION '리눅스 로그 보존 기간은 90일 이상이어야 합니다(받은 값 %)', p_retention USING ERRCODE = 'invalid_parameter_value';
    END IF;
    v_cut := now() - p_retention;
    DELETE FROM linux_auth_lines l WHERE l.received_at < v_cut
       AND NOT EXISTS (SELECT 1 FROM linux_auth_event_lines x JOIN event_cases c ON c.event_id = x.event_id
                       WHERE x.line_id = l.line_id AND (c.state <> 'CLOSED' OR coalesce(c.closed_at, now()) >= v_cut));
    GET DIAGNOSTICS n = ROW_COUNT;
    DELETE FROM linux_log_collections c WHERE c.received_at < v_cut
       AND NOT EXISTS (SELECT 1 FROM linux_auth_lines l WHERE l.collection_id = c.collection_id)
       AND NOT EXISTS (SELECT 1 FROM linux_log_state s WHERE s.last_collection_id = c.collection_id);
    DELETE FROM linux_auth_streaks WHERE updated_at < v_cut;
    RETURN n;
END $$;
REVOKE EXECUTE ON FUNCTION fn_purge_linux_log(interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_purge_linux_log(interval) TO svc_maintenance;

COMMIT;

-- @migrate:verify
\echo '################ 권한 (기대: 함수 3개 t t t, 규칙 함수 f, 표 읽기 f) ################'
SELECT has_function_privilege('svc_linux_log', 'fn_linux_log_begin(text)', 'EXECUTE') AS f_begin,
       has_function_privilege('svc_linux_log', 'fn_linux_log_import(jsonb)', 'EXECUTE') AS f_import,
       has_function_privilege('svc_linux_log', 'fn_linux_log_report(text, text, text)', 'EXECUTE') AS f_report,
       has_function_privilege('svc_linux_log', 'fn_linux_rules_apply(bigint)', 'EXECUTE') AS f_rules,
       has_table_privilege('svc_linux_log', 'linux_auth_lines', 'SELECT') AS t_lines;
\echo '################ 상태 (기대: edr-victim NEVER, 자산은 아직 없음) ################'
SELECT s.host, s.status, g.asset_id FROM linux_log_state s JOIN linux_log_sources g USING (host);
