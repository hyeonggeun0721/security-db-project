-- =====================================================================
-- V061: 3-1 데이터 출처 구분 — 수집(실제) / 예시 / 합성
-- =====================================================================
-- 왜: 지금까지 합성은 설명이 '[SIM]' 으로 시작하는지로만 구분했고, 나머지를 "실제 이벤트"라고 불렀다.
--     그 42건은 V001(4)·V009(26)·V034(12)에서 손으로 적어 넣은 예시다(V007 의 6건은 같은 파일 안에서 ROLLBACK).
--     실제로 수집한 보안 이벤트는 0건이다. 이 파일부터 출처를 칸으로 적는다.
--
-- 1) data_sources: 출처 목록. 출처마다 종류(kind)가 하나 — COLLECTED(수집·실제) / EXAMPLE(예시) / SYNTHETIC(합성).
--    writer_role = 이 출처로 넣을 수 있는 유일한 DB 계정(NULL = 아무도 못 넣음, superuser·마이그레이션만).
--    목록은 바꾸거나 지울 수 없다(트리거) — 바꿀 것은 새 마이그레이션으로 새 출처를 더한다.
-- 2) security_events.source_code / assets.source_code: NOT NULL + data_sources 참조, **기본값 없음**
--    (출처를 안 적으면 실패한다. 조용히 '실제'가 되지 않는다).
--    채우는 방법: 열을 상수 기본값과 함께 추가(PG 11+ 는 행을 다시 쓰지 않고 트리거도 돌지 않는다) → 소수 쪽만 UPDATE
--    → 기본값 제거. 이벤트는 기본값 = 합성(3,8xx 행, 감사 로그에 남지 않음), 예시 42행만 UPDATE(감사 로그 42행,
--    changed_by = 마이그레이션 실행 계정). 자산은 감사 대상이 아니라 UPDATE 1행(KISA 대상)도 감사 로그에 남지 않는다.
--    분류 기준이 하나라도 어긋나면(알려진 42건 밖의 비합성 이벤트, 알려진 14개 밖의 비KISA 자산) RAISE → 전체 ROLLBACK.
-- 3) 넣은 뒤 출처는 바꿀 수 없다(BEFORE UPDATE 트리거, superuser 포함).
-- 4) 넣는 계정은 자기 출처로만(BEFORE INSERT 트리거: superuser 가 아니면 current_user = writer_role).
--    svc_event_ingest 정책은 합성 출처 + '[SIM]' 설명 둘 다 요구한다. 앞으로의 수집 계정도 data_sources 에 writer_role 로 적는다.
-- 5) 이벤트 처리 기한은 종류가 COLLECTED 인 것만(글자 비교 제거). 기존 건의 기한은 바꾸지 않는다(INSERT 트리거만 바꿈).
-- 6) security_events.ingested_at: DB 에 들어온 시각(기본 now()). 헬스체크가 "임베딩 안 된 새 이벤트가 오래 남았는가"를
--    본다(3-1 C). V061 이전 행은 V061 적용 시각이 들어간다(진짜 입력 시각이 아님 — 열 설명에 적음).
-- 7) 자산×취약점: scan_run_id 가 있으면 실제 점검 결과(scan_runs), 없으면 손으로 적은 예시 → 새 칸 없이 그대로 쓴다.
-- 8) 읽기 권한은 화면·잡이 필요한 만큼만. 잠금 순서(V056: 감사 체인 잠금 → 행)는 그대로 — 새 트리거는 잠그지 않는다.
-- =====================================================================

BEGIN;

-- ---------------------------------------------------------------------
-- 1) 출처 목록
-- ---------------------------------------------------------------------
CREATE TABLE data_sources (
    source_code  text PRIMARY KEY CHECK (source_code ~ '^[a-z][a-z0-9_]{1,39}$'),
    kind         text NOT NULL CHECK (kind IN ('COLLECTED', 'EXAMPLE', 'SYNTHETIC')),
    writer_role  name,
    label        text NOT NULL CHECK (length(label) BETWEEN 1 AND 40),
    description  text NOT NULL CHECK (length(description) BETWEEN 1 AND 400),
    created_at   timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE data_sources IS 'V061 데이터 출처. kind: COLLECTED(수집·실제)/EXAMPLE(손으로 적은 예시)/SYNTHETIC(합성). writer_role = 이 출처로 넣을 수 있는 유일한 계정(NULL = superuser 만). 바꾸거나 지울 수 없음';

INSERT INTO data_sources (source_code, kind, writer_role, label, description) VALUES
    ('example_seed', 'EXAMPLE', NULL, '예시',
     '마이그레이션으로 손으로 적어 넣은 예시(이벤트: V001·V009·V034, 자산: V001·V009). 실제로 일어나거나 수집한 것이 아님'),
    ('synthetic_generator', 'SYNTHETIC', 'svc_event_ingest', '합성',
     'scripts/generate_synthetic_events.py 가 만든 합성 이벤트(설명이 [SIM] 으로 시작). 화면·성능 시험용'),
    ('kisa_u_scan', 'COLLECTED', 'svc_kisa_import', 'KISA 점검',
     'KISA-U 스캐너(kisa_scanner.py) 결과를 scripts/import_kisa_results.py 로 가져온 것(점검 대상 자산)');

CREATE FUNCTION fn_data_sources_frozen() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION '출처 목록(data_sources)은 바꾸거나 지울 수 없습니다 — 새 마이그레이션으로 새 출처를 더하세요'
        USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER trg_data_sources_frozen BEFORE UPDATE OR DELETE ON data_sources
    FOR EACH ROW EXECUTE FUNCTION fn_data_sources_frozen();
CREATE TRIGGER trg_data_sources_frozen_truncate BEFORE TRUNCATE ON data_sources
    FOR EACH STATEMENT EXECUTE FUNCTION fn_data_sources_frozen();

-- ---------------------------------------------------------------------
-- 2) 이벤트 출처 — 상수 기본값으로 추가(행 재작성·트리거 없음) → 예시만 UPDATE → 기본값 제거
-- ---------------------------------------------------------------------
ALTER TABLE security_events
    ADD COLUMN source_code text NOT NULL DEFAULT 'synthetic_generator' REFERENCES data_sources (source_code),
    ADD COLUMN ingested_at timestamptz NOT NULL DEFAULT now();
COMMENT ON COLUMN security_events.source_code IS 'V061 출처(data_sources). 기본값 없음 — 넣을 때 반드시 적는다. 넣은 뒤 바꿀 수 없음';
COMMENT ON COLUMN security_events.ingested_at IS 'V061 DB 에 들어온 시각. V061 이전 행은 V061 적용 시각(실제 입력 시각 아님)';

CREATE TEMP TABLE _v061_example_keys (event_type text, detected_at timestamptz) ON COMMIT DROP;
INSERT INTO _v061_example_keys VALUES
    ('침입시도', TIMESTAMPTZ '2025-02-02 09:15:00+09'),
    ('비정상접근', TIMESTAMPTZ '2025-04-26 14:20:00+09'),
    ('권한상승시도', TIMESTAMPTZ '2025-05-16 03:40:00+09'),
    ('악성코드탐지', TIMESTAMPTZ '2025-06-01 11:00:00+09'),
    ('웹취약점스캔', TIMESTAMPTZ '2025-03-01 10:00:00+09'),
    ('스팸대량수신', TIMESTAMPTZ '2025-04-05 08:30:00+09'),
    ('무차별대입시도', TIMESTAMPTZ '2025-04-12 19:20:00+09'),
    ('악성코드탐지', TIMESTAMPTZ '2025-04-20 13:00:00+09'),
    ('비정상접근', TIMESTAMPTZ '2025-05-03 04:10:00+09'),
    ('피싱메일보고', TIMESTAMPTZ '2025-05-15 09:45:00+09'),
    ('비정상접근', TIMESTAMPTZ '2025-05-28 16:30:00+09'),
    ('권한상승시도', TIMESTAMPTZ '2025-06-08 11:15:00+09'),
    ('악성코드탐지', TIMESTAMPTZ '2025-06-22 14:50:00+09'),
    ('정책위반', TIMESTAMPTZ '2025-07-01 17:00:00+09'),
    ('로그위변조시도', TIMESTAMPTZ '2025-07-19 03:25:00+09'),
    ('악성코드탐지', TIMESTAMPTZ '2025-07-30 12:00:00+09'),
    ('웹취약점스캔', TIMESTAMPTZ '2025-08-02 15:30:00+09'),
    ('비정상접근', TIMESTAMPTZ '2025-08-14 02:05:00+09'),
    ('비정상접근', TIMESTAMPTZ '2025-08-14 02:32:00+09'),
    ('권한상승시도', TIMESTAMPTZ '2025-08-14 03:01:00+09'),
    ('침입시도', TIMESTAMPTZ '2025-08-14 03:20:00+09'),
    ('비정상접근', TIMESTAMPTZ '2025-08-14 03:55:00+09'),
    ('권한상승시도', TIMESTAMPTZ '2025-08-14 04:18:00+09'),
    ('데이터유출시도', TIMESTAMPTZ '2025-08-14 04:47:00+09'),
    ('비정상접근', TIMESTAMPTZ '2025-08-14 05:20:00+09'),
    ('비정상접근', TIMESTAMPTZ '2025-09-01 22:10:00+09'),
    ('권한상승시도', TIMESTAMPTZ '2025-09-01 22:38:00+09'),
    ('침입시도', TIMESTAMPTZ '2025-09-01 23:05:00+09'),
    ('비정상접근', TIMESTAMPTZ '2025-09-01 23:29:00+09'),
    ('비정상접근', TIMESTAMPTZ '2025-09-01 23:50:00+09'),
    ('악성코드탐지', TIMESTAMPTZ '2026-08-25 08:40:00+09'),
    ('권한상승시도', TIMESTAMPTZ '2026-08-25 11:20:00+09'),
    ('악성코드탐지', TIMESTAMPTZ '2026-08-25 14:05:00+09'),
    ('피싱메일보고', TIMESTAMPTZ '2026-08-30 10:15:00+09'),
    ('비정상접근', TIMESTAMPTZ '2026-08-31 03:30:00+09'),
    ('비정상접근', TIMESTAMPTZ '2026-09-02 16:45:00+09'),
    ('정책위반', TIMESTAMPTZ '2026-09-03 11:00:00+09'),
    ('악성코드탐지', TIMESTAMPTZ '2026-09-05 09:30:00+09'),
    ('웹취약점스캔', TIMESTAMPTZ '2026-09-01 22:10:00+09'),
    ('무차별대입시도', TIMESTAMPTZ '2026-09-04 02:50:00+09'),
    ('정책위반', TIMESTAMPTZ '2026-09-06 13:20:00+09'),
    ('로그위변조시도', TIMESTAMPTZ '2026-09-07 19:40:00+09')
;

DO $$
DECLARE v_bad int; v_unmatched int; v_ex int;
BEGIN
    -- 합성: 설명이 '[SIM]' 으로 시작 — 그 밖의 행은 반드시 알려진 예시 42건 중 하나여야 한다
    SELECT count(*) INTO v_bad FROM security_events e
    WHERE coalesce(e.description, '') NOT LIKE '[SIM]%'
      AND NOT EXISTS (SELECT 1 FROM _v061_example_keys k WHERE k.event_type = e.event_type AND k.detected_at = e.detected_at);
    IF v_bad > 0 THEN
        RAISE EXCEPTION 'V061: 합성도 알려진 예시도 아닌 이벤트 %건 — 출처를 정할 수 없어 멈춥니다', v_bad;
    END IF;
    SELECT count(*) INTO v_ex FROM security_events WHERE coalesce(description, '') NOT LIKE '[SIM]%';
    SELECT count(*) INTO v_unmatched FROM (
        SELECT k.event_type, k.detected_at FROM _v061_example_keys k
        JOIN security_events e ON e.event_type = k.event_type AND e.detected_at = k.detected_at
                              AND coalesce(e.description, '') NOT LIKE '[SIM]%'
        GROUP BY 1, 2 HAVING count(*) > 1) d;
    IF v_unmatched > 0 OR v_ex > 42 THEN
        RAISE EXCEPTION 'V061: 예시 후보가 겹치거나 42건을 넘음(후보 %, 겹침 %) — 멈춥니다', v_ex, v_unmatched;
    END IF;
END $$;

UPDATE security_events SET source_code = 'example_seed'
WHERE coalesce(description, '') NOT LIKE '[SIM]%';

ALTER TABLE security_events ALTER COLUMN source_code DROP DEFAULT;

-- ---------------------------------------------------------------------
-- 3) 자산 출처 — 예시 14개(V001·V009 이름) / KISA 점검 대상(scan_runs 가 가리키는 자산)
-- ---------------------------------------------------------------------
ALTER TABLE assets ADD COLUMN source_code text NOT NULL DEFAULT 'example_seed' REFERENCES data_sources (source_code);
COMMENT ON COLUMN assets.source_code IS 'V061 출처(data_sources). 기본값 없음. 넣은 뒤 바꿀 수 없음';

DO $$
DECLARE v_bad int;
BEGIN
    SELECT count(*) INTO v_bad FROM assets a
    WHERE a.asset_name NOT IN ('웹서버-01', '사내DB서버', '사용자포털', '방화벽-메인', '직원노트북-023', '메일서버-01',
                               'VPN게이트웨이', '결제API서버', '백업스토리지', '인사관리시스템', '재무DB서버',
                               '개발자워크스테이션-07', '콜센터단말-14', '로그수집서버')
      AND NOT EXISTS (SELECT 1 FROM scan_runs r WHERE r.target_asset_id = a.asset_id AND r.tool LIKE 'KISA-U%');
    IF v_bad > 0 THEN
        RAISE EXCEPTION 'V061: 예시도 KISA 점검 대상도 아닌 자산 %개 — 출처를 정할 수 없어 멈춥니다', v_bad;
    END IF;
END $$;

UPDATE assets a SET source_code = 'kisa_u_scan'
WHERE EXISTS (SELECT 1 FROM scan_runs r WHERE r.target_asset_id = a.asset_id AND r.tool LIKE 'KISA-U%')
  AND a.asset_name NOT IN ('웹서버-01', '사내DB서버', '사용자포털', '방화벽-메인', '직원노트북-023', '메일서버-01',
                           'VPN게이트웨이', '결제API서버', '백업스토리지', '인사관리시스템', '재무DB서버',
                           '개발자워크스테이션-07', '콜센터단말-14', '로그수집서버');

ALTER TABLE assets ALTER COLUMN source_code DROP DEFAULT;

-- ---------------------------------------------------------------------
-- 4) 출처는 넣은 뒤 바꿀 수 없다 / 넣는 계정은 자기 출처로만
-- ---------------------------------------------------------------------
CREATE FUNCTION fn_source_immutable() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION '출처(source_code)는 넣은 뒤 바꿀 수 없습니다(%)', TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER trg_events_source_immutable BEFORE UPDATE OF source_code ON security_events
    FOR EACH ROW WHEN (OLD.source_code IS DISTINCT FROM NEW.source_code) EXECUTE FUNCTION fn_source_immutable();
CREATE TRIGGER trg_assets_source_immutable BEFORE UPDATE OF source_code ON assets
    FOR EACH ROW WHEN (OLD.source_code IS DISTINCT FROM NEW.source_code) EXECUTE FUNCTION fn_source_immutable();

-- SECURITY INVOKER: current_user 가 실제로 넣는 계정이어야 하므로(정의자 함수면 소유자가 된다).
CREATE FUNCTION fn_source_writer_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_writer name; v_found boolean;
BEGIN
    IF (SELECT r.rolsuper FROM pg_roles r WHERE r.rolname = current_user) THEN
        RETURN NEW;
    END IF;
    SELECT true, s.writer_role INTO v_found, v_writer FROM data_sources s WHERE s.source_code = NEW.source_code;
    IF NOT coalesce(v_found, false) THEN
        RAISE EXCEPTION '출처(source_code)를 적어야 합니다: %', coalesce(NEW.source_code, 'NULL')
            USING ERRCODE = 'not_null_violation';
    END IF;
    IF v_writer IS NULL OR v_writer <> current_user THEN
        RAISE EXCEPTION '% 계정은 출처 % 로 넣을 수 없습니다', current_user, NEW.source_code
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER trg_events_source_writer BEFORE INSERT ON security_events
    FOR EACH ROW EXECUTE FUNCTION fn_source_writer_guard();
CREATE TRIGGER trg_assets_source_writer BEFORE INSERT ON assets
    FOR EACH ROW EXECUTE FUNCTION fn_source_writer_guard();

DROP POLICY p_events_svc_ingest ON security_events;
CREATE POLICY p_events_svc_ingest ON security_events FOR INSERT TO svc_event_ingest
    WITH CHECK (source_code = 'synthetic_generator' AND description LIKE '[SIM]%');

-- ---------------------------------------------------------------------
-- 5) 처리 기한은 종류가 COLLECTED 인 이벤트만(새로 들어오는 것부터. 기존 기한은 그대로)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_case_deadline_on_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE v_sev text; v_kind text;
BEGIN
    IF NEW.state <> 'NEW' OR NEW.legacy THEN RETURN NEW; END IF;
    SELECT e.severity, s.kind INTO v_sev, v_kind
    FROM security_events e JOIN data_sources s ON s.source_code = e.source_code
    WHERE e.event_id = NEW.event_id;
    IF v_kind IS DISTINCT FROM 'COLLECTED' THEN RETURN NEW; END IF;
    NEW.has_deadline := true;
    NEW.cycle_opened_at := now();
    NEW.due_period := fn_deadline_period('EVENT', v_sev);
    NEW.due_severity := v_sev;
    NEW.due_at := NEW.cycle_opened_at + NEW.due_period;
    RETURN NEW;
END $$;
COMMENT ON COLUMN event_cases.has_deadline IS 'V055 기한 대상. V061 부터 새 건은 출처 종류가 COLLECTED 인 것만. 예시·합성·V055 이전·legacy 는 false';

-- ---------------------------------------------------------------------
-- 6) 읽기·쓰기 권한(필요한 만큼만)
-- ---------------------------------------------------------------------
REVOKE ALL ON data_sources FROM PUBLIC;
GRANT SELECT ON data_sources TO svc_api, svc_alertpoll, svc_threatlink, svc_healthcheck, svc_dashboard,
                                svc_event_ingest, svc_kisa_import, security_admin;
GRANT SELECT (source_code) ON security_events TO svc_api, svc_alertpoll, svc_threatlink, svc_dashboard;
GRANT SELECT (ingested_at, embedding) ON security_events TO svc_healthcheck;
GRANT SELECT (source_code) ON assets TO svc_api;
GRANT SELECT (event_id) ON responses TO svc_dashboard;   -- 대시보드: 합성 이벤트의 대응을 출처로 가린다
GRANT INSERT (source_code) ON assets TO svc_kisa_import;

COMMIT;

-- =====================================================================
-- 검증 (BEGIN..ROLLBACK, DB 무관·미영속)
-- =====================================================================
BEGIN;
\echo '################ 출처별 건수 (기대: 예시 = 비합성, 합성 = [SIM]) ################'
SELECT s.kind, e.source_code, count(*) AS events,
       count(*) FILTER (WHERE coalesce(e.description, '') LIKE '[SIM]%') AS sim_text
FROM security_events e JOIN data_sources s USING (source_code) GROUP BY 1, 2 ORDER BY 1, 2;
SELECT source_code, count(*) AS assets FROM assets GROUP BY 1 ORDER BY 1;
\echo '################ 막혀야 하는 것 (기대: 모두 거부) ################'
DO $$
DECLARE v_id int; ok boolean;
BEGIN
    SELECT event_id INTO v_id FROM security_events ORDER BY event_id LIMIT 1;
    BEGIN UPDATE security_events SET source_code = 'kisa_u_scan' WHERE event_id = v_id; ok := true;
    EXCEPTION WHEN insufficient_privilege THEN ok := false; END;
    IF ok THEN RAISE EXCEPTION '출처 바꾸기가 통과함'; END IF;
    BEGIN UPDATE data_sources SET kind = 'COLLECTED' WHERE source_code = 'example_seed'; ok := true;
    EXCEPTION WHEN insufficient_privilege THEN ok := false; END;
    IF ok THEN RAISE EXCEPTION '출처 목록 바꾸기가 통과함'; END IF;
    BEGIN INSERT INTO security_events (asset_id, event_type, severity, description)
          SELECT asset_id, (SELECT event_type_name FROM event_types LIMIT 1), 'LOW', 'x' FROM assets LIMIT 1; ok := true;
    EXCEPTION WHEN not_null_violation THEN ok := false; END;
    IF ok THEN RAISE EXCEPTION '출처 없이 넣기가 통과함'; END IF;
    RAISE NOTICE '거부 3가지 확인';
END $$;
SELECT 'svc_event_ingest 정책' AS what, pg_get_expr(polwithcheck, polrelid) AS with_check
FROM pg_policy WHERE polname = 'p_events_svc_ingest';
ROLLBACK;
