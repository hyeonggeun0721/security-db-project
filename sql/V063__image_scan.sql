-- =====================================================================
-- V063: 3-2 컨테이너 이미지 취약점 점검(Trivy) — 저장 구조 + 가져오기 함수
-- =====================================================================
-- 1) 출처 trivy_image_scan(수집) + 전용 계정 svc_image_scan. 이 계정은 fn_image_scan_import() 실행만 할 수 있다
--    (표 권한 0 — 읽기도 없음). 결과를 믿지 않고 이 함수가 형식·이미지·시각·건수를 모두 다시 확인한다.
-- 2) 자산 = 이미지 이름(태그·digest 제외) 단위. 받는 이미지는 image_scan_targets 에 적힌 것만. 자산 행은 첫 가져오기 때 만든다.
-- 3) image_scans: 성공한 점검 1회마다 한 줄(scan_runs 에도 한 줄 — 재발견·"마지막 점검에서 안 나옴"이 KISA 와 같은 규칙으로 돈다).
--    거부된 점검은 아무것도 남기지 않으므로 "사라짐" 판정에 쓰이지 않는다.
-- 4) image_findings: 이미지 × 취약점 번호 × 패키지. 높음·긴급만. 고친 버전이 없는 것도 여기에는 모두 있다.
-- 5) 처리 건(vuln_cases)은 이미지 × 취약점 번호당 하나 — 패키지 중 하나라도 고친 버전이 있을 때만
--    vulnerabilities·asset_vulnerabilities 행을 만든다(그때부터 기한). 없던 것에 고친 버전이 나오면 그 점검에서 만들어진다.
--    한 번 만든 건은 나중에 고친 버전 표시가 사라져도 계속 "발견됨"으로 갱신한다(자동 종료 없음).
-- 6) 관측값(observed_detail) = 패키지와 **설치된** 버전만, 항상 같은 순서(COLLATE "C"). 고친 버전 글자는 넣지 않는다 —
--    배포판이 고친 버전 표기만 바꿔도 오탐으로 닫은 건이 다시 열리지 않게(V055 재발견 규칙). 고친 버전은 image_findings 에 있다.
-- 7) 등급: **Trivy 가 고른 등급**(Severity, 그 출처는 severity_source — 배포판 우선, 없으면 NVD 등)을 쓴다. 배포판이 실제 빌드
--    조건을 반영하기 때문. vulnerabilities 에 이미 있는 번호(KISA·NVD·손으로 적은 것)는 아무 값도 바꾸지 않는다.
--    이 점검이 새로 만든 행(source='TRIVY')만, 등급이 바뀌면 "지금 점검에 나온 이미지 중 가장 높은 등급"으로 맞춘다
--    (올라가면 V055 규칙으로 기한이 줄고, 내려가도 기한은 늘지 않는다). CVSS 점수를 모르면 지어내지 않고 NULL.
-- 8) 잠금 순서(V056): 형식 확인 → 감사 체인 잠금 → 행. 가져오기끼리도 이 잠금으로 줄을 선다.
-- =====================================================================

BEGIN;

SELECT fn_audit_chain_lock_now();

-- ---------------------------------------------------------------------
-- 1) 계정 · 출처
-- ---------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_image_scan') THEN
        CREATE ROLE svc_image_scan;
    END IF;
END $$;
ALTER ROLE svc_image_scan WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT;
ALTER ROLE svc_image_scan CONNECTION LIMIT 2;
ALTER ROLE svc_image_scan SET statement_timeout = '120s';
ALTER ROLE svc_image_scan SET idle_in_transaction_session_timeout = '1min';
COMMENT ON ROLE svc_image_scan IS 'V063 잡 전용: import_image_scan.py. fn_image_scan_import() 실행만. 비밀번호는 secrets/pgpass';

INSERT INTO data_sources (source_code, kind, writer_role, label, description) VALUES
    ('trivy_image_scan', 'COLLECTED', 'svc_image_scan', '이미지 점검',
     'Trivy 로 compose 의 컨테이너 이미지를 점검한 결과를 scripts/import_image_scan.py 로 가져온 것(이미지 자산). 넣기는 fn_image_scan_import() 로만');

-- ---------------------------------------------------------------------
-- 2) 자산 종류 · 취약점 출처 값
-- ---------------------------------------------------------------------
ALTER TABLE assets DROP CONSTRAINT assets_asset_type_check;
ALTER TABLE assets ADD CONSTRAINT assets_asset_type_check
    CHECK (asset_type IN ('SERVER', 'NETWORK', 'APPLICATION', 'DATABASE', 'ENDPOINT', 'CONTAINER_IMAGE'));

ALTER TABLE vulnerabilities DROP CONSTRAINT chk_vuln_source;
ALTER TABLE vulnerabilities ADD CONSTRAINT chk_vuln_source CHECK (source IN ('NVD', 'SCAN', 'MANUAL', 'TRIVY'));
ALTER TABLE vulnerabilities ADD CONSTRAINT chk_vuln_trivy_ident
    CHECK (source <> 'TRIVY' OR num_nonnulls(cve_id, finding_ref) = 1);
COMMENT ON COLUMN vulnerabilities.source IS 'NVD=CVE(외부), SCAN=설정취약점 진단(KISA 등), MANUAL=수동 등록·예시, TRIVY=이미지 점검이 처음 만든 행(등급은 Trivy 가 고른 값, V063)';

-- ---------------------------------------------------------------------
-- 3) 표
-- ---------------------------------------------------------------------
CREATE TABLE image_scan_targets (
    image_name        text PRIMARY KEY CHECK (image_name ~ '^[a-z0-9]+([._/-][a-z0-9]+)*$' AND length(image_name) <= 100),
    department        varchar(50) NOT NULL REFERENCES departments (dept_name) ON UPDATE CASCADE,
    importance_level  smallint NOT NULL CHECK (importance_level BETWEEN 1 AND 5),
    asset_id          integer UNIQUE REFERENCES assets (asset_id)
);
COMMENT ON TABLE image_scan_targets IS 'V063 점검 결과를 받는 이미지(이 밖의 이미지는 가져오기가 거부). department·importance_level 은 자산을 처음 만들 때 쓴다. asset_id 는 첫 가져오기 때 채워진다';
INSERT INTO image_scan_targets (image_name, department, importance_level) VALUES
    ('security-db/api', '개발팀', 4), ('security-db/worker', '개발팀', 3), ('security-db/postgres', '인프라팀', 5);

CREATE TABLE image_scans (
    scan_run_id       integer PRIMARY KEY REFERENCES scan_runs (scan_run_id),
    asset_id          integer NOT NULL REFERENCES assets (asset_id),
    image_name        text NOT NULL REFERENCES image_scan_targets (image_name),
    image_ref         text NOT NULL,
    image_digest      text NOT NULL CHECK (image_digest ~ '^sha256:[0-9a-f]{64}$'),
    trivy_version     text NOT NULL,
    vuln_db_updated_at timestamptz NOT NULL,
    scanned_at        timestamptz NOT NULL,
    os_name           text NOT NULL,
    os_eosl           boolean NOT NULL,
    os_packages       integer NOT NULL CHECK (os_packages > 0),
    lang_packages     integer NOT NULL CHECK (lang_packages >= 0),
    cnt_findings      integer NOT NULL,
    cnt_critical      integer NOT NULL,
    cnt_high          integer NOT NULL,
    cnt_fixable       integer NOT NULL,
    cnt_unfixed       integer NOT NULL,
    payload_sha256    text NOT NULL,
    imported_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (image_name, scanned_at),
    CHECK (cnt_critical + cnt_high = cnt_fixable + cnt_unfixed)
);
CREATE INDEX idx_image_scans_asset ON image_scans (asset_id, scanned_at DESC);
COMMENT ON TABLE image_scans IS 'V063 성공한 이미지 점검 1회. cnt_findings 는 패키지 줄 수, 나머지 cnt_* 는 취약점 번호 수(높음·긴급만). 거부된 점검은 남지 않는다';
COMMENT ON COLUMN image_scans.image_digest IS '이미지 ID(설정 digest, Trivy Metadata.ImageID). 직접 빌드한 이미지는 저장소 digest 가 없다';

CREATE TABLE image_findings (
    asset_id          integer NOT NULL REFERENCES assets (asset_id),
    vuln_ref          text NOT NULL CHECK (vuln_ref ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{2,39}$'),
    pkg_type          text NOT NULL,
    pkg_name          text NOT NULL,
    installed_version text NOT NULL,
    fixed_version     text,
    fix_status        text,
    severity          text NOT NULL CHECK (severity IN ('HIGH', 'CRITICAL')),
    severity_source   text,
    cvss_score        numeric(3,1) CHECK (cvss_score BETWEEN 0 AND 10),
    title             text,
    published_date    date,
    first_seen_at     timestamptz NOT NULL,
    first_scan_run_id integer NOT NULL REFERENCES image_scans (scan_run_id),
    last_seen_at      timestamptz NOT NULL,
    last_scan_run_id  integer NOT NULL REFERENCES image_scans (scan_run_id),
    fix_first_seen_at timestamptz,
    vuln_id           integer REFERENCES vulnerabilities (vuln_id),
    PRIMARY KEY (asset_id, vuln_ref, pkg_type, pkg_name)
);
CREATE INDEX idx_image_findings_vuln ON image_findings (vuln_id) WHERE vuln_id IS NOT NULL;
CREATE INDEX idx_image_findings_ref ON image_findings (vuln_ref);
COMMENT ON TABLE image_findings IS 'V063 이미지 × 취약점 번호 × 패키지(높음·긴급만). vuln_id 가 있으면 처리 건이 있는 것, NULL 이면 고친 버전이 나온 적 없는 것. last_scan_run_id 가 그 이미지의 최신 점검이 아니면 "마지막 점검에서 안 나옴"';

-- ---------------------------------------------------------------------
-- 4) 도우미 — 밖에서 온 글자·시각
-- ---------------------------------------------------------------------
-- 제어 문자·방향 바꿈·보이지 않는 문자는 빈칸으로, 이어진 빈칸은 하나로, 길이 자르기. 빈 글자는 NULL
CREATE FUNCTION fn_ext_text(p_text text, p_max integer) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT nullif(btrim(left(btrim(regexp_replace(p_text,
        '[\s\u0001-\u001f\u007f-\u00a0\u061c\u180e\u200b-\u200f\u2028-\u202f\u2060-\u206f\ufeff\ufff9-\ufffb]+', ' ', 'g')), p_max)), '')
$$;

CREATE FUNCTION fn_image_scan_reject(p_image text, p_why text) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION '이미지 점검 결과를 거부합니다(%): %', coalesce(fn_ext_text(p_image, 100), '?'), p_why
        USING ERRCODE = 'invalid_parameter_value';
END $$;

CREATE FUNCTION fn_image_scan_time(p_image text, p_name text, p_value jsonb) RETURNS timestamptz
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE t text := p_value #>> '{}'; v timestamptz;
BEGIN
    IF jsonb_typeof(p_value) IS DISTINCT FROM 'string'
       OR t !~ '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?(Z|[+-]\d\d:\d\d)$' THEN
        PERFORM fn_image_scan_reject(p_image, p_name || ' 시각 형식이 다름');
    END IF;
    v := t::timestamptz;
    IF v > now() + interval '10 minutes' THEN
        PERFORM fn_image_scan_reject(p_image, p_name || ' 시각이 미래');
    END IF;
    RETURN v;
END $$;

-- 발견 목록: 한 줄씩 확인하고 이미지 × 번호 × 패키지로 묶는다(같은 패키지가 여러 곳에 있으면 버전을 정해진 순서로 이어 적음)
CREATE FUNCTION fn_image_scan_rows(p_image text, p_findings jsonb)
RETURNS TABLE (vuln_ref text, pkg_type text, pkg_name text, installed_version text, fixed_version text, fix_status text,
               severity text, severity_source text, cvss_score numeric, title text, published_date date)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE f jsonb; k text;
BEGIN
    IF jsonb_typeof(p_findings) IS DISTINCT FROM 'array' THEN
        PERFORM fn_image_scan_reject(p_image, 'findings 가 목록이 아님');
    END IF;
    IF jsonb_array_length(p_findings) > 20000 THEN
        PERFORM fn_image_scan_reject(p_image, '발견이 20000줄을 넘음');
    END IF;
    FOR f IN SELECT jsonb_array_elements(p_findings) LOOP
        IF jsonb_typeof(f) <> 'object' THEN PERFORM fn_image_scan_reject(p_image, '발견 형식이 다름'); END IF;
        FOREACH k IN ARRAY ARRAY['id', 'pkg_type', 'pkg_name', 'installed', 'severity'] LOOP
            IF jsonb_typeof(f -> k) IS DISTINCT FROM 'string' OR fn_ext_text(f ->> k, 200) IS NULL THEN
                PERFORM fn_image_scan_reject(p_image, '발견에 ' || k || ' 가 없음');
            END IF;
        END LOOP;
        FOREACH k IN ARRAY ARRAY['fixed', 'status', 'severity_source', 'title', 'published'] LOOP
            IF jsonb_typeof(f -> k) NOT IN ('string', 'null') THEN
                PERFORM fn_image_scan_reject(p_image, '발견의 ' || k || ' 형식이 다름');
            END IF;
        END LOOP;
        IF f ->> 'severity' NOT IN ('HIGH', 'CRITICAL') THEN
            PERFORM fn_image_scan_reject(p_image, '높음·긴급이 아닌 등급이 섞임');
        END IF;
        IF f ->> 'id' !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{2,39}$' OR f ->> 'id' ~* '^(KISA|EXAMPLE)-'
           OR (f ->> 'id' ~* '^CVE-' AND f ->> 'id' !~ '^CVE-\d{4}-\d{4,11}$') THEN
            PERFORM fn_image_scan_reject(p_image, '취약점 번호 형식이 다름');
        END IF;
        IF length(f ->> 'pkg_name') > 200 OR length(f ->> 'pkg_type') > 40 THEN      -- 묶는 기준이라 자르지 않고 거부
            PERFORM fn_image_scan_reject(p_image, '패키지 이름이 너무 김');
        END IF;
        IF f ? 'cvss' AND jsonb_typeof(f -> 'cvss') <> 'null'
           AND (jsonb_typeof(f -> 'cvss') <> 'number' OR (f ->> 'cvss')::numeric NOT BETWEEN 0 AND 10) THEN
            PERFORM fn_image_scan_reject(p_image, 'CVSS 점수가 0~10 이 아님');
        END IF;
        IF f ->> 'published' IS NOT NULL AND f ->> 'published' !~ '^\d{4}-\d\d-\d\d$' THEN
            PERFORM fn_image_scan_reject(p_image, '공개일 형식이 다름');
        END IF;
    END LOOP;
    RETURN QUERY
        WITH raw AS (
            SELECT x ->> 'id' AS ref, fn_ext_text(x ->> 'pkg_type', 40) AS ptype, fn_ext_text(x ->> 'pkg_name', 200) AS pname,
                   fn_ext_text(x ->> 'installed', 200) AS inst, fn_ext_text(x ->> 'fixed', 300) AS fixed,
                   fn_ext_text(x ->> 'status', 40) AS st, x ->> 'severity' AS sev, fn_ext_text(x ->> 'severity_source', 40) AS src,
                   (x ->> 'cvss')::numeric AS cvss, fn_ext_text(x ->> 'title', 300) AS ttl, (x ->> 'published')::date AS pub
            FROM jsonb_array_elements(p_findings) x)
        SELECT r.ref, r.ptype, r.pname,
               string_agg(DISTINCT r.inst COLLATE "C", ', ' ORDER BY r.inst COLLATE "C"),
               string_agg(DISTINCT r.fixed COLLATE "C", ', ' ORDER BY r.fixed COLLATE "C"),
               string_agg(DISTINCT r.st COLLATE "C", ', ' ORDER BY r.st COLLATE "C"),
               min(r.sev COLLATE "C"),                                 -- CRITICAL < HIGH
               (array_agg(r.src ORDER BY r.sev COLLATE "C", r.src COLLATE "C"))[1],
               max(r.cvss), min(r.ttl COLLATE "C"), min(r.pub)
        FROM raw r GROUP BY r.ref, r.ptype, r.pname;
END $$;

-- ---------------------------------------------------------------------
-- 5) 가져오기 — 전부 들어가거나 전혀 안 들어간다(하나라도 거부되면 예외 → 부른 트랜잭션 전체 취소)
-- ---------------------------------------------------------------------
-- p_batch: {"format": 1, "images": [{image, ref, digest, trivy_version, db_updated_at, scanned_at, os_name, os_eosl,
--           os_packages, lang_packages, findings: [{id, pkg_type, pkg_name, installed, fixed, status, severity, severity_source,
--           cvss, title, published}]}]}
-- p_confirm_zero: 지난번에 10건 이상이던 것이 0건이 된 이미지 중, 사람이 확인하고 받아들이는 이미지 이름
CREATE FUNCTION fn_image_scan_import(p_batch jsonb, p_confirm_zero text[] DEFAULT '{}')
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
#variable_conflict use_column
DECLARE
    c_zero_guard constant integer := 10;            -- 지난번 이 건수 이상 → 이번 0 이면 확인 요구
    c_db_max_age constant interval := '7 days';     -- 취약점 DB 가 이보다 오래되면 거부(보통 하루 여러 번 갱신된다)
    img jsonb; t image_scan_targets; prev image_scans; same image_scans;
    v_name text; v_scanned timestamptz; v_db timestamptz; v_sha text; v_run integer; v_asset integer; k text;
    v_new integer[] := '{}'; v_out jsonb := '[]'; r record; v_cases_before bigint;
BEGIN
    -- (가) 형식 — 잠그기 전에
    IF jsonb_typeof(p_batch) IS DISTINCT FROM 'object' OR p_batch -> 'format' IS DISTINCT FROM '1'::jsonb
       OR jsonb_typeof(p_batch -> 'images') IS DISTINCT FROM 'array' OR jsonb_array_length(p_batch -> 'images') = 0 THEN
        PERFORM fn_image_scan_reject(NULL, '형식이 다름(format 1, images 1개 이상)');
    END IF;
    IF (SELECT count(*) <> count(DISTINCT x ->> 'image') FROM jsonb_array_elements(p_batch -> 'images') x) THEN
        PERFORM fn_image_scan_reject(NULL, '이미지 이름이 없거나 두 번 들어 있음');
    END IF;
    FOR img IN SELECT jsonb_array_elements(p_batch -> 'images') LOOP
        v_name := img ->> 'image';
        IF NOT EXISTS (SELECT 1 FROM image_scan_targets g WHERE g.image_name = v_name) THEN
            PERFORM fn_image_scan_reject(v_name, '예상하지 않은 이미지');
        END IF;
        FOREACH k IN ARRAY ARRAY['ref', 'digest', 'trivy_version'] LOOP
            IF jsonb_typeof(img -> k) IS DISTINCT FROM 'string' OR fn_ext_text(img ->> k, 200) IS NULL THEN
                PERFORM fn_image_scan_reject(v_name, k || ' 가 없음');
            END IF;
        END LOOP;
        IF img ->> 'ref' <> v_name AND NOT starts_with(img ->> 'ref', v_name || ':') THEN
            PERFORM fn_image_scan_reject(v_name, '이미지 태그가 이름과 다름');
        END IF;
        IF img ->> 'digest' !~ '^sha256:[0-9a-f]{64}$' THEN
            PERFORM fn_image_scan_reject(v_name, 'digest 형식이 다름');
        END IF;
        IF jsonb_typeof(img -> 'os_name') IS DISTINCT FROM 'string' OR fn_ext_text(img ->> 'os_name', 80) IS NULL THEN
            PERFORM fn_image_scan_reject(v_name, 'OS 를 알아보지 못함');
        END IF;
        IF jsonb_typeof(img -> 'os_eosl') IS DISTINCT FROM 'boolean' THEN
            PERFORM fn_image_scan_reject(v_name, 'os_eosl 형식이 다름');
        END IF;
        FOREACH k IN ARRAY ARRAY['os_packages', 'lang_packages'] LOOP
            IF jsonb_typeof(img -> k) IS DISTINCT FROM 'number' OR img ->> k !~ '^\d{1,6}$' THEN
                PERFORM fn_image_scan_reject(v_name, k || ' 형식이 다름');
            END IF;
        END LOOP;
        IF (img ->> 'os_packages')::int = 0 THEN
            PERFORM fn_image_scan_reject(v_name, '결과가 비었음(OS 패키지를 하나도 못 찾음)');
        END IF;
        PERFORM fn_image_scan_time(v_name, 'scanned_at', img -> 'scanned_at');
        PERFORM fn_image_scan_time(v_name, 'db_updated_at', img -> 'db_updated_at');
        PERFORM count(*) FROM fn_image_scan_rows(v_name, img -> 'findings');
    END LOOP;

    -- (나) 체인 잠금 → 행. 여기부터 트랜잭션이 끝날 때까지 다른 처리는 기다린다
    PERFORM fn_audit_chain_lock_now();

    -- (다) 이미지마다: 지난 점검과 비교 → 점검 행 → 발견 목록
    FOR img IN SELECT x FROM jsonb_array_elements(p_batch -> 'images') x ORDER BY x ->> 'image' COLLATE "C" LOOP
        v_name := img ->> 'image';
        v_scanned := fn_image_scan_time(v_name, 'scanned_at', img -> 'scanned_at');
        v_db := fn_image_scan_time(v_name, 'db_updated_at', img -> 'db_updated_at');
        v_sha := encode(sha256(convert_to(img::text, 'UTF8')), 'hex');
        SELECT * INTO t FROM image_scan_targets g WHERE g.image_name = v_name;

        SELECT * INTO same FROM image_scans s WHERE s.image_name = v_name AND s.scanned_at = v_scanned;
        IF FOUND THEN
            IF same.payload_sha256 <> v_sha THEN
                PERFORM fn_image_scan_reject(v_name, '같은 점검 시각인데 내용이 다름');
            END IF;
            v_out := v_out || jsonb_build_object('image', v_name, 'result', 'unchanged', 'scan_run_id', same.scan_run_id);
            CONTINUE;
        END IF;
        SELECT * INTO prev FROM image_scans s WHERE s.image_name = v_name ORDER BY s.scanned_at DESC LIMIT 1;
        IF prev.scan_run_id IS NOT NULL AND prev.scanned_at > v_scanned THEN
            PERFORM fn_image_scan_reject(v_name, format('지난 점검(%s)보다 오래된 결과', prev.scanned_at));
        END IF;
        IF v_db < now() - c_db_max_age THEN
            PERFORM fn_image_scan_reject(v_name, format('취약점 DB 가 너무 오래됨(%s)', v_db));
        END IF;
        IF prev.scan_run_id IS NOT NULL AND prev.cnt_critical + prev.cnt_high >= c_zero_guard
           AND jsonb_array_length(img -> 'findings') = 0 AND NOT v_name = ANY (coalesce(p_confirm_zero, '{}')) THEN
            PERFORM fn_image_scan_reject(v_name, format('지난번 %s건이 갑자기 0건 — 점검이 잘 됐는지 보고, 맞으면 확인 옵션을 주세요',
                                                        prev.cnt_critical + prev.cnt_high));
        END IF;

        v_asset := t.asset_id;
        IF v_asset IS NULL THEN
            INSERT INTO assets (asset_name, asset_type, ip_address, department, importance_level, source_code)
            VALUES (v_name, 'CONTAINER_IMAGE', NULL, t.department, t.importance_level, 'trivy_image_scan')
            RETURNING asset_id INTO v_asset;
            UPDATE image_scan_targets g SET asset_id = v_asset WHERE g.image_name = v_name;
        END IF;

        INSERT INTO scan_runs (tool, target_asset_id, target_hostname, target_platform, target_distro, scanned_at, total_checks)
        VALUES ('Trivy image', v_asset, v_name, 'container image', fn_ext_text(img ->> 'os_name', 80), v_scanned,
                (img ->> 'os_packages')::int + (img ->> 'lang_packages')::int)
        RETURNING scan_run_id INTO v_run;

        INSERT INTO image_scans (scan_run_id, asset_id, image_name, image_ref, image_digest, trivy_version, vuln_db_updated_at,
                                 scanned_at, os_name, os_eosl, os_packages, lang_packages,
                                 cnt_findings, cnt_critical, cnt_high, cnt_fixable, cnt_unfixed, payload_sha256)
        SELECT v_run, v_asset, v_name, fn_ext_text(img ->> 'ref', 200), img ->> 'digest', fn_ext_text(img ->> 'trivy_version', 40), v_db,
               v_scanned, fn_ext_text(img ->> 'os_name', 80), (img ->> 'os_eosl')::boolean,
               (img ->> 'os_packages')::int, (img ->> 'lang_packages')::int,
               coalesce(sum(g.n), 0), count(*) FILTER (WHERE g.sev = 'CRITICAL'), count(*) FILTER (WHERE g.sev = 'HIGH'),
               count(*) FILTER (WHERE g.fixable), count(*) FILTER (WHERE NOT g.fixable), v_sha
        FROM (SELECT count(*) AS n, min(x.severity COLLATE "C") AS sev, bool_or(x.fixed_version IS NOT NULL) AS fixable
              FROM fn_image_scan_rows(v_name, img -> 'findings') x GROUP BY x.vuln_ref) g;

        INSERT INTO image_findings AS f
            (asset_id, vuln_ref, pkg_type, pkg_name, installed_version, fixed_version, fix_status, severity, severity_source, cvss_score,
             title, published_date, first_seen_at, first_scan_run_id, last_seen_at, last_scan_run_id, fix_first_seen_at)
        SELECT v_asset, x.vuln_ref, x.pkg_type, x.pkg_name, x.installed_version, x.fixed_version, x.fix_status, x.severity,
               x.severity_source, x.cvss_score, x.title, x.published_date, v_scanned, v_run, v_scanned, v_run,
               CASE WHEN x.fixed_version IS NOT NULL THEN v_scanned END
        FROM fn_image_scan_rows(v_name, img -> 'findings') x
        ON CONFLICT (asset_id, vuln_ref, pkg_type, pkg_name) DO UPDATE SET
            installed_version = EXCLUDED.installed_version, fixed_version = EXCLUDED.fixed_version, fix_status = EXCLUDED.fix_status,
            severity = EXCLUDED.severity, severity_source = EXCLUDED.severity_source, cvss_score = EXCLUDED.cvss_score,
            title = EXCLUDED.title, published_date = EXCLUDED.published_date,
            last_seen_at = EXCLUDED.last_seen_at, last_scan_run_id = EXCLUDED.last_scan_run_id,
            fix_first_seen_at = coalesce(f.fix_first_seen_at, EXCLUDED.fix_first_seen_at);

        UPDATE scan_runs s SET cnt_vuln = i.cnt_critical + i.cnt_high FROM image_scans i
        WHERE s.scan_run_id = v_run AND i.scan_run_id = v_run;
        v_new := v_new || v_run;
    END LOOP;

    -- (라) 처리 대상: 이번 점검에 나왔고, 고친 버전이 하나라도 있거나 이미 처리 건이 있는 (이미지 × 번호)
    -- 새 번호 행 — 이미 있는 번호는 어떤 값도 바꾸지 않는다
    INSERT INTO vulnerabilities (cve_id, finding_ref, description, cvss_score, severity, published_date, source)
    SELECT CASE WHEN g.vuln_ref ~ '^CVE-' THEN g.vuln_ref END, CASE WHEN g.vuln_ref !~ '^CVE-' THEN g.vuln_ref END,
           coalesce(g.ttl, g.vuln_ref), g.cvss, g.sev, g.pub, 'TRIVY'
    FROM (SELECT f.vuln_ref, min(f.title COLLATE "C") AS ttl, max(f.cvss_score) AS cvss, min(f.severity COLLATE "C") AS sev,
                 min(f.published_date) AS pub, bool_or(f.fixed_version IS NOT NULL) AS fixable
          FROM image_findings f WHERE f.last_scan_run_id = ANY (v_new) GROUP BY f.vuln_ref) g
    WHERE g.fixable
      AND NOT EXISTS (SELECT 1 FROM vulnerabilities v WHERE v.cve_id = g.vuln_ref OR v.finding_ref = g.vuln_ref)
    ORDER BY g.vuln_ref COLLATE "C";

    -- 이 점검이 만든 행의 등급만: 지금(각 이미지의 최신 점검) 나온 것 중 가장 높은 등급·점수
    UPDATE vulnerabilities v SET severity = g.sev, cvss_score = coalesce(g.cvss, v.cvss_score)
    FROM (SELECT f.vuln_ref, min(f.severity COLLATE "C") AS sev, max(f.cvss_score) AS cvss
          FROM image_findings f
          WHERE f.last_scan_run_id IN (SELECT DISTINCT ON (s.image_name) s.scan_run_id FROM image_scans s
                                       ORDER BY s.image_name, s.scanned_at DESC)
            AND f.vuln_ref IN (SELECT n.vuln_ref FROM image_findings n WHERE n.last_scan_run_id = ANY (v_new))
          GROUP BY f.vuln_ref) g
    WHERE v.source = 'TRIVY' AND (v.cve_id = g.vuln_ref OR v.finding_ref = g.vuln_ref)
      AND (v.severity, v.cvss_score) IS DISTINCT FROM (g.sev, coalesce(g.cvss, v.cvss_score));

    SELECT count(*) INTO v_cases_before FROM vuln_cases;
    FOR r IN
        SELECT f.asset_id, v.vuln_id, f.vuln_ref, max(f.last_scan_run_id) AS run_id,
               string_agg(f.pkg_type || ' ' || f.pkg_name || ' ' || f.installed_version, E'\n'
                          ORDER BY f.pkg_type COLLATE "C", f.pkg_name COLLATE "C") AS detail
        FROM image_findings f JOIN vulnerabilities v ON v.cve_id = f.vuln_ref OR v.finding_ref = f.vuln_ref
        WHERE f.last_scan_run_id = ANY (v_new)
        GROUP BY f.asset_id, v.vuln_id, f.vuln_ref
        HAVING bool_or(f.fixed_version IS NOT NULL)          -- 이미 처리 건이 있으면(패키지 이름만 바뀐 경우 포함) 계속 갱신
            OR EXISTS (SELECT 1 FROM asset_vulnerabilities o WHERE o.asset_id = f.asset_id AND o.vuln_id = v.vuln_id)
        ORDER BY f.asset_id, v.vuln_id
    LOOP
        INSERT INTO asset_vulnerabilities AS av (asset_id, vuln_id, detected_date, status, scan_run_id, observed_detail)
        VALUES (r.asset_id, r.vuln_id, fn_kst_date(now()), 'OPEN', r.run_id, r.detail)
        ON CONFLICT (asset_id, vuln_id) DO UPDATE SET          -- 상태는 V055 재발견 규칙이 정한다
            detected_date = EXCLUDED.detected_date, scan_run_id = EXCLUDED.scan_run_id, observed_detail = EXCLUDED.observed_detail;
        UPDATE image_findings f SET vuln_id = r.vuln_id
        WHERE f.asset_id = r.asset_id AND f.vuln_ref = r.vuln_ref AND f.vuln_id IS DISTINCT FROM r.vuln_id;
    END LOOP;

    FOR r IN SELECT s.*, (SELECT count(*) FROM vuln_cases c WHERE c.asset_id = s.asset_id AND c.state <> 'CLOSED') AS open_cases,
                    (SELECT count(*) FROM vuln_cases c WHERE c.asset_id = s.asset_id AND c.last_scan_run_id <> s.scan_run_id
                                                         AND c.state <> 'CLOSED') AS gone
             FROM image_scans s WHERE s.scan_run_id = ANY (v_new) ORDER BY s.scan_run_id LOOP
        v_out := v_out || jsonb_build_object('image', r.image_name, 'result', 'imported', 'scan_run_id', r.scan_run_id,
            'findings', r.cnt_findings, 'critical', r.cnt_critical, 'high', r.cnt_high, 'fixable', r.cnt_fixable,
            'unfixed', r.cnt_unfixed, 'open_cases', r.open_cases, 'open_not_in_scan', r.gone);
    END LOOP;
    RETURN jsonb_build_object('images', v_out, 'new_cases', (SELECT count(*) FROM vuln_cases) - v_cases_before);
END $$;
COMMENT ON FUNCTION fn_image_scan_import(jsonb, text[]) IS 'V063 이미지 점검 결과 가져오기(svc_image_scan 전용). 전부 들어가거나 전혀 안 들어간다. 같은 결과를 다시 넣으면 unchanged';

-- ---------------------------------------------------------------------
-- 6) 등급 비교 뷰 — 배포판 등급은 CVSS·NVD 와 다른 것이 정상이라 이미지 점검 행은 "불일치 후보"에서 뺀다
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW vw_cvss_severity_mismatch AS
SELECT 'vulnerabilities' AS source_table, v.vuln_id AS record_id,
       coalesce(v.cve_id, v.finding_ref) AS ref_code,
       v.cvss_score, v.severity AS labeled_severity, fn_cvss_band(v.cvss_score) AS expected_severity,
       abs(fn_severity_rank(v.severity) - fn_severity_rank(fn_cvss_band(v.cvss_score))) AS severity_gap
FROM vulnerabilities v
WHERE v.cvss_score IS NOT NULL AND v.severity IS DISTINCT FROM fn_cvss_band(v.cvss_score) AND v.source <> 'TRIVY'
UNION ALL
SELECT 'security_events', e.event_id,
       a.asset_name || ' / ' || coalesce(v.cve_id, v.finding_ref),
       v.cvss_score, e.severity, fn_cvss_band(v.cvss_score),
       abs(fn_severity_rank(e.severity) - fn_severity_rank(fn_cvss_band(v.cvss_score)))
FROM security_events e
JOIN vulnerabilities v ON v.vuln_id = e.vuln_id
JOIN assets a ON a.asset_id = e.asset_id
WHERE v.cvss_score IS NOT NULL AND e.severity IS DISTINCT FROM fn_cvss_band(v.cvss_score);

CREATE OR REPLACE VIEW vw_cvss_nvd_mismatch AS
SELECT v.vuln_id, v.cve_id, v.cvss_score AS our_cvss, v.severity AS our_severity,
       n.nvd_cvss_score AS nvd_cvss, n.nvd_severity, n.nvd_cvss_version,
       round(abs(v.cvss_score - n.nvd_cvss_score), 1) AS cvss_abs_diff,
       abs(fn_severity_rank(v.severity) - fn_severity_rank(n.nvd_severity)) AS severity_gap,
       n.synced_at
FROM vulnerabilities v
JOIN nvd_cve_details n ON n.cve_id = v.cve_id
WHERE n.nvd_status = 'SYNCED' AND n.nvd_cvss_score IS NOT NULL AND v.source <> 'TRIVY'
  AND (v.severity IS DISTINCT FROM n.nvd_severity OR abs(v.cvss_score - n.nvd_cvss_score) >= 0.5);

-- ---------------------------------------------------------------------
-- 7) 권한 · RLS
-- ---------------------------------------------------------------------
REVOKE EXECUTE ON FUNCTION fn_ext_text(text, integer), fn_image_scan_reject(text, text), fn_image_scan_time(text, text, jsonb),
    fn_image_scan_rows(text, jsonb), fn_image_scan_import(jsonb, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_image_scan_import(jsonb, text[]) TO svc_image_scan;

REVOKE ALL ON image_scan_targets, image_scans, image_findings FROM PUBLIC;
ALTER TABLE image_scan_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE image_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE image_findings ENABLE ROW LEVEL SECURITY;
CREATE POLICY p_image_scans_svc_api ON image_scans FOR SELECT TO svc_api
    USING (asset_id IN (SELECT fn_app_visible_asset_ids()));
CREATE POLICY p_image_findings_svc_api ON image_findings FOR SELECT TO svc_api
    USING (asset_id IN (SELECT fn_app_visible_asset_ids()));
CREATE POLICY p_image_targets_rbac ON image_scan_targets FOR SELECT TO security_admin, security_analyst, security_manager USING (true);
CREATE POLICY p_image_scans_rbac ON image_scans FOR SELECT TO security_admin, security_analyst, security_manager USING (true);
CREATE POLICY p_image_findings_rbac ON image_findings FOR SELECT TO security_admin, security_analyst, security_manager USING (true);
CREATE POLICY p_image_targets_healthcheck ON image_scan_targets FOR SELECT TO svc_healthcheck USING (true);
CREATE POLICY p_image_scans_healthcheck ON image_scans FOR SELECT TO svc_healthcheck USING (true);
GRANT SELECT ON image_scans, image_findings TO svc_api;
GRANT SELECT ON image_scan_targets, image_scans, image_findings TO security_admin, security_analyst, security_manager;
GRANT SELECT (image_name) ON image_scan_targets TO svc_healthcheck;
GRANT SELECT (image_name, scanned_at) ON image_scans TO svc_healthcheck;

COMMIT;

-- @migrate:verify
\echo '################ svc_image_scan: 가져오기 함수만 (기대: 1 / 0) ################'
SELECT (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public' AND p.prosecdef AND has_function_privilege('svc_image_scan', p.oid, 'EXECUTE')
          AND p.proname LIKE 'fn\_image%') AS import_fn,
       (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'v', 'm', 'p')
          AND has_any_column_privilege('svc_image_scan', c.oid, 'SELECT, INSERT, UPDATE')) AS tables;
\echo '################ 받는 이미지 (기대: 3 — api·worker 개발팀, postgres 인프라팀) ################'
SELECT image_name, department, importance_level, asset_id FROM image_scan_targets ORDER BY 1;
\echo '################ 새 표 RLS (기대: t t t) ################'
SELECT relname, relrowsecurity FROM pg_class WHERE relname IN ('image_scan_targets', 'image_scans', 'image_findings') ORDER BY 1;
\echo '################ 해시체인 (기대 0) ################'
SELECT count(*) FROM fn_verify_audit_chain();
