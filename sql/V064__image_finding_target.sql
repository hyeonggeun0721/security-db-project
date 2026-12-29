-- =====================================================================
-- V064: 3-2C-1 이미지 점검 — 프로그램(Trivy Target) 구분
-- =====================================================================
-- 왜: V063 의 발견 목록 키는 이미지 × 번호 × 패키지 종류 × 패키지 이름이라, 같은 Go 표준 라이브러리(stdlib)가 두 프로그램
--     (예: postgres 이미지의 gosu·supercronic)에 들어 있으면 한 줄로 묶이고 화면에서 어느 프로그램의 것인지 알 수 없다.
--
-- 1) image_findings.pkg_target: **언어 패키지**만 Trivy Target(예: usr/local/bin/gosu)을 저장하고 키에 넣는다.
--    OS 패키지는 '' — OS 패키지의 Target 은 이미지 태그·OS 버전이 들어간 글자라 키로 쓰면 버전만 바뀌어도 새 발견이 된다.
-- 2) 이미 있는 줄 중 언어 패키지(그 이미지의 OS 배포판 이름과 종류가 다른 줄)는 경로를 모르므로 target_pending = true.
--    다음에 같은 (번호·종류·이름)이 경로와 함께 들어오면 **옮겨 적는다**(adopt): 경로마다 새 줄을 만들되 처음 발견 시각·처음 점검·
--    처리 건 연결(vuln_id)을 그대로 가져가고, 옛 줄은 지운다 → 옛 줄이 "마지막 점검에서 안 나옴"으로 남지 않는다.
--    경로와 함께 다시 나오지 않은 옛 줄은 그대로 남는다(정말 사라진 것이므로 "안 나옴"이 맞다).
-- 3) 이미 넣은 점검을 경로와 함께 **다시** 넣으면(내용이 경로만 다르면) 새 점검 회차를 만들지 않고 경로만 채운다(targets_filled).
--    경로를 뺀 내용의 해시가 저장된 해시와 같아야 한다. 다른 것이 하나라도 다르면 지금처럼 거부한다.
-- 4) 관측값(observed_detail)은 예전과 **같은 글자**로 만든다 — 패키지(종류·이름)마다 설치 버전을 경로와 관계없이 모아 정해진 순서로.
--    경로 칸이 생겼다고 오탐으로 닫은 건이 다시 열리지 않게(V055 재발견 규칙).
-- 5) image_scans.cnt_findings(줄 수)는 앞으로 경로별로 센다(같은 번호가 두 프로그램에 있으면 2줄).
-- =====================================================================

BEGIN;

SELECT fn_audit_chain_lock_now();      -- V056 잠금 순서: 체인 → 행

ALTER TABLE image_findings ADD COLUMN pkg_target text NOT NULL DEFAULT '' CHECK (length(pkg_target) <= 200);
ALTER TABLE image_findings ADD COLUMN target_pending boolean NOT NULL DEFAULT false;
ALTER TABLE image_findings ADD CONSTRAINT image_findings_pending_shape CHECK (NOT target_pending OR pkg_target = '');
COMMENT ON COLUMN image_findings.pkg_target IS 'V064 언어 패키지가 들어 있는 곳(Trivy Target, 예: usr/local/bin/gosu). OS 패키지는 빈 글자';
COMMENT ON COLUMN image_findings.target_pending IS 'V064 이전에 들어온 언어 패키지 줄 — 경로를 아직 모름. 경로와 함께 다시 들어오면 옮겨 적고 지운다';

UPDATE image_findings f SET target_pending = true
WHERE f.pkg_type IS DISTINCT FROM (SELECT split_part(s.os_name, ' ', 1) FROM image_scans s
                                   WHERE s.asset_id = f.asset_id ORDER BY s.scanned_at DESC LIMIT 1);

ALTER TABLE image_findings DROP CONSTRAINT image_findings_pkey;
ALTER TABLE image_findings ADD PRIMARY KEY (asset_id, vuln_ref, pkg_type, pkg_name, pkg_target);

-- ---------------------------------------------------------------------
-- 발견 목록 읽기: target(선택) 을 받아 이미지 × 번호 × 패키지 × 경로로 묶는다
-- ---------------------------------------------------------------------
DROP FUNCTION fn_image_scan_rows(text, jsonb);
CREATE FUNCTION fn_image_scan_rows(p_image text, p_findings jsonb)
RETURNS TABLE (vuln_ref text, pkg_type text, pkg_name text, pkg_target text, installed_version text, fixed_version text,
               fix_status text, severity text, severity_source text, cvss_score numeric, title text, published_date date)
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
        FOREACH k IN ARRAY ARRAY['fixed', 'status', 'severity_source', 'title', 'published', 'target'] LOOP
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
        IF length(f ->> 'pkg_name') > 200 OR length(f ->> 'pkg_type') > 40 OR length(f ->> 'target') > 200 THEN  -- 묶는 기준이라 자르지 않고 거부
            PERFORM fn_image_scan_reject(p_image, '패키지 이름이나 경로가 너무 김');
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
                   coalesce(fn_ext_text(x ->> 'target', 200), '') AS tgt,
                   fn_ext_text(x ->> 'installed', 200) AS inst, fn_ext_text(x ->> 'fixed', 300) AS fixed,
                   fn_ext_text(x ->> 'status', 40) AS st, x ->> 'severity' AS sev, fn_ext_text(x ->> 'severity_source', 40) AS src,
                   (x ->> 'cvss')::numeric AS cvss, fn_ext_text(x ->> 'title', 300) AS ttl, (x ->> 'published')::date AS pub
            FROM jsonb_array_elements(p_findings) x)
        SELECT r.ref, r.ptype, r.pname, r.tgt,
               string_agg(DISTINCT r.inst COLLATE "C", ', ' ORDER BY r.inst COLLATE "C"),
               string_agg(DISTINCT r.fixed COLLATE "C", ', ' ORDER BY r.fixed COLLATE "C"),
               string_agg(DISTINCT r.st COLLATE "C", ', ' ORDER BY r.st COLLATE "C"),
               min(r.sev COLLATE "C"),                                 -- CRITICAL < HIGH
               (array_agg(r.src ORDER BY r.sev COLLATE "C", r.src COLLATE "C"))[1],
               max(r.cvss), min(r.ttl COLLATE "C"), min(r.pub)
        FROM raw r GROUP BY r.ref, r.ptype, r.pname, r.tgt;
END $$;

-- 경로를 뺀 내용의 해시(V063 때와 같은 계산) — 같은 점검을 경로와 함께 다시 넣었는지 알아보는 데 쓴다
CREATE FUNCTION fn_image_scan_sha_without_target(p_img jsonb) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT encode(sha256(convert_to(jsonb_set(p_img, '{findings}',
        coalesce((SELECT jsonb_agg(CASE WHEN jsonb_typeof(x) = 'object' THEN x - 'target' ELSE x END ORDER BY o)
                  FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_img -> 'findings') = 'array' THEN p_img -> 'findings'
                                                 ELSE '[]'::jsonb END) WITH ORDINALITY t(x, o)), '[]'::jsonb))::text, 'UTF8')), 'hex')
$$;

-- 경로를 모르는 옛 줄을 경로가 있는 줄로 옮겨 적는다. 처음 발견·처음 점검·마지막 점검·처리 건 연결은 옛 줄 값 그대로
CREATE FUNCTION fn_image_scan_adopt(p_asset integer, p_image text, p_findings jsonb) RETURNS integer
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE n integer;
BEGIN
    CREATE TEMP TABLE _adopt_x ON COMMIT DROP AS
        SELECT * FROM fn_image_scan_rows(p_image, p_findings) x WHERE x.pkg_target <> '';
    CREATE TEMP TABLE _adopt_l ON COMMIT DROP AS
        SELECT f.* FROM image_findings f
        WHERE f.asset_id = p_asset AND f.target_pending
          AND EXISTS (SELECT 1 FROM _adopt_x x WHERE x.vuln_ref = f.vuln_ref AND x.pkg_type = f.pkg_type AND x.pkg_name = f.pkg_name);
    INSERT INTO image_findings (asset_id, vuln_ref, pkg_type, pkg_name, pkg_target, installed_version, fixed_version, fix_status,
                                severity, severity_source, cvss_score, title, published_date, first_seen_at, first_scan_run_id,
                                last_seen_at, last_scan_run_id, fix_first_seen_at, vuln_id)
    SELECT l.asset_id, l.vuln_ref, l.pkg_type, l.pkg_name, x.pkg_target, x.installed_version, x.fixed_version, x.fix_status,
           x.severity, x.severity_source, x.cvss_score, x.title, x.published_date, l.first_seen_at, l.first_scan_run_id,
           l.last_seen_at, l.last_scan_run_id, CASE WHEN x.fixed_version IS NOT NULL THEN l.fix_first_seen_at END, l.vuln_id
    FROM _adopt_l l JOIN _adopt_x x ON x.vuln_ref = l.vuln_ref AND x.pkg_type = l.pkg_type AND x.pkg_name = l.pkg_name
    ORDER BY l.vuln_ref COLLATE "C", l.pkg_type COLLATE "C", l.pkg_name COLLATE "C", x.pkg_target COLLATE "C"
    ON CONFLICT DO NOTHING;
    DELETE FROM image_findings f USING _adopt_l l
    WHERE f.asset_id = l.asset_id AND f.vuln_ref = l.vuln_ref AND f.pkg_type = l.pkg_type AND f.pkg_name = l.pkg_name
      AND f.pkg_target = '' AND f.target_pending;
    GET DIAGNOSTICS n = ROW_COUNT;
    DROP TABLE _adopt_x, _adopt_l;
    RETURN n;
END $$;

-- ---------------------------------------------------------------------
-- 가져오기 — V063 과 같고 (1) 경로 칸 (2) 옛 줄 옮겨 적기 (3) 같은 점검을 경로와 함께 다시 넣기 (4) 관측값을 예전 글자 그대로
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_image_scan_import(p_batch jsonb, p_confirm_zero text[] DEFAULT '{}')
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
#variable_conflict use_column
DECLARE
    c_zero_guard constant integer := 10;            -- 지난번 이 건수 이상 → 이번 0 이면 확인 요구
    c_db_max_age constant interval := '7 days';     -- 취약점 DB 가 이보다 오래되면 거부(보통 하루 여러 번 갱신된다)
    img jsonb; t image_scan_targets; prev image_scans; same image_scans;
    v_name text; v_scanned timestamptz; v_db timestamptz; v_sha text; v_run integer; v_asset integer; k text; v_filled integer;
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
            IF same.payload_sha256 = v_sha THEN
                v_out := v_out || jsonb_build_object('image', v_name, 'result', 'unchanged', 'scan_run_id', same.scan_run_id);
            ELSIF same.payload_sha256 = fn_image_scan_sha_without_target(img)
                  AND EXISTS (SELECT 1 FROM image_findings f WHERE f.asset_id = same.asset_id AND f.target_pending) THEN
                -- 같은 점검을 경로와 함께 다시 넣음(V064 이전 결과) — 새 회차 없이 경로만 채운다
                v_filled := fn_image_scan_adopt(same.asset_id, v_name, img -> 'findings');
                UPDATE image_scans s SET payload_sha256 = v_sha WHERE s.scan_run_id = same.scan_run_id;
                v_out := v_out || jsonb_build_object('image', v_name, 'result', 'targets_filled', 'scan_run_id', same.scan_run_id,
                                                     'filled', v_filled);
            ELSE
                PERFORM fn_image_scan_reject(v_name, '같은 점검 시각인데 내용이 다름');
            END IF;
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

        PERFORM fn_image_scan_adopt(v_asset, v_name, img -> 'findings');      -- 경로를 모르던 옛 줄 → 경로별 줄(처음 발견 유지)

        INSERT INTO image_findings AS f
            (asset_id, vuln_ref, pkg_type, pkg_name, pkg_target, installed_version, fixed_version, fix_status, severity, severity_source,
             cvss_score, title, published_date, first_seen_at, first_scan_run_id, last_seen_at, last_scan_run_id, fix_first_seen_at)
        SELECT v_asset, x.vuln_ref, x.pkg_type, x.pkg_name, x.pkg_target, x.installed_version, x.fixed_version, x.fix_status, x.severity,
               x.severity_source, x.cvss_score, x.title, x.published_date, v_scanned, v_run, v_scanned, v_run,
               CASE WHEN x.fixed_version IS NOT NULL THEN v_scanned END
        FROM fn_image_scan_rows(v_name, img -> 'findings') x
        ON CONFLICT (asset_id, vuln_ref, pkg_type, pkg_name, pkg_target) DO UPDATE SET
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
    INSERT INTO vulnerabilities (cve_id, finding_ref, description, cvss_score, severity, published_date, source)
    SELECT CASE WHEN g.vuln_ref ~ '^CVE-' THEN g.vuln_ref END, CASE WHEN g.vuln_ref !~ '^CVE-' THEN g.vuln_ref END,
           coalesce(g.ttl, g.vuln_ref), g.cvss, g.sev, g.pub, 'TRIVY'
    FROM (SELECT f.vuln_ref, min(f.title COLLATE "C") AS ttl, max(f.cvss_score) AS cvss, min(f.severity COLLATE "C") AS sev,
                 min(f.published_date) AS pub, bool_or(f.fixed_version IS NOT NULL) AS fixable
          FROM image_findings f WHERE f.last_scan_run_id = ANY (v_new) GROUP BY f.vuln_ref) g
    WHERE g.fixable
      AND NOT EXISTS (SELECT 1 FROM vulnerabilities v WHERE v.cve_id = g.vuln_ref OR v.finding_ref = g.vuln_ref)
    ORDER BY g.vuln_ref COLLATE "C";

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
        -- 관측값: 패키지(종류·이름)마다 설치 버전을 경로와 관계없이 모아 정해진 순서로 — V063 과 같은 글자
        WITH cur AS (SELECT f.* FROM image_findings f WHERE f.last_scan_run_id = ANY (v_new)),
        pk AS (SELECT c.asset_id, c.vuln_ref, c.pkg_type, c.pkg_name, bool_or(c.fixed_version IS NOT NULL) AS fixable,
                      max(c.last_scan_run_id) AS run_id,
                      (SELECT string_agg(DISTINCT iv COLLATE "C", ', ' ORDER BY iv COLLATE "C")
                       FROM cur c2, unnest(string_to_array(c2.installed_version, ', ')) iv
                       WHERE c2.asset_id = c.asset_id AND c2.vuln_ref = c.vuln_ref AND c2.pkg_type = c.pkg_type
                         AND c2.pkg_name = c.pkg_name) AS inst
               FROM cur c GROUP BY c.asset_id, c.vuln_ref, c.pkg_type, c.pkg_name)
        SELECT p.asset_id, v.vuln_id, p.vuln_ref, max(p.run_id) AS run_id,
               string_agg(p.pkg_type || ' ' || p.pkg_name || ' ' || p.inst, E'\n'
                          ORDER BY p.pkg_type COLLATE "C", p.pkg_name COLLATE "C") AS detail
        FROM pk p JOIN vulnerabilities v ON v.cve_id = p.vuln_ref OR v.finding_ref = p.vuln_ref
        GROUP BY p.asset_id, v.vuln_id, p.vuln_ref
        HAVING bool_or(p.fixable)          -- 이미 처리 건이 있으면(패키지 이름만 바뀐 경우 포함) 계속 갱신
            OR EXISTS (SELECT 1 FROM asset_vulnerabilities o WHERE o.asset_id = p.asset_id AND o.vuln_id = v.vuln_id)
        ORDER BY p.asset_id, v.vuln_id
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
COMMENT ON FUNCTION fn_image_scan_import(jsonb, text[]) IS 'V063·V064 이미지 점검 결과 가져오기(svc_image_scan 전용). 전부 들어가거나 전혀 안 들어간다. 같은 결과를 다시 넣으면 unchanged, 경로만 더한 같은 결과면 targets_filled';

REVOKE EXECUTE ON FUNCTION fn_image_scan_rows(text, jsonb), fn_image_scan_sha_without_target(jsonb),
    fn_image_scan_adopt(integer, text, jsonb) FROM PUBLIC;

COMMIT;

-- @migrate:verify
\echo '################ 경로를 아직 모르는 언어 패키지 줄 / 전체 (운영 기대: 38 / 325, 빈 DB 0 / 0) ################'
SELECT count(*) FILTER (WHERE target_pending) AS pending, count(*) AS total FROM image_findings;
\echo '################ 키에 경로 포함 · 경로 모양 제약 (기대: t / t) ################'
SELECT (SELECT array_agg(a.attname ORDER BY k.ord)::text FROM pg_index i
        CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY k(attnum, ord)
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
        WHERE i.indrelid = 'image_findings'::regclass AND i.indisprimary) = '{asset_id,vuln_ref,pkg_type,pkg_name,pkg_target}' AS pk_ok,
       EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'image_findings_pending_shape') AS shape_ok;
\echo '################ svc_image_scan: 여전히 가져오기 함수만 (기대: 1 / 0) ################'
SELECT (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public' AND has_function_privilege('svc_image_scan', p.oid, 'EXECUTE')
          AND p.proname LIKE 'fn\_image%') AS import_fn,
       (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'v', 'm', 'p')
          AND has_any_column_privilege('svc_image_scan', c.oid, 'SELECT, INSERT, UPDATE')) AS tables;
\echo '################ 해시체인 (기대 0) ################'
SELECT count(*) FROM fn_verify_audit_chain();
