-- =====================================================================
-- V062: 3-2 예시 취약점 12건 — 실제 CVE 번호를 떼고 예시 식별자(EXAMPLE-01 … EXAMPLE-12)로
-- =====================================================================
-- 왜: V001(4)·V009(8)의 12건은 설명·점수를 지어낸 예시인데 번호만 관계없는 실제 CVE 와 겹친다. 그대로 두면
--     NVD·EPSS 동기화가 남의 정보를 붙이고, 이미지 점검에서 진짜 같은 번호가 나오면 예시와 한 줄로 합쳐진다.
--
-- 1) 번호 **와** 설명이 정확히 맞는 12건만 바꾼다. 하나라도 다르면 RAISE → 전체 ROLLBACK.
--    cve_id = NULL, finding_ref = 'EXAMPLE-NN', source = 'MANUAL'(손으로 적은 것). 등급·점수·설명은 그대로.
-- 2) nvd_cve_details 는 cve_id 가 기본키이자 vulnerabilities 를 따라가는 FK(ON UPDATE CASCADE)라, 그대로 두면
--    CVE 를 비울 때 실패한다. 그 12개 번호의 NVD·EPSS 행은 먼저 **보관 표로 옮기고** 뺀다(되돌릴 수 있게).
--    보관 표 example_vuln_cve_archive 는 어떤 서비스 계정에도 읽기 권한을 주지 않는다(화면·뷰에 섞이지 않는다).
-- 3) 처리 상태·담당자·기한·이력은 그대로여야 한다: vuln_cases·vuln_case_history·asset_vulnerabilities·event_cases 를
--    앞뒤로 비교해 하나라도 다르면 RAISE. (cve_id 변경 트리거는 기한을 줄이기만 하는데, EPSS 가 빠지면 줄 일이 없다.
--    EPSS 로 이미 앞당겨진 예시 건은 그 기한을 그대로 가진다. 다시 열리면 그때는 등급만으로 센다.)
-- 4) 실제 CVE 를 예시 자산에 붙인 건(운영 vuln 46·47)은 건드리지 않는다.
-- 5) 이벤트·위협 보고서 설명 글 속의 옛 번호는 고치지 않는다. 몇 건인지 NOTICE 와 검증절에서 보인다.
-- =====================================================================

BEGIN;

SELECT fn_audit_chain_lock_now();      -- V056 잠금 순서: 체인 → 행

CREATE TEMP TABLE _v062_map (ref text PRIMARY KEY, cve_id text UNIQUE NOT NULL, description text NOT NULL) ON COMMIT DROP;
INSERT INTO _v062_map VALUES
    ('EXAMPLE-01', 'CVE-2025-0001', 'OpenSSL 원격 코드 실행 취약점'),
    ('EXAMPLE-02', 'CVE-2025-0044', 'Apache 설정 오류로 인한 정보노출'),
    ('EXAMPLE-03', 'CVE-2025-0099', 'DB 접근제어 우회 취약점'),
    ('EXAMPLE-04', 'CVE-2025-0150', 'OS 커널 권한상승 취약점'),
    ('EXAMPLE-05', 'CVE-2025-0210', 'JNDI 조회를 악용한 원격 코드 실행 (Log4j 계열)'),
    ('EXAMPLE-06', 'CVE-2025-0255', 'SQL 인젝션을 통한 인증 우회'),
    ('EXAMPLE-07', 'CVE-2025-0301', '약한 자격증명 정책으로 SSH 무차별 대입 허용'),
    ('EXAMPLE-08', 'CVE-2025-0333', '구형 TLS 1.0 지원으로 중간자 공격 노출'),
    ('EXAMPLE-09', 'CVE-2025-0378', '컨테이너 격리 탈출 취약점'),
    ('EXAMPLE-10', 'CVE-2025-0412', '관리자 페이지 인증 없이 접근 가능'),
    ('EXAMPLE-11', 'CVE-2025-0450', '저장형 XSS로 세션 토큰 탈취'),
    ('EXAMPLE-12', 'CVE-2025-0491', '상세 오류 메시지로 내부 경로/버전 정보 노출');

DO $$
DECLARE v_ok int; v_ref int;
BEGIN
    SELECT count(*) INTO v_ok FROM _v062_map m JOIN vulnerabilities v ON v.cve_id = m.cve_id AND v.description = m.description
    WHERE v.finding_ref IS NULL;
    IF v_ok <> 12 THEN
        RAISE EXCEPTION 'V062: 번호와 설명이 모두 맞는 예시 취약점이 12건이 아니라 %건 — 멈춥니다', v_ok;
    END IF;
    SELECT count(*) INTO v_ref FROM vulnerabilities WHERE finding_ref LIKE 'EXAMPLE-%';
    IF v_ref <> 0 THEN
        RAISE EXCEPTION 'V062: EXAMPLE- 식별자가 이미 %건 있음 — 멈춥니다', v_ref;
    END IF;
END $$;

-- 앞 상태(전체 행 — 예시 밖의 건도 바뀌면 안 된다)
CREATE TEMP TABLE _v062_before ON COMMIT DROP AS
    SELECT 'vuln_cases' AS t, c::text AS r FROM vuln_cases c
    UNION ALL SELECT 'vuln_case_history', h::text FROM vuln_case_history h
    UNION ALL SELECT 'asset_vulnerabilities', av::text FROM asset_vulnerabilities av
    UNION ALL SELECT 'event_cases', e::text FROM event_cases e
    UNION ALL SELECT 'vulnerabilities', row(v.vuln_id, v.description, v.cvss_score, v.severity, v.published_date, v.remediation)::text
              FROM vulnerabilities v
    UNION ALL SELECT 'other_ids', row(v.vuln_id, v.cve_id, v.finding_ref, v.source)::text FROM vulnerabilities v
              WHERE v.cve_id IS NULL OR v.cve_id NOT IN (SELECT cve_id FROM _v062_map);

CREATE TABLE example_vuln_cve_archive (
    vuln_id      integer PRIMARY KEY REFERENCES vulnerabilities (vuln_id),
    finding_ref  text NOT NULL UNIQUE,
    old_cve_id   text NOT NULL UNIQUE,
    old_source   text NOT NULL,
    nvd_detail   jsonb,
    archived_at  timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON example_vuln_cve_archive FROM PUBLIC;
COMMENT ON TABLE example_vuln_cve_archive IS 'V062 예시 취약점이 예전에 달고 있던(관계없는) CVE 번호와 그 번호로 받아 둔 NVD·EPSS 값의 보관본. 되돌리기·추적용 — 화면·잡은 읽지 않는다(superuser 만)';

INSERT INTO example_vuln_cve_archive (vuln_id, finding_ref, old_cve_id, old_source, nvd_detail)
SELECT v.vuln_id, m.ref, v.cve_id, v.source, to_jsonb(n)
FROM _v062_map m JOIN vulnerabilities v ON v.cve_id = m.cve_id
LEFT JOIN nvd_cve_details n ON n.cve_id = v.cve_id;

DELETE FROM nvd_cve_details n USING _v062_map m WHERE n.cve_id = m.cve_id;

UPDATE vulnerabilities v SET cve_id = NULL, finding_ref = m.ref, source = 'MANUAL'
FROM _v062_map m WHERE v.cve_id = m.cve_id AND v.description = m.description;

-- NVD 신규 후보 표가 "이미 우리 목록에 있음"으로 알고 있던 표시도 내린다
UPDATE nvd_watch_candidates w SET already_in_vulnerabilities = false
FROM _v062_map m WHERE w.cve_id = m.cve_id AND w.already_in_vulnerabilities;

COMMENT ON COLUMN vulnerabilities.finding_ref IS 'CVE 가 아닌 식별자. KISA-U-47 = 설정 점검, EXAMPLE-01…12 = 손으로 적은 예시(V062), GHSA-… 등 = 이미지 점검(V063). UNIQUE. source=SCAN 이면 필수';

-- CVE 가 없는 취약점(KISA·예시)도 어느 것인지 보이게(전에는 ref_code 가 NULL)
CREATE OR REPLACE VIEW vw_cvss_severity_mismatch AS
SELECT 'vulnerabilities' AS source_table, v.vuln_id AS record_id,
       coalesce(v.cve_id, v.finding_ref) AS ref_code,
       v.cvss_score, v.severity AS labeled_severity, fn_cvss_band(v.cvss_score) AS expected_severity,
       abs(fn_severity_rank(v.severity) - fn_severity_rank(fn_cvss_band(v.cvss_score))) AS severity_gap
FROM vulnerabilities v
WHERE v.cvss_score IS NOT NULL AND v.severity IS DISTINCT FROM fn_cvss_band(v.cvss_score)
UNION ALL
SELECT 'security_events', e.event_id,
       a.asset_name || ' / ' || coalesce(v.cve_id, v.finding_ref),
       v.cvss_score, e.severity, fn_cvss_band(v.cvss_score),
       abs(fn_severity_rank(e.severity) - fn_severity_rank(fn_cvss_band(v.cvss_score)))
FROM security_events e
JOIN vulnerabilities v ON v.vuln_id = e.vuln_id
JOIN assets a ON a.asset_id = e.asset_id
WHERE v.cvss_score IS NOT NULL AND e.severity IS DISTINCT FROM fn_cvss_band(v.cvss_score);

DO $$
DECLARE v_diff int; v_n int; v_events int; v_reports int;
BEGIN
    CREATE TEMP TABLE _v062_after ON COMMIT DROP AS
        SELECT 'vuln_cases' AS t, c::text AS r FROM vuln_cases c
        UNION ALL SELECT 'vuln_case_history', h::text FROM vuln_case_history h
        UNION ALL SELECT 'asset_vulnerabilities', av::text FROM asset_vulnerabilities av
        UNION ALL SELECT 'event_cases', e::text FROM event_cases e
        UNION ALL SELECT 'vulnerabilities', row(v.vuln_id, v.description, v.cvss_score, v.severity, v.published_date, v.remediation)::text
                  FROM vulnerabilities v
        UNION ALL SELECT 'other_ids', row(v.vuln_id, v.cve_id, v.finding_ref, v.source)::text FROM vulnerabilities v
                  WHERE v.finding_ref IS NULL OR v.finding_ref NOT LIKE 'EXAMPLE-%';
    SELECT count(*) INTO v_diff FROM (
        (SELECT * FROM _v062_before EXCEPT ALL SELECT * FROM _v062_after)
        UNION ALL (SELECT * FROM _v062_after EXCEPT ALL SELECT * FROM _v062_before)) d;
    IF v_diff <> 0 THEN
        RAISE EXCEPTION 'V062: 처리 상태·기한·이력·등급이 %줄 달라짐 — 멈춥니다', v_diff;
    END IF;
    SELECT count(*) INTO v_n FROM vulnerabilities v JOIN _v062_map m ON m.ref = v.finding_ref AND m.description = v.description
    WHERE v.cve_id IS NULL;
    IF v_n <> 12 THEN RAISE EXCEPTION 'V062: 바뀐 예시가 12건이 아니라 %건', v_n; END IF;
    SELECT count(*) INTO v_n FROM vulnerabilities v JOIN _v062_map m ON m.cve_id = v.cve_id;
    IF v_n <> 0 THEN RAISE EXCEPTION 'V062: 옛 번호가 %건 남음', v_n; END IF;

    SELECT count(*) INTO v_events FROM security_events e
    WHERE EXISTS (SELECT 1 FROM _v062_map m WHERE strpos(e.description, m.cve_id) > 0);
    SELECT count(*) INTO v_reports FROM threat_reports t
    WHERE EXISTS (SELECT 1 FROM _v062_map m WHERE strpos(t::text, m.cve_id) > 0);
    RAISE NOTICE 'V062: 예시 12건 번호 변경. 설명 글에 옛 번호가 남은 이벤트 %건, 위협 보고서 %건(고치지 않음)', v_events, v_reports;
END $$;

COMMIT;

-- @migrate:verify
\echo '################ 예시 12건 (기대: 12 / CVE 0 / MANUAL 12) ################'
SELECT count(*) AS examples, count(cve_id) AS with_cve, count(*) FILTER (WHERE source = 'MANUAL') AS manual
FROM vulnerabilities WHERE finding_ref LIKE 'EXAMPLE-%';
\echo '################ NVD·EPSS 동기화 대상·뷰에 예시가 남았는가 (기대: 0 / 0 / 0) ################'
SELECT (SELECT count(*) FROM vulnerabilities v JOIN example_vuln_cve_archive a ON a.old_cve_id = v.cve_id) AS sync_target,
       (SELECT count(*) FROM nvd_cve_details n JOIN example_vuln_cve_archive a ON a.old_cve_id = n.cve_id) AS nvd_rows,
       (SELECT count(*) FROM vw_cvss_nvd_mismatch m JOIN example_vuln_cve_archive a ON a.old_cve_id = m.cve_id) AS nvd_view;
\echo '################ 설명 글에 옛 번호가 남은 이벤트 (고치지 않음, 건수만) ################'
SELECT e.source_code, count(*) FROM security_events e
WHERE EXISTS (SELECT 1 FROM example_vuln_cve_archive a WHERE strpos(e.description, a.old_cve_id) > 0) GROUP BY 1;
\echo '################ 해시체인 (기대 0) ################'
SELECT count(*) FROM fn_verify_audit_chain();
