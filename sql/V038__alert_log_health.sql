-- =========================================================
-- V038) alert_log 에 헬스체크 알림 유형('HEALTH') 추가
--
-- 배경: 2026-11-27 ~ 12-22 pgvector 라이브러리 소실로 백업·잡이 26일간 실패했는데
--   아무도 몰랐다(PROJECT_LOG 0-1 장애 보고서). scripts/healthcheck.py 가 30분마다
--   백업·launchd·확장·파이프라인 신선도·해시체인을 점검하고 실패를 알린다.
--
-- 이 마이그레이션: healthcheck.py 가 DB 가 살아 있을 때 알림 이력을 alert_log 에 남길 수
--   있도록 alert_type CHECK 에 'HEALTH' 를 추가한다.
--     ref_key 형식: '<점검명>:<YYYY-MM-DD>'            (FAIL, 하루 1번)
--                   '<점검명>:recovered:<ISO 시각>'    (복구됨)
--   중복 방지의 1차 판정은 로컬 상태 파일(logs/healthcheck_state.json)이다 — DB 가 죽어
--   있어도 알림이 가야 하기 때문. alert_log 는 DB 가 살아 있을 때의 2차 기록.
--
-- 재실행 안전: DROP CONSTRAINT IF EXISTS 후 다시 추가.
-- =========================================================

BEGIN;

ALTER TABLE alert_log DROP CONSTRAINT IF EXISTS alert_log_alert_type_check;
ALTER TABLE alert_log ADD CONSTRAINT alert_log_alert_type_check
    CHECK (alert_type IN ('CRITICAL_EVENT', 'AUDIT_CHAIN', 'HEALTH'));

COMMENT ON COLUMN alert_log.ref_key IS
    'CRITICAL_EVENT=security_events.event_id, AUDIT_CHAIN=db명:breaks:깨진audit_id들 지문, '
    'HEALTH=점검명:날짜 (FAIL) 또는 점검명:recovered:시각 (복구)';

COMMIT;

-- @migrate:verify
-- =========================================================
-- 검증
-- =========================================================
\echo ''
\echo '################ alert_type CHECK 정의 ################'
SELECT conname, pg_get_constraintdef(oid)
FROM pg_constraint
WHERE conrelid = 'alert_log'::regclass AND contype = 'c';

\echo ''
\echo '################ [TEST] HEALTH 행 INSERT + 같은 ref_key 재삽입은 dedup ################'
BEGIN;
  INSERT INTO alert_log (alert_type, ref_key, severity, summary) VALUES ('HEALTH', 'test:2000-01-01', 'HIGH', 'first')
  ON CONFLICT (alert_type, ref_key) DO NOTHING RETURNING alert_id;
  \echo '  (위: 1행 반환 = 신규)'
  INSERT INTO alert_log (alert_type, ref_key, severity, summary) VALUES ('HEALTH', 'test:2000-01-01', 'HIGH', 'second')
  ON CONFLICT (alert_type, ref_key) DO NOTHING RETURNING alert_id;
  \echo '  (위: 0행 반환 = 중복)'
ROLLBACK;
\echo '   (ROLLBACK - 원상)'

\echo ''
\echo '################ [TEST] 잘못된 alert_type -> CHECK 거부 ################'
BEGIN;
  INSERT INTO alert_log (alert_type, ref_key, summary) VALUES ('BOGUS', 'x', 's');
ROLLBACK;
\echo '   (위에 check_violation ERROR 가 떠야 정상)'
