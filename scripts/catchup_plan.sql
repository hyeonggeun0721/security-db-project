-- =====================================================================
-- catchup_plan.sql — 밀린 일일·주간 잡 판정 (1-6). scripts/catchup.sh 가 psql 로 실행한다(읽기 전용, svc_jobmon).
--
-- 입력 (psql 변수):
--   :sched  crontab 에서 뽑은 VALUES 목록 — (잡, 분, 시, '{요일들}', 순서) ... catchup.sh 가 숫자만 검증해 만든다
--   :'now'  기준 시각(timestamptz 문자열). 시험에서는 임의 시각을 넣는다
--   :'tz'   crontab 시간대(컨테이너 TZ, 기본 Asia/Seoul)
-- 출력: 한 줄에 잡 하나 — 잡|가장 최근 예정 시각|판정|밀린 실행 실패 횟수|사유  (순서대로)
--
-- 판정
--   done            가장 최근 예정 시각 이후 성공 기록이 있다 (diff 는 full 성공으로도 충족)
--   covered_by_full pgbackrest_diff — 같은 컨테이너의 full 이 밀려 있어 full 이 대신한다(diff 를 따로 돌리지 않음)
--   wait_regular    예정 시각 뒤 15분 안 — 정기 실행에 맡긴다
--   gave_up         이번 예정분의 밀린 실행이 이미 3번 실패 — 헬스체크 알림에 맡긴다
--   retry_wait      마지막 실패가 1시간 안 — 다음 확인 때
--   due             지금 1번 실행한다 (여러 번 놓쳤어도 가장 최근 예정 1회분만 본다)
--   no_schedule     최근 8일 안에 예정 시각이 없다(요일 지정이 비었을 때 등)
-- 밀린 실행은 job_runs.message 가 '[catchup]' 로 시작한다(scripts/run_job.sh, RUN_KIND=catchup). 스키마 변경 없음.
-- =====================================================================
WITH s(job, mi, hr, dows, ord) AS (
    VALUES :sched
),
p AS (
    SELECT :'now'::timestamptz AS now, :'tz'::text AS tz,
           interval '15 minutes' AS regular_grace, interval '1 hour' AS retry_gap, 3 AS max_retries
),
sched AS (
    SELECT s.job, s.ord,
           (SELECT max(t.at)
              FROM generate_series(0, 8) AS d,
                   LATERAL (SELECT ((date_trunc('day', p.now AT TIME ZONE p.tz) - make_interval(days => d)
                                     + make_interval(hours => s.hr, mins => s.mi)) AT TIME ZONE p.tz) AS at) t
             WHERE extract(dow FROM t.at AT TIME ZONE p.tz)::int = ANY (s.dows::int[])
               AND t.at <= p.now) AS sched_at
    FROM s, p
),
st AS (
    SELECT sc.job, sc.ord, sc.sched_at,
           EXISTS (SELECT 1 FROM job_runs r
                    WHERE r.exit_code = 0 AND r.started_at >= sc.sched_at
                      AND (r.job = sc.job OR (sc.job = 'pgbackrest_diff' AND r.job = 'pgbackrest_full'))) AS ok,
           (SELECT count(*) FROM job_runs r
             WHERE r.job = sc.job AND r.started_at >= sc.sched_at AND r.exit_code <> 0
               AND r.message LIKE '[catchup]%') AS catchup_fails,
           (SELECT max(r.finished_at) FROM job_runs r
             WHERE r.job = sc.job AND r.started_at >= sc.sched_at AND r.exit_code <> 0) AS last_fail
    FROM sched sc
),
full_pending AS (
    SELECT bool_or(NOT ok) AS pending FROM st WHERE job = 'pgbackrest_full' AND sched_at IS NOT NULL
)
SELECT st.job,
       to_char(st.sched_at AT TIME ZONE p.tz, 'YYYY-MM-DD HH24:MI'),
       CASE
         WHEN st.sched_at IS NULL                                   THEN 'no_schedule'
         WHEN st.ok                                                 THEN 'done'
         WHEN st.job = 'pgbackrest_diff' AND coalesce(fp.pending, false) THEN 'covered_by_full'
         WHEN p.now < st.sched_at + p.regular_grace                 THEN 'wait_regular'
         WHEN st.catchup_fails >= p.max_retries                     THEN 'gave_up'
         WHEN st.last_fail > p.now - p.retry_gap                    THEN 'retry_wait'
         ELSE 'due'
       END,
       st.catchup_fails,
       CASE WHEN st.last_fail IS NOT NULL
            THEN 'last_fail ' || to_char(st.last_fail AT TIME ZONE p.tz, 'MM-DD HH24:MI') ELSE '' END
FROM st CROSS JOIN p LEFT JOIN full_pending fp ON true
ORDER BY st.ord;
