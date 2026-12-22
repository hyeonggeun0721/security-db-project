-- =========================================================
-- V040) svc_threatlink 에 pgvector 함수 3개 EXECUTE (V039 보완)
--
-- 배경: V022 의 `REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC` 이 같은 스키마에 설치된
--   vector 확장 함수 118개의 EXECUTE 도 회수했다. 지금까지 모든 잡이 superuser(summer)로 돌아 드러나지
--   않았고, 1-2 에서 event_threat_linker.py 를 svc_threatlink 로 실제 실행하자 처음 실패했다:
--     - 임베딩 저장 `UPDATE … SET embedding = %s::vector` — psycopg2 가 float 리스트를 ARRAY[0.1,…](numeric[])
--       로 보내 array_to_vector(numeric[], integer, boolean) 캐스트 함수가 필요
--     - vector(768) 컬럼에 넣을 때 차원 맞춤(typmod 강제 변환) — vector(vector, integer, boolean) 이 필요
--     - 유사도 검색 `embedding <=> (…)` — 연산자 함수 cosine_distance(vector, vector) 가 필요
--   (V039 는 이미 적용돼 체크섬이 기록됐으므로 forward-only 원칙대로 새 파일로 보완한다.)
--
-- 범위: 이 세 함수만, svc_threatlink 에만. 확장 함수 전체를 PUBLIC 에 되돌리지 않는다.
--   (vector 타입 입력 '[1,2,3]'::vector 는 타입 입력 함수라 EXECUTE 검사가 없어 healthcheck 는 영향 없음.
--    HNSW 인덱스 스캔도 연산자 클래스 지원 함수라 검사 없음.)
-- 재실행 안전: GRANT 는 멱등.
-- =========================================================

BEGIN;

GRANT EXECUTE ON FUNCTION array_to_vector(numeric[], integer, boolean) TO svc_threatlink;
GRANT EXECUTE ON FUNCTION vector(vector, integer, boolean)              TO svc_threatlink;
GRANT EXECUTE ON FUNCTION cosine_distance(vector, vector)              TO svc_threatlink;

COMMIT;

-- @migrate:verify
-- =========================================================
-- 검증 — SET ROLE + ROLLBACK (서브셸·DB 이름 하드코딩 없음)
-- =========================================================
\echo ''
\echo '################ [TEST] svc_threatlink: float 리스트 캐스트 + 차원 지정 + <=> 연산 (성공 기대) ################'
BEGIN;
  SET LOCAL ROLE svc_threatlink;
  SELECT ARRAY[0.1, 0.25, 0.5]::vector AS cast_ok, ARRAY[0.1, 0.25, 0.5]::vector(3) AS typmod_ok,
         ('[1,2,3]'::vector <=> '[1,2,4]'::vector) AS cosine_ok;
ROLLBACK;

\echo ''
\echo '################ [TEST] 다른 서비스 role(svc_alertpoll)은 여전히 거부 (permission denied 기대) ################'
BEGIN;
  SET LOCAL ROLE svc_alertpoll;
  SELECT '[1,2,3]'::vector <=> '[1,2,4]'::vector;
ROLLBACK;
\echo '   (위에 permission denied for function cosine_distance 가 떠야 정상)'
