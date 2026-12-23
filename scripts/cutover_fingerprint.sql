-- =====================================================================
-- cutover_fingerprint.sql — 전환(1-5B)·예행연습(1-5A) 비교용 지문. 한 줄에 "항목<TAB>값".
--   양쪽 DB 에서 같은 파일을 돌려 diff 한다(읽기 전용). 1-1 의 34개 항목 + 덤프에서 빠지기 쉬운 것.
--   소유자·grantor 는 클러스터마다 다르므로(Homebrew summer / 컨테이너 postgres) 'owner.*' 항목만 따로 본다.
--   psql -X -At -F $'\t' -f scripts/cutover_fingerprint.sql
-- =====================================================================
WITH t AS (
  SELECT c.oid, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
)
SELECT k, v FROM (
  -- 1) 전 테이블 행 수
  SELECT 'rows.' || relname AS k,
         (xpath('/row/c/text()', query_to_xml(format('SELECT count(*) AS c FROM public.%I', relname), false, true, '')))[1]::text AS v
  FROM t
  UNION ALL SELECT 'count.tables', count(*)::text FROM t
  -- 2) 객체 수 (1-1 34개 항목의 구조 부분)
  UNION ALL SELECT 'count.views', count(*)::text FROM pg_views WHERE schemaname = 'public'
  UNION ALL SELECT 'count.matviews', count(*)::text FROM pg_matviews WHERE schemaname = 'public'
  UNION ALL SELECT 'count.functions', count(*)::text FROM pg_proc p
     WHERE p.pronamespace = 'public'::regnamespace
       AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = p.oid AND d.deptype = 'e')
  UNION ALL SELECT 'count.triggers', count(*)::text FROM pg_trigger tg JOIN t ON t.oid = tg.tgrelid WHERE NOT tg.tgisinternal
  UNION ALL SELECT 'count.indexes', count(*)::text FROM pg_indexes WHERE schemaname = 'public'
  UNION ALL SELECT 'count.policies', count(*)::text FROM pg_policies WHERE schemaname = 'public'
  UNION ALL SELECT 'count.rls_tables', count(*)::text FROM pg_class c JOIN t ON t.oid = c.oid WHERE c.relrowsecurity
  UNION ALL SELECT 'count.fk', count(*)::text FROM pg_constraint WHERE contype = 'f' AND connamespace = 'public'::regnamespace
  UNION ALL SELECT 'count.check', count(*)::text FROM pg_constraint WHERE contype = 'c' AND connamespace = 'public'::regnamespace
  UNION ALL SELECT 'count.sequences', count(*)::text FROM pg_class WHERE relkind = 'S' AND relnamespace = 'public'::regnamespace
  -- 시퀀스 현재값(복원 후 새 행 id 가 겹치지 않는지)
  UNION ALL SELECT 'seq.' || sequencename, coalesce(last_value::text, 'null') FROM pg_sequences WHERE schemaname = 'public'
  -- 3) HNSW·확장·해시체인·최대 id
  UNION ALL SELECT 'hnsw.' || c.relname, i.indisvalid::text FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
     JOIN pg_am a ON a.oid = c.relam WHERE a.amname = 'hnsw'
  UNION ALL SELECT 'ext.' || extname, extversion FROM pg_extension
  UNION ALL SELECT 'audit_chain.bad_rows', count(*)::text FROM fn_verify_audit_chain()
  UNION ALL SELECT 'max.audit_id', max(audit_id)::text FROM audit_log
  UNION ALL SELECT 'max.event_id', max(event_id)::text FROM security_events
  -- 4) 마이그레이션 상태
  UNION ALL SELECT 'migrations.count', count(*)::text FROM schema_migrations
  UNION ALL SELECT 'migrations.max', max(version) FROM schema_migrations
  UNION ALL SELECT 'migrations.checksums', md5(string_agg(version || ':' || checksum, ',' ORDER BY version)) FROM schema_migrations
  -- 5) 벡터: 연산 + report 1 기준 유사도 상위 3
  UNION ALL SELECT 'vector.op', ('[1,2,3]'::vector <=> '[1,2,4]'::vector)::text
  UNION ALL SELECT 'vector.top3', string_agg(report_id || ':' || sim, ' ' ORDER BY sim DESC) FROM (
     SELECT r.report_id, round((1 - (r.embedding <=> q.embedding))::numeric, 6) AS sim
     FROM threat_reports r, (SELECT embedding FROM threat_reports WHERE report_id = 1) q
     WHERE r.report_id <> 1 ORDER BY r.embedding <=> q.embedding LIMIT 3) s
  -- 6) 덤프에서 빠지기 쉬운 것 (A-5)
  UNION ALL SELECT 'db.datacl', coalesce(regexp_replace(datacl::text, '/[a-z_]+', '', 'g'), '(기본)')
     FROM pg_database WHERE datname = current_database()
  UNION ALL SELECT 'db.role_settings', coalesce(string_agg(coalesce(r.rolname, '*') || '=' || array_to_string(s.setconfig, ';'), ',' ORDER BY r.rolname COLLATE "C"), '(없음)')
     FROM pg_db_role_setting s LEFT JOIN pg_roles r ON r.oid = s.setrole
     WHERE s.setdatabase = (SELECT oid FROM pg_database WHERE datname = current_database())
  UNION ALL SELECT 'acl.sysfn.' || p.proname,
     (SELECT string_agg(split_part(a, '/', 1), ',' ORDER BY a COLLATE "C") FROM unnest(p.proacl::text[]) a WHERE a NOT LIKE 'summer=%' AND a NOT LIKE 'postgres=%')
     FROM pg_proc p WHERE p.proname IN ('pg_backup_start', 'pg_backup_stop', 'pg_switch_wal', 'pg_create_restore_point')
  UNION ALL SELECT 'acl.table_grants', md5(string_agg(x, ',' ORDER BY x COLLATE "C")) FROM (
     SELECT grantee || ':' || table_name || ':' || privilege_type AS x FROM information_schema.role_table_grants
     WHERE table_schema = 'public' AND grantee NOT IN ('summer', 'postgres')) g
  UNION ALL SELECT 'acl.column_grants', md5(string_agg(x, ',' ORDER BY x COLLATE "C")) FROM (
     SELECT grantee || ':' || table_name || '.' || column_name || ':' || privilege_type AS x FROM information_schema.role_column_grants
     WHERE table_schema = 'public' AND grantee NOT IN ('summer', 'postgres')) g
  UNION ALL SELECT 'acl.functions', md5(string_agg(x, ',' ORDER BY x COLLATE "C")) FROM (
     -- 소유자 항목은 OWNER 로, grantor 는 지운다(클러스터마다 소유자가 다름)
     SELECT p.oid::regprocedure::text || ':' || coalesce((SELECT string_agg(e, ',' ORDER BY e COLLATE "C") FROM (
              SELECT regexp_replace(split_part(a, '/', 1), '^' || pg_get_userbyid(p.proowner) || '=', 'OWNER=') AS e
              FROM unnest(p.proacl::text[]) a) ee), 'default') AS x
     FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace) g
  -- 테이블·뷰·매트뷰·시퀀스 권한 전체(relacl, 1-5B 준비). 소유자 항목은 OWNER, grantor 는 지움
  UNION ALL SELECT 'relacl.' || c.relname, coalesce((SELECT string_agg(e, ',' ORDER BY e COLLATE "C") FROM (
              SELECT regexp_replace(split_part(a, '/', 1), '^' || pg_get_userbyid(c.relowner) || '=', 'OWNER=') AS e
              FROM unnest(c.relacl::text[]) a) ee), 'default')
     FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
  -- 기본 권한(pg_default_acl, 1-5B 준비 — V044 이후 사람용 role 항목 0). 주인 role 은 OWNER
  UNION ALL SELECT 'acl.default', coalesce(string_agg(x, ' ; ' ORDER BY x COLLATE "C"), '(없음)') FROM (
     SELECT d.defaclobjtype::text || ':' || coalesce(d.defaclnamespace::regnamespace::text, '*') || ':' ||
            regexp_replace(regexp_replace(d.defaclacl::text, '/[a-z_]+', '', 'g'), pg_get_userbyid(d.defaclrole) || '=', 'OWNER=', 'g') AS x
     FROM pg_default_acl d) g
  UNION ALL SELECT 'acl.schema_public', regexp_replace(nspacl::text, '/[a-z_]+', '', 'g') FROM pg_namespace WHERE nspname = 'public'
  UNION ALL SELECT 'rls.policies', md5(string_agg(x, ',' ORDER BY x COLLATE "C")) FROM (
     SELECT tablename || ':' || policyname || ':' || cmd || ':' || roles::text || ':' || coalesce(qual, '') || ':' || coalesce(with_check, '') AS x
     FROM pg_policies WHERE schemaname = 'public') p
  UNION ALL SELECT 'rls.forced', coalesce(string_agg(relname, ',' ORDER BY relname COLLATE "C"), '(없음)') FROM pg_class
     WHERE relforcerowsecurity AND relnamespace = 'public'::regnamespace
  UNION ALL SELECT 'owner.public_objects', string_agg(o || '=' || n, ',' ORDER BY o COLLATE "C") FROM (
     SELECT pg_get_userbyid(relowner) AS o, count(*) AS n FROM pg_class WHERE relnamespace = 'public'::regnamespace GROUP BY 1) s
  UNION ALL SELECT 'owner.functions', string_agg(o || '=' || n, ',' ORDER BY o COLLATE "C") FROM (
     SELECT pg_get_userbyid(proowner) AS o, count(*) AS n FROM pg_proc WHERE pronamespace = 'public'::regnamespace GROUP BY 1) s
  UNION ALL SELECT 'owner.secdef_functions', string_agg(proname || '=' || pg_get_userbyid(proowner), ',' ORDER BY proname COLLATE "C")
     FROM pg_proc WHERE pronamespace = 'public'::regnamespace AND prosecdef
) x ORDER BY k COLLATE "C";
