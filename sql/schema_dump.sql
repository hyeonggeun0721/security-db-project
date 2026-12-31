--
-- PostgreSQL database dump
--

\restrict whVBY12vmaZ8gXZnkxXD7cO2T4J2z75hTmWHMGBjS2H84eROvSC2TWIArXMAIkX

-- Dumped from database version 15.20 (Debian 15.20-1.pgdg12+1)
-- Dumped by pg_dump version 15.20 (Homebrew)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: secdb_crypto; Type: SCHEMA; Schema: -; Owner: -
--

CREATE SCHEMA secdb_crypto;


--
-- Name: pgcrypto; Type: EXTENSION; Schema: -; Owner: -
--

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA secdb_crypto;


--
-- Name: EXTENSION pgcrypto; Type: COMMENT; Schema: -; Owner: -
--

COMMENT ON EXTENSION pgcrypto IS 'cryptographic functions';


--
-- Name: vector; Type: EXTENSION; Schema: -; Owner: -
--

CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public;


--
-- Name: EXTENSION vector; Type: COMMENT; Schema: -; Owner: -
--

COMMENT ON EXTENSION vector IS 'vector data type and ivfflat and hnsw access methods';


--
-- Name: fn_admin_consume_reauth(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_consume_reauth() RETURNS void
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    UPDATE app_sessions SET reauth_at = NULL
    WHERE token_hash = fn_auth_token_hash(coalesce(current_setting('app.session', true), ''))
      AND revoked_at IS NULL AND reauth_at IS NOT NULL AND reauth_at > now() - interval '5 minutes';
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'insufficient_privilege', MESSAGE = 'reauth_required';
    END IF;
END $$;


--
-- Name: fn_admin_create_user(text, text, text, text, text, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_create_user(p_login text, p_display text, p_password_hash text, p_role text, p_department text, p_staff_id integer) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    v_admin bigint := fn_admin_require();
    v_id bigint;
BEGIN
    PERFORM fn_admin_consume_reauth();
    INSERT INTO app_users (login_name, display_name, password_hash, role, department, staff_id, must_change_password)
    VALUES (p_login, p_display, p_password_hash, p_role, p_department, p_staff_id, true)
    RETURNING user_id INTO v_id;
    PERFORM fn_auth_event('USER_CREATE', v_id, v_admin, NULL, NULL,
                          jsonb_build_object('role', p_role, 'department', p_department));
    RETURN v_id;
END $$;


--
-- Name: fn_admin_is_last_admin(bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_is_last_admin(p_user_id bigint) RETURNS boolean
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT EXISTS (SELECT 1 FROM app_users WHERE user_id = p_user_id AND role = 'ADMIN' AND is_active)
       AND NOT EXISTS (SELECT 1 FROM app_users WHERE role = 'ADMIN' AND is_active AND user_id <> p_user_id)
$$;


--
-- Name: fn_admin_login_alert_window(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_login_alert_window() RETURNS interval
    LANGUAGE sql IMMUTABLE
    AS $$ SELECT interval '40 minutes' $$;


--
-- Name: fn_admin_require(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_require() RETURNS bigint
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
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


--
-- Name: fn_admin_reset_mfa(bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_reset_mfa(p_user_id bigint) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v_admin bigint := fn_admin_require();
BEGIN
    IF p_user_id = v_admin THEN PERFORM fn_admin_self_action(); END IF;
    IF NOT EXISTS (SELECT 1 FROM app_users WHERE user_id = p_user_id) THEN
        RAISE EXCEPTION '사용자가 없습니다' USING ERRCODE = 'no_data_found';
    END IF;
    PERFORM fn_admin_consume_reauth();
    DELETE FROM app_user_recovery_codes WHERE user_id = p_user_id;
    DELETE FROM app_user_mfa WHERE user_id = p_user_id;
    PERFORM fn_admin_revoke_sessions(p_user_id);
    PERFORM fn_auth_event('MFA_RESET', p_user_id, v_admin, NULL, NULL, NULL);
END $$;


--
-- Name: fn_admin_reset_password(bigint, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_reset_password(p_user_id bigint, p_password_hash text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v_admin bigint := fn_admin_require();
BEGIN
    IF p_user_id = v_admin THEN PERFORM fn_admin_self_action(); END IF;
    IF NOT EXISTS (SELECT 1 FROM app_users WHERE user_id = p_user_id) THEN
        RAISE EXCEPTION '사용자가 없습니다' USING ERRCODE = 'no_data_found';
    END IF;
    PERFORM fn_admin_consume_reauth();
    UPDATE app_users SET password_hash = p_password_hash, must_change_password = true WHERE user_id = p_user_id;
    PERFORM fn_auth_settle_user(p_user_id, interval '0');
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = NULL WHERE user_id = p_user_id;
    PERFORM fn_admin_revoke_sessions(p_user_id);
    PERFORM fn_auth_event('PASSWORD_RESET', p_user_id, v_admin, NULL, NULL, NULL);
END $$;


--
-- Name: fn_admin_revoke_sessions(bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_revoke_sessions(p_user_id bigint) RETURNS integer
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE n integer;
BEGIN
    UPDATE app_sessions SET revoked_at = now() WHERE user_id = p_user_id AND revoked_at IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END $$;


--
-- Name: fn_admin_self_action(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_self_action() RETURNS void
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ BEGIN RAISE EXCEPTION USING ERRCODE = 'check_violation', MESSAGE = 'self_action'; END $$;


--
-- Name: fn_admin_set_active(bigint, boolean); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_set_active(p_user_id bigint, p_active boolean) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v_admin bigint := fn_admin_require();
BEGIN
    IF NOT EXISTS (SELECT 1 FROM app_users WHERE user_id = p_user_id) THEN
        RAISE EXCEPTION '사용자가 없습니다' USING ERRCODE = 'no_data_found';
    END IF;
    IF NOT p_active AND p_user_id = v_admin THEN PERFORM fn_admin_self_action(); END IF;
    IF NOT p_active AND fn_admin_is_last_admin(p_user_id) THEN
        RAISE EXCEPTION '마지막 관리자는 비활성화할 수 없습니다' USING ERRCODE = 'check_violation';
    END IF;
    UPDATE app_users SET is_active = p_active WHERE user_id = p_user_id AND is_active IS DISTINCT FROM p_active;
    IF NOT p_active THEN
        PERFORM fn_admin_revoke_sessions(p_user_id);
    END IF;
    PERFORM fn_auth_event(CASE WHEN p_active THEN 'USER_ACTIVATE' ELSE 'USER_DEACTIVATE' END, p_user_id, v_admin, NULL, NULL, NULL);
END $$;


--
-- Name: fn_admin_staff_choices(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_staff_choices() RETURNS TABLE(staff_id integer, staff_name text, department text, staff_role text, linked_user_id bigint)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM fn_app_session_user() u WHERE u.role = 'ADMIN') THEN
        RAISE EXCEPTION '관리자만' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY
        SELECT s.staff_id, s.staff_name::text, s.department::text, s.role::text, u.user_id
        FROM staff s LEFT JOIN app_users u ON u.staff_id = s.staff_id
        ORDER BY s.staff_name, s.staff_id;
END $$;


--
-- Name: FUNCTION fn_admin_staff_choices(); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_admin_staff_choices() IS 'V058 새 사용자·사용자 수정 화면의 직원 고르기(ADMIN 세션만)';


--
-- Name: fn_admin_target_flags(bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_target_flags(p_user_id bigint) RETURNS TABLE(is_self boolean, is_last_admin boolean)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v_me bigint;
BEGIN
    SELECT s.user_id INTO v_me FROM fn_app_session_user() s WHERE s.role = 'ADMIN';
    IF v_me IS NULL THEN
        RAISE EXCEPTION '관리자만' USING ERRCODE = 'insufficient_privilege';
    END IF;
    is_self := p_user_id = v_me;
    is_last_admin := fn_admin_is_last_admin(p_user_id);
    RETURN NEXT;
END $$;


--
-- Name: fn_admin_unlock(bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_unlock(p_user_id bigint) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v_admin bigint := fn_admin_require();
BEGIN
    PERFORM fn_auth_settle_user(p_user_id, interval '0');
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = NULL WHERE user_id = p_user_id;
    PERFORM fn_auth_event('UNLOCK', p_user_id, v_admin, NULL, NULL, NULL);
END $$;


--
-- Name: fn_admin_update_user(bigint, text, text, text, boolean); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_update_user(p_user_id bigint, p_display text, p_role text, p_department text, p_clear_department boolean DEFAULT false) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    v_admin bigint := fn_admin_require();
    o app_users;
    v_role text;
    v_dept text;
BEGIN
    SELECT * INTO o FROM app_users WHERE user_id = p_user_id FOR UPDATE;
    IF o.user_id IS NULL THEN
        RAISE EXCEPTION '사용자가 없습니다' USING ERRCODE = 'no_data_found';
    END IF;
    v_role := coalesce(p_role, o.role);
    v_dept := CASE WHEN p_clear_department THEN NULL ELSE coalesce(p_department, o.department::text) END;
    IF v_role IS DISTINCT FROM o.role THEN
        IF p_user_id = v_admin THEN PERFORM fn_admin_self_action(); END IF;
        IF o.role = 'ADMIN' AND fn_admin_is_last_admin(p_user_id) THEN
            RAISE EXCEPTION '마지막 관리자는 강등할 수 없습니다' USING ERRCODE = 'check_violation';
        END IF;
        PERFORM fn_admin_consume_reauth();
    END IF;
    UPDATE app_users SET display_name = coalesce(p_display, o.display_name), role = v_role, department = v_dept
    WHERE user_id = p_user_id;
    IF v_role IS DISTINCT FROM o.role OR v_dept IS DISTINCT FROM o.department::text THEN
        PERFORM fn_admin_revoke_sessions(p_user_id);
    END IF;
    PERFORM fn_auth_event('USER_UPDATE', p_user_id, v_admin, NULL, NULL,
        jsonb_strip_nulls(jsonb_build_object(
            'role',       CASE WHEN v_role IS DISTINCT FROM o.role THEN jsonb_build_array(o.role, v_role) END,
            'department', CASE WHEN v_dept IS DISTINCT FROM o.department::text THEN jsonb_build_array(o.department, v_dept) END,
            'display_name_changed', CASE WHEN p_display IS DISTINCT FROM NULL AND p_display <> o.display_name THEN true END)));
END $$;


--
-- Name: fn_admin_user_status(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_admin_user_status() RETURNS TABLE(user_id bigint, locked_until timestamp with time zone, mfa_enabled boolean, recovery_codes_left bigint, active_sessions bigint)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM fn_app_session_user() u WHERE u.role = 'ADMIN') THEN
        RAISE EXCEPTION '관리자만 할 수 있습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY
    SELECT u.user_id,
           CASE WHEN l.locked_until > now() THEN l.locked_until END,
           EXISTS (SELECT 1 FROM app_user_mfa m WHERE m.user_id = u.user_id AND m.enabled_at IS NOT NULL),
           (SELECT count(*) FROM app_user_recovery_codes c WHERE c.user_id = u.user_id AND c.used_at IS NULL),
           (SELECT count(*) FROM app_sessions s WHERE s.user_id = u.user_id AND s.revoked_at IS NULL
                AND s.expires_at > now() AND s.last_used_at > now() - interval '30 minutes')
    FROM app_users u LEFT JOIN app_login_state l ON l.user_id = u.user_id
    ORDER BY u.user_id;
END $$;


--
-- Name: fn_api_asset_ip(integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_api_asset_ip(p_asset_id integer) RETURNS inet
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT a.ip_address
    FROM fn_app_session_user() u
    JOIN assets a ON a.asset_id = p_asset_id
    WHERE u.role IN ('ADMIN', 'ANALYST', 'MANAGER')
$$;


--
-- Name: FUNCTION fn_api_asset_ip(p_asset_id integer); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_api_asset_ip(p_asset_id integer) IS 'V046 svc_api 용 자산 IP. ADMIN·ANALYST·MANAGER 에게만 값, 그 외(DEPT_USER·무효 세션) NULL — V024 규칙';


--
-- Name: fn_api_vulnerabilities(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_api_vulnerabilities() RETURNS TABLE(vuln_id integer, cve_id text, description text, cvss_score numeric, severity text, published_date date, attack_tactic text, attack_tactic_id text, attack_technique text, attack_technique_name text, source text, finding_ref text, remediation text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    WITH me AS (SELECT u.role FROM fn_app_session_user() u),
         mine AS (
             SELECT av.vuln_id FROM asset_vulnerabilities av WHERE av.asset_id IN (SELECT fn_app_visible_asset_ids())
             UNION
             SELECT e.vuln_id FROM security_events e
             WHERE e.vuln_id IS NOT NULL AND e.asset_id IN (SELECT fn_app_visible_asset_ids()))
    SELECT v.vuln_id, v.cve_id::text, v.description, v.cvss_score, v.severity::text, v.published_date,
           v.attack_tactic::text, v.attack_tactic_id::text, v.attack_technique::text, v.attack_technique_name::text,
           v.source::text, v.finding_ref::text, v.remediation
    FROM vulnerabilities v
    WHERE EXISTS (SELECT 1 FROM me WHERE me.role IN ('ADMIN', 'ANALYST', 'MANAGER'))
       OR (EXISTS (SELECT 1 FROM me WHERE me.role = 'DEPT_USER') AND v.vuln_id IN (SELECT mine.vuln_id FROM mine))
$$;


--
-- Name: FUNCTION fn_api_vulnerabilities(); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_api_vulnerabilities() IS 'V053 svc_api 용 취약점 기준 정보. ADMIN·ANALYST·MANAGER 전체, DEPT_USER 는 자기 부서 자산에 연결된 것만, 무효 세션 0행';


--
-- Name: fn_app_department(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_app_department() RETURNS text
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT department FROM fn_app_session_user() $$;


--
-- Name: fn_app_role(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_app_role() RETURNS text
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT role FROM fn_app_session_user() $$;


--
-- Name: fn_app_session_user(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_app_session_user() RETURNS TABLE(user_id bigint, role text, department text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT u.user_id, u.role, u.department::text
    FROM app_sessions s
    JOIN app_users u ON u.user_id = s.user_id
    WHERE s.token_hash = sha256(convert_to(NULLIF(current_setting('app.session', true), ''), 'UTF8'))
      AND s.revoked_at IS NULL
      AND s.expires_at > now()
      AND s.last_used_at > now() - interval '30 minutes'          -- 미사용 30분 (V050)
      AND u.is_active
      AND NOT u.must_change_password                              -- 임시 비밀번호인 동안은 업무 불가 (V050)
      AND (s.mfa_verified_at IS NOT NULL
           OR NOT (u.role IN ('ADMIN', 'ANALYST')
                   OR EXISTS (SELECT 1 FROM app_user_mfa m WHERE m.user_id = u.user_id AND m.enabled_at IS NOT NULL)))
$$;


--
-- Name: FUNCTION fn_app_session_user(); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_app_session_user() IS 'V046 app.session(토큰 원문, 트랜잭션 로컬) → sha256 → 유효한 세션의 앱 사용자. 무효면 0행';


--
-- Name: fn_app_user_id(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_app_user_id() RETURNS bigint
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT user_id FROM fn_app_session_user() $$;


--
-- Name: fn_app_users_touch(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_app_users_touch() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    NEW.updated_at := now();
    NEW.created_at := OLD.created_at;          -- 생성 시각은 바꿀 수 없다
    RETURN NEW;
END $$;


--
-- Name: fn_app_visible_asset_ids(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_app_visible_asset_ids() RETURNS SETOF integer
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT a.asset_id
    FROM fn_app_session_user() u
    JOIN assets a ON u.role IN ('ADMIN', 'ANALYST', 'MANAGER')
                  OR (u.role = 'DEPT_USER' AND a.department::text = u.department)
$$;


--
-- Name: FUNCTION fn_app_visible_asset_ids(); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_app_visible_asset_ids() IS 'V046 현재 앱 사용자가 볼 수 있는 asset_id 집합(ADMIN·ANALYST·MANAGER 전체, DEPT_USER 자기 부서, 그 외 없음)';


--
-- Name: fn_archive_audit_log(interval); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_archive_audit_log(p_retention interval DEFAULT '1 year'::interval) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    v_cutoff timestamptz := now() - p_retention;
    v_moved  bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(45170047);                   -- 새 감사 행과 겹치지 않게
    -- 변경 차단 트리거(audit_log·audit_log_archive)를 이 트랜잭션에 한해 예외 처리
    PERFORM set_config('audit_log.maintenance', 'on', true);   -- true = SET LOCAL

    WITH cte AS (
        DELETE FROM audit_log
        WHERE changed_at < v_cutoff
        RETURNING audit_id, table_name, row_pk, operation, old_data, new_data, changed_by, changed_at,
                  prev_hash, row_hash, app_user_id, hash_version
    )
    INSERT INTO audit_log_archive
        (audit_id, table_name, row_pk, operation, old_data, new_data, changed_by, changed_at,
         prev_hash, row_hash, app_user_id, hash_version)
    SELECT audit_id, table_name, row_pk, operation, old_data, new_data, changed_by, changed_at,
           prev_hash, row_hash, app_user_id, hash_version
    FROM cte;

    GET DIAGNOSTICS v_moved = ROW_COUNT;
    PERFORM set_config('audit_log.maintenance', 'off', true);
    RETURN v_moved;
END;
$$;


--
-- Name: FUNCTION fn_archive_audit_log(p_retention interval); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_archive_audit_log(p_retention interval) IS 'audit_log 보존기간 경과분 이관. SECURITY DEFINER + search_path 고정으로 하이재킹 차단.';


--
-- Name: fn_asset_department(integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_asset_department(p_asset_id integer) RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT a.department FROM assets a WHERE a.asset_id = p_asset_id;
$$;


--
-- Name: FUNCTION fn_asset_department(p_asset_id integer); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_asset_department(p_asset_id integer) IS 'asset_id -> 부서 (RLS 우회 조회용). SECURITY DEFINER + search_path 고정으로 하이재킹 차단.';


--
-- Name: fn_audit_archive_guard(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_audit_archive_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF TG_OP = 'INSERT' AND current_setting('audit_log.maintenance', true) = 'on' THEN
        RETURN NEW;                       -- 보관 함수 안에서만
    END IF;
    RAISE EXCEPTION 'audit_log_archive 는 보관 함수(fn_archive_audit_log)만 쓸 수 있습니다: % 불가', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END $$;


--
-- Name: fn_audit_chain_lock(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_audit_chain_lock() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(45170047);
    RETURN NULL;
END $$;


--
-- Name: fn_audit_chain_lock_now(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_audit_chain_lock_now() RETURNS void
    LANGUAGE sql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT pg_advisory_xact_lock(45170047) $$;


--
-- Name: FUNCTION fn_audit_chain_lock_now(); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_audit_chain_lock_now() IS 'V056 감사 해시체인 잠금(트랜잭션 끝까지). 행을 SELECT … FOR UPDATE 로 잠그기 전에 부른다';


--
-- Name: fn_audit_hash(smallint, text, text, text, text, jsonb, jsonb, text, timestamp with time zone, bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_audit_hash(p_version smallint, p_prev text, p_table text, p_row_pk text, p_op text, p_old jsonb, p_new jsonb, p_actor text, p_changed_at timestamp with time zone, p_app_user_id bigint) RETURNS text
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT encode(sha256(convert_to(
        CASE p_version
        WHEN 1 THEN
               p_prev
            || '|' || p_table
            || '|' || COALESCE(p_row_pk, '')
            || '|' || p_op
            || '|' || COALESCE(p_old::text, '')
            || '|' || COALESCE(p_new::text, '')
            || '|' || p_actor
            || '|' || p_changed_at::text
        WHEN 2 THEN
               p_prev
            || '|' || p_table
            || '|' || COALESCE(p_row_pk, '')
            || '|' || p_op
            || '|' || COALESCE(p_old::text, '')
            || '|' || COALESCE(p_new::text, '')
            || '|' || p_actor
            || '|' || to_char(p_changed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
            || '|' || COALESCE(p_app_user_id::text, '')
            || '|v2'
        END, 'UTF8')), 'hex')
$$;


--
-- Name: fn_audit_log_block_mutation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_audit_log_block_mutation() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    -- 보존정책 함수가 SET LOCAL 로 켠 경우에만 통과
    IF current_setting('audit_log.maintenance', true) = 'on' THEN
        IF TG_OP = 'DELETE' THEN
            RETURN OLD;
        END IF;
        RETURN NULL; -- TRUNCATE(문 단위)
    END IF;

    RAISE EXCEPTION 'audit_log 는 append-only 입니다: % 불가 (보존정책 함수만 예외)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;


--
-- Name: fn_audit_row_change(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_audit_row_change() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    v_row_pk     TEXT;
    v_old        JSONB := NULL;
    v_new        JSONB := NULL;
    v_changed_at TIMESTAMPTZ := now();   -- 원본 DEFAULT now() 의미 유지
    v_actor      TEXT := session_user;
    v_app_user   BIGINT;
    v_prev       TEXT;
    v_hash       TEXT;
BEGIN
    -- 스냅샷이 잠금보다 먼저 잡히는 격리 수준에서는 체인이 갈라질 수 있다 → 거부 (V047 머리말 3)
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION '감사 대상 테이블(%)은 READ COMMITTED 트랜잭션에서만 쓸 수 있습니다 (현재 %)',
            TG_TABLE_NAME, current_setting('transaction_isolation')
            USING ERRCODE = 'feature_not_supported';
    END IF;

    IF (TG_OP = 'DELETE') THEN
        v_old := to_jsonb(OLD);
    ELSIF (TG_OP = 'INSERT') THEN
        v_new := to_jsonb(NEW);
    ELSE  -- UPDATE
        v_old := to_jsonb(OLD);
        v_new := to_jsonb(NEW);
    END IF;

    -- app_users: 비밀번호 해시는 남기지 않는다. 바뀌었다는 사실만.
    IF TG_TABLE_NAME = 'app_users' THEN
        IF TG_OP = 'UPDATE' AND (v_old ->> 'password_hash') IS DISTINCT FROM (v_new ->> 'password_hash') THEN
            v_new := (v_new - 'password_hash') || jsonb_build_object('password_hash_changed', true);
        ELSE
            v_new := v_new - 'password_hash';
        END IF;
        v_old := v_old - 'password_hash';
    END IF;

    v_row_pk := CASE TG_TABLE_NAME
        WHEN 'security_events' THEN COALESCE(v_new ->> 'event_id',    v_old ->> 'event_id')
        WHEN 'responses'       THEN COALESCE(v_new ->> 'response_id', v_old ->> 'response_id')
        WHEN 'app_users'       THEN COALESCE(v_new ->> 'user_id',     v_old ->> 'user_id')
        WHEN 'event_cases'     THEN COALESCE(v_new ->> 'event_id',    v_old ->> 'event_id')     -- V054
        WHEN 'vuln_cases'      THEN COALESCE(v_new ->> 'asset_id', v_old ->> 'asset_id') || ':'
                                    || COALESCE(v_new ->> 'vuln_id', v_old ->> 'vuln_id')       -- V055
        WHEN 'deadline_policy' THEN COALESCE(v_new ->> 'kind', v_old ->> 'kind') || ':'
                                    || COALESCE(v_new ->> 'severity', v_old ->> 'severity')     -- V055
        WHEN 'deadline_settings' THEN COALESCE(v_new ->> 'name', v_old ->> 'name')              -- V055
        ELSE NULL
    END;

    v_app_user := fn_app_user_id();       -- 유효한 앱 세션이 없으면 NULL (잡·사람용 role 직접 접속)

    PERFORM pg_advisory_xact_lock(45170047);
    SELECT row_hash INTO v_prev FROM audit_log ORDER BY audit_id DESC LIMIT 1;
    IF v_prev IS NULL THEN
        SELECT row_hash INTO v_prev FROM audit_log_archive ORDER BY audit_id DESC LIMIT 1;
    END IF;
    v_prev := COALESCE(v_prev, repeat('0', 64));

    v_hash := fn_audit_hash(2::smallint, v_prev, TG_TABLE_NAME, v_row_pk, TG_OP, v_old, v_new,
                            v_actor, v_changed_at, v_app_user);

    INSERT INTO audit_log (table_name, row_pk, operation, old_data, new_data,
                           changed_by, changed_at, prev_hash, row_hash, app_user_id, hash_version)
    VALUES (TG_TABLE_NAME, v_row_pk, TG_OP, v_old, v_new,
            v_actor, v_changed_at, v_prev, v_hash, v_app_user, 2);

    IF (TG_OP = 'DELETE') THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;


--
-- Name: FUNCTION fn_audit_row_change(); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_audit_row_change() IS 'security_events/responses 공용 감사 트리거. SECURITY DEFINER + search_path 고정. 각 행에 해시 체인(prev_hash/row_hash) 기록.';


--
-- Name: fn_auth_addr_failures(inet, interval); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_addr_failures(p_addr inet, p_window interval DEFAULT '00:15:00'::interval) RETURNS bigint
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT count(*) FROM auth_events
    WHERE client_addr = p_addr AND event_type IN ('LOGIN_FAIL', 'MFA_FAIL', 'PASSWORD_CHECK_FAIL')
      AND occurred_at > now() - p_window
$$;


--
-- Name: fn_auth_attempt_open(text, bigint, bigint, boolean, bigint, bytea, bytea, inet); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_attempt_open(p_kind text, p_user bigint, p_session bigint, p_matched boolean, p_ref bigint, p_cred bytea, p_login_hmac bytea, p_addr inet) RETURNS uuid
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    v_id      uuid;
    v_refused boolean := false;
    v_used    integer;
BEGIN
    IF p_user IS NOT NULL THEN
        PERFORM 1 FROM app_users WHERE user_id = p_user FOR KEY SHARE;       -- 잠금 순서: app_users 먼저
        PERFORM fn_auth_settle_user(p_user);
        v_refused := fn_auth_lock_held(p_user);
        SELECT CASE WHEN window_started_at >= clock_timestamp() - interval '15 minutes' THEN failed_count ELSE 0 END
          INTO v_used FROM app_login_state WHERE user_id = p_user;
        -- 아직 결과를 받지 않은 시도도 실패로 보고 센다
        SELECT coalesce(v_used, 0) + count(*) INTO v_used FROM app_auth_attempts WHERE user_id = p_user AND NOT refused;
        v_refused := v_refused OR v_used >= 5;
    END IF;
    INSERT INTO app_auth_attempts (kind, user_id, session_id, client_addr, login_hmac, matched, matched_ref, cred_ref, refused)
    VALUES (p_kind, p_user, p_session, p_addr, CASE WHEN p_user IS NULL THEN p_login_hmac END,
            coalesce(p_matched, false), coalesce(p_ref, -1), coalesce(p_cred, ''::bytea), v_refused)
    RETURNING attempt_id INTO v_id;
    RETURN v_id;
END $$;


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: app_auth_attempts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_auth_attempts (
    attempt_id uuid DEFAULT gen_random_uuid() NOT NULL,
    kind text NOT NULL,
    user_id bigint,
    session_id bigint,
    client_addr inet,
    login_hmac bytea,
    matched boolean NOT NULL,
    matched_ref bigint DEFAULT '-1'::integer NOT NULL,
    cred_ref bytea NOT NULL,
    refused boolean NOT NULL,
    begun_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    begun_xid xid8 DEFAULT pg_current_xact_id() NOT NULL,
    CONSTRAINT app_auth_attempts_kind_check CHECK ((kind = ANY (ARRAY['LOGIN'::text, 'PASSWORD'::text, 'MFA'::text, 'RECOVERY'::text]))),
    CONSTRAINT app_auth_attempts_login_hmac_check CHECK (((login_hmac IS NULL) OR (octet_length(login_hmac) = 32)))
);


--
-- Name: TABLE app_auth_attempts; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.app_auth_attempts IS 'V065 결과를 아직 알려 주지 않은 확인 시도. 결과 단계에서 지우고, 60초가 지나면 실패로 정리한다. 함수만 쓴다';


--
-- Name: fn_auth_attempt_take(uuid, text, bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_attempt_take(p_attempt uuid, p_kind text, p_session bigint) RETURNS public.app_auth_attempts
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    a        app_auth_attempts;
    v_active boolean;
    v_locked boolean;
BEGIN
    PERFORM fn_auth_require_read_committed();
    SELECT * INTO a FROM app_auth_attempts WHERE attempt_id = p_attempt;
    IF a.attempt_id IS NULL OR a.kind <> p_kind OR a.session_id IS DISTINCT FROM p_session THEN
        RAISE EXCEPTION '확인 시도가 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF a.begun_xid = pg_current_xact_id() THEN
        RAISE EXCEPTION '시도를 먼저 커밋해야 결과를 받을 수 있습니다' USING ERRCODE = 'invalid_transaction_state';
    END IF;
    IF a.user_id IS NOT NULL THEN
        SELECT is_active INTO v_active FROM app_users WHERE user_id = a.user_id FOR NO KEY UPDATE;
        v_locked := fn_auth_lock_held(a.user_id);
    END IF;
    DELETE FROM app_auth_attempts WHERE attempt_id = p_attempt RETURNING * INTO a;
    IF a.attempt_id IS NULL THEN                                             -- 그 사이 다른 쪽이 썼다(한 번만)
        RAISE EXCEPTION '확인 시도가 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF a.user_id IS NULL THEN
        a.matched := false;
        PERFORM fn_auth_event('LOGIN_FAIL', NULL, NULL, a.client_addr, NULL, jsonb_build_object('unknown_login', true), a.login_hmac);
        RETURN a;
    END IF;
    a.matched := a.matched AND v_active AND NOT v_locked AND NOT a.refused
                 AND a.begun_at > clock_timestamp() - interval '60 seconds'
                 AND a.cred_ref = fn_auth_cred_ref(a.kind, a.user_id);
    -- 2단계: 이미 쓴 시간 단계·복구 코드는 실패
    IF a.matched AND a.kind = 'MFA' THEN
        a.matched := EXISTS (SELECT 1 FROM app_user_mfa m WHERE m.user_id = a.user_id AND m.secret_sha256 IS NOT NULL
                             AND a.matched_ref >= 0 AND (m.last_used_step IS NULL OR a.matched_ref > m.last_used_step));
    ELSIF a.matched AND a.kind = 'RECOVERY' THEN
        a.matched := EXISTS (SELECT 1 FROM app_user_recovery_codes c WHERE c.code_id = a.matched_ref AND c.user_id = a.user_id
                             AND c.used_at IS NULL);
    END IF;
    IF NOT a.matched THEN
        PERFORM fn_auth_register_failure(a.user_id, fn_auth_fail_type(a.kind), a.client_addr, a.session_id);
    END IF;
    RETURN a;
END $$;


--
-- Name: fn_auth_change_password(text, uuid, text, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_change_password(p_token text, p_attempt uuid, p_new_hash text, p_new_token text) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $_$
DECLARE s app_sessions; a app_auth_attempts; v_new bigint;
BEGIN
    PERFORM fn_audit_chain_lock_now();                    -- 관리 함수(V056)와 같은 순서: 감사 체인 → 행
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL OR (s.mfa_verified_at IS NULL AND fn_auth_mfa_required(s.user_id)) THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF p_new_hash IS NULL OR p_new_hash !~ '^\$argon2id-sha256\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$' THEN
        RAISE EXCEPTION '새 비밀번호 형식이 맞지 않습니다' USING ERRCODE = 'invalid_parameter_value';   -- 제약 위반의 DETAIL(행 전체)이 나오지 않게 먼저
    END IF;
    a := fn_auth_attempt_take(p_attempt, 'PASSWORD', s.session_id);
    IF NOT a.matched THEN
        RETURN NULL;
    END IF;
    UPDATE app_users SET password_hash = p_new_hash, must_change_password = false WHERE user_id = s.user_id;
    UPDATE app_sessions SET revoked_at = greatest(now(), created_at) WHERE user_id = s.user_id AND revoked_at IS NULL;
    v_new := fn_auth_issue_session(s.user_id, p_new_token, s.expires_at, s.mfa_verified_at, a.client_addr, s.user_agent);
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL WHERE user_id = s.user_id;
    PERFORM fn_auth_event('PASSWORD_CHANGE', s.user_id, s.user_id, a.client_addr, v_new, NULL);
    RETURN v_new;
END $_$;


--
-- Name: fn_auth_cred_ref(text, bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_cred_ref(p_kind text, p_user bigint) RETURNS bytea
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT coalesce(CASE
        WHEN p_kind IN ('LOGIN', 'PASSWORD') THEN (SELECT sha256(convert_to(password_hash, 'UTF8')) FROM app_users WHERE user_id = p_user)
        ELSE (SELECT coalesce(secret_sha256, ''::bytea) || int8send((extract(epoch FROM created_at) * 1000000)::bigint)
              FROM app_user_mfa WHERE user_id = p_user) END, ''::bytea)
$$;


--
-- Name: fn_auth_event(text, bigint, bigint, inet, bigint, jsonb, bytea); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_event(p_type text, p_user bigint, p_actor bigint, p_addr inet, p_session bigint, p_detail jsonb, p_login_hmac bytea DEFAULT NULL::bytea) RETURNS void
    LANGUAGE sql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    INSERT INTO auth_events (event_type, user_id, actor_user_id, client_addr, session_id, detail, login_hmac)
    VALUES (p_type, p_user, p_actor, p_addr, p_session, p_detail, p_login_hmac)
$$;


--
-- Name: fn_auth_events_block_mutation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_events_block_mutation() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('auth_events.maintenance', true) = 'on' THEN
        RETURN OLD;                                -- 정리 함수 안에서만
    END IF;
    RAISE EXCEPTION 'auth_events 는 추가만 가능합니다: % 불가 (정리 함수만 예외)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END $$;


--
-- Name: fn_auth_fail_type(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_fail_type(p_kind text) RETURNS text
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT CASE p_kind WHEN 'LOGIN' THEN 'LOGIN_FAIL' WHEN 'PASSWORD' THEN 'PASSWORD_CHECK_FAIL' ELSE 'MFA_FAIL' END $$;


--
-- Name: fn_auth_issue_session(bigint, text, timestamp with time zone, timestamp with time zone, inet, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_issue_session(p_user_id bigint, p_token text, p_expires timestamp with time zone, p_mfa_verified timestamp with time zone, p_addr inet, p_ua text) RETURNS bigint
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v_id bigint;
BEGIN
    IF p_token IS NULL OR length(p_token) < 43 THEN          -- 256비트 난수(base64url 43자) 이상만
        RAISE EXCEPTION '세션 토큰이 너무 짧습니다' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    INSERT INTO app_sessions (token_hash, user_id, created_at, last_used_at, expires_at, mfa_verified_at, client_addr, user_agent)
    VALUES (fn_auth_token_hash(p_token), p_user_id, now(), now(), p_expires,
            CASE WHEN p_mfa_verified IS NULL THEN NULL ELSE now() END, p_addr, left(p_ua, 200))
    RETURNING session_id INTO v_id;
    RETURN v_id;
END $$;


--
-- Name: app_sessions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_sessions (
    session_id bigint NOT NULL,
    token_hash bytea NOT NULL,
    user_id bigint NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_used_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    mfa_verified_at timestamp with time zone,
    client_addr inet,
    user_agent text,
    reauth_at timestamp with time zone,
    CONSTRAINT app_sessions_expires_after_created CHECK ((expires_at > created_at)),
    CONSTRAINT app_sessions_max_8h CHECK ((expires_at <= (created_at + '08:00:00'::interval))),
    CONSTRAINT app_sessions_mfa_after_created CHECK (((mfa_verified_at IS NULL) OR (mfa_verified_at >= created_at))),
    CONSTRAINT app_sessions_reauth_after_created CHECK (((reauth_at IS NULL) OR (reauth_at >= created_at))),
    CONSTRAINT app_sessions_revoked_after_created CHECK (((revoked_at IS NULL) OR (revoked_at >= created_at))),
    CONSTRAINT app_sessions_token_hash_sha256 CHECK ((octet_length(token_hash) = 32)),
    CONSTRAINT app_sessions_user_agent_len CHECK (((user_agent IS NULL) OR (length(user_agent) <= 200)))
);


--
-- Name: TABLE app_sessions; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.app_sessions IS 'V045 로그인 세션. 토큰 원문은 저장하지 않고 sha256(토큰) 32바이트만. 무효화 = revoked_at';


--
-- Name: COLUMN app_sessions.reauth_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.app_sessions.reauth_at IS 'V057 현재 비밀번호 재확인 시각(관리 동작 1번에 쓰고 지움, 5분 유효)';


--
-- Name: fn_auth_live_session(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_live_session(p_token text) RETURNS public.app_sessions
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT s.*
    FROM app_sessions s JOIN app_users u ON u.user_id = s.user_id
    WHERE s.token_hash = fn_auth_token_hash(p_token)
      AND s.revoked_at IS NULL
      AND s.expires_at > now()
      AND s.last_used_at > now() - interval '30 minutes'
      AND u.is_active
$$;


--
-- Name: fn_auth_lock_held(bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_lock_held(p_user_id bigint) RETURNS boolean
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v timestamptz;
BEGIN
    INSERT INTO app_login_state (user_id) VALUES (p_user_id) ON CONFLICT (user_id) DO NOTHING;
    SELECT locked_until INTO v FROM app_login_state WHERE user_id = p_user_id FOR UPDATE;
    RETURN v IS NOT NULL AND v > clock_timestamp();
END $$;


--
-- Name: fn_auth_login_begin(text, bytea, bytea, inet); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_login_begin(p_login text, p_proof bytea, p_login_hmac bytea, p_addr inet) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v_user bigint; v_cred bytea;
BEGIN
    PERFORM fn_auth_require_read_committed();
    SELECT user_id INTO v_user FROM app_users WHERE lower(login_name) = lower(p_login);
    v_cred := fn_auth_cred_ref('LOGIN', v_user);
    RETURN fn_auth_attempt_open('LOGIN', v_user, NULL, fn_auth_password_same(v_user, p_proof), NULL, v_cred, p_login_hmac, p_addr);
END $$;


--
-- Name: fn_auth_login_finish(uuid, text, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_login_finish(p_attempt uuid, p_new_token text, p_ua text) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE a app_auth_attempts; v_id bigint;
BEGIN
    a := fn_auth_attempt_take(p_attempt, 'LOGIN', NULL);
    IF NOT a.matched THEN
        RETURN NULL;
    END IF;
    IF NOT fn_auth_mfa_required(a.user_id) THEN
        UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = NULL WHERE user_id = a.user_id;
    END IF;
    v_id := fn_auth_issue_session(a.user_id, p_new_token, now() + interval '8 hours', NULL, a.client_addr, p_ua);
    PERFORM fn_auth_event('LOGIN_OK', a.user_id, NULL, a.client_addr, v_id, NULL);
    RETURN v_id;
END $$;


--
-- Name: fn_auth_logout(text, inet); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_logout(p_token text, p_addr inet) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE s app_sessions;
BEGIN
    SELECT * INTO s FROM app_sessions WHERE token_hash = fn_auth_token_hash(p_token) AND revoked_at IS NULL;
    IF s.session_id IS NULL THEN
        RETURN false;
    END IF;
    UPDATE app_sessions SET revoked_at = now() WHERE session_id = s.session_id;
    PERFORM fn_auth_event('LOGOUT', s.user_id, NULL, p_addr, s.session_id, NULL);
    RETURN true;
END $$;


--
-- Name: fn_auth_mfa_begin(text, bytea, bytea, inet); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_mfa_begin(p_token text, p_ciphertext bytea, p_secret_sha256 bytea, p_addr inet) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE s app_sessions;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF p_secret_sha256 IS NULL THEN
        RAISE EXCEPTION '비밀키 확인값이 필요합니다' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    INSERT INTO app_user_mfa (user_id, secret_ciphertext, secret_sha256, enabled_at, last_used_step, created_at)
    VALUES (s.user_id, p_ciphertext, p_secret_sha256, NULL, NULL, clock_timestamp())
    ON CONFLICT (user_id) DO UPDATE SET secret_ciphertext = EXCLUDED.secret_ciphertext, secret_sha256 = EXCLUDED.secret_sha256,
                                        created_at = EXCLUDED.created_at, last_used_step = NULL
        WHERE app_user_mfa.enabled_at IS NULL;
    IF NOT FOUND THEN
        RAISE EXCEPTION '이미 2단계 인증이 켜져 있습니다' USING ERRCODE = 'unique_violation';
    END IF;
    PERFORM fn_auth_event('MFA_ENROLL_BEGIN', s.user_id, NULL, p_addr, s.session_id, NULL);
END $$;


--
-- Name: fn_auth_mfa_code_begin(text, bytea, text, inet); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_mfa_code_begin(p_token text, p_secret bytea, p_code text, p_addr inet) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE s app_sessions; v_ref bytea; v_cred bytea; v_secret_ok boolean; v_step bigint;
BEGIN
    PERFORM fn_auth_require_read_committed();
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT secret_sha256 INTO v_ref FROM app_user_mfa WHERE user_id = s.user_id;
    v_cred := fn_auth_cred_ref('MFA', s.user_id);
    v_secret_ok := fn_auth_same(sha256(p_secret), v_ref);                    -- 확인값이 없으면(NULL) false
    v_step := fn_auth_totp_step(coalesce(p_secret, ''::bytea), coalesce(p_code, ''));
    RETURN fn_auth_attempt_open('MFA', s.user_id, s.session_id, v_secret_ok AND v_step >= 0, v_step, v_cred, NULL, p_addr);
END $$;


--
-- Name: fn_auth_mfa_complete(text, uuid, text, text[]); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_mfa_complete(p_token text, p_attempt uuid, p_new_token text, p_recovery_codes text[]) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE s app_sessions; a app_auth_attempts; v_new bigint; v_enroll boolean;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- 등록 확인에 복구 코드가 없으면 결과를 보기 전에 거부
    SELECT enabled_at IS NULL INTO v_enroll FROM app_user_mfa WHERE user_id = s.user_id;
    IF v_enroll AND coalesce(cardinality(p_recovery_codes), 0) < 8 THEN
        RAISE EXCEPTION '복구 코드가 필요합니다' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    a := fn_auth_attempt_take(p_attempt, 'MFA', s.session_id);
    IF NOT a.matched THEN
        RETURN NULL;
    END IF;
    IF v_enroll THEN
        UPDATE app_user_mfa SET enabled_at = now(), last_used_step = a.matched_ref WHERE user_id = s.user_id AND enabled_at IS NULL;
        IF NOT FOUND THEN                                                    -- 그 사이 다른 세션이 켰다
            RAISE EXCEPTION '2단계 상태가 바뀌었습니다' USING ERRCODE = 'insufficient_privilege';
        END IF;
        DELETE FROM app_user_recovery_codes WHERE user_id = s.user_id;
        INSERT INTO app_user_recovery_codes (user_id, code_hash)
        SELECT s.user_id, sha256(convert_to(c, 'UTF8')) FROM unnest(p_recovery_codes) c;
    ELSE
        UPDATE app_user_mfa SET last_used_step = a.matched_ref WHERE user_id = s.user_id;
    END IF;
    UPDATE app_sessions SET revoked_at = greatest(now(), created_at) WHERE session_id = s.session_id;
    v_new := fn_auth_issue_session(s.user_id, p_new_token, s.expires_at, now(), a.client_addr, s.user_agent);
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL WHERE user_id = s.user_id;
    PERFORM fn_auth_event(CASE WHEN v_enroll THEN 'MFA_ENROLL' ELSE 'MFA_OK' END, s.user_id, NULL, a.client_addr, v_new, NULL);
    RETURN v_new;
END $$;


--
-- Name: fn_auth_mfa_required(bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_mfa_required(p_user_id bigint) RETURNS boolean
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT EXISTS (SELECT 1 FROM app_users u WHERE u.user_id = p_user_id AND u.role IN ('ADMIN', 'ANALYST'))
        OR EXISTS (SELECT 1 FROM app_user_mfa m WHERE m.user_id = p_user_id AND m.enabled_at IS NOT NULL)
$$;


--
-- Name: fn_auth_mfa_state(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_mfa_state(p_token text) RETURNS TABLE(secret_ciphertext bytea, enabled boolean, ready boolean)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT m.secret_ciphertext, m.enabled_at IS NOT NULL, m.secret_sha256 IS NOT NULL
    FROM fn_auth_live_session(p_token) s JOIN app_user_mfa m ON m.user_id = s.user_id
$$;


--
-- Name: fn_auth_my_sessions(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_my_sessions(p_token text) RETURNS TABLE(session_id bigint, created_at timestamp with time zone, last_used_at timestamp with time zone, expires_at timestamp with time zone, client_addr inet, user_agent text, is_current boolean)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT a.session_id, a.created_at, a.last_used_at, a.expires_at, a.client_addr, a.user_agent,
           a.session_id = me.session_id
    FROM fn_auth_live_session(p_token) me
    JOIN app_sessions a ON a.user_id = me.user_id
    WHERE a.revoked_at IS NULL AND a.expires_at > now() AND a.last_used_at > now() - interval '30 minutes'
    ORDER BY a.created_at DESC
$$;


--
-- Name: fn_auth_password_begin(text, bytea, inet); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_password_begin(p_token text, p_proof bytea, p_addr inet) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE s app_sessions; v_cred bytea;
BEGIN
    PERFORM fn_auth_require_read_committed();
    s := fn_auth_live_session(p_token);
    -- 2단계 대기 세션은 거부: 받아 주면 맞는 비밀번호로 실패 횟수를 지워 2단계 코드를 잠금 없이 계속 맞혀 볼 수 있다
    IF s.session_id IS NULL OR (s.mfa_verified_at IS NULL AND fn_auth_mfa_required(s.user_id)) THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    v_cred := fn_auth_cred_ref('PASSWORD', s.user_id);
    RETURN fn_auth_attempt_open('PASSWORD', s.user_id, s.session_id, fn_auth_password_same(s.user_id, p_proof), NULL, v_cred, NULL, p_addr);
END $$;


--
-- Name: fn_auth_password_params(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_password_params(p_login text) RETURNS TABLE(salt bytea, memory_kib integer, time_cost integer, parallelism integer, hash_len integer)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $_$
    SELECT coalesce((SELECT decode(split_part(u.password_hash, '$', 5) || '==', 'base64') FROM app_users u
                     WHERE lower(u.login_name) = lower(p_login)),
                    substring(sha256(k.fake_salt_key || convert_to(lower(coalesce(p_login, '')), 'UTF8')) FROM 1 FOR 16)),
           65536, 3, 4, 32
    FROM app_auth_secret k
$_$;


--
-- Name: fn_auth_password_same(bigint, bytea); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_password_same(p_user bigint, p_proof bytea) RETURNS boolean
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $_$
DECLARE v text;
BEGIN
    SELECT split_part(password_hash, '$', 6) INTO v FROM app_users WHERE user_id = p_user;
    RETURN fn_auth_same(sha256(coalesce(p_proof, ''::bytea)), decode(coalesce(v, repeat('A', 43)) || '=', 'base64'))
           AND v IS NOT NULL AND coalesce(octet_length(p_proof), 0) = 32;
END $_$;


--
-- Name: fn_auth_reauth_finish(text, uuid); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_reauth_finish(p_token text, p_attempt uuid) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE s app_sessions; a app_auth_attempts;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL OR (s.mfa_verified_at IS NULL AND fn_auth_mfa_required(s.user_id)) THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    a := fn_auth_attempt_take(p_attempt, 'PASSWORD', s.session_id);
    IF NOT a.matched THEN
        RETURN false;
    END IF;
    UPDATE app_sessions SET reauth_at = greatest(now(), created_at) WHERE session_id = s.session_id;
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL WHERE user_id = s.user_id;
    PERFORM fn_auth_event('REAUTH_OK', s.user_id, s.user_id, a.client_addr, s.session_id, NULL);
    RETURN true;
END $$;


--
-- Name: fn_auth_recovery_begin(text, text, inet); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_recovery_begin(p_token text, p_code text, p_addr inet) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE s app_sessions; v_code bigint; v_cred bytea;
BEGIN
    PERFORM fn_auth_require_read_committed();
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    v_cred := fn_auth_cred_ref('RECOVERY', s.user_id);
    SELECT max(c.code_id) INTO v_code
    FROM app_user_recovery_codes c JOIN app_user_mfa m ON m.user_id = c.user_id AND m.enabled_at IS NOT NULL
    WHERE c.user_id = s.user_id AND c.used_at IS NULL AND fn_auth_same(c.code_hash, sha256(convert_to(coalesce(p_code, ''), 'UTF8')));
    RETURN fn_auth_attempt_open('RECOVERY', s.user_id, s.session_id, v_code IS NOT NULL, v_code, v_cred, NULL, p_addr);
END $$;


--
-- Name: fn_auth_recovery_complete(text, uuid, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_recovery_complete(p_token text, p_attempt uuid, p_new_token text) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE s app_sessions; a app_auth_attempts; v_new bigint;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RAISE EXCEPTION '세션이 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    a := fn_auth_attempt_take(p_attempt, 'RECOVERY', s.session_id);
    IF NOT a.matched THEN
        RETURN NULL;
    END IF;
    UPDATE app_user_recovery_codes SET used_at = greatest(now(), created_at) WHERE code_id = a.matched_ref;
    UPDATE app_sessions SET revoked_at = greatest(now(), created_at) WHERE session_id = s.session_id;
    v_new := fn_auth_issue_session(s.user_id, p_new_token, s.expires_at, now(), a.client_addr, s.user_agent);
    UPDATE app_login_state SET failed_count = 0, window_started_at = NULL WHERE user_id = s.user_id;
    PERFORM fn_auth_event('RECOVERY_USED', s.user_id, NULL, a.client_addr, v_new,
                          jsonb_build_object('remaining', (SELECT count(*) FROM app_user_recovery_codes
                                                           WHERE user_id = s.user_id AND used_at IS NULL)));
    RETURN v_new;
END $$;


--
-- Name: fn_auth_register_failure(bigint, text, inet, bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_register_failure(p_user_id bigint, p_type text, p_addr inet, p_session bigint) RETURNS timestamp with time zone
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    st    app_login_state;
    n     integer;
    v_now timestamptz;
BEGIN
    INSERT INTO app_login_state (user_id) VALUES (p_user_id) ON CONFLICT (user_id) DO NOTHING;
    SELECT * INTO st FROM app_login_state WHERE user_id = p_user_id FOR UPDATE;
    v_now := clock_timestamp();

    IF st.locked_until IS NOT NULL AND st.locked_until > v_now THEN
        PERFORM fn_auth_event(p_type, p_user_id, NULL, p_addr, p_session, jsonb_build_object('locked', true));
        RETURN st.locked_until;                    -- 잠긴 동안의 시도는 기록만(잠금을 늘리지 않음)
    END IF;

    IF st.window_started_at IS NULL OR st.window_started_at < v_now - interval '15 minutes' THEN
        st.failed_count := 1;
        st.window_started_at := v_now;
    ELSE
        st.failed_count := st.failed_count + 1;
    END IF;
    PERFORM fn_auth_event(p_type, p_user_id, NULL, p_addr, p_session, jsonb_build_object('count', st.failed_count));

    IF st.failed_count >= 5 THEN
        UPDATE app_login_state SET failed_count = 0, window_started_at = NULL, locked_until = v_now + interval '15 minutes'
        WHERE user_id = p_user_id;
        UPDATE app_sessions s SET revoked_at = greatest(v_now, s.created_at)
        FROM app_users u
        WHERE u.user_id = s.user_id AND s.user_id = p_user_id AND s.revoked_at IS NULL
          AND (s.session_id = p_session                                         -- 실패가 일어난 세션
               OR u.must_change_password                                        -- 임시 비밀번호 상태
               OR (s.mfa_verified_at IS NULL AND fn_auth_mfa_required(p_user_id)));   -- 2단계 대기
        GET DIAGNOSTICS n = ROW_COUNT;
        PERFORM fn_auth_event('LOCKED', p_user_id, NULL, p_addr, p_session,
                              jsonb_build_object('minutes', 15, 'revoked_sessions', n));
        RETURN v_now + interval '15 minutes';
    END IF;

    UPDATE app_login_state SET failed_count = st.failed_count, window_started_at = st.window_started_at, locked_until = NULL
    WHERE user_id = p_user_id;
    RETURN NULL;
END $$;


--
-- Name: fn_auth_require_read_committed(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_require_read_committed() RETURNS void
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION '이 함수는 READ COMMITTED 에서만 씁니다' USING ERRCODE = 'invalid_transaction_state';
    END IF;
END $$;


--
-- Name: fn_auth_revoke_my_session(text, bigint, inet); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_revoke_my_session(p_token text, p_session_id bigint, p_addr inet) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    me app_sessions;
    n  integer;
BEGIN
    me := fn_auth_live_session(p_token);
    IF me.session_id IS NULL THEN
        RETURN false;
    END IF;
    UPDATE app_sessions SET revoked_at = now()
    WHERE session_id = p_session_id AND user_id = me.user_id AND revoked_at IS NULL;   -- 남의 세션 번호는 0행
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n = 1 THEN
        PERFORM fn_auth_event('SESSION_REVOKE', me.user_id, me.user_id, p_addr, p_session_id, NULL);
    END IF;
    RETURN n = 1;
END $$;


--
-- Name: fn_auth_same(bytea, bytea); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_same(a bytea, b bytea) RETURNS boolean
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE k bytea := secdb_crypto.gen_random_bytes(32);
BEGIN
    RETURN (sha256(k || coalesce(a, ''::bytea)) = sha256(k || coalesce(b, ''::bytea))) AND a IS NOT NULL AND b IS NOT NULL;
END $$;


--
-- Name: fn_auth_session_locked(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_session_locked(p_token text) RETURNS boolean
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT EXISTS (SELECT 1 FROM fn_auth_live_session(p_token) s JOIN app_login_state l ON l.user_id = s.user_id
                   WHERE l.locked_until > clock_timestamp())
$$;


--
-- Name: fn_auth_session_state(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_session_state(p_token text) RETURNS TABLE(session_id bigint, user_id bigint, login_name text, display_name text, role text, department text, mfa_required boolean, mfa_enabled boolean, mfa_pending boolean, mfa_verified boolean, must_change_password boolean, created_at timestamp with time zone, expires_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT s.session_id, u.user_id, u.login_name, u.display_name, u.role, u.department::text,
           fn_auth_mfa_required(u.user_id),
           EXISTS (SELECT 1 FROM app_user_mfa m WHERE m.user_id = u.user_id AND m.enabled_at IS NOT NULL),
           EXISTS (SELECT 1 FROM app_user_mfa m WHERE m.user_id = u.user_id AND m.enabled_at IS NULL),
           s.mfa_verified_at IS NOT NULL,
           u.must_change_password, s.created_at, s.expires_at
    FROM fn_auth_live_session(p_token) s JOIN app_users u ON u.user_id = s.user_id
$$;


--
-- Name: fn_auth_settle_attempts(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_settle_attempts() RETURNS integer
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE a app_auth_attempts; u bigint; n integer := 0;
BEGIN
    FOR a IN SELECT * FROM app_auth_attempts WHERE user_id IS NULL AND begun_at <= clock_timestamp() - interval '60 seconds'
             ORDER BY begun_at FOR UPDATE SKIP LOCKED LOOP
        DELETE FROM app_auth_attempts WHERE attempt_id = a.attempt_id;
        PERFORM fn_auth_event('LOGIN_FAIL', NULL, NULL, a.client_addr, NULL, jsonb_build_object('unknown_login', true), a.login_hmac);
        n := n + 1;
    END LOOP;
    FOR u IN SELECT DISTINCT user_id FROM app_auth_attempts
             WHERE user_id IS NOT NULL AND begun_at <= clock_timestamp() - interval '60 seconds' ORDER BY 1 LOOP
        PERFORM 1 FROM app_login_state WHERE user_id = u FOR UPDATE SKIP LOCKED;
        IF FOUND THEN
            n := n + fn_auth_settle_user(u);
        END IF;
    END LOOP;
    RETURN n;
END $$;


--
-- Name: fn_auth_settle_user(bigint, interval); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_settle_user(p_user_id bigint, p_age interval DEFAULT '00:01:00'::interval) RETURNS integer
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE a app_auth_attempts; n integer := 0;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM app_auth_attempts WHERE user_id = p_user_id AND begun_at <= clock_timestamp() - p_age) THEN
        RETURN 0;
    END IF;
    PERFORM fn_auth_lock_held(p_user_id);
    FOR a IN SELECT * FROM app_auth_attempts WHERE user_id = p_user_id AND begun_at <= clock_timestamp() - p_age
             ORDER BY begun_at, attempt_id FOR UPDATE LOOP
        DELETE FROM app_auth_attempts WHERE attempt_id = a.attempt_id;
        PERFORM fn_auth_register_failure(p_user_id, fn_auth_fail_type(a.kind), a.client_addr, a.session_id);
        n := n + 1;
    END LOOP;
    RETURN n;
END $$;


--
-- Name: fn_auth_token_hash(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_token_hash(p_token text) RETURNS bytea
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT sha256(convert_to(NULLIF(p_token, ''), 'UTF8')) $$;


--
-- Name: fn_auth_totp_at(bytea, bigint, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_totp_at(p_secret bytea, p_step bigint, p_digits integer DEFAULT 6) RETURNS text
    LANGUAGE plpgsql IMMUTABLE STRICT
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    mac bytea := secdb_crypto.hmac(int8send(p_step), p_secret, 'sha1');
    o   integer := get_byte(mac, 19) & 15;
    v   bigint;
BEGIN
    v := ((get_byte(mac, o) & 127)::bigint << 24) | (get_byte(mac, o + 1) << 16) | (get_byte(mac, o + 2) << 8) | get_byte(mac, o + 3);
    RETURN lpad((v % (10::numeric ^ p_digits)::bigint)::text, p_digits, '0');
END $$;


--
-- Name: fn_auth_totp_step(bytea, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_totp_step(p_secret bytea, p_code text) RETURNS bigint
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    t bigint := floor(extract(epoch FROM clock_timestamp()) / 30)::bigint;
    s bigint;
    found_step bigint := -1;
BEGIN
    FOR s IN t - 1 .. t + 1 LOOP
        IF fn_auth_same(convert_to(fn_auth_totp_at(p_secret, s), 'UTF8'), convert_to(p_code, 'UTF8')) THEN
            found_step := s;
        END IF;
    END LOOP;
    RETURN found_step;
END $$;


--
-- Name: fn_auth_touch(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_auth_touch(p_token text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE s app_sessions;
BEGIN
    s := fn_auth_live_session(p_token);
    IF s.session_id IS NULL THEN
        RETURN false;
    END IF;
    IF s.last_used_at < now() - interval '1 minute' THEN
        UPDATE app_sessions SET last_used_at = now() WHERE session_id = s.session_id;
    END IF;
    RETURN true;
END $$;


--
-- Name: fn_block_mutation_append_only(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_block_mutation_append_only() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    RAISE EXCEPTION '% 는 추가만 가능합니다: % 불가', TG_TABLE_NAME, TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;


--
-- Name: fn_case_actions(integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_actions(p_event integer) RETURNS text[]
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE u record; c event_cases; v_sev text; a text; out text[] := '{}';
BEGIN
    SELECT s.user_id, s.role INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN RETURN out; END IF;
    SELECT e.severity INTO v_sev FROM security_events e
    WHERE e.event_id = p_event AND e.asset_id IN (SELECT fn_app_visible_asset_ids());
    IF v_sev IS NULL THEN RETURN out; END IF;
    SELECT * INTO c FROM event_cases WHERE event_id = p_event;
    FOREACH a IN ARRAY ARRAY['ASSIGN', 'CLAIM', 'START', 'RESPOND', 'REQUEST_REVIEW', 'PROPOSE_CLOSE', 'CLOSE',
                             'CLOSE_NOW', 'SEND_BACK', 'REOPEN'] LOOP
        IF fn_case_rule(a, c, v_sev, u.user_id, u.role) IS NULL THEN out := out || a; END IF;
    END LOOP;
    RETURN out;
END $$;


--
-- Name: fn_case_apply(text, integer, integer, bigint, text, text, integer, text, uuid); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_apply(p_action text, p_event integer, p_version integer, p_assignee bigint DEFAULT NULL::bigint, p_reason text DEFAULT NULL::text, p_note text DEFAULT NULL::text, p_duplicate_of integer DEFAULT NULL::integer, p_text text DEFAULT NULL::text, p_request_id uuid DEFAULT NULL::uuid) RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    u        record;
    c        event_cases;
    n        event_cases;
    v_sev    text;
    v_rule   text;
    v_note   text;
    v_resp   integer;
    v_dup    text;
    v_reason text;
    v_ext    jsonb := '{}';
BEGIN
    SELECT s.user_id, s.role, s.department INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'no_data_found', MESSAGE = 'not_found';
    END IF;
    -- 볼 수 없는 이벤트는 없는 것과 같다
    SELECT e.severity INTO v_sev FROM security_events e
    WHERE e.event_id = p_event AND e.asset_id IN (SELECT fn_app_visible_asset_ids())
    FOR NO KEY UPDATE OF e;            -- 이벤트 → 처리 건 순서로 잠근다(상태 동기화가 이벤트 행을 고치므로 공유 잠금이면 교착)
    IF v_sev IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'no_data_found', MESSAGE = 'not_found';
    END IF;
    SELECT * INTO c FROM event_cases WHERE event_id = p_event FOR UPDATE;

    -- 재전송: 같은 요청 번호의 조치가 이미 있으면 그대로 돌려준다(버전 검사 전)
    IF p_action = 'RESPOND' AND p_request_id IS NOT NULL THEN
        SELECT r.response_id INTO v_resp FROM responses r
        WHERE r.event_id = p_event AND r.client_request_id = p_request_id;
        IF v_resp IS NOT NULL THEN
            IF NOT EXISTS (SELECT 1 FROM responses r WHERE r.response_id = v_resp AND r.app_user_id = u.user_id) THEN
                PERFORM fn_case_bad_input('request_id_reused');
            END IF;
            RETURN jsonb_build_object('version', c.version, 'state', c.state, 'response_id', v_resp, 'replayed', true);
        END IF;
    END IF;

    v_rule := fn_case_rule(p_action, c, v_sev, u.user_id, u.role);
    IF v_rule IS NOT NULL THEN PERFORM fn_case_raise(v_rule); END IF;
    IF p_version IS NULL OR p_version <> c.version THEN
        RAISE EXCEPTION USING ERRCODE = 'EV409', MESSAGE = 'version_conflict';
    END IF;

    n := c;
    n.version := c.version + 1;
    n.updated_at := now();
    n.legacy := false;

    CASE p_action
    WHEN 'ASSIGN' THEN
        IF p_assignee IS NULL OR NOT fn_case_eligible(p_assignee, p_event) THEN PERFORM fn_case_bad_input('assignee_ineligible'); END IF;
        IF p_assignee = c.assignee_user_id AND c.state = 'ASSIGNED' THEN PERFORM fn_case_bad_input('already_assigned'); END IF;
        v_note := fn_case_note(p_note, false);
        n.state := 'ASSIGNED'; n.assignee_user_id := p_assignee; n.work_started_at := NULL;
    WHEN 'CLAIM' THEN
        n.state := 'ASSIGNED'; n.assignee_user_id := u.user_id; n.work_started_at := NULL;
    WHEN 'START' THEN
        n.state := 'IN_PROGRESS'; n.work_started_at := now();
    WHEN 'RESPOND' THEN
        IF p_request_id IS NULL THEN PERFORM fn_case_bad_input('request_id_required'); END IF;
        IF nullif(btrim(coalesce(p_text, '')), '') IS NULL THEN PERFORM fn_case_bad_input('action_required'); END IF;
        IF char_length(btrim(p_text)) > 2000 THEN PERFORM fn_case_bad_input('action_too_long'); END IF;
        INSERT INTO responses (event_id, staff_id, app_user_id, action_taken, action_date, status, client_request_id)
        VALUES (p_event, NULL, u.user_id, btrim(p_text), now(), 'COMPLETED', p_request_id)
        RETURNING response_id INTO v_resp;
        v_ext := jsonb_build_object('response_id', v_resp);
    WHEN 'REQUEST_REVIEW' THEN
        v_note := fn_case_note(p_note, false);
        n.state := 'PENDING_REVIEW'; n.review_kind := 'COMPLETION';
    WHEN 'PROPOSE_CLOSE', 'CLOSE_NOW' THEN
        IF p_action = 'PROPOSE_CLOSE' AND p_reason NOT IN ('FALSE_POSITIVE', 'DUPLICATE', 'RISK_ACCEPTED') OR p_reason IS NULL THEN
            PERFORM fn_case_bad_input('reason_invalid');
        END IF;
        IF p_reason NOT IN ('FIXED', 'FALSE_POSITIVE', 'DUPLICATE', 'RISK_ACCEPTED') THEN PERFORM fn_case_bad_input('reason_invalid'); END IF;
        IF p_action = 'CLOSE_NOW' AND p_reason = 'RISK_ACCEPTED' AND u.role <> 'ADMIN' THEN
            PERFORM fn_case_raise('F:risk_accept_admin_only');
        END IF;
        IF p_reason = 'DUPLICATE' THEN
            v_dup := fn_case_duplicate_ok(p_event, p_duplicate_of);
            IF v_dup IS NOT NULL THEN PERFORM fn_case_bad_input(v_dup); END IF;
        ELSIF p_duplicate_of IS NOT NULL THEN
            PERFORM fn_case_bad_input('duplicate_of_unexpected');
        END IF;
        v_note := fn_case_note(p_note, true);
        n.duplicate_of := CASE WHEN p_reason = 'DUPLICATE' THEN p_duplicate_of END;
        IF p_action = 'PROPOSE_CLOSE' THEN
            n.state := 'PENDING_REVIEW'; n.review_kind := 'CLOSE_PROPOSAL'; n.proposed_reason := p_reason; n.proposed_by := u.user_id;
        ELSE
            n.state := 'CLOSED'; n.close_reason := p_reason; n.closed_by := u.user_id; n.closed_at := now();
        END IF;
        v_reason := p_reason;
    WHEN 'CLOSE' THEN
        v_reason := CASE c.review_kind WHEN 'COMPLETION' THEN 'FIXED' ELSE c.proposed_reason END;
        IF v_reason = 'DUPLICATE' THEN                      -- 제안 뒤 원본 쪽이 바뀌었을 수 있다
            v_dup := fn_case_duplicate_ok(p_event, c.duplicate_of);
            IF v_dup IS NOT NULL THEN PERFORM fn_case_bad_input(v_dup); END IF;
        END IF;
        v_note := fn_case_note(p_note, false);
        n.state := 'CLOSED'; n.close_reason := v_reason; n.closed_by := u.user_id; n.closed_at := now();
        n.review_kind := NULL; n.proposed_reason := NULL; n.proposed_by := NULL;
    WHEN 'SEND_BACK' THEN
        v_note := fn_case_note(p_note, true);
        n.review_kind := NULL; n.proposed_reason := NULL; n.proposed_by := NULL; n.duplicate_of := NULL;
        IF c.assignee_user_id IS NOT NULL AND fn_case_eligible(c.assignee_user_id, p_event) THEN
            n.state := 'IN_PROGRESS'; n.work_started_at := now();
        ELSE
            n.state := 'NEW'; n.assignee_user_id := NULL; n.work_started_at := NULL;
        END IF;
    WHEN 'REOPEN' THEN
        v_note := fn_case_note(p_note, true);
        IF p_assignee IS NOT NULL AND NOT fn_case_eligible(p_assignee, p_event) THEN PERFORM fn_case_bad_input('assignee_ineligible'); END IF;
        n.close_reason := NULL; n.closed_by := NULL; n.closed_at := NULL; n.duplicate_of := NULL; n.work_started_at := NULL;
        n.assignee_user_id := p_assignee;
        n.state := CASE WHEN p_assignee IS NULL THEN 'NEW' ELSE 'ASSIGNED' END;
    END CASE;

    UPDATE event_cases SET state = n.state, assignee_user_id = n.assignee_user_id, review_kind = n.review_kind,
           proposed_reason = n.proposed_reason, proposed_by = n.proposed_by, close_reason = n.close_reason,
           duplicate_of = n.duplicate_of, closed_by = n.closed_by, closed_at = n.closed_at,
           work_started_at = n.work_started_at, legacy = n.legacy, version = n.version, updated_at = n.updated_at
    WHERE event_id = p_event;

    INSERT INTO event_case_history (event_id, actor_user_id, actor_role, action, from_state, to_state,
                                    from_assignee, to_assignee, reason_code, note, duplicate_of, response_id, severity)
    VALUES (p_event, u.user_id, u.role, p_action, c.state, n.state, c.assignee_user_id, n.assignee_user_id,
            v_reason, v_note, CASE WHEN v_reason = 'DUPLICATE' THEN n.duplicate_of END, v_resp, v_sev);

    RETURN jsonb_build_object('version', n.version, 'state', n.state) || v_ext;
END $$;


--
-- Name: fn_case_assign(integer, bigint, integer, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_assign(p_event integer, p_assignee bigint, p_version integer, p_note text DEFAULT NULL::text) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('ASSIGN', p_event, p_version, p_assignee => p_assignee, p_note => p_note) $$;


--
-- Name: fn_case_assignable_users(integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_assignable_users(p_event integer) RETURNS TABLE(user_id bigint, display_name text, role text)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v_role text := fn_app_role();
BEGIN
    IF v_role IS NULL OR NOT EXISTS (SELECT 1 FROM security_events e WHERE e.event_id = p_event
                                     AND e.asset_id IN (SELECT fn_app_visible_asset_ids())) THEN
        RAISE EXCEPTION USING ERRCODE = 'no_data_found', MESSAGE = 'not_found';
    END IF;
    IF v_role NOT IN ('ADMIN', 'ANALYST') THEN
        RAISE EXCEPTION USING ERRCODE = 'insufficient_privilege', MESSAGE = 'reviewer_only';
    END IF;
    RETURN QUERY
    SELECT u.user_id, u.display_name, u.role FROM app_users u
    WHERE fn_case_eligible(u.user_id, p_event) ORDER BY u.role, u.display_name, u.user_id;
END $$;


--
-- Name: fn_case_bad_input(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_bad_input(p_code text) RETURNS void
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ BEGIN RAISE EXCEPTION USING ERRCODE = 'invalid_parameter_value', MESSAGE = p_code; END $$;


--
-- Name: fn_case_block_delete(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_block_delete() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM security_events WHERE event_id = OLD.event_id) THEN
        RAISE EXCEPTION 'event_cases 는 이벤트가 있는 동안 지울 수 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END $$;


--
-- Name: fn_case_blocked(integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_blocked(p_event integer) RETURNS TABLE(action text, code text)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE u record; c event_cases; v_sev text; a text; r text;
BEGIN
    SELECT s.user_id, s.role INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN RETURN; END IF;
    SELECT e.severity INTO v_sev FROM security_events e
    WHERE e.event_id = p_event AND e.asset_id IN (SELECT fn_app_visible_asset_ids());
    IF v_sev IS NULL THEN RETURN; END IF;
    SELECT * INTO c FROM event_cases WHERE event_id = p_event;
    FOREACH a IN ARRAY ARRAY['ASSIGN', 'CLAIM', 'START', 'RESPOND', 'REQUEST_REVIEW', 'PROPOSE_CLOSE', 'CLOSE',
                             'CLOSE_NOW', 'SEND_BACK', 'REOPEN'] LOOP
        r := fn_case_rule(a, c, v_sev, u.user_id, u.role);
        IF r IS NOT NULL AND r <> 'S:state' THEN action := a; code := substr(r, 3); RETURN NEXT; END IF;
    END LOOP;
END $$;


--
-- Name: fn_case_can(integer, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_can(p_event integer, p_action text) RETURNS boolean
    LANGUAGE plpgsql STABLE SECURITY DEFINER COST 1000
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE u record; c event_cases; v_sev text;
BEGIN
    SELECT s.user_id, s.role INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN RETURN false; END IF;
    SELECT e.severity INTO v_sev FROM security_events e
    WHERE e.event_id = p_event AND e.asset_id IN (SELECT fn_app_visible_asset_ids());
    IF v_sev IS NULL THEN RETURN false; END IF;
    SELECT * INTO c FROM event_cases WHERE event_id = p_event;
    RETURN fn_case_rule(p_action, c, v_sev, u.user_id, u.role) IS NULL;
END $$;


--
-- Name: fn_case_claim(integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_claim(p_event integer, p_version integer) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('CLAIM', p_event, p_version) $$;


--
-- Name: fn_case_close(integer, integer, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_close(p_event integer, p_version integer, p_note text DEFAULT NULL::text) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('CLOSE', p_event, p_version, p_note => p_note) $$;


--
-- Name: fn_case_close_now(integer, text, text, integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_close_now(p_event integer, p_reason text, p_note text, p_duplicate_of integer, p_version integer) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('CLOSE_NOW', p_event, p_version, p_reason => p_reason, p_note => p_note,
                           p_duplicate_of => p_duplicate_of) $$;


--
-- Name: fn_case_cycle_floor(integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_cycle_floor(p_event integer) RETURNS bigint
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT coalesce(max(h.history_id), 0) FROM event_case_history h WHERE h.event_id = p_event AND h.action = 'REOPEN' $$;


--
-- Name: fn_case_deadline_on_insert(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_deadline_on_insert() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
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


--
-- Name: fn_case_deadline_on_reopen(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_deadline_on_reopen() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v_sev text;
BEGIN
    IF NEW.has_deadline AND OLD.state = 'CLOSED' AND NEW.state <> 'CLOSED' THEN
        SELECT severity INTO v_sev FROM security_events WHERE event_id = NEW.event_id;
        NEW.cycle_opened_at := now();
        NEW.due_period := fn_deadline_period('EVENT', v_sev);
        NEW.due_severity := v_sev;
        NEW.due_at := NEW.cycle_opened_at + NEW.due_period;
    END IF;
    RETURN NEW;
END $$;


--
-- Name: fn_case_deadline_on_severity(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_deadline_on_severity() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE c event_cases; v_period interval; v_new timestamptz;
BEGIN
    IF NEW.severity IS NOT DISTINCT FROM OLD.severity THEN RETURN NULL; END IF;
    SELECT * INTO c FROM event_cases WHERE event_id = NEW.event_id FOR UPDATE;
    IF NOT FOUND OR NOT c.has_deadline OR c.state = 'CLOSED' THEN RETURN NULL; END IF;
    v_period := fn_deadline_period('EVENT', NEW.severity);
    IF v_period >= c.due_period THEN RETURN NULL; END IF;
    v_new := least(c.due_at, now() + v_period);
    UPDATE event_cases SET due_period = v_period, due_severity = NEW.severity, due_at = v_new WHERE event_id = NEW.event_id;
    IF v_new < c.due_at THEN
        INSERT INTO event_case_history (event_id, action, from_state, to_state, reason_code, note, severity, due_at)
        VALUES (NEW.event_id, 'DEADLINE_SHORTENED', c.state, c.state, 'severity_changed',
                format('%s → %s, 기한 %s → %s', OLD.severity, NEW.severity,
                       to_char(c.due_at AT TIME ZONE 'Asia/Seoul', 'YYYY-MM-DD HH24:MI'),
                       to_char(v_new AT TIME ZONE 'Asia/Seoul', 'YYYY-MM-DD HH24:MI')),
                NEW.severity, v_new);
    END IF;
    RETURN NULL;
END $$;


--
-- Name: fn_case_dept_responded(integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_dept_responded(p_event integer) RETURNS boolean
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT EXISTS (SELECT 1 FROM event_case_history h
                   WHERE h.event_id = p_event AND h.action = 'RESPOND' AND h.actor_role = 'DEPT_USER'
                     AND h.history_id > fn_case_cycle_floor(p_event))
$$;


--
-- Name: fn_case_duplicate_ok(integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_duplicate_ok(p_event integer, p_original integer) RETURNS text
    LANGUAGE plpgsql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v_cur integer := p_original; v_n integer := 0;
BEGIN
    IF p_original IS NULL THEN RETURN 'duplicate_of_required'; END IF;
    IF p_original = p_event THEN RETURN 'duplicate_self'; END IF;
    IF NOT EXISTS (SELECT 1 FROM security_events WHERE event_id = p_original) THEN RETURN 'duplicate_not_found'; END IF;
    LOOP
        SELECT duplicate_of INTO v_cur FROM event_cases WHERE event_id = v_cur;
        EXIT WHEN v_cur IS NULL;
        IF v_cur = p_event THEN RETURN 'duplicate_cycle'; END IF;
        v_n := v_n + 1;
        IF v_n > 1000 THEN RETURN 'duplicate_cycle'; END IF;
    END LOOP;
    RETURN NULL;
END $$;


--
-- Name: fn_case_eligible(bigint, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_eligible(p_user bigint, p_event integer) RETURNS boolean
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT EXISTS (
        SELECT 1 FROM app_users u, security_events e JOIN assets a ON a.asset_id = e.asset_id
        WHERE u.user_id = p_user AND e.event_id = p_event AND u.is_active
          AND (u.role IN ('ADMIN', 'ANALYST') OR (u.role = 'DEPT_USER' AND u.department = a.department::text)))
$$;


--
-- Name: fn_case_event_status(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_event_status(p_state text) RETURNS text
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog'
    AS $$ SELECT CASE p_state WHEN 'NEW' THEN 'OPEN' WHEN 'CLOSED' THEN 'RESOLVED' ELSE 'IN_PROGRESS' END $$;


--
-- Name: fn_case_guard_event_status(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_guard_event_status() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v_state text;
BEGIN
    IF NEW.status IS NOT DISTINCT FROM OLD.status THEN
        RETURN NEW;
    END IF;
    SELECT state INTO v_state FROM event_cases WHERE event_id = NEW.event_id;
    IF v_state IS NULL OR fn_case_event_status(v_state) <> NEW.status THEN
        RAISE EXCEPTION 'security_events.status 는 처리 상태(event_cases.state=%)를 따릅니다 — 상태는 fn_case_* 로 바꾸세요', v_state
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
    RETURN NEW;
END $$;


--
-- Name: fn_case_history_block_mutation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_history_block_mutation() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    RAISE EXCEPTION 'event_case_history 는 추가만 가능합니다: % 불가', TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;


--
-- Name: fn_case_history_deadline(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_history_deadline() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE c record;
BEGIN
    SELECT has_deadline, due_at, closed_at INTO c FROM event_cases WHERE event_id = NEW.event_id;
    IF c.has_deadline THEN
        NEW.due_at := coalesce(NEW.due_at, c.due_at);
        IF NEW.action IN ('CLOSE', 'CLOSE_NOW') THEN
            NEW.on_time := c.closed_at <= c.due_at;
        END IF;
    END IF;
    RETURN NEW;
END $$;


--
-- Name: fn_case_is_actor(bigint, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_is_actor(p_user bigint, p_event integer) RETURNS boolean
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    WITH f AS (SELECT fn_case_cycle_floor(p_event) AS floor_id)
    SELECT EXISTS (SELECT 1 FROM event_case_history h, f
                   WHERE h.event_id = p_event AND h.actor_user_id = p_user AND h.history_id > f.floor_id
                     AND h.action IN ('RESPOND', 'REQUEST_REVIEW', 'PROPOSE_CLOSE'))
        OR EXISTS (SELECT 1 FROM responses r, f
                   WHERE f.floor_id = 0 AND r.event_id = p_event AND r.app_user_id = p_user)
$$;


--
-- Name: fn_case_note(text, boolean); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_note(p_note text, p_required boolean) RETURNS text
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v text := nullif(btrim(coalesce(p_note, '')), '');
BEGIN
    IF v IS NULL AND p_required THEN PERFORM fn_case_bad_input('note_required'); END IF;
    IF v IS NOT NULL AND char_length(v) > 2000 THEN PERFORM fn_case_bad_input('note_too_long'); END IF;
    RETURN v;
END $$;


--
-- Name: fn_case_on_asset_change(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_on_asset_change() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF NEW.department IS DISTINCT FROM OLD.department THEN
        PERFORM fn_case_release_ineligible(
            ARRAY(SELECT c.event_id FROM event_cases c JOIN security_events e USING (event_id)
                  WHERE e.asset_id = NEW.asset_id AND c.assignee_user_id IS NOT NULL),
            'asset_department_changed');
    END IF;
    RETURN NULL;
END $$;


--
-- Name: fn_case_on_event_asset_change(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_on_event_asset_change() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF NEW.asset_id IS DISTINCT FROM OLD.asset_id THEN
        PERFORM fn_case_release_ineligible(ARRAY[NEW.event_id], 'event_asset_changed');
    END IF;
    RETURN NULL;
END $$;


--
-- Name: fn_case_on_event_insert(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_on_event_insert() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    INSERT INTO event_cases (event_id, state, legacy)
    VALUES (NEW.event_id,
            CASE NEW.status WHEN 'OPEN' THEN 'NEW' WHEN 'IN_PROGRESS' THEN 'IN_PROGRESS' ELSE 'CLOSED' END,
            NEW.status <> 'OPEN');
    RETURN NULL;
END $$;


--
-- Name: fn_case_on_user_change(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_on_user_change() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF NEW.is_active IS DISTINCT FROM OLD.is_active OR NEW.role IS DISTINCT FROM OLD.role
       OR NEW.department IS DISTINCT FROM OLD.department THEN
        PERFORM fn_case_release_ineligible(
            ARRAY(SELECT event_id FROM event_cases WHERE assignee_user_id = NEW.user_id),
            CASE WHEN NOT NEW.is_active THEN 'assignee_deactivated'
                 WHEN NEW.role IS DISTINCT FROM OLD.role THEN 'assignee_role_changed'
                 ELSE 'assignee_department_changed' END);
    END IF;
    RETURN NULL;
END $$;


--
-- Name: fn_case_propose_close(integer, text, text, integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_propose_close(p_event integer, p_reason text, p_note text, p_duplicate_of integer, p_version integer) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('PROPOSE_CLOSE', p_event, p_version, p_reason => p_reason, p_note => p_note,
                           p_duplicate_of => p_duplicate_of) $$;


--
-- Name: fn_case_raise(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_raise(p_rule text) RETURNS void
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF p_rule LIKE 'F:%' THEN
        RAISE EXCEPTION USING ERRCODE = 'insufficient_privilege', MESSAGE = substr(p_rule, 3);
    END IF;
    RAISE EXCEPTION USING ERRCODE = 'object_not_in_prerequisite_state', MESSAGE = substr(p_rule, 3);
END $$;


--
-- Name: fn_case_release_ineligible(integer[], text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_release_ineligible(p_events integer[], p_reason text) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE r record; n integer := 0;
BEGIN
    -- fn_case_apply 와 같은 순서(이벤트 → 처리 건)로 잠근다
    PERFORM 1 FROM security_events WHERE event_id = ANY (p_events) ORDER BY event_id FOR NO KEY UPDATE;
    PERFORM 1 FROM event_cases WHERE event_id = ANY (p_events) ORDER BY event_id FOR UPDATE;
    FOR r IN SELECT c.event_id, c.state, c.assignee_user_id, e.severity
             FROM event_cases c JOIN security_events e USING (event_id)
             WHERE c.event_id = ANY (p_events) AND c.state IN ('ASSIGNED', 'IN_PROGRESS')
               AND c.assignee_user_id IS NOT NULL AND NOT fn_case_eligible(c.assignee_user_id, c.event_id)
             ORDER BY c.event_id
             FOR UPDATE OF c
    LOOP
        UPDATE event_cases SET state = 'NEW', assignee_user_id = NULL, work_started_at = NULL,
               version = version + 1, updated_at = now()
        WHERE event_id = r.event_id;
        INSERT INTO event_case_history (event_id, actor_user_id, actor_role, action, from_state, to_state,
                                        from_assignee, to_assignee, reason_code, severity)
        VALUES (r.event_id, NULL, NULL, 'AUTO_UNASSIGN', r.state, 'NEW', r.assignee_user_id, NULL, p_reason, r.severity);
        n := n + 1;
    END LOOP;
    RETURN n;
END $$;


--
-- Name: fn_case_reopen(integer, text, bigint, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_reopen(p_event integer, p_note text, p_assignee bigint, p_version integer) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('REOPEN', p_event, p_version, p_assignee => p_assignee, p_note => p_note) $$;


--
-- Name: fn_case_request_review(integer, integer, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_request_review(p_event integer, p_version integer, p_note text DEFAULT NULL::text) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('REQUEST_REVIEW', p_event, p_version, p_note => p_note) $$;


--
-- Name: fn_case_respond(integer, text, uuid, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_respond(p_event integer, p_action text, p_request_id uuid, p_version integer) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('RESPOND', p_event, p_version, p_text => p_action, p_request_id => p_request_id) $$;


--
-- Name: event_cases; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.event_cases (
    event_id integer NOT NULL,
    state text NOT NULL,
    assignee_user_id bigint,
    review_kind text,
    proposed_reason text,
    proposed_by bigint,
    close_reason text,
    duplicate_of integer,
    closed_by bigint,
    closed_at timestamp with time zone,
    work_started_at timestamp with time zone,
    legacy boolean DEFAULT false NOT NULL,
    version integer DEFAULT 1 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    has_deadline boolean DEFAULT false NOT NULL,
    cycle_opened_at timestamp with time zone,
    due_at timestamp with time zone,
    due_period interval,
    due_severity text,
    CONSTRAINT event_cases_assigned_has_assignee CHECK (((state <> 'ASSIGNED'::text) OR (assignee_user_id IS NOT NULL))),
    CONSTRAINT event_cases_closed_shape CHECK ((((state = 'CLOSED'::text) AND (((close_reason IS NOT NULL) AND (closed_by IS NOT NULL) AND (closed_at IS NOT NULL)) OR legacy)) OR ((state <> 'CLOSED'::text) AND (close_reason IS NULL) AND (closed_by IS NULL) AND (closed_at IS NULL)))),
    CONSTRAINT event_cases_deadline_shape CHECK (((NOT has_deadline) OR ((due_at IS NOT NULL) AND (cycle_opened_at IS NOT NULL) AND (due_period IS NOT NULL)))),
    CONSTRAINT event_cases_duplicate_not_self CHECK (((duplicate_of IS NULL) OR (duplicate_of <> event_id))),
    CONSTRAINT event_cases_duplicate_shape CHECK (((duplicate_of IS NOT NULL) = (('DUPLICATE'::text = COALESCE(close_reason, ''::text)) OR ('DUPLICATE'::text = COALESCE(proposed_reason, ''::text))))),
    CONSTRAINT event_cases_legacy_shape CHECK (((NOT legacy) OR ((state = ANY (ARRAY['IN_PROGRESS'::text, 'CLOSED'::text])) AND (assignee_user_id IS NULL)))),
    CONSTRAINT event_cases_new_no_assignee CHECK (((state <> 'NEW'::text) OR (assignee_user_id IS NULL))),
    CONSTRAINT event_cases_proposed_reason_check CHECK ((proposed_reason = ANY (ARRAY['FALSE_POSITIVE'::text, 'DUPLICATE'::text, 'RISK_ACCEPTED'::text]))),
    CONSTRAINT event_cases_reason_check CHECK ((close_reason = ANY (ARRAY['FIXED'::text, 'FALSE_POSITIVE'::text, 'DUPLICATE'::text, 'RISK_ACCEPTED'::text]))),
    CONSTRAINT event_cases_review_kind_check CHECK ((review_kind = ANY (ARRAY['COMPLETION'::text, 'CLOSE_PROPOSAL'::text]))),
    CONSTRAINT event_cases_review_shape CHECK ((((state = 'PENDING_REVIEW'::text) AND (review_kind IS NOT NULL) AND ((review_kind = 'COMPLETION'::text) = (proposed_reason IS NULL)) AND ((review_kind = 'COMPLETION'::text) OR (proposed_by IS NOT NULL))) OR ((state <> 'PENDING_REVIEW'::text) AND (review_kind IS NULL) AND (proposed_reason IS NULL) AND (proposed_by IS NULL)))),
    CONSTRAINT event_cases_state_check CHECK ((state = ANY (ARRAY['NEW'::text, 'ASSIGNED'::text, 'IN_PROGRESS'::text, 'PENDING_REVIEW'::text, 'CLOSED'::text]))),
    CONSTRAINT event_cases_version_pos CHECK ((version >= 1)),
    CONSTRAINT event_cases_working_has_assignee CHECK (((state <> 'IN_PROGRESS'::text) OR (assignee_user_id IS NOT NULL) OR legacy))
);


--
-- Name: TABLE event_cases; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.event_cases IS 'V054 이벤트 처리 상태(이벤트당 한 건). 바꾸는 것은 fn_case_* 함수만. security_events.status 는 이 표를 따른다';


--
-- Name: COLUMN event_cases.legacy; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.event_cases.legacy IS 'V054 흐름 밖에서 정해진 상태(기존 이벤트·스크립트 입력) — 담당자·종료 사유를 지어내지 않고 비워 둠';


--
-- Name: COLUMN event_cases.has_deadline; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.event_cases.has_deadline IS 'V055 기한 대상. V061 부터 새 건은 출처 종류가 COLLECTED 인 것만. 예시·합성·V055 이전·legacy 는 false';


--
-- Name: fn_case_rule(text, public.event_cases, text, bigint, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_rule(p_action text, c public.event_cases, p_severity text, p_user bigint, p_role text) RETURNS text
    LANGUAGE plpgsql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    RETURN fn_flow_rule(p_action, c.state, c.assignee_user_id, c.review_kind, c.proposed_reason, p_severity, p_user, p_role,
        CASE WHEN p_action = 'CLOSE' AND p_severity IN ('HIGH', 'CRITICAL') THEN fn_case_is_actor(p_user, c.event_id) ELSE false END,
        CASE WHEN p_action = 'CLOSE_NOW' THEN fn_case_dept_responded(c.event_id) ELSE false END,
        CASE WHEN p_action = 'REQUEST_REVIEW' THEN EXISTS (
                 SELECT 1 FROM responses r WHERE r.event_id = c.event_id AND r.app_user_id = p_user
                   AND r.action_date >= coalesce(c.work_started_at, '-infinity'))
             ELSE true END);
END $$;


--
-- Name: fn_case_send_back(integer, text, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_send_back(p_event integer, p_note text, p_version integer) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('SEND_BACK', p_event, p_version, p_note => p_note) $$;


--
-- Name: fn_case_start(integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_start(p_event integer, p_version integer) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_case_apply('START', p_event, p_version) $$;


--
-- Name: fn_case_sync_event_status(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_sync_event_status() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF fn_case_event_status(NEW.state) IS DISTINCT FROM fn_case_event_status(OLD.state)
       OR EXISTS (SELECT 1 FROM security_events WHERE event_id = NEW.event_id
                  AND status IS DISTINCT FROM fn_case_event_status(NEW.state)) THEN
        UPDATE security_events SET status = fn_case_event_status(NEW.state)
        WHERE event_id = NEW.event_id AND status IS DISTINCT FROM fn_case_event_status(NEW.state);
    END IF;
    RETURN NULL;
END $$;


--
-- Name: fn_case_user_names(bigint[]); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_case_user_names(p_ids bigint[]) RETURNS TABLE(user_id bigint, display_name text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    WITH me AS (SELECT s.user_id, s.role FROM fn_app_session_user() s),
         vis AS (SELECT e.event_id FROM security_events e WHERE e.asset_id IN (SELECT fn_app_visible_asset_ids()))
    SELECT u.user_id, u.display_name
    FROM app_users u, me
    WHERE u.user_id = ANY (p_ids)
      AND (me.role IN ('ADMIN', 'ANALYST', 'MANAGER')
           OR u.user_id = me.user_id
           OR EXISTS (SELECT 1 FROM event_cases c JOIN vis USING (event_id)
                      WHERE u.user_id IN (c.assignee_user_id, c.proposed_by, c.closed_by))
           OR EXISTS (SELECT 1 FROM event_case_history h JOIN vis USING (event_id)
                      WHERE u.user_id IN (h.actor_user_id, h.from_assignee, h.to_assignee))
           OR EXISTS (SELECT 1 FROM responses r JOIN vis USING (event_id) WHERE r.app_user_id = u.user_id))
$$;


--
-- Name: fn_current_dept(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_current_dept() RETURNS text
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT r.department::text FROM rls_role_department r WHERE r.role_name = current_user;
$$;


--
-- Name: FUNCTION fn_current_dept(); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_current_dept() IS 'V048 현재 DB role 의 부서(rls_role_department 매핑만). app.department 설정값은 보지 않는다';


--
-- Name: fn_cvss_band(numeric); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_cvss_band(p_score numeric) RETURNS text
    LANGUAGE sql IMMUTABLE
    AS $$
    SELECT CASE
        WHEN p_score IS NULL      THEN NULL
        WHEN p_score >= 9.0       THEN 'CRITICAL'
        WHEN p_score >= 7.0       THEN 'HIGH'
        WHEN p_score >= 4.0       THEN 'MEDIUM'
        WHEN p_score >  0.0       THEN 'LOW'
        ELSE 'NONE'
    END;
$$;


--
-- Name: FUNCTION fn_cvss_band(p_score numeric); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_cvss_band(p_score numeric) IS 'CVSS v3.x 점수를 정성 등급(NONE/LOW/MEDIUM/HIGH/CRITICAL)으로 변환';


--
-- Name: fn_data_sources_frozen(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_data_sources_frozen() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    RAISE EXCEPTION '출처 목록(data_sources)은 바꾸거나 지울 수 없습니다 — 새 마이그레이션으로 새 출처를 더하세요'
        USING ERRCODE = 'insufficient_privilege';
END $$;


--
-- Name: fn_deadline_digest_claim(integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_deadline_digest_claim(p_limit integer DEFAULT 5) RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    v_key  text := 'digest:' || fn_kst_date(now());
    v_soon interval := make_interval(hours => fn_deadline_setting('due_soon_hours')::int);
    v_cnt  jsonb;
    v_top  jsonb;
    v_id   bigint;
    v_sum  text;
BEGIN
    IF EXISTS (SELECT 1 FROM alert_log WHERE alert_type = 'DEADLINE_DIGEST' AND ref_key = v_key AND channels <> '{}') THEN
        RETURN jsonb_build_object('status', 'already_sent', 'ref_key', v_key);
    END IF;
    WITH items AS (
        SELECT 'EVENT' AS kind, '이벤트 #' || e.event_id AS ref, a.asset_name, e.severity::text AS severity, c.due_at AS due
        FROM event_cases c JOIN security_events e USING (event_id) JOIN assets a ON a.asset_id = e.asset_id
        WHERE c.has_deadline AND c.state <> 'CLOSED' AND c.due_at <= now() + v_soon
        UNION ALL
        SELECT 'VULN', coalesce(v.cve_id, v.finding_ref, '취약점 #' || v.vuln_id), a.asset_name, coalesce(c.due_tier, v.severity),
               fn_vuln_due_end(c.due_date)
        FROM vuln_cases c JOIN vulnerabilities v ON v.vuln_id = c.vuln_id JOIN assets a ON a.asset_id = c.asset_id
        WHERE c.state <> 'CLOSED' AND fn_vuln_due_end(c.due_date) <= now() + v_soon
    )
    SELECT jsonb_build_object(
               'event_overdue', count(*) FILTER (WHERE kind = 'EVENT' AND due <= now()),
               'event_soon',    count(*) FILTER (WHERE kind = 'EVENT' AND due > now()),
               'vuln_overdue',  count(*) FILTER (WHERE kind = 'VULN' AND due <= now()),
               'vuln_soon',     count(*) FILTER (WHERE kind = 'VULN' AND due > now())),
           coalesce((SELECT jsonb_agg(t ORDER BY t.due, t.ref) FROM (
                SELECT kind, ref, asset_name, severity, due, due <= now() AS overdue FROM items
                ORDER BY due, CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END, ref
                LIMIT greatest(p_limit, 0)) t), '[]')
    INTO v_cnt, v_top
    FROM items;
    IF (v_cnt ->> 'event_overdue')::int + (v_cnt ->> 'event_soon')::int + (v_cnt ->> 'vuln_overdue')::int
       + (v_cnt ->> 'vuln_soon')::int = 0 THEN
        RETURN jsonb_build_object('status', 'nothing', 'ref_key', v_key);
    END IF;
    v_sum := format('기한 초과 %s건(이벤트 %s · 취약점 %s), 24시간 안 %s건(이벤트 %s · 취약점 %s)',
                    (v_cnt ->> 'event_overdue')::int + (v_cnt ->> 'vuln_overdue')::int, v_cnt ->> 'event_overdue', v_cnt ->> 'vuln_overdue',
                    (v_cnt ->> 'event_soon')::int + (v_cnt ->> 'vuln_soon')::int, v_cnt ->> 'event_soon', v_cnt ->> 'vuln_soon');
    INSERT INTO alert_log (alert_type, ref_key, severity, summary, is_synthetic, payload)
    VALUES ('DEADLINE_DIGEST', v_key,
            CASE WHEN (v_cnt ->> 'event_overdue')::int + (v_cnt ->> 'vuln_overdue')::int > 0 THEN 'HIGH' ELSE 'MEDIUM' END,
            v_sum, false, jsonb_build_object('counts', v_cnt, 'top', v_top))
    ON CONFLICT (alert_type, ref_key) DO UPDATE SET summary = EXCLUDED.summary, severity = EXCLUDED.severity,
           payload = EXCLUDED.payload
        WHERE alert_log.channels = '{}'
    RETURNING alert_id INTO v_id;
    IF v_id IS NULL THEN
        RETURN jsonb_build_object('status', 'already_sent', 'ref_key', v_key);
    END IF;
    RETURN jsonb_build_object('status', 'claimed', 'alert_id', v_id, 'ref_key', v_key, 'summary', v_sum,
                              'counts', v_cnt, 'top', v_top);
END $$;


--
-- Name: fn_deadline_digest_mark(bigint, text[]); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_deadline_digest_mark(p_alert_id bigint, p_channels text[]) RETURNS void
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    UPDATE alert_log SET channels = coalesce(p_channels, '{}')
    WHERE alert_id = p_alert_id AND alert_type = 'DEADLINE_DIGEST' AND channels = '{}'
$$;


--
-- Name: fn_deadline_due_soon(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_deadline_due_soon() RETURNS interval
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT make_interval(hours => fn_deadline_setting('due_soon_hours')::int) $$;


--
-- Name: fn_deadline_period(text, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_deadline_period(p_kind text, p_severity text) RETURNS interval
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT period FROM deadline_policy WHERE kind = p_kind AND severity = p_severity $$;


--
-- Name: fn_deadline_refresh(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_deadline_refresh() RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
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


--
-- Name: fn_deadline_setting(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_deadline_setting(p_name text) RETURNS numeric
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT value FROM deadline_settings WHERE name = p_name $$;


--
-- Name: fn_event_department(integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_event_department(p_event_id integer) RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT a.department
    FROM security_events e
    JOIN assets a ON a.asset_id = e.asset_id
    WHERE e.event_id = p_event_id;
$$;


--
-- Name: FUNCTION fn_event_department(p_event_id integer); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_event_department(p_event_id integer) IS 'event_id -> 자산 부서 (RLS 우회 조회용). SECURITY DEFINER + search_path 고정으로 하이재킹 차단.';


--
-- Name: fn_ext_text(text, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_ext_text(p_text text, p_max integer) RETURNS text
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT nullif(btrim(left(btrim(regexp_replace(p_text,
        '[\s\u0001-\u001f\u007f-\u00a0\u061c\u180e\u200b-\u200f\u2028-\u202f\u2060-\u206f\ufeff\ufff9-\ufffb]+', ' ', 'g')), p_max)), '')
$$;


--
-- Name: fn_flow_rule(text, text, bigint, text, text, text, bigint, text, boolean, boolean, boolean); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_flow_rule(p_action text, p_state text, p_assignee bigint, p_review_kind text, p_proposed_reason text, p_severity text, p_user bigint, p_role text, p_is_actor boolean, p_dept_responded boolean, p_has_new_response boolean) RETURNS text
    LANGUAGE plpgsql IMMUTABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    v_reviewer boolean := p_role IN ('ADMIN', 'ANALYST');
    v_assignee boolean := p_assignee IS NOT NULL AND p_assignee = p_user;
    v_reason   text;
BEGIN
    IF p_role = 'MANAGER' THEN RETURN 'F:read_only'; END IF;
    CASE p_action
    WHEN 'ASSIGN' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF p_state NOT IN ('NEW', 'ASSIGNED', 'IN_PROGRESS') THEN RETURN 'S:state'; END IF;
    WHEN 'CLAIM' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF p_state <> 'NEW' THEN RETURN 'S:state'; END IF;
    WHEN 'START' THEN
        IF p_state <> 'ASSIGNED' THEN RETURN CASE WHEN v_assignee THEN 'S:state' ELSE 'F:not_assignee' END; END IF;
        IF NOT v_assignee THEN RETURN 'F:not_assignee'; END IF;
    WHEN 'RESPOND', 'REQUEST_REVIEW' THEN
        IF p_state <> 'IN_PROGRESS' THEN RETURN CASE WHEN v_assignee THEN 'S:state' ELSE 'F:not_assignee' END; END IF;
        IF NOT v_assignee THEN RETURN 'F:not_assignee'; END IF;
        IF p_action = 'REQUEST_REVIEW' AND NOT p_has_new_response THEN
            RETURN 'S:no_response';
        END IF;
    WHEN 'PROPOSE_CLOSE' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF p_state NOT IN ('NEW', 'ASSIGNED', 'IN_PROGRESS') THEN RETURN 'S:state'; END IF;
    WHEN 'CLOSE' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF p_state <> 'PENDING_REVIEW' THEN RETURN 'S:state'; END IF;
        v_reason := CASE p_review_kind WHEN 'COMPLETION' THEN 'FIXED' ELSE p_proposed_reason END;
        IF v_reason = 'RISK_ACCEPTED' AND p_role <> 'ADMIN' THEN RETURN 'F:risk_accept_admin_only'; END IF;
        IF p_severity IN ('HIGH', 'CRITICAL') AND p_is_actor THEN
            RETURN 'F:needs_other_reviewer';
        END IF;
    WHEN 'CLOSE_NOW' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF p_state NOT IN ('NEW', 'ASSIGNED', 'IN_PROGRESS') THEN RETURN 'S:state'; END IF;
        IF p_severity NOT IN ('LOW', 'MEDIUM') THEN RETURN 'S:high_needs_review'; END IF;
        IF p_dept_responded THEN RETURN 'S:dept_response_needs_review'; END IF;
    WHEN 'SEND_BACK' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF p_state <> 'PENDING_REVIEW' THEN RETURN 'S:state'; END IF;
    WHEN 'REOPEN' THEN
        IF NOT v_reviewer THEN RETURN 'F:reviewer_only'; END IF;
        IF p_state <> 'CLOSED' THEN RETURN 'S:state'; END IF;
    ELSE
        RETURN 'S:unknown_action';
    END CASE;
    RETURN NULL;
END $$;


--
-- Name: fn_image_scan_adopt(integer, text, jsonb); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_image_scan_adopt(p_asset integer, p_image text, p_findings jsonb) RETURNS integer
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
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


--
-- Name: fn_image_scan_import(jsonb, text[]); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_image_scan_import(p_batch jsonb, p_confirm_zero text[] DEFAULT '{}'::text[]) RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $_$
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
END $_$;


--
-- Name: FUNCTION fn_image_scan_import(p_batch jsonb, p_confirm_zero text[]); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_image_scan_import(p_batch jsonb, p_confirm_zero text[]) IS 'V063·V064 이미지 점검 결과 가져오기(svc_image_scan 전용). 전부 들어가거나 전혀 안 들어간다. 같은 결과를 다시 넣으면 unchanged, 경로만 더한 같은 결과면 targets_filled';


--
-- Name: fn_image_scan_reject(text, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_image_scan_reject(p_image text, p_why text) RETURNS void
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    RAISE EXCEPTION '이미지 점검 결과를 거부합니다(%): %', coalesce(fn_ext_text(p_image, 100), '?'), p_why
        USING ERRCODE = 'invalid_parameter_value';
END $$;


--
-- Name: fn_image_scan_rows(text, jsonb); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_image_scan_rows(p_image text, p_findings jsonb) RETURNS TABLE(vuln_ref text, pkg_type text, pkg_name text, pkg_target text, installed_version text, fixed_version text, fix_status text, severity text, severity_source text, cvss_score numeric, title text, published_date date)
    LANGUAGE plpgsql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $_$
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
END $_$;


--
-- Name: fn_image_scan_sha_without_target(jsonb); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_image_scan_sha_without_target(p_img jsonb) RETURNS text
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT encode(sha256(convert_to(jsonb_set(p_img, '{findings}',
        coalesce((SELECT jsonb_agg(CASE WHEN jsonb_typeof(x) = 'object' THEN x - 'target' ELSE x END ORDER BY o)
                  FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_img -> 'findings') = 'array' THEN p_img -> 'findings'
                                                 ELSE '[]'::jsonb END) WITH ORDINALITY t(x, o)), '[]'::jsonb))::text, 'UTF8')), 'hex')
$$;


--
-- Name: fn_image_scan_time(text, text, jsonb); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_image_scan_time(p_image text, p_name text, p_value jsonb) RETURNS timestamp with time zone
    LANGUAGE plpgsql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $_$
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
END $_$;


--
-- Name: fn_kst_date(timestamp with time zone); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_kst_date(p_at timestamp with time zone) RETURNS date
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog'
    AS $$ SELECT (p_at AT TIME ZONE 'Asia/Seoul')::date $$;


--
-- Name: fn_linux_addr(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_linux_addr(p text) RETURNS inet
    LANGUAGE plpgsql IMMUTABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $_$
BEGIN
    IF p IS NULL OR p !~ '^[0-9a-fA-F.:]{2,45}$' THEN RETURN NULL; END IF;
    RETURN p::inet;
EXCEPTION WHEN invalid_text_representation THEN RETURN NULL;
END $_$;


--
-- Name: fn_linux_admin_group(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_linux_admin_group(p_group text) RETURNS text
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT CASE WHEN p_group IN ('sudo', 'lxd', 'docker') THEN 'HIGH' WHEN p_group = 'adm' THEN 'MEDIUM' END $$;


--
-- Name: fn_linux_event_new(text, text, text, text, text, bigint, bigint, integer, boolean); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_linux_event_new(p_host text, p_rule text, p_key text, p_severity text, p_desc text, p_line_id bigint, p_first_line bigint, p_parent integer, p_uncertain boolean) RETURNS integer
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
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


--
-- Name: fn_linux_log_begin(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_linux_log_begin(p_host text) RETURNS jsonb
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v jsonb;
BEGIN
    SELECT jsonb_build_object('cursor', s.cursor, 'started', s.started_at IS NOT NULL) INTO v FROM linux_log_state s WHERE s.host = p_host;
    IF v IS NULL THEN PERFORM fn_linux_log_reject('등록하지 않은 서버'); END IF;
    RETURN v;
END $$;


--
-- Name: FUNCTION fn_linux_log_begin(p_host text); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_linux_log_begin(p_host text) IS 'V067 수집 시작: 어디까지 받았는지(커서). svc_linux_log 전용';


--
-- Name: fn_linux_log_import(jsonb); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_linux_log_import(p jsonb) RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $_$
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
END $_$;


--
-- Name: FUNCTION fn_linux_log_import(p jsonb); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_linux_log_import(p jsonb) IS 'V067 로그 묶음 넣기 + 커서 옮기기 + 규칙(한 트랜잭션). svc_linux_log 전용';


--
-- Name: fn_linux_log_reject(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_linux_log_reject(p_why text) RETURNS void
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ BEGIN RAISE EXCEPTION '리눅스 로그 묶음을 거부합니다: %', p_why USING ERRCODE = 'invalid_parameter_value'; END $$;


--
-- Name: fn_linux_log_report(text, text, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_linux_log_report(p_host text, p_status text, p_reason text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $_$
BEGIN
    IF p_status NOT IN ('OFF', 'ERROR') OR p_status IS NULL OR coalesce(p_reason, '') !~ '^[a-z0-9_]{1,40}$' THEN
        PERFORM fn_linux_log_reject('상태 값이 다름');
    END IF;
    UPDATE linux_log_state SET status_since = CASE WHEN status = p_status THEN status_since ELSE now() END,
           status = p_status, status_reason = p_reason, last_attempt_at = now() WHERE host = p_host;
    IF NOT FOUND THEN PERFORM fn_linux_log_reject('등록하지 않은 서버'); END IF;
END $_$;


--
-- Name: FUNCTION fn_linux_log_report(p_host text, p_status text, p_reason text); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_linux_log_report(p_host text, p_status text, p_reason text) IS 'V067 못 읽은 이유 남기기: OFF(VM 꺼짐, 고장 아님) · ERROR(켜져 있는데 못 읽음). 커서는 그대로. svc_linux_log 전용';


--
-- Name: fn_linux_rule(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_linux_rule(p_rule text, OUT threshold integer, OUT win interval, OUT quiet interval, OUT event_type text, OUT severity text) RETURNS record
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT r.t, r.w, r.q, r.e, r.s FROM (VALUES
        ('SSH_BURST',   5, interval '10 minutes', interval '30 minutes', '무차별대입시도', 'MEDIUM'),    -- 규칙 1
        ('SSH_SUCCESS', 1, interval '30 minutes', interval '30 minutes', '침입시도',       'CRITICAL'),  -- 규칙 2: win = 마지막 실패 뒤
        ('LOCAL_PW',    3, interval '10 minutes', interval '30 minutes', '권한상승시도',   'MEDIUM'),    -- 규칙 3
        ('ACCOUNT_NEW', 1, interval '10 minutes', interval '30 minutes', '정책위반',       'MEDIUM'),    -- 규칙 4
        ('ADMIN_GROUP', 1, interval '10 minutes', interval '30 minutes', '권한상승시도',   'HIGH')       -- 규칙 4(등급은 아래 함수)
    ) r(rule, t, w, q, e, s) WHERE r.rule = p_rule
$$;


--
-- Name: fn_linux_rules_apply(bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_linux_rules_apply(p_collection bigint) RETURNS integer
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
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


--
-- Name: fn_linux_within(jsonb, jsonb, interval); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_linux_within(a jsonb, b jsonb, p_limit interval) RETURNS integer
    LANGUAGE plpgsql IMMUTABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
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


--
-- Name: fn_login_alert_claim(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_login_alert_claim() RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    v_win   interval := fn_login_alert_window();
    v_from  timestamptz := now() - v_win;
    v_fail  integer; v_users integer; v_unknown integer; v_mfa integer;
    v_state login_alert_state%ROWTYPE;
    r       record;
    v_new   integer := 0;
BEGIN
    -- 동시에 두 번 돌아도 한 번만(잡 잠금이 있지만 DB 에서도)
    PERFORM pg_advisory_xact_lock(45170059);

    -- (0) 결과를 받지 않고 버린 확인 시도(V065)를 실패로 정리 — 아래 (1)(2)가 이것도 센다
    PERFORM fn_auth_settle_attempts();

    -- (1) 실패 몰림
    SELECT count(*), count(DISTINCT user_id), count(*) FILTER (WHERE user_id IS NULL),
           count(*) FILTER (WHERE event_type = 'MFA_FAIL')
      INTO v_fail, v_users, v_unknown, v_mfa
      FROM auth_events
     WHERE event_type IN ('LOGIN_FAIL', 'MFA_FAIL') AND occurred_at > v_from AND occurred_at <= clock_timestamp();
    SELECT * INTO v_state FROM login_alert_state WHERE kind = 'burst' FOR UPDATE;
    IF v_fail > fn_login_alert_threshold() THEN
        IF NOT v_state.active THEN
            INSERT INTO alert_log (alert_type, ref_key, severity, summary, payload)
            VALUES ('LOGIN_ANOMALY', 'burst:' || to_char(clock_timestamp() AT TIME ZONE 'Asia/Seoul', 'YYYY-MM-DD"T"HH24:MI:SS.US'), 'HIGH',
                    format('최근 %s분 동안 로그인 실패 %s회(기준 %s회 초과) — 있는 계정 %s개, 없는 아이디 %s회, 2단계 코드 실패 %s회',
                           extract(epoch FROM v_win)::int / 60, v_fail, fn_login_alert_threshold(), v_users, v_unknown, v_mfa),
                    jsonb_build_object('kind', 'burst', 'failures', v_fail, 'accounts', v_users, 'unknown_login', v_unknown,
                                       'mfa_failures', v_mfa, 'window_minutes', extract(epoch FROM v_win)::int / 60))
            ON CONFLICT (alert_type, ref_key) DO NOTHING;
            v_new := v_new + 1;
            UPDATE login_alert_state SET active = true, since = now(), checked_at = now() WHERE kind = 'burst';
        ELSE
            UPDATE login_alert_state SET checked_at = now() WHERE kind = 'burst';
        END IF;
    ELSE
        -- 끝남: 알리지 않고 표시만 내린다
        UPDATE login_alert_state SET active = false, since = NULL, checked_at = now() WHERE kind = 'burst';
    END IF;

    -- (2) 관리자 잠김 — 지금 관리자인 계정의 LOCKED 기록. 같은 계정이 그 앞 1시간 안에도 잠겼으면 같은 상황
    FOR r IN
        SELECT ev.event_id, ev.user_id, ev.occurred_at
          FROM auth_events ev JOIN app_users u ON u.user_id = ev.user_id
         WHERE ev.event_type = 'LOCKED' AND u.role = 'ADMIN' AND ev.occurred_at > v_from AND ev.occurred_at <= clock_timestamp()
           AND NOT EXISTS (SELECT 1 FROM auth_events p
                            WHERE p.user_id = ev.user_id AND p.event_type = 'LOCKED'
                              AND p.occurred_at >= ev.occurred_at - interval '1 hour'
                              AND (p.occurred_at < ev.occurred_at OR (p.occurred_at = ev.occurred_at AND p.event_id < ev.event_id)))
         ORDER BY ev.occurred_at, ev.event_id
    LOOP
        INSERT INTO alert_log (alert_type, ref_key, severity, summary, payload)
        VALUES ('LOGIN_ANOMALY', 'admin_locked:' || r.event_id, 'HIGH',
                format('관리자 계정 하나(사용자 번호 #%s)가 로그인 실패로 잠겼습니다(%s). 본인이 아니면 사용자 관리에서 확인하세요.',
                       r.user_id, to_char(r.occurred_at AT TIME ZONE 'Asia/Seoul', 'MM-DD HH24:MI')),
                jsonb_build_object('kind', 'admin_locked', 'user_id', r.user_id))
        ON CONFLICT (alert_type, ref_key) DO NOTHING;
        IF FOUND THEN v_new := v_new + 1; END IF;
    END LOOP;

    -- (3) 관리자 로그인 — 2단계까지 끝난 로그인마다 한 번(ref_key 가 인증 기록 번호라 두 번 만들어지지 않는다)
    FOR r IN
        SELECT ev.event_id, ev.user_id, ev.occurred_at,
               CASE ev.event_type WHEN 'MFA_OK' THEN 'admin_login' WHEN 'RECOVERY_USED' THEN 'admin_login_recovery'
                                  ELSE 'admin_login_enroll' END AS kind
          FROM auth_events ev JOIN app_users u ON u.user_id = ev.user_id
         WHERE ev.event_type IN ('MFA_OK', 'RECOVERY_USED', 'MFA_ENROLL') AND u.role = 'ADMIN'
           AND ev.occurred_at > now() - fn_admin_login_alert_window()
         ORDER BY ev.occurred_at, ev.event_id
    LOOP
        INSERT INTO alert_log (alert_type, ref_key, severity, summary, payload)
        VALUES ('ADMIN_LOGIN', 'admin_login:' || r.event_id, CASE r.kind WHEN 'admin_login' THEN 'LOW' ELSE 'HIGH' END,
                format(CASE r.kind WHEN 'admin_login' THEN '관리자(사용자 번호 #%s)가 로그인했습니다(%s).'
                                   WHEN 'admin_login_recovery' THEN '관리자(사용자 번호 #%s)가 복구 코드로 로그인했습니다(%s).'
                                   ELSE '관리자(사용자 번호 #%s)가 2단계 인증을 새로 등록하고 로그인했습니다(%s).' END,
                       r.user_id, to_char(r.occurred_at AT TIME ZONE 'Asia/Seoul', 'MM-DD HH24:MI')),
                jsonb_build_object('kind', r.kind, 'user_id', r.user_id))
        ON CONFLICT (alert_type, ref_key) DO NOTHING;
        IF FOUND THEN v_new := v_new + 1; END IF;
    END LOOP;

    -- 보낼 것: 아직 못 보낸 것 중 15분 안에 만든 것만(늦게 돌아도 옛 알림을 새것처럼 보내지 않음)
    RETURN jsonb_build_object(
        'new', v_new,
        'failures', v_fail,
        'burst_active', (SELECT active FROM login_alert_state WHERE kind = 'burst'),
        'send', coalesce((SELECT jsonb_agg(jsonb_build_object('alert_id', alert_id, 'ref_key', ref_key, 'summary', summary,
                                                              'kind', payload ->> 'kind') ORDER BY alert_id)
                            FROM alert_log
                           WHERE alert_type IN ('LOGIN_ANOMALY', 'ADMIN_LOGIN') AND channels = '{}' AND created_at > v_from), '[]'));
END $$;


--
-- Name: FUNCTION fn_login_alert_claim(); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_login_alert_claim() IS 'V066 로그인 이상(15분 실패 20회 초과·관리자 잠김)·관리자 로그인 찾기 + 보낼 목록. svc_loginwatch';


--
-- Name: fn_login_alert_mark(bigint, text[]); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_login_alert_mark(p_alert_id bigint, p_channels text[]) RETURNS void
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    UPDATE alert_log SET channels = coalesce(p_channels, '{}')
    WHERE alert_id = p_alert_id AND alert_type IN ('LOGIN_ANOMALY', 'ADMIN_LOGIN') AND channels = '{}'
$$;


--
-- Name: fn_login_alert_threshold(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_login_alert_threshold() RETURNS integer
    LANGUAGE sql IMMUTABLE
    AS $$ SELECT 20 $$;


--
-- Name: fn_login_alert_window(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_login_alert_window() RETURNS interval
    LANGUAGE sql IMMUTABLE
    AS $$ SELECT interval '15 minutes' $$;


--
-- Name: fn_purge_auth_events(interval); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_purge_auth_events(p_retention interval DEFAULT '1 year'::interval) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE n bigint; m bigint;
BEGIN
    IF p_retention IS NULL OR p_retention < interval '1 year' THEN
        RAISE EXCEPTION '인증 기록 보존 기간은 1년 이상이어야 합니다(받은 값 %)', p_retention
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM set_config('auth_events.maintenance', 'on', true);
    DELETE FROM auth_events WHERE occurred_at < now() - p_retention;
    GET DIAGNOSTICS n = ROW_COUNT;
    PERFORM set_config('auth_events.maintenance', 'off', true);
    DELETE FROM app_sessions WHERE coalesce(revoked_at, expires_at) < now() - interval '30 days';
    GET DIAGNOSTICS m = ROW_COUNT;
    RETURN n + m;
END $$;


--
-- Name: fn_purge_job_runs(interval); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_purge_job_runs(p_retention interval DEFAULT '90 days'::interval) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    v_deleted bigint;
BEGIN
    IF p_retention IS NULL OR p_retention < interval '90 days' THEN
        RAISE EXCEPTION '잡 실행 기록 보존 기간은 90일 이상이어야 합니다(받은 값 %)', p_retention
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    DELETE FROM job_runs WHERE finished_at < now() - p_retention;
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END $$;


--
-- Name: fn_purge_linux_log(interval); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_purge_linux_log(p_retention interval DEFAULT '90 days'::interval) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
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


--
-- Name: fn_refresh_risk_score(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_refresh_risk_score() RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    REFRESH MATERIALIZED VIEW CONCURRENTLY mv_asset_risk_score;
END;
$$;


--
-- Name: FUNCTION fn_refresh_risk_score(); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_refresh_risk_score() IS 'mv_asset_risk_score 를 CONCURRENTLY 갱신. 운영에서는 pg_cron 등으로 주기 실행.';


--
-- Name: fn_severity_rank(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_severity_rank(p_label text) RETURNS integer
    LANGUAGE sql IMMUTABLE
    AS $$
    SELECT CASE upper(p_label)
        WHEN 'NONE'     THEN 0
        WHEN 'LOW'      THEN 1
        WHEN 'MEDIUM'   THEN 2
        WHEN 'HIGH'     THEN 3
        WHEN 'CRITICAL' THEN 4
        ELSE NULL
    END;
$$;


--
-- Name: fn_source_immutable(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_source_immutable() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    RAISE EXCEPTION '출처(source_code)는 넣은 뒤 바꿀 수 없습니다(%)', TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END $$;


--
-- Name: fn_source_writer_guard(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_source_writer_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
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


--
-- Name: fn_validate_response_timing(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_validate_response_timing() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    v_detected_at TIMESTAMPTZ;
BEGIN
    SELECT detected_at INTO v_detected_at
    FROM security_events
    WHERE event_id = NEW.event_id;

    IF v_detected_at IS NULL THEN
        -- event_id FK 가 보장하므로 정상적으로는 도달 불가
        RAISE EXCEPTION 'responses.event_id=% 에 해당하는 security_events 가 없습니다', NEW.event_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF NEW.action_date < v_detected_at THEN
        RAISE EXCEPTION
          '대응 시각(action_date=%)이 사건 탐지 시각(detected_at=%)보다 앞설 수 없습니다 (event_id=%)',
          NEW.action_date, v_detected_at, NEW.event_id
          USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$;


--
-- Name: FUNCTION fn_validate_response_timing(); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_validate_response_timing() IS 'responses BEFORE INSERT/UPDATE: action_date 가 연결 이벤트 detected_at 보다 이르면 거부. SECURITY DEFINER + search_path 고정.';


--
-- Name: fn_vcase_accept_until(date); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_accept_until(p_until date) RETURNS date
    LANGUAGE plpgsql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v_today date := fn_kst_date(now());
BEGIN
    IF p_until IS NULL THEN PERFORM fn_case_bad_input('accept_until_required'); END IF;
    IF p_until <= v_today THEN PERFORM fn_case_bad_input('accept_until_past'); END IF;
    IF p_until > v_today + fn_deadline_setting('risk_accept_max_days')::int THEN PERFORM fn_case_bad_input('accept_until_too_far'); END IF;
    RETURN p_until;
END $$;


--
-- Name: fn_vcase_actions(integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_actions(p_asset integer, p_vuln integer) RETURNS text[]
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE u record; c vuln_cases; v_sev text; a text; out text[] := '{}';
BEGIN
    SELECT s.user_id, s.role INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN RETURN out; END IF;
    SELECT v.severity INTO v_sev FROM asset_vulnerabilities av JOIN vulnerabilities v ON v.vuln_id = av.vuln_id
    WHERE av.asset_id = p_asset AND av.vuln_id = p_vuln AND av.asset_id IN (SELECT fn_app_visible_asset_ids());
    IF v_sev IS NULL THEN RETURN out; END IF;
    SELECT * INTO c FROM vuln_cases WHERE asset_id = p_asset AND vuln_id = p_vuln;
    FOREACH a IN ARRAY ARRAY['ASSIGN', 'CLAIM', 'START', 'RESPOND', 'REQUEST_REVIEW', 'PROPOSE_CLOSE', 'CLOSE',
                             'CLOSE_NOW', 'SEND_BACK', 'REOPEN'] LOOP
        IF fn_vcase_rule(a, c, v_sev, u.user_id, u.role) IS NULL THEN out := out || a; END IF;
    END LOOP;
    RETURN out;
END $$;


--
-- Name: fn_vcase_apply(text, integer, integer, integer, bigint, text, text, text, uuid, date); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_apply(p_action text, p_asset integer, p_vuln integer, p_version integer, p_assignee bigint DEFAULT NULL::bigint, p_reason text DEFAULT NULL::text, p_note text DEFAULT NULL::text, p_text text DEFAULT NULL::text, p_request_id uuid DEFAULT NULL::uuid, p_accept_until date DEFAULT NULL::date) RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    u        record;
    c        vuln_cases;
    n        vuln_cases;
    v_sev    text;
    v_detail text;
    v_rule   text;
    v_note   text;
    v_resp   bigint;
    v_reason text;
    v_until  date;
    v_on_time boolean;
    v_ext    jsonb := '{}';
BEGIN
    SELECT s.user_id, s.role, s.department INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'no_data_found', MESSAGE = 'not_found';
    END IF;
    -- 볼 수 없는 건은 없는 것과 같다. 자산×취약점 → 처리 건 순서로 잠근다(상태 동기화가 asset_vulnerabilities 를 고친다)
    SELECT av.observed_detail, v.severity INTO v_detail, v_sev
    FROM asset_vulnerabilities av JOIN vulnerabilities v ON v.vuln_id = av.vuln_id
    WHERE av.asset_id = p_asset AND av.vuln_id = p_vuln AND av.asset_id IN (SELECT fn_app_visible_asset_ids())
    FOR NO KEY UPDATE OF av;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'no_data_found', MESSAGE = 'not_found';
    END IF;
    SELECT * INTO c FROM vuln_cases WHERE asset_id = p_asset AND vuln_id = p_vuln FOR UPDATE;

    IF p_action = 'RESPOND' AND p_request_id IS NOT NULL THEN
        SELECT r.response_id INTO v_resp FROM vuln_case_responses r
        WHERE r.asset_id = p_asset AND r.vuln_id = p_vuln AND r.client_request_id = p_request_id;
        IF v_resp IS NOT NULL THEN
            IF NOT EXISTS (SELECT 1 FROM vuln_case_responses r WHERE r.response_id = v_resp AND r.app_user_id = u.user_id) THEN
                PERFORM fn_case_bad_input('request_id_reused');
            END IF;
            RETURN jsonb_build_object('version', c.version, 'state', c.state, 'response_id', v_resp, 'replayed', true);
        END IF;
    END IF;

    v_rule := fn_vcase_rule(p_action, c, v_sev, u.user_id, u.role);
    IF v_rule IS NOT NULL THEN PERFORM fn_case_raise(v_rule); END IF;
    IF p_version IS NULL OR p_version <> c.version THEN
        RAISE EXCEPTION USING ERRCODE = 'EV409', MESSAGE = 'version_conflict';
    END IF;
    IF p_accept_until IS NOT NULL AND p_action NOT IN ('CLOSE', 'CLOSE_NOW') THEN
        PERFORM fn_case_bad_input('accept_until_unexpected');
    END IF;

    n := c;
    n.version := c.version + 1;
    n.updated_at := now();
    n.legacy := false;

    CASE p_action
    WHEN 'ASSIGN' THEN
        IF p_assignee IS NULL OR NOT fn_vcase_eligible(p_assignee, p_asset) THEN PERFORM fn_case_bad_input('assignee_ineligible'); END IF;
        IF p_assignee = c.assignee_user_id AND c.state = 'ASSIGNED' THEN PERFORM fn_case_bad_input('already_assigned'); END IF;
        v_note := fn_case_note(p_note, false);
        n.state := 'ASSIGNED'; n.assignee_user_id := p_assignee; n.work_started_at := NULL;
    WHEN 'CLAIM' THEN
        n.state := 'ASSIGNED'; n.assignee_user_id := u.user_id; n.work_started_at := NULL;
    WHEN 'START' THEN
        n.state := 'IN_PROGRESS'; n.work_started_at := now();
    WHEN 'RESPOND' THEN
        IF p_request_id IS NULL THEN PERFORM fn_case_bad_input('request_id_required'); END IF;
        IF nullif(btrim(coalesce(p_text, '')), '') IS NULL THEN PERFORM fn_case_bad_input('action_required'); END IF;
        IF char_length(btrim(p_text)) > 2000 THEN PERFORM fn_case_bad_input('action_too_long'); END IF;
        INSERT INTO vuln_case_responses (asset_id, vuln_id, app_user_id, action_taken, client_request_id)
        VALUES (p_asset, p_vuln, u.user_id, btrim(p_text), p_request_id)
        RETURNING response_id INTO v_resp;
        v_ext := jsonb_build_object('response_id', v_resp);
    WHEN 'REQUEST_REVIEW' THEN
        v_note := fn_case_note(p_note, false);
        n.state := 'PENDING_REVIEW'; n.review_kind := 'COMPLETION';
    WHEN 'PROPOSE_CLOSE', 'CLOSE_NOW' THEN
        IF p_reason IS NULL
           OR (p_action = 'PROPOSE_CLOSE' AND p_reason NOT IN ('FALSE_POSITIVE', 'RISK_ACCEPTED'))
           OR p_reason NOT IN ('FIXED', 'FALSE_POSITIVE', 'RISK_ACCEPTED') THEN
            PERFORM fn_case_bad_input('reason_invalid');
        END IF;
        IF p_action = 'CLOSE_NOW' AND p_reason = 'RISK_ACCEPTED' AND u.role <> 'ADMIN' THEN
            PERFORM fn_case_raise('F:risk_accept_admin_only');
        END IF;
        IF p_action = 'CLOSE_NOW' AND p_reason = 'RISK_ACCEPTED' THEN
            v_until := fn_vcase_accept_until(p_accept_until);
        ELSIF p_accept_until IS NOT NULL THEN
            PERFORM fn_case_bad_input('accept_until_unexpected');
        END IF;
        v_note := fn_case_note(p_note, true);
        IF p_action = 'PROPOSE_CLOSE' THEN
            n.state := 'PENDING_REVIEW'; n.review_kind := 'CLOSE_PROPOSAL'; n.proposed_reason := p_reason; n.proposed_by := u.user_id;
        ELSE
            n.state := 'CLOSED'; n.close_reason := p_reason; n.closed_by := u.user_id; n.closed_at := now();
            n.accepted_until := v_until; n.closed_observed_detail := v_detail;
        END IF;
        v_reason := p_reason;
    WHEN 'CLOSE' THEN
        v_reason := CASE c.review_kind WHEN 'COMPLETION' THEN 'FIXED' ELSE c.proposed_reason END;
        IF v_reason = 'RISK_ACCEPTED' THEN
            v_until := fn_vcase_accept_until(p_accept_until);
        ELSIF p_accept_until IS NOT NULL THEN
            PERFORM fn_case_bad_input('accept_until_unexpected');
        END IF;
        v_note := fn_case_note(p_note, false);
        n.state := 'CLOSED'; n.close_reason := v_reason; n.closed_by := u.user_id; n.closed_at := now();
        n.accepted_until := v_until; n.closed_observed_detail := v_detail;
        n.review_kind := NULL; n.proposed_reason := NULL; n.proposed_by := NULL;
    WHEN 'SEND_BACK' THEN
        v_note := fn_case_note(p_note, true);
        n.review_kind := NULL; n.proposed_reason := NULL; n.proposed_by := NULL;
        IF c.assignee_user_id IS NOT NULL AND fn_vcase_eligible(c.assignee_user_id, p_asset) THEN
            n.state := 'IN_PROGRESS'; n.work_started_at := now();
        ELSE
            n.state := 'NEW'; n.assignee_user_id := NULL; n.work_started_at := NULL;
        END IF;
    WHEN 'REOPEN' THEN
        v_note := fn_case_note(p_note, true);
        IF p_assignee IS NOT NULL AND NOT fn_vcase_eligible(p_assignee, p_asset) THEN PERFORM fn_case_bad_input('assignee_ineligible'); END IF;
        n.close_reason := NULL; n.closed_by := NULL; n.closed_at := NULL; n.work_started_at := NULL;
        n.accepted_until := NULL; n.closed_observed_detail := NULL;
        n.assignee_user_id := p_assignee;
        n.state := CASE WHEN p_assignee IS NULL THEN 'NEW' ELSE 'ASSIGNED' END;
    END CASE;

    UPDATE vuln_cases SET state = n.state, assignee_user_id = n.assignee_user_id, review_kind = n.review_kind,
           proposed_reason = n.proposed_reason, proposed_by = n.proposed_by, close_reason = n.close_reason,
           closed_by = n.closed_by, closed_at = n.closed_at, accepted_until = n.accepted_until,
           closed_observed_detail = n.closed_observed_detail, work_started_at = n.work_started_at,
           legacy = n.legacy, version = n.version, updated_at = n.updated_at
    WHERE asset_id = p_asset AND vuln_id = p_vuln
    RETURNING * INTO n;                                   -- 다시 열기면 트리거가 새 회차·기한을 정했다

    IF n.state = 'CLOSED' AND c.state <> 'CLOSED' THEN
        v_on_time := CASE WHEN c.due_date IS NOT NULL THEN fn_kst_date(n.closed_at) <= c.due_date END;
    END IF;
    INSERT INTO vuln_case_history (asset_id, vuln_id, actor_user_id, actor_role, action, from_state, to_state,
                                   from_assignee, to_assignee, reason_code, note, response_id, severity,
                                   due_date, on_time, accepted_until)
    VALUES (p_asset, p_vuln, u.user_id, u.role, p_action, c.state, n.state, c.assignee_user_id, n.assignee_user_id,
            v_reason, v_note, v_resp, v_sev, CASE WHEN n.state = 'CLOSED' THEN c.due_date ELSE n.due_date END,
            v_on_time, n.accepted_until);

    RETURN jsonb_build_object('version', n.version, 'state', n.state) || v_ext;
END $$;


--
-- Name: fn_vcase_assign(integer, integer, bigint, integer, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_assign(p_asset integer, p_vuln integer, p_assignee bigint, p_version integer, p_note text DEFAULT NULL::text) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('ASSIGN', p_asset, p_vuln, p_version, p_assignee => p_assignee, p_note => p_note) $$;


--
-- Name: fn_vcase_assignable_users(integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_assignable_users(p_asset integer, p_vuln integer) RETURNS TABLE(user_id bigint, display_name text, role text)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE v_role text := fn_app_role();
BEGIN
    IF v_role IS NULL OR NOT EXISTS (SELECT 1 FROM asset_vulnerabilities av WHERE av.asset_id = p_asset AND av.vuln_id = p_vuln
                                     AND av.asset_id IN (SELECT fn_app_visible_asset_ids())) THEN
        RAISE EXCEPTION USING ERRCODE = 'no_data_found', MESSAGE = 'not_found';
    END IF;
    IF v_role NOT IN ('ADMIN', 'ANALYST') THEN
        RAISE EXCEPTION USING ERRCODE = 'insufficient_privilege', MESSAGE = 'reviewer_only';
    END IF;
    RETURN QUERY
    SELECT u.user_id, u.display_name, u.role FROM app_users u
    WHERE fn_vcase_eligible(u.user_id, p_asset) ORDER BY u.role, u.display_name, u.user_id;
END $$;


--
-- Name: fn_vcase_av_status(text, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_av_status(p_state text, p_reason text) RETURNS text
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog'
    AS $$ SELECT CASE WHEN p_state <> 'CLOSED' THEN 'OPEN'
                  WHEN p_reason = 'FIXED' THEN 'PATCHED'
                  WHEN p_reason = 'RISK_ACCEPTED' THEN 'ACCEPTED_RISK'
                  ELSE 'FALSE_POSITIVE' END $$;


--
-- Name: fn_vcase_block_delete(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_block_delete() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM asset_vulnerabilities WHERE asset_id = OLD.asset_id AND vuln_id = OLD.vuln_id) THEN
        RAISE EXCEPTION 'vuln_cases 는 자산 × 취약점이 있는 동안 지울 수 없습니다' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END $$;


--
-- Name: fn_vcase_blocked(integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_blocked(p_asset integer, p_vuln integer) RETURNS TABLE(action text, code text)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE u record; c vuln_cases; v_sev text; a text; r text;
BEGIN
    SELECT s.user_id, s.role INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN RETURN; END IF;
    SELECT v.severity INTO v_sev FROM asset_vulnerabilities av JOIN vulnerabilities v ON v.vuln_id = av.vuln_id
    WHERE av.asset_id = p_asset AND av.vuln_id = p_vuln AND av.asset_id IN (SELECT fn_app_visible_asset_ids());
    IF v_sev IS NULL THEN RETURN; END IF;
    SELECT * INTO c FROM vuln_cases WHERE asset_id = p_asset AND vuln_id = p_vuln;
    FOREACH a IN ARRAY ARRAY['ASSIGN', 'CLAIM', 'START', 'RESPOND', 'REQUEST_REVIEW', 'PROPOSE_CLOSE', 'CLOSE',
                             'CLOSE_NOW', 'SEND_BACK', 'REOPEN'] LOOP
        r := fn_vcase_rule(a, c, v_sev, u.user_id, u.role);
        IF r IS NOT NULL AND r <> 'S:state' THEN action := a; code := substr(r, 3); RETURN NEXT; END IF;
    END LOOP;
END $$;


--
-- Name: fn_vcase_can(integer, integer, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_can(p_asset integer, p_vuln integer, p_action text) RETURNS boolean
    LANGUAGE plpgsql STABLE SECURITY DEFINER COST 1000
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE u record; c vuln_cases; v_sev text;
BEGIN
    SELECT s.user_id, s.role INTO u FROM fn_app_session_user() s;
    IF u.user_id IS NULL THEN RETURN false; END IF;
    SELECT v.severity INTO v_sev FROM asset_vulnerabilities av JOIN vulnerabilities v ON v.vuln_id = av.vuln_id
    WHERE av.asset_id = p_asset AND av.vuln_id = p_vuln AND av.asset_id IN (SELECT fn_app_visible_asset_ids());
    IF v_sev IS NULL THEN RETURN false; END IF;
    SELECT * INTO c FROM vuln_cases WHERE asset_id = p_asset AND vuln_id = p_vuln;
    RETURN fn_vcase_rule(p_action, c, v_sev, u.user_id, u.role) IS NULL;
END $$;


--
-- Name: fn_vcase_claim(integer, integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_claim(p_asset integer, p_vuln integer, p_version integer) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('CLAIM', p_asset, p_vuln, p_version) $$;


--
-- Name: fn_vcase_close(integer, integer, integer, text, date); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_close(p_asset integer, p_vuln integer, p_version integer, p_note text DEFAULT NULL::text, p_accept_until date DEFAULT NULL::date) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('CLOSE', p_asset, p_vuln, p_version, p_note => p_note, p_accept_until => p_accept_until) $$;


--
-- Name: fn_vcase_close_now(integer, integer, text, text, integer, date); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_close_now(p_asset integer, p_vuln integer, p_reason text, p_note text, p_version integer, p_accept_until date DEFAULT NULL::date) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('CLOSE_NOW', p_asset, p_vuln, p_version, p_reason => p_reason, p_note => p_note,
                            p_accept_until => p_accept_until) $$;


--
-- Name: fn_vcase_cycle(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_cycle() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE d record;
BEGIN
    IF NEW.state = 'CLOSED' THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'INSERT' OR OLD.state = 'CLOSED' THEN
        IF TG_OP = 'INSERT' OR NEW.cycle_opened_at IS NOT DISTINCT FROM OLD.cycle_opened_at THEN
            NEW.cycle_opened_at := coalesce(CASE WHEN TG_OP = 'INSERT' THEN NEW.cycle_opened_at END, now());
        END IF;
        SELECT * INTO d FROM fn_vcase_due(NEW.vuln_id, NEW.cycle_opened_at);
        NEW.due_date := d.due_date; NEW.due_period_days := d.period_days; NEW.due_tier := d.tier; NEW.due_epss_bump := d.epss_bump;
    END IF;
    RETURN NEW;
END $$;


--
-- Name: fn_vcase_cycle_floor(integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_cycle_floor(p_asset integer, p_vuln integer) RETURNS bigint
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT coalesce(max(h.history_id), 0) FROM vuln_case_history h
      WHERE h.asset_id = p_asset AND h.vuln_id = p_vuln AND h.action IN ('REOPEN', 'AUTO_REOPEN') $$;


--
-- Name: fn_vcase_dept_responded(integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_dept_responded(p_asset integer, p_vuln integer) RETURNS boolean
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT EXISTS (SELECT 1 FROM vuln_case_history h
                   WHERE h.asset_id = p_asset AND h.vuln_id = p_vuln AND h.action = 'RESPOND' AND h.actor_role = 'DEPT_USER'
                     AND h.history_id > fn_vcase_cycle_floor(p_asset, p_vuln))
$$;


--
-- Name: fn_vcase_due(integer, timestamp with time zone); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_due(p_vuln integer, p_start timestamp with time zone, OUT due_date date, OUT period_days integer, OUT tier text, OUT epss_bump boolean) RETURNS record
    LANGUAGE plpgsql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE r record;
BEGIN
    SELECT * INTO r FROM fn_vuln_risk(p_vuln);
    tier := fn_vuln_tier(r.severity, r.epss);
    epss_bump := tier IS DISTINCT FROM r.severity;
    period_days := extract(day FROM fn_deadline_period('VULN', tier))::int;
    due_date := fn_kst_date(p_start) + period_days;
END $$;


--
-- Name: fn_vcase_eligible(bigint, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_eligible(p_user bigint, p_asset integer) RETURNS boolean
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT EXISTS (
        SELECT 1 FROM app_users u, assets a
        WHERE u.user_id = p_user AND a.asset_id = p_asset AND u.is_active
          AND (u.role IN ('ADMIN', 'ANALYST') OR (u.role = 'DEPT_USER' AND u.department = a.department::text)))
$$;


--
-- Name: fn_vcase_expire_acceptances(timestamp with time zone); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_expire_acceptances(p_now timestamp with time zone DEFAULT now()) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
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


--
-- Name: fn_vcase_guard_av(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_guard_av() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE c record;
BEGIN
    IF NEW.scan_run_id IS NOT NULL AND NEW.scan_run_id IS DISTINCT FROM OLD.scan_run_id THEN
        NEW.status := OLD.status;
        RETURN NEW;
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        SELECT state, close_reason INTO c FROM vuln_cases WHERE asset_id = OLD.asset_id AND vuln_id = OLD.vuln_id;
        IF NOT FOUND OR fn_vcase_av_status(c.state, c.close_reason) <> NEW.status THEN
            RAISE EXCEPTION 'asset_vulnerabilities.status 는 처리 상태(vuln_cases)를 따릅니다 — 상태는 fn_vcase_* 로 바꾸세요'
                USING ERRCODE = 'object_not_in_prerequisite_state';
        END IF;
    END IF;
    RETURN NEW;
END $$;


--
-- Name: fn_vcase_is_actor(bigint, integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_is_actor(p_user bigint, p_asset integer, p_vuln integer) RETURNS boolean
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    WITH f AS (SELECT fn_vcase_cycle_floor(p_asset, p_vuln) AS floor_id)
    SELECT EXISTS (SELECT 1 FROM vuln_case_history h, f
                   WHERE h.asset_id = p_asset AND h.vuln_id = p_vuln AND h.actor_user_id = p_user AND h.history_id > f.floor_id
                     AND h.action IN ('RESPOND', 'REQUEST_REVIEW', 'PROPOSE_CLOSE'))
        OR EXISTS (SELECT 1 FROM vuln_case_responses r, f
                   WHERE f.floor_id = 0 AND r.asset_id = p_asset AND r.vuln_id = p_vuln AND r.app_user_id = p_user)
$$;


--
-- Name: fn_vcase_missing_since(integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_missing_since(p_asset integer, p_scan_run integer) RETURNS timestamp with time zone
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT min(s2.scanned_at)
    FROM scan_runs s JOIN scan_runs s2 ON s2.tool = s.tool AND s2.target_asset_id = s.target_asset_id AND s2.scanned_at > s.scanned_at
    WHERE s.scan_run_id = p_scan_run AND s.target_asset_id = p_asset
      AND p_asset IN (SELECT fn_app_visible_asset_ids())
$$;


--
-- Name: fn_vcase_on_asset_change(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_on_asset_change() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF NEW.department IS DISTINCT FROM OLD.department THEN
        PERFORM fn_vcase_release_ineligible(NULL, NEW.asset_id, 'asset_department_changed');
    END IF;
    RETURN NULL;
END $$;


--
-- Name: fn_vcase_on_av_insert(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_on_av_insert() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    INSERT INTO vuln_cases (asset_id, vuln_id, state, close_reason, accepted_until, closed_observed_detail, legacy,
                            first_seen_on, last_seen_at, last_scan_run_id)
    VALUES (NEW.asset_id, NEW.vuln_id,
            CASE NEW.status WHEN 'OPEN' THEN 'NEW' ELSE 'CLOSED' END,
            CASE NEW.status WHEN 'PATCHED' THEN 'FIXED' WHEN 'ACCEPTED_RISK' THEN 'RISK_ACCEPTED'
                            WHEN 'FALSE_POSITIVE' THEN 'FALSE_POSITIVE' END,
            -- 흐름 밖에서 처음부터 위험 수용으로 넣은 것도 최대 기간 뒤 재검토
            CASE WHEN NEW.status = 'ACCEPTED_RISK' THEN fn_kst_date(now()) + fn_deadline_setting('risk_accept_max_days')::int END,
            CASE WHEN NEW.status <> 'OPEN' THEN NEW.observed_detail END,
            NEW.status <> 'OPEN',
            fn_kst_date(now()), CASE WHEN NEW.scan_run_id IS NOT NULL THEN now() END, NEW.scan_run_id);
    RETURN NULL;
END $$;


--
-- Name: fn_vcase_on_epss_change(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_on_epss_change() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE k record;
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.epss_percentile IS NOT DISTINCT FROM OLD.epss_percentile THEN
        RETURN NULL;
    END IF;
    FOR k IN SELECT av.asset_id, av.vuln_id FROM asset_vulnerabilities av JOIN vulnerabilities v ON v.vuln_id = av.vuln_id
             WHERE v.cve_id = NEW.cve_id ORDER BY av.asset_id, av.vuln_id FOR NO KEY UPDATE OF av LOOP
        PERFORM fn_vcase_shrink(k.asset_id, k.vuln_id, 'epss_changed', fn_kst_date(now()));
    END LOOP;
    RETURN NULL;
END $$;


--
-- Name: fn_vcase_on_observation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_on_observation() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE c vuln_cases; v_sev text; v_reopen text; v_keep text; v_due date;
BEGIN
    IF NEW.scan_run_id IS NULL OR NEW.scan_run_id IS NOT DISTINCT FROM OLD.scan_run_id THEN
        RETURN NULL;
    END IF;
    SELECT * INTO c FROM vuln_cases WHERE asset_id = NEW.asset_id AND vuln_id = NEW.vuln_id FOR UPDATE;
    SELECT severity INTO v_sev FROM vulnerabilities WHERE vuln_id = NEW.vuln_id;
    IF c.state = 'CLOSED' THEN
        IF c.close_reason = 'FIXED' THEN
            v_reopen := 'redetected_after_fix';
        ELSIF c.close_reason = 'FALSE_POSITIVE' THEN
            IF NEW.observed_detail IS DISTINCT FROM c.closed_observed_detail THEN
                v_reopen := 'redetected_detail_changed';
            ELSE
                v_keep := 'false_positive_kept';
            END IF;
        ELSE
            v_keep := 'risk_accepted_kept';
        END IF;
    END IF;

    IF v_reopen IS NOT NULL THEN
        UPDATE vuln_cases SET state = 'NEW', assignee_user_id = NULL, close_reason = NULL, closed_by = NULL, closed_at = NULL,
               accepted_until = NULL, closed_observed_detail = NULL, work_started_at = NULL, legacy = false,
               version = version + 1, updated_at = now(), last_seen_at = now(), last_scan_run_id = NEW.scan_run_id
        WHERE asset_id = NEW.asset_id AND vuln_id = NEW.vuln_id
        RETURNING due_date INTO v_due;
        INSERT INTO vuln_case_history (asset_id, vuln_id, action, from_state, to_state, from_assignee, reason_code, note,
                                       severity, due_date)
        VALUES (NEW.asset_id, NEW.vuln_id, 'AUTO_REOPEN', 'CLOSED', 'NEW', c.assignee_user_id, v_reopen,
                '점검 회차 ' || NEW.scan_run_id || ' 에서 다시 발견', v_sev, v_due);
    ELSE
        UPDATE vuln_cases SET last_seen_at = now(), last_scan_run_id = NEW.scan_run_id
        WHERE asset_id = NEW.asset_id AND vuln_id = NEW.vuln_id;
        IF v_keep IS NOT NULL THEN
            INSERT INTO vuln_case_history (asset_id, vuln_id, action, from_state, to_state, reason_code, note, severity,
                                           due_date, accepted_until)
            VALUES (NEW.asset_id, NEW.vuln_id, 'REDETECTED', 'CLOSED', 'CLOSED', v_keep,
                    '점검 회차 ' || NEW.scan_run_id || ' 에서 다시 발견 — 상태 유지', v_sev, c.due_date, c.accepted_until);
        END IF;
    END IF;
    RETURN NULL;
END $$;


--
-- Name: fn_vcase_on_user_change(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_on_user_change() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF NEW.is_active IS DISTINCT FROM OLD.is_active OR NEW.role IS DISTINCT FROM OLD.role
       OR NEW.department IS DISTINCT FROM OLD.department THEN
        PERFORM fn_vcase_release_ineligible(NEW.user_id, NULL,
            CASE WHEN NOT NEW.is_active THEN 'assignee_deactivated'
                 WHEN NEW.role IS DISTINCT FROM OLD.role THEN 'assignee_role_changed'
                 ELSE 'assignee_department_changed' END);
    END IF;
    RETURN NULL;
END $$;


--
-- Name: fn_vcase_on_vuln_change(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_on_vuln_change() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE k record;
BEGIN
    IF NEW.severity IS NOT DISTINCT FROM OLD.severity AND NEW.cve_id IS NOT DISTINCT FROM OLD.cve_id THEN
        RETURN NULL;
    END IF;
    -- 잠금 순서: 자산×취약점 → 처리 건 (fn_vcase_apply 와 같게)
    FOR k IN SELECT av.asset_id, av.vuln_id FROM asset_vulnerabilities av
             WHERE av.vuln_id = NEW.vuln_id ORDER BY av.asset_id FOR NO KEY UPDATE OF av LOOP
        PERFORM fn_vcase_shrink(k.asset_id, k.vuln_id,
                                CASE WHEN NEW.severity IS DISTINCT FROM OLD.severity THEN 'severity_changed' ELSE 'cve_changed' END,
                                fn_kst_date(now()));
    END LOOP;
    RETURN NULL;
END $$;


--
-- Name: fn_vcase_propose_close(integer, integer, text, text, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_propose_close(p_asset integer, p_vuln integer, p_reason text, p_note text, p_version integer) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('PROPOSE_CLOSE', p_asset, p_vuln, p_version, p_reason => p_reason, p_note => p_note) $$;


--
-- Name: fn_vcase_release_ineligible(bigint, integer, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_release_ineligible(p_user bigint, p_asset integer, p_reason text) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE r record; n integer := 0;
BEGIN
    PERFORM 1 FROM asset_vulnerabilities av
    WHERE EXISTS (SELECT 1 FROM vuln_cases c WHERE c.asset_id = av.asset_id AND c.vuln_id = av.vuln_id
                  AND (p_user IS NULL OR c.assignee_user_id = p_user) AND (p_asset IS NULL OR c.asset_id = p_asset)
                  AND c.assignee_user_id IS NOT NULL)
    ORDER BY av.asset_id, av.vuln_id FOR NO KEY UPDATE;
    FOR r IN SELECT c.asset_id, c.vuln_id, c.state, c.assignee_user_id, v.severity, c.due_date
             FROM vuln_cases c JOIN vulnerabilities v ON v.vuln_id = c.vuln_id
             WHERE (p_user IS NULL OR c.assignee_user_id = p_user) AND (p_asset IS NULL OR c.asset_id = p_asset)
               AND c.state IN ('ASSIGNED', 'IN_PROGRESS') AND c.assignee_user_id IS NOT NULL
               AND NOT fn_vcase_eligible(c.assignee_user_id, c.asset_id)
             ORDER BY c.asset_id, c.vuln_id
             FOR UPDATE OF c
    LOOP
        UPDATE vuln_cases SET state = 'NEW', assignee_user_id = NULL, work_started_at = NULL,
               version = version + 1, updated_at = now()
        WHERE asset_id = r.asset_id AND vuln_id = r.vuln_id;
        INSERT INTO vuln_case_history (asset_id, vuln_id, action, from_state, to_state, from_assignee, reason_code, severity, due_date)
        VALUES (r.asset_id, r.vuln_id, 'AUTO_UNASSIGN', r.state, 'NEW', r.assignee_user_id, p_reason, r.severity, r.due_date);
        n := n + 1;
    END LOOP;
    RETURN n;
END $$;


--
-- Name: fn_vcase_reopen(integer, integer, text, bigint, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_reopen(p_asset integer, p_vuln integer, p_note text, p_assignee bigint, p_version integer) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('REOPEN', p_asset, p_vuln, p_version, p_assignee => p_assignee, p_note => p_note) $$;


--
-- Name: fn_vcase_request_review(integer, integer, integer, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_request_review(p_asset integer, p_vuln integer, p_version integer, p_note text DEFAULT NULL::text) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('REQUEST_REVIEW', p_asset, p_vuln, p_version, p_note => p_note) $$;


--
-- Name: fn_vcase_respond(integer, integer, text, uuid, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_respond(p_asset integer, p_vuln integer, p_action text, p_request_id uuid, p_version integer) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('RESPOND', p_asset, p_vuln, p_version, p_text => p_action, p_request_id => p_request_id) $$;


--
-- Name: vuln_cases; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.vuln_cases (
    asset_id integer NOT NULL,
    vuln_id integer NOT NULL,
    state text NOT NULL,
    assignee_user_id bigint,
    review_kind text,
    proposed_reason text,
    proposed_by bigint,
    close_reason text,
    closed_by bigint,
    closed_at timestamp with time zone,
    accepted_until date,
    closed_observed_detail text,
    work_started_at timestamp with time zone,
    legacy boolean DEFAULT false NOT NULL,
    version integer DEFAULT 1 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    first_seen_on date NOT NULL,
    cycle_opened_at timestamp with time zone,
    due_date date,
    due_period_days integer,
    due_tier text,
    due_epss_bump boolean,
    last_seen_at timestamp with time zone,
    last_scan_run_id integer,
    CONSTRAINT vuln_cases_accept_shape CHECK (((accepted_until IS NOT NULL) = ((state = 'CLOSED'::text) AND (close_reason = 'RISK_ACCEPTED'::text)))),
    CONSTRAINT vuln_cases_assigned_has_assignee CHECK (((state <> ALL (ARRAY['ASSIGNED'::text, 'IN_PROGRESS'::text])) OR (assignee_user_id IS NOT NULL))),
    CONSTRAINT vuln_cases_closed_shape CHECK ((((state = 'CLOSED'::text) AND (close_reason IS NOT NULL) AND (((closed_by IS NOT NULL) AND (closed_at IS NOT NULL)) OR legacy)) OR ((state <> 'CLOSED'::text) AND (close_reason IS NULL) AND (closed_by IS NULL) AND (closed_at IS NULL)))),
    CONSTRAINT vuln_cases_legacy_shape CHECK (((NOT legacy) OR ((state = 'CLOSED'::text) AND (assignee_user_id IS NULL)))),
    CONSTRAINT vuln_cases_new_no_assignee CHECK (((state <> 'NEW'::text) OR (assignee_user_id IS NULL))),
    CONSTRAINT vuln_cases_open_has_due CHECK (((state = 'CLOSED'::text) OR ((due_date IS NOT NULL) AND (cycle_opened_at IS NOT NULL)))),
    CONSTRAINT vuln_cases_proposed_reason_check CHECK ((proposed_reason = ANY (ARRAY['FALSE_POSITIVE'::text, 'RISK_ACCEPTED'::text]))),
    CONSTRAINT vuln_cases_reason_check CHECK ((close_reason = ANY (ARRAY['FIXED'::text, 'FALSE_POSITIVE'::text, 'RISK_ACCEPTED'::text]))),
    CONSTRAINT vuln_cases_review_kind_check CHECK ((review_kind = ANY (ARRAY['COMPLETION'::text, 'CLOSE_PROPOSAL'::text]))),
    CONSTRAINT vuln_cases_review_shape CHECK ((((state = 'PENDING_REVIEW'::text) AND (review_kind IS NOT NULL) AND ((review_kind = 'COMPLETION'::text) = (proposed_reason IS NULL)) AND ((review_kind = 'COMPLETION'::text) OR (proposed_by IS NOT NULL))) OR ((state <> 'PENDING_REVIEW'::text) AND (review_kind IS NULL) AND (proposed_reason IS NULL) AND (proposed_by IS NULL)))),
    CONSTRAINT vuln_cases_state_check CHECK ((state = ANY (ARRAY['NEW'::text, 'ASSIGNED'::text, 'IN_PROGRESS'::text, 'PENDING_REVIEW'::text, 'CLOSED'::text]))),
    CONSTRAINT vuln_cases_version_pos CHECK ((version >= 1))
);


--
-- Name: TABLE vuln_cases; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.vuln_cases IS 'V055 취약점 처리 상태(자산 × 취약점 한 건). 바꾸는 것은 fn_vcase_* 함수·재발견·만료뿐. asset_vulnerabilities.status 는 이 표를 따른다';


--
-- Name: fn_vcase_rule(text, public.vuln_cases, text, bigint, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_rule(p_action text, c public.vuln_cases, p_severity text, p_user bigint, p_role text) RETURNS text
    LANGUAGE plpgsql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    RETURN fn_flow_rule(p_action, c.state, c.assignee_user_id, c.review_kind, c.proposed_reason, p_severity, p_user, p_role,
        CASE WHEN p_action = 'CLOSE' AND p_severity IN ('HIGH', 'CRITICAL') THEN fn_vcase_is_actor(p_user, c.asset_id, c.vuln_id) ELSE false END,
        CASE WHEN p_action = 'CLOSE_NOW' THEN fn_vcase_dept_responded(c.asset_id, c.vuln_id) ELSE false END,
        CASE WHEN p_action = 'REQUEST_REVIEW' THEN EXISTS (
                 SELECT 1 FROM vuln_case_responses r WHERE r.asset_id = c.asset_id AND r.vuln_id = c.vuln_id
                   AND r.app_user_id = p_user AND r.created_at >= coalesce(c.work_started_at, '-infinity'))
             ELSE true END);
END $$;


--
-- Name: fn_vcase_send_back(integer, integer, text, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_send_back(p_asset integer, p_vuln integer, p_note text, p_version integer) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('SEND_BACK', p_asset, p_vuln, p_version, p_note => p_note) $$;


--
-- Name: fn_vcase_shrink(integer, integer, text, date); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_shrink(p_asset integer, p_vuln integer, p_reason text, p_day date) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE c vuln_cases; r record; v_tier text; v_days integer; v_new date;
BEGIN
    SELECT * INTO c FROM vuln_cases WHERE asset_id = p_asset AND vuln_id = p_vuln FOR UPDATE;
    IF NOT FOUND OR c.state = 'CLOSED' THEN RETURN false; END IF;
    SELECT * INTO r FROM fn_vuln_risk(p_vuln);
    v_tier := fn_vuln_tier(r.severity, r.epss);
    v_days := extract(day FROM fn_deadline_period('VULN', v_tier))::int;
    IF v_days >= c.due_period_days THEN RETURN false; END IF;
    v_new := least(c.due_date, p_day + v_days);
    UPDATE vuln_cases SET due_period_days = v_days, due_tier = v_tier, due_epss_bump = (v_tier IS DISTINCT FROM r.severity),
           due_date = v_new
    WHERE asset_id = p_asset AND vuln_id = p_vuln;
    IF v_new < c.due_date THEN
        INSERT INTO vuln_case_history (asset_id, vuln_id, action, from_state, to_state, reason_code, note, severity, due_date)
        VALUES (p_asset, p_vuln, 'DEADLINE_SHORTENED', c.state, c.state, p_reason,
                format('기간 %s일(%s) → %s일(%s%s), 기한 %s → %s', c.due_period_days, c.due_tier, v_days, v_tier,
                       CASE WHEN v_tier IS DISTINCT FROM r.severity THEN ', EPSS 상위' ELSE '' END, c.due_date, v_new),
                r.severity, v_new);
        RETURN true;
    END IF;
    RETURN false;
END $$;


--
-- Name: fn_vcase_start(integer, integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_start(p_asset integer, p_vuln integer, p_version integer) RETURNS jsonb
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$ SELECT fn_audit_chain_lock_now(); SELECT fn_vcase_apply('START', p_asset, p_vuln, p_version) $$;


--
-- Name: fn_vcase_sync_av(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_sync_av() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    UPDATE asset_vulnerabilities SET status = fn_vcase_av_status(NEW.state, NEW.close_reason)
    WHERE asset_id = NEW.asset_id AND vuln_id = NEW.vuln_id
      AND status IS DISTINCT FROM fn_vcase_av_status(NEW.state, NEW.close_reason);
    RETURN NULL;
END $$;


--
-- Name: fn_vcase_user_names(bigint[]); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vcase_user_names(p_ids bigint[]) RETURNS TABLE(user_id bigint, display_name text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    WITH me AS (SELECT s.user_id, s.role FROM fn_app_session_user() s),
         vis AS (SELECT fn_app_visible_asset_ids() AS asset_id)
    SELECT u.user_id, u.display_name
    FROM app_users u, me
    WHERE u.user_id = ANY (p_ids)
      AND (me.role IN ('ADMIN', 'ANALYST', 'MANAGER')
           OR u.user_id = me.user_id
           OR EXISTS (SELECT 1 FROM vuln_cases c JOIN vis USING (asset_id)
                      WHERE u.user_id IN (c.assignee_user_id, c.proposed_by, c.closed_by))
           OR EXISTS (SELECT 1 FROM vuln_case_history h JOIN vis USING (asset_id)
                      WHERE u.user_id IN (h.actor_user_id, h.from_assignee, h.to_assignee))
           OR EXISTS (SELECT 1 FROM vuln_case_responses r JOIN vis USING (asset_id) WHERE r.app_user_id = u.user_id))
$$;


--
-- Name: fn_verify_audit_chain(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_verify_audit_chain() RETURNS TABLE(audit_id bigint, problem text, expected_hash text, stored_hash text)
    LANGUAGE plpgsql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    r      RECORD;
    v_prev TEXT := repeat('0', 64);   -- genesis
    v_calc TEXT;
BEGIN
    FOR r IN
        SELECT a.audit_id, a.table_name, a.row_pk, a.operation, a.old_data, a.new_data, a.changed_by, a.changed_at,
               a.prev_hash, a.row_hash, a.app_user_id, a.hash_version
        FROM audit_log_archive a
        UNION ALL
        SELECT l.audit_id, l.table_name, l.row_pk, l.operation, l.old_data, l.new_data, l.changed_by, l.changed_at,
               l.prev_hash, l.row_hash, l.app_user_id, l.hash_version
        FROM audit_log l
        ORDER BY 1
    LOOP
        v_calc := fn_audit_hash(r.hash_version, v_prev, r.table_name, r.row_pk, r.operation,
                                r.old_data, r.new_data, r.changed_by, r.changed_at, r.app_user_id);

        IF r.prev_hash IS DISTINCT FROM v_prev THEN
            audit_id := r.audit_id;
            problem  := 'prev_hash 링크 끊김 (직전 행이 삭제/삽입/재정렬됨)';
            expected_hash := v_prev; stored_hash := r.prev_hash;
            RETURN NEXT;
        END IF;

        IF r.row_hash IS DISTINCT FROM v_calc THEN
            audit_id := r.audit_id;
            problem  := 'row_hash 불일치 (이 행 내용이 조작됨)';
            expected_hash := v_calc; stored_hash := r.row_hash;
            RETURN NEXT;
        END IF;

        -- 다음 반복의 prev 비교 기준은 "저장된" row_hash (조작 지점을 정확히 1행으로 국한)
        v_prev := r.row_hash;
    END LOOP;
END $$;


--
-- Name: FUNCTION fn_verify_audit_chain(); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION public.fn_verify_audit_chain() IS 'audit_log 해시 체인 무결성 검증. 조작/삭제/삽입된 지점을 행으로 반환. 0행이면 무결.';


--
-- Name: fn_vuln_due_end(date); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vuln_due_end(p_due date) RETURNS timestamp with time zone
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog'
    AS $$ SELECT ((p_due + 1)::timestamp AT TIME ZONE 'Asia/Seoul') $$;


--
-- Name: fn_vuln_risk(integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vuln_risk(p_vuln integer, OUT severity text, OUT epss numeric) RETURNS record
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT v.severity::text, n.epss_percentile
    FROM vulnerabilities v LEFT JOIN nvd_cve_details n ON n.cve_id = v.cve_id
    WHERE v.vuln_id = p_vuln
$$;


--
-- Name: fn_vuln_tier(text, numeric); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.fn_vuln_tier(p_severity text, p_epss numeric) RETURNS text
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT CASE WHEN p_epss IS NOT NULL AND p_epss >= fn_deadline_setting('vuln_epss_bump_percentile')
                THEN CASE p_severity WHEN 'LOW' THEN 'MEDIUM' WHEN 'MEDIUM' THEN 'HIGH' ELSE 'CRITICAL' END
                ELSE p_severity END
$$;


--
-- Name: alert_log; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.alert_log (
    alert_id bigint NOT NULL,
    alert_type text NOT NULL,
    ref_key text NOT NULL,
    severity text,
    summary text NOT NULL,
    channels text[] DEFAULT '{}'::text[] NOT NULL,
    is_synthetic boolean DEFAULT false NOT NULL,
    payload jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT alert_log_alert_type_check CHECK ((alert_type = ANY (ARRAY['CRITICAL_EVENT'::text, 'AUDIT_CHAIN'::text, 'HEALTH'::text, 'DEADLINE_DIGEST'::text, 'LOGIN_ANOMALY'::text, 'ADMIN_LOGIN'::text])))
);


--
-- Name: TABLE alert_log; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.alert_log IS '알림 발송 이력 + 중복 방지. (alert_type, ref_key) 가 이미 있으면 재발송 안 함.';


--
-- Name: COLUMN alert_log.ref_key; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.alert_log.ref_key IS 'CRITICAL_EVENT=security_events.event_id, AUDIT_CHAIN=db명:breaks:깨진audit_id들 지문, HEALTH=점검명:날짜 (FAIL) 또는 점검명:recovered:시각 (복구)';


--
-- Name: alert_log_alert_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.alert_log_alert_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: alert_log_alert_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.alert_log_alert_id_seq OWNED BY public.alert_log.alert_id;


--
-- Name: app_auth_secret; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_auth_secret (
    only_row boolean DEFAULT true NOT NULL,
    fake_salt_key bytea NOT NULL,
    CONSTRAINT app_auth_secret_fake_salt_key_check CHECK ((octet_length(fake_salt_key) = 32)),
    CONSTRAINT app_auth_secret_only_row_check CHECK (only_row)
);


--
-- Name: TABLE app_auth_secret; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.app_auth_secret IS 'V065 없는 아이디에 돌려줄 가짜 소금값의 키. 함수만 읽는다';


--
-- Name: app_login_state; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_login_state (
    user_id bigint NOT NULL,
    failed_count integer DEFAULT 0 NOT NULL,
    window_started_at timestamp with time zone,
    locked_until timestamp with time zone,
    CONSTRAINT app_login_state_count_nonneg CHECK ((failed_count >= 0))
);


--
-- Name: app_sessions_session_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.app_sessions ALTER COLUMN session_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.app_sessions_session_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: app_user_mfa; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_user_mfa (
    user_id bigint NOT NULL,
    secret_ciphertext bytea NOT NULL,
    enabled_at timestamp with time zone,
    last_used_step bigint,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    secret_sha256 bytea,
    CONSTRAINT app_user_mfa_ciphertext_len CHECK (((octet_length(secret_ciphertext) >= 28) AND (octet_length(secret_ciphertext) <= 512))),
    CONSTRAINT app_user_mfa_secret_sha256_len CHECK ((octet_length(secret_sha256) = 32)),
    CONSTRAINT app_user_mfa_step_nonneg CHECK (((last_used_step IS NULL) OR (last_used_step >= 0)))
);


--
-- Name: TABLE app_user_mfa; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.app_user_mfa IS 'V050 TOTP. 비밀키는 API 가 secrets 키로 암호화한 값만. enabled_at 이 있으면 역할과 무관하게 2단계 필수';


--
-- Name: COLUMN app_user_mfa.secret_sha256; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.app_user_mfa.secret_sha256 IS 'V065 sha256(TOTP 비밀키) — DB 가 비밀키를 확인하는 값. NULL 이면 2단계를 통과할 수 없다(scripts/fill_mfa_verifier.py)';


--
-- Name: app_user_recovery_codes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_user_recovery_codes (
    code_id bigint NOT NULL,
    user_id bigint NOT NULL,
    code_hash bytea NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    used_at timestamp with time zone,
    CONSTRAINT app_user_recovery_codes_sha256 CHECK ((octet_length(code_hash) = 32))
);


--
-- Name: TABLE app_user_recovery_codes; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.app_user_recovery_codes IS 'V050 일회용 복구 코드 — sha256 해시만. 원문은 등록 때 한 번만 사용자에게';


--
-- Name: app_user_recovery_codes_code_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.app_user_recovery_codes ALTER COLUMN code_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.app_user_recovery_codes_code_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: app_users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_users (
    user_id bigint NOT NULL,
    login_name text NOT NULL,
    display_name text NOT NULL,
    password_hash text NOT NULL,
    role text NOT NULL,
    department character varying(50),
    staff_id integer,
    is_active boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    must_change_password boolean DEFAULT false NOT NULL,
    CONSTRAINT app_users_dept_user_needs_department CHECK (((role <> 'DEPT_USER'::text) OR (department IS NOT NULL))),
    CONSTRAINT app_users_display_name_len CHECK (((length(btrim(display_name)) >= 1) AND (length(btrim(display_name)) <= 100))),
    CONSTRAINT app_users_login_name_format CHECK ((login_name ~ '^[A-Za-z0-9._@-]{3,64}$'::text)),
    CONSTRAINT app_users_password_hash_phc CHECK ((password_hash ~ '^\$argon2id-sha256\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$'::text)),
    CONSTRAINT app_users_role_check CHECK ((role = ANY (ARRAY['ADMIN'::text, 'ANALYST'::text, 'MANAGER'::text, 'DEPT_USER'::text]))),
    CONSTRAINT app_users_updated_after_created CHECK ((updated_at >= created_at))
);


--
-- Name: TABLE app_users; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.app_users IS 'V045 앱 사용자(2단계). 삭제 대신 is_active=false. password_hash 는 감사 로그에 남지 않는다(V047)';


--
-- Name: COLUMN app_users.password_hash; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.app_users.password_hash IS 'V065 $argon2id-sha256$…$소금값$sha256(argon2id 결과값). 결과값 자체는 저장하지 않는다. 서비스 role 은 읽을 수 없다';


--
-- Name: app_users_user_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.app_users ALTER COLUMN user_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.app_users_user_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: asset_vulnerabilities; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.asset_vulnerabilities (
    asset_id integer NOT NULL,
    vuln_id integer NOT NULL,
    detected_date date DEFAULT CURRENT_DATE NOT NULL,
    status character varying(15) DEFAULT 'OPEN'::character varying NOT NULL,
    scan_run_id integer,
    observed_detail text,
    CONSTRAINT asset_vulnerabilities_status_check CHECK (((status)::text = ANY ((ARRAY['OPEN'::character varying, 'PATCHED'::character varying, 'ACCEPTED_RISK'::character varying, 'FALSE_POSITIVE'::character varying])::text[])))
);


--
-- Name: COLUMN asset_vulnerabilities.detected_date; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.asset_vulnerabilities.detected_date IS '마지막으로 발견된 날(점검마다 갱신). 최초 발견·기한 시작은 vuln_cases.first_seen_on·cycle_opened_at';


--
-- Name: COLUMN asset_vulnerabilities.status; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.asset_vulnerabilities.status IS 'V055 처리 상태(vuln_cases)를 따른다: 종료(조치 완료)=PATCHED, 종료(위험 수용)=ACCEPTED_RISK, 종료(오탐)=FALSE_POSITIVE, 그 밖=OPEN';


--
-- Name: COLUMN asset_vulnerabilities.scan_run_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.asset_vulnerabilities.scan_run_id IS '이 연결을 만든 스캔 실행 (SCAN 출처일 때). 수동 연결은 NULL.';


--
-- Name: COLUMN asset_vulnerabilities.observed_detail; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.asset_vulnerabilities.observed_detail IS '해당 호스트에서 관측된 실제 설정값 (KISA current_setting).';


--
-- Name: assets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.assets (
    asset_id integer NOT NULL,
    asset_name character varying(100) NOT NULL,
    asset_type character varying(30) NOT NULL,
    ip_address inet,
    department character varying(50),
    importance_level smallint DEFAULT 3 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    source_code text NOT NULL,
    is_lab boolean DEFAULT false NOT NULL,
    CONSTRAINT assets_asset_type_check CHECK (((asset_type)::text = ANY ((ARRAY['SERVER'::character varying, 'NETWORK'::character varying, 'APPLICATION'::character varying, 'DATABASE'::character varying, 'ENDPOINT'::character varying, 'CONTAINER_IMAGE'::character varying])::text[]))),
    CONSTRAINT assets_importance_level_check CHECK (((importance_level >= 1) AND (importance_level <= 5)))
);


--
-- Name: COLUMN assets.source_code; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.assets.source_code IS 'V061 출처(data_sources). 기본값 없음. 넣은 뒤 바꿀 수 없음';


--
-- Name: COLUMN assets.is_lab; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.assets.is_lab IS 'V067 실습용 자산. 이 자산의 이벤트에는 화면·JSON·알림에 [실습] 을 붙인다(실제로 수집했지만 회사 사고가 아님)';


--
-- Name: assets_asset_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.assets_asset_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: assets_asset_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.assets_asset_id_seq OWNED BY public.assets.asset_id;


--
-- Name: audit_log; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_log (
    audit_id bigint NOT NULL,
    table_name text NOT NULL,
    row_pk text,
    operation text NOT NULL,
    old_data jsonb,
    new_data jsonb,
    changed_by text DEFAULT CURRENT_USER NOT NULL,
    changed_at timestamp with time zone DEFAULT now() NOT NULL,
    prev_hash text,
    row_hash text,
    app_user_id bigint,
    hash_version smallint DEFAULT 2 NOT NULL,
    CONSTRAINT audit_log_hash_version_check CHECK ((hash_version = ANY (ARRAY[1, 2]))),
    CONSTRAINT audit_log_operation_check CHECK ((operation = ANY (ARRAY['INSERT'::text, 'UPDATE'::text, 'DELETE'::text])))
);


--
-- Name: TABLE audit_log; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.audit_log IS 'security_events / responses 변경 감사 로그 (트리거 자동 기록)';


--
-- Name: COLUMN audit_log.old_data; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.audit_log.old_data IS '변경 전 행 스냅샷(JSONB). INSERT의 경우 NULL';


--
-- Name: COLUMN audit_log.new_data; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.audit_log.new_data IS '변경 후 행 스냅샷(JSONB). DELETE의 경우 NULL';


--
-- Name: COLUMN audit_log.prev_hash; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.audit_log.prev_hash IS '직전 행(audit_id 최대)의 row_hash. 첫 행은 genesis(64자 0).';


--
-- Name: COLUMN audit_log.row_hash; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.audit_log.row_hash IS 'sha256(prev_hash || 이번 행 내용). 해시 체인 위변조 탐지용.';


--
-- Name: audit_log_audit_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.audit_log_audit_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: audit_log_audit_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.audit_log_audit_id_seq OWNED BY public.audit_log.audit_id;


--
-- Name: audit_log_archive; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_log_archive (
    audit_id bigint DEFAULT nextval('public.audit_log_audit_id_seq'::regclass) NOT NULL,
    table_name text NOT NULL,
    row_pk text,
    operation text NOT NULL,
    old_data jsonb,
    new_data jsonb,
    changed_by text DEFAULT CURRENT_USER NOT NULL,
    changed_at timestamp with time zone DEFAULT now() NOT NULL,
    archived_at timestamp with time zone DEFAULT now() NOT NULL,
    prev_hash text,
    row_hash text,
    app_user_id bigint,
    hash_version smallint DEFAULT 1 NOT NULL,
    CONSTRAINT audit_log_archive_hash_version_check CHECK ((hash_version = ANY (ARRAY[1, 2])))
);


--
-- Name: TABLE audit_log_archive; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.audit_log_archive IS 'audit_log 보존기간 경과분 이관 보관소 (fn_archive_audit_log 가 채움)';


--
-- Name: COLUMN audit_log_archive.old_data; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.audit_log_archive.old_data IS '변경 전 행 스냅샷(JSONB). INSERT의 경우 NULL';


--
-- Name: COLUMN audit_log_archive.new_data; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.audit_log_archive.new_data IS '변경 후 행 스냅샷(JSONB). DELETE의 경우 NULL';


--
-- Name: auth_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.auth_events (
    event_id bigint NOT NULL,
    occurred_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    event_type text NOT NULL,
    user_id bigint,
    actor_user_id bigint,
    login_hmac bytea,
    client_addr inet,
    session_id bigint,
    detail jsonb,
    CONSTRAINT auth_events_detail_len CHECK (((detail IS NULL) OR (octet_length((detail)::text) <= 2000))),
    CONSTRAINT auth_events_login_hmac_len CHECK (((login_hmac IS NULL) OR (octet_length(login_hmac) = 32))),
    CONSTRAINT auth_events_type_check CHECK ((event_type = ANY (ARRAY['LOGIN_OK'::text, 'LOGIN_FAIL'::text, 'LOCKED'::text, 'LOGOUT'::text, 'SESSION_REVOKE'::text, 'MFA_ENROLL_BEGIN'::text, 'MFA_ENROLL'::text, 'MFA_OK'::text, 'MFA_FAIL'::text, 'RECOVERY_USED'::text, 'PASSWORD_CHANGE'::text, 'PASSWORD_CHECK_FAIL'::text, 'USER_CREATE'::text, 'USER_UPDATE'::text, 'USER_DEACTIVATE'::text, 'USER_ACTIVATE'::text, 'PASSWORD_RESET'::text, 'MFA_RESET'::text, 'UNLOCK'::text, 'REAUTH_OK'::text])))
);


--
-- Name: TABLE auth_events; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.auth_events IS 'V050 인증 기록(추가만). 보존 1년 — fn_purge_auth_events(). 없는 아이디는 login_hmac 만';


--
-- Name: auth_events_event_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.auth_events ALTER COLUMN event_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.auth_events_event_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: data_sources; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.data_sources (
    source_code text NOT NULL,
    kind text NOT NULL,
    writer_role name,
    label text NOT NULL,
    description text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT data_sources_description_check CHECK (((length(description) >= 1) AND (length(description) <= 400))),
    CONSTRAINT data_sources_kind_check CHECK ((kind = ANY (ARRAY['COLLECTED'::text, 'EXAMPLE'::text, 'SYNTHETIC'::text]))),
    CONSTRAINT data_sources_label_check CHECK (((length(label) >= 1) AND (length(label) <= 40))),
    CONSTRAINT data_sources_source_code_check CHECK ((source_code ~ '^[a-z][a-z0-9_]{1,39}$'::text))
);


--
-- Name: TABLE data_sources; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.data_sources IS 'V061 데이터 출처. kind: COLLECTED(수집·실제)/EXAMPLE(손으로 적은 예시)/SYNTHETIC(합성). writer_role = 이 출처로 넣을 수 있는 유일한 계정(NULL = superuser 만). 바꾸거나 지울 수 없음';


--
-- Name: deadline_policy; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.deadline_policy (
    kind text NOT NULL,
    severity text NOT NULL,
    period interval NOT NULL,
    CONSTRAINT deadline_policy_kind_check CHECK ((kind = ANY (ARRAY['VULN'::text, 'EVENT'::text]))),
    CONSTRAINT deadline_policy_positive CHECK ((period > '00:00:00'::interval)),
    CONSTRAINT deadline_policy_sev_check CHECK ((severity = ANY (ARRAY['LOW'::text, 'MEDIUM'::text, 'HIGH'::text, 'CRITICAL'::text]))),
    CONSTRAINT deadline_policy_vuln_days CHECK (((kind <> 'VULN'::text) OR (period = make_interval(days => (EXTRACT(day FROM period))::integer))))
);


--
-- Name: TABLE deadline_policy; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.deadline_policy IS 'V055 처리 기한 기간(취약점: 일, 이벤트: 시간). 값은 여기에만. 바꾸면 감사 로그';


--
-- Name: deadline_settings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.deadline_settings (
    name text NOT NULL,
    value numeric NOT NULL,
    CONSTRAINT deadline_settings_name_check CHECK ((name = ANY (ARRAY['vuln_epss_bump_percentile'::text, 'risk_accept_max_days'::text, 'due_soon_hours'::text])))
);


--
-- Name: TABLE deadline_settings; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.deadline_settings IS 'V055 기한 계산 기준값(EPSS 경계·위험 수용 최대 일수·임박 시간). 바꾸면 감사 로그';


--
-- Name: departments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.departments (
    dept_name character varying(50) NOT NULL,
    dept_description text
);


--
-- Name: TABLE departments; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.departments IS '부서 마스터. assets/staff/rls_role_department.department 가 참조';


--
-- Name: event_case_history; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.event_case_history (
    history_id bigint NOT NULL,
    event_id integer NOT NULL,
    occurred_at timestamp with time zone DEFAULT now() NOT NULL,
    actor_user_id bigint,
    actor_role text,
    action text NOT NULL,
    from_state text,
    to_state text NOT NULL,
    from_assignee bigint,
    to_assignee bigint,
    reason_code text,
    note text,
    duplicate_of integer,
    response_id integer,
    severity text NOT NULL,
    due_at timestamp with time zone,
    on_time boolean,
    CONSTRAINT case_history_action_check CHECK ((action = ANY (ARRAY['ASSIGN'::text, 'CLAIM'::text, 'START'::text, 'RESPOND'::text, 'REQUEST_REVIEW'::text, 'PROPOSE_CLOSE'::text, 'CLOSE'::text, 'CLOSE_NOW'::text, 'SEND_BACK'::text, 'REOPEN'::text, 'AUTO_UNASSIGN'::text, 'DEADLINE_SHORTENED'::text]))),
    CONSTRAINT case_history_note_len CHECK (((note IS NULL) OR (char_length(note) <= 2000)))
);


--
-- Name: TABLE event_case_history; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.event_case_history IS 'V054 처리 이력(추가만). 누가·언제·무엇을·왜. 부서 담당자도 자기 부서 건은 읽음';


--
-- Name: event_case_history_history_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.event_case_history ALTER COLUMN history_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.event_case_history_history_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: event_threat_matches; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.event_threat_matches (
    match_id bigint NOT NULL,
    event_id integer NOT NULL,
    match_type character varying(13) NOT NULL,
    matched_report_id integer,
    matched_event_id integer,
    similarity numeric(5,4) NOT NULL,
    matched_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_etm_target CHECK (((((match_type)::text = 'THREAT_REPORT'::text) AND (matched_report_id IS NOT NULL) AND (matched_event_id IS NULL)) OR (((match_type)::text = 'PAST_EVENT'::text) AND (matched_event_id IS NOT NULL) AND (matched_report_id IS NULL) AND (matched_event_id <> event_id)))),
    CONSTRAINT event_threat_matches_match_type_check CHECK (((match_type)::text = ANY (ARRAY[('THREAT_REPORT'::character varying)::text, ('PAST_EVENT'::character varying)::text]))),
    CONSTRAINT event_threat_matches_similarity_check CHECK (((similarity >= (0)::numeric) AND (similarity <= (1)::numeric)))
);


--
-- Name: TABLE event_threat_matches; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.event_threat_matches IS 'security_events.description 임베딩과 threat_reports/과거 security_events 임베딩 간 코사인 유사도 자동 매칭 결과. scripts/event_threat_linker.py 가 채움(수동 UPDATE 대상 아님).';


--
-- Name: COLUMN event_threat_matches.similarity; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.event_threat_matches.similarity IS '1 - 코사인거리(<=>). 1.0 에 가까울수록 유사. MIN_SIMILARITY(event_threat_linker.py) 미만은 저장 안 함.';


--
-- Name: event_threat_matches_match_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.event_threat_matches_match_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: event_threat_matches_match_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.event_threat_matches_match_id_seq OWNED BY public.event_threat_matches.match_id;


--
-- Name: event_types; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.event_types (
    event_type_name character varying(30) NOT NULL,
    description text,
    is_active boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: TABLE event_types; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.event_types IS 'security_events.event_type 마스터. 새 유형은 INSERT 로 추가(권한: security_admin).';


--
-- Name: COLUMN event_types.is_active; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.event_types.is_active IS 'false = 신규 사용 비권장(과거 이벤트 참조는 유지). FK 는 이 값을 보지 않음.';


--
-- Name: example_vuln_cve_archive; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.example_vuln_cve_archive (
    vuln_id integer NOT NULL,
    finding_ref text NOT NULL,
    old_cve_id text NOT NULL,
    old_source text NOT NULL,
    nvd_detail jsonb,
    archived_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: TABLE example_vuln_cve_archive; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.example_vuln_cve_archive IS 'V062 예시 취약점이 예전에 달고 있던(관계없는) CVE 번호와 그 번호로 받아 둔 NVD·EPSS 값의 보관본. 되돌리기·추적용 — 화면·잡은 읽지 않는다(superuser 만)';


--
-- Name: image_findings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.image_findings (
    asset_id integer NOT NULL,
    vuln_ref text NOT NULL,
    pkg_type text NOT NULL,
    pkg_name text NOT NULL,
    installed_version text NOT NULL,
    fixed_version text,
    fix_status text,
    severity text NOT NULL,
    severity_source text,
    cvss_score numeric(3,1),
    title text,
    published_date date,
    first_seen_at timestamp with time zone NOT NULL,
    first_scan_run_id integer NOT NULL,
    last_seen_at timestamp with time zone NOT NULL,
    last_scan_run_id integer NOT NULL,
    fix_first_seen_at timestamp with time zone,
    vuln_id integer,
    pkg_target text DEFAULT ''::text NOT NULL,
    target_pending boolean DEFAULT false NOT NULL,
    CONSTRAINT image_findings_cvss_score_check CHECK (((cvss_score >= (0)::numeric) AND (cvss_score <= (10)::numeric))),
    CONSTRAINT image_findings_pending_shape CHECK (((NOT target_pending) OR (pkg_target = ''::text))),
    CONSTRAINT image_findings_pkg_target_check CHECK ((length(pkg_target) <= 200)),
    CONSTRAINT image_findings_severity_check CHECK ((severity = ANY (ARRAY['HIGH'::text, 'CRITICAL'::text]))),
    CONSTRAINT image_findings_vuln_ref_check CHECK ((vuln_ref ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{2,39}$'::text))
);


--
-- Name: TABLE image_findings; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.image_findings IS 'V063 이미지 × 취약점 번호 × 패키지(높음·긴급만). vuln_id 가 있으면 처리 건이 있는 것, NULL 이면 고친 버전이 나온 적 없는 것. last_scan_run_id 가 그 이미지의 최신 점검이 아니면 "마지막 점검에서 안 나옴"';


--
-- Name: COLUMN image_findings.pkg_target; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.image_findings.pkg_target IS 'V064 언어 패키지가 들어 있는 곳(Trivy Target, 예: usr/local/bin/gosu). OS 패키지는 빈 글자';


--
-- Name: COLUMN image_findings.target_pending; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.image_findings.target_pending IS 'V064 이전에 들어온 언어 패키지 줄 — 경로를 아직 모름. 경로와 함께 다시 들어오면 옮겨 적고 지운다';


--
-- Name: image_scan_targets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.image_scan_targets (
    image_name text NOT NULL,
    department character varying(50) NOT NULL,
    importance_level smallint NOT NULL,
    asset_id integer,
    CONSTRAINT image_scan_targets_image_name_check CHECK (((image_name ~ '^[a-z0-9]+([._/-][a-z0-9]+)*$'::text) AND (length(image_name) <= 100))),
    CONSTRAINT image_scan_targets_importance_level_check CHECK (((importance_level >= 1) AND (importance_level <= 5)))
);


--
-- Name: TABLE image_scan_targets; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.image_scan_targets IS 'V063 점검 결과를 받는 이미지(이 밖의 이미지는 가져오기가 거부). department·importance_level 은 자산을 처음 만들 때 쓴다. asset_id 는 첫 가져오기 때 채워진다';


--
-- Name: image_scans; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.image_scans (
    scan_run_id integer NOT NULL,
    asset_id integer NOT NULL,
    image_name text NOT NULL,
    image_ref text NOT NULL,
    image_digest text NOT NULL,
    trivy_version text NOT NULL,
    vuln_db_updated_at timestamp with time zone NOT NULL,
    scanned_at timestamp with time zone NOT NULL,
    os_name text NOT NULL,
    os_eosl boolean NOT NULL,
    os_packages integer NOT NULL,
    lang_packages integer NOT NULL,
    cnt_findings integer NOT NULL,
    cnt_critical integer NOT NULL,
    cnt_high integer NOT NULL,
    cnt_fixable integer NOT NULL,
    cnt_unfixed integer NOT NULL,
    payload_sha256 text NOT NULL,
    imported_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT image_scans_check CHECK (((cnt_critical + cnt_high) = (cnt_fixable + cnt_unfixed))),
    CONSTRAINT image_scans_image_digest_check CHECK ((image_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT image_scans_lang_packages_check CHECK ((lang_packages >= 0)),
    CONSTRAINT image_scans_os_packages_check CHECK ((os_packages > 0))
);


--
-- Name: TABLE image_scans; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.image_scans IS 'V063 성공한 이미지 점검 1회. cnt_findings 는 패키지 줄 수, 나머지 cnt_* 는 취약점 번호 수(높음·긴급만). 거부된 점검은 남지 않는다';


--
-- Name: COLUMN image_scans.image_digest; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.image_scans.image_digest IS '이미지 ID(설정 digest, Trivy Metadata.ImageID). 직접 빌드한 이미지는 저장소 digest 가 없다';


--
-- Name: job_runs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.job_runs (
    run_id bigint NOT NULL,
    job text NOT NULL,
    started_at timestamp with time zone NOT NULL,
    finished_at timestamp with time zone NOT NULL,
    exit_code integer NOT NULL,
    host text,
    message text,
    CONSTRAINT chk_job_runs_time CHECK ((finished_at >= started_at)),
    CONSTRAINT job_runs_job_check CHECK ((job ~ '^[a-z][a-z0-9_]{0,40}$'::text)),
    CONSTRAINT job_runs_message_check CHECK (((message IS NULL) OR (length(message) <= 2000)))
);


--
-- Name: TABLE job_runs; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.job_runs IS '스케줄러 잡 실행 기록(scripts/run_job.sh 가 svc_jobmon 으로 1행씩). 보존 90일(fn_purge_job_runs). healthcheck container 모드가 읽음';


--
-- Name: job_runs_run_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.job_runs_run_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: job_runs_run_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.job_runs_run_id_seq OWNED BY public.job_runs.run_id;


--
-- Name: linux_auth_event_lines; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.linux_auth_event_lines (
    event_id integer NOT NULL,
    line_id bigint NOT NULL,
    counted boolean NOT NULL
);


--
-- Name: linux_auth_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.linux_auth_events (
    event_id integer NOT NULL,
    host text NOT NULL,
    rule text NOT NULL,
    key text NOT NULL,
    parent_event_id integer,
    time_uncertain boolean NOT NULL,
    first_at timestamp with time zone NOT NULL,
    last_at timestamp with time zone NOT NULL,
    earliest_at timestamp with time zone,
    latest_at timestamp with time zone NOT NULL,
    n_lines integer DEFAULT 0 NOT NULL,
    CONSTRAINT linux_auth_events_rule_check CHECK ((rule = ANY (ARRAY['SSH_BURST'::text, 'SSH_SUCCESS'::text, 'LOCAL_PW'::text, 'ACCOUNT_NEW'::text, 'ADMIN_GROUP'::text])))
);


--
-- Name: TABLE linux_auth_events; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.linux_auth_events IS 'V067 로그 규칙이 만든 이벤트의 근거 요약';


--
-- Name: linux_auth_lines; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.linux_auth_lines (
    line_id bigint NOT NULL,
    host text NOT NULL,
    collection_id bigint NOT NULL,
    seq_id text NOT NULL,
    seq numeric(20,0) NOT NULL,
    boot_id text NOT NULL,
    mono_usec bigint NOT NULL,
    logged_at timestamp with time zone NOT NULL,
    received_at timestamp with time zone DEFAULT now() NOT NULL,
    earliest_at timestamp with time zone,
    latest_at timestamp with time zone NOT NULL,
    time_uncertain boolean NOT NULL,
    kind text NOT NULL,
    unknown_user boolean DEFAULT false NOT NULL,
    addr inet,
    account text,
    target text,
    actor_gid bigint,
    program text,
    group_name text,
    exe_confirmed boolean NOT NULL,
    baseline boolean NOT NULL,
    CONSTRAINT linux_auth_lines_account_check CHECK ((length(account) <= 64)),
    CONSTRAINT linux_auth_lines_group_name_check CHECK ((length(group_name) <= 64)),
    CONSTRAINT linux_auth_lines_kind_check CHECK ((kind = ANY (ARRAY['SSH_FAIL'::text, 'SSH_OK'::text, 'LOCAL_PW_FAIL'::text, 'SUDO_FAIL'::text, 'SU_FAIL'::text, 'SUDO_RUN'::text, 'SU_OK'::text, 'ACCOUNT_NEW'::text, 'ACCOUNT_DEL'::text, 'GROUP_ADD'::text, 'GROUP_DEL'::text]))),
    CONSTRAINT linux_auth_lines_program_check CHECK ((length(program) <= 200)),
    CONSTRAINT linux_auth_lines_target_check CHECK ((length(target) <= 64)),
    CONSTRAINT linux_line_unknown_user_no_name CHECK (((NOT unknown_user) OR (account IS NULL)))
);


--
-- Name: TABLE linux_auth_lines; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.linux_auth_lines IS 'V067 정리한 로그 줄. 없는 아이디·명령 인자는 저장하지 않는다. LOCAL_PW_FAIL = unix_chkpwd 의 비밀번호 틀림(sudo·su 몫만)';


--
-- Name: linux_auth_lines_line_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.linux_auth_lines ALTER COLUMN line_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.linux_auth_lines_line_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: linux_auth_streaks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.linux_auth_streaks (
    host text NOT NULL,
    rule text NOT NULL,
    key text NOT NULL,
    recent jsonb DEFAULT '[]'::jsonb NOT NULL,
    last_line jsonb,
    qualified boolean DEFAULT false NOT NULL,
    uncertain boolean DEFAULT false NOT NULL,
    event_id integer,
    success_event_id integer,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: linux_log_collections; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.linux_log_collections (
    collection_id bigint NOT NULL,
    host text NOT NULL,
    received_at timestamp with time zone DEFAULT now() NOT NULL,
    mac_before timestamp with time zone NOT NULL,
    mac_after timestamp with time zone NOT NULL,
    vm_now timestamp with time zone NOT NULL,
    clock_offset_sec numeric(12,1) NOT NULL,
    boot_id text NOT NULL,
    mono_now bigint,
    cursor_found boolean,
    truncated boolean NOT NULL,
    baseline boolean NOT NULL,
    n_lines integer NOT NULL,
    n_stored integer DEFAULT 0 NOT NULL,
    n_ignored integer NOT NULL,
    n_own integer NOT NULL,
    n_forged integer NOT NULL,
    n_dropped integer NOT NULL,
    n_seen integer DEFAULT 0 NOT NULL
);


--
-- Name: TABLE linux_log_collections; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.linux_log_collections IS 'V067 성공한 수집 1회(5분마다). 받을 때마다 잰 시계 차이와 줄 수';


--
-- Name: linux_log_collections_collection_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.linux_log_collections ALTER COLUMN collection_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.linux_log_collections_collection_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: linux_log_gaps; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.linux_log_gaps (
    gap_id bigint NOT NULL,
    host text NOT NULL,
    detected_at timestamp with time zone DEFAULT now() NOT NULL,
    from_at timestamp with time zone,
    to_at timestamp with time zone,
    reason text NOT NULL,
    CONSTRAINT linux_log_gaps_reason_check CHECK ((reason = 'CURSOR_LOST'::text))
);


--
-- Name: TABLE linux_log_gaps; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.linux_log_gaps IS 'V067 로그가 지워지거나 돌려져 못 받은 줄이 있을 수 있는 구간';


--
-- Name: linux_log_gaps_gap_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.linux_log_gaps ALTER COLUMN gap_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.linux_log_gaps_gap_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: linux_log_seqs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.linux_log_seqs (
    host text NOT NULL,
    seq_id text NOT NULL,
    max_seq numeric(20,0) NOT NULL,
    CONSTRAINT linux_log_seqs_seq_id_check CHECK ((seq_id ~ '^[0-9a-f]{32}$'::text))
);


--
-- Name: TABLE linux_log_seqs; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.linux_log_seqs IS 'V067 journald 일련번호를 어디까지 받았는지. 커서를 잃고 처음부터 다시 읽어도(오래된 줄을 우리가 이미 지웠어도) 같은 줄을 또 넣지 않는다';


--
-- Name: linux_log_sources; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.linux_log_sources (
    host text NOT NULL,
    department character varying(50) NOT NULL,
    importance_level smallint NOT NULL,
    is_lab boolean NOT NULL,
    asset_id integer,
    CONSTRAINT linux_log_sources_host_check CHECK ((host ~ '^[a-z0-9][a-z0-9-]{0,62}$'::text)),
    CONSTRAINT linux_log_sources_importance_level_check CHECK (((importance_level >= 1) AND (importance_level <= 5)))
);


--
-- Name: TABLE linux_log_sources; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.linux_log_sources IS 'V067 로그를 받는 서버(이 밖의 이름은 거부). 자산은 첫 가져오기 때 만들어지고 asset_id 가 채워진다';


--
-- Name: linux_log_state; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.linux_log_state (
    host text NOT NULL,
    cursor text,
    last_sha256 text,
    started_at timestamp with time zone,
    start_boot text,
    start_mono bigint,
    baseline_done boolean DEFAULT false NOT NULL,
    ref_at timestamp with time zone,
    ref_boot text,
    ref_mono bigint,
    last_collection_id bigint,
    last_ok_at timestamp with time zone,
    clock_offset_sec numeric(12,1),
    behind boolean DEFAULT false NOT NULL,
    last_attempt_at timestamp with time zone,
    status text DEFAULT 'NEVER'::text NOT NULL,
    status_reason text,
    status_since timestamp with time zone,
    CONSTRAINT linux_log_state_status_check CHECK ((status = ANY (ARRAY['NEVER'::text, 'OK'::text, 'OFF'::text, 'ERROR'::text]))),
    CONSTRAINT linux_log_state_status_reason_check CHECK ((status_reason ~ '^[a-z0-9_]{1,40}$'::text))
);


--
-- Name: TABLE linux_log_state; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.linux_log_state IS 'V067 서버마다 수집 상태. OFF = VM 이 꺼져 있음(고장 아님), ERROR = 켜져 있는데 못 읽음';


--
-- Name: login_alert_state; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.login_alert_state (
    kind text NOT NULL,
    active boolean DEFAULT false NOT NULL,
    since timestamp with time zone,
    checked_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT login_alert_state_kind_check CHECK ((kind = 'burst'::text))
);


--
-- Name: TABLE login_alert_state; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.login_alert_state IS 'V059 로그인 이상 알림 상태(몰림이 이어지는 동안 다시 알리지 않게). 함수만 쓴다';


--
-- Name: vulnerabilities; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.vulnerabilities (
    vuln_id integer NOT NULL,
    cve_id character varying(20),
    description text,
    cvss_score numeric(3,1),
    severity character varying(10) NOT NULL,
    published_date date,
    attack_tactic character varying(40),
    attack_tactic_id character varying(10),
    attack_technique character varying(10),
    attack_technique_name character varying(80),
    source character varying(10) DEFAULT 'NVD'::character varying NOT NULL,
    finding_ref character varying(40),
    remediation text,
    CONSTRAINT chk_vuln_scan_ident CHECK ((((source)::text <> 'SCAN'::text) OR ((cve_id IS NULL) AND (finding_ref IS NOT NULL)))),
    CONSTRAINT chk_vuln_source CHECK (((source)::text = ANY ((ARRAY['NVD'::character varying, 'SCAN'::character varying, 'MANUAL'::character varying, 'TRIVY'::character varying])::text[]))),
    CONSTRAINT chk_vuln_trivy_ident CHECK ((((source)::text <> 'TRIVY'::text) OR (num_nonnulls(cve_id, finding_ref) = 1))),
    CONSTRAINT chk_vulnerabilities_cve_id_format CHECK (((cve_id IS NULL) OR ((cve_id)::text ~ '^CVE-\d{4}-\d{4,}$'::text))),
    CONSTRAINT vulnerabilities_cvss_score_check CHECK (((cvss_score >= (0)::numeric) AND (cvss_score <= (10)::numeric))),
    CONSTRAINT vulnerabilities_severity_check CHECK (((severity)::text = ANY (ARRAY[('LOW'::character varying)::text, ('MEDIUM'::character varying)::text, ('HIGH'::character varying)::text, ('CRITICAL'::character varying)::text])))
);


--
-- Name: COLUMN vulnerabilities.attack_tactic; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.vulnerabilities.attack_tactic IS 'MITRE ATT&CK Enterprise Tactic 명칭';


--
-- Name: COLUMN vulnerabilities.attack_tactic_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.vulnerabilities.attack_tactic_id IS 'ATT&CK Tactic ID (예: TA0004)';


--
-- Name: COLUMN vulnerabilities.attack_technique; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.vulnerabilities.attack_technique IS 'ATT&CK Technique ID (예: T1068)';


--
-- Name: COLUMN vulnerabilities.attack_technique_name; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.vulnerabilities.attack_technique_name IS 'ATT&CK Technique 명칭';


--
-- Name: COLUMN vulnerabilities.source; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.vulnerabilities.source IS 'NVD=CVE(외부), SCAN=설정취약점 진단(KISA 등), MANUAL=수동 등록·예시, TRIVY=이미지 점검이 처음 만든 행(등급은 Trivy 가 고른 값, V063)';


--
-- Name: COLUMN vulnerabilities.finding_ref; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.vulnerabilities.finding_ref IS 'CVE 가 아닌 식별자. KISA-U-47 = 설정 점검, EXAMPLE-01…12 = 손으로 적은 예시(V062), GHSA-… 등 = 이미지 점검(V063). UNIQUE. source=SCAN 이면 필수';


--
-- Name: COLUMN vulnerabilities.remediation; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.vulnerabilities.remediation IS '조치 권고 (SCAN/MANUAL 에서 사용). NVD 행은 보통 NULL.';


--
-- Name: mv_asset_risk_score; Type: MATERIALIZED VIEW; Schema: public; Owner: -
--

CREATE MATERIALIZED VIEW public.mv_asset_risk_score AS
 WITH open_vuln AS (
         SELECT av.asset_id,
            count(*) AS open_vuln_count,
            max(v.cvss_score) AS max_open_cvss,
            round(avg(v.cvss_score), 2) AS avg_open_cvss
           FROM (public.asset_vulnerabilities av
             JOIN public.vulnerabilities v ON ((v.vuln_id = av.vuln_id)))
          WHERE ((av.status)::text = 'OPEN'::text)
          GROUP BY av.asset_id
        )
 SELECT a.asset_id,
    a.asset_name,
    a.asset_type,
    a.department,
    a.importance_level,
    COALESCE(ov.open_vuln_count, (0)::bigint) AS open_vuln_count,
    (COALESCE(ov.max_open_cvss, (0)::numeric))::numeric(3,1) AS max_open_cvss,
    (COALESCE(ov.avg_open_cvss, (0)::numeric))::numeric(4,2) AS avg_open_cvss,
    round(((a.importance_level)::numeric * COALESCE(ov.max_open_cvss, (0)::numeric)), 1) AS risk_score,
        CASE
            WHEN (((a.importance_level)::numeric * COALESCE(ov.max_open_cvss, (0)::numeric)) >= (40)::numeric) THEN 'CRITICAL'::text
            WHEN (((a.importance_level)::numeric * COALESCE(ov.max_open_cvss, (0)::numeric)) >= (24)::numeric) THEN 'HIGH'::text
            WHEN (((a.importance_level)::numeric * COALESCE(ov.max_open_cvss, (0)::numeric)) >= (10)::numeric) THEN 'MEDIUM'::text
            ELSE 'LOW'::text
        END AS risk_label,
    now() AS refreshed_at
   FROM (public.assets a
     LEFT JOIN open_vuln ov ON ((ov.asset_id = a.asset_id)))
  WITH NO DATA;


--
-- Name: MATERIALIZED VIEW mv_asset_risk_score; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON MATERIALIZED VIEW public.mv_asset_risk_score IS 'vw_asset_risk_score 의 구체화 버전(스냅샷). fn_refresh_risk_score() 로 갱신. refreshed_at 에 마지막 갱신시각.';


--
-- Name: nvd_cve_details; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.nvd_cve_details (
    cve_id character varying(20) NOT NULL,
    nvd_cvss_score numeric(3,1),
    nvd_severity character varying(20),
    nvd_cvss_version character varying(10),
    nvd_vector_string text,
    nvd_description text,
    nvd_published_date timestamp with time zone,
    nvd_last_modified timestamp with time zone,
    nvd_reference_urls text[],
    nvd_status character varying(20) DEFAULT 'SYNCED'::character varying NOT NULL,
    synced_at timestamp with time zone DEFAULT now() NOT NULL,
    epss_score numeric(8,7),
    epss_percentile numeric(8,7),
    epss_model_date date,
    epss_updated_at timestamp with time zone,
    CONSTRAINT chk_epss_percentile CHECK (((epss_percentile IS NULL) OR ((epss_percentile >= (0)::numeric) AND (epss_percentile <= (1)::numeric)))),
    CONSTRAINT chk_epss_score CHECK (((epss_score IS NULL) OR ((epss_score >= (0)::numeric) AND (epss_score <= (1)::numeric)))),
    CONSTRAINT chk_nvd_cve_details_nvd_severity CHECK (((nvd_severity IS NULL) OR ((nvd_severity)::text = ANY (ARRAY[('NONE'::character varying)::text, ('LOW'::character varying)::text, ('MEDIUM'::character varying)::text, ('HIGH'::character varying)::text, ('CRITICAL'::character varying)::text])))),
    CONSTRAINT nvd_cve_details_nvd_status_check CHECK (((nvd_status)::text = ANY (ARRAY[('SYNCED'::character varying)::text, ('NOT_FOUND'::character varying)::text, ('ERROR'::character varying)::text, ('PENDING'::character varying)::text])))
);


--
-- Name: TABLE nvd_cve_details; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.nvd_cve_details IS 'vulnerabilities.cve_id 별 NVD REST API 2.0 공식 상세 (nvd_sync.py 가 UPSERT)';


--
-- Name: COLUMN nvd_cve_details.nvd_status; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.nvd_cve_details.nvd_status IS 'SYNCED=조회성공, NOT_FOUND=NVD에 해당 CVE 없음, ERROR=조회실패';


--
-- Name: COLUMN nvd_cve_details.epss_score; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.nvd_cve_details.epss_score IS 'EPSS 악용확률 0~1 (FIRST.org). 향후 30일 내 악용 활동 관측 확률.';


--
-- Name: COLUMN nvd_cve_details.epss_percentile; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.nvd_cve_details.epss_percentile IS 'EPSS 백분위 0~1 (전체 CVE 대비 상대 순위).';


--
-- Name: COLUMN nvd_cve_details.epss_model_date; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.nvd_cve_details.epss_model_date IS 'EPSS API 응답의 date (모델 산출 기준일).';


--
-- Name: nvd_watch_candidates; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.nvd_watch_candidates (
    cve_id character varying(20) NOT NULL,
    matched_keywords text[] NOT NULL,
    nvd_cvss_score numeric(3,1),
    nvd_severity character varying(20),
    nvd_description text,
    nvd_published_date timestamp with time zone,
    nvd_reference_urls text[],
    already_in_vulnerabilities boolean DEFAULT false NOT NULL,
    review_status character varying(20) DEFAULT 'NEW'::character varying NOT NULL,
    discovered_at timestamp with time zone DEFAULT now() NOT NULL,
    synced_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_nvd_watch_candidates_nvd_severity CHECK (((nvd_severity IS NULL) OR ((nvd_severity)::text = ANY (ARRAY[('NONE'::character varying)::text, ('LOW'::character varying)::text, ('MEDIUM'::character varying)::text, ('HIGH'::character varying)::text, ('CRITICAL'::character varying)::text])))),
    CONSTRAINT nvd_watch_candidates_review_status_check CHECK (((review_status)::text = ANY (ARRAY[('NEW'::character varying)::text, ('REVIEWED'::character varying)::text, ('IMPORTED'::character varying)::text, ('IGNORED'::character varying)::text])))
);


--
-- Name: TABLE nvd_watch_candidates; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.nvd_watch_candidates IS 'NVD 키워드 검색으로 발견한 최근 신규 CVE 후보. vulnerabilities 로 자동 병합하지 않음(검토 큐)';


--
-- Name: responses; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.responses (
    response_id integer NOT NULL,
    event_id integer NOT NULL,
    staff_id integer,
    action_taken text NOT NULL,
    action_date timestamp with time zone DEFAULT now() NOT NULL,
    status character varying(15) DEFAULT 'IN_PROGRESS'::character varying NOT NULL,
    app_user_id bigint,
    client_request_id uuid,
    CONSTRAINT responses_actor_present CHECK (((staff_id IS NOT NULL) OR (app_user_id IS NOT NULL))),
    CONSTRAINT responses_app_action_len CHECK (((app_user_id IS NULL) OR ((char_length(btrim(action_taken)) >= 1) AND (char_length(btrim(action_taken)) <= 2000)))),
    CONSTRAINT responses_status_check CHECK (((status)::text = ANY (ARRAY[('IN_PROGRESS'::character varying)::text, ('COMPLETED'::character varying)::text])))
);


--
-- Name: COLUMN responses.app_user_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.responses.app_user_id IS 'V054 조치를 등록한 앱 사용자(staff_id 와 둘 중 하나는 필수)';


--
-- Name: COLUMN responses.client_request_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.responses.client_request_id IS 'V054 API 요청 번호 — 같은 이벤트에 같은 번호면 다시 넣지 않음(재전송)';


--
-- Name: responses_response_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.responses_response_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: responses_response_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.responses_response_id_seq OWNED BY public.responses.response_id;


--
-- Name: rls_role_department; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.rls_role_department (
    role_name text NOT NULL,
    department character varying(50) NOT NULL
);


--
-- Name: scan_runs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.scan_runs (
    scan_run_id integer NOT NULL,
    tool character varying(50) DEFAULT 'KISA-U (U-01~U-72)'::character varying NOT NULL,
    target_asset_id integer,
    target_hostname character varying(100),
    target_platform character varying(60),
    target_distro character varying(80),
    scanned_as_root boolean,
    scanned_at timestamp with time zone DEFAULT now() NOT NULL,
    total_checks integer,
    cnt_good integer,
    cnt_vuln integer,
    cnt_na integer,
    report_path text,
    imported_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: TABLE scan_runs; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.scan_runs IS '설정취약점 스캐너 1회 실행 메타 (KISA kisa_scanner.py 등). 개별 취약 항목은 vulnerabilities(source=SCAN) + asset_vulnerabilities 로 적재.';


--
-- Name: scan_runs_scan_run_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.scan_runs_scan_run_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: scan_runs_scan_run_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.scan_runs_scan_run_id_seq OWNED BY public.scan_runs.scan_run_id;


--
-- Name: schema_migrations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.schema_migrations (
    version text NOT NULL,
    filename text NOT NULL,
    checksum text NOT NULL,
    applied_at timestamp with time zone DEFAULT now() NOT NULL,
    applied_by text DEFAULT SESSION_USER NOT NULL,
    exec_seconds numeric(10,3)
);


--
-- Name: TABLE schema_migrations; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.schema_migrations IS 'migrate.py 마이그레이션 이력. version=Vnnn, checksum=파일 sha256. 적용된 행의 파일을 수정하면 drift 로 차단됨.';


--
-- Name: security_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.security_events (
    event_id integer NOT NULL,
    asset_id integer NOT NULL,
    vuln_id integer,
    event_type character varying(30) NOT NULL,
    severity character varying(10) NOT NULL,
    detected_at timestamp with time zone DEFAULT now() NOT NULL,
    status character varying(15) DEFAULT 'OPEN'::character varying NOT NULL,
    description text,
    embedding public.vector(768),
    source_code text NOT NULL,
    ingested_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT security_events_severity_check CHECK (((severity)::text = ANY (ARRAY[('LOW'::character varying)::text, ('MEDIUM'::character varying)::text, ('HIGH'::character varying)::text, ('CRITICAL'::character varying)::text]))),
    CONSTRAINT security_events_status_check CHECK (((status)::text = ANY (ARRAY[('OPEN'::character varying)::text, ('IN_PROGRESS'::character varying)::text, ('RESOLVED'::character varying)::text])))
);


--
-- Name: COLUMN security_events.description; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.security_events.description IS '이벤트 상세 메모(자유 텍스트). ''[SIM] '' 접두사 = 합성/시뮬레이션 데이터(실사건 아님).';


--
-- Name: COLUMN security_events.embedding; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.security_events.embedding IS 'description 텍스트 임베딩(jhgan/ko-sroberta-multitask, 768차원; V035 에서 all-MiniLM-L6-v2 384차원에서 교체). threat_reports.embedding 과 동일 모델/차원 -> 코사인 거리(<=>)로 직접 비교. scripts/event_threat_linker.py 가 채움. description 이 NULL 이거나 처리 전이면 NULL.';


--
-- Name: COLUMN security_events.source_code; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.security_events.source_code IS 'V061 출처(data_sources). 기본값 없음 — 넣을 때 반드시 적는다. 넣은 뒤 바꿀 수 없음';


--
-- Name: COLUMN security_events.ingested_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.security_events.ingested_at IS 'V061 DB 에 들어온 시각. V061 이전 행은 V061 적용 시각(실제 입력 시각 아님)';


--
-- Name: security_events_event_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.security_events_event_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: security_events_event_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.security_events_event_id_seq OWNED BY public.security_events.event_id;


--
-- Name: staff; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.staff (
    staff_id integer NOT NULL,
    staff_name character varying(50) NOT NULL,
    department character varying(50),
    role character varying(30),
    CONSTRAINT staff_role_check CHECK (((role)::text = ANY (ARRAY[('ANALYST'::character varying)::text, ('ADMIN'::character varying)::text, ('MANAGER'::character varying)::text])))
);


--
-- Name: staff_staff_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.staff_staff_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: staff_staff_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.staff_staff_id_seq OWNED BY public.staff.staff_id;


--
-- Name: threat_reports; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.threat_reports (
    report_id integer NOT NULL,
    title character varying(200) NOT NULL,
    content text NOT NULL,
    report_date date,
    related_event_id integer,
    embedding public.vector(768)
);


--
-- Name: COLUMN threat_reports.embedding; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.threat_reports.embedding IS 'content 텍스트 임베딩(jhgan/ko-sroberta-multitask, 768차원). 이전엔 all-MiniLM-L6-v2(384차원)였으나 V035 에서 한국어 주제 해상도 위해 교체. scripts/generate_embeddings.py 가 채움.';


--
-- Name: threat_reports_report_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.threat_reports_report_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: threat_reports_report_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.threat_reports_report_id_seq OWNED BY public.threat_reports.report_id;


--
-- Name: vuln_case_history; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.vuln_case_history (
    history_id bigint NOT NULL,
    asset_id integer NOT NULL,
    vuln_id integer NOT NULL,
    occurred_at timestamp with time zone DEFAULT now() NOT NULL,
    actor_user_id bigint,
    actor_role text,
    action text NOT NULL,
    from_state text,
    to_state text NOT NULL,
    from_assignee bigint,
    to_assignee bigint,
    reason_code text,
    note text,
    response_id bigint,
    severity text NOT NULL,
    due_date date,
    on_time boolean,
    accepted_until date,
    CONSTRAINT vcase_history_action_check CHECK ((action = ANY (ARRAY['ASSIGN'::text, 'CLAIM'::text, 'START'::text, 'RESPOND'::text, 'REQUEST_REVIEW'::text, 'PROPOSE_CLOSE'::text, 'CLOSE'::text, 'CLOSE_NOW'::text, 'SEND_BACK'::text, 'REOPEN'::text, 'AUTO_UNASSIGN'::text, 'AUTO_REOPEN'::text, 'REDETECTED'::text, 'DEADLINE_SHORTENED'::text, 'LEGACY_EXPIRY_SET'::text]))),
    CONSTRAINT vcase_history_note_len CHECK (((note IS NULL) OR (char_length(note) <= 2000)))
);


--
-- Name: TABLE vuln_case_history; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.vuln_case_history IS 'V055 취약점 처리 이력(추가만). 부서 담당자도 자기 부서 자산 건은 읽음';


--
-- Name: vuln_case_history_history_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.vuln_case_history ALTER COLUMN history_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.vuln_case_history_history_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: vuln_case_responses; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.vuln_case_responses (
    response_id bigint NOT NULL,
    asset_id integer NOT NULL,
    vuln_id integer NOT NULL,
    app_user_id bigint NOT NULL,
    action_taken text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    client_request_id uuid NOT NULL,
    CONSTRAINT vcase_resp_len CHECK (((char_length(btrim(action_taken)) >= 1) AND (char_length(btrim(action_taken)) <= 2000)))
);


--
-- Name: TABLE vuln_case_responses; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.vuln_case_responses IS 'V055 취약점 조치 기록(추가만). 같은 요청 번호는 한 번만';


--
-- Name: vuln_case_responses_response_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.vuln_case_responses ALTER COLUMN response_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.vuln_case_responses_response_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: vulnerabilities_vuln_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.vulnerabilities_vuln_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: vulnerabilities_vuln_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.vulnerabilities_vuln_id_seq OWNED BY public.vulnerabilities.vuln_id;


--
-- Name: vw_asset_risk_score; Type: VIEW; Schema: public; Owner: -
--

CREATE VIEW public.vw_asset_risk_score AS
 WITH open_vuln AS (
         SELECT av.asset_id,
            count(*) AS open_vuln_count,
            max(v.cvss_score) AS max_open_cvss,
            round(avg(v.cvss_score), 2) AS avg_open_cvss
           FROM (public.asset_vulnerabilities av
             JOIN public.vulnerabilities v ON ((v.vuln_id = av.vuln_id)))
          WHERE ((av.status)::text = 'OPEN'::text)
          GROUP BY av.asset_id
        )
 SELECT a.asset_id,
    a.asset_name,
    a.asset_type,
    a.department,
    a.importance_level,
    COALESCE(ov.open_vuln_count, (0)::bigint) AS open_vuln_count,
    (COALESCE(ov.max_open_cvss, (0)::numeric))::numeric(3,1) AS max_open_cvss,
    (COALESCE(ov.avg_open_cvss, (0)::numeric))::numeric(4,2) AS avg_open_cvss,
    round(((a.importance_level)::numeric * COALESCE(ov.max_open_cvss, (0)::numeric)), 1) AS risk_score,
        CASE
            WHEN (((a.importance_level)::numeric * COALESCE(ov.max_open_cvss, (0)::numeric)) >= (40)::numeric) THEN 'CRITICAL'::text
            WHEN (((a.importance_level)::numeric * COALESCE(ov.max_open_cvss, (0)::numeric)) >= (24)::numeric) THEN 'HIGH'::text
            WHEN (((a.importance_level)::numeric * COALESCE(ov.max_open_cvss, (0)::numeric)) >= (10)::numeric) THEN 'MEDIUM'::text
            ELSE 'LOW'::text
        END AS risk_label
   FROM (public.assets a
     LEFT JOIN open_vuln ov ON ((ov.asset_id = a.asset_id)));


--
-- Name: VIEW vw_asset_risk_score; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON VIEW public.vw_asset_risk_score IS '자산 중요도(importance_level) x 미해결 취약점 최대 CVSS 로 계산한 위험도 점수/라벨';


--
-- Name: vw_asset_vuln_summary; Type: VIEW; Schema: public; Owner: -
--

CREATE VIEW public.vw_asset_vuln_summary AS
 SELECT a.asset_id,
    a.asset_name,
    count(*) FILTER (WHERE ((av.status)::text = 'OPEN'::text)) AS open_vuln_count,
    count(*) AS total_vuln_count
   FROM (public.assets a
     JOIN public.asset_vulnerabilities av ON ((av.asset_id = a.asset_id)))
  GROUP BY a.asset_id, a.asset_name;


--
-- Name: vw_assets_dept; Type: VIEW; Schema: public; Owner: -
--

CREATE VIEW public.vw_assets_dept WITH (security_invoker='true') AS
 SELECT assets.asset_id,
    assets.asset_name,
    assets.asset_type,
    assets.department,
    assets.importance_level,
    assets.created_at
   FROM public.assets;


--
-- Name: VIEW vw_assets_dept; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON VIEW public.vw_assets_dept IS '부서 계정용 assets 뷰 (ip_address 제외, security_invoker). 행 필터는 호출자 기준 assets RLS 를 상속.';


--
-- Name: vw_cvss_nvd_mismatch; Type: VIEW; Schema: public; Owner: -
--

CREATE VIEW public.vw_cvss_nvd_mismatch AS
 SELECT v.vuln_id,
    v.cve_id,
    v.cvss_score AS our_cvss,
    v.severity AS our_severity,
    n.nvd_cvss_score AS nvd_cvss,
    n.nvd_severity,
    n.nvd_cvss_version,
    round(abs((v.cvss_score - n.nvd_cvss_score)), 1) AS cvss_abs_diff,
    abs((public.fn_severity_rank((v.severity)::text) - public.fn_severity_rank((n.nvd_severity)::text))) AS severity_gap,
    n.synced_at
   FROM (public.vulnerabilities v
     JOIN public.nvd_cve_details n ON (((n.cve_id)::text = (v.cve_id)::text)))
  WHERE (((n.nvd_status)::text = 'SYNCED'::text) AND (n.nvd_cvss_score IS NOT NULL) AND ((v.source)::text <> 'TRIVY'::text) AND (((v.severity)::text IS DISTINCT FROM (n.nvd_severity)::text) OR (abs((v.cvss_score - n.nvd_cvss_score)) >= 0.5)));


--
-- Name: VIEW vw_cvss_nvd_mismatch; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON VIEW public.vw_cvss_nvd_mismatch IS '우리 DB 평가치(cvss_score/severity)와 NVD 공식값이 어긋나는 취약점 (severity 불일치 또는 CVSS 0.5점 이상 차이)';


--
-- Name: vw_cvss_severity_mismatch; Type: VIEW; Schema: public; Owner: -
--

CREATE VIEW public.vw_cvss_severity_mismatch AS
 SELECT 'vulnerabilities'::text AS source_table,
    v.vuln_id AS record_id,
    COALESCE(v.cve_id, v.finding_ref) AS ref_code,
    v.cvss_score,
    v.severity AS labeled_severity,
    public.fn_cvss_band(v.cvss_score) AS expected_severity,
    abs((public.fn_severity_rank((v.severity)::text) - public.fn_severity_rank(public.fn_cvss_band(v.cvss_score)))) AS severity_gap
   FROM public.vulnerabilities v
  WHERE ((v.cvss_score IS NOT NULL) AND ((v.severity)::text IS DISTINCT FROM public.fn_cvss_band(v.cvss_score)) AND ((v.source)::text <> 'TRIVY'::text))
UNION ALL
 SELECT 'security_events'::text AS source_table,
    e.event_id AS record_id,
    (((a.asset_name)::text || ' / '::text) || (COALESCE(v.cve_id, v.finding_ref))::text) AS ref_code,
    v.cvss_score,
    e.severity AS labeled_severity,
    public.fn_cvss_band(v.cvss_score) AS expected_severity,
    abs((public.fn_severity_rank((e.severity)::text) - public.fn_severity_rank(public.fn_cvss_band(v.cvss_score)))) AS severity_gap
   FROM ((public.security_events e
     JOIN public.vulnerabilities v ON ((v.vuln_id = e.vuln_id)))
     JOIN public.assets a ON ((a.asset_id = e.asset_id)))
  WHERE ((v.cvss_score IS NOT NULL) AND ((e.severity)::text IS DISTINCT FROM public.fn_cvss_band(v.cvss_score)));


--
-- Name: VIEW vw_cvss_severity_mismatch; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON VIEW public.vw_cvss_severity_mismatch IS 'CVSS 점수로 산출한 등급과 severity 라벨이 불일치하는 이상 후보 (하드 제약 아님, 검토용)';


--
-- Name: vw_event_threat_matches; Type: VIEW; Schema: public; Owner: -
--

CREATE VIEW public.vw_event_threat_matches AS
 SELECT m.match_id,
    m.event_id,
    e.description AS event_description,
    e.severity AS event_severity,
    e.detected_at AS event_detected_at,
    m.match_type,
    m.similarity,
    m.matched_report_id,
    tr.title AS matched_report_title,
    tr.report_date AS matched_report_date,
    m.matched_event_id,
    pe.description AS matched_event_description,
    pe.severity AS matched_event_severity,
    pe.detected_at AS matched_event_detected_at,
    m.matched_at
   FROM (((public.event_threat_matches m
     JOIN public.security_events e ON ((e.event_id = m.event_id)))
     LEFT JOIN public.threat_reports tr ON ((tr.report_id = m.matched_report_id)))
     LEFT JOIN public.security_events pe ON ((pe.event_id = m.matched_event_id)));


--
-- Name: VIEW vw_event_threat_matches; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON VIEW public.vw_event_threat_matches IS 'event_threat_matches 를 대상(threat_reports/과거 security_events) 정보와 조인한 조회 편의 뷰. soc_dashboard.py 섹션 i 가 사용.';


--
-- Name: vw_open_high_risk_events; Type: VIEW; Schema: public; Owner: -
--

CREATE VIEW public.vw_open_high_risk_events AS
 SELECT e.event_id,
    a.asset_name,
    e.event_type,
    e.severity,
    e.detected_at
   FROM (public.security_events e
     JOIN public.assets a ON ((a.asset_id = e.asset_id)))
  WHERE (((e.status)::text <> 'RESOLVED'::text) AND ((e.severity)::text = ANY (ARRAY[('HIGH'::character varying)::text, ('CRITICAL'::character varying)::text])));


--
-- Name: vw_priority_vulnerabilities; Type: VIEW; Schema: public; Owner: -
--

CREATE VIEW public.vw_priority_vulnerabilities AS
 SELECT v.vuln_id,
    v.cve_id,
    v.source,
    v.cvss_score,
    v.severity AS cvss_severity,
    n.epss_score,
    n.epss_percentile,
    round((v.cvss_score * n.epss_score), 3) AS priority_score,
        CASE
            WHEN (n.epss_percentile >= 0.99) THEN 'TOP 1%'::text
            WHEN (n.epss_percentile >= 0.95) THEN 'TOP 5%'::text
            WHEN (n.epss_percentile >= 0.90) THEN 'TOP 10%'::text
            WHEN (n.epss_percentile >= 0.75) THEN 'TOP 25%'::text
            ELSE '—'::text
        END AS epss_band,
    ((n.epss_percentile >= 0.90) AND ((v.severity)::text = ANY (ARRAY[('LOW'::character varying)::text, ('MEDIUM'::character varying)::text]))) AS epss_over_cvss,
    ( SELECT count(*) AS count
           FROM public.asset_vulnerabilities av
          WHERE ((av.vuln_id = v.vuln_id) AND ((av.status)::text = 'OPEN'::text))) AS open_on_assets
   FROM (public.vulnerabilities v
     JOIN public.nvd_cve_details n ON (((n.cve_id)::text = (v.cve_id)::text)))
  WHERE ((v.cve_id IS NOT NULL) AND (n.epss_score IS NOT NULL))
  ORDER BY ((n.epss_percentile >= 0.90) AND ((v.severity)::text = ANY (ARRAY[('LOW'::character varying)::text, ('MEDIUM'::character varying)::text]))) DESC, (round((v.cvss_score * n.epss_score), 3)) DESC, v.cvss_score DESC;


--
-- Name: VIEW vw_priority_vulnerabilities; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON VIEW public.vw_priority_vulnerabilities IS 'CVSS×EPSS 우선순위. priority_score = cvss_score × epss_score. epss_over_cvss=TRUE 는 CVSS 낮음+악용 상위10% (EPSS 를 쓰는 핵심 케이스).';


--
-- Name: alert_log alert_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.alert_log ALTER COLUMN alert_id SET DEFAULT nextval('public.alert_log_alert_id_seq'::regclass);


--
-- Name: assets asset_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assets ALTER COLUMN asset_id SET DEFAULT nextval('public.assets_asset_id_seq'::regclass);


--
-- Name: audit_log audit_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_log ALTER COLUMN audit_id SET DEFAULT nextval('public.audit_log_audit_id_seq'::regclass);


--
-- Name: event_threat_matches match_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_threat_matches ALTER COLUMN match_id SET DEFAULT nextval('public.event_threat_matches_match_id_seq'::regclass);


--
-- Name: job_runs run_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.job_runs ALTER COLUMN run_id SET DEFAULT nextval('public.job_runs_run_id_seq'::regclass);


--
-- Name: responses response_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.responses ALTER COLUMN response_id SET DEFAULT nextval('public.responses_response_id_seq'::regclass);


--
-- Name: scan_runs scan_run_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scan_runs ALTER COLUMN scan_run_id SET DEFAULT nextval('public.scan_runs_scan_run_id_seq'::regclass);


--
-- Name: security_events event_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.security_events ALTER COLUMN event_id SET DEFAULT nextval('public.security_events_event_id_seq'::regclass);


--
-- Name: staff staff_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.staff ALTER COLUMN staff_id SET DEFAULT nextval('public.staff_staff_id_seq'::regclass);


--
-- Name: threat_reports report_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_reports ALTER COLUMN report_id SET DEFAULT nextval('public.threat_reports_report_id_seq'::regclass);


--
-- Name: vulnerabilities vuln_id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vulnerabilities ALTER COLUMN vuln_id SET DEFAULT nextval('public.vulnerabilities_vuln_id_seq'::regclass);


--
-- Name: alert_log alert_log_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.alert_log
    ADD CONSTRAINT alert_log_pkey PRIMARY KEY (alert_id);


--
-- Name: app_auth_attempts app_auth_attempts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_auth_attempts
    ADD CONSTRAINT app_auth_attempts_pkey PRIMARY KEY (attempt_id);


--
-- Name: app_auth_secret app_auth_secret_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_auth_secret
    ADD CONSTRAINT app_auth_secret_pkey PRIMARY KEY (only_row);


--
-- Name: app_login_state app_login_state_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_login_state
    ADD CONSTRAINT app_login_state_pkey PRIMARY KEY (user_id);


--
-- Name: app_sessions app_sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_sessions
    ADD CONSTRAINT app_sessions_pkey PRIMARY KEY (session_id);


--
-- Name: app_sessions app_sessions_token_hash_unique; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_sessions
    ADD CONSTRAINT app_sessions_token_hash_unique UNIQUE (token_hash);


--
-- Name: app_user_mfa app_user_mfa_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_user_mfa
    ADD CONSTRAINT app_user_mfa_pkey PRIMARY KEY (user_id);


--
-- Name: app_user_recovery_codes app_user_recovery_codes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_user_recovery_codes
    ADD CONSTRAINT app_user_recovery_codes_pkey PRIMARY KEY (code_id);


--
-- Name: app_user_recovery_codes app_user_recovery_codes_unique; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_user_recovery_codes
    ADD CONSTRAINT app_user_recovery_codes_unique UNIQUE (code_hash);


--
-- Name: app_users app_users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_users
    ADD CONSTRAINT app_users_pkey PRIMARY KEY (user_id);


--
-- Name: app_users app_users_staff_unique; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_users
    ADD CONSTRAINT app_users_staff_unique UNIQUE (staff_id);


--
-- Name: asset_vulnerabilities asset_vulnerabilities_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_vulnerabilities
    ADD CONSTRAINT asset_vulnerabilities_pkey PRIMARY KEY (asset_id, vuln_id);


--
-- Name: assets assets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assets
    ADD CONSTRAINT assets_pkey PRIMARY KEY (asset_id);


--
-- Name: audit_log audit_log_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_log
    ADD CONSTRAINT audit_log_pkey PRIMARY KEY (audit_id);


--
-- Name: auth_events auth_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.auth_events
    ADD CONSTRAINT auth_events_pkey PRIMARY KEY (event_id);


--
-- Name: data_sources data_sources_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.data_sources
    ADD CONSTRAINT data_sources_pkey PRIMARY KEY (source_code);


--
-- Name: deadline_policy deadline_policy_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.deadline_policy
    ADD CONSTRAINT deadline_policy_pk PRIMARY KEY (kind, severity);


--
-- Name: deadline_settings deadline_settings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.deadline_settings
    ADD CONSTRAINT deadline_settings_pkey PRIMARY KEY (name);


--
-- Name: departments departments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.departments
    ADD CONSTRAINT departments_pkey PRIMARY KEY (dept_name);


--
-- Name: event_case_history event_case_history_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_case_history
    ADD CONSTRAINT event_case_history_pkey PRIMARY KEY (history_id);


--
-- Name: event_cases event_cases_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_cases
    ADD CONSTRAINT event_cases_pkey PRIMARY KEY (event_id);


--
-- Name: event_threat_matches event_threat_matches_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_threat_matches
    ADD CONSTRAINT event_threat_matches_pkey PRIMARY KEY (match_id);


--
-- Name: event_types event_types_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_types
    ADD CONSTRAINT event_types_pkey PRIMARY KEY (event_type_name);


--
-- Name: example_vuln_cve_archive example_vuln_cve_archive_finding_ref_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.example_vuln_cve_archive
    ADD CONSTRAINT example_vuln_cve_archive_finding_ref_key UNIQUE (finding_ref);


--
-- Name: example_vuln_cve_archive example_vuln_cve_archive_old_cve_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.example_vuln_cve_archive
    ADD CONSTRAINT example_vuln_cve_archive_old_cve_id_key UNIQUE (old_cve_id);


--
-- Name: example_vuln_cve_archive example_vuln_cve_archive_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.example_vuln_cve_archive
    ADD CONSTRAINT example_vuln_cve_archive_pkey PRIMARY KEY (vuln_id);


--
-- Name: image_findings image_findings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.image_findings
    ADD CONSTRAINT image_findings_pkey PRIMARY KEY (asset_id, vuln_ref, pkg_type, pkg_name, pkg_target);


--
-- Name: image_scan_targets image_scan_targets_asset_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.image_scan_targets
    ADD CONSTRAINT image_scan_targets_asset_id_key UNIQUE (asset_id);


--
-- Name: image_scan_targets image_scan_targets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.image_scan_targets
    ADD CONSTRAINT image_scan_targets_pkey PRIMARY KEY (image_name);


--
-- Name: image_scans image_scans_image_name_scanned_at_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.image_scans
    ADD CONSTRAINT image_scans_image_name_scanned_at_key UNIQUE (image_name, scanned_at);


--
-- Name: image_scans image_scans_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.image_scans
    ADD CONSTRAINT image_scans_pkey PRIMARY KEY (scan_run_id);


--
-- Name: job_runs job_runs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.job_runs
    ADD CONSTRAINT job_runs_pkey PRIMARY KEY (run_id);


--
-- Name: linux_auth_event_lines linux_auth_event_lines_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_event_lines
    ADD CONSTRAINT linux_auth_event_lines_pkey PRIMARY KEY (event_id, line_id);


--
-- Name: linux_auth_events linux_auth_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_events
    ADD CONSTRAINT linux_auth_events_pkey PRIMARY KEY (event_id);


--
-- Name: linux_auth_lines linux_auth_lines_host_seq_id_seq_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_lines
    ADD CONSTRAINT linux_auth_lines_host_seq_id_seq_key UNIQUE (host, seq_id, seq);


--
-- Name: linux_auth_lines linux_auth_lines_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_lines
    ADD CONSTRAINT linux_auth_lines_pkey PRIMARY KEY (line_id);


--
-- Name: linux_auth_streaks linux_auth_streaks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_streaks
    ADD CONSTRAINT linux_auth_streaks_pkey PRIMARY KEY (host, rule, key);


--
-- Name: linux_log_collections linux_log_collections_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_log_collections
    ADD CONSTRAINT linux_log_collections_pkey PRIMARY KEY (collection_id);


--
-- Name: linux_log_gaps linux_log_gaps_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_log_gaps
    ADD CONSTRAINT linux_log_gaps_pkey PRIMARY KEY (gap_id);


--
-- Name: linux_log_seqs linux_log_seqs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_log_seqs
    ADD CONSTRAINT linux_log_seqs_pkey PRIMARY KEY (host, seq_id);


--
-- Name: linux_log_sources linux_log_sources_asset_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_log_sources
    ADD CONSTRAINT linux_log_sources_asset_id_key UNIQUE (asset_id);


--
-- Name: linux_log_sources linux_log_sources_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_log_sources
    ADD CONSTRAINT linux_log_sources_pkey PRIMARY KEY (host);


--
-- Name: linux_log_state linux_log_state_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_log_state
    ADD CONSTRAINT linux_log_state_pkey PRIMARY KEY (host);


--
-- Name: login_alert_state login_alert_state_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.login_alert_state
    ADD CONSTRAINT login_alert_state_pkey PRIMARY KEY (kind);


--
-- Name: nvd_cve_details nvd_cve_details_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.nvd_cve_details
    ADD CONSTRAINT nvd_cve_details_pkey PRIMARY KEY (cve_id);


--
-- Name: nvd_watch_candidates nvd_watch_candidates_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.nvd_watch_candidates
    ADD CONSTRAINT nvd_watch_candidates_pkey PRIMARY KEY (cve_id);


--
-- Name: responses responses_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.responses
    ADD CONSTRAINT responses_pkey PRIMARY KEY (response_id);


--
-- Name: rls_role_department rls_role_department_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.rls_role_department
    ADD CONSTRAINT rls_role_department_pkey PRIMARY KEY (role_name);


--
-- Name: scan_runs scan_runs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scan_runs
    ADD CONSTRAINT scan_runs_pkey PRIMARY KEY (scan_run_id);


--
-- Name: scan_runs scan_runs_tool_target_hostname_scanned_at_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scan_runs
    ADD CONSTRAINT scan_runs_tool_target_hostname_scanned_at_key UNIQUE (tool, target_hostname, scanned_at);


--
-- Name: schema_migrations schema_migrations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.schema_migrations
    ADD CONSTRAINT schema_migrations_pkey PRIMARY KEY (version);


--
-- Name: security_events security_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.security_events
    ADD CONSTRAINT security_events_pkey PRIMARY KEY (event_id);


--
-- Name: staff staff_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.staff
    ADD CONSTRAINT staff_pkey PRIMARY KEY (staff_id);


--
-- Name: threat_reports threat_reports_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_reports
    ADD CONSTRAINT threat_reports_pkey PRIMARY KEY (report_id);


--
-- Name: alert_log uq_alert_log_dedup; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.alert_log
    ADD CONSTRAINT uq_alert_log_dedup UNIQUE (alert_type, ref_key);


--
-- Name: vuln_case_responses vcase_resp_request_uq; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vuln_case_responses
    ADD CONSTRAINT vcase_resp_request_uq UNIQUE (asset_id, vuln_id, client_request_id);


--
-- Name: vuln_case_history vuln_case_history_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vuln_case_history
    ADD CONSTRAINT vuln_case_history_pkey PRIMARY KEY (history_id);


--
-- Name: vuln_case_responses vuln_case_responses_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vuln_case_responses
    ADD CONSTRAINT vuln_case_responses_pkey PRIMARY KEY (response_id);


--
-- Name: vuln_cases vuln_cases_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vuln_cases
    ADD CONSTRAINT vuln_cases_pk PRIMARY KEY (asset_id, vuln_id);


--
-- Name: vulnerabilities vulnerabilities_cve_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vulnerabilities
    ADD CONSTRAINT vulnerabilities_cve_id_key UNIQUE (cve_id);


--
-- Name: vulnerabilities vulnerabilities_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vulnerabilities
    ADD CONSTRAINT vulnerabilities_pkey PRIMARY KEY (vuln_id);


--
-- Name: app_users_login_name_lower_uq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX app_users_login_name_lower_uq ON public.app_users USING btree (lower(login_name));


--
-- Name: idx_alert_log_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_alert_log_created ON public.alert_log USING btree (created_at DESC);


--
-- Name: idx_alert_log_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_alert_log_type ON public.alert_log USING btree (alert_type, created_at DESC);


--
-- Name: idx_app_auth_attempts_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_app_auth_attempts_user ON public.app_auth_attempts USING btree (user_id, begun_at);


--
-- Name: idx_app_sessions_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_app_sessions_expires ON public.app_sessions USING btree (expires_at);


--
-- Name: idx_app_sessions_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_app_sessions_user_id ON public.app_sessions USING btree (user_id);


--
-- Name: idx_app_user_recovery_codes_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_app_user_recovery_codes_user ON public.app_user_recovery_codes USING btree (user_id);


--
-- Name: idx_asset_vulnerabilities_scan_run_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_asset_vulnerabilities_scan_run_id ON public.asset_vulnerabilities USING btree (scan_run_id) WHERE (scan_run_id IS NOT NULL);


--
-- Name: idx_asset_vulnerabilities_vuln_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_asset_vulnerabilities_vuln_id ON public.asset_vulnerabilities USING btree (vuln_id);


--
-- Name: idx_audit_log_table_time; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_audit_log_table_time ON public.audit_log USING btree (table_name, changed_at DESC);


--
-- Name: idx_auth_events_addr_fail; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_auth_events_addr_fail ON public.auth_events USING btree (client_addr, occurred_at) WHERE (event_type = ANY (ARRAY['LOGIN_FAIL'::text, 'MFA_FAIL'::text, 'PASSWORD_CHECK_FAIL'::text]));


--
-- Name: idx_auth_events_time; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_auth_events_time ON public.auth_events USING btree (occurred_at);


--
-- Name: idx_auth_events_user_time; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_auth_events_user_time ON public.auth_events USING btree (user_id, occurred_at DESC);


--
-- Name: idx_case_history_actor; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_case_history_actor ON public.event_case_history USING btree (event_id, actor_user_id);


--
-- Name: idx_case_history_closed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_case_history_closed ON public.event_case_history USING btree (occurred_at) WHERE (on_time IS NOT NULL);


--
-- Name: idx_case_history_event; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_case_history_event ON public.event_case_history USING btree (event_id, history_id);


--
-- Name: idx_etm_event_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_etm_event_id ON public.event_threat_matches USING btree (event_id);


--
-- Name: idx_etm_similarity; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_etm_similarity ON public.event_threat_matches USING btree (similarity DESC);


--
-- Name: idx_event_cases_assignee; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_event_cases_assignee ON public.event_cases USING btree (assignee_user_id) WHERE (assignee_user_id IS NOT NULL);


--
-- Name: idx_event_cases_state; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_event_cases_state ON public.event_cases USING btree (state);


--
-- Name: idx_image_findings_ref; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_image_findings_ref ON public.image_findings USING btree (vuln_ref);


--
-- Name: idx_image_findings_vuln; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_image_findings_vuln ON public.image_findings USING btree (vuln_id) WHERE (vuln_id IS NOT NULL);


--
-- Name: idx_image_scans_asset; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_image_scans_asset ON public.image_scans USING btree (asset_id, scanned_at DESC);


--
-- Name: idx_job_runs_job_finished; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_job_runs_job_finished ON public.job_runs USING btree (job, finished_at DESC);


--
-- Name: idx_linux_collections_received; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_linux_collections_received ON public.linux_log_collections USING btree (received_at);


--
-- Name: idx_linux_event_lines_line; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_linux_event_lines_line ON public.linux_auth_event_lines USING btree (line_id);


--
-- Name: idx_linux_lines_collection; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_linux_lines_collection ON public.linux_auth_lines USING btree (collection_id);


--
-- Name: idx_linux_lines_gid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_linux_lines_gid ON public.linux_auth_lines USING btree (host, actor_gid, line_id) WHERE (kind = ANY (ARRAY['SUDO_FAIL'::text, 'SU_FAIL'::text]));


--
-- Name: idx_linux_lines_received; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_linux_lines_received ON public.linux_auth_lines USING btree (received_at);


--
-- Name: idx_responses_app_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_responses_app_user ON public.responses USING btree (app_user_id) WHERE (app_user_id IS NOT NULL);


--
-- Name: idx_responses_event_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_responses_event_id ON public.responses USING btree (event_id);


--
-- Name: idx_responses_staff_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_responses_staff_id ON public.responses USING btree (staff_id);


--
-- Name: idx_security_events_asset_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_security_events_asset_id ON public.security_events USING btree (asset_id);


--
-- Name: idx_security_events_asset_id_detected_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_security_events_asset_id_detected_at ON public.security_events USING btree (asset_id, detected_at);


--
-- Name: idx_security_events_embedding_hnsw; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_security_events_embedding_hnsw ON public.security_events USING hnsw (embedding public.vector_cosine_ops);


--
-- Name: idx_security_events_open_high_risk; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_security_events_open_high_risk ON public.security_events USING btree (severity, detected_at) WHERE ((status)::text <> 'RESOLVED'::text);


--
-- Name: idx_security_events_vuln_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_security_events_vuln_id ON public.security_events USING btree (vuln_id);


--
-- Name: idx_threat_reports_related_event_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_threat_reports_related_event_id ON public.threat_reports USING btree (related_event_id) WHERE (related_event_id IS NOT NULL);


--
-- Name: idx_vcase_history_closed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_vcase_history_closed ON public.vuln_case_history USING btree (occurred_at) WHERE (on_time IS NOT NULL);


--
-- Name: idx_vcase_history_key; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_vcase_history_key ON public.vuln_case_history USING btree (asset_id, vuln_id, history_id);


--
-- Name: idx_vuln_cases_assignee; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_vuln_cases_assignee ON public.vuln_cases USING btree (assignee_user_id) WHERE (assignee_user_id IS NOT NULL);


--
-- Name: idx_vuln_cases_due; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_vuln_cases_due ON public.vuln_cases USING btree (due_date) WHERE (state <> 'CLOSED'::text);


--
-- Name: idx_vuln_cases_state; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_vuln_cases_state ON public.vuln_cases USING btree (state);


--
-- Name: idx_vuln_cases_vuln; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_vuln_cases_vuln ON public.vuln_cases USING btree (vuln_id);


--
-- Name: idx_vulnerabilities_source; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_vulnerabilities_source ON public.vulnerabilities USING btree (source);


--
-- Name: mv_asset_risk_score_label_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX mv_asset_risk_score_label_idx ON public.mv_asset_risk_score USING btree (risk_label, risk_score DESC);


--
-- Name: mv_asset_risk_score_pk; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX mv_asset_risk_score_pk ON public.mv_asset_risk_score USING btree (asset_id);


--
-- Name: responses_client_request_uq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX responses_client_request_uq ON public.responses USING btree (event_id, client_request_id) WHERE (client_request_id IS NOT NULL);


--
-- Name: threat_reports_embedding_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX threat_reports_embedding_idx ON public.threat_reports USING hnsw (embedding public.vector_cosine_ops);


--
-- Name: uq_etm_dedup; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_etm_dedup ON public.event_threat_matches USING btree (event_id, match_type, COALESCE(matched_report_id, '-1'::integer), COALESCE(matched_event_id, '-1'::integer));


--
-- Name: uq_vulnerabilities_finding_ref; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_vulnerabilities_finding_ref ON public.vulnerabilities USING btree (finding_ref) WHERE (finding_ref IS NOT NULL);


--
-- Name: app_users trg_app_users_touch; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_app_users_touch BEFORE UPDATE ON public.app_users FOR EACH ROW EXECUTE FUNCTION public.fn_app_users_touch();


--
-- Name: assets trg_assets_source_immutable; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_assets_source_immutable BEFORE UPDATE OF source_code ON public.assets FOR EACH ROW WHEN ((old.source_code IS DISTINCT FROM new.source_code)) EXECUTE FUNCTION public.fn_source_immutable();


--
-- Name: assets trg_assets_source_writer; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_assets_source_writer BEFORE INSERT ON public.assets FOR EACH ROW EXECUTE FUNCTION public.fn_source_writer_guard();


--
-- Name: app_users trg_audit_app_users; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_app_users AFTER INSERT OR DELETE OR UPDATE ON public.app_users FOR EACH ROW EXECUTE FUNCTION public.fn_audit_row_change();


--
-- Name: audit_log_archive trg_audit_archive_guard; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_archive_guard BEFORE INSERT OR DELETE OR UPDATE ON public.audit_log_archive FOR EACH ROW EXECUTE FUNCTION public.fn_audit_archive_guard();


--
-- Name: audit_log_archive trg_audit_archive_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_archive_no_truncate BEFORE TRUNCATE ON public.audit_log_archive FOR EACH STATEMENT EXECUTE FUNCTION public.fn_audit_archive_guard();


--
-- Name: deadline_policy trg_audit_deadline_policy; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_deadline_policy AFTER INSERT OR DELETE OR UPDATE ON public.deadline_policy FOR EACH ROW EXECUTE FUNCTION public.fn_audit_row_change();


--
-- Name: deadline_settings trg_audit_deadline_settings; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_deadline_settings AFTER INSERT OR DELETE OR UPDATE ON public.deadline_settings FOR EACH ROW EXECUTE FUNCTION public.fn_audit_row_change();


--
-- Name: event_cases trg_audit_event_cases; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_event_cases AFTER DELETE OR UPDATE ON public.event_cases FOR EACH ROW EXECUTE FUNCTION public.fn_audit_row_change();


--
-- Name: app_users trg_audit_lock_app_users; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_lock_app_users BEFORE INSERT OR DELETE OR UPDATE ON public.app_users FOR EACH STATEMENT EXECUTE FUNCTION public.fn_audit_chain_lock();


--
-- Name: asset_vulnerabilities trg_audit_lock_asset_vulnerabilities; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_lock_asset_vulnerabilities BEFORE INSERT OR DELETE OR UPDATE ON public.asset_vulnerabilities FOR EACH STATEMENT EXECUTE FUNCTION public.fn_audit_chain_lock();


--
-- Name: assets trg_audit_lock_assets; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_lock_assets BEFORE INSERT OR DELETE OR UPDATE ON public.assets FOR EACH STATEMENT EXECUTE FUNCTION public.fn_audit_chain_lock();


--
-- Name: deadline_policy trg_audit_lock_deadline_policy; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_lock_deadline_policy BEFORE INSERT OR DELETE OR UPDATE ON public.deadline_policy FOR EACH STATEMENT EXECUTE FUNCTION public.fn_audit_chain_lock();


--
-- Name: deadline_settings trg_audit_lock_deadline_settings; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_lock_deadline_settings BEFORE INSERT OR DELETE OR UPDATE ON public.deadline_settings FOR EACH STATEMENT EXECUTE FUNCTION public.fn_audit_chain_lock();


--
-- Name: event_cases trg_audit_lock_event_cases; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_lock_event_cases BEFORE DELETE OR UPDATE ON public.event_cases FOR EACH STATEMENT EXECUTE FUNCTION public.fn_audit_chain_lock();


--
-- Name: nvd_cve_details trg_audit_lock_nvd_cve_details; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_lock_nvd_cve_details BEFORE INSERT OR DELETE OR UPDATE ON public.nvd_cve_details FOR EACH STATEMENT EXECUTE FUNCTION public.fn_audit_chain_lock();


--
-- Name: responses trg_audit_lock_responses; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_lock_responses BEFORE INSERT OR DELETE OR UPDATE ON public.responses FOR EACH STATEMENT EXECUTE FUNCTION public.fn_audit_chain_lock();


--
-- Name: security_events trg_audit_lock_security_events; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_lock_security_events BEFORE INSERT OR DELETE OR UPDATE ON public.security_events FOR EACH STATEMENT EXECUTE FUNCTION public.fn_audit_chain_lock();


--
-- Name: vuln_cases trg_audit_lock_vuln_cases; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_lock_vuln_cases BEFORE DELETE OR UPDATE ON public.vuln_cases FOR EACH STATEMENT EXECUTE FUNCTION public.fn_audit_chain_lock();


--
-- Name: vulnerabilities trg_audit_lock_vulnerabilities; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_lock_vulnerabilities BEFORE INSERT OR DELETE OR UPDATE ON public.vulnerabilities FOR EACH STATEMENT EXECUTE FUNCTION public.fn_audit_chain_lock();


--
-- Name: audit_log trg_audit_log_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_log_no_truncate BEFORE TRUNCATE ON public.audit_log FOR EACH STATEMENT EXECUTE FUNCTION public.fn_audit_log_block_mutation();


--
-- Name: audit_log trg_audit_log_no_update; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_log_no_update BEFORE DELETE OR UPDATE ON public.audit_log FOR EACH ROW EXECUTE FUNCTION public.fn_audit_log_block_mutation();


--
-- Name: responses trg_audit_responses; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_responses AFTER INSERT OR DELETE OR UPDATE ON public.responses FOR EACH ROW EXECUTE FUNCTION public.fn_audit_row_change();


--
-- Name: security_events trg_audit_security_events; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_security_events AFTER INSERT OR DELETE OR UPDATE ON public.security_events FOR EACH ROW EXECUTE FUNCTION public.fn_audit_row_change();


--
-- Name: vuln_cases trg_audit_vuln_cases; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_audit_vuln_cases AFTER DELETE OR UPDATE ON public.vuln_cases FOR EACH ROW EXECUTE FUNCTION public.fn_audit_row_change();


--
-- Name: auth_events trg_auth_events_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_auth_events_no_truncate BEFORE TRUNCATE ON public.auth_events FOR EACH STATEMENT EXECUTE FUNCTION public.fn_auth_events_block_mutation();


--
-- Name: auth_events trg_auth_events_no_update; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_auth_events_no_update BEFORE DELETE OR UPDATE ON public.auth_events FOR EACH ROW EXECUTE FUNCTION public.fn_auth_events_block_mutation();


--
-- Name: event_cases trg_case_block_delete; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_case_block_delete BEFORE DELETE ON public.event_cases FOR EACH ROW EXECUTE FUNCTION public.fn_case_block_delete();


--
-- Name: event_cases trg_case_deadline_on_insert; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_case_deadline_on_insert BEFORE INSERT ON public.event_cases FOR EACH ROW EXECUTE FUNCTION public.fn_case_deadline_on_insert();


--
-- Name: event_cases trg_case_deadline_on_reopen; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_case_deadline_on_reopen BEFORE UPDATE OF state ON public.event_cases FOR EACH ROW EXECUTE FUNCTION public.fn_case_deadline_on_reopen();


--
-- Name: security_events trg_case_deadline_on_severity; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_case_deadline_on_severity AFTER UPDATE OF severity ON public.security_events FOR EACH ROW EXECUTE FUNCTION public.fn_case_deadline_on_severity();


--
-- Name: security_events trg_case_guard_event_status; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_case_guard_event_status BEFORE UPDATE OF status ON public.security_events FOR EACH ROW EXECUTE FUNCTION public.fn_case_guard_event_status();


--
-- Name: event_case_history trg_case_history_deadline; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_case_history_deadline BEFORE INSERT ON public.event_case_history FOR EACH ROW EXECUTE FUNCTION public.fn_case_history_deadline();


--
-- Name: event_case_history trg_case_history_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_case_history_no_truncate BEFORE TRUNCATE ON public.event_case_history FOR EACH STATEMENT EXECUTE FUNCTION public.fn_case_history_block_mutation();


--
-- Name: event_case_history trg_case_history_no_update; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_case_history_no_update BEFORE DELETE OR UPDATE ON public.event_case_history FOR EACH ROW EXECUTE FUNCTION public.fn_case_history_block_mutation();


--
-- Name: assets trg_case_on_asset_change; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_case_on_asset_change AFTER UPDATE OF department ON public.assets FOR EACH ROW EXECUTE FUNCTION public.fn_case_on_asset_change();


--
-- Name: security_events trg_case_on_event_asset_change; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_case_on_event_asset_change AFTER UPDATE OF asset_id ON public.security_events FOR EACH ROW EXECUTE FUNCTION public.fn_case_on_event_asset_change();


--
-- Name: security_events trg_case_on_event_insert; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_case_on_event_insert AFTER INSERT ON public.security_events FOR EACH ROW EXECUTE FUNCTION public.fn_case_on_event_insert();


--
-- Name: app_users trg_case_on_user_change; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_case_on_user_change AFTER UPDATE OF is_active, role, department ON public.app_users FOR EACH ROW EXECUTE FUNCTION public.fn_case_on_user_change();


--
-- Name: event_cases trg_case_sync_event_status; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_case_sync_event_status AFTER UPDATE OF state ON public.event_cases FOR EACH ROW EXECUTE FUNCTION public.fn_case_sync_event_status();


--
-- Name: data_sources trg_data_sources_frozen; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_data_sources_frozen BEFORE DELETE OR UPDATE ON public.data_sources FOR EACH ROW EXECUTE FUNCTION public.fn_data_sources_frozen();


--
-- Name: data_sources trg_data_sources_frozen_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_data_sources_frozen_truncate BEFORE TRUNCATE ON public.data_sources FOR EACH STATEMENT EXECUTE FUNCTION public.fn_data_sources_frozen();


--
-- Name: deadline_policy trg_deadline_policy_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_deadline_policy_no_truncate BEFORE TRUNCATE ON public.deadline_policy FOR EACH STATEMENT EXECUTE FUNCTION public.fn_block_mutation_append_only();


--
-- Name: deadline_settings trg_deadline_settings_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_deadline_settings_no_truncate BEFORE TRUNCATE ON public.deadline_settings FOR EACH STATEMENT EXECUTE FUNCTION public.fn_block_mutation_append_only();


--
-- Name: security_events trg_events_source_immutable; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_events_source_immutable BEFORE UPDATE OF source_code ON public.security_events FOR EACH ROW WHEN ((old.source_code IS DISTINCT FROM new.source_code)) EXECUTE FUNCTION public.fn_source_immutable();


--
-- Name: security_events trg_events_source_writer; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_events_source_writer BEFORE INSERT ON public.security_events FOR EACH ROW EXECUTE FUNCTION public.fn_source_writer_guard();


--
-- Name: responses trg_responses_time_check; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_responses_time_check BEFORE INSERT OR UPDATE ON public.responses FOR EACH ROW EXECUTE FUNCTION public.fn_validate_response_timing();


--
-- Name: vuln_cases trg_vcase_block_delete; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_vcase_block_delete BEFORE DELETE ON public.vuln_cases FOR EACH ROW EXECUTE FUNCTION public.fn_vcase_block_delete();


--
-- Name: vuln_cases trg_vcase_cycle; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_vcase_cycle BEFORE INSERT OR UPDATE OF state ON public.vuln_cases FOR EACH ROW EXECUTE FUNCTION public.fn_vcase_cycle();


--
-- Name: asset_vulnerabilities trg_vcase_guard_av; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_vcase_guard_av BEFORE UPDATE ON public.asset_vulnerabilities FOR EACH ROW EXECUTE FUNCTION public.fn_vcase_guard_av();


--
-- Name: vuln_case_history trg_vcase_history_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_vcase_history_no_truncate BEFORE TRUNCATE ON public.vuln_case_history FOR EACH STATEMENT EXECUTE FUNCTION public.fn_block_mutation_append_only();


--
-- Name: vuln_case_history trg_vcase_history_no_update; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_vcase_history_no_update BEFORE DELETE OR UPDATE ON public.vuln_case_history FOR EACH ROW EXECUTE FUNCTION public.fn_block_mutation_append_only();


--
-- Name: assets trg_vcase_on_asset_change; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_vcase_on_asset_change AFTER UPDATE OF department ON public.assets FOR EACH ROW EXECUTE FUNCTION public.fn_vcase_on_asset_change();


--
-- Name: asset_vulnerabilities trg_vcase_on_av_insert; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_vcase_on_av_insert AFTER INSERT ON public.asset_vulnerabilities FOR EACH ROW EXECUTE FUNCTION public.fn_vcase_on_av_insert();


--
-- Name: nvd_cve_details trg_vcase_on_epss_change; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_vcase_on_epss_change AFTER INSERT OR UPDATE OF epss_percentile ON public.nvd_cve_details FOR EACH ROW EXECUTE FUNCTION public.fn_vcase_on_epss_change();


--
-- Name: asset_vulnerabilities trg_vcase_on_observation; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_vcase_on_observation AFTER UPDATE OF scan_run_id ON public.asset_vulnerabilities FOR EACH ROW EXECUTE FUNCTION public.fn_vcase_on_observation();


--
-- Name: app_users trg_vcase_on_user_change; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_vcase_on_user_change AFTER UPDATE OF is_active, role, department ON public.app_users FOR EACH ROW EXECUTE FUNCTION public.fn_vcase_on_user_change();


--
-- Name: vulnerabilities trg_vcase_on_vuln_change; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_vcase_on_vuln_change AFTER UPDATE OF severity, cve_id ON public.vulnerabilities FOR EACH ROW EXECUTE FUNCTION public.fn_vcase_on_vuln_change();


--
-- Name: vuln_case_responses trg_vcase_resp_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_vcase_resp_no_truncate BEFORE TRUNCATE ON public.vuln_case_responses FOR EACH STATEMENT EXECUTE FUNCTION public.fn_block_mutation_append_only();


--
-- Name: vuln_case_responses trg_vcase_resp_no_update; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_vcase_resp_no_update BEFORE DELETE OR UPDATE ON public.vuln_case_responses FOR EACH ROW EXECUTE FUNCTION public.fn_block_mutation_append_only();


--
-- Name: vuln_cases trg_vcase_sync_av; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_vcase_sync_av AFTER UPDATE OF state, close_reason ON public.vuln_cases FOR EACH ROW EXECUTE FUNCTION public.fn_vcase_sync_av();


--
-- Name: app_auth_attempts app_auth_attempts_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_auth_attempts
    ADD CONSTRAINT app_auth_attempts_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.app_users(user_id) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: asset_vulnerabilities asset_vulnerabilities_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_vulnerabilities
    ADD CONSTRAINT asset_vulnerabilities_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(asset_id) ON UPDATE CASCADE ON DELETE CASCADE;


--
-- Name: asset_vulnerabilities asset_vulnerabilities_scan_run_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_vulnerabilities
    ADD CONSTRAINT asset_vulnerabilities_scan_run_id_fkey FOREIGN KEY (scan_run_id) REFERENCES public.scan_runs(scan_run_id) ON UPDATE CASCADE ON DELETE SET NULL;


--
-- Name: asset_vulnerabilities asset_vulnerabilities_vuln_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_vulnerabilities
    ADD CONSTRAINT asset_vulnerabilities_vuln_id_fkey FOREIGN KEY (vuln_id) REFERENCES public.vulnerabilities(vuln_id) ON UPDATE CASCADE ON DELETE CASCADE;


--
-- Name: assets assets_source_code_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assets
    ADD CONSTRAINT assets_source_code_fkey FOREIGN KEY (source_code) REFERENCES public.data_sources(source_code);


--
-- Name: event_threat_matches event_threat_matches_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_threat_matches
    ADD CONSTRAINT event_threat_matches_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.security_events(event_id) ON DELETE CASCADE;


--
-- Name: event_threat_matches event_threat_matches_matched_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_threat_matches
    ADD CONSTRAINT event_threat_matches_matched_event_id_fkey FOREIGN KEY (matched_event_id) REFERENCES public.security_events(event_id) ON DELETE CASCADE;


--
-- Name: event_threat_matches event_threat_matches_matched_report_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_threat_matches
    ADD CONSTRAINT event_threat_matches_matched_report_id_fkey FOREIGN KEY (matched_report_id) REFERENCES public.threat_reports(report_id) ON DELETE CASCADE;


--
-- Name: example_vuln_cve_archive example_vuln_cve_archive_vuln_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.example_vuln_cve_archive
    ADD CONSTRAINT example_vuln_cve_archive_vuln_id_fkey FOREIGN KEY (vuln_id) REFERENCES public.vulnerabilities(vuln_id);


--
-- Name: app_login_state fk_app_login_state_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_login_state
    ADD CONSTRAINT fk_app_login_state_user FOREIGN KEY (user_id) REFERENCES public.app_users(user_id) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: app_sessions fk_app_sessions_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_sessions
    ADD CONSTRAINT fk_app_sessions_user FOREIGN KEY (user_id) REFERENCES public.app_users(user_id) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: app_user_mfa fk_app_user_mfa_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_user_mfa
    ADD CONSTRAINT fk_app_user_mfa_user FOREIGN KEY (user_id) REFERENCES public.app_users(user_id) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: app_user_recovery_codes fk_app_user_recovery_codes_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_user_recovery_codes
    ADD CONSTRAINT fk_app_user_recovery_codes_user FOREIGN KEY (user_id) REFERENCES public.app_users(user_id) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: app_users fk_app_users_department; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_users
    ADD CONSTRAINT fk_app_users_department FOREIGN KEY (department) REFERENCES public.departments(dept_name) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: app_users fk_app_users_staff; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_users
    ADD CONSTRAINT fk_app_users_staff FOREIGN KEY (staff_id) REFERENCES public.staff(staff_id) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: assets fk_assets_department; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assets
    ADD CONSTRAINT fk_assets_department FOREIGN KEY (department) REFERENCES public.departments(dept_name) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: audit_log fk_audit_log_app_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_log
    ADD CONSTRAINT fk_audit_log_app_user FOREIGN KEY (app_user_id) REFERENCES public.app_users(user_id) ON UPDATE RESTRICT ON DELETE RESTRICT;


--
-- Name: audit_log_archive fk_audit_log_archive_app_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_log_archive
    ADD CONSTRAINT fk_audit_log_archive_app_user FOREIGN KEY (app_user_id) REFERENCES public.app_users(user_id) ON UPDATE RESTRICT ON DELETE RESTRICT;


--
-- Name: auth_events fk_auth_events_actor; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.auth_events
    ADD CONSTRAINT fk_auth_events_actor FOREIGN KEY (actor_user_id) REFERENCES public.app_users(user_id) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: auth_events fk_auth_events_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.auth_events
    ADD CONSTRAINT fk_auth_events_user FOREIGN KEY (user_id) REFERENCES public.app_users(user_id) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: event_case_history fk_case_history_actor; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_case_history
    ADD CONSTRAINT fk_case_history_actor FOREIGN KEY (actor_user_id) REFERENCES public.app_users(user_id) ON DELETE RESTRICT;


--
-- Name: event_case_history fk_case_history_event; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_case_history
    ADD CONSTRAINT fk_case_history_event FOREIGN KEY (event_id) REFERENCES public.security_events(event_id) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: event_cases fk_event_cases_assignee; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_cases
    ADD CONSTRAINT fk_event_cases_assignee FOREIGN KEY (assignee_user_id) REFERENCES public.app_users(user_id) ON DELETE RESTRICT;


--
-- Name: event_cases fk_event_cases_closed_by; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_cases
    ADD CONSTRAINT fk_event_cases_closed_by FOREIGN KEY (closed_by) REFERENCES public.app_users(user_id) ON DELETE RESTRICT;


--
-- Name: event_cases fk_event_cases_duplicate_of; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_cases
    ADD CONSTRAINT fk_event_cases_duplicate_of FOREIGN KEY (duplicate_of) REFERENCES public.security_events(event_id) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: event_cases fk_event_cases_event; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_cases
    ADD CONSTRAINT fk_event_cases_event FOREIGN KEY (event_id) REFERENCES public.security_events(event_id) ON UPDATE CASCADE ON DELETE CASCADE;


--
-- Name: event_cases fk_event_cases_proposed_by; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_cases
    ADD CONSTRAINT fk_event_cases_proposed_by FOREIGN KEY (proposed_by) REFERENCES public.app_users(user_id) ON DELETE RESTRICT;


--
-- Name: responses fk_responses_app_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.responses
    ADD CONSTRAINT fk_responses_app_user FOREIGN KEY (app_user_id) REFERENCES public.app_users(user_id) ON UPDATE RESTRICT ON DELETE RESTRICT;


--
-- Name: rls_role_department fk_rls_role_department_department; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.rls_role_department
    ADD CONSTRAINT fk_rls_role_department_department FOREIGN KEY (department) REFERENCES public.departments(dept_name) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: security_events fk_security_events_event_type; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.security_events
    ADD CONSTRAINT fk_security_events_event_type FOREIGN KEY (event_type) REFERENCES public.event_types(event_type_name) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: staff fk_staff_department; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.staff
    ADD CONSTRAINT fk_staff_department FOREIGN KEY (department) REFERENCES public.departments(dept_name) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: vuln_case_history fk_vcase_history_actor; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vuln_case_history
    ADD CONSTRAINT fk_vcase_history_actor FOREIGN KEY (actor_user_id) REFERENCES public.app_users(user_id) ON DELETE RESTRICT;


--
-- Name: vuln_case_history fk_vcase_history_av; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vuln_case_history
    ADD CONSTRAINT fk_vcase_history_av FOREIGN KEY (asset_id, vuln_id) REFERENCES public.asset_vulnerabilities(asset_id, vuln_id) ON UPDATE RESTRICT ON DELETE RESTRICT;


--
-- Name: vuln_case_responses fk_vcase_resp_av; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vuln_case_responses
    ADD CONSTRAINT fk_vcase_resp_av FOREIGN KEY (asset_id, vuln_id) REFERENCES public.asset_vulnerabilities(asset_id, vuln_id) ON UPDATE RESTRICT ON DELETE RESTRICT;


--
-- Name: vuln_case_responses fk_vcase_resp_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vuln_case_responses
    ADD CONSTRAINT fk_vcase_resp_user FOREIGN KEY (app_user_id) REFERENCES public.app_users(user_id) ON DELETE RESTRICT;


--
-- Name: vuln_cases fk_vuln_cases_assignee; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vuln_cases
    ADD CONSTRAINT fk_vuln_cases_assignee FOREIGN KEY (assignee_user_id) REFERENCES public.app_users(user_id) ON DELETE RESTRICT;


--
-- Name: vuln_cases fk_vuln_cases_av; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vuln_cases
    ADD CONSTRAINT fk_vuln_cases_av FOREIGN KEY (asset_id, vuln_id) REFERENCES public.asset_vulnerabilities(asset_id, vuln_id) ON UPDATE CASCADE ON DELETE CASCADE;


--
-- Name: vuln_cases fk_vuln_cases_closed_by; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vuln_cases
    ADD CONSTRAINT fk_vuln_cases_closed_by FOREIGN KEY (closed_by) REFERENCES public.app_users(user_id) ON DELETE RESTRICT;


--
-- Name: vuln_cases fk_vuln_cases_proposed_by; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vuln_cases
    ADD CONSTRAINT fk_vuln_cases_proposed_by FOREIGN KEY (proposed_by) REFERENCES public.app_users(user_id) ON DELETE RESTRICT;


--
-- Name: image_findings image_findings_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.image_findings
    ADD CONSTRAINT image_findings_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(asset_id);


--
-- Name: image_findings image_findings_first_scan_run_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.image_findings
    ADD CONSTRAINT image_findings_first_scan_run_id_fkey FOREIGN KEY (first_scan_run_id) REFERENCES public.image_scans(scan_run_id);


--
-- Name: image_findings image_findings_last_scan_run_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.image_findings
    ADD CONSTRAINT image_findings_last_scan_run_id_fkey FOREIGN KEY (last_scan_run_id) REFERENCES public.image_scans(scan_run_id);


--
-- Name: image_findings image_findings_vuln_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.image_findings
    ADD CONSTRAINT image_findings_vuln_id_fkey FOREIGN KEY (vuln_id) REFERENCES public.vulnerabilities(vuln_id);


--
-- Name: image_scan_targets image_scan_targets_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.image_scan_targets
    ADD CONSTRAINT image_scan_targets_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(asset_id);


--
-- Name: image_scan_targets image_scan_targets_department_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.image_scan_targets
    ADD CONSTRAINT image_scan_targets_department_fkey FOREIGN KEY (department) REFERENCES public.departments(dept_name) ON UPDATE CASCADE;


--
-- Name: image_scans image_scans_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.image_scans
    ADD CONSTRAINT image_scans_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(asset_id);


--
-- Name: image_scans image_scans_image_name_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.image_scans
    ADD CONSTRAINT image_scans_image_name_fkey FOREIGN KEY (image_name) REFERENCES public.image_scan_targets(image_name);


--
-- Name: image_scans image_scans_scan_run_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.image_scans
    ADD CONSTRAINT image_scans_scan_run_id_fkey FOREIGN KEY (scan_run_id) REFERENCES public.scan_runs(scan_run_id);


--
-- Name: linux_auth_event_lines linux_auth_event_lines_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_event_lines
    ADD CONSTRAINT linux_auth_event_lines_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.linux_auth_events(event_id) ON DELETE CASCADE;


--
-- Name: linux_auth_event_lines linux_auth_event_lines_line_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_event_lines
    ADD CONSTRAINT linux_auth_event_lines_line_id_fkey FOREIGN KEY (line_id) REFERENCES public.linux_auth_lines(line_id) ON DELETE CASCADE;


--
-- Name: linux_auth_events linux_auth_events_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_events
    ADD CONSTRAINT linux_auth_events_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.security_events(event_id) ON DELETE CASCADE;


--
-- Name: linux_auth_events linux_auth_events_host_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_events
    ADD CONSTRAINT linux_auth_events_host_fkey FOREIGN KEY (host) REFERENCES public.linux_log_sources(host);


--
-- Name: linux_auth_events linux_auth_events_parent_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_events
    ADD CONSTRAINT linux_auth_events_parent_event_id_fkey FOREIGN KEY (parent_event_id) REFERENCES public.security_events(event_id) ON DELETE SET NULL;


--
-- Name: linux_auth_lines linux_auth_lines_collection_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_lines
    ADD CONSTRAINT linux_auth_lines_collection_id_fkey FOREIGN KEY (collection_id) REFERENCES public.linux_log_collections(collection_id);


--
-- Name: linux_auth_lines linux_auth_lines_host_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_lines
    ADD CONSTRAINT linux_auth_lines_host_fkey FOREIGN KEY (host) REFERENCES public.linux_log_sources(host);


--
-- Name: linux_auth_streaks linux_auth_streaks_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_streaks
    ADD CONSTRAINT linux_auth_streaks_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.security_events(event_id) ON DELETE SET NULL;


--
-- Name: linux_auth_streaks linux_auth_streaks_host_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_streaks
    ADD CONSTRAINT linux_auth_streaks_host_fkey FOREIGN KEY (host) REFERENCES public.linux_log_sources(host);


--
-- Name: linux_auth_streaks linux_auth_streaks_success_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_auth_streaks
    ADD CONSTRAINT linux_auth_streaks_success_event_id_fkey FOREIGN KEY (success_event_id) REFERENCES public.security_events(event_id) ON DELETE SET NULL;


--
-- Name: linux_log_collections linux_log_collections_host_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_log_collections
    ADD CONSTRAINT linux_log_collections_host_fkey FOREIGN KEY (host) REFERENCES public.linux_log_sources(host);


--
-- Name: linux_log_gaps linux_log_gaps_host_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_log_gaps
    ADD CONSTRAINT linux_log_gaps_host_fkey FOREIGN KEY (host) REFERENCES public.linux_log_sources(host);


--
-- Name: linux_log_seqs linux_log_seqs_host_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_log_seqs
    ADD CONSTRAINT linux_log_seqs_host_fkey FOREIGN KEY (host) REFERENCES public.linux_log_sources(host);


--
-- Name: linux_log_sources linux_log_sources_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_log_sources
    ADD CONSTRAINT linux_log_sources_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(asset_id);


--
-- Name: linux_log_sources linux_log_sources_department_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_log_sources
    ADD CONSTRAINT linux_log_sources_department_fkey FOREIGN KEY (department) REFERENCES public.departments(dept_name) ON UPDATE CASCADE;


--
-- Name: linux_log_state linux_log_state_host_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_log_state
    ADD CONSTRAINT linux_log_state_host_fkey FOREIGN KEY (host) REFERENCES public.linux_log_sources(host);


--
-- Name: linux_log_state linux_log_state_last_collection_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.linux_log_state
    ADD CONSTRAINT linux_log_state_last_collection_id_fkey FOREIGN KEY (last_collection_id) REFERENCES public.linux_log_collections(collection_id) ON DELETE SET NULL;


--
-- Name: nvd_cve_details nvd_cve_details_cve_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.nvd_cve_details
    ADD CONSTRAINT nvd_cve_details_cve_id_fkey FOREIGN KEY (cve_id) REFERENCES public.vulnerabilities(cve_id) ON UPDATE CASCADE ON DELETE CASCADE;


--
-- Name: responses responses_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.responses
    ADD CONSTRAINT responses_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.security_events(event_id) ON UPDATE CASCADE ON DELETE CASCADE;


--
-- Name: responses responses_staff_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.responses
    ADD CONSTRAINT responses_staff_id_fkey FOREIGN KEY (staff_id) REFERENCES public.staff(staff_id) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: scan_runs scan_runs_target_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scan_runs
    ADD CONSTRAINT scan_runs_target_asset_id_fkey FOREIGN KEY (target_asset_id) REFERENCES public.assets(asset_id) ON UPDATE CASCADE ON DELETE SET NULL;


--
-- Name: security_events security_events_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.security_events
    ADD CONSTRAINT security_events_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(asset_id) ON UPDATE CASCADE ON DELETE RESTRICT;


--
-- Name: security_events security_events_source_code_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.security_events
    ADD CONSTRAINT security_events_source_code_fkey FOREIGN KEY (source_code) REFERENCES public.data_sources(source_code);


--
-- Name: security_events security_events_vuln_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.security_events
    ADD CONSTRAINT security_events_vuln_id_fkey FOREIGN KEY (vuln_id) REFERENCES public.vulnerabilities(vuln_id) ON UPDATE CASCADE ON DELETE SET NULL;


--
-- Name: threat_reports threat_reports_related_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_reports
    ADD CONSTRAINT threat_reports_related_event_id_fkey FOREIGN KEY (related_event_id) REFERENCES public.security_events(event_id) ON UPDATE CASCADE ON DELETE SET NULL;


--
-- Name: app_users; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.app_users ENABLE ROW LEVEL SECURITY;

--
-- Name: asset_vulnerabilities; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.asset_vulnerabilities ENABLE ROW LEVEL SECURITY;

--
-- Name: assets; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.assets ENABLE ROW LEVEL SECURITY;

--
-- Name: event_case_history; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.event_case_history ENABLE ROW LEVEL SECURITY;

--
-- Name: event_cases; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.event_cases ENABLE ROW LEVEL SECURITY;

--
-- Name: image_findings; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.image_findings ENABLE ROW LEVEL SECURITY;

--
-- Name: image_scan_targets; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.image_scan_targets ENABLE ROW LEVEL SECURITY;

--
-- Name: image_scans; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.image_scans ENABLE ROW LEVEL SECURITY;

--
-- Name: linux_auth_event_lines; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.linux_auth_event_lines ENABLE ROW LEVEL SECURITY;

--
-- Name: linux_auth_events; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.linux_auth_events ENABLE ROW LEVEL SECURITY;

--
-- Name: linux_auth_lines; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.linux_auth_lines ENABLE ROW LEVEL SECURITY;

--
-- Name: linux_auth_streaks; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.linux_auth_streaks ENABLE ROW LEVEL SECURITY;

--
-- Name: linux_log_collections; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.linux_log_collections ENABLE ROW LEVEL SECURITY;

--
-- Name: linux_log_gaps; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.linux_log_gaps ENABLE ROW LEVEL SECURITY;

--
-- Name: linux_log_seqs; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.linux_log_seqs ENABLE ROW LEVEL SECURITY;

--
-- Name: linux_log_sources; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.linux_log_sources ENABLE ROW LEVEL SECURITY;

--
-- Name: linux_log_state; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.linux_log_state ENABLE ROW LEVEL SECURITY;

--
-- Name: app_users p_app_users_svc_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_app_users_svc_api ON public.app_users FOR SELECT TO svc_api USING (((( SELECT public.fn_app_role() AS fn_app_role) = ANY (ARRAY['ADMIN'::text, 'ANALYST'::text, 'MANAGER'::text])) OR (user_id = ( SELECT public.fn_app_user_id() AS fn_app_user_id))));


--
-- Name: asset_vulnerabilities p_asset_vulns_rbac_admin; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_asset_vulns_rbac_admin ON public.asset_vulnerabilities TO security_admin USING (true) WITH CHECK (true);


--
-- Name: asset_vulnerabilities p_asset_vulns_rbac_read; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_asset_vulns_rbac_read ON public.asset_vulnerabilities FOR SELECT TO security_analyst, security_manager USING (true);


--
-- Name: asset_vulnerabilities p_asset_vulns_svc_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_asset_vulns_svc_api ON public.asset_vulnerabilities FOR SELECT TO svc_api USING ((asset_id IN ( SELECT public.fn_app_visible_asset_ids() AS fn_app_visible_asset_ids)));


--
-- Name: asset_vulnerabilities p_asset_vulns_svc_kisa_insert; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_asset_vulns_svc_kisa_insert ON public.asset_vulnerabilities FOR INSERT TO svc_kisa_import WITH CHECK (true);


--
-- Name: asset_vulnerabilities p_asset_vulns_svc_kisa_select; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_asset_vulns_svc_kisa_select ON public.asset_vulnerabilities FOR SELECT TO svc_kisa_import USING (true);


--
-- Name: asset_vulnerabilities p_asset_vulns_svc_kisa_update; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_asset_vulns_svc_kisa_update ON public.asset_vulnerabilities FOR UPDATE TO svc_kisa_import USING (true) WITH CHECK (true);


--
-- Name: assets p_assets_dept_scope; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_assets_dept_scope ON public.assets FOR SELECT TO dept_infra, dept_dev, dept_sales USING (((department)::text = ( SELECT public.fn_current_dept() AS fn_current_dept)));


--
-- Name: assets p_assets_rbac_all; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_assets_rbac_all ON public.assets TO security_analyst, security_admin, security_manager USING (true) WITH CHECK (true);


--
-- Name: assets p_assets_svc_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_assets_svc_api ON public.assets FOR SELECT TO svc_api USING ((asset_id IN ( SELECT public.fn_app_visible_asset_ids() AS fn_app_visible_asset_ids)));


--
-- Name: assets p_assets_svc_ingest; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_assets_svc_ingest ON public.assets FOR SELECT TO svc_event_ingest USING (true);


--
-- Name: assets p_assets_svc_kisa_insert; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_assets_svc_kisa_insert ON public.assets FOR INSERT TO svc_kisa_import WITH CHECK (true);


--
-- Name: assets p_assets_svc_readers; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_assets_svc_readers ON public.assets FOR SELECT TO svc_kisa_import, svc_alertpoll USING (true);


--
-- Name: event_case_history p_case_history_rbac; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_case_history_rbac ON public.event_case_history FOR SELECT TO security_analyst, security_admin, security_manager USING (true);


--
-- Name: event_case_history p_case_history_svc_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_case_history_svc_api ON public.event_case_history FOR SELECT TO svc_api USING ((event_id IN ( SELECT e.event_id
   FROM public.security_events e)));


--
-- Name: event_cases p_event_cases_rbac; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_event_cases_rbac ON public.event_cases FOR SELECT TO security_analyst, security_admin, security_manager USING (true);


--
-- Name: event_cases p_event_cases_svc_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_event_cases_svc_api ON public.event_cases FOR SELECT TO svc_api USING ((event_id IN ( SELECT e.event_id
   FROM public.security_events e)));


--
-- Name: security_events p_events_dept_scope; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_events_dept_scope ON public.security_events FOR SELECT TO dept_infra, dept_dev, dept_sales USING ((public.fn_asset_department(asset_id) = public.fn_current_dept()));


--
-- Name: security_events p_events_rbac_all; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_events_rbac_all ON public.security_events TO security_analyst, security_admin, security_manager USING (true) WITH CHECK (true);


--
-- Name: security_events p_events_svc_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_events_svc_api ON public.security_events FOR SELECT TO svc_api USING ((asset_id IN ( SELECT public.fn_app_visible_asset_ids() AS fn_app_visible_asset_ids)));


--
-- Name: security_events p_events_svc_dashboard; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_events_svc_dashboard ON public.security_events FOR SELECT TO svc_dashboard USING (true);


--
-- Name: security_events p_events_svc_ingest; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_events_svc_ingest ON public.security_events FOR INSERT TO svc_event_ingest WITH CHECK (((source_code = 'synthetic_generator'::text) AND (description ~~ '[SIM]%'::text)));


--
-- Name: security_events p_events_svc_readers; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_events_svc_readers ON public.security_events FOR SELECT TO svc_healthcheck, svc_alertpoll USING (true);


--
-- Name: security_events p_events_svc_threatlink; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_events_svc_threatlink ON public.security_events TO svc_threatlink USING (true) WITH CHECK (true);


--
-- Name: image_findings p_image_findings_rbac; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_image_findings_rbac ON public.image_findings FOR SELECT TO security_analyst, security_admin, security_manager USING (true);


--
-- Name: image_findings p_image_findings_svc_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_image_findings_svc_api ON public.image_findings FOR SELECT TO svc_api USING ((asset_id IN ( SELECT public.fn_app_visible_asset_ids() AS fn_app_visible_asset_ids)));


--
-- Name: image_scans p_image_scans_healthcheck; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_image_scans_healthcheck ON public.image_scans FOR SELECT TO svc_healthcheck USING (true);


--
-- Name: image_scans p_image_scans_rbac; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_image_scans_rbac ON public.image_scans FOR SELECT TO security_analyst, security_admin, security_manager USING (true);


--
-- Name: image_scans p_image_scans_svc_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_image_scans_svc_api ON public.image_scans FOR SELECT TO svc_api USING ((asset_id IN ( SELECT public.fn_app_visible_asset_ids() AS fn_app_visible_asset_ids)));


--
-- Name: image_scan_targets p_image_targets_healthcheck; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_image_targets_healthcheck ON public.image_scan_targets FOR SELECT TO svc_healthcheck USING (true);


--
-- Name: image_scan_targets p_image_targets_rbac; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_image_targets_rbac ON public.image_scan_targets FOR SELECT TO security_analyst, security_admin, security_manager USING (true);


--
-- Name: linux_auth_event_lines p_linux_auth_event_lines_rbac; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_auth_event_lines_rbac ON public.linux_auth_event_lines FOR SELECT TO security_analyst, security_admin, security_manager USING (true);


--
-- Name: linux_auth_events p_linux_auth_events_rbac; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_auth_events_rbac ON public.linux_auth_events FOR SELECT TO security_analyst, security_admin, security_manager USING (true);


--
-- Name: linux_auth_lines p_linux_auth_lines_rbac; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_auth_lines_rbac ON public.linux_auth_lines FOR SELECT TO security_analyst, security_admin, security_manager USING (true);


--
-- Name: linux_log_collections p_linux_collections_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_collections_api ON public.linux_log_collections FOR SELECT TO svc_api USING ((host IN ( SELECT s.host
   FROM public.linux_log_sources s)));


--
-- Name: linux_auth_event_lines p_linux_event_lines_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_event_lines_api ON public.linux_auth_event_lines FOR SELECT TO svc_api USING ((event_id IN ( SELECT e.event_id
   FROM public.linux_auth_events e)));


--
-- Name: linux_auth_events p_linux_events_alert; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_events_alert ON public.linux_auth_events FOR SELECT TO svc_alertpoll USING (true);


--
-- Name: linux_auth_events p_linux_events_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_events_api ON public.linux_auth_events FOR SELECT TO svc_api USING ((host IN ( SELECT s.host
   FROM public.linux_log_sources s)));


--
-- Name: linux_log_gaps p_linux_gaps_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_gaps_api ON public.linux_log_gaps FOR SELECT TO svc_api USING ((host IN ( SELECT s.host
   FROM public.linux_log_sources s)));


--
-- Name: linux_auth_lines p_linux_lines_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_lines_api ON public.linux_auth_lines FOR SELECT TO svc_api USING ((host IN ( SELECT s.host
   FROM public.linux_log_sources s)));


--
-- Name: linux_log_collections p_linux_log_collections_rbac; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_log_collections_rbac ON public.linux_log_collections FOR SELECT TO security_analyst, security_admin, security_manager USING (true);


--
-- Name: linux_log_gaps p_linux_log_gaps_rbac; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_log_gaps_rbac ON public.linux_log_gaps FOR SELECT TO security_analyst, security_admin, security_manager USING (true);


--
-- Name: linux_log_sources p_linux_log_sources_rbac; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_log_sources_rbac ON public.linux_log_sources FOR SELECT TO security_analyst, security_admin, security_manager USING (true);


--
-- Name: linux_log_sources p_linux_sources_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_sources_api ON public.linux_log_sources FOR SELECT TO svc_api USING ((asset_id IN ( SELECT public.fn_app_visible_asset_ids() AS fn_app_visible_asset_ids)));


--
-- Name: linux_log_state p_linux_state_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_state_api ON public.linux_log_state FOR SELECT TO svc_api USING ((host IN ( SELECT s.host
   FROM public.linux_log_sources s)));


--
-- Name: linux_log_state p_linux_state_health; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_linux_state_health ON public.linux_log_state FOR SELECT TO svc_healthcheck USING (true);


--
-- Name: responses p_responses_dept_scope; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_responses_dept_scope ON public.responses FOR SELECT TO dept_infra, dept_dev, dept_sales USING ((public.fn_event_department(event_id) = public.fn_current_dept()));


--
-- Name: responses p_responses_rbac_all; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_responses_rbac_all ON public.responses TO security_analyst, security_admin, security_manager USING (true) WITH CHECK (true);


--
-- Name: responses p_responses_svc_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_responses_svc_api ON public.responses FOR SELECT TO svc_api USING ((event_id IN ( SELECT e.event_id
   FROM public.security_events e
  WHERE (e.asset_id IN ( SELECT public.fn_app_visible_asset_ids() AS fn_app_visible_asset_ids)))));


--
-- Name: responses p_responses_svc_dashboard; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_responses_svc_dashboard ON public.responses FOR SELECT TO svc_dashboard USING (true);


--
-- Name: responses p_responses_svc_ingest; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_responses_svc_ingest ON public.responses FOR INSERT TO svc_event_ingest WITH CHECK ((action_taken ~~ '[SIM]%'::text));


--
-- Name: vuln_case_history p_vcase_history_rbac; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_vcase_history_rbac ON public.vuln_case_history FOR SELECT TO security_analyst, security_admin, security_manager USING (true);


--
-- Name: vuln_case_history p_vcase_history_svc_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_vcase_history_svc_api ON public.vuln_case_history FOR SELECT TO svc_api USING ((asset_id IN ( SELECT public.fn_app_visible_asset_ids() AS fn_app_visible_asset_ids)));


--
-- Name: vuln_case_responses p_vcase_resp_rbac; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_vcase_resp_rbac ON public.vuln_case_responses FOR SELECT TO security_analyst, security_admin, security_manager USING (true);


--
-- Name: vuln_case_responses p_vcase_resp_svc_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_vcase_resp_svc_api ON public.vuln_case_responses FOR SELECT TO svc_api USING ((asset_id IN ( SELECT public.fn_app_visible_asset_ids() AS fn_app_visible_asset_ids)));


--
-- Name: vuln_cases p_vuln_cases_rbac; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_vuln_cases_rbac ON public.vuln_cases FOR SELECT TO security_analyst, security_admin, security_manager USING (true);


--
-- Name: vuln_cases p_vuln_cases_svc_api; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY p_vuln_cases_svc_api ON public.vuln_cases FOR SELECT TO svc_api USING ((asset_id IN ( SELECT public.fn_app_visible_asset_ids() AS fn_app_visible_asset_ids)));


--
-- Name: responses; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.responses ENABLE ROW LEVEL SECURITY;

--
-- Name: security_events; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.security_events ENABLE ROW LEVEL SECURITY;

--
-- Name: vuln_case_history; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.vuln_case_history ENABLE ROW LEVEL SECURITY;

--
-- Name: vuln_case_responses; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.vuln_case_responses ENABLE ROW LEVEL SECURITY;

--
-- Name: vuln_cases; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE public.vuln_cases ENABLE ROW LEVEL SECURITY;

--
-- Name: SCHEMA public; Type: ACL; Schema: -; Owner: -
--

GRANT USAGE ON SCHEMA public TO dept_infra;
GRANT USAGE ON SCHEMA public TO dept_dev;
GRANT USAGE ON SCHEMA public TO dept_sales;
GRANT USAGE ON SCHEMA public TO security_analyst;
GRANT USAGE ON SCHEMA public TO security_admin;
GRANT USAGE ON SCHEMA public TO security_manager;
GRANT USAGE ON SCHEMA public TO svc_event_ingest;


--
-- Name: FUNCTION halfvec_in(cstring, oid, integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_in(cstring, oid, integer) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_out(public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_out(public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_recv(internal, oid, integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_recv(internal, oid, integer) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_send(public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_send(public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_typmod_in(cstring[]); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_typmod_in(cstring[]) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_in(cstring, oid, integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_in(cstring, oid, integer) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_out(public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_out(public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_recv(internal, oid, integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_recv(internal, oid, integer) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_send(public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_send(public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_typmod_in(cstring[]); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_typmod_in(cstring[]) FROM PUBLIC;


--
-- Name: FUNCTION vector_in(cstring, oid, integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_in(cstring, oid, integer) FROM PUBLIC;


--
-- Name: FUNCTION vector_out(public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_out(public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_recv(internal, oid, integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_recv(internal, oid, integer) FROM PUBLIC;


--
-- Name: FUNCTION vector_send(public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_send(public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_typmod_in(cstring[]); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_typmod_in(cstring[]) FROM PUBLIC;


--
-- Name: FUNCTION array_to_halfvec(real[], integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.array_to_halfvec(real[], integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION array_to_sparsevec(real[], integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.array_to_sparsevec(real[], integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION array_to_vector(real[], integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.array_to_vector(real[], integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION array_to_halfvec(double precision[], integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.array_to_halfvec(double precision[], integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION array_to_sparsevec(double precision[], integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.array_to_sparsevec(double precision[], integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION array_to_vector(double precision[], integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.array_to_vector(double precision[], integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION array_to_halfvec(integer[], integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.array_to_halfvec(integer[], integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION array_to_sparsevec(integer[], integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.array_to_sparsevec(integer[], integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION array_to_vector(integer[], integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.array_to_vector(integer[], integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION array_to_halfvec(numeric[], integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.array_to_halfvec(numeric[], integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION array_to_sparsevec(numeric[], integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.array_to_sparsevec(numeric[], integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION array_to_vector(numeric[], integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.array_to_vector(numeric[], integer, boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION public.array_to_vector(numeric[], integer, boolean) TO svc_threatlink;


--
-- Name: FUNCTION halfvec_to_float4(public.halfvec, integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_to_float4(public.halfvec, integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION halfvec(public.halfvec, integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec(public.halfvec, integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_to_sparsevec(public.halfvec, integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_to_sparsevec(public.halfvec, integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_to_vector(public.halfvec, integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_to_vector(public.halfvec, integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_to_halfvec(public.sparsevec, integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_to_halfvec(public.sparsevec, integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec(public.sparsevec, integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec(public.sparsevec, integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_to_vector(public.sparsevec, integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_to_vector(public.sparsevec, integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION vector_to_float4(public.vector, integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_to_float4(public.vector, integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION vector_to_halfvec(public.vector, integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_to_halfvec(public.vector, integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION vector_to_sparsevec(public.vector, integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_to_sparsevec(public.vector, integer, boolean) FROM PUBLIC;


--
-- Name: FUNCTION vector(public.vector, integer, boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector(public.vector, integer, boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION public.vector(public.vector, integer, boolean) TO svc_threatlink;


--
-- Name: FUNCTION pg_backup_start(label text, fast boolean); Type: ACL; Schema: pg_catalog; Owner: -
--

GRANT ALL ON FUNCTION pg_catalog.pg_backup_start(label text, fast boolean) TO svc_pgbackrest;


--
-- Name: FUNCTION pg_backup_stop(wait_for_archive boolean, OUT lsn pg_lsn, OUT labelfile text, OUT spcmapfile text); Type: ACL; Schema: pg_catalog; Owner: -
--

GRANT ALL ON FUNCTION pg_catalog.pg_backup_stop(wait_for_archive boolean, OUT lsn pg_lsn, OUT labelfile text, OUT spcmapfile text) TO svc_pgbackrest;


--
-- Name: FUNCTION pg_create_restore_point(text); Type: ACL; Schema: pg_catalog; Owner: -
--

GRANT ALL ON FUNCTION pg_catalog.pg_create_restore_point(text) TO svc_pgbackrest;


--
-- Name: FUNCTION pg_switch_wal(); Type: ACL; Schema: pg_catalog; Owner: -
--

GRANT ALL ON FUNCTION pg_catalog.pg_switch_wal() TO svc_pgbackrest;


--
-- Name: FUNCTION binary_quantize(public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.binary_quantize(public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION binary_quantize(public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.binary_quantize(public.vector) FROM PUBLIC;


--
-- Name: FUNCTION cosine_distance(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.cosine_distance(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION cosine_distance(public.sparsevec, public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.cosine_distance(public.sparsevec, public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION cosine_distance(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.cosine_distance(public.vector, public.vector) FROM PUBLIC;
GRANT ALL ON FUNCTION public.cosine_distance(public.vector, public.vector) TO svc_threatlink;


--
-- Name: FUNCTION fn_admin_consume_reauth(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_admin_consume_reauth() FROM PUBLIC;


--
-- Name: FUNCTION fn_admin_create_user(p_login text, p_display text, p_password_hash text, p_role text, p_department text, p_staff_id integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_admin_create_user(p_login text, p_display text, p_password_hash text, p_role text, p_department text, p_staff_id integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_admin_create_user(p_login text, p_display text, p_password_hash text, p_role text, p_department text, p_staff_id integer) TO svc_api;


--
-- Name: FUNCTION fn_admin_is_last_admin(p_user_id bigint); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_admin_is_last_admin(p_user_id bigint) FROM PUBLIC;


--
-- Name: FUNCTION fn_admin_require(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_admin_require() FROM PUBLIC;


--
-- Name: FUNCTION fn_admin_reset_mfa(p_user_id bigint); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_admin_reset_mfa(p_user_id bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_admin_reset_mfa(p_user_id bigint) TO svc_api;


--
-- Name: FUNCTION fn_admin_reset_password(p_user_id bigint, p_password_hash text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_admin_reset_password(p_user_id bigint, p_password_hash text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_admin_reset_password(p_user_id bigint, p_password_hash text) TO svc_api;


--
-- Name: FUNCTION fn_admin_revoke_sessions(p_user_id bigint); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_admin_revoke_sessions(p_user_id bigint) FROM PUBLIC;


--
-- Name: FUNCTION fn_admin_self_action(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_admin_self_action() FROM PUBLIC;


--
-- Name: FUNCTION fn_admin_set_active(p_user_id bigint, p_active boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_admin_set_active(p_user_id bigint, p_active boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_admin_set_active(p_user_id bigint, p_active boolean) TO svc_api;


--
-- Name: FUNCTION fn_admin_staff_choices(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_admin_staff_choices() FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_admin_staff_choices() TO svc_api;


--
-- Name: FUNCTION fn_admin_target_flags(p_user_id bigint); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_admin_target_flags(p_user_id bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_admin_target_flags(p_user_id bigint) TO svc_api;


--
-- Name: FUNCTION fn_admin_unlock(p_user_id bigint); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_admin_unlock(p_user_id bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_admin_unlock(p_user_id bigint) TO svc_api;


--
-- Name: FUNCTION fn_admin_update_user(p_user_id bigint, p_display text, p_role text, p_department text, p_clear_department boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_admin_update_user(p_user_id bigint, p_display text, p_role text, p_department text, p_clear_department boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_admin_update_user(p_user_id bigint, p_display text, p_role text, p_department text, p_clear_department boolean) TO svc_api;


--
-- Name: FUNCTION fn_admin_user_status(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_admin_user_status() FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_admin_user_status() TO svc_api;


--
-- Name: FUNCTION fn_api_asset_ip(p_asset_id integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_api_asset_ip(p_asset_id integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_api_asset_ip(p_asset_id integer) TO svc_api;


--
-- Name: FUNCTION fn_api_vulnerabilities(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_api_vulnerabilities() FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_api_vulnerabilities() TO svc_api;


--
-- Name: FUNCTION fn_app_department(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_app_department() FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_app_department() TO svc_api;


--
-- Name: FUNCTION fn_app_role(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_app_role() FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_app_role() TO svc_api;


--
-- Name: FUNCTION fn_app_session_user(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_app_session_user() FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_app_session_user() TO svc_api;


--
-- Name: FUNCTION fn_app_user_id(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_app_user_id() FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_app_user_id() TO svc_api;


--
-- Name: FUNCTION fn_app_users_touch(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_app_users_touch() FROM PUBLIC;


--
-- Name: FUNCTION fn_app_visible_asset_ids(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_app_visible_asset_ids() FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_app_visible_asset_ids() TO svc_api;


--
-- Name: FUNCTION fn_archive_audit_log(p_retention interval); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_archive_audit_log(p_retention interval) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_archive_audit_log(p_retention interval) TO security_admin;
GRANT ALL ON FUNCTION public.fn_archive_audit_log(p_retention interval) TO svc_maintenance;


--
-- Name: FUNCTION fn_asset_department(p_asset_id integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_asset_department(p_asset_id integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_asset_department(p_asset_id integer) TO security_analyst;
GRANT ALL ON FUNCTION public.fn_asset_department(p_asset_id integer) TO security_admin;
GRANT ALL ON FUNCTION public.fn_asset_department(p_asset_id integer) TO security_manager;
GRANT ALL ON FUNCTION public.fn_asset_department(p_asset_id integer) TO dept_infra;
GRANT ALL ON FUNCTION public.fn_asset_department(p_asset_id integer) TO dept_dev;
GRANT ALL ON FUNCTION public.fn_asset_department(p_asset_id integer) TO dept_sales;


--
-- Name: FUNCTION fn_audit_archive_guard(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_audit_archive_guard() FROM PUBLIC;


--
-- Name: FUNCTION fn_audit_chain_lock(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_audit_chain_lock() FROM PUBLIC;


--
-- Name: FUNCTION fn_audit_chain_lock_now(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_audit_chain_lock_now() FROM PUBLIC;


--
-- Name: FUNCTION fn_audit_hash(p_version smallint, p_prev text, p_table text, p_row_pk text, p_op text, p_old jsonb, p_new jsonb, p_actor text, p_changed_at timestamp with time zone, p_app_user_id bigint); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_audit_hash(p_version smallint, p_prev text, p_table text, p_row_pk text, p_op text, p_old jsonb, p_new jsonb, p_actor text, p_changed_at timestamp with time zone, p_app_user_id bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_audit_hash(p_version smallint, p_prev text, p_table text, p_row_pk text, p_op text, p_old jsonb, p_new jsonb, p_actor text, p_changed_at timestamp with time zone, p_app_user_id bigint) TO security_admin;
GRANT ALL ON FUNCTION public.fn_audit_hash(p_version smallint, p_prev text, p_table text, p_row_pk text, p_op text, p_old jsonb, p_new jsonb, p_actor text, p_changed_at timestamp with time zone, p_app_user_id bigint) TO security_manager;
GRANT ALL ON FUNCTION public.fn_audit_hash(p_version smallint, p_prev text, p_table text, p_row_pk text, p_op text, p_old jsonb, p_new jsonb, p_actor text, p_changed_at timestamp with time zone, p_app_user_id bigint) TO security_analyst;
GRANT ALL ON FUNCTION public.fn_audit_hash(p_version smallint, p_prev text, p_table text, p_row_pk text, p_op text, p_old jsonb, p_new jsonb, p_actor text, p_changed_at timestamp with time zone, p_app_user_id bigint) TO svc_alertpoll;
GRANT ALL ON FUNCTION public.fn_audit_hash(p_version smallint, p_prev text, p_table text, p_row_pk text, p_op text, p_old jsonb, p_new jsonb, p_actor text, p_changed_at timestamp with time zone, p_app_user_id bigint) TO svc_healthcheck;
GRANT ALL ON FUNCTION public.fn_audit_hash(p_version smallint, p_prev text, p_table text, p_row_pk text, p_op text, p_old jsonb, p_new jsonb, p_actor text, p_changed_at timestamp with time zone, p_app_user_id bigint) TO svc_auditverify;


--
-- Name: FUNCTION fn_audit_log_block_mutation(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_audit_log_block_mutation() FROM PUBLIC;


--
-- Name: FUNCTION fn_audit_row_change(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_audit_row_change() FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_addr_failures(p_addr inet, p_window interval); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_addr_failures(p_addr inet, p_window interval) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_addr_failures(p_addr inet, p_window interval) TO svc_auth;


--
-- Name: FUNCTION fn_auth_attempt_open(p_kind text, p_user bigint, p_session bigint, p_matched boolean, p_ref bigint, p_cred bytea, p_login_hmac bytea, p_addr inet); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_attempt_open(p_kind text, p_user bigint, p_session bigint, p_matched boolean, p_ref bigint, p_cred bytea, p_login_hmac bytea, p_addr inet) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_attempt_take(p_attempt uuid, p_kind text, p_session bigint); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_attempt_take(p_attempt uuid, p_kind text, p_session bigint) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_change_password(p_token text, p_attempt uuid, p_new_hash text, p_new_token text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_change_password(p_token text, p_attempt uuid, p_new_hash text, p_new_token text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_change_password(p_token text, p_attempt uuid, p_new_hash text, p_new_token text) TO svc_auth;


--
-- Name: FUNCTION fn_auth_cred_ref(p_kind text, p_user bigint); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_cred_ref(p_kind text, p_user bigint) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_event(p_type text, p_user bigint, p_actor bigint, p_addr inet, p_session bigint, p_detail jsonb, p_login_hmac bytea); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_event(p_type text, p_user bigint, p_actor bigint, p_addr inet, p_session bigint, p_detail jsonb, p_login_hmac bytea) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_events_block_mutation(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_events_block_mutation() FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_fail_type(p_kind text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_fail_type(p_kind text) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_issue_session(p_user_id bigint, p_token text, p_expires timestamp with time zone, p_mfa_verified timestamp with time zone, p_addr inet, p_ua text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_issue_session(p_user_id bigint, p_token text, p_expires timestamp with time zone, p_mfa_verified timestamp with time zone, p_addr inet, p_ua text) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_live_session(p_token text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_live_session(p_token text) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_lock_held(p_user_id bigint); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_lock_held(p_user_id bigint) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_login_begin(p_login text, p_proof bytea, p_login_hmac bytea, p_addr inet); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_login_begin(p_login text, p_proof bytea, p_login_hmac bytea, p_addr inet) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_login_begin(p_login text, p_proof bytea, p_login_hmac bytea, p_addr inet) TO svc_auth;


--
-- Name: FUNCTION fn_auth_login_finish(p_attempt uuid, p_new_token text, p_ua text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_login_finish(p_attempt uuid, p_new_token text, p_ua text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_login_finish(p_attempt uuid, p_new_token text, p_ua text) TO svc_auth;


--
-- Name: FUNCTION fn_auth_logout(p_token text, p_addr inet); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_logout(p_token text, p_addr inet) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_logout(p_token text, p_addr inet) TO svc_auth;


--
-- Name: FUNCTION fn_auth_mfa_begin(p_token text, p_ciphertext bytea, p_secret_sha256 bytea, p_addr inet); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_mfa_begin(p_token text, p_ciphertext bytea, p_secret_sha256 bytea, p_addr inet) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_mfa_begin(p_token text, p_ciphertext bytea, p_secret_sha256 bytea, p_addr inet) TO svc_auth;


--
-- Name: FUNCTION fn_auth_mfa_code_begin(p_token text, p_secret bytea, p_code text, p_addr inet); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_mfa_code_begin(p_token text, p_secret bytea, p_code text, p_addr inet) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_mfa_code_begin(p_token text, p_secret bytea, p_code text, p_addr inet) TO svc_auth;


--
-- Name: FUNCTION fn_auth_mfa_complete(p_token text, p_attempt uuid, p_new_token text, p_recovery_codes text[]); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_mfa_complete(p_token text, p_attempt uuid, p_new_token text, p_recovery_codes text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_mfa_complete(p_token text, p_attempt uuid, p_new_token text, p_recovery_codes text[]) TO svc_auth;


--
-- Name: FUNCTION fn_auth_mfa_required(p_user_id bigint); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_mfa_required(p_user_id bigint) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_mfa_state(p_token text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_mfa_state(p_token text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_mfa_state(p_token text) TO svc_auth;


--
-- Name: FUNCTION fn_auth_my_sessions(p_token text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_my_sessions(p_token text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_my_sessions(p_token text) TO svc_auth;


--
-- Name: FUNCTION fn_auth_password_begin(p_token text, p_proof bytea, p_addr inet); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_password_begin(p_token text, p_proof bytea, p_addr inet) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_password_begin(p_token text, p_proof bytea, p_addr inet) TO svc_auth;


--
-- Name: FUNCTION fn_auth_password_params(p_login text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_password_params(p_login text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_password_params(p_login text) TO svc_auth;


--
-- Name: FUNCTION fn_auth_password_same(p_user bigint, p_proof bytea); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_password_same(p_user bigint, p_proof bytea) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_reauth_finish(p_token text, p_attempt uuid); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_reauth_finish(p_token text, p_attempt uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_reauth_finish(p_token text, p_attempt uuid) TO svc_auth;


--
-- Name: FUNCTION fn_auth_recovery_begin(p_token text, p_code text, p_addr inet); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_recovery_begin(p_token text, p_code text, p_addr inet) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_recovery_begin(p_token text, p_code text, p_addr inet) TO svc_auth;


--
-- Name: FUNCTION fn_auth_recovery_complete(p_token text, p_attempt uuid, p_new_token text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_recovery_complete(p_token text, p_attempt uuid, p_new_token text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_recovery_complete(p_token text, p_attempt uuid, p_new_token text) TO svc_auth;


--
-- Name: FUNCTION fn_auth_register_failure(p_user_id bigint, p_type text, p_addr inet, p_session bigint); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_register_failure(p_user_id bigint, p_type text, p_addr inet, p_session bigint) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_require_read_committed(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_require_read_committed() FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_revoke_my_session(p_token text, p_session_id bigint, p_addr inet); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_revoke_my_session(p_token text, p_session_id bigint, p_addr inet) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_revoke_my_session(p_token text, p_session_id bigint, p_addr inet) TO svc_auth;


--
-- Name: FUNCTION fn_auth_same(a bytea, b bytea); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_same(a bytea, b bytea) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_session_locked(p_token text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_session_locked(p_token text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_session_locked(p_token text) TO svc_auth;


--
-- Name: FUNCTION fn_auth_session_state(p_token text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_session_state(p_token text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_session_state(p_token text) TO svc_auth;


--
-- Name: FUNCTION fn_auth_settle_attempts(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_settle_attempts() FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_settle_user(p_user_id bigint, p_age interval); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_settle_user(p_user_id bigint, p_age interval) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_token_hash(p_token text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_token_hash(p_token text) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_totp_at(p_secret bytea, p_step bigint, p_digits integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_totp_at(p_secret bytea, p_step bigint, p_digits integer) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_totp_step(p_secret bytea, p_code text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_totp_step(p_secret bytea, p_code text) FROM PUBLIC;


--
-- Name: FUNCTION fn_auth_touch(p_token text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_auth_touch(p_token text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_auth_touch(p_token text) TO svc_auth;


--
-- Name: FUNCTION fn_block_mutation_append_only(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_block_mutation_append_only() FROM PUBLIC;


--
-- Name: FUNCTION fn_case_actions(p_event integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_actions(p_event integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_actions(p_event integer) TO svc_api;


--
-- Name: FUNCTION fn_case_apply(p_action text, p_event integer, p_version integer, p_assignee bigint, p_reason text, p_note text, p_duplicate_of integer, p_text text, p_request_id uuid); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_apply(p_action text, p_event integer, p_version integer, p_assignee bigint, p_reason text, p_note text, p_duplicate_of integer, p_text text, p_request_id uuid) FROM PUBLIC;


--
-- Name: FUNCTION fn_case_assign(p_event integer, p_assignee bigint, p_version integer, p_note text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_assign(p_event integer, p_assignee bigint, p_version integer, p_note text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_assign(p_event integer, p_assignee bigint, p_version integer, p_note text) TO svc_api;


--
-- Name: FUNCTION fn_case_assignable_users(p_event integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_assignable_users(p_event integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_assignable_users(p_event integer) TO svc_api;


--
-- Name: FUNCTION fn_case_bad_input(p_code text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_bad_input(p_code text) FROM PUBLIC;


--
-- Name: FUNCTION fn_case_blocked(p_event integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_blocked(p_event integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_blocked(p_event integer) TO svc_api;


--
-- Name: FUNCTION fn_case_can(p_event integer, p_action text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_can(p_event integer, p_action text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_can(p_event integer, p_action text) TO svc_api;


--
-- Name: FUNCTION fn_case_claim(p_event integer, p_version integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_claim(p_event integer, p_version integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_claim(p_event integer, p_version integer) TO svc_api;


--
-- Name: FUNCTION fn_case_close(p_event integer, p_version integer, p_note text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_close(p_event integer, p_version integer, p_note text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_close(p_event integer, p_version integer, p_note text) TO svc_api;


--
-- Name: FUNCTION fn_case_close_now(p_event integer, p_reason text, p_note text, p_duplicate_of integer, p_version integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_close_now(p_event integer, p_reason text, p_note text, p_duplicate_of integer, p_version integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_close_now(p_event integer, p_reason text, p_note text, p_duplicate_of integer, p_version integer) TO svc_api;


--
-- Name: FUNCTION fn_case_cycle_floor(p_event integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_cycle_floor(p_event integer) FROM PUBLIC;


--
-- Name: FUNCTION fn_case_deadline_on_insert(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_deadline_on_insert() FROM PUBLIC;


--
-- Name: FUNCTION fn_case_deadline_on_reopen(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_deadline_on_reopen() FROM PUBLIC;


--
-- Name: FUNCTION fn_case_deadline_on_severity(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_deadline_on_severity() FROM PUBLIC;


--
-- Name: FUNCTION fn_case_dept_responded(p_event integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_dept_responded(p_event integer) FROM PUBLIC;


--
-- Name: FUNCTION fn_case_duplicate_ok(p_event integer, p_original integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_duplicate_ok(p_event integer, p_original integer) FROM PUBLIC;


--
-- Name: FUNCTION fn_case_eligible(p_user bigint, p_event integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_eligible(p_user bigint, p_event integer) FROM PUBLIC;


--
-- Name: FUNCTION fn_case_guard_event_status(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_guard_event_status() FROM PUBLIC;


--
-- Name: FUNCTION fn_case_history_deadline(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_history_deadline() FROM PUBLIC;


--
-- Name: FUNCTION fn_case_is_actor(p_user bigint, p_event integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_is_actor(p_user bigint, p_event integer) FROM PUBLIC;


--
-- Name: FUNCTION fn_case_note(p_note text, p_required boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_note(p_note text, p_required boolean) FROM PUBLIC;


--
-- Name: FUNCTION fn_case_on_asset_change(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_on_asset_change() FROM PUBLIC;


--
-- Name: FUNCTION fn_case_on_event_asset_change(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_on_event_asset_change() FROM PUBLIC;


--
-- Name: FUNCTION fn_case_on_event_insert(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_on_event_insert() FROM PUBLIC;


--
-- Name: FUNCTION fn_case_on_user_change(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_on_user_change() FROM PUBLIC;


--
-- Name: FUNCTION fn_case_propose_close(p_event integer, p_reason text, p_note text, p_duplicate_of integer, p_version integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_propose_close(p_event integer, p_reason text, p_note text, p_duplicate_of integer, p_version integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_propose_close(p_event integer, p_reason text, p_note text, p_duplicate_of integer, p_version integer) TO svc_api;


--
-- Name: FUNCTION fn_case_raise(p_rule text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_raise(p_rule text) FROM PUBLIC;


--
-- Name: FUNCTION fn_case_release_ineligible(p_events integer[], p_reason text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_release_ineligible(p_events integer[], p_reason text) FROM PUBLIC;


--
-- Name: FUNCTION fn_case_reopen(p_event integer, p_note text, p_assignee bigint, p_version integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_reopen(p_event integer, p_note text, p_assignee bigint, p_version integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_reopen(p_event integer, p_note text, p_assignee bigint, p_version integer) TO svc_api;


--
-- Name: FUNCTION fn_case_request_review(p_event integer, p_version integer, p_note text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_request_review(p_event integer, p_version integer, p_note text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_request_review(p_event integer, p_version integer, p_note text) TO svc_api;


--
-- Name: FUNCTION fn_case_respond(p_event integer, p_action text, p_request_id uuid, p_version integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_respond(p_event integer, p_action text, p_request_id uuid, p_version integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_respond(p_event integer, p_action text, p_request_id uuid, p_version integer) TO svc_api;


--
-- Name: TABLE event_cases; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.event_cases TO svc_api;
GRANT SELECT ON TABLE public.event_cases TO security_admin;
GRANT SELECT ON TABLE public.event_cases TO security_analyst;
GRANT SELECT ON TABLE public.event_cases TO security_manager;


--
-- Name: FUNCTION fn_case_rule(p_action text, c public.event_cases, p_severity text, p_user bigint, p_role text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_rule(p_action text, c public.event_cases, p_severity text, p_user bigint, p_role text) FROM PUBLIC;


--
-- Name: FUNCTION fn_case_send_back(p_event integer, p_note text, p_version integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_send_back(p_event integer, p_note text, p_version integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_send_back(p_event integer, p_note text, p_version integer) TO svc_api;


--
-- Name: FUNCTION fn_case_start(p_event integer, p_version integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_start(p_event integer, p_version integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_start(p_event integer, p_version integer) TO svc_api;


--
-- Name: FUNCTION fn_case_sync_event_status(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_sync_event_status() FROM PUBLIC;


--
-- Name: FUNCTION fn_case_user_names(p_ids bigint[]); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_case_user_names(p_ids bigint[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_case_user_names(p_ids bigint[]) TO svc_api;


--
-- Name: FUNCTION fn_current_dept(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_current_dept() FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_current_dept() TO security_analyst;
GRANT ALL ON FUNCTION public.fn_current_dept() TO security_admin;
GRANT ALL ON FUNCTION public.fn_current_dept() TO security_manager;
GRANT ALL ON FUNCTION public.fn_current_dept() TO dept_infra;
GRANT ALL ON FUNCTION public.fn_current_dept() TO dept_dev;
GRANT ALL ON FUNCTION public.fn_current_dept() TO dept_sales;


--
-- Name: FUNCTION fn_cvss_band(p_score numeric); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_cvss_band(p_score numeric) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_cvss_band(p_score numeric) TO security_analyst;
GRANT ALL ON FUNCTION public.fn_cvss_band(p_score numeric) TO security_admin;
GRANT ALL ON FUNCTION public.fn_cvss_band(p_score numeric) TO security_manager;
GRANT ALL ON FUNCTION public.fn_cvss_band(p_score numeric) TO svc_dashboard;


--
-- Name: FUNCTION fn_deadline_digest_claim(p_limit integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_deadline_digest_claim(p_limit integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_deadline_digest_claim(p_limit integer) TO svc_deadline;


--
-- Name: FUNCTION fn_deadline_digest_mark(p_alert_id bigint, p_channels text[]); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_deadline_digest_mark(p_alert_id bigint, p_channels text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_deadline_digest_mark(p_alert_id bigint, p_channels text[]) TO svc_deadline;


--
-- Name: FUNCTION fn_deadline_due_soon(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_deadline_due_soon() FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_deadline_due_soon() TO svc_api;


--
-- Name: FUNCTION fn_deadline_period(p_kind text, p_severity text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_deadline_period(p_kind text, p_severity text) FROM PUBLIC;


--
-- Name: FUNCTION fn_deadline_refresh(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_deadline_refresh() FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_deadline_refresh() TO svc_deadline;


--
-- Name: FUNCTION fn_deadline_setting(p_name text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_deadline_setting(p_name text) FROM PUBLIC;


--
-- Name: FUNCTION fn_event_department(p_event_id integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_event_department(p_event_id integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_event_department(p_event_id integer) TO security_analyst;
GRANT ALL ON FUNCTION public.fn_event_department(p_event_id integer) TO security_admin;
GRANT ALL ON FUNCTION public.fn_event_department(p_event_id integer) TO security_manager;
GRANT ALL ON FUNCTION public.fn_event_department(p_event_id integer) TO dept_infra;
GRANT ALL ON FUNCTION public.fn_event_department(p_event_id integer) TO dept_dev;
GRANT ALL ON FUNCTION public.fn_event_department(p_event_id integer) TO dept_sales;


--
-- Name: FUNCTION fn_ext_text(p_text text, p_max integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_ext_text(p_text text, p_max integer) FROM PUBLIC;


--
-- Name: FUNCTION fn_flow_rule(p_action text, p_state text, p_assignee bigint, p_review_kind text, p_proposed_reason text, p_severity text, p_user bigint, p_role text, p_is_actor boolean, p_dept_responded boolean, p_has_new_response boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_flow_rule(p_action text, p_state text, p_assignee bigint, p_review_kind text, p_proposed_reason text, p_severity text, p_user bigint, p_role text, p_is_actor boolean, p_dept_responded boolean, p_has_new_response boolean) FROM PUBLIC;


--
-- Name: FUNCTION fn_image_scan_adopt(p_asset integer, p_image text, p_findings jsonb); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_image_scan_adopt(p_asset integer, p_image text, p_findings jsonb) FROM PUBLIC;


--
-- Name: FUNCTION fn_image_scan_import(p_batch jsonb, p_confirm_zero text[]); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_image_scan_import(p_batch jsonb, p_confirm_zero text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_image_scan_import(p_batch jsonb, p_confirm_zero text[]) TO svc_image_scan;


--
-- Name: FUNCTION fn_image_scan_reject(p_image text, p_why text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_image_scan_reject(p_image text, p_why text) FROM PUBLIC;


--
-- Name: FUNCTION fn_image_scan_rows(p_image text, p_findings jsonb); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_image_scan_rows(p_image text, p_findings jsonb) FROM PUBLIC;


--
-- Name: FUNCTION fn_image_scan_sha_without_target(p_img jsonb); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_image_scan_sha_without_target(p_img jsonb) FROM PUBLIC;


--
-- Name: FUNCTION fn_image_scan_time(p_image text, p_name text, p_value jsonb); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_image_scan_time(p_image text, p_name text, p_value jsonb) FROM PUBLIC;


--
-- Name: FUNCTION fn_linux_addr(p text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_linux_addr(p text) FROM PUBLIC;


--
-- Name: FUNCTION fn_linux_admin_group(p_group text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_linux_admin_group(p_group text) FROM PUBLIC;


--
-- Name: FUNCTION fn_linux_event_new(p_host text, p_rule text, p_key text, p_severity text, p_desc text, p_line_id bigint, p_first_line bigint, p_parent integer, p_uncertain boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_linux_event_new(p_host text, p_rule text, p_key text, p_severity text, p_desc text, p_line_id bigint, p_first_line bigint, p_parent integer, p_uncertain boolean) FROM PUBLIC;


--
-- Name: FUNCTION fn_linux_log_begin(p_host text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_linux_log_begin(p_host text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_linux_log_begin(p_host text) TO svc_linux_log;


--
-- Name: FUNCTION fn_linux_log_import(p jsonb); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_linux_log_import(p jsonb) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_linux_log_import(p jsonb) TO svc_linux_log;


--
-- Name: FUNCTION fn_linux_log_reject(p_why text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_linux_log_reject(p_why text) FROM PUBLIC;


--
-- Name: FUNCTION fn_linux_log_report(p_host text, p_status text, p_reason text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_linux_log_report(p_host text, p_status text, p_reason text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_linux_log_report(p_host text, p_status text, p_reason text) TO svc_linux_log;


--
-- Name: FUNCTION fn_linux_rule(p_rule text, OUT threshold integer, OUT win interval, OUT quiet interval, OUT event_type text, OUT severity text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_linux_rule(p_rule text, OUT threshold integer, OUT win interval, OUT quiet interval, OUT event_type text, OUT severity text) FROM PUBLIC;


--
-- Name: FUNCTION fn_linux_rules_apply(p_collection bigint); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_linux_rules_apply(p_collection bigint) FROM PUBLIC;


--
-- Name: FUNCTION fn_linux_within(a jsonb, b jsonb, p_limit interval); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_linux_within(a jsonb, b jsonb, p_limit interval) FROM PUBLIC;


--
-- Name: FUNCTION fn_login_alert_claim(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_login_alert_claim() FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_login_alert_claim() TO svc_loginwatch;


--
-- Name: FUNCTION fn_login_alert_mark(p_alert_id bigint, p_channels text[]); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_login_alert_mark(p_alert_id bigint, p_channels text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_login_alert_mark(p_alert_id bigint, p_channels text[]) TO svc_loginwatch;


--
-- Name: FUNCTION fn_purge_auth_events(p_retention interval); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_purge_auth_events(p_retention interval) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_purge_auth_events(p_retention interval) TO svc_maintenance;


--
-- Name: FUNCTION fn_purge_job_runs(p_retention interval); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_purge_job_runs(p_retention interval) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_purge_job_runs(p_retention interval) TO svc_maintenance;


--
-- Name: FUNCTION fn_purge_linux_log(p_retention interval); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_purge_linux_log(p_retention interval) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_purge_linux_log(p_retention interval) TO svc_maintenance;


--
-- Name: FUNCTION fn_refresh_risk_score(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_refresh_risk_score() FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_refresh_risk_score() TO security_admin;
GRANT ALL ON FUNCTION public.fn_refresh_risk_score() TO svc_maintenance;


--
-- Name: FUNCTION fn_severity_rank(p_label text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_severity_rank(p_label text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_severity_rank(p_label text) TO security_analyst;
GRANT ALL ON FUNCTION public.fn_severity_rank(p_label text) TO security_admin;
GRANT ALL ON FUNCTION public.fn_severity_rank(p_label text) TO security_manager;
GRANT ALL ON FUNCTION public.fn_severity_rank(p_label text) TO svc_dashboard;


--
-- Name: FUNCTION fn_validate_response_timing(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_validate_response_timing() FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_accept_until(p_until date); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_accept_until(p_until date) FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_actions(p_asset integer, p_vuln integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_actions(p_asset integer, p_vuln integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_actions(p_asset integer, p_vuln integer) TO svc_api;


--
-- Name: FUNCTION fn_vcase_apply(p_action text, p_asset integer, p_vuln integer, p_version integer, p_assignee bigint, p_reason text, p_note text, p_text text, p_request_id uuid, p_accept_until date); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_apply(p_action text, p_asset integer, p_vuln integer, p_version integer, p_assignee bigint, p_reason text, p_note text, p_text text, p_request_id uuid, p_accept_until date) FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_assign(p_asset integer, p_vuln integer, p_assignee bigint, p_version integer, p_note text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_assign(p_asset integer, p_vuln integer, p_assignee bigint, p_version integer, p_note text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_assign(p_asset integer, p_vuln integer, p_assignee bigint, p_version integer, p_note text) TO svc_api;


--
-- Name: FUNCTION fn_vcase_assignable_users(p_asset integer, p_vuln integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_assignable_users(p_asset integer, p_vuln integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_assignable_users(p_asset integer, p_vuln integer) TO svc_api;


--
-- Name: FUNCTION fn_vcase_block_delete(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_block_delete() FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_blocked(p_asset integer, p_vuln integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_blocked(p_asset integer, p_vuln integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_blocked(p_asset integer, p_vuln integer) TO svc_api;


--
-- Name: FUNCTION fn_vcase_can(p_asset integer, p_vuln integer, p_action text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_can(p_asset integer, p_vuln integer, p_action text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_can(p_asset integer, p_vuln integer, p_action text) TO svc_api;


--
-- Name: FUNCTION fn_vcase_claim(p_asset integer, p_vuln integer, p_version integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_claim(p_asset integer, p_vuln integer, p_version integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_claim(p_asset integer, p_vuln integer, p_version integer) TO svc_api;


--
-- Name: FUNCTION fn_vcase_close(p_asset integer, p_vuln integer, p_version integer, p_note text, p_accept_until date); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_close(p_asset integer, p_vuln integer, p_version integer, p_note text, p_accept_until date) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_close(p_asset integer, p_vuln integer, p_version integer, p_note text, p_accept_until date) TO svc_api;


--
-- Name: FUNCTION fn_vcase_close_now(p_asset integer, p_vuln integer, p_reason text, p_note text, p_version integer, p_accept_until date); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_close_now(p_asset integer, p_vuln integer, p_reason text, p_note text, p_version integer, p_accept_until date) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_close_now(p_asset integer, p_vuln integer, p_reason text, p_note text, p_version integer, p_accept_until date) TO svc_api;


--
-- Name: FUNCTION fn_vcase_cycle(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_cycle() FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_cycle_floor(p_asset integer, p_vuln integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_cycle_floor(p_asset integer, p_vuln integer) FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_dept_responded(p_asset integer, p_vuln integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_dept_responded(p_asset integer, p_vuln integer) FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_due(p_vuln integer, p_start timestamp with time zone, OUT due_date date, OUT period_days integer, OUT tier text, OUT epss_bump boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_due(p_vuln integer, p_start timestamp with time zone, OUT due_date date, OUT period_days integer, OUT tier text, OUT epss_bump boolean) FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_eligible(p_user bigint, p_asset integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_eligible(p_user bigint, p_asset integer) FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_expire_acceptances(p_now timestamp with time zone); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_expire_acceptances(p_now timestamp with time zone) FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_guard_av(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_guard_av() FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_is_actor(p_user bigint, p_asset integer, p_vuln integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_is_actor(p_user bigint, p_asset integer, p_vuln integer) FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_missing_since(p_asset integer, p_scan_run integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_missing_since(p_asset integer, p_scan_run integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_missing_since(p_asset integer, p_scan_run integer) TO svc_api;


--
-- Name: FUNCTION fn_vcase_on_asset_change(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_on_asset_change() FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_on_av_insert(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_on_av_insert() FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_on_epss_change(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_on_epss_change() FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_on_observation(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_on_observation() FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_on_user_change(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_on_user_change() FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_on_vuln_change(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_on_vuln_change() FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_propose_close(p_asset integer, p_vuln integer, p_reason text, p_note text, p_version integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_propose_close(p_asset integer, p_vuln integer, p_reason text, p_note text, p_version integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_propose_close(p_asset integer, p_vuln integer, p_reason text, p_note text, p_version integer) TO svc_api;


--
-- Name: FUNCTION fn_vcase_release_ineligible(p_user bigint, p_asset integer, p_reason text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_release_ineligible(p_user bigint, p_asset integer, p_reason text) FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_reopen(p_asset integer, p_vuln integer, p_note text, p_assignee bigint, p_version integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_reopen(p_asset integer, p_vuln integer, p_note text, p_assignee bigint, p_version integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_reopen(p_asset integer, p_vuln integer, p_note text, p_assignee bigint, p_version integer) TO svc_api;


--
-- Name: FUNCTION fn_vcase_request_review(p_asset integer, p_vuln integer, p_version integer, p_note text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_request_review(p_asset integer, p_vuln integer, p_version integer, p_note text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_request_review(p_asset integer, p_vuln integer, p_version integer, p_note text) TO svc_api;


--
-- Name: FUNCTION fn_vcase_respond(p_asset integer, p_vuln integer, p_action text, p_request_id uuid, p_version integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_respond(p_asset integer, p_vuln integer, p_action text, p_request_id uuid, p_version integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_respond(p_asset integer, p_vuln integer, p_action text, p_request_id uuid, p_version integer) TO svc_api;


--
-- Name: TABLE vuln_cases; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.vuln_cases TO svc_api;
GRANT SELECT ON TABLE public.vuln_cases TO security_admin;
GRANT SELECT ON TABLE public.vuln_cases TO security_analyst;
GRANT SELECT ON TABLE public.vuln_cases TO security_manager;


--
-- Name: FUNCTION fn_vcase_rule(p_action text, c public.vuln_cases, p_severity text, p_user bigint, p_role text); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_rule(p_action text, c public.vuln_cases, p_severity text, p_user bigint, p_role text) FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_send_back(p_asset integer, p_vuln integer, p_note text, p_version integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_send_back(p_asset integer, p_vuln integer, p_note text, p_version integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_send_back(p_asset integer, p_vuln integer, p_note text, p_version integer) TO svc_api;


--
-- Name: FUNCTION fn_vcase_shrink(p_asset integer, p_vuln integer, p_reason text, p_day date); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_shrink(p_asset integer, p_vuln integer, p_reason text, p_day date) FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_start(p_asset integer, p_vuln integer, p_version integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_start(p_asset integer, p_vuln integer, p_version integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_start(p_asset integer, p_vuln integer, p_version integer) TO svc_api;


--
-- Name: FUNCTION fn_vcase_sync_av(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_sync_av() FROM PUBLIC;


--
-- Name: FUNCTION fn_vcase_user_names(p_ids bigint[]); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vcase_user_names(p_ids bigint[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_vcase_user_names(p_ids bigint[]) TO svc_api;


--
-- Name: FUNCTION fn_verify_audit_chain(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_verify_audit_chain() FROM PUBLIC;
GRANT ALL ON FUNCTION public.fn_verify_audit_chain() TO security_admin;
GRANT ALL ON FUNCTION public.fn_verify_audit_chain() TO security_manager;
GRANT ALL ON FUNCTION public.fn_verify_audit_chain() TO security_analyst;
GRANT ALL ON FUNCTION public.fn_verify_audit_chain() TO svc_alertpoll;
GRANT ALL ON FUNCTION public.fn_verify_audit_chain() TO svc_healthcheck;
GRANT ALL ON FUNCTION public.fn_verify_audit_chain() TO svc_auditverify;


--
-- Name: FUNCTION fn_vuln_risk(p_vuln integer, OUT severity text, OUT epss numeric); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vuln_risk(p_vuln integer, OUT severity text, OUT epss numeric) FROM PUBLIC;


--
-- Name: FUNCTION fn_vuln_tier(p_severity text, p_epss numeric); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.fn_vuln_tier(p_severity text, p_epss numeric) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_accum(double precision[], public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_accum(double precision[], public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_add(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_add(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_avg(double precision[]); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_avg(double precision[]) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_cmp(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_cmp(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_combine(double precision[], double precision[]); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_combine(double precision[], double precision[]) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_concat(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_concat(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_eq(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_eq(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_ge(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_ge(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_gt(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_gt(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_l2_squared_distance(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_l2_squared_distance(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_le(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_le(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_lt(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_lt(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_mul(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_mul(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_ne(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_ne(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_negative_inner_product(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_negative_inner_product(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_spherical_distance(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_spherical_distance(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION halfvec_sub(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.halfvec_sub(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION hamming_distance(bit, bit); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.hamming_distance(bit, bit) FROM PUBLIC;


--
-- Name: FUNCTION hnsw_bit_support(internal); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.hnsw_bit_support(internal) FROM PUBLIC;


--
-- Name: FUNCTION hnsw_halfvec_support(internal); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.hnsw_halfvec_support(internal) FROM PUBLIC;


--
-- Name: FUNCTION hnsw_sparsevec_support(internal); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.hnsw_sparsevec_support(internal) FROM PUBLIC;


--
-- Name: FUNCTION hnswhandler(internal); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.hnswhandler(internal) FROM PUBLIC;


--
-- Name: FUNCTION inner_product(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.inner_product(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION inner_product(public.sparsevec, public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.inner_product(public.sparsevec, public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION inner_product(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.inner_product(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION ivfflat_bit_support(internal); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.ivfflat_bit_support(internal) FROM PUBLIC;


--
-- Name: FUNCTION ivfflat_halfvec_support(internal); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.ivfflat_halfvec_support(internal) FROM PUBLIC;


--
-- Name: FUNCTION ivfflathandler(internal); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.ivfflathandler(internal) FROM PUBLIC;


--
-- Name: FUNCTION jaccard_distance(bit, bit); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.jaccard_distance(bit, bit) FROM PUBLIC;


--
-- Name: FUNCTION l1_distance(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.l1_distance(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION l1_distance(public.sparsevec, public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.l1_distance(public.sparsevec, public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION l1_distance(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.l1_distance(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION l2_distance(public.halfvec, public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.l2_distance(public.halfvec, public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION l2_distance(public.sparsevec, public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.l2_distance(public.sparsevec, public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION l2_distance(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.l2_distance(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION l2_norm(public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.l2_norm(public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION l2_norm(public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.l2_norm(public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION l2_normalize(public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.l2_normalize(public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION l2_normalize(public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.l2_normalize(public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION l2_normalize(public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.l2_normalize(public.vector) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_cmp(public.sparsevec, public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_cmp(public.sparsevec, public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_eq(public.sparsevec, public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_eq(public.sparsevec, public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_ge(public.sparsevec, public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_ge(public.sparsevec, public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_gt(public.sparsevec, public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_gt(public.sparsevec, public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_l2_squared_distance(public.sparsevec, public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_l2_squared_distance(public.sparsevec, public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_le(public.sparsevec, public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_le(public.sparsevec, public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_lt(public.sparsevec, public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_lt(public.sparsevec, public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_ne(public.sparsevec, public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_ne(public.sparsevec, public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION sparsevec_negative_inner_product(public.sparsevec, public.sparsevec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sparsevec_negative_inner_product(public.sparsevec, public.sparsevec) FROM PUBLIC;


--
-- Name: FUNCTION subvector(public.halfvec, integer, integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.subvector(public.halfvec, integer, integer) FROM PUBLIC;


--
-- Name: FUNCTION subvector(public.vector, integer, integer); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.subvector(public.vector, integer, integer) FROM PUBLIC;


--
-- Name: FUNCTION vector_accum(double precision[], public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_accum(double precision[], public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_add(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_add(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_avg(double precision[]); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_avg(double precision[]) FROM PUBLIC;


--
-- Name: FUNCTION vector_cmp(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_cmp(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_combine(double precision[], double precision[]); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_combine(double precision[], double precision[]) FROM PUBLIC;


--
-- Name: FUNCTION vector_concat(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_concat(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_dims(public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_dims(public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION vector_dims(public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_dims(public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_eq(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_eq(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_ge(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_ge(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_gt(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_gt(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_l2_squared_distance(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_l2_squared_distance(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_le(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_le(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_lt(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_lt(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_mul(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_mul(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_ne(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_ne(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_negative_inner_product(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_negative_inner_product(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_norm(public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_norm(public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_spherical_distance(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_spherical_distance(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION vector_sub(public.vector, public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.vector_sub(public.vector, public.vector) FROM PUBLIC;


--
-- Name: FUNCTION armor(bytea); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.armor(bytea) FROM PUBLIC;


--
-- Name: FUNCTION armor(bytea, text[], text[]); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.armor(bytea, text[], text[]) FROM PUBLIC;


--
-- Name: FUNCTION crypt(text, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.crypt(text, text) FROM PUBLIC;


--
-- Name: FUNCTION dearmor(text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.dearmor(text) FROM PUBLIC;


--
-- Name: FUNCTION decrypt(bytea, bytea, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.decrypt(bytea, bytea, text) FROM PUBLIC;


--
-- Name: FUNCTION decrypt_iv(bytea, bytea, bytea, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.decrypt_iv(bytea, bytea, bytea, text) FROM PUBLIC;


--
-- Name: FUNCTION digest(bytea, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.digest(bytea, text) FROM PUBLIC;


--
-- Name: FUNCTION digest(text, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.digest(text, text) FROM PUBLIC;


--
-- Name: FUNCTION encrypt(bytea, bytea, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.encrypt(bytea, bytea, text) FROM PUBLIC;


--
-- Name: FUNCTION encrypt_iv(bytea, bytea, bytea, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.encrypt_iv(bytea, bytea, bytea, text) FROM PUBLIC;


--
-- Name: FUNCTION gen_random_bytes(integer); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.gen_random_bytes(integer) FROM PUBLIC;


--
-- Name: FUNCTION gen_random_uuid(); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.gen_random_uuid() FROM PUBLIC;


--
-- Name: FUNCTION gen_salt(text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.gen_salt(text) FROM PUBLIC;


--
-- Name: FUNCTION gen_salt(text, integer); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.gen_salt(text, integer) FROM PUBLIC;


--
-- Name: FUNCTION hmac(bytea, bytea, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.hmac(bytea, bytea, text) FROM PUBLIC;


--
-- Name: FUNCTION hmac(text, text, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.hmac(text, text, text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_armor_headers(text, OUT key text, OUT value text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_armor_headers(text, OUT key text, OUT value text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_key_id(bytea); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_key_id(bytea) FROM PUBLIC;


--
-- Name: FUNCTION pgp_pub_decrypt(bytea, bytea); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_pub_decrypt(bytea, bytea) FROM PUBLIC;


--
-- Name: FUNCTION pgp_pub_decrypt(bytea, bytea, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_pub_decrypt(bytea, bytea, text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_pub_decrypt(bytea, bytea, text, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_pub_decrypt(bytea, bytea, text, text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_pub_decrypt_bytea(bytea, bytea); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_pub_decrypt_bytea(bytea, bytea) FROM PUBLIC;


--
-- Name: FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_pub_decrypt_bytea(bytea, bytea, text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_pub_decrypt_bytea(bytea, bytea, text, text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_pub_encrypt(text, bytea); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_pub_encrypt(text, bytea) FROM PUBLIC;


--
-- Name: FUNCTION pgp_pub_encrypt(text, bytea, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_pub_encrypt(text, bytea, text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_pub_encrypt_bytea(bytea, bytea); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_pub_encrypt_bytea(bytea, bytea) FROM PUBLIC;


--
-- Name: FUNCTION pgp_pub_encrypt_bytea(bytea, bytea, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_pub_encrypt_bytea(bytea, bytea, text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_sym_decrypt(bytea, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_sym_decrypt(bytea, text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_sym_decrypt(bytea, text, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_sym_decrypt(bytea, text, text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_sym_decrypt_bytea(bytea, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_sym_decrypt_bytea(bytea, text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_sym_decrypt_bytea(bytea, text, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_sym_decrypt_bytea(bytea, text, text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_sym_encrypt(text, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_sym_encrypt(text, text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_sym_encrypt(text, text, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_sym_encrypt(text, text, text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_sym_encrypt_bytea(bytea, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_sym_encrypt_bytea(bytea, text) FROM PUBLIC;


--
-- Name: FUNCTION pgp_sym_encrypt_bytea(bytea, text, text); Type: ACL; Schema: secdb_crypto; Owner: -
--

REVOKE ALL ON FUNCTION secdb_crypto.pgp_sym_encrypt_bytea(bytea, text, text) FROM PUBLIC;


--
-- Name: FUNCTION avg(public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.avg(public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION avg(public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.avg(public.vector) FROM PUBLIC;


--
-- Name: FUNCTION sum(public.halfvec); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sum(public.halfvec) FROM PUBLIC;


--
-- Name: FUNCTION sum(public.vector); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.sum(public.vector) FROM PUBLIC;


--
-- Name: TABLE alert_log; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.alert_log TO security_analyst;
GRANT ALL ON TABLE public.alert_log TO security_admin;
GRANT SELECT ON TABLE public.alert_log TO security_manager;
GRANT SELECT ON TABLE public.alert_log TO svc_alertpoll;


--
-- Name: COLUMN alert_log.alert_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(alert_id) ON TABLE public.alert_log TO svc_healthcheck;


--
-- Name: COLUMN alert_log.alert_type; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(alert_type) ON TABLE public.alert_log TO svc_alertpoll;
GRANT SELECT(alert_type),INSERT(alert_type) ON TABLE public.alert_log TO svc_healthcheck;


--
-- Name: COLUMN alert_log.ref_key; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(ref_key) ON TABLE public.alert_log TO svc_alertpoll;
GRANT SELECT(ref_key),INSERT(ref_key) ON TABLE public.alert_log TO svc_healthcheck;


--
-- Name: COLUMN alert_log.severity; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(severity) ON TABLE public.alert_log TO svc_alertpoll;
GRANT INSERT(severity) ON TABLE public.alert_log TO svc_healthcheck;


--
-- Name: COLUMN alert_log.summary; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(summary) ON TABLE public.alert_log TO svc_alertpoll;
GRANT INSERT(summary) ON TABLE public.alert_log TO svc_healthcheck;


--
-- Name: COLUMN alert_log.channels; Type: ACL; Schema: public; Owner: -
--

GRANT UPDATE(channels) ON TABLE public.alert_log TO svc_alertpoll;
GRANT INSERT(channels) ON TABLE public.alert_log TO svc_healthcheck;


--
-- Name: COLUMN alert_log.is_synthetic; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(is_synthetic) ON TABLE public.alert_log TO svc_alertpoll;


--
-- Name: COLUMN alert_log.payload; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(payload) ON TABLE public.alert_log TO svc_alertpoll;
GRANT INSERT(payload) ON TABLE public.alert_log TO svc_healthcheck;


--
-- Name: SEQUENCE alert_log_alert_id_seq; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON SEQUENCE public.alert_log_alert_id_seq TO security_admin;
GRANT USAGE ON SEQUENCE public.alert_log_alert_id_seq TO svc_alertpoll;
GRANT USAGE ON SEQUENCE public.alert_log_alert_id_seq TO svc_healthcheck;


--
-- Name: COLUMN app_users.user_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(user_id) ON TABLE public.app_users TO svc_api;


--
-- Name: COLUMN app_users.login_name; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(login_name) ON TABLE public.app_users TO svc_api;


--
-- Name: COLUMN app_users.display_name; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(display_name) ON TABLE public.app_users TO svc_api;


--
-- Name: COLUMN app_users.role; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(role) ON TABLE public.app_users TO svc_api;


--
-- Name: COLUMN app_users.department; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(department) ON TABLE public.app_users TO svc_api;


--
-- Name: COLUMN app_users.staff_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(staff_id) ON TABLE public.app_users TO svc_api;


--
-- Name: COLUMN app_users.is_active; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(is_active) ON TABLE public.app_users TO svc_api;


--
-- Name: COLUMN app_users.created_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(created_at) ON TABLE public.app_users TO svc_api;


--
-- Name: COLUMN app_users.updated_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(updated_at) ON TABLE public.app_users TO svc_api;


--
-- Name: COLUMN app_users.must_change_password; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(must_change_password) ON TABLE public.app_users TO svc_api;


--
-- Name: TABLE asset_vulnerabilities; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.asset_vulnerabilities TO security_admin;
GRANT SELECT ON TABLE public.asset_vulnerabilities TO security_manager;
GRANT SELECT ON TABLE public.asset_vulnerabilities TO security_analyst;
GRANT SELECT ON TABLE public.asset_vulnerabilities TO svc_kisa_import;


--
-- Name: COLUMN asset_vulnerabilities.asset_id; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(asset_id) ON TABLE public.asset_vulnerabilities TO svc_kisa_import;
GRANT SELECT(asset_id) ON TABLE public.asset_vulnerabilities TO svc_api;


--
-- Name: COLUMN asset_vulnerabilities.vuln_id; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(vuln_id) ON TABLE public.asset_vulnerabilities TO svc_kisa_import;
GRANT SELECT(vuln_id) ON TABLE public.asset_vulnerabilities TO svc_api;


--
-- Name: COLUMN asset_vulnerabilities.detected_date; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(detected_date),UPDATE(detected_date) ON TABLE public.asset_vulnerabilities TO svc_kisa_import;
GRANT SELECT(detected_date) ON TABLE public.asset_vulnerabilities TO svc_api;


--
-- Name: COLUMN asset_vulnerabilities.status; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(status),UPDATE(status) ON TABLE public.asset_vulnerabilities TO svc_kisa_import;
GRANT SELECT(status) ON TABLE public.asset_vulnerabilities TO svc_api;


--
-- Name: COLUMN asset_vulnerabilities.scan_run_id; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(scan_run_id),UPDATE(scan_run_id) ON TABLE public.asset_vulnerabilities TO svc_kisa_import;
GRANT SELECT(scan_run_id) ON TABLE public.asset_vulnerabilities TO svc_api;


--
-- Name: COLUMN asset_vulnerabilities.observed_detail; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(observed_detail),UPDATE(observed_detail) ON TABLE public.asset_vulnerabilities TO svc_kisa_import;
GRANT SELECT(observed_detail) ON TABLE public.asset_vulnerabilities TO svc_api;


--
-- Name: TABLE assets; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.assets TO security_admin;
GRANT SELECT ON TABLE public.assets TO security_manager;
GRANT SELECT ON TABLE public.assets TO security_analyst;


--
-- Name: COLUMN assets.asset_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(asset_id) ON TABLE public.assets TO dept_infra;
GRANT SELECT(asset_id) ON TABLE public.assets TO dept_dev;
GRANT SELECT(asset_id) ON TABLE public.assets TO dept_sales;
GRANT SELECT(asset_id) ON TABLE public.assets TO svc_event_ingest;
GRANT SELECT(asset_id) ON TABLE public.assets TO svc_alertpoll;
GRANT SELECT(asset_id) ON TABLE public.assets TO svc_kisa_import;
GRANT SELECT(asset_id) ON TABLE public.assets TO svc_api;


--
-- Name: COLUMN assets.asset_name; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(asset_name) ON TABLE public.assets TO dept_infra;
GRANT SELECT(asset_name) ON TABLE public.assets TO dept_dev;
GRANT SELECT(asset_name) ON TABLE public.assets TO dept_sales;
GRANT SELECT(asset_name) ON TABLE public.assets TO svc_event_ingest;
GRANT SELECT(asset_name) ON TABLE public.assets TO svc_alertpoll;
GRANT SELECT(asset_name),INSERT(asset_name) ON TABLE public.assets TO svc_kisa_import;
GRANT SELECT(asset_name) ON TABLE public.assets TO svc_api;


--
-- Name: COLUMN assets.asset_type; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(asset_type) ON TABLE public.assets TO dept_infra;
GRANT SELECT(asset_type) ON TABLE public.assets TO dept_dev;
GRANT SELECT(asset_type) ON TABLE public.assets TO dept_sales;
GRANT INSERT(asset_type) ON TABLE public.assets TO svc_kisa_import;
GRANT SELECT(asset_type) ON TABLE public.assets TO svc_api;


--
-- Name: COLUMN assets.ip_address; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(ip_address) ON TABLE public.assets TO svc_kisa_import;


--
-- Name: COLUMN assets.department; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(department) ON TABLE public.assets TO dept_infra;
GRANT SELECT(department) ON TABLE public.assets TO dept_dev;
GRANT SELECT(department) ON TABLE public.assets TO dept_sales;
GRANT SELECT(department) ON TABLE public.assets TO svc_event_ingest;
GRANT INSERT(department) ON TABLE public.assets TO svc_kisa_import;
GRANT SELECT(department) ON TABLE public.assets TO svc_api;


--
-- Name: COLUMN assets.importance_level; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(importance_level) ON TABLE public.assets TO dept_infra;
GRANT SELECT(importance_level) ON TABLE public.assets TO dept_dev;
GRANT SELECT(importance_level) ON TABLE public.assets TO dept_sales;
GRANT INSERT(importance_level) ON TABLE public.assets TO svc_kisa_import;
GRANT SELECT(importance_level) ON TABLE public.assets TO svc_api;


--
-- Name: COLUMN assets.created_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(created_at) ON TABLE public.assets TO dept_infra;
GRANT SELECT(created_at) ON TABLE public.assets TO dept_dev;
GRANT SELECT(created_at) ON TABLE public.assets TO dept_sales;
GRANT SELECT(created_at) ON TABLE public.assets TO svc_api;


--
-- Name: COLUMN assets.source_code; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(source_code) ON TABLE public.assets TO svc_api;
GRANT INSERT(source_code) ON TABLE public.assets TO svc_kisa_import;


--
-- Name: COLUMN assets.is_lab; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(is_lab) ON TABLE public.assets TO svc_api;
GRANT SELECT(is_lab) ON TABLE public.assets TO svc_alertpoll;
GRANT SELECT(is_lab) ON TABLE public.assets TO dept_infra;
GRANT SELECT(is_lab) ON TABLE public.assets TO dept_dev;
GRANT SELECT(is_lab) ON TABLE public.assets TO dept_sales;


--
-- Name: SEQUENCE assets_asset_id_seq; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON SEQUENCE public.assets_asset_id_seq TO security_admin;
GRANT USAGE ON SEQUENCE public.assets_asset_id_seq TO svc_kisa_import;


--
-- Name: TABLE audit_log; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.audit_log TO security_admin;
GRANT SELECT ON TABLE public.audit_log TO security_manager;
GRANT SELECT ON TABLE public.audit_log TO security_analyst;
GRANT SELECT ON TABLE public.audit_log TO svc_alertpoll;
GRANT SELECT ON TABLE public.audit_log TO svc_healthcheck;
GRANT SELECT ON TABLE public.audit_log TO svc_auditverify;


--
-- Name: COLUMN audit_log.audit_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(audit_id) ON TABLE public.audit_log TO svc_dashboard;


--
-- Name: COLUMN audit_log.table_name; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(table_name) ON TABLE public.audit_log TO svc_dashboard;


--
-- Name: COLUMN audit_log.row_pk; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(row_pk) ON TABLE public.audit_log TO svc_dashboard;


--
-- Name: COLUMN audit_log.operation; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(operation) ON TABLE public.audit_log TO svc_dashboard;


--
-- Name: COLUMN audit_log.changed_by; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(changed_by) ON TABLE public.audit_log TO svc_dashboard;


--
-- Name: COLUMN audit_log.changed_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(changed_at) ON TABLE public.audit_log TO svc_dashboard;


--
-- Name: TABLE audit_log_archive; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.audit_log_archive TO security_admin;
GRANT SELECT ON TABLE public.audit_log_archive TO security_manager;
GRANT SELECT ON TABLE public.audit_log_archive TO security_analyst;
GRANT SELECT ON TABLE public.audit_log_archive TO svc_alertpoll;
GRANT SELECT ON TABLE public.audit_log_archive TO svc_healthcheck;
GRANT SELECT ON TABLE public.audit_log_archive TO svc_auditverify;


--
-- Name: TABLE data_sources; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.data_sources TO svc_api;
GRANT SELECT ON TABLE public.data_sources TO svc_alertpoll;
GRANT SELECT ON TABLE public.data_sources TO svc_threatlink;
GRANT SELECT ON TABLE public.data_sources TO svc_healthcheck;
GRANT SELECT ON TABLE public.data_sources TO svc_dashboard;
GRANT SELECT ON TABLE public.data_sources TO svc_event_ingest;
GRANT SELECT ON TABLE public.data_sources TO svc_kisa_import;
GRANT SELECT ON TABLE public.data_sources TO security_admin;


--
-- Name: TABLE deadline_policy; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.deadline_policy TO security_admin;
GRANT SELECT ON TABLE public.deadline_policy TO security_analyst;
GRANT SELECT ON TABLE public.deadline_policy TO security_manager;


--
-- Name: TABLE deadline_settings; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.deadline_settings TO security_admin;
GRANT SELECT ON TABLE public.deadline_settings TO security_analyst;
GRANT SELECT ON TABLE public.deadline_settings TO security_manager;


--
-- Name: TABLE departments; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.departments TO security_analyst;
GRANT ALL ON TABLE public.departments TO security_admin;
GRANT SELECT ON TABLE public.departments TO security_manager;


--
-- Name: COLUMN departments.dept_name; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(dept_name) ON TABLE public.departments TO svc_api;


--
-- Name: COLUMN departments.dept_description; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(dept_description) ON TABLE public.departments TO svc_api;


--
-- Name: TABLE event_case_history; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.event_case_history TO security_admin;
GRANT SELECT ON TABLE public.event_case_history TO security_analyst;
GRANT SELECT ON TABLE public.event_case_history TO security_manager;


--
-- Name: COLUMN event_case_history.history_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(history_id) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.event_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(event_id) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.occurred_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(occurred_at) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.actor_user_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(actor_user_id) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.action; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(action) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.from_state; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(from_state) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.to_state; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(to_state) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.from_assignee; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(from_assignee) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.to_assignee; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(to_assignee) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.reason_code; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(reason_code) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.note; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(note) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.duplicate_of; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(duplicate_of) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.response_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(response_id) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.severity; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(severity) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.due_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(due_at) ON TABLE public.event_case_history TO svc_api;


--
-- Name: COLUMN event_case_history.on_time; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(on_time) ON TABLE public.event_case_history TO svc_api;


--
-- Name: TABLE event_threat_matches; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.event_threat_matches TO security_analyst;
GRANT ALL ON TABLE public.event_threat_matches TO security_admin;
GRANT SELECT ON TABLE public.event_threat_matches TO security_manager;
GRANT SELECT ON TABLE public.event_threat_matches TO svc_threatlink;


--
-- Name: COLUMN event_threat_matches.event_id; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(event_id) ON TABLE public.event_threat_matches TO svc_threatlink;
GRANT SELECT(event_id) ON TABLE public.event_threat_matches TO svc_dashboard;


--
-- Name: COLUMN event_threat_matches.match_type; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(match_type) ON TABLE public.event_threat_matches TO svc_threatlink;
GRANT SELECT(match_type) ON TABLE public.event_threat_matches TO svc_dashboard;


--
-- Name: COLUMN event_threat_matches.matched_report_id; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(matched_report_id) ON TABLE public.event_threat_matches TO svc_threatlink;
GRANT SELECT(matched_report_id) ON TABLE public.event_threat_matches TO svc_dashboard;


--
-- Name: COLUMN event_threat_matches.matched_event_id; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(matched_event_id) ON TABLE public.event_threat_matches TO svc_threatlink;


--
-- Name: COLUMN event_threat_matches.similarity; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(similarity) ON TABLE public.event_threat_matches TO svc_threatlink;


--
-- Name: COLUMN event_threat_matches.matched_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(matched_at) ON TABLE public.event_threat_matches TO svc_healthcheck;


--
-- Name: SEQUENCE event_threat_matches_match_id_seq; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON SEQUENCE public.event_threat_matches_match_id_seq TO security_admin;
GRANT USAGE ON SEQUENCE public.event_threat_matches_match_id_seq TO svc_threatlink;


--
-- Name: TABLE event_types; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.event_types TO security_analyst;
GRANT ALL ON TABLE public.event_types TO security_admin;
GRANT SELECT ON TABLE public.event_types TO security_manager;
GRANT SELECT ON TABLE public.event_types TO dept_infra;
GRANT SELECT ON TABLE public.event_types TO dept_dev;
GRANT SELECT ON TABLE public.event_types TO dept_sales;
GRANT SELECT ON TABLE public.event_types TO svc_event_ingest;


--
-- Name: TABLE image_findings; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.image_findings TO svc_api;
GRANT SELECT ON TABLE public.image_findings TO security_admin;
GRANT SELECT ON TABLE public.image_findings TO security_analyst;
GRANT SELECT ON TABLE public.image_findings TO security_manager;


--
-- Name: TABLE image_scan_targets; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.image_scan_targets TO security_admin;
GRANT SELECT ON TABLE public.image_scan_targets TO security_analyst;
GRANT SELECT ON TABLE public.image_scan_targets TO security_manager;


--
-- Name: COLUMN image_scan_targets.image_name; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(image_name) ON TABLE public.image_scan_targets TO svc_healthcheck;


--
-- Name: TABLE image_scans; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.image_scans TO svc_api;
GRANT SELECT ON TABLE public.image_scans TO security_admin;
GRANT SELECT ON TABLE public.image_scans TO security_analyst;
GRANT SELECT ON TABLE public.image_scans TO security_manager;


--
-- Name: COLUMN image_scans.image_name; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(image_name) ON TABLE public.image_scans TO svc_healthcheck;


--
-- Name: COLUMN image_scans.scanned_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(scanned_at) ON TABLE public.image_scans TO svc_healthcheck;


--
-- Name: TABLE job_runs; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.job_runs TO svc_jobmon;
GRANT SELECT ON TABLE public.job_runs TO security_admin;


--
-- Name: COLUMN job_runs.job; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(job) ON TABLE public.job_runs TO svc_jobmon;
GRANT SELECT(job) ON TABLE public.job_runs TO svc_healthcheck;


--
-- Name: COLUMN job_runs.started_at; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(started_at) ON TABLE public.job_runs TO svc_jobmon;
GRANT SELECT(started_at) ON TABLE public.job_runs TO svc_healthcheck;


--
-- Name: COLUMN job_runs.finished_at; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(finished_at) ON TABLE public.job_runs TO svc_jobmon;
GRANT SELECT(finished_at) ON TABLE public.job_runs TO svc_healthcheck;


--
-- Name: COLUMN job_runs.exit_code; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(exit_code) ON TABLE public.job_runs TO svc_jobmon;
GRANT SELECT(exit_code) ON TABLE public.job_runs TO svc_healthcheck;


--
-- Name: COLUMN job_runs.host; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(host) ON TABLE public.job_runs TO svc_jobmon;


--
-- Name: COLUMN job_runs.message; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(message) ON TABLE public.job_runs TO svc_jobmon;
GRANT SELECT(message) ON TABLE public.job_runs TO svc_healthcheck;


--
-- Name: SEQUENCE job_runs_run_id_seq; Type: ACL; Schema: public; Owner: -
--

GRANT USAGE ON SEQUENCE public.job_runs_run_id_seq TO svc_jobmon;


--
-- Name: TABLE linux_auth_event_lines; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.linux_auth_event_lines TO security_admin;
GRANT SELECT ON TABLE public.linux_auth_event_lines TO security_analyst;
GRANT SELECT ON TABLE public.linux_auth_event_lines TO security_manager;
GRANT SELECT ON TABLE public.linux_auth_event_lines TO svc_api;


--
-- Name: TABLE linux_auth_events; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.linux_auth_events TO security_admin;
GRANT SELECT ON TABLE public.linux_auth_events TO security_analyst;
GRANT SELECT ON TABLE public.linux_auth_events TO security_manager;
GRANT SELECT ON TABLE public.linux_auth_events TO svc_api;


--
-- Name: COLUMN linux_auth_events.event_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(event_id) ON TABLE public.linux_auth_events TO svc_alertpoll;


--
-- Name: COLUMN linux_auth_events.rule; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(rule) ON TABLE public.linux_auth_events TO svc_alertpoll;


--
-- Name: COLUMN linux_auth_events.time_uncertain; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(time_uncertain) ON TABLE public.linux_auth_events TO svc_alertpoll;


--
-- Name: TABLE linux_auth_lines; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.linux_auth_lines TO security_admin;
GRANT SELECT ON TABLE public.linux_auth_lines TO security_analyst;
GRANT SELECT ON TABLE public.linux_auth_lines TO security_manager;
GRANT SELECT ON TABLE public.linux_auth_lines TO svc_api;


--
-- Name: TABLE linux_log_collections; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.linux_log_collections TO security_admin;
GRANT SELECT ON TABLE public.linux_log_collections TO security_analyst;
GRANT SELECT ON TABLE public.linux_log_collections TO security_manager;


--
-- Name: COLUMN linux_log_collections.collection_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(collection_id) ON TABLE public.linux_log_collections TO svc_api;


--
-- Name: COLUMN linux_log_collections.host; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(host) ON TABLE public.linux_log_collections TO svc_api;


--
-- Name: COLUMN linux_log_collections.received_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(received_at) ON TABLE public.linux_log_collections TO svc_api;


--
-- Name: COLUMN linux_log_collections.clock_offset_sec; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(clock_offset_sec) ON TABLE public.linux_log_collections TO svc_api;


--
-- Name: COLUMN linux_log_collections.truncated; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(truncated) ON TABLE public.linux_log_collections TO svc_api;


--
-- Name: COLUMN linux_log_collections.baseline; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(baseline) ON TABLE public.linux_log_collections TO svc_api;


--
-- Name: COLUMN linux_log_collections.n_lines; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(n_lines) ON TABLE public.linux_log_collections TO svc_api;


--
-- Name: COLUMN linux_log_collections.n_stored; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(n_stored) ON TABLE public.linux_log_collections TO svc_api;


--
-- Name: COLUMN linux_log_collections.n_ignored; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(n_ignored) ON TABLE public.linux_log_collections TO svc_api;


--
-- Name: COLUMN linux_log_collections.n_own; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(n_own) ON TABLE public.linux_log_collections TO svc_api;


--
-- Name: COLUMN linux_log_collections.n_forged; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(n_forged) ON TABLE public.linux_log_collections TO svc_api;


--
-- Name: COLUMN linux_log_collections.n_dropped; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(n_dropped) ON TABLE public.linux_log_collections TO svc_api;


--
-- Name: COLUMN linux_log_collections.n_seen; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(n_seen) ON TABLE public.linux_log_collections TO svc_api;


--
-- Name: TABLE linux_log_gaps; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.linux_log_gaps TO security_admin;
GRANT SELECT ON TABLE public.linux_log_gaps TO security_analyst;
GRANT SELECT ON TABLE public.linux_log_gaps TO security_manager;
GRANT SELECT ON TABLE public.linux_log_gaps TO svc_api;


--
-- Name: TABLE linux_log_sources; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.linux_log_sources TO security_admin;
GRANT SELECT ON TABLE public.linux_log_sources TO security_analyst;
GRANT SELECT ON TABLE public.linux_log_sources TO security_manager;
GRANT SELECT ON TABLE public.linux_log_sources TO svc_api;


--
-- Name: COLUMN linux_log_state.host; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(host) ON TABLE public.linux_log_state TO svc_api;
GRANT SELECT(host) ON TABLE public.linux_log_state TO svc_healthcheck;


--
-- Name: COLUMN linux_log_state.started_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(started_at) ON TABLE public.linux_log_state TO svc_api;
GRANT SELECT(started_at) ON TABLE public.linux_log_state TO svc_healthcheck;


--
-- Name: COLUMN linux_log_state.last_collection_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(last_collection_id) ON TABLE public.linux_log_state TO svc_api;
GRANT SELECT(last_collection_id) ON TABLE public.linux_log_state TO svc_healthcheck;


--
-- Name: COLUMN linux_log_state.last_ok_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(last_ok_at) ON TABLE public.linux_log_state TO svc_api;
GRANT SELECT(last_ok_at) ON TABLE public.linux_log_state TO svc_healthcheck;


--
-- Name: COLUMN linux_log_state.clock_offset_sec; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(clock_offset_sec) ON TABLE public.linux_log_state TO svc_api;
GRANT SELECT(clock_offset_sec) ON TABLE public.linux_log_state TO svc_healthcheck;


--
-- Name: COLUMN linux_log_state.behind; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(behind) ON TABLE public.linux_log_state TO svc_api;
GRANT SELECT(behind) ON TABLE public.linux_log_state TO svc_healthcheck;


--
-- Name: COLUMN linux_log_state.last_attempt_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(last_attempt_at) ON TABLE public.linux_log_state TO svc_api;
GRANT SELECT(last_attempt_at) ON TABLE public.linux_log_state TO svc_healthcheck;


--
-- Name: COLUMN linux_log_state.status; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(status) ON TABLE public.linux_log_state TO svc_api;
GRANT SELECT(status) ON TABLE public.linux_log_state TO svc_healthcheck;


--
-- Name: COLUMN linux_log_state.status_reason; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(status_reason) ON TABLE public.linux_log_state TO svc_api;
GRANT SELECT(status_reason) ON TABLE public.linux_log_state TO svc_healthcheck;


--
-- Name: COLUMN linux_log_state.status_since; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(status_since) ON TABLE public.linux_log_state TO svc_api;
GRANT SELECT(status_since) ON TABLE public.linux_log_state TO svc_healthcheck;


--
-- Name: TABLE vulnerabilities; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.vulnerabilities TO security_admin;
GRANT SELECT ON TABLE public.vulnerabilities TO security_manager;
GRANT SELECT ON TABLE public.vulnerabilities TO security_analyst;
GRANT SELECT ON TABLE public.vulnerabilities TO svc_kisa_import;


--
-- Name: COLUMN vulnerabilities.vuln_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(vuln_id) ON TABLE public.vulnerabilities TO svc_dashboard;


--
-- Name: COLUMN vulnerabilities.cve_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(cve_id) ON TABLE public.vulnerabilities TO svc_epss;
GRANT SELECT(cve_id) ON TABLE public.vulnerabilities TO svc_nvd;
GRANT INSERT(cve_id) ON TABLE public.vulnerabilities TO svc_kisa_import;


--
-- Name: COLUMN vulnerabilities.description; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(description),UPDATE(description) ON TABLE public.vulnerabilities TO svc_kisa_import;


--
-- Name: COLUMN vulnerabilities.cvss_score; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(cvss_score),UPDATE(cvss_score) ON TABLE public.vulnerabilities TO svc_kisa_import;


--
-- Name: COLUMN vulnerabilities.severity; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(severity),UPDATE(severity) ON TABLE public.vulnerabilities TO svc_kisa_import;


--
-- Name: COLUMN vulnerabilities.published_date; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(published_date) ON TABLE public.vulnerabilities TO svc_kisa_import;


--
-- Name: COLUMN vulnerabilities.attack_tactic; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(attack_tactic) ON TABLE public.vulnerabilities TO svc_dashboard;


--
-- Name: COLUMN vulnerabilities.source; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(source),UPDATE(source) ON TABLE public.vulnerabilities TO svc_kisa_import;


--
-- Name: COLUMN vulnerabilities.finding_ref; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(finding_ref) ON TABLE public.vulnerabilities TO svc_kisa_import;


--
-- Name: COLUMN vulnerabilities.remediation; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(remediation),UPDATE(remediation) ON TABLE public.vulnerabilities TO svc_kisa_import;


--
-- Name: TABLE mv_asset_risk_score; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.mv_asset_risk_score TO security_analyst;
GRANT ALL ON TABLE public.mv_asset_risk_score TO security_admin;
GRANT SELECT ON TABLE public.mv_asset_risk_score TO security_manager;


--
-- Name: TABLE nvd_cve_details; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.nvd_cve_details TO security_analyst;
GRANT ALL ON TABLE public.nvd_cve_details TO security_admin;
GRANT SELECT ON TABLE public.nvd_cve_details TO security_manager;
GRANT SELECT ON TABLE public.nvd_cve_details TO svc_epss;
GRANT SELECT ON TABLE public.nvd_cve_details TO svc_nvd;


--
-- Name: COLUMN nvd_cve_details.cve_id; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(cve_id) ON TABLE public.nvd_cve_details TO svc_epss;
GRANT INSERT(cve_id) ON TABLE public.nvd_cve_details TO svc_nvd;


--
-- Name: COLUMN nvd_cve_details.nvd_cvss_score; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(nvd_cvss_score),UPDATE(nvd_cvss_score) ON TABLE public.nvd_cve_details TO svc_nvd;


--
-- Name: COLUMN nvd_cve_details.nvd_severity; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(nvd_severity),UPDATE(nvd_severity) ON TABLE public.nvd_cve_details TO svc_nvd;


--
-- Name: COLUMN nvd_cve_details.nvd_cvss_version; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(nvd_cvss_version),UPDATE(nvd_cvss_version) ON TABLE public.nvd_cve_details TO svc_nvd;


--
-- Name: COLUMN nvd_cve_details.nvd_vector_string; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(nvd_vector_string),UPDATE(nvd_vector_string) ON TABLE public.nvd_cve_details TO svc_nvd;


--
-- Name: COLUMN nvd_cve_details.nvd_description; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(nvd_description),UPDATE(nvd_description) ON TABLE public.nvd_cve_details TO svc_nvd;


--
-- Name: COLUMN nvd_cve_details.nvd_published_date; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(nvd_published_date),UPDATE(nvd_published_date) ON TABLE public.nvd_cve_details TO svc_nvd;


--
-- Name: COLUMN nvd_cve_details.nvd_last_modified; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(nvd_last_modified),UPDATE(nvd_last_modified) ON TABLE public.nvd_cve_details TO svc_nvd;


--
-- Name: COLUMN nvd_cve_details.nvd_reference_urls; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(nvd_reference_urls),UPDATE(nvd_reference_urls) ON TABLE public.nvd_cve_details TO svc_nvd;


--
-- Name: COLUMN nvd_cve_details.nvd_status; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(nvd_status) ON TABLE public.nvd_cve_details TO svc_epss;
GRANT INSERT(nvd_status),UPDATE(nvd_status) ON TABLE public.nvd_cve_details TO svc_nvd;


--
-- Name: COLUMN nvd_cve_details.synced_at; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(synced_at),UPDATE(synced_at) ON TABLE public.nvd_cve_details TO svc_nvd;


--
-- Name: COLUMN nvd_cve_details.epss_score; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(epss_score),UPDATE(epss_score) ON TABLE public.nvd_cve_details TO svc_epss;


--
-- Name: COLUMN nvd_cve_details.epss_percentile; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(epss_percentile),UPDATE(epss_percentile) ON TABLE public.nvd_cve_details TO svc_epss;


--
-- Name: COLUMN nvd_cve_details.epss_model_date; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(epss_model_date),UPDATE(epss_model_date) ON TABLE public.nvd_cve_details TO svc_epss;
GRANT SELECT(epss_model_date) ON TABLE public.nvd_cve_details TO svc_healthcheck;


--
-- Name: COLUMN nvd_cve_details.epss_updated_at; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(epss_updated_at),UPDATE(epss_updated_at) ON TABLE public.nvd_cve_details TO svc_epss;


--
-- Name: TABLE nvd_watch_candidates; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.nvd_watch_candidates TO security_analyst;
GRANT ALL ON TABLE public.nvd_watch_candidates TO security_admin;
GRANT SELECT ON TABLE public.nvd_watch_candidates TO security_manager;
GRANT SELECT ON TABLE public.nvd_watch_candidates TO svc_nvd;


--
-- Name: COLUMN nvd_watch_candidates.cve_id; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(cve_id) ON TABLE public.nvd_watch_candidates TO svc_nvd;
GRANT SELECT(cve_id) ON TABLE public.nvd_watch_candidates TO svc_dashboard;


--
-- Name: COLUMN nvd_watch_candidates.matched_keywords; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(matched_keywords),UPDATE(matched_keywords) ON TABLE public.nvd_watch_candidates TO svc_nvd;
GRANT SELECT(matched_keywords) ON TABLE public.nvd_watch_candidates TO svc_dashboard;


--
-- Name: COLUMN nvd_watch_candidates.nvd_cvss_score; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(nvd_cvss_score),UPDATE(nvd_cvss_score) ON TABLE public.nvd_watch_candidates TO svc_nvd;
GRANT SELECT(nvd_cvss_score) ON TABLE public.nvd_watch_candidates TO svc_dashboard;


--
-- Name: COLUMN nvd_watch_candidates.nvd_severity; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(nvd_severity),UPDATE(nvd_severity) ON TABLE public.nvd_watch_candidates TO svc_nvd;
GRANT SELECT(nvd_severity) ON TABLE public.nvd_watch_candidates TO svc_dashboard;


--
-- Name: COLUMN nvd_watch_candidates.nvd_description; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(nvd_description),UPDATE(nvd_description) ON TABLE public.nvd_watch_candidates TO svc_nvd;


--
-- Name: COLUMN nvd_watch_candidates.nvd_published_date; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(nvd_published_date),UPDATE(nvd_published_date) ON TABLE public.nvd_watch_candidates TO svc_nvd;
GRANT SELECT(nvd_published_date) ON TABLE public.nvd_watch_candidates TO svc_dashboard;


--
-- Name: COLUMN nvd_watch_candidates.nvd_reference_urls; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(nvd_reference_urls),UPDATE(nvd_reference_urls) ON TABLE public.nvd_watch_candidates TO svc_nvd;


--
-- Name: COLUMN nvd_watch_candidates.already_in_vulnerabilities; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(already_in_vulnerabilities),UPDATE(already_in_vulnerabilities) ON TABLE public.nvd_watch_candidates TO svc_nvd;


--
-- Name: COLUMN nvd_watch_candidates.review_status; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(review_status) ON TABLE public.nvd_watch_candidates TO svc_dashboard;


--
-- Name: COLUMN nvd_watch_candidates.synced_at; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(synced_at),UPDATE(synced_at) ON TABLE public.nvd_watch_candidates TO svc_nvd;


--
-- Name: TABLE responses; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.responses TO security_admin;
GRANT SELECT ON TABLE public.responses TO security_manager;
GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.responses TO security_analyst;
GRANT SELECT ON TABLE public.responses TO dept_infra;
GRANT SELECT ON TABLE public.responses TO dept_dev;
GRANT SELECT ON TABLE public.responses TO dept_sales;
GRANT INSERT ON TABLE public.responses TO svc_event_ingest;


--
-- Name: COLUMN responses.response_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(response_id) ON TABLE public.responses TO svc_dashboard;
GRANT SELECT(response_id) ON TABLE public.responses TO svc_api;


--
-- Name: COLUMN responses.event_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(event_id) ON TABLE public.responses TO svc_api;
GRANT SELECT(event_id) ON TABLE public.responses TO svc_dashboard;


--
-- Name: COLUMN responses.staff_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(staff_id) ON TABLE public.responses TO svc_api;


--
-- Name: COLUMN responses.action_taken; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(action_taken) ON TABLE public.responses TO svc_dashboard;
GRANT SELECT(action_taken) ON TABLE public.responses TO svc_api;


--
-- Name: COLUMN responses.action_date; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(action_date) ON TABLE public.responses TO svc_api;


--
-- Name: COLUMN responses.status; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(status) ON TABLE public.responses TO svc_api;


--
-- Name: COLUMN responses.app_user_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(app_user_id) ON TABLE public.responses TO svc_api;


--
-- Name: SEQUENCE responses_response_id_seq; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON SEQUENCE public.responses_response_id_seq TO security_admin;
GRANT SELECT,USAGE ON SEQUENCE public.responses_response_id_seq TO security_analyst;
GRANT SELECT,USAGE ON SEQUENCE public.responses_response_id_seq TO svc_event_ingest;


--
-- Name: TABLE rls_role_department; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.rls_role_department TO dept_infra;
GRANT SELECT ON TABLE public.rls_role_department TO dept_dev;
GRANT SELECT ON TABLE public.rls_role_department TO dept_sales;
GRANT ALL ON TABLE public.rls_role_department TO security_admin;
GRANT SELECT ON TABLE public.rls_role_department TO security_manager;
GRANT SELECT ON TABLE public.rls_role_department TO security_analyst;


--
-- Name: TABLE scan_runs; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.scan_runs TO security_analyst;
GRANT ALL ON TABLE public.scan_runs TO security_admin;
GRANT SELECT ON TABLE public.scan_runs TO security_manager;
GRANT SELECT ON TABLE public.scan_runs TO svc_kisa_import;


--
-- Name: COLUMN scan_runs.tool; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(tool) ON TABLE public.scan_runs TO svc_kisa_import;


--
-- Name: COLUMN scan_runs.target_asset_id; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(target_asset_id),UPDATE(target_asset_id) ON TABLE public.scan_runs TO svc_kisa_import;


--
-- Name: COLUMN scan_runs.target_hostname; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(target_hostname) ON TABLE public.scan_runs TO svc_kisa_import;


--
-- Name: COLUMN scan_runs.target_platform; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(target_platform) ON TABLE public.scan_runs TO svc_kisa_import;


--
-- Name: COLUMN scan_runs.target_distro; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(target_distro) ON TABLE public.scan_runs TO svc_kisa_import;


--
-- Name: COLUMN scan_runs.scanned_as_root; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(scanned_as_root) ON TABLE public.scan_runs TO svc_kisa_import;


--
-- Name: COLUMN scan_runs.scanned_at; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(scanned_at) ON TABLE public.scan_runs TO svc_kisa_import;


--
-- Name: COLUMN scan_runs.total_checks; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(total_checks) ON TABLE public.scan_runs TO svc_kisa_import;


--
-- Name: COLUMN scan_runs.cnt_good; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(cnt_good),UPDATE(cnt_good) ON TABLE public.scan_runs TO svc_kisa_import;


--
-- Name: COLUMN scan_runs.cnt_vuln; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(cnt_vuln),UPDATE(cnt_vuln) ON TABLE public.scan_runs TO svc_kisa_import;


--
-- Name: COLUMN scan_runs.cnt_na; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(cnt_na),UPDATE(cnt_na) ON TABLE public.scan_runs TO svc_kisa_import;


--
-- Name: COLUMN scan_runs.report_path; Type: ACL; Schema: public; Owner: -
--

GRANT INSERT(report_path),UPDATE(report_path) ON TABLE public.scan_runs TO svc_kisa_import;


--
-- Name: COLUMN scan_runs.imported_at; Type: ACL; Schema: public; Owner: -
--

GRANT UPDATE(imported_at) ON TABLE public.scan_runs TO svc_kisa_import;


--
-- Name: SEQUENCE scan_runs_scan_run_id_seq; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON SEQUENCE public.scan_runs_scan_run_id_seq TO security_admin;
GRANT USAGE ON SEQUENCE public.scan_runs_scan_run_id_seq TO svc_kisa_import;


--
-- Name: TABLE schema_migrations; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.schema_migrations TO security_analyst;
GRANT ALL ON TABLE public.schema_migrations TO security_admin;
GRANT SELECT ON TABLE public.schema_migrations TO security_manager;


--
-- Name: TABLE security_events; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.security_events TO security_admin;
GRANT SELECT ON TABLE public.security_events TO security_manager;
GRANT SELECT ON TABLE public.security_events TO security_analyst;
GRANT SELECT ON TABLE public.security_events TO dept_infra;
GRANT SELECT ON TABLE public.security_events TO dept_dev;
GRANT SELECT ON TABLE public.security_events TO dept_sales;
GRANT INSERT ON TABLE public.security_events TO svc_event_ingest;


--
-- Name: COLUMN security_events.event_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(event_id) ON TABLE public.security_events TO svc_threatlink;
GRANT SELECT(event_id) ON TABLE public.security_events TO svc_alertpoll;
GRANT SELECT(event_id) ON TABLE public.security_events TO svc_dashboard;
GRANT SELECT(event_id) ON TABLE public.security_events TO svc_api;


--
-- Name: COLUMN security_events.asset_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(asset_id) ON TABLE public.security_events TO svc_alertpoll;
GRANT SELECT(asset_id) ON TABLE public.security_events TO svc_api;


--
-- Name: COLUMN security_events.vuln_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(vuln_id) ON TABLE public.security_events TO svc_dashboard;
GRANT SELECT(vuln_id) ON TABLE public.security_events TO svc_api;


--
-- Name: COLUMN security_events.event_type; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(event_type) ON TABLE public.security_events TO svc_alertpoll;
GRANT SELECT(event_type) ON TABLE public.security_events TO svc_api;


--
-- Name: COLUMN security_events.severity; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(severity) ON TABLE public.security_events TO svc_alertpoll;
GRANT SELECT(severity) ON TABLE public.security_events TO svc_dashboard;
GRANT SELECT(severity) ON TABLE public.security_events TO svc_api;


--
-- Name: COLUMN security_events.detected_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(detected_at) ON TABLE public.security_events TO svc_alertpoll;
GRANT SELECT(detected_at) ON TABLE public.security_events TO svc_healthcheck;
GRANT SELECT(detected_at) ON TABLE public.security_events TO svc_dashboard;
GRANT SELECT(detected_at) ON TABLE public.security_events TO svc_api;


--
-- Name: COLUMN security_events.status; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(status) ON TABLE public.security_events TO svc_alertpoll;
GRANT SELECT(status) ON TABLE public.security_events TO svc_dashboard;
GRANT SELECT(status) ON TABLE public.security_events TO svc_api;


--
-- Name: COLUMN security_events.description; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(description) ON TABLE public.security_events TO svc_threatlink;
GRANT SELECT(description) ON TABLE public.security_events TO svc_alertpoll;
GRANT SELECT(description) ON TABLE public.security_events TO svc_healthcheck;
GRANT SELECT(description) ON TABLE public.security_events TO svc_dashboard;
GRANT SELECT(description) ON TABLE public.security_events TO svc_api;


--
-- Name: COLUMN security_events.embedding; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(embedding),UPDATE(embedding) ON TABLE public.security_events TO svc_threatlink;
GRANT SELECT(embedding) ON TABLE public.security_events TO svc_healthcheck;


--
-- Name: COLUMN security_events.source_code; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(source_code) ON TABLE public.security_events TO svc_api;
GRANT SELECT(source_code) ON TABLE public.security_events TO svc_alertpoll;
GRANT SELECT(source_code) ON TABLE public.security_events TO svc_threatlink;
GRANT SELECT(source_code) ON TABLE public.security_events TO svc_dashboard;


--
-- Name: COLUMN security_events.ingested_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(ingested_at) ON TABLE public.security_events TO svc_healthcheck;
GRANT SELECT(ingested_at) ON TABLE public.security_events TO svc_alertpoll;


--
-- Name: SEQUENCE security_events_event_id_seq; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON SEQUENCE public.security_events_event_id_seq TO security_admin;
GRANT SELECT,USAGE ON SEQUENCE public.security_events_event_id_seq TO svc_event_ingest;


--
-- Name: TABLE staff; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.staff TO security_admin;
GRANT SELECT ON TABLE public.staff TO security_manager;
GRANT SELECT ON TABLE public.staff TO security_analyst;


--
-- Name: COLUMN staff.staff_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(staff_id) ON TABLE public.staff TO svc_event_ingest;


--
-- Name: COLUMN staff.staff_name; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(staff_name) ON TABLE public.staff TO svc_event_ingest;


--
-- Name: SEQUENCE staff_staff_id_seq; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON SEQUENCE public.staff_staff_id_seq TO security_admin;


--
-- Name: TABLE threat_reports; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.threat_reports TO security_admin;
GRANT SELECT ON TABLE public.threat_reports TO security_manager;
GRANT SELECT ON TABLE public.threat_reports TO security_analyst;


--
-- Name: COLUMN threat_reports.report_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(report_id) ON TABLE public.threat_reports TO svc_threatlink;
GRANT SELECT(report_id) ON TABLE public.threat_reports TO svc_dashboard;


--
-- Name: COLUMN threat_reports.title; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(title) ON TABLE public.threat_reports TO svc_threatlink;
GRANT SELECT(title) ON TABLE public.threat_reports TO svc_dashboard;


--
-- Name: COLUMN threat_reports.related_event_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(related_event_id) ON TABLE public.threat_reports TO svc_dashboard;


--
-- Name: COLUMN threat_reports.embedding; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(embedding) ON TABLE public.threat_reports TO svc_threatlink;


--
-- Name: SEQUENCE threat_reports_report_id_seq; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON SEQUENCE public.threat_reports_report_id_seq TO security_admin;


--
-- Name: TABLE vuln_case_history; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.vuln_case_history TO security_admin;
GRANT SELECT ON TABLE public.vuln_case_history TO security_analyst;
GRANT SELECT ON TABLE public.vuln_case_history TO security_manager;


--
-- Name: COLUMN vuln_case_history.history_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(history_id) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.asset_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(asset_id) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.vuln_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(vuln_id) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.occurred_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(occurred_at) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.actor_user_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(actor_user_id) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.action; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(action) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.from_state; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(from_state) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.to_state; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(to_state) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.from_assignee; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(from_assignee) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.to_assignee; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(to_assignee) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.reason_code; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(reason_code) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.note; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(note) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.response_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(response_id) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.severity; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(severity) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.due_date; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(due_date) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.on_time; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(on_time) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: COLUMN vuln_case_history.accepted_until; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(accepted_until) ON TABLE public.vuln_case_history TO svc_api;


--
-- Name: TABLE vuln_case_responses; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.vuln_case_responses TO svc_api;
GRANT SELECT ON TABLE public.vuln_case_responses TO security_admin;
GRANT SELECT ON TABLE public.vuln_case_responses TO security_analyst;
GRANT SELECT ON TABLE public.vuln_case_responses TO security_manager;


--
-- Name: SEQUENCE vulnerabilities_vuln_id_seq; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON SEQUENCE public.vulnerabilities_vuln_id_seq TO security_admin;
GRANT USAGE ON SEQUENCE public.vulnerabilities_vuln_id_seq TO svc_kisa_import;


--
-- Name: TABLE vw_asset_risk_score; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.vw_asset_risk_score TO security_admin;
GRANT SELECT ON TABLE public.vw_asset_risk_score TO security_manager;
GRANT SELECT ON TABLE public.vw_asset_risk_score TO security_analyst;
GRANT SELECT ON TABLE public.vw_asset_risk_score TO svc_dashboard;


--
-- Name: TABLE vw_asset_vuln_summary; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE public.vw_asset_vuln_summary TO security_admin;
GRANT SELECT ON TABLE public.vw_asset_vuln_summary TO security_manager;
GRANT SELECT ON TABLE public.vw_asset_vuln_summary TO security_analyst;


--
-- Name: TABLE vw_assets_dept; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.vw_assets_dept TO security_analyst;
GRANT ALL ON TABLE public.vw_assets_dept TO security_admin;
GRANT SELECT ON TABLE public.vw_assets_dept TO security_manager;
GRANT SELECT ON TABLE public.vw_assets_dept TO dept_infra;
GRANT SELECT ON TABLE public.vw_assets_dept TO dept_dev;
GRANT SELECT ON TABLE public.vw_assets_dept TO dept_sales;


--
-- Name: TABLE vw_cvss_nvd_mismatch; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.vw_cvss_nvd_mismatch TO security_analyst;
GRANT ALL ON TABLE public.vw_cvss_nvd_mismatch TO security_admin;
GRANT SELECT ON TABLE public.vw_cvss_nvd_mismatch TO security_manager;
GRANT SELECT ON TABLE public.vw_cvss_nvd_mismatch TO svc_nvd;
GRANT SELECT ON TABLE public.vw_cvss_nvd_mismatch TO svc_dashboard;


--
-- Name: TABLE vw_cvss_severity_mismatch; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.vw_cvss_severity_mismatch TO security_analyst;
GRANT ALL ON TABLE public.vw_cvss_severity_mismatch TO security_admin;
GRANT SELECT ON TABLE public.vw_cvss_severity_mismatch TO security_manager;
GRANT SELECT ON TABLE public.vw_cvss_severity_mismatch TO svc_dashboard;


--
-- Name: TABLE vw_event_threat_matches; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.vw_event_threat_matches TO security_analyst;
GRANT ALL ON TABLE public.vw_event_threat_matches TO security_admin;
GRANT SELECT ON TABLE public.vw_event_threat_matches TO security_manager;
GRANT SELECT ON TABLE public.vw_event_threat_matches TO svc_dashboard;


--
-- Name: TABLE vw_open_high_risk_events; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.vw_open_high_risk_events TO security_analyst;
GRANT ALL ON TABLE public.vw_open_high_risk_events TO security_admin;
GRANT SELECT ON TABLE public.vw_open_high_risk_events TO security_manager;


--
-- Name: TABLE vw_priority_vulnerabilities; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.vw_priority_vulnerabilities TO security_analyst;
GRANT ALL ON TABLE public.vw_priority_vulnerabilities TO security_admin;
GRANT SELECT ON TABLE public.vw_priority_vulnerabilities TO security_manager;
GRANT SELECT ON TABLE public.vw_priority_vulnerabilities TO svc_epss;
GRANT SELECT ON TABLE public.vw_priority_vulnerabilities TO svc_dashboard;


--
-- PostgreSQL database dump complete
--

\unrestrict whVBY12vmaZ8gXZnkxXD7cO2T4J2z75hTmWHMGBjS2H84eROvSC2TWIArXMAIkX

