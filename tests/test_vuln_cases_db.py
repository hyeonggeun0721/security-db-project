"""
2-4 취약점 처리 흐름 + 처리 기한 (V055) — 스크래치 DB 에서만.
su(슈퍼유저) 트랜잭션 안에서 사용자·세션·자산×취약점을 만들고 SET LOCAL ROLE svc_api + app.session 으로 fn_vcase_* 를 부른 뒤
테스트 끝에 rollback 한다. 2-3 의 도우미(사용자·이벤트)는 test_event_cases_db 에서 가져온다.
"""
import datetime as dt
import uuid

import psycopg2
import pytest

from test_event_cases_db import (ACTIONS, DEPT, OTHER_DEPT, ROLES, STATES, actions_for, call as ecall, case as ecase,
                                 expected, new_event, ok, set_state as eset_state, user)

KST = dt.timezone(dt.timedelta(hours=9))
AV_STATUS = {"NEW": "OPEN", "ASSIGNED": "OPEN", "IN_PROGRESS": "OPEN", "PENDING_REVIEW": "OPEN"}
PERIOD = {"CRITICAL": 7, "HIGH": 30, "MEDIUM": 90, "LOW": 180}
_seq = iter(range(1, 10 ** 6))


# ---------------------------------------------------------------------------
# 도우미
# ---------------------------------------------------------------------------
def new_vuln(cur, severity="LOW", dept=DEPT, *, epss=None, status="OPEN", detail="관측값", scan_run=None):
    """새 취약점(MANUAL, EPSS 를 주면 가짜 CVE + nvd_cve_details) + 그 부서 자산과 연결. (asset_id, vuln_id)"""
    n = next(_seq)
    cve = f"CVE-2099-{70000 + n}" if epss is not None else None
    cur.execute("INSERT INTO vulnerabilities (cve_id, description, cvss_score, severity, source) "
                "VALUES (%s, %s, 5.0, %s, %s) RETURNING vuln_id",
                (cve, f"pytest 취약점 {n}", severity, "NVD" if cve else "MANUAL"))
    vid = cur.fetchone()[0]
    if cve:
        cur.execute("INSERT INTO nvd_cve_details (cve_id, epss_score, epss_percentile) VALUES (%s, 0.1, %s)", (cve, epss))
    cur.execute("SELECT asset_id FROM assets WHERE department = %s ORDER BY asset_id LIMIT 1", (dept,))
    aid = cur.fetchone()[0]
    cur.execute("INSERT INTO asset_vulnerabilities (asset_id, vuln_id, status, observed_detail, scan_run_id) "
                "VALUES (%s, %s, %s, %s, %s)", (aid, vid, status, detail, scan_run))
    return aid, vid


def vcase(cur, key):
    cur.execute("SELECT c.*, av.status AS av_status FROM vuln_cases c JOIN asset_vulnerabilities av USING (asset_id, vuln_id) "
                "WHERE asset_id = %s AND vuln_id = %s", key)
    cols = [d[0] for d in cur.description]
    return dict(zip(cols, cur.fetchone()))


def vset_state(cur, key, state, assignee=None, closer=None, reason="FIXED"):
    cur.execute("""UPDATE vuln_cases SET state = %(s)s, assignee_user_id = %(a)s, legacy = false,
                       review_kind = CASE WHEN %(s)s = 'PENDING_REVIEW' THEN 'COMPLETION' END,
                       proposed_reason = NULL, proposed_by = NULL,
                       close_reason = CASE WHEN %(s)s = 'CLOSED' THEN %(r)s END,
                       closed_by = CASE WHEN %(s)s = 'CLOSED' THEN %(c)s::bigint END,
                       closed_at = CASE WHEN %(s)s = 'CLOSED' THEN now() END,
                       accepted_until = CASE WHEN %(s)s = 'CLOSED' AND %(r)s = 'RISK_ACCEPTED' THEN current_date + 30 END,
                       closed_observed_detail = CASE WHEN %(s)s = 'CLOSED' THEN '관측값' END,
                       work_started_at = CASE WHEN %(s)s = 'IN_PROGRESS' THEN now() - interval '1 minute' END
                   WHERE asset_id = %(k0)s AND vuln_id = %(k1)s""",
                {"s": state, "a": assignee, "c": closer, "r": reason, "k0": key[0], "k1": key[1]})


def vversion(cur, key):
    cur.execute("SELECT version FROM vuln_cases WHERE asset_id = %s AND vuln_id = %s", key)
    return cur.fetchone()[0]


def vcall(cur, tok, action, key, *, ver=None, assignee=None, reason=None, note="사유", text="조치함", req=None,
          until=None, keep=True):
    if ver is None:
        ver = vversion(cur, key)
    a, v = key
    sqls = {
        "ASSIGN": ("SELECT fn_vcase_assign(%s, %s, %s, %s, %s)", (a, v, assignee, ver, None)),
        "CLAIM": ("SELECT fn_vcase_claim(%s, %s, %s)", (a, v, ver)),
        "START": ("SELECT fn_vcase_start(%s, %s, %s)", (a, v, ver)),
        "RESPOND": ("SELECT fn_vcase_respond(%s, %s, %s, %s, %s)", (a, v, text, req or str(uuid.uuid4()), ver)),
        "REQUEST_REVIEW": ("SELECT fn_vcase_request_review(%s, %s, %s, %s)", (a, v, ver, None)),
        "PROPOSE_CLOSE": ("SELECT fn_vcase_propose_close(%s, %s, %s, %s, %s)", (a, v, reason or "FALSE_POSITIVE", note, ver)),
        "CLOSE": ("SELECT fn_vcase_close(%s, %s, %s, %s, %s)", (a, v, ver, None, until)),
        "CLOSE_NOW": ("SELECT fn_vcase_close_now(%s, %s, %s, %s, %s, %s)", (a, v, reason or "FALSE_POSITIVE", note, ver, until)),
        "SEND_BACK": ("SELECT fn_vcase_send_back(%s, %s, %s, %s)", (a, v, note, ver)),
        "REOPEN": ("SELECT fn_vcase_reopen(%s, %s, %s, %s, %s)", (a, v, note, assignee, ver)),
    }
    sql, args = sqls[action]
    cur.execute("SAVEPOINT act")
    cur.execute("SET LOCAL ROLE svc_api")
    cur.execute("SELECT set_config('app.session', %s, true)", (tok,))
    try:
        cur.execute(sql, args)
        out = ("ok", cur.fetchone()[0])
    except psycopg2.Error as e:
        cur.execute("ROLLBACK TO SAVEPOINT act")
        return (e.pgcode, e.diag.message_primary)
    cur.execute("RESET ROLE")
    cur.execute("SELECT set_config('app.session', '', true)")
    cur.execute("ROLLBACK TO SAVEPOINT act" if not keep else "RELEASE SAVEPOINT act")
    return out


def vactions(cur, tok, key):
    cur.execute("SET LOCAL ROLE svc_api")
    cur.execute("SELECT set_config('app.session', %s, true)", (tok,))
    cur.execute("SELECT fn_vcase_actions(%s, %s)", key)
    out = set(cur.fetchone()[0])
    cur.execute("RESET ROLE")
    return out


def vhistory(cur, key):
    cur.execute("SELECT action, from_state, to_state, actor_user_id, reason_code, due_date, on_time FROM vuln_case_history "
                "WHERE asset_id = %s AND vuln_id = %s ORDER BY history_id", key)
    return cur.fetchall()


def kst_today(cur):
    cur.execute("SELECT fn_kst_date(now())")
    return cur.fetchone()[0]


def import_scan(cur, key, detail):
    """KISA 가져오기와 같은 모양(svc_kisa_import, upsert) — 새 점검 회차로 이 항목이 또 발견됨. 회차 번호를 돌려준다."""
    cur.execute("INSERT INTO scan_runs (tool, target_asset_id, target_hostname, scanned_at, total_checks, cnt_good, cnt_vuln, cnt_na) "
                "VALUES ('pytest', %s, 'h', clock_timestamp(), 1, 0, 1, 0) RETURNING scan_run_id", (key[0],))
    run = cur.fetchone()[0]
    cur.execute("SET LOCAL ROLE svc_kisa_import")
    cur.execute("INSERT INTO asset_vulnerabilities (asset_id, vuln_id, detected_date, status, scan_run_id, observed_detail) "
                "VALUES (%s, %s, CURRENT_DATE, 'OPEN', %s, %s) ON CONFLICT (asset_id, vuln_id) DO UPDATE SET "
                "detected_date = CURRENT_DATE, scan_run_id = EXCLUDED.scan_run_id, observed_detail = EXCLUDED.observed_detail",
                (key[0], key[1], run, detail))
    cur.execute("RESET ROLE")
    return run


# ---------------------------------------------------------------------------
# 1. 역할 4종 × 동작 10 × 상태 5 — 이벤트와 같은 표(같은 규칙 함수)
# ---------------------------------------------------------------------------
TARGET = {"ASSIGN": "ASSIGNED", "CLAIM": "ASSIGNED", "START": "IN_PROGRESS", "REQUEST_REVIEW": "PENDING_REVIEW",
          "PROPOSE_CLOSE": "PENDING_REVIEW", "CLOSE": "CLOSED", "CLOSE_NOW": "CLOSED", "REOPEN": "NEW"}


@pytest.mark.parametrize("role", ROLES)
def test_role_action_state_matrix(su, role):
    cur = su.cursor()
    me, tok = user(cur, role)
    other, _ = user(cur, "ANALYST")
    target, _ = user(cur, "ANALYST")
    closer, _ = user(cur, "ADMIN")
    n = 0
    for state in STATES:
        for mine in (True, False):
            if mine and (state == "NEW" or role == "MANAGER"):
                continue
            key = new_vuln(cur)
            assignee = None if state == "NEW" else (me if mine else other)
            vset_state(cur, key, state, assignee, closer)
            if state == "IN_PROGRESS" and assignee is not None:
                cur.execute("INSERT INTO vuln_case_responses (asset_id, vuln_id, app_user_id, action_taken, client_request_id) "
                            "VALUES (%s, %s, %s, '미리 넣은 조치', %s)", (*key, assignee, str(uuid.uuid4())))
            want = {a for a in ACTIONS if expected(a, state, role, mine)}
            assert vactions(cur, tok, key) == want, (role, state, mine)
            for a in ACTIONS:
                r = vcall(cur, tok, a, key, assignee=target if a == "ASSIGN" else None)
                assert (r[0] == "ok") == (a in want), (role, state, mine, a, r)
                if r[0] == "ok":
                    c = vcase(cur, key)
                    want_state = TARGET.get(a, state)
                    if a == "SEND_BACK":
                        want_state = "IN_PROGRESS" if assignee else "NEW"
                    assert c["state"] == want_state, (a, c["state"])
                    assert c["av_status"] == (AV_STATUS.get(c["state"]) or
                                              {"FIXED": "PATCHED", "FALSE_POSITIVE": "FALSE_POSITIVE"}[c["close_reason"]])
                else:
                    assert r[0] in ("42501", "55000"), (a, r)
                    if role == "MANAGER":
                        assert r == ("42501", "read_only")
                vset_state(cur, key, state, assignee, closer)
                cur.execute("UPDATE vuln_cases SET version = 1 WHERE asset_id = %s AND vuln_id = %s", key)
                n += 1
    assert n


def test_event_rule_unchanged_through_shared_function(su):
    """2-3 이벤트 규칙(fn_case_rule)이 공통 함수로 옮겨진 뒤에도 같은 표를 낸다 — 4역할 × 5상태 × 담당 여부 표본."""
    cur = su.cursor()
    for role in ROLES:
        me, tok = user(cur, role)
        other, _ = user(cur, "ANALYST")
        closer, _ = user(cur, "ADMIN")
        for state in STATES:
            for mine in (True, False):
                if mine and (state == "NEW" or role == "MANAGER"):
                    continue
                eid = new_event(cur)
                assignee = None if state == "NEW" else (me if mine else other)
                eset_state(cur, eid, state, assignee, closer)
                if state == "IN_PROGRESS" and assignee is not None:
                    cur.execute("INSERT INTO responses (event_id, app_user_id, action_taken, action_date, status) "
                                "VALUES (%s, %s, '조치', now(), 'COMPLETED')", (eid, assignee))
                assert actions_for(cur, tok, eid) == {a for a in ACTIONS if expected(a, state, role, mine)}, (role, state, mine)


def test_other_department_and_no_session_not_found(su):
    cur = su.cursor()
    _, tok = user(cur, "DEPT_USER", OTHER_DEPT)
    key = new_vuln(cur, dept=DEPT)
    for a in ACTIONS:
        assert vcall(cur, tok, a, key, assignee=1) == ("P0002", "not_found"), a
    assert vactions(cur, tok, key) == set()
    assert vcall(cur, "", "CLAIM", key) == ("P0002", "not_found")


# ---------------------------------------------------------------------------
# 2. 확인 규칙 · 위험 수용 · 부서 담당자
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("sev", ["HIGH", "CRITICAL"])
def test_high_actor_and_proposer_cannot_close(su, sev):
    cur = su.cursor()
    a, ta = user(cur, "ANALYST")
    b, tb = user(cur, "ANALYST")
    key = new_vuln(cur, sev)
    for act in ("CLAIM", "START", "RESPOND", "REQUEST_REVIEW"):
        ok(vcall(cur, ta, act, key))
    assert vcall(cur, ta, "CLOSE", key) == ("42501", "needs_other_reviewer")
    ok(vcall(cur, tb, "CLOSE", key))
    c = vcase(cur, key)
    assert (c["state"], c["close_reason"], c["av_status"], c["closed_by"]) == ("CLOSED", "FIXED", "PATCHED", b)
    key2 = new_vuln(cur, sev)
    ok(vcall(cur, ta, "PROPOSE_CLOSE", key2, reason="FALSE_POSITIVE"))
    assert vcall(cur, ta, "CLOSE", key2) == ("42501", "needs_other_reviewer")
    assert vcall(cur, ta, "CLOSE_NOW", key, reason="FIXED") == ("55000", "state")
    key3 = new_vuln(cur, sev)
    assert vcall(cur, ta, "CLOSE_NOW", key3, reason="FIXED") == ("55000", "high_needs_review")


def test_dept_user_flow_needs_review(su):
    cur = su.cursor()
    d, td = user(cur, "DEPT_USER")
    _, ta = user(cur, "ANALYST")
    key = new_vuln(cur, "LOW")
    ok(vcall(cur, ta, "ASSIGN", key, assignee=d))
    assert vactions(cur, td, key) == {"START"}
    ok(vcall(cur, td, "START", key))
    assert vcall(cur, td, "REQUEST_REVIEW", key) == ("55000", "no_response")
    ok(vcall(cur, td, "RESPOND", key))
    # 부서 담당자가 조치한 건은 LOW 라도 바로 종료 불가
    assert vcall(cur, ta, "CLOSE_NOW", key, reason="FIXED") == ("55000", "dept_response_needs_review")
    ok(vcall(cur, td, "REQUEST_REVIEW", key))
    assert vcall(cur, td, "CLOSE", key) == ("42501", "reviewer_only")
    ok(vcall(cur, ta, "CLOSE", key))
    assert vcase(cur, key)["av_status"] == "PATCHED"
    # 다른 부서 담당자에게는 배정할 수 없다
    o, _ = user(cur, "DEPT_USER", OTHER_DEPT)
    key2 = new_vuln(cur)
    assert vcall(cur, ta, "ASSIGN", key2, assignee=o) == ("22023", "assignee_ineligible")


def test_risk_acceptance_admin_only_and_dates(su):
    cur = su.cursor()
    _, tadm = user(cur, "ADMIN")
    _, tadm2 = user(cur, "ADMIN")
    _, tan = user(cur, "ANALYST")
    today = kst_today(cur)
    key = new_vuln(cur, "MEDIUM")
    # 분석가는 바로 종료(위험 수용) 불가, 제안은 가능
    assert vcall(cur, tan, "CLOSE_NOW", key, reason="RISK_ACCEPTED", until=today + dt.timedelta(days=10)) == \
        ("42501", "risk_accept_admin_only")
    assert vcall(cur, tadm, "CLOSE_NOW", key, reason="RISK_ACCEPTED") == ("22023", "accept_until_required")
    assert vcall(cur, tadm, "CLOSE_NOW", key, reason="RISK_ACCEPTED", until=today) == ("22023", "accept_until_past")
    assert vcall(cur, tadm, "CLOSE_NOW", key, reason="RISK_ACCEPTED", until=today - dt.timedelta(days=1)) == \
        ("22023", "accept_until_past")
    assert vcall(cur, tadm, "CLOSE_NOW", key, reason="RISK_ACCEPTED", until=today + dt.timedelta(days=91)) == \
        ("22023", "accept_until_too_far")
    assert vcall(cur, tadm, "CLOSE_NOW", key, reason="FIXED", until=today + dt.timedelta(days=5)) == \
        ("22023", "accept_until_unexpected")
    ok(vcall(cur, tadm, "CLOSE_NOW", key, reason="RISK_ACCEPTED", until=today + dt.timedelta(days=90)))
    c = vcase(cur, key)
    assert (c["close_reason"], c["accepted_until"], c["av_status"]) == ("RISK_ACCEPTED", today + dt.timedelta(days=90), "ACCEPTED_RISK")
    # 제안 → 분석가는 종료 불가, 다른 관리자가 날짜와 함께
    key2 = new_vuln(cur, "HIGH")
    ok(vcall(cur, tan, "PROPOSE_CLOSE", key2, reason="RISK_ACCEPTED"))
    assert vcall(cur, tan, "CLOSE", key2) == ("42501", "risk_accept_admin_only")
    assert vcall(cur, tadm, "CLOSE", key2) == ("22023", "accept_until_required")
    ok(vcall(cur, tadm2, "CLOSE", key2, until=today + dt.timedelta(days=1)))
    # 중복은 취약점에 없다
    key3 = new_vuln(cur)
    assert vcall(cur, tan, "CLOSE_NOW", key3, reason="DUPLICATE") == ("22023", "reason_invalid")
    assert vcall(cur, tan, "PROPOSE_CLOSE", key3, reason="FIXED") == ("22023", "reason_invalid")


def test_false_positive_status_value_and_risk_score(su):
    """오탐은 FALSE_POSITIVE 로 — PATCHED 가 아니다. 위험 점수(OPEN 만 셈)에서 빠진다."""
    cur = su.cursor()
    _, ta = user(cur, "ANALYST")
    key = new_vuln(cur, "MEDIUM")
    cur.execute("SELECT open_vuln_count FROM vw_asset_risk_score WHERE asset_id = %s", (key[0],))
    before = cur.fetchone()[0]
    ok(vcall(cur, ta, "CLOSE_NOW", key, reason="FALSE_POSITIVE"))
    assert vcase(cur, key)["av_status"] == "FALSE_POSITIVE"
    cur.execute("SELECT open_vuln_count FROM vw_asset_risk_score WHERE asset_id = %s", (key[0],))
    assert cur.fetchone()[0] == before - 1


def test_version_conflict_replay_and_direct_writes(su):
    cur = su.cursor()
    me, tok = user(cur, "ANALYST")
    key = new_vuln(cur)
    assert vcall(cur, tok, "CLAIM", key, ver=99) == ("EV409", "version_conflict")
    ok(vcall(cur, tok, "CLAIM", key))
    ok(vcall(cur, tok, "START", key))
    req = str(uuid.uuid4())
    r1 = ok(vcall(cur, tok, "RESPOND", key, req=req))
    r2 = ok(vcall(cur, tok, "RESPOND", key, req=req, ver=1))          # 재전송: 옛 버전이어도 처음 결과
    assert r1["response_id"] == r2["response_id"] and r2["replayed"] is True
    cur.execute("SELECT count(*) FROM vuln_case_responses WHERE asset_id = %s AND vuln_id = %s", key)
    assert cur.fetchone()[0] == 1
    _, tok2 = user(cur, "ANALYST")
    assert vcall(cur, tok2, "RESPOND", key, req=req) in (("22023", "request_id_reused"), ("42501", "not_assignee"))
    for st in ("UPDATE vuln_cases SET state = 'CLOSED'", "INSERT INTO vuln_case_history (asset_id, vuln_id, action, to_state, severity) VALUES (1,1,'CLOSE','CLOSED','LOW')",
               "INSERT INTO vuln_case_responses (asset_id, vuln_id, app_user_id, action_taken, client_request_id) VALUES (1,1,1,'x',gen_random_uuid())",
               "UPDATE asset_vulnerabilities SET status = 'PATCHED'"):
        cur.execute("SAVEPOINT w")
        cur.execute("SET LOCAL ROLE svc_api")
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute(st)
        cur.execute("ROLLBACK TO SAVEPOINT w")
    # 사람용 role(security_admin, 전체 권한)이 직접 바꿔도 처리 상태와 어긋나는 값은 거부
    cur.execute("SAVEPOINT w")
    cur.execute("SET LOCAL ROLE security_admin")
    with pytest.raises(psycopg2.errors.ObjectNotInPrerequisiteState):
        cur.execute("UPDATE asset_vulnerabilities SET status = 'PATCHED' WHERE asset_id = %s AND vuln_id = %s", key)
    cur.execute("ROLLBACK TO SAVEPOINT w")
    # 이력·조치는 추가만
    for st in ("UPDATE vuln_case_history SET note = 'x'", "DELETE FROM vuln_case_responses"):
        cur.execute("SAVEPOINT w")
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute(st)
        cur.execute("ROLLBACK TO SAVEPOINT w")


def test_auto_unassign_on_user_and_asset_change(su):
    cur = su.cursor()
    d, td = user(cur, "DEPT_USER")
    _, ta = user(cur, "ANALYST")
    key = new_vuln(cur)
    ok(vcall(cur, ta, "ASSIGN", key, assignee=d))
    ok(vcall(cur, td, "START", key))
    cur.execute("UPDATE app_users SET department = %s WHERE user_id = %s", (OTHER_DEPT, d))
    c = vcase(cur, key)
    assert (c["state"], c["assignee_user_id"]) == ("NEW", None)
    assert vhistory(cur, key)[-1][0] == "AUTO_UNASSIGN" and vhistory(cur, key)[-1][4] == "assignee_department_changed"
    # 자산 부서가 바뀌면
    d2, _ = user(cur, "DEPT_USER")
    ok(vcall(cur, ta, "ASSIGN", key, assignee=d2))
    cur.execute("UPDATE assets SET department = %s WHERE asset_id = %s", (OTHER_DEPT, key[0]))
    assert vcase(cur, key)["state"] == "NEW"
    assert vhistory(cur, key)[-1][4] == "asset_department_changed"


def test_dept_user_sees_names_only_of_own_department(su):
    cur = su.cursor()
    d, td = user(cur, "DEPT_USER", name="부서 담당")
    a, ta = user(cur, "ANALYST", name="분석가 갑")
    stranger, _ = user(cur, "ANALYST", name="모르는 사람")
    key = new_vuln(cur)
    ok(vcall(cur, ta, "ASSIGN", key, assignee=d))
    cur.execute("SET LOCAL ROLE svc_api")
    cur.execute("SELECT set_config('app.session', %s, true)", (td,))
    cur.execute("SELECT user_id, display_name FROM fn_vcase_user_names(%s)", ([d, a, stranger],))
    got = dict(cur.fetchall())
    cur.execute("RESET ROLE")
    assert got == {d: "부서 담당", a: "분석가 갑"}


# ---------------------------------------------------------------------------
# 3. 재발견
# ---------------------------------------------------------------------------
def test_redetect_after_fix_reopens_with_new_deadline(su):
    cur = su.cursor()
    _, ta = user(cur, "ANALYST")
    key = new_vuln(cur, "HIGH")
    ok(vcall(cur, ta, "CLAIM", key)); ok(vcall(cur, ta, "START", key)); ok(vcall(cur, ta, "RESPOND", key))
    _, tb = user(cur, "ANALYST")
    ok(vcall(cur, ta, "REQUEST_REVIEW", key)); ok(vcall(cur, tb, "CLOSE", key))
    cur.execute("UPDATE vuln_cases SET cycle_opened_at = now() - interval '40 days', due_date = current_date - 10 "
                "WHERE asset_id = %s AND vuln_id = %s", key)                          # (종료 건 — 다시 열릴 때 새로 센다)
    import_scan(cur, key, "관측값")
    c = vcase(cur, key)
    assert (c["state"], c["av_status"], c["assignee_user_id"]) == ("NEW", "OPEN", None)
    assert c["due_date"] == kst_today(cur) + dt.timedelta(days=30)
    h = vhistory(cur, key)[-1]
    assert (h[0], h[4], h[3]) == ("AUTO_REOPEN", "redetected_after_fix", None)


def test_redetect_false_positive_kept_unless_detail_changed(su):
    cur = su.cursor()
    _, ta = user(cur, "ANALYST")
    key = new_vuln(cur, "LOW", detail="PermitRootLogin yes")
    ok(vcall(cur, ta, "CLOSE_NOW", key, reason="FALSE_POSITIVE"))
    run = import_scan(cur, key, "PermitRootLogin yes")
    c = vcase(cur, key)
    assert (c["state"], c["close_reason"], c["av_status"], c["last_scan_run_id"]) == ("CLOSED", "FALSE_POSITIVE", "FALSE_POSITIVE", run)
    assert vhistory(cur, key)[-1][0] == "REDETECTED" and vhistory(cur, key)[-1][4] == "false_positive_kept"
    import_scan(cur, key, "PermitRootLogin without-password")                        # 관측값이 달라짐 → 다시 열림
    c = vcase(cur, key)
    assert (c["state"], c["av_status"]) == ("NEW", "OPEN")
    assert vhistory(cur, key)[-1][4] == "redetected_detail_changed"


def test_redetect_risk_accepted_kept_and_open_keeps_deadline(su):
    cur = su.cursor()
    _, tadm = user(cur, "ADMIN")
    _, ta = user(cur, "ANALYST")
    key = new_vuln(cur, "MEDIUM")
    ok(vcall(cur, tadm, "CLOSE_NOW", key, reason="RISK_ACCEPTED", until=kst_today(cur) + dt.timedelta(days=30)))
    import_scan(cur, key, "다른 값")
    c = vcase(cur, key)
    assert (c["state"], c["av_status"]) == ("CLOSED", "ACCEPTED_RISK")
    assert vhistory(cur, key)[-1][4] == "risk_accepted_kept"
    # 처리 중: 상태·기한 그대로, 이력 없음
    key2 = new_vuln(cur, "HIGH")
    ok(vcall(cur, ta, "CLAIM", key2)); ok(vcall(cur, ta, "START", key2))
    cur.execute("UPDATE vuln_cases SET due_date = current_date + 3 WHERE asset_id = %s AND vuln_id = %s", key2)
    before = vcase(cur, key2)
    n_hist = len(vhistory(cur, key2))
    import_scan(cur, key2, "또 발견")
    after = vcase(cur, key2)
    assert (after["state"], after["due_date"], after["cycle_opened_at"]) == ("IN_PROGRESS", before["due_date"], before["cycle_opened_at"])
    assert len(vhistory(cur, key2)) == n_hist and after["last_seen_at"] is not None


def test_same_scan_reimport_and_old_import_shape(su):
    """같은 리포트를 다시 넣으면(같은 회차) 아무것도 바뀌지 않는다. 옛 가져오기 코드(상태 PATCHED→OPEN)도 새 회차면 규칙대로."""
    cur = su.cursor()
    _, ta = user(cur, "ANALYST")
    key = new_vuln(cur, "LOW")
    run = import_scan(cur, key, "v")
    ok(vcall(cur, ta, "CLOSE_NOW", key, reason="FIXED"))
    cur.execute("SET LOCAL ROLE svc_kisa_import")
    cur.execute("INSERT INTO asset_vulnerabilities (asset_id, vuln_id, status, scan_run_id, observed_detail) VALUES (%s, %s, 'OPEN', %s, 'v') "
                "ON CONFLICT (asset_id, vuln_id) DO UPDATE SET detected_date = CURRENT_DATE, scan_run_id = EXCLUDED.scan_run_id",
                (*key, run))
    cur.execute("RESET ROLE")
    assert vcase(cur, key)["state"] == "CLOSED"
    with pytest.raises(psycopg2.errors.ObjectNotInPrerequisiteState):              # 같은 회차에 상태만 바꾸려 하면 거부
        cur.execute("SAVEPOINT o")
        cur.execute("UPDATE asset_vulnerabilities SET status = 'OPEN' WHERE asset_id = %s AND vuln_id = %s", key)
    cur.execute("ROLLBACK TO SAVEPOINT o")
    cur.execute("INSERT INTO scan_runs (tool, target_asset_id, target_hostname, scanned_at, total_checks, cnt_good, cnt_vuln, cnt_na) "
                "VALUES ('pytest', %s, 'h', clock_timestamp(), 1, 0, 1, 0) RETURNING scan_run_id", (key[0],))
    run2 = cur.fetchone()[0]
    cur.execute("SET LOCAL ROLE svc_kisa_import")
    cur.execute("INSERT INTO asset_vulnerabilities (asset_id, vuln_id, status, scan_run_id) VALUES (%s, %s, 'OPEN', %s) "
                "ON CONFLICT (asset_id, vuln_id) DO UPDATE SET status = CASE WHEN asset_vulnerabilities.status = 'PATCHED' "
                "THEN 'OPEN' ELSE asset_vulnerabilities.status END, scan_run_id = EXCLUDED.scan_run_id", (*key, run2))
    cur.execute("RESET ROLE")
    assert (vcase(cur, key)["state"], vcase(cur, key)["av_status"]) == ("NEW", "OPEN")


def test_not_in_later_scan_is_reference_only(su):
    cur = su.cursor()
    _, ta = user(cur, "ANALYST")
    key = new_vuln(cur)
    run = import_scan(cur, key, "v")
    cur.execute("INSERT INTO scan_runs (tool, target_asset_id, target_hostname, scanned_at, total_checks, cnt_good, cnt_vuln, cnt_na) "
                "VALUES ('pytest', %s, 'h', clock_timestamp() + interval '1 hour', 1, 1, 0, 0)", (key[0],))
    cur.execute("SET LOCAL ROLE svc_api")
    cur.execute("SELECT set_config('app.session', %s, true)", (ta,))
    cur.execute("SELECT fn_vcase_missing_since(%s, %s)", (key[0], run))
    assert cur.fetchone()[0] is not None
    cur.execute("RESET ROLE")
    assert vcase(cur, key)["state"] == "NEW"                                         # 닫지 않는다


# ---------------------------------------------------------------------------
# 4. 기한
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("sev", ["CRITICAL", "HIGH", "MEDIUM", "LOW"])
def test_vuln_deadline_by_severity(su, sev):
    cur = su.cursor()
    key = new_vuln(cur, sev)
    c = vcase(cur, key)
    assert c["due_period_days"] == PERIOD[sev] and c["due_tier"] == sev and c["due_epss_bump"] is False
    assert c["due_date"] == kst_today(cur) + dt.timedelta(days=PERIOD[sev])


@pytest.mark.parametrize("pct,bumped", [(0.9499, False), (0.95, True)])
def test_epss_boundary(su, pct, bumped):
    cur = su.cursor()
    for sev, up in (("LOW", "MEDIUM"), ("MEDIUM", "HIGH"), ("HIGH", "CRITICAL"), ("CRITICAL", "CRITICAL")):
        c = vcase(cur, new_vuln(cur, sev, epss=pct))
        want = up if bumped else sev
        assert (c["due_tier"], c["due_period_days"]) == (want, PERIOD[want]), (sev, pct)


def test_deadline_only_shrinks_and_epss_flapping_records_once(su):
    cur = su.cursor()
    key = new_vuln(cur, "HIGH", epss=0.5)
    cur.execute("SELECT cve_id FROM vulnerabilities WHERE vuln_id = %s", (key[1],))
    cve = cur.fetchone()[0]
    today = kst_today(cur)
    assert vcase(cur, key)["due_date"] == today + dt.timedelta(days=30)
    for pct in (0.96, 0.94, 0.97, 0.93, 0.951):                                     # 경계 근처에서 오르내림
        cur.execute("UPDATE nvd_cve_details SET epss_percentile = %s WHERE cve_id = %s", (pct, cve))
    c = vcase(cur, key)
    assert (c["due_date"], c["due_tier"], c["due_epss_bump"]) == (today + dt.timedelta(days=7), "CRITICAL", True)
    shrinks = [h for h in vhistory(cur, key) if h[0] == "DEADLINE_SHORTENED"]
    assert len(shrinks) == 1 and shrinks[0][4] == "epss_changed"
    # 등급이 내려가도 늘어나지 않는다
    cur.execute("UPDATE vulnerabilities SET severity = 'LOW' WHERE vuln_id = %s", (key[1],))
    cur.execute("UPDATE nvd_cve_details SET epss_percentile = 0.1 WHERE cve_id = %s", (cve,))
    assert vcase(cur, key)["due_date"] == today + dt.timedelta(days=7)
    # 지금 기한이 더 이르면 줄인 날 + 짧은 기간보다 이른 쪽을 유지: min(지금 기한, 바뀐 날 + 기간)
    key2 = new_vuln(cur, "MEDIUM")
    cur.execute("UPDATE vuln_cases SET due_date = %s WHERE asset_id = %s AND vuln_id = %s", (today + dt.timedelta(days=3), *key2))
    cur.execute("UPDATE vulnerabilities SET severity = 'HIGH' WHERE vuln_id = %s", (key2[1],))
    c2 = vcase(cur, key2)
    assert (c2["due_date"], c2["due_period_days"]) == (today + dt.timedelta(days=3), 30)
    assert not [h for h in vhistory(cur, key2) if h[0] == "DEADLINE_SHORTENED"]
    cur.execute("UPDATE vulnerabilities SET severity = 'CRITICAL' WHERE vuln_id = %s", (key2[1],))     # 7일 > 3일 → 그대로
    assert vcase(cur, key2)["due_date"] == today + dt.timedelta(days=3)


def test_kst_midnight_boundary(su):
    cur = su.cursor()
    cur.execute("SET LOCAL TimeZone = 'UTC'")                                         # 세션 시간대와 무관
    key = new_vuln(cur, "CRITICAL")
    for start, want in (("2026-12-28 23:59:59+09", "2027-01-04"), ("2026-12-29 00:00:00+09", "2027-01-05"),
                        ("2026-12-28 14:59:59+00", "2027-01-04"), ("2026-12-28 15:00:00+00", "2027-01-05")):
        cur.execute("SELECT due_date FROM fn_vcase_due(%s, %s::timestamptz)", (key[1], start))
        assert str(cur.fetchone()[0]) == want, start
    cur.execute("SELECT fn_vuln_due_end('2027-01-04') = '2027-01-05 00:00:00+09'::timestamptz")
    assert cur.fetchone()[0]
    # 기한 날 23:59:59 KST 는 아직 아님, 다음 날 00:00 부터 초과
    cur.execute("SELECT fn_vuln_due_end('2027-01-04') <= '2027-01-04 23:59:59+09'::timestamptz, "
                "fn_vuln_due_end('2027-01-04') <= '2027-01-05 00:00:00+09'::timestamptz")
    assert cur.fetchone() == (False, True)


def test_reopen_restarts_cycle_and_close_records_on_time(su):
    cur = su.cursor()
    _, ta = user(cur, "ANALYST")
    key = new_vuln(cur, "LOW")
    ok(vcall(cur, ta, "CLOSE_NOW", key, reason="FIXED"))
    assert vhistory(cur, key)[-1][6] is True                                          # 기한 안에 끝냄
    cur.execute("UPDATE vuln_cases SET cycle_opened_at = now() - interval '300 days' WHERE asset_id = %s AND vuln_id = %s", key)
    ok(vcall(cur, ta, "REOPEN", key))
    c = vcase(cur, key)
    assert c["due_date"] == kst_today(cur) + dt.timedelta(days=180)
    cur.execute("SELECT now() - %s < interval '1 second'", (c["cycle_opened_at"],))
    assert cur.fetchone()[0]
    # 배정·재배정·돌려보내기로는 기한이 바뀌지 않는다
    a2, _ = user(cur, "ANALYST")
    due = c["due_date"]
    ok(vcall(cur, ta, "CLAIM", key)); ok(vcall(cur, ta, "ASSIGN", key, assignee=a2))
    assert vcase(cur, key)["due_date"] == due
    # 초과한 뒤 종료하면 on_time = false
    cur.execute("UPDATE vuln_cases SET due_date = current_date - 2 WHERE asset_id = %s AND vuln_id = %s", key)
    ok(vcall(cur, ta, "CLOSE_NOW", key, reason="FALSE_POSITIVE"))
    assert vhistory(cur, key)[-1][6] is False


def test_preexisting_rows_count_from_apply_date(su):
    """V055 이전부터 있던 자산×취약점(시드 데이터, 2025년 발견)은 적용일부터 센다 — 한꺼번에 초과로 잡히지 않는다."""
    cur = su.cursor()
    cur.execute("""SELECT count(*), count(*) FILTER (WHERE c.due_date = fn_kst_date(c.cycle_opened_at) + c.due_period_days),
                          count(*) FILTER (WHERE fn_vuln_due_end(c.due_date) <= now()),
                          count(*) FILTER (WHERE c.first_seen_on = av.detected_date)
                   FROM vuln_cases c JOIN asset_vulnerabilities av USING (asset_id, vuln_id)
                   JOIN schema_migrations m ON m.version = '055'
                   WHERE c.state <> 'CLOSED' AND c.cycle_opened_at <= m.applied_at AND av.detected_date < '2026-01-01'""")
    n, from_apply, overdue, first = cur.fetchone()
    assert n > 0 and from_apply == n and overdue == 0 and first == n
    cur.execute("""SELECT count(*), count(*) FILTER (WHERE h.action = 'LEGACY_EXPIRY_SET'
                          AND c.accepted_until = fn_kst_date(m.applied_at) + 90)
                   FROM vuln_cases c JOIN schema_migrations m ON m.version = '055'
                   LEFT JOIN vuln_case_history h USING (asset_id, vuln_id)
                   WHERE c.legacy AND c.close_reason = 'RISK_ACCEPTED'""")
    total, ok_ = cur.fetchone()
    assert total > 0 and ok_ == total


def test_event_deadlines(su):
    cur = su.cursor()
    _, ta = user(cur, "ANALYST")
    eid = new_event(cur, "CRITICAL")
    c = ecase(cur, eid)
    assert c["has_deadline"] and c["due_period"] == dt.timedelta(days=1)
    cur.execute("SELECT %s - now()", (c["due_at"],))
    assert cur.fetchone()[0] == dt.timedelta(days=1)
    # 합성 · 예시(3-1: 출처 종류가 COLLECTED 가 아님) · 흐름 밖(처음부터 IN_PROGRESS) · V055 이전 이벤트는 기한 없음
    cur.execute("SELECT asset_id FROM assets WHERE department = %s LIMIT 1", (DEPT,))
    aid = cur.fetchone()[0]
    cur.execute("SELECT event_type_name FROM event_types LIMIT 1")
    et = cur.fetchone()[0]
    for desc, status, src in (("[SIM] 합성", "OPEN", "synthetic_generator"), ("손으로 쓴 예시", "OPEN", "example_seed"),
                              ("[SIM] 처럼 보이지만 수집", "IN_PROGRESS", "pytest_collected")):
        cur.execute("INSERT INTO security_events (asset_id, event_type, severity, status, description, detected_at, source_code) "
                    "VALUES (%s, %s, 'CRITICAL', %s, %s, now(), %s) RETURNING event_id", (aid, et, status, desc, src))
        assert ecase(cur, cur.fetchone()[0])["has_deadline"] is False, desc
    cur.execute("SELECT count(*), count(*) FILTER (WHERE c.has_deadline) FROM event_cases c JOIN security_events e USING (event_id) "
                "WHERE e.detected_at < '2026-01-01'")                               # 마이그레이션 시드(손으로 쓴 예시 42건 중 일부)
    seeded, with_deadline = cur.fetchone()
    assert seeded > 0 and with_deadline == 0
    # 등급이 낮아지면 그대로, 높아지면 줄어듦(이력)
    e2 = new_event(cur, "LOW")
    due0 = ecase(cur, e2)["due_at"]
    cur.execute("UPDATE security_events SET severity = 'MEDIUM' WHERE event_id = %s", (e2,))
    cur.execute("UPDATE security_events SET severity = 'LOW' WHERE event_id = %s", (e2,))
    c2 = ecase(cur, e2)
    cur.execute("SELECT %s - now()", (c2["due_at"],))
    assert cur.fetchone()[0] == dt.timedelta(days=7) and c2["due_at"] < due0
    cur.execute("SELECT count(*) FROM event_case_history WHERE event_id = %s AND action = 'DEADLINE_SHORTENED'", (e2,))
    assert cur.fetchone()[0] == 1
    # 종료 → on_time, 다시 열면 새 회차
    ok(ecall(cur, ta, "CLOSE_NOW", e2, reason="FALSE_POSITIVE"))
    cur.execute("SELECT on_time, due_at FROM event_case_history WHERE event_id = %s AND action = 'CLOSE_NOW'", (e2,))
    assert cur.fetchone() == (True, c2["due_at"])
    cur.execute("UPDATE event_cases SET cycle_opened_at = now() - interval '30 days', due_at = now() - interval '16 days' "
                "WHERE event_id = %s", (e2,))
    ok(ecall(cur, ta, "REOPEN", e2))
    c3 = ecase(cur, e2)
    cur.execute("SELECT %s - now(), %s = now()", (c3["due_at"], c3["cycle_opened_at"]))
    assert cur.fetchone() == (dt.timedelta(days=14), True)
    # 기한을 넘겨 종료
    cur.execute("UPDATE event_cases SET due_at = now() - interval '1 minute' WHERE event_id = %s", (e2,))
    ok(ecall(cur, ta, "CLOSE_NOW", e2, reason="FALSE_POSITIVE"))
    cur.execute("SELECT on_time FROM event_case_history WHERE event_id = %s AND action = 'CLOSE_NOW' ORDER BY history_id DESC LIMIT 1", (e2,))
    assert cur.fetchone()[0] is False
    # SIM 이벤트를 닫아도 on_time 은 없음
    cur.execute("SELECT count(*) FROM event_case_history h JOIN event_cases c USING (event_id) WHERE NOT c.has_deadline "
                "AND h.on_time IS NOT NULL")
    assert cur.fetchone()[0] == 0


# ---------------------------------------------------------------------------
# 5. 잡: 위험 수용 만료 · 요약
# ---------------------------------------------------------------------------
def test_acceptance_expiry_idempotent_and_late(su):
    cur = su.cursor()
    adm, _ = user(cur, "ADMIN")
    keys = [new_vuln(cur, "HIGH") for _ in range(2)]
    for k in keys:                                                                    # 2027-02-10 까지 위험 수용
        vset_state(cur, k, "CLOSED", None, adm, "RISK_ACCEPTED")
        cur.execute("UPDATE vuln_cases SET accepted_until = %s WHERE asset_id = %s AND vuln_id = %s", (dt.date(2027, 2, 10), *k))
    # 마지막 날 23:59 KST 는 아직
    cur.execute("SELECT fn_vcase_expire_acceptances('2027-02-10 23:59:59+09')")
    assert cur.fetchone()[0] == 0
    # 다음 날 00:00:01 에 하나, 닷새 늦게 다른 것 — 둘 다 새 회차는 만료 시각(02-11 00:00 KST)부터
    cur.execute("SELECT fn_vcase_expire_acceptances('2027-02-11 00:00:01+09')")
    assert cur.fetchone()[0] == 2
    cur.execute("SELECT fn_vcase_expire_acceptances('2027-02-16 09:00:00+09')")
    assert cur.fetchone()[0] == 0                                                     # 두 번 돌려도 같음
    for k in keys:
        c = vcase(cur, k)
        assert (c["state"], c["av_status"], c["accepted_until"]) == ("NEW", "OPEN", None)
        assert c["cycle_opened_at"] == dt.datetime(2027, 2, 11, tzinfo=KST)
        assert c["due_date"] == dt.date(2027, 2, 11) + dt.timedelta(days=30)
        h = vhistory(cur, k)[-1]
        assert (h[0], h[4]) == ("AUTO_REOPEN", "risk_acceptance_expired")


def _digest(cur, limit=5):
    cur.execute("SELECT fn_deadline_digest_claim(%s)", (limit,))
    return cur.fetchone()[0]


def test_digest_once_per_day_nothing_and_retry(su):
    cur = su.cursor()
    cur.execute("DELETE FROM alert_log WHERE alert_type = 'DEADLINE_DIGEST'")
    d0 = _digest(cur)
    assert d0["status"] == "nothing"                                                  # 해당 없음 → 보내지 않음, 기록도 없음
    cur.execute("SELECT count(*) FROM alert_log WHERE alert_type = 'DEADLINE_DIGEST'")
    assert cur.fetchone()[0] == 0
    k1 = new_vuln(cur, "HIGH")
    cur.execute("UPDATE vuln_cases SET due_date = current_date - 3 WHERE asset_id = %s AND vuln_id = %s", k1)   # 초과
    k2 = new_vuln(cur, "LOW")
    cur.execute("UPDATE vuln_cases SET due_date = fn_kst_date(now()) WHERE asset_id = %s AND vuln_id = %s", k2)  # 오늘 끝
    eid = new_event(cur, "CRITICAL")                                                  # 1일 → 24시간 안
    cur.execute("UPDATE event_cases SET due_at = now() + interval '23 hours' WHERE event_id = %s", (eid,))
    d1 = _digest(cur, 2)
    assert d1["status"] == "claimed"
    assert d1["counts"] == {"event_overdue": 0, "event_soon": 1, "vuln_overdue": 1, "vuln_soon": 1}
    assert len(d1["top"]) == 2 and d1["top"][0]["overdue"] is True                    # 급한 순서
    for t in d1["top"]:
        assert set(t) == {"kind", "ref", "asset_name", "severity", "due", "overdue"}   # IP 없음
    # 못 보냈으면(채널 없음) 다시 맡을 수 있다 — 같은 기록
    d2 = _digest(cur)
    assert d2["status"] == "claimed" and d2["alert_id"] == d1["alert_id"]
    cur.execute("SELECT fn_deadline_digest_mark(%s, %s)", (d1["alert_id"], ["discord"]))
    assert _digest(cur)["status"] == "already_sent"                                  # 하루 1건
    cur.execute("SELECT count(*), max(channels::text) FROM alert_log WHERE alert_type = 'DEADLINE_DIGEST'")
    assert cur.fetchone() == (1, "{discord}")


def test_svc_deadline_role_is_minimal(su):
    cur = su.cursor()
    cur.execute("SELECT rolsuper, rolbypassrls, rolcanlogin FROM pg_roles WHERE rolname = 'svc_deadline'")
    assert cur.fetchone() == (False, False, True)
    cur.execute("SAVEPOINT r")
    cur.execute("SET LOCAL ROLE svc_deadline")
    cur.execute("SELECT fn_deadline_refresh()")
    assert set(cur.fetchone()[0]) == {"expired", "shortened"}
    cur.execute("SELECT fn_deadline_digest_claim(5)")
    cur.execute("ROLLBACK TO SAVEPOINT r")
    for st in ("SELECT count(*) FROM vuln_cases", "SELECT count(*) FROM security_events", "UPDATE alert_log SET channels = '{}'",
               "SELECT fn_vcase_expire_acceptances(now())", "SELECT fn_vcase_claim(1, 1, 1)",
               "UPDATE deadline_policy SET period = interval '1 day'"):
        cur.execute("SAVEPOINT r")
        cur.execute("SET LOCAL ROLE svc_deadline")
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute(st)
        cur.execute("ROLLBACK TO SAVEPOINT r")


def test_policy_changes_are_audited_and_api_cannot_change(su):
    cur = su.cursor()
    cur.execute("SELECT count(*) FROM audit_log WHERE table_name = 'deadline_policy'")
    n0 = cur.fetchone()[0]
    cur.execute("UPDATE deadline_policy SET period = interval '5 days' WHERE kind = 'VULN' AND severity = 'CRITICAL'")
    cur.execute("SELECT count(*), max(row_pk) FROM audit_log WHERE table_name = 'deadline_policy'")
    assert cur.fetchone() == (n0 + 1, "VULN:CRITICAL")
    with pytest.raises(psycopg2.errors.CheckViolation):
        cur.execute("SAVEPOINT p")
        cur.execute("UPDATE deadline_policy SET period = interval '36 hours' WHERE kind = 'VULN' AND severity = 'HIGH'")
    cur.execute("ROLLBACK TO SAVEPOINT p")
    cur.execute("SET LOCAL ROLE svc_api")
    for st in ("UPDATE deadline_policy SET period = interval '1 day'", "SELECT * FROM deadline_settings"):
        cur.execute("SAVEPOINT p")
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute(st)
        cur.execute("ROLLBACK TO SAVEPOINT p")


def test_audit_chain_and_real_user(su):
    cur = su.cursor()
    me, ta = user(cur, "ANALYST")
    key = new_vuln(cur)
    ok(vcall(cur, ta, "CLAIM", key))
    cur.execute("SELECT app_user_id, row_pk FROM audit_log WHERE table_name = 'vuln_cases' ORDER BY audit_id DESC LIMIT 1")
    assert cur.fetchone() == (me, f"{key[0]}:{key[1]}")
    cur.execute("SELECT count(*) FROM fn_verify_audit_chain()")
    assert cur.fetchone()[0] == 0


def test_status_never_diverges(su):
    """어떤 경로로 바꿔도(흐름·재발견·만료·자동 해제) asset_vulnerabilities.status 와 처리 상태가 어긋나지 않는다 — 전체 검사."""
    cur = su.cursor()
    _, tadm = user(cur, "ADMIN")
    for sev in ("LOW", "MEDIUM"):
        k = new_vuln(cur, sev)
        ok(vcall(cur, tadm, "CLOSE_NOW", k, reason="RISK_ACCEPTED", until=kst_today(cur) + dt.timedelta(days=3)))
        import_scan(cur, k, "x")
        cur.execute("SELECT fn_vcase_expire_acceptances(now() + interval '10 days')")
    cur.execute("SELECT count(*) FROM asset_vulnerabilities av JOIN vuln_cases c USING (asset_id, vuln_id) "
                "WHERE fn_vcase_av_status(c.state, c.close_reason) <> av.status")
    assert cur.fetchone()[0] == 0
    cur.execute("SELECT count(*) FROM asset_vulnerabilities av WHERE NOT EXISTS "
                "(SELECT 1 FROM vuln_cases c WHERE c.asset_id = av.asset_id AND c.vuln_id = av.vuln_id)")
    assert cur.fetchone()[0] == 0
