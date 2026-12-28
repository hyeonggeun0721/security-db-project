"""
2-3 이벤트 처리 흐름 DB (V054) — 스크래치 DB 에서만.
su(슈퍼유저) 트랜잭션 안에서 사용자·세션·이벤트를 만들고, SET LOCAL ROLE svc_api + app.session 으로 fn_case_* 를 부른 뒤
테스트 끝에 rollback 한다. 한 시험 안에서 여러 동작을 시험할 때는 세이브포인트로 되돌린다.
"""
import hashlib
import secrets
import uuid

import psycopg2
import pytest

PHC = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2g"   # 형식만 맞춘 가짜
DEPT, OTHER_DEPT = "개발팀", "인프라팀"
ROLES = ("ADMIN", "ANALYST", "MANAGER", "DEPT_USER")
STATES = ("NEW", "ASSIGNED", "IN_PROGRESS", "PENDING_REVIEW", "CLOSED")
ACTIONS = ("ASSIGN", "CLAIM", "START", "RESPOND", "REQUEST_REVIEW", "PROPOSE_CLOSE", "CLOSE", "CLOSE_NOW",
           "SEND_BACK", "REOPEN")
STATUS = {"NEW": "OPEN", "ASSIGNED": "IN_PROGRESS", "IN_PROGRESS": "IN_PROGRESS", "PENDING_REVIEW": "IN_PROGRESS",
          "CLOSED": "RESOLVED"}


# ---------------------------------------------------------------------------
# 도우미
# ---------------------------------------------------------------------------
def user(cur, role, dept=None, *, active=True, name=None):
    """사용자 + 인증을 끝낸 세션. (user_id, 토큰)"""
    if role == "DEPT_USER" and dept is None:
        dept = DEPT
    cur.execute("INSERT INTO app_users (login_name, display_name, password_hash, role, department, is_active) "
                "VALUES (%s, %s, %s, %s, %s, %s) RETURNING user_id",
                (f"c_{role.lower()}_{secrets.token_hex(4)}", name or f"시험 {role}", PHC, role, dept, active))
    uid = cur.fetchone()[0]
    tok = secrets.token_urlsafe(32)
    cur.execute("INSERT INTO app_sessions (token_hash, user_id, created_at, expires_at, mfa_verified_at) "
                "VALUES (%s, %s, now(), now() + interval '1 hour', now())", (hashlib.sha256(tok.encode()).digest(), uid))
    return uid, tok


def new_event(cur, severity="LOW", dept=DEPT, status="OPEN"):
    cur.execute("SELECT asset_id FROM assets WHERE department = %s ORDER BY asset_id LIMIT 1", (dept,))
    asset = cur.fetchone()[0]
    cur.execute("SELECT event_type_name FROM event_types ORDER BY 1 LIMIT 1")
    etype = cur.fetchone()[0]
    cur.execute("INSERT INTO security_events (asset_id, event_type, severity, status, description, detected_at, source_code) "
                "VALUES (%s, %s, %s, %s, 'pytest 처리 흐름', now() - interval '2 hours', 'pytest_collected') RETURNING event_id",
                (asset, etype, severity, status))
    return cur.fetchone()[0]


def case(cur, eid):
    cur.execute("SELECT c.*, e.status AS event_status FROM event_cases c JOIN security_events e USING (event_id) "
                "WHERE event_id = %s", (eid,))
    cols = [d[0] for d in cur.description]
    return dict(zip(cols, cur.fetchone()))


def set_state(cur, eid, state, assignee=None, closer=None):
    """슈퍼유저로 처리 건을 원하는 상태로 놓는다(시험 준비)."""
    cur.execute("""UPDATE event_cases SET state = %(s)s, assignee_user_id = %(a)s, legacy = false,
                       review_kind = CASE WHEN %(s)s = 'PENDING_REVIEW' THEN 'COMPLETION' END,
                       proposed_reason = NULL, proposed_by = NULL, duplicate_of = NULL,
                       close_reason = CASE WHEN %(s)s = 'CLOSED' THEN 'FIXED' END,
                       closed_by = CASE WHEN %(s)s = 'CLOSED' THEN %(c)s::bigint END,
                       closed_at = CASE WHEN %(s)s = 'CLOSED' THEN now() END,
                       work_started_at = CASE WHEN %(s)s = 'IN_PROGRESS' THEN now() - interval '1 minute' END
                   WHERE event_id = %(e)s""", {"s": state, "a": assignee, "c": closer, "e": eid})


def version(cur, eid):
    cur.execute("SELECT version FROM event_cases WHERE event_id = %s", (eid,))
    return cur.fetchone()[0]


def call(cur, tok, action, eid, *, ver=None, assignee=None, reason=None, note="사유", dup=None, text="조치함",
         req=None, keep=True):
    """svc_api + 세션으로 동작 하나. ('ok', 결과 jsonb) 또는 (SQLSTATE, 메시지). keep=False 면 결과를 되돌린다."""
    if ver is None:
        ver = version(cur, eid)
    sqls = {
        "ASSIGN": ("SELECT fn_case_assign(%s, %s, %s, %s)", (eid, assignee, ver, None)),
        "CLAIM": ("SELECT fn_case_claim(%s, %s)", (eid, ver)),
        "START": ("SELECT fn_case_start(%s, %s)", (eid, ver)),
        "RESPOND": ("SELECT fn_case_respond(%s, %s, %s, %s)", (eid, text, req or str(uuid.uuid4()), ver)),
        "REQUEST_REVIEW": ("SELECT fn_case_request_review(%s, %s, %s)", (eid, ver, None)),
        "PROPOSE_CLOSE": ("SELECT fn_case_propose_close(%s, %s, %s, %s, %s)", (eid, reason or "FALSE_POSITIVE", note, dup, ver)),
        "CLOSE": ("SELECT fn_case_close(%s, %s, %s)", (eid, ver, None)),
        "CLOSE_NOW": ("SELECT fn_case_close_now(%s, %s, %s, %s, %s)", (eid, reason or "FALSE_POSITIVE", note, dup, ver)),
        "SEND_BACK": ("SELECT fn_case_send_back(%s, %s, %s)", (eid, note, ver)),
        "REOPEN": ("SELECT fn_case_reopen(%s, %s, %s, %s)", (eid, note, assignee, ver)),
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


def ok(r):
    assert r[0] == "ok", r
    return r[1]


def actions_for(cur, tok, eid):
    cur.execute("SET LOCAL ROLE svc_api")
    cur.execute("SELECT set_config('app.session', %s, true)", (tok,))
    cur.execute("SELECT fn_case_actions(%s)", (eid,))
    out = set(cur.fetchone()[0])
    cur.execute("RESET ROLE")
    return out


def history(cur, eid):
    cur.execute("SELECT action, from_state, to_state, actor_user_id, reason_code FROM event_case_history "
                "WHERE event_id = %s ORDER BY history_id", (eid,))
    return cur.fetchall()


# ---------------------------------------------------------------------------
# 1. 역할 4종 × 동작 10 × 상태 5 (+ 담당자 본인/다른 사람)
# ---------------------------------------------------------------------------
def expected(action, state, role, is_assignee):
    if role == "MANAGER":
        return False
    reviewer = role in ("ADMIN", "ANALYST")
    working = state in ("NEW", "ASSIGNED", "IN_PROGRESS")
    return {
        "ASSIGN": reviewer and working,
        "CLAIM": reviewer and state == "NEW",
        "START": is_assignee and state == "ASSIGNED",
        "RESPOND": is_assignee and state == "IN_PROGRESS",
        "REQUEST_REVIEW": is_assignee and state == "IN_PROGRESS",          # 조치 1건을 넣어 둠
        "PROPOSE_CLOSE": reviewer and working,
        "CLOSE": reviewer and state == "PENDING_REVIEW",                    # LOW, 완료 요청 → FIXED
        "CLOSE_NOW": reviewer and working,                                  # LOW, 부서 담당자 조치 없음
        "SEND_BACK": reviewer and state == "PENDING_REVIEW",
        "REOPEN": reviewer and state == "CLOSED",
    }[action]


TARGET = {"ASSIGN": "ASSIGNED", "CLAIM": "ASSIGNED", "START": "IN_PROGRESS", "REQUEST_REVIEW": "PENDING_REVIEW",
          "PROPOSE_CLOSE": "PENDING_REVIEW", "CLOSE": "CLOSED", "CLOSE_NOW": "CLOSED", "REOPEN": "NEW"}


@pytest.mark.parametrize("role", ROLES)
def test_role_action_state_matrix(su, role):
    cur = su.cursor()
    me, tok = user(cur, role)
    other, _ = user(cur, "ANALYST")
    target, _ = user(cur, "ANALYST")             # ASSIGN 대상(누구에게도 배정돼 있지 않은 사람)
    closer, _ = user(cur, "ADMIN")
    can_be_assignee = role != "MANAGER"
    table = []
    for state in STATES:
        for mine in (True, False):
            if mine and (state == "NEW" or not can_be_assignee):
                continue
            eid = new_event(cur)
            assignee = None if state == "NEW" else (me if mine else other)
            set_state(cur, eid, state, assignee, closer)
            if state == "IN_PROGRESS" and assignee is not None:
                cur.execute("INSERT INTO responses (event_id, app_user_id, action_taken, action_date, status) "
                            "VALUES (%s, %s, '미리 넣은 조치', now(), 'COMPLETED')", (eid, assignee))
            want = {a for a in ACTIONS if expected(a, state, role, mine)}
            assert actions_for(cur, tok, eid) == want, (role, state, mine)
            for a in ACTIONS:
                r = call(cur, tok, a, eid, assignee=target if a == "ASSIGN" else None, keep=True)
                allowed = r[0] == "ok"
                table.append((state, mine, a, allowed))
                assert allowed == (a in want), (role, state, "담당" if mine else "남", a, r)
                if allowed:
                    c = case(cur, eid)
                    want_state = TARGET.get(a, state)
                    if a == "SEND_BACK":
                        want_state = "IN_PROGRESS" if assignee else "NEW"
                    assert c["state"] == want_state, (a, c["state"])
                    assert c["event_status"] == STATUS[c["state"]]
                    assert c["version"] == version(cur, eid)
                else:
                    assert r[0] in ("42501", "55000"), (a, r)       # 권한 또는 상태 — 입력·충돌 오류가 아님
                    if role == "MANAGER":
                        assert r == ("42501", "read_only")
                # 다음 동작을 위해 되돌린다
                set_state(cur, eid, state, assignee, closer)
                cur.execute("UPDATE event_cases SET version = 1 WHERE event_id = %s", (eid,))
    assert table, "시험한 칸이 있어야 함"


def test_dept_user_other_department_is_not_found(su):
    cur = su.cursor()
    _, tok = user(cur, "DEPT_USER", OTHER_DEPT)
    eid = new_event(cur, dept=DEPT)
    for a in ACTIONS:
        assert call(cur, tok, a, eid, assignee=1) == ("P0002", "not_found"), a
    assert actions_for(cur, tok, eid) == set()


def test_no_session_is_not_found(su):
    cur = su.cursor()
    eid = new_event(cur)
    assert call(cur, "", "CLAIM", eid) == ("P0002", "not_found")
    assert call(cur, secrets.token_urlsafe(32), "CLAIM", eid) == ("P0002", "not_found")


# ---------------------------------------------------------------------------
# 2. 확인 규칙: HIGH·CRITICAL, 위험 수용, 부서 담당자 조치
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("sev", ["HIGH", "CRITICAL"])
def test_high_actor_cannot_close_own_work(su, sev):
    cur = su.cursor()
    a, ta = user(cur, "ANALYST")
    b, tb = user(cur, "ANALYST")
    eid = new_event(cur, sev)
    ok(call(cur, ta, "CLAIM", eid))
    ok(call(cur, ta, "START", eid))
    ok(call(cur, ta, "RESPOND", eid))
    ok(call(cur, ta, "REQUEST_REVIEW", eid))
    assert "CLOSE" not in actions_for(cur, ta, eid)
    assert call(cur, ta, "CLOSE", eid) == ("42501", "needs_other_reviewer")
    assert call(cur, ta, "CLOSE_NOW", eid) == ("55000", "state")
    ok(call(cur, tb, "CLOSE", eid))
    c = case(cur, eid)
    assert c["state"] == "CLOSED" and c["close_reason"] == "FIXED" and c["closed_by"] == b and c["event_status"] == "RESOLVED"


def test_high_proposer_cannot_close_own_proposal(su):
    cur = su.cursor()
    a, ta = user(cur, "ADMIN")
    _, tb = user(cur, "ANALYST")
    eid = new_event(cur, "HIGH")
    ok(call(cur, ta, "PROPOSE_CLOSE", eid, reason="FALSE_POSITIVE"))
    assert call(cur, ta, "CLOSE", eid) == ("42501", "needs_other_reviewer")
    ok(call(cur, tb, "CLOSE", eid))
    assert case(cur, eid)["close_reason"] == "FALSE_POSITIVE"


def test_reassign_does_not_launder_actor(su):
    """A 가 조치 → 재배정으로 B 가 이어서 완료 요청 → A 는 여전히 종료 불가(지금까지 조치한 사람 전부)."""
    cur = su.cursor()
    a, ta = user(cur, "ANALYST")
    b, tb = user(cur, "ANALYST")
    _, tc = user(cur, "ANALYST")
    eid = new_event(cur, "CRITICAL")
    ok(call(cur, ta, "CLAIM", eid))
    ok(call(cur, ta, "START", eid))
    ok(call(cur, ta, "RESPOND", eid))
    ok(call(cur, ta, "ASSIGN", eid, assignee=b))
    ok(call(cur, tb, "START", eid))
    ok(call(cur, tb, "RESPOND", eid))
    ok(call(cur, tb, "REQUEST_REVIEW", eid))
    assert call(cur, ta, "CLOSE", eid) == ("42501", "needs_other_reviewer")
    assert call(cur, tb, "CLOSE", eid) == ("42501", "needs_other_reviewer")
    # 돌려보내고 다시 열어도 기록은 남는다
    ok(call(cur, tc, "SEND_BACK", eid))
    ok(call(cur, tb, "RESPOND", eid))
    ok(call(cur, tb, "REQUEST_REVIEW", eid))
    ok(call(cur, tc, "CLOSE", eid))
    ok(call(cur, ta, "REOPEN", eid, assignee=a))
    ok(call(cur, ta, "PROPOSE_CLOSE", eid, reason="FALSE_POSITIVE"))
    assert call(cur, ta, "CLOSE", eid) == ("42501", "needs_other_reviewer")


def test_severity_judged_at_close_and_svc_api_cannot_lower_it(su):
    cur = su.cursor()
    _, ta = user(cur, "ANALYST")
    eid = new_event(cur, "LOW")
    ok(call(cur, ta, "CLAIM", eid))
    # 운영자가 등급을 올리면 그 순간의 값으로 판단
    cur.execute("UPDATE security_events SET severity = 'HIGH' WHERE event_id = %s", (eid,))
    assert call(cur, ta, "CLOSE_NOW", eid) == ("55000", "high_needs_review")
    # svc_api 는 등급·상태를 직접 못 바꾼다
    for sql in ("UPDATE security_events SET severity = 'LOW' WHERE event_id = %s",
                "UPDATE security_events SET status = 'RESOLVED' WHERE event_id = %s",
                "UPDATE event_cases SET state = 'CLOSED' WHERE event_id = %s",
                "INSERT INTO event_case_history (event_id, action, to_state, severity) VALUES (%s, 'CLOSE', 'CLOSED', 'LOW')",
                "INSERT INTO responses (event_id, app_user_id, action_taken) VALUES (%s, 1, 'x')"):
        cur.execute("SAVEPOINT w")
        cur.execute("SET LOCAL ROLE svc_api")
        cur.execute("SELECT set_config('app.session', %s, true)", (ta,))
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute(sql, (eid,))
        cur.execute("ROLLBACK TO SAVEPOINT w")


def test_risk_accepted_final_close_admin_only(su):
    cur = su.cursor()
    _, tan = user(cur, "ANALYST")
    _, tad = user(cur, "ADMIN")
    _, tad2 = user(cur, "ADMIN")
    low = new_event(cur, "LOW")
    assert call(cur, tan, "CLOSE_NOW", low, reason="RISK_ACCEPTED") == ("42501", "risk_accept_admin_only")
    ok(call(cur, tan, "PROPOSE_CLOSE", low, reason="RISK_ACCEPTED"))
    assert call(cur, tan, "CLOSE", low) == ("42501", "risk_accept_admin_only")
    assert "CLOSE" not in actions_for(cur, tan, low)
    ok(call(cur, tad, "CLOSE", low))
    other = new_event(cur, "MEDIUM")
    ok(call(cur, tad, "CLOSE_NOW", other, reason="RISK_ACCEPTED"))
    high = new_event(cur, "HIGH")
    ok(call(cur, tad, "PROPOSE_CLOSE", high, reason="RISK_ACCEPTED"))
    assert call(cur, tad, "CLOSE", high) == ("42501", "needs_other_reviewer")
    assert call(cur, tan, "CLOSE", high) == ("42501", "risk_accept_admin_only")
    ok(call(cur, tad2, "CLOSE", high))
    assert case(cur, high)["close_reason"] == "RISK_ACCEPTED"


def test_dept_user_work_always_reviewed(su):
    cur = su.cursor()
    d, td = user(cur, "DEPT_USER", DEPT)
    an, tan = user(cur, "ANALYST")
    eid = new_event(cur, "LOW")
    ok(call(cur, tan, "ASSIGN", eid, assignee=d))
    ok(call(cur, td, "START", eid))
    ok(call(cur, td, "RESPOND", eid))
    # 부서 담당자는 종료 쪽 동작이 없다
    for a in ("CLOSE_NOW", "PROPOSE_CLOSE", "ASSIGN", "CLAIM"):
        assert call(cur, td, a, eid, assignee=an)[0] == "42501", a
    # 분석가가 담당을 가져가도 바로 종료는 안 된다(부서 담당자 조치가 있음)
    ok(call(cur, tan, "ASSIGN", eid, assignee=an))
    assert call(cur, tan, "CLOSE_NOW", eid) == ("55000", "dept_response_needs_review")
    ok(call(cur, tan, "START", eid))
    ok(call(cur, tan, "RESPOND", eid))
    ok(call(cur, tan, "REQUEST_REVIEW", eid))
    ok(call(cur, tan, "CLOSE", eid))                       # LOW 는 스스로 확인 가능


def test_request_review_needs_response_in_this_round(su):
    cur = su.cursor()
    _, ta = user(cur, "ANALYST")
    _, tb = user(cur, "ANALYST")
    eid = new_event(cur, "MEDIUM")
    ok(call(cur, ta, "CLAIM", eid))
    ok(call(cur, ta, "START", eid))
    assert call(cur, ta, "REQUEST_REVIEW", eid) == ("55000", "no_response")
    ok(call(cur, ta, "RESPOND", eid))
    ok(call(cur, ta, "REQUEST_REVIEW", eid))
    ok(call(cur, tb, "SEND_BACK", eid))
    cur.execute("UPDATE responses SET action_date = now() - interval '1 hour' WHERE event_id = %s", (eid,))
    cur.execute("UPDATE event_cases SET work_started_at = now() WHERE event_id = %s", (eid,))
    assert call(cur, ta, "REQUEST_REVIEW", eid) == ("55000", "no_response")


# ---------------------------------------------------------------------------
# 3. 배정 대상 · 부서 담당자 범위
# ---------------------------------------------------------------------------
def test_assignee_eligibility(su):
    cur = su.cursor()
    _, tan = user(cur, "ANALYST")
    same, _ = user(cur, "DEPT_USER", DEPT)
    other_dept, _ = user(cur, "DEPT_USER", OTHER_DEPT)
    mgr, _ = user(cur, "MANAGER")
    gone, _ = user(cur, "ANALYST", active=False)
    eid = new_event(cur, dept=DEPT)
    for bad in (other_dept, mgr, gone, 999_999_999):
        assert call(cur, tan, "ASSIGN", eid, assignee=bad) == ("22023", "assignee_ineligible"), bad
    ok(call(cur, tan, "ASSIGN", eid, assignee=same))
    assert call(cur, tan, "ASSIGN", eid, assignee=same) == ("22023", "already_assigned")
    assert call(cur, tan, "REOPEN", eid, assignee=other_dept)[0] == "55000"


def test_dept_user_cannot_touch_others_case(su):
    cur = su.cursor()
    d1, t1 = user(cur, "DEPT_USER", DEPT)
    d2, t2 = user(cur, "DEPT_USER", DEPT)
    _, tan = user(cur, "ANALYST")
    eid = new_event(cur)
    ok(call(cur, tan, "ASSIGN", eid, assignee=d1))
    for a in ("START", "RESPOND", "REQUEST_REVIEW"):
        assert call(cur, t2, a, eid) == ("42501", "not_assignee"), a
    ok(call(cur, t1, "START", eid))
    assert call(cur, t2, "RESPOND", eid) == ("42501", "not_assignee")


# ---------------------------------------------------------------------------
# 4. 동시 변경 · 재전송 · 입력
# ---------------------------------------------------------------------------
def test_stale_version_conflicts(su):
    cur = su.cursor()
    _, ta = user(cur, "ANALYST")
    _, tb = user(cur, "ANALYST")
    eid = new_event(cur)
    v = version(cur, eid)
    ok(call(cur, ta, "CLAIM", eid, ver=v))
    assert call(cur, tb, "CLAIM", eid, ver=v) == ("55000", "state")              # 상태가 이미 바뀜
    assert call(cur, ta, "START", eid, ver=v) == ("EV409", "version_conflict")    # 같은 상태라도 옛 버전
    assert call(cur, ta, "START", eid, ver=v + 1)[0] == "ok"


def test_respond_replay_registers_once(su):
    cur = su.cursor()
    me, ta = user(cur, "ANALYST")
    _, tb = user(cur, "ANALYST")
    eid = new_event(cur)
    ok(call(cur, ta, "CLAIM", eid))
    ok(call(cur, ta, "START", eid))
    req = str(uuid.uuid4())
    v = version(cur, eid)
    first = ok(call(cur, ta, "RESPOND", eid, ver=v, req=req))
    again = ok(call(cur, ta, "RESPOND", eid, ver=v, req=req))            # 같은 요청을 다시(옛 버전 그대로)
    assert again["response_id"] == first["response_id"] and again.get("replayed") is True
    cur.execute("SELECT count(*) FROM responses WHERE event_id = %s AND client_request_id = %s", (eid, req))
    assert cur.fetchone()[0] == 1
    cur.execute("SELECT count(*) FROM event_case_history WHERE event_id = %s AND action = 'RESPOND'", (eid,))
    assert cur.fetchone()[0] == 1
    ok(call(cur, ta, "ASSIGN", eid, assignee=user(cur, "ANALYST")[0]))
    assert call(cur, tb, "RESPOND", eid, req=req) == ("22023", "request_id_reused")   # 남이 쓴 요청 번호
    assert call(cur, tb, "RESPOND", eid)[0] == "42501"                                 # 남의 건


def test_input_limits(su):
    cur = su.cursor()
    _, ta = user(cur, "ANALYST")
    eid = new_event(cur)
    ok(call(cur, ta, "CLAIM", eid))
    ok(call(cur, ta, "START", eid))
    assert call(cur, ta, "RESPOND", eid, text="x" * 2001) == ("22023", "action_too_long")
    assert call(cur, ta, "RESPOND", eid, text="   ") == ("22023", "action_required")
    assert call(cur, ta, "PROPOSE_CLOSE", eid, note="") == ("22023", "note_required")
    assert call(cur, ta, "PROPOSE_CLOSE", eid, note="y" * 2001) == ("22023", "note_too_long")
    assert call(cur, ta, "PROPOSE_CLOSE", eid, reason="FIXED") == ("22023", "reason_invalid")
    assert call(cur, ta, "CLOSE_NOW", eid, reason="NOPE") == ("22023", "reason_invalid")
    assert call(cur, ta, "PROPOSE_CLOSE", eid, reason="FALSE_POSITIVE", dup=eid) == ("22023", "duplicate_of_unexpected")
    script = "<script>alert(1)</script><img src=x onerror=alert(2)>"
    r = ok(call(cur, ta, "RESPOND", eid, text=script))
    cur.execute("SELECT action_taken FROM responses WHERE response_id = %s", (r["response_id"],))
    assert cur.fetchone()[0] == script, "저장은 원문 그대로 — 화면(2-5)에서 이스케이프"


def test_duplicate_rules(su):
    cur = su.cursor()
    _, ta = user(cur, "ANALYST")
    _, tb = user(cur, "ANALYST")
    a, b, c = new_event(cur), new_event(cur), new_event(cur)
    assert call(cur, ta, "PROPOSE_CLOSE", a, reason="DUPLICATE") == ("22023", "duplicate_of_required")
    assert call(cur, ta, "PROPOSE_CLOSE", a, reason="DUPLICATE", dup=a) == ("22023", "duplicate_self")
    assert call(cur, ta, "PROPOSE_CLOSE", a, reason="DUPLICATE", dup=2_000_000_000) == ("22023", "duplicate_not_found")
    ok(call(cur, ta, "CLOSE_NOW", a, reason="DUPLICATE", dup=b))           # a → b
    ok(call(cur, ta, "PROPOSE_CLOSE", b, reason="DUPLICATE", dup=c))        # b → c (제안)
    assert call(cur, ta, "CLOSE_NOW", c, reason="DUPLICATE", dup=a) == ("22023", "duplicate_cycle")   # c → a → b → c
    ok(call(cur, tb, "CLOSE", b))
    cc = case(cur, b)
    assert cc["close_reason"] == "DUPLICATE" and cc["duplicate_of"] == c


# ---------------------------------------------------------------------------
# 5. 사람·자산이 바뀔 때
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("change,reason", [
    ("UPDATE app_users SET is_active = false WHERE user_id = %(u)s", "assignee_deactivated"),
    ("UPDATE app_users SET department = '인프라팀' WHERE user_id = %(u)s", "assignee_department_changed"),
    ("UPDATE app_users SET role = 'MANAGER', department = NULL WHERE user_id = %(u)s", "assignee_role_changed"),
    ("UPDATE assets SET department = '인프라팀' WHERE asset_id = (SELECT asset_id FROM security_events WHERE event_id = %(e)s)",
     "asset_department_changed"),
    ("UPDATE security_events SET asset_id = (SELECT asset_id FROM assets WHERE department = '인프라팀' ORDER BY asset_id LIMIT 1) "
     "WHERE event_id = %(e)s", "event_asset_changed"),
])
def test_assignee_no_longer_eligible_releases_case(su, change, reason):
    cur = su.cursor()
    d, td = user(cur, "DEPT_USER", DEPT)
    _, tan = user(cur, "ANALYST")
    working, assigned, pending = new_event(cur), new_event(cur), new_event(cur)
    for e in (working, assigned, pending):
        ok(call(cur, tan, "ASSIGN", e, assignee=d))
    for e in (working, pending):
        ok(call(cur, td, "START", e))
        ok(call(cur, td, "RESPOND", e))
    ok(call(cur, td, "REQUEST_REVIEW", pending))
    for e in (working, assigned, pending):
        cur.execute(change, {"u": d, "e": e})
    for e in (working, assigned):
        c = case(cur, e)
        assert c["state"] == "NEW" and c["assignee_user_id"] is None and c["event_status"] == "OPEN", (e, c)
        h = history(cur, e)[-1]
        assert h[0] == "AUTO_UNASSIGN" and h[3] is None and h[4] == reason
    p = case(cur, pending)
    assert p["state"] == "PENDING_REVIEW"                     # 확인 대기는 그대로
    ok(call(cur, tan, "SEND_BACK", pending))                   # 돌려보내면 담당자가 없으니 신규
    p = case(cur, pending)
    assert p["state"] == "NEW" and p["assignee_user_id"] is None


def test_eligible_change_keeps_case(su):
    cur = su.cursor()
    an, tan = user(cur, "ANALYST")
    eid = new_event(cur)
    ok(call(cur, tan, "CLAIM", eid))
    cur.execute("UPDATE app_users SET role = 'ADMIN' WHERE user_id = %s", (an,))
    assert case(cur, eid)["state"] == "ASSIGNED"


# ---------------------------------------------------------------------------
# 6. 두 상태 값 · 기존 스크립트
# ---------------------------------------------------------------------------
def test_event_status_cannot_drift(su):
    cur = su.cursor()
    eid = new_event(cur)
    for bad in ("IN_PROGRESS", "RESOLVED"):
        cur.execute("SAVEPOINT s")
        with pytest.raises(psycopg2.errors.ObjectNotInPrerequisiteState):
            cur.execute("UPDATE security_events SET status = %s WHERE event_id = %s", (bad, eid))
        cur.execute("ROLLBACK TO SAVEPOINT s")
    cur.execute("UPDATE security_events SET status = status WHERE event_id = %s", (eid,))      # 같은 값은 됨
    # 처리 건을 직접 바꾸면(소유자) 이벤트가 따라온다 — 어느 순서로 바꿔도 같다
    for st in ("ASSIGNED", "CLOSED", "NEW", "PENDING_REVIEW", "IN_PROGRESS"):
        a, _ = user(cur, "ANALYST")
        set_state(cur, eid, st, None if st == "NEW" else a, a)
        assert case(cur, eid)["event_status"] == STATUS[st]
        cur.execute("UPDATE security_events SET status = %s WHERE event_id = %s", (STATUS[st], eid))
    cur.execute("SELECT count(*) FROM security_events e JOIN event_cases c USING (event_id) "
                "WHERE fn_case_event_status(c.state) <> e.status")
    assert cur.fetchone()[0] == 0
    cur.execute("SELECT count(*) FROM security_events e WHERE NOT EXISTS (SELECT 1 FROM event_cases c WHERE c.event_id = e.event_id)")
    assert cur.fetchone()[0] == 0
    cur.execute("SAVEPOINT s")
    with pytest.raises(psycopg2.errors.InsufficientPrivilege):
        cur.execute("DELETE FROM event_cases WHERE event_id = %s", (eid,))
    cur.execute("ROLLBACK TO SAVEPOINT s")


@pytest.mark.parametrize("status,state,legacy", [("OPEN", "NEW", False), ("IN_PROGRESS", "IN_PROGRESS", True),
                                                 ("RESOLVED", "CLOSED", True)])
def test_synthetic_ingest_creates_case(su, status, state, legacy):
    """합성 생성기와 같은 role·경로: svc_event_ingest 가 [SIM] 이벤트 + 직원 조치를 넣는다."""
    cur = su.cursor()
    cur.execute("SELECT asset_id FROM assets ORDER BY asset_id LIMIT 1")
    asset = cur.fetchone()[0]
    cur.execute("SELECT event_type_name FROM event_types ORDER BY 1 LIMIT 1")
    et = cur.fetchone()[0]
    cur.execute("SELECT staff_id FROM staff ORDER BY 1 LIMIT 1")
    staff = cur.fetchone()[0]
    cur.execute("SELECT nextval(pg_get_serial_sequence('security_events', 'event_id')), "
                "nextval(pg_get_serial_sequence('responses', 'response_id'))")
    eid, rid = cur.fetchone()
    cur.execute("SET LOCAL ROLE svc_event_ingest")
    cur.execute("INSERT INTO security_events (event_id, asset_id, event_type, severity, detected_at, status, description, source_code) "
                "VALUES (%s, %s, %s, 'LOW', now() - interval '1 hour', %s, '[SIM] pytest', 'synthetic_generator')", (eid, asset, et, status))
    if status != "OPEN":
        cur.execute("INSERT INTO responses (response_id, event_id, staff_id, action_taken, action_date, status) "
                    "VALUES (%s, %s, %s, '[SIM] 합성 조치', now(), %s)",
                    (rid, eid, staff, "COMPLETED" if status == "RESOLVED" else "IN_PROGRESS"))
    cur.execute("RESET ROLE")
    c = case(cur, eid)
    assert (c["state"], c["legacy"], c["assignee_user_id"], c["close_reason"]) == (state, legacy, None, None)
    assert c["event_status"] == status
    # 기존 기록 건도 흐름으로 이어 갈 수 있다
    _, tan = user(cur, "ANALYST")
    nxt = {"NEW": "CLAIM", "IN_PROGRESS": "CLAIM", "CLOSED": "REOPEN"}[state]
    if state == "IN_PROGRESS":
        assert call(cur, tan, "CLAIM", eid) == ("55000", "state")
        nxt = "ASSIGN"
    r = ok(call(cur, tan, nxt, eid, assignee=user(cur, "ANALYST")[0] if nxt == "ASSIGN" else None))
    c = case(cur, eid)
    assert c["legacy"] is False and c["event_status"] == STATUS[c["state"]], r


def test_existing_job_roles_still_work(su):
    cur = su.cursor()
    cur.execute("SELECT min(event_id) FROM security_events")
    eid = cur.fetchone()[0]
    cur.execute("SET LOCAL ROLE svc_threatlink")
    cur.execute("UPDATE security_events SET embedding = embedding WHERE event_id = %s", (eid,))
    cur.execute("RESET ROLE")
    cur.execute("SET LOCAL ROLE svc_alertpoll")
    cur.execute("SELECT count(*) FROM security_events WHERE status = 'OPEN' AND severity = 'CRITICAL'")
    cur.execute("RESET ROLE")
    cur.execute("SET LOCAL ROLE svc_dashboard")
    cur.execute("SELECT status, count(*) FROM security_events GROUP BY 1")
    assert {r[0] for r in cur.fetchall()} <= {"OPEN", "IN_PROGRESS", "RESOLVED"}
    cur.execute("RESET ROLE")


def test_responses_need_staff_or_app_user(su):
    cur = su.cursor()
    eid = new_event(cur)
    cur.execute("SAVEPOINT s")
    with pytest.raises(psycopg2.errors.CheckViolation):
        cur.execute("INSERT INTO responses (event_id, staff_id, app_user_id, action_taken) VALUES (%s, NULL, NULL, 'x')", (eid,))
    cur.execute("ROLLBACK TO SAVEPOINT s")
    cur.execute("SELECT count(*) FROM staff")
    n = cur.fetchone()[0]
    _, ta = user(cur, "ANALYST")
    ok(call(cur, ta, "CLAIM", eid))
    ok(call(cur, ta, "START", eid))
    ok(call(cur, ta, "RESPOND", eid))
    cur.execute("SELECT count(*) FROM staff")
    assert cur.fetchone()[0] == n, "가짜 직원 행 없음"


# ---------------------------------------------------------------------------
# 7. 이력 · 감사 · 이름
# ---------------------------------------------------------------------------
def test_history_append_only_and_audit_real_user(su):
    cur = su.cursor()
    an, tan = user(cur, "ANALYST")
    eid = new_event(cur)
    cur.execute("SELECT coalesce(max(audit_id), 0) FROM audit_log")
    before = cur.fetchone()[0]
    ok(call(cur, tan, "CLAIM", eid))
    ok(call(cur, tan, "START", eid))
    ok(call(cur, tan, "CLOSE_NOW", eid, reason="FALSE_POSITIVE", note="오탐 확인"))
    assert [h[0] for h in history(cur, eid)] == ["CLAIM", "START", "CLOSE_NOW"]
    assert all(h[3] == an for h in history(cur, eid))
    cur.execute("SELECT table_name, app_user_id FROM audit_log WHERE audit_id > %s AND row_pk = %s "
                "AND table_name IN ('event_cases', 'security_events') ORDER BY audit_id",
                (before, str(eid)))
    rows = cur.fetchall()
    assert ("event_cases", an) in rows and ("security_events", an) in rows
    assert sum(1 for t, _ in rows if t == "event_cases") == 3
    assert all(u == an for _, u in rows)
    cur.execute("SELECT count(*) FROM fn_verify_audit_chain()")
    assert cur.fetchone()[0] == 0
    for sql in ("UPDATE event_case_history SET note = 'x' WHERE event_id = %s",
                "DELETE FROM event_case_history WHERE event_id = %s"):
        cur.execute("SAVEPOINT s")
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute(sql, (eid,))
        cur.execute("ROLLBACK TO SAVEPOINT s")


def test_dept_user_reads_history_and_only_display_names(su):
    cur = su.cursor()
    d, td = user(cur, "DEPT_USER", DEPT, name="부서 담당")
    an, tan = user(cur, "ANALYST", name="분석 담당")
    stranger, _ = user(cur, "ANALYST", name="상관없는 사람")
    mine = new_event(cur, dept=DEPT)
    theirs = new_event(cur, dept=OTHER_DEPT)
    ok(call(cur, tan, "ASSIGN", mine, assignee=d))
    ok(call(cur, tan, "CLAIM", theirs))
    cur.execute("SET LOCAL ROLE svc_api")
    cur.execute("SELECT set_config('app.session', %s, true)", (td,))
    cur.execute("SELECT DISTINCT event_id FROM event_case_history WHERE event_id IN (%s, %s)", (mine, theirs))
    assert {r[0] for r in cur.fetchall()} == {mine}
    cur.execute("SELECT event_id FROM event_cases WHERE event_id IN (%s, %s)", (mine, theirs))
    assert {r[0] for r in cur.fetchall()} == {mine}
    cur.execute("SELECT user_id, display_name FROM fn_case_user_names(%s)", ([d, an, stranger],))
    assert dict(cur.fetchall()) == {d: "부서 담당", an: "분석 담당"}
    cur.execute("SELECT count(*) FROM app_users WHERE user_id IN (%s, %s)", (an, stranger))
    assert cur.fetchone()[0] == 0, "다른 사용자의 아이디·역할·부서는 못 봄"
    cur.execute("SAVEPOINT s")
    with pytest.raises(psycopg2.errors.InsufficientPrivilege):
        cur.execute("SELECT actor_role FROM event_case_history")
    cur.execute("ROLLBACK TO SAVEPOINT s")
    cur.execute("SET LOCAL ROLE svc_api")
    cur.execute("SELECT set_config('app.session', %s, true)", (td,))
    cur.execute("SAVEPOINT s")
    with pytest.raises(psycopg2.errors.InsufficientPrivilege):
        cur.execute("SELECT * FROM fn_case_assignable_users(%s)", (mine,))
    cur.execute("ROLLBACK TO SAVEPOINT s")
    cur.execute("RESET ROLE")


def test_only_svc_api_executes_case_functions(su):
    cur = su.cursor()
    cur.execute("""SELECT r, has_function_privilege(r, 'fn_case_close(integer, integer, text)', 'EXECUTE'),
                          has_function_privilege(r, 'fn_case_apply(text, integer, integer, bigint, text, text, integer, text, uuid)', 'EXECUTE'),
                          has_function_privilege(r, 'fn_case_release_ineligible(integer[], text)', 'EXECUTE')
                   FROM unnest(ARRAY['svc_api', 'svc_auth', 'svc_dashboard', 'svc_event_ingest', 'security_admin']) r""")
    got = {r[0]: r[1:] for r in cur.fetchall()}
    assert got["svc_api"] == (True, False, False)
    for r in ("svc_auth", "svc_dashboard", "svc_event_ingest", "security_admin"):
        assert got[r] == (False, False, False), r
