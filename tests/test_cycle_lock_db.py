"""
2-5A (V056): (1) 종료 확인 규칙은 '이번에 열린 뒤'만 본다 (2) 감사 체인 잠금 → 대상 행 → 처리 건 순서(교착 없음).
(1) 은 su(되돌리는 트랜잭션) — 한 트랜잭션이라 이력 시각(now())이 모두 같다: 회차 구분이 시각이 아니라 history_id 라는 것도 함께 본다.
(2) 는 따로 만든 스크래치 DB(security_db_pytest_lock)에서 여러 연결이 실제로 커밋한다.
"""
import datetime as dt
import hashlib
import random
import secrets
import threading
import time

import psycopg2
import pytest

from conftest import _connect
from test_event_cases_db import DEPT, actions_for, call, case, new_event, ok, user
from test_vuln_cases_db import import_scan, kst_today, new_vuln, vactions, vcall, vcase

CHAIN = 45170047


# ---------------------------------------------------------------------------
# 1. 회차 기준 확인 규칙
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("sev", ["HIGH", "CRITICAL"])
def test_event_past_actor_can_close_after_reopen(su, sev):
    cur = su.cursor()
    a, ta = user(cur, "ANALYST")
    b, tb = user(cur, "ANALYST")
    d, td = user(cur, "DEPT_USER", DEPT)
    eid = new_event(cur, sev)
    ok(call(cur, ta, "CLAIM", eid)); ok(call(cur, ta, "START", eid)); ok(call(cur, ta, "RESPOND", eid))
    ok(call(cur, ta, "REQUEST_REVIEW", eid))
    assert call(cur, ta, "CLOSE", eid, keep=False) == ("42501", "needs_other_reviewer")
    ok(call(cur, tb, "CLOSE", eid))
    ok(call(cur, tb, "REOPEN", eid, assignee=d))                       # 새 회차: 부서 담당자가 조치
    ok(call(cur, td, "START", eid)); ok(call(cur, td, "RESPOND", eid)); ok(call(cur, td, "REQUEST_REVIEW", eid))
    # A 는 지난 회차에만 조치했다 → 이번에는 확인할 수 있다. 시각은 모두 같다(같은 트랜잭션)
    cur.execute("SELECT count(DISTINCT occurred_at) FROM event_case_history WHERE event_id = %s", (eid,))
    assert cur.fetchone()[0] == 1
    assert "CLOSE" in actions_for(cur, ta, eid)
    ok(call(cur, ta, "CLOSE", eid))
    assert case(cur, eid)["closed_by"] == a


def test_event_this_cycle_actor_still_blocked(su):
    """다시 연 뒤 다시 조치·제안한 사람은 이번 회차 조치자 — 혼자 닫는 길이 없다. 재배정·돌려보내기는 경계가 아니다."""
    cur = su.cursor()
    a, ta = user(cur, "ANALYST")
    b, tb = user(cur, "ANALYST")
    _, tc = user(cur, "ADMIN")
    eid = new_event(cur, "CRITICAL")
    ok(call(cur, ta, "PROPOSE_CLOSE", eid, reason="FALSE_POSITIVE"))
    ok(call(cur, tb, "CLOSE", eid))
    ok(call(cur, ta, "REOPEN", eid, assignee=a))                       # 다시 연 것만으로는 조치자가 아니다
    ok(call(cur, ta, "START", eid)); ok(call(cur, ta, "RESPOND", eid)); ok(call(cur, ta, "REQUEST_REVIEW", eid))
    assert call(cur, ta, "CLOSE", eid) == ("42501", "needs_other_reviewer")
    ok(call(cur, tb, "SEND_BACK", eid))                                # 돌려보내도 그대로
    ok(call(cur, tc, "ASSIGN", eid, assignee=b))                       # 재배정해도 그대로
    ok(call(cur, tb, "START", eid)); ok(call(cur, tb, "RESPOND", eid)); ok(call(cur, tb, "REQUEST_REVIEW", eid))
    assert call(cur, ta, "CLOSE", eid) == ("42501", "needs_other_reviewer")
    assert call(cur, tb, "CLOSE", eid) == ("42501", "needs_other_reviewer")
    ok(call(cur, tc, "CLOSE", eid))


def test_event_dept_response_rule_per_cycle(su):
    cur = su.cursor()
    d, td = user(cur, "DEPT_USER", DEPT)
    an, tan = user(cur, "ANALYST")
    eid = new_event(cur, "LOW")
    ok(call(cur, tan, "ASSIGN", eid, assignee=d)); ok(call(cur, td, "START", eid)); ok(call(cur, td, "RESPOND", eid))
    assert call(cur, tan, "CLOSE_NOW", eid, keep=False) == ("55000", "dept_response_needs_review")
    ok(call(cur, td, "REQUEST_REVIEW", eid)); ok(call(cur, tan, "CLOSE", eid))
    ok(call(cur, tan, "REOPEN", eid))
    assert "CLOSE_NOW" in actions_for(cur, tan, eid)                   # 이번 회차엔 부서 담당자 조치가 없다
    ok(call(cur, tan, "ASSIGN", eid, assignee=d)); ok(call(cur, td, "START", eid)); ok(call(cur, td, "RESPOND", eid))
    assert call(cur, tan, "CLOSE_NOW", eid) == ("55000", "dept_response_needs_review")


def test_vuln_cycle_boundaries_reopen_redetect_expiry(su):
    cur = su.cursor()
    a, ta = user(cur, "ANALYST")
    b, tb = user(cur, "ANALYST")
    adm, tadm = user(cur, "ADMIN")
    key = new_vuln(cur, "HIGH")
    ok(vcall(cur, ta, "CLAIM", key)); ok(vcall(cur, ta, "START", key)); ok(vcall(cur, ta, "RESPOND", key))
    ok(vcall(cur, ta, "REQUEST_REVIEW", key)); ok(vcall(cur, tb, "CLOSE", key))
    import_scan(cur, key, "또 발견")                                   # 재발견 → AUTO_REOPEN(경계)
    assert vcase(cur, key)["state"] == "NEW"
    ok(vcall(cur, tb, "CLAIM", key)); ok(vcall(cur, tb, "START", key)); ok(vcall(cur, tb, "RESPOND", key))
    ok(vcall(cur, tb, "REQUEST_REVIEW", key))
    assert "CLOSE" in vactions(cur, ta, key) and "CLOSE" not in vactions(cur, tb, key)
    ok(vcall(cur, tadm, "SEND_BACK", key))
    ok(vcall(cur, tb, "RESPOND", key)); ok(vcall(cur, tb, "REQUEST_REVIEW", key))
    ok(vcall(cur, ta, "CLOSE", key))
    # 위험 수용 만료(AUTO_REOPEN)도 경계: 수용을 제안한 A 는 다음 회차에서 확인할 수 있다
    k2 = new_vuln(cur, "CRITICAL")
    ok(vcall(cur, ta, "PROPOSE_CLOSE", k2, reason="RISK_ACCEPTED"))
    ok(vcall(cur, tadm, "CLOSE", k2, until=kst_today(cur) + dt.timedelta(days=1)))
    cur.execute("SELECT fn_vcase_expire_acceptances(now() + interval '3 days')")
    assert vcase(cur, k2)["state"] == "NEW"
    ok(vcall(cur, tb, "PROPOSE_CLOSE", k2, reason="FALSE_POSITIVE"))
    assert vcall(cur, tb, "CLOSE", k2, keep=False) == ("42501", "needs_other_reviewer")
    ok(vcall(cur, ta, "CLOSE", k2))
    # 오탐 유지(REDETECTED)는 경계가 아니다: 관측값이 같으면 닫힌 채
    k3 = new_vuln(cur, "LOW")
    ok(vcall(cur, ta, "CLOSE_NOW", k3, reason="FALSE_POSITIVE"))
    import_scan(cur, k3, "관측값")
    cur.execute("SELECT fn_vcase_cycle_floor(%s, %s)", k3)
    assert cur.fetchone()[0] == 0


# ---------------------------------------------------------------------------
# 2. 잠금 순서 — 실제로 커밋하는 여러 연결
# ---------------------------------------------------------------------------
PHC = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2g"


@pytest.fixture(scope="module")
def ldb(lock_scratch_db):
    return lock_scratch_db


def _c(db):
    return _connect(db)


def _user(cur, role, dept=None):
    cur.execute("INSERT INTO app_users (login_name, display_name, password_hash, role, department) VALUES (%s,%s,%s,%s,%s) "
                "RETURNING user_id", (f"l_{secrets.token_hex(5)}", "잠금 " + role, PHC, role, dept))
    uid = cur.fetchone()[0]
    tok = secrets.token_urlsafe(32)
    cur.execute("INSERT INTO app_sessions (token_hash, user_id, created_at, expires_at, mfa_verified_at) "
                "VALUES (%s,%s,now(),now()+interval '2 hours',now())", (hashlib.sha256(tok.encode()).digest(), uid))
    return uid, tok


def _event(cur, sev="LOW"):
    cur.execute("SELECT asset_id FROM assets WHERE department = %s ORDER BY asset_id LIMIT 1", (DEPT,))
    a = cur.fetchone()[0]
    cur.execute("SELECT event_type_name FROM event_types ORDER BY 1 LIMIT 1")
    t = cur.fetchone()[0]
    cur.execute("INSERT INTO security_events (asset_id, event_type, severity, status, description, detected_at, source_code) "
                "VALUES (%s,%s,%s,'OPEN','잠금 시험',now(),'pytest_collected') RETURNING event_id", (a, t, sev))
    return cur.fetchone()[0]


def _vuln(cur):
    cur.execute("INSERT INTO vulnerabilities (description, cvss_score, severity, source) VALUES ('잠금 시험', 5, 'LOW', 'MANUAL') "
                "RETURNING vuln_id")
    v = cur.fetchone()[0]
    cur.execute("SELECT asset_id FROM assets WHERE department = %s ORDER BY asset_id LIMIT 1", (DEPT,))
    a = cur.fetchone()[0]
    cur.execute("INSERT INTO asset_vulnerabilities (asset_id, vuln_id, status, observed_detail) VALUES (%s,%s,'OPEN','x')", (a, v))
    return a, v


def _api(cur, tok):
    cur.execute("SET ROLE svc_api")
    cur.execute("SELECT set_config('app.session', %s, false)", (tok,))


def _ver_e(cur, e):
    cur.execute("SELECT version FROM event_cases WHERE event_id = %s", (e,))
    return cur.fetchone()[0]


def _ver_v(cur, k):
    cur.execute("SELECT version FROM vuln_cases WHERE asset_id = %s AND vuln_id = %s", k)
    return cur.fetchone()[0]


def _gated(db, side_a, side_b, gap=0.3):
    """문지기가 체인 잠금을 쥔 채 A → B 순서로 줄 세운 뒤 푼다(V056 전에는 이 순서에서 교착)."""
    gate = _c(db)
    gate.cursor().execute("SELECT pg_advisory_xact_lock(%s)", (CHAIN,))
    out = {}

    def go(label, fn):
        c = _c(db)
        try:
            fn(c)
            c.commit()
            out[label] = "ok"
        except psycopg2.Error as e:
            c.rollback()
            out[label] = e.pgcode
        finally:
            c.close()

    ts = [threading.Thread(target=go, args=("A", side_a)), threading.Thread(target=go, args=("B", side_b))]
    ts[0].start(); time.sleep(gap); ts[1].start(); time.sleep(gap)
    gate.commit(); gate.close()
    for t in ts:
        t.join(30)
    return out


def test_reproduced_deadlocks_are_gone(ldb):
    s = _c(ldb)
    cur = s.cursor()
    _, tan = _user(cur, "ANALYST")
    dep, tdep = _user(cur, "DEPT_USER", DEPT)
    adm, _ = _user(cur, "ADMIN")
    e1, e2, e3 = _event(cur), _event(cur), _event(cur)
    many = [_vuln(cur) for _ in range(12)]
    k3, k4 = _vuln(cur), _vuln(cur)
    s.commit()
    x = s.cursor(); _api(x, tan)
    x.execute("SELECT fn_case_assign(%s,%s,%s,NULL)", (e1, dep, _ver_e(x, e1))); s.commit()
    x.execute("RESET ROLE")
    x.execute("UPDATE vuln_cases SET state='CLOSED', close_reason='RISK_ACCEPTED', closed_by=%s, closed_at=now(), "
              "accepted_until=fn_kst_date(now())-1, closed_observed_detail='x' WHERE (asset_id, vuln_id) IN %s", (adm, tuple(many)))
    s.commit(); s.close()

    def deact(c):
        c.cursor().execute("UPDATE app_users SET is_active=false WHERE user_id=%s", (dep,))

    def start_e1(c):
        y = c.cursor(); _api(y, tdep); y.execute("SELECT fn_case_start(%s,%s)", (e1, _ver_e(y, e1)))

    def threat(c):
        y = c.cursor()
        y.execute("UPDATE security_events SET embedding = embedding WHERE event_id=%s", (e2,))
        time.sleep(0.5)
        y.execute("UPDATE security_events SET embedding = embedding WHERE event_id=%s", (e3,))

    def claim_e3(c):
        y = c.cursor(); _api(y, tan); y.execute("SELECT fn_case_claim(%s,%s)", (e3, _ver_e(y, e3)))

    def refresh(c):
        c.cursor().execute("SELECT fn_deadline_refresh()")

    def reopen_last(c):
        y = c.cursor(); _api(y, tan)
        y.execute("SELECT fn_vcase_reopen(%s,%s,'시험',NULL,%s)", (*many[-1], _ver_v(y, many[-1])))

    def kisa(c):
        y = c.cursor()
        y.execute("INSERT INTO scan_runs (tool, target_asset_id, target_hostname, scanned_at, total_checks, cnt_good, cnt_vuln, cnt_na) "
                  "VALUES ('pytest', %s, 'h', clock_timestamp(), 2, 0, 2, 0) RETURNING scan_run_id", (k3[0],))
        run_id = y.fetchone()[0]
        y.execute("SET ROLE svc_kisa_import")
        for k in (k3, k4):
            y.execute("INSERT INTO asset_vulnerabilities (asset_id, vuln_id, status, scan_run_id, observed_detail) VALUES (%s,%s,'OPEN',%s,'y') "
                      "ON CONFLICT (asset_id, vuln_id) DO UPDATE SET scan_run_id=EXCLUDED.scan_run_id, observed_detail=EXCLUDED.observed_detail",
                      (*k, run_id))
            time.sleep(0.5)

    def claim_k4(c):
        y = c.cursor(); _api(y, tan); y.execute("SELECT fn_vcase_claim(%s,%s,%s)", (*k4, _ver_v(y, k4)))

    results = {
        "사용자 비활성화 ↔ 조치 시작": _gated(ldb, deact, start_e1),
        "threatlink 식 UPDATE ↔ 맡기": _gated(ldb, threat, claim_e3),
        "만료 12건 ↔ 다시 열기": _gated(ldb, refresh, reopen_last),
        "KISA 가져오기 ↔ 맡기": _gated(ldb, kisa, claim_k4),
    }
    for name, r in results.items():
        assert "40P01" not in r.values(), (name, r)
        assert r["A"] == "ok", (name, r)
    # B 는 먼저 끝난 A 의 결과를 보고 판단한다(비활성 사용자 → 볼 수 없음, 이미 다시 열린 건 → 상태)
    assert results["사용자 비활성화 ↔ 조치 시작"]["B"] == "P0002"
    assert results["threatlink 식 UPDATE ↔ 맡기"]["B"] == "ok"
    assert results["만료 12건 ↔ 다시 열기"]["B"] == "55000"
    assert results["KISA 가져오기 ↔ 맡기"]["B"] == "ok"


def test_concurrent_mixed_actions_no_deadlock(ldb):
    """처리 동작(이벤트·취약점) · 사용자 비활성화/재활성화 · 기한 잡 · threatlink 식 UPDATE · 등급 변경을 동시에 반복 — 교착 0, 체인 0."""
    s = _c(ldb)
    cur = s.cursor()
    users = [_user(cur, "ANALYST") for _ in range(3)]
    dept = [_user(cur, "DEPT_USER", DEPT) for _ in range(2)]
    events = [_event(cur, random.choice(["LOW", "MEDIUM", "HIGH"])) for _ in range(6)]
    vulns = [_vuln(cur) for _ in range(6)]
    s.commit(); s.close()
    stop = time.monotonic() + 8
    stats = {"ok": 0, "rule": 0, "deadlock": 0, "other": []}
    lock = threading.Lock()

    def tally(kind, detail=None):
        with lock:
            if kind == "other":
                stats["other"].append(detail)
            else:
                stats[kind] += 1

    def worker(seed):
        rnd = random.Random(seed)
        c = _c(ldb)
        c.autocommit = False
        while time.monotonic() < stop:
            y = c.cursor()
            try:
                kind = rnd.random()
                if kind < 0.45:
                    _, tok = rnd.choice(users + dept)
                    e = rnd.choice(events)
                    _api(y, tok)
                    act = rnd.choice(["claim", "start", "respond", "request_review", "close_now", "assign", "reopen", "close"])
                    v = _ver_e(y, e)
                    sql = {"claim": ("SELECT fn_case_claim(%s,%s)", (e, v)), "start": ("SELECT fn_case_start(%s,%s)", (e, v)),
                           "respond": ("SELECT fn_case_respond(%s,'조치',gen_random_uuid(),%s)", (e, v)),
                           "request_review": ("SELECT fn_case_request_review(%s,%s,NULL)", (e, v)),
                           "close_now": ("SELECT fn_case_close_now(%s,'FALSE_POSITIVE','시험',NULL,%s)", (e, v)),
                           "assign": ("SELECT fn_case_assign(%s,%s,%s,NULL)", (e, rnd.choice(users + dept)[0], v)),
                           "reopen": ("SELECT fn_case_reopen(%s,'시험',NULL,%s)", (e, v)),
                           "close": ("SELECT fn_case_close(%s,%s,NULL)", (e, v))}[act]
                    y.execute(*sql)
                elif kind < 0.75:
                    _, tok = rnd.choice(users + dept)
                    k = rnd.choice(vulns)
                    _api(y, tok)
                    v = _ver_v(y, k)
                    act = rnd.choice(["claim", "start", "respond", "request_review", "close_now", "reopen"])
                    sql = {"claim": ("SELECT fn_vcase_claim(%s,%s,%s)", (*k, v)), "start": ("SELECT fn_vcase_start(%s,%s,%s)", (*k, v)),
                           "respond": ("SELECT fn_vcase_respond(%s,%s,'조치',gen_random_uuid(),%s)", (*k, v)),
                           "request_review": ("SELECT fn_vcase_request_review(%s,%s,%s,NULL)", (*k, v)),
                           "close_now": ("SELECT fn_vcase_close_now(%s,%s,'FALSE_POSITIVE','시험',%s,NULL)", (*k, v)),
                           "reopen": ("SELECT fn_vcase_reopen(%s,%s,'시험',NULL,%s)", (*k, v))}[act]
                    y.execute(*sql)
                elif kind < 0.83:
                    uid = rnd.choice(dept + users)[0]
                    y.execute("UPDATE app_users SET is_active = NOT is_active WHERE user_id = %s", (uid,))
                    if rnd.random() < 0.5:
                        y.execute("UPDATE app_users SET is_active = true WHERE user_id = %s", (uid,))
                elif kind < 0.90:
                    y.execute("SELECT fn_deadline_refresh()")
                elif kind < 0.96:
                    for e in rnd.sample(events, 3):
                        y.execute("UPDATE security_events SET embedding = embedding WHERE event_id = %s", (e,))
                else:
                    k = rnd.choice(vulns)
                    y.execute("UPDATE vulnerabilities SET severity = %s WHERE vuln_id = %s", (rnd.choice(["LOW", "HIGH"]), k[1]))
                c.commit()
                tally("ok")
            except psycopg2.Error as e:
                c.rollback()
                if e.pgcode == "40P01":
                    tally("deadlock")
                elif e.pgcode in ("42501", "55000", "EV409", "22023", "P0002"):
                    tally("rule")
                else:
                    tally("other", (e.pgcode, e.diag.message_primary))
            except TypeError:                     # 비활성화된 사용자: 볼 수 있는 건이 없어 버전을 못 읽음(=볼 수 없음)
                c.rollback()
                tally("rule")
            finally:
                try:
                    y.execute("RESET ROLE")
                    c.commit()
                except psycopg2.Error:
                    c.rollback()
        c.close()

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(60)
    assert stats["deadlock"] == 0, stats
    assert not stats["other"], stats["other"][:5]
    assert stats["ok"] > 100, stats
    c = _c(ldb)
    y = c.cursor()
    y.execute("SELECT count(*) FROM fn_verify_audit_chain()")
    assert y.fetchone()[0] == 0
    y.execute("SELECT count(*) FROM security_events e JOIN event_cases c USING (event_id) WHERE fn_case_event_status(c.state) <> e.status")
    assert y.fetchone()[0] == 0
    y.execute("SELECT count(*) FROM asset_vulnerabilities av JOIN vuln_cases c USING (asset_id, vuln_id) "
              "WHERE fn_vcase_av_status(c.state, c.close_reason) <> av.status")
    assert y.fetchone()[0] == 0
    c.close()
