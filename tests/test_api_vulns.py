"""
2-4 취약점 처리 흐름·처리 기한 API — 테스트 클러스터의 API 스크래치 DB 에서(test_api.py 의 픽스처·도우미를 그대로 씀).
규칙 자체는 DB 시험(test_vuln_cases_db.py)이 넓게 본다. 여기서는 HTTP 로 옮겨지는 모양, 목록·상세의 기한, 집계 범위(부서 담당자에게
다른 부서 수치가 새지 않는지), 기한 잡 스크립트(실제 Discord 로 보내지 않음)를 본다.
"""
import datetime as dt
import secrets
import sys
import threading
import uuid
from pathlib import Path

import pytest

from conftest import API_SCRATCH_DB, _connect
from test_api import BASE, DEPT, OTHER_DEPT, adb, client, csrf, env, login_full, mkuser, post, sql1  # noqa: F401
from test_api_cases import new_event

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))


def new_vuln(adb, severity="LOW", dept=DEPT, example=False):
    """기본은 '실제 점검 결과'(scan_run 있음, 3-2 부터 화면 기본값에 보임). example=True 면 손으로 적은 예시."""
    with adb.cursor() as cur:
        cur.execute("INSERT INTO vulnerabilities (description, cvss_score, severity, source) VALUES (%s, 5.0, %s, 'MANUAL') "
                    "RETURNING vuln_id", ("api 취약점 " + secrets.token_hex(3), severity))
        vid = cur.fetchone()[0]
        cur.execute("SELECT asset_id FROM assets WHERE department = %s ORDER BY asset_id LIMIT 1", (dept,))
        aid = cur.fetchone()[0]
        run = None
        if not example:                    # 자산마다 같은 점검 하나를 쓴다(뒤 점검이 생기면 앞 건이 '안 보임'이 되므로)
            cur.execute("INSERT INTO scan_runs (tool, target_asset_id, target_hostname, scanned_at) VALUES ('pytest', %s, %s, '2026-01-01') "
                        "ON CONFLICT (tool, target_hostname, scanned_at) DO UPDATE SET tool = excluded.tool RETURNING scan_run_id",
                        (aid, f"pytest-{aid}"))
            run = cur.fetchone()[0]
        cur.execute("INSERT INTO asset_vulnerabilities (asset_id, vuln_id, status, observed_detail, scan_run_id) "
                    "VALUES (%s, %s, 'OPEN', 'x', %s)", (aid, vid, run))
    return aid, vid


@pytest.fixture(scope="module")
def people(env, adb):
    app, _ = env
    us = {"admin": mkuser(adb, app, "ADMIN"), "admin2": mkuser(adb, app, "ADMIN"), "an1": mkuser(adb, app, "ANALYST"),
          "an2": mkuser(adb, app, "ANALYST"), "mgr": mkuser(adb, app, "MANAGER", mfa=False),
          "dept": mkuser(adb, app, "DEPT_USER", DEPT, mfa=False), "other": mkuser(adb, app, "DEPT_USER", OTHER_DEPT, mfa=False)}
    cs = {k: login_full(app, adb, u) for k, u in us.items()}
    return us, cs


def url(key, suffix=""):
    return f"/api/v1/assets/{key[0]}/vulnerabilities/{key[1]}" + (f"/{suffix}" if suffix else "")


def detail(c, key):
    r = c.get(url(key))
    assert r.status_code == 200, r.text
    return r.json()


def act(c, key, path, body=None, version=None):
    if version is None:
        version = detail(c, key)["case"]["version"]
    return post(c, url(key, path), {"version": version, **(body or {})})


def kst_today():
    return dt.datetime.now(dt.timezone(dt.timedelta(hours=9))).date()


def test_full_flow_detail_and_deadline(env, adb, people):
    us, cs = people
    key = new_vuln(adb, "HIGH")
    d = detail(cs["an1"], key)
    assert d["case"]["state"] == "NEW" and d["status"] == "OPEN"
    assert set(d["allowed_actions"]) == {"ASSIGN", "CLAIM", "PROPOSE_CLOSE"}
    dl = d["case"]["deadline"]
    assert dl["due_date"] == str(kst_today() + dt.timedelta(days=30)) and dl["period_days"] == 30
    assert dl["basis_severity"] == "HIGH" and dl["overdue"] is False and dl["met"] is None
    assert d["scan"]["not_in_later_scan_since"] is None
    assert act(cs["an1"], key, "assign", {"assignee_user_id": us["dept"].uid}).status_code == 200
    dd = detail(cs["dept"], key)
    assert dd["allowed_actions"] == ["START"] and dd["case"]["assignee"]["display_name"] == "시험 DEPT_USER"
    assert act(cs["dept"], key, "start").status_code == 200
    v = detail(cs["dept"], key)["case"]["version"]
    req = str(uuid.uuid4())
    r1 = post(cs["dept"], url(key, "responses"), {"version": v, "action_taken": "설정 변경", "request_id": req})
    r2 = post(cs["dept"], url(key, "responses"), {"version": v, "action_taken": "설정 변경", "request_id": req})
    assert r1.status_code == r2.status_code == 200 and r2.json()["replayed"] is True
    assert act(cs["dept"], key, "request-review").status_code == 200
    assert act(cs["an1"], key, "close").status_code == 200
    d = detail(cs["an2"], key)
    assert d["case"]["state"] == "CLOSED" and d["case"]["close_reason"] == "FIXED" and d["status"] == "PATCHED"
    assert d["case"]["deadline"]["met"] is True and d["allowed_actions"] == ["REOPEN"]
    assert [h["action"] for h in d["history"]] == ["ASSIGN", "START", "RESPOND", "REQUEST_REVIEW", "CLOSE"]
    assert d["history"][-1]["on_time"] is True
    for h in detail(cs["dept"], key)["history"]:
        assert set(h["actor"] or {}) <= {"user_id", "display_name"} and "actor_role" not in h
    assert sql1(adb, "SELECT count(*) FROM fn_verify_audit_chain()")[0] == 0


def test_error_kinds_and_risk_acceptance(env, adb, people):
    us, cs = people
    key = new_vuln(adb, "MEDIUM")
    hidden = new_vuln(adb, dept=OTHER_DEPT)
    assert cs["dept"].get(url(hidden)).status_code == 404
    r = act(cs["dept"], hidden, "claim", version=1)
    assert r.status_code == 404 and r.json()["message"] == "취약점이 없습니다."
    assert cs["dept"].get(url(hidden, "assignees")).status_code == 404
    assert cs["dept"].get(url(key, "assignees")).status_code == 403
    assert act(cs["mgr"], key, "claim").status_code == 403
    assert act(cs["an1"], key, "close").json()["error"] == "invalid_state"
    assert act(cs["an1"], key, "claim", version=99).json()["error"] == "version_conflict"
    # 위험 수용: 분석가 403, 날짜 없음·과거·90일 넘음 400, 관리자 + 날짜면 200
    until = str(kst_today() + dt.timedelta(days=30))
    r = act(cs["an1"], key, "close-now", {"reason": "RISK_ACCEPTED", "note": "보완 통제", "accept_until": until})
    assert r.status_code == 403
    for bad, word in ((None, "날짜"), (str(kst_today()), "내일"), (str(kst_today() + dt.timedelta(days=91)), "90일")):
        r = act(cs["admin"], key, "close-now", {"reason": "RISK_ACCEPTED", "note": "보완 통제", "accept_until": bad})
        assert r.status_code == 400 and word in r.json()["message"], (bad, r.text)
    r = act(cs["admin"], key, "close-now", {"reason": "DUPLICATE", "note": "x"})
    assert r.status_code == 422                                                       # 취약점에는 중복 사유가 없다
    r = act(cs["admin"], key, "close-now", {"reason": "RISK_ACCEPTED", "note": "보완 통제", "accept_until": until})
    assert r.status_code == 200, r.text
    d = detail(cs["mgr"], key)
    assert d["status"] == "ACCEPTED_RISK" and d["case"]["accepted_until"] == until and d["case"]["deadline"]["met"] is True
    # 제안 → 다른 관리자가 날짜와 함께 종료(HIGH)
    k2 = new_vuln(adb, "HIGH")
    assert act(cs["an1"], k2, "propose-close", {"reason": "RISK_ACCEPTED", "note": "예외 승인 요청"}).status_code == 200
    assert act(cs["an2"], k2, "close", {"accept_until": until}).status_code == 403
    assert act(cs["admin"], k2, "close", {"accept_until": until}).status_code == 200


def test_list_filters_and_event_deadline_fields(env, adb, people):
    us, cs = people
    k_over = new_vuln(adb, "CRITICAL")
    k_soon = new_vuln(adb, "LOW")
    with adb.cursor() as cur:
        cur.execute("UPDATE vuln_cases SET due_date = fn_kst_date(now()) - 1 WHERE asset_id = %s AND vuln_id = %s", k_over)
        cur.execute("UPDATE vuln_cases SET due_date = fn_kst_date(now()) WHERE asset_id = %s AND vuln_id = %s", k_soon)
    r = cs["an1"].get("/api/v1/vulnerability-cases", params={"deadline": "overdue", "page_size": 100})
    keys = {(i["asset_id"], i["vuln_id"]) for i in r.json()["items"]}
    assert k_over in keys and k_soon not in keys
    item = next(i for i in r.json()["items"] if (i["asset_id"], i["vuln_id"]) == k_over)
    assert item["overdue"] is True and item["severity"] == "CRITICAL" and "ip_address" not in item
    r = cs["an1"].get("/api/v1/vulnerability-cases", params={"deadline": "due_soon", "page_size": 100})
    assert k_soon in {(i["asset_id"], i["vuln_id"]) for i in r.json()["items"]}
    assert act(cs["an1"], k_over, "claim").status_code == 200
    r = cs["an1"].get("/api/v1/vulnerability-cases", params={"assignee": "me", "state": "ASSIGNED"})
    assert [(i["asset_id"], i["vuln_id"]) for i in r.json()["items"]] == [k_over]
    assert r.json()["items"][0]["assignee"]["user_id"] == us["an1"].uid
    r = cs["dept"].get("/api/v1/vulnerability-cases", params={"page_size": 100})
    assert {i["department"] for i in r.json()["items"]} == {DEPT}
    # 이벤트: 기한 있는 건과 없는 건을 구분
    eid = new_event(adb, "HIGH")
    with adb.cursor() as cur:
        cur.execute("SELECT event_id FROM security_events WHERE source_code <> 'pytest_collected' "   # 예시·합성(3-1: 기한 없음)
                    "ORDER BY event_id LIMIT 1")
        old = cur.fetchone()[0]
    ev = cs["an1"].get(f"/api/v1/events/{eid}").json()
    assert ev["case"]["deadline"]["basis_severity"] == "HIGH" and ev["case"]["deadline"]["overdue"] is False
    assert cs["an1"].get(f"/api/v1/events/{old}").json()["case"]["deadline"] is None
    items = cs["an1"].get("/api/v1/events", params={"deadline": "any", "page_size": 100}).json()["items"]   # 기본 = 실제만
    mine = next(i for i in items if i["event_id"] == eid)
    assert mine["has_deadline"] is True and mine["due_at"] and mine["overdue"] is False
    none = cs["an1"].get("/api/v1/events", params={"deadline": "none", "page_size": 5, "kind": "all"}).json()["items"]
    assert none and all(i["has_deadline"] is False and i["due_at"] is None and i["overdue"] is None for i in none)


def test_stats_scope_no_leak_to_dept_user(env, adb, people):
    us, cs = people
    before = {k: cs[k].get("/api/v1/stats/cases").json() for k in ("admin", "dept")}
    k = new_vuln(adb, "HIGH", dept=OTHER_DEPT)
    with adb.cursor() as cur:
        cur.execute("UPDATE vuln_cases SET due_date = fn_kst_date(now()) - 5 WHERE asset_id = %s AND vuln_id = %s", k)
    after = {k_: cs[k_].get("/api/v1/stats/cases").json() for k_ in ("admin", "dept")}
    assert after["admin"]["vulnerabilities"]["overdue"] == before["admin"]["vulnerabilities"]["overdue"] + 1
    assert after["dept"]["vulnerabilities"] == before["dept"]["vulnerabilities"]
    for part in ("events", "vulnerabilities"):
        assert {d["department"] for d in after["dept"][part]["by_department"]} <= {DEPT}
        assert set(after["dept"][part]["by_state"]) == {"NEW", "ASSIGNED", "IN_PROGRESS", "PENDING_REVIEW", "CLOSED"}
    assert OTHER_DEPT in {d["department"] for d in after["admin"]["vulnerabilities"]["by_department"]}
    comp = after["admin"]["vulnerabilities"]["compliance"]
    assert comp["closed_with_deadline"] >= comp["on_time"] >= 1 and 0 < comp["rate"] <= 1
    assert cs["mgr"].get("/api/v1/stats/cases", params={"days": 30, "sim": "exclude"}).status_code == 200


def test_concurrent_vuln_claims_one_wins(env, adb, people):
    _, cs = people
    key = new_vuln(adb)
    v = detail(cs["an1"], key)["case"]["version"]
    toks = {k: csrf(cs[k]) for k in ("an1", "an2", "admin")}
    out = {}
    barrier = threading.Barrier(3)

    def go(k):
        barrier.wait()
        out[k] = post(cs[k], url(key, "claim"), {"version": v}, token=toks[k])

    ts = [threading.Thread(target=go, args=(k,)) for k in toks]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert sorted(r.status_code for r in out.values()) == [200, 409, 409], {k: r.text for k, r in out.items()}
    assert sql1(adb, "SELECT count(*) FROM vuln_case_history WHERE asset_id = %s AND vuln_id = %s", key)[0] == 1


def test_stored_text_and_docs(env, adb, people):
    _, cs = people
    key = new_vuln(adb)
    payload = "<script>window.__xss=1</script><img src=x onerror=\"window.__xss=2\">"
    assert act(cs["an1"], key, "claim").status_code == 200
    assert act(cs["an1"], key, "start").status_code == 200
    v = detail(cs["an1"], key)["case"]["version"]
    assert post(cs["an1"], url(key, "responses"), {"version": v, "action_taken": payload,
                                                   "request_id": str(uuid.uuid4())}).status_code == 200
    r = cs["an1"].get(url(key))
    assert r.headers["content-type"].startswith("application/json") and r.headers["x-content-type-options"] == "nosniff"
    assert [x["action_taken"] for x in r.json()["responses"]] == [payload]
    paths = cs["admin"].get("/openapi.json").json()["paths"]
    for p in ("assign", "claim", "start", "responses", "request-review", "propose-close", "close", "close-now",
              "send-back", "reopen", "assignees"):
        assert f"/api/v1/assets/{{asset_id}}/vulnerabilities/{{vuln_id}}/{p}" in paths, p
    for p in ("/api/v1/vulnerability-cases", "/api/v1/stats/cases", "/api/v1/assets/{asset_id}/vulnerabilities/{vuln_id}"):
        assert p in paths
    assert cs["mgr"].get("/openapi.json").status_code in (403, 404)


# ---------------------------------------------------------------------------
# 기한 잡 스크립트 — svc_deadline 으로, 실제 Discord 로 보내지 않는다(notify 를 바꿔 끼움)
# ---------------------------------------------------------------------------
@pytest.fixture
def job(adb, monkeypatch):
    import deadline_job
    sent = []

    def fake_notify(title, message, subtitle=None, url=None):
        sent.append((title, message, subtitle))
        return ["fake"]

    def connect():
        c = _connect(API_SCRATCH_DB)
        with c.cursor() as cur:
            cur.execute("SET ROLE svc_deadline")
        c.commit()
        return c

    monkeypatch.setattr(deadline_job, "notify", fake_notify)
    monkeypatch.setattr(deadline_job, "connect", connect)
    with adb.cursor() as cur:
        cur.execute("DELETE FROM alert_log WHERE alert_type = 'DEADLINE_DIGEST'")
    yield deadline_job, sent
    with adb.cursor() as cur:
        cur.execute("DELETE FROM alert_log WHERE alert_type = 'DEADLINE_DIGEST'")


def _close_all_open_overdue(adb):
    """다른 시험이 남긴 초과·임박 건을 기한 밖으로 밀어 둔다(이 시험만의 상태에서 시작)."""
    with adb.cursor() as cur:
        cur.execute("UPDATE vuln_cases SET due_date = fn_kst_date(now()) + 400 WHERE state <> 'CLOSED'")
        cur.execute("UPDATE event_cases SET due_at = now() + interval '400 days' WHERE has_deadline AND state <> 'CLOSED'")


def test_deadline_job_digest_once_and_nothing(env, adb, job, capsys):
    mod, sent = job
    _close_all_open_overdue(adb)
    assert mod.main(["digest"]) == 0
    assert sent == [] and "nothing" in capsys.readouterr().out                       # 해당 없음 → 보내지 않음
    k = new_vuln(adb, "CRITICAL")
    with adb.cursor() as cur:
        cur.execute("UPDATE vuln_cases SET due_date = fn_kst_date(now()) - 2 WHERE asset_id = %s AND vuln_id = %s", k)
        cur.execute("SELECT host(ip_address) FROM assets WHERE asset_id = %s", (k[0],))
        ip = cur.fetchone()[0]
    assert mod.main(["digest"]) == 0
    assert len(sent) == 1
    title, body, sub = sent[0]
    assert "기한 초과 1건" in body and "취약점 #" in body and sub.startswith("digest:")
    assert ip is None or ip not in body
    assert mod.main(["digest"]) == 0 and len(sent) == 1                              # 같은 날 두 번째는 보내지 않음
    assert sql1(adb, "SELECT count(*), max(array_to_string(channels, ',')) FROM alert_log "
                     "WHERE alert_type = 'DEADLINE_DIGEST'") == (1, "fake")
    _close_all_open_overdue(adb)


def test_deadline_job_failed_send_is_retried(env, adb, job, monkeypatch):
    mod, sent = job
    _close_all_open_overdue(adb)
    k = new_vuln(adb, "HIGH")
    with adb.cursor() as cur:
        cur.execute("UPDATE vuln_cases SET due_date = fn_kst_date(now()) - 1 WHERE asset_id = %s AND vuln_id = %s", k)
    monkeypatch.setattr(mod, "notify", lambda *a, **kw: [])                          # 어느 채널로도 못 보냄
    assert mod.main(["digest"]) == 1
    sent2 = []
    monkeypatch.setattr(mod, "notify", lambda t, m, subtitle=None, url=None: sent2.append(m) or ["fake"])
    assert mod.main(["digest"]) == 0 and len(sent2) == 1
    assert sql1(adb, "SELECT count(*) FROM alert_log WHERE alert_type = 'DEADLINE_DIGEST'")[0] == 1
    _close_all_open_overdue(adb)


def test_deadline_job_refresh_twice_same(env, adb, job):
    mod, _ = job
    k = new_vuln(adb, "LOW")
    with adb.cursor() as cur:
        cur.execute("UPDATE vuln_cases SET state = 'CLOSED', close_reason = 'RISK_ACCEPTED', closed_by = "
                    "(SELECT min(user_id) FROM app_users), closed_at = now(), accepted_until = fn_kst_date(now()) - 1 "
                    "WHERE asset_id = %s AND vuln_id = %s", k)
    c = mod.connect()
    try:
        assert mod.refresh(c)["expired"] >= 1
        assert mod.refresh(c)["expired"] == 0
    finally:
        c.close()
    st = sql1(adb, "SELECT c.state, av.status, c.cycle_opened_at = fn_vuln_due_end(fn_kst_date(now()) - 1) "
                   "FROM vuln_cases c JOIN asset_vulnerabilities av USING (asset_id, vuln_id) "
                   "WHERE asset_id = %s AND vuln_id = %s", k)
    assert st == ("NEW", "OPEN", True)
