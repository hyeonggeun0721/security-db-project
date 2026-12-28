"""
2-3 이벤트 처리 흐름 API — 테스트 클러스터의 API 스크래치 DB 에서 (test_api.py 의 픽스처·도우미를 그대로 씀).
권한 판단 자체는 DB 시험(test_event_cases_db.py)이 넓게 본다. 여기서는 HTTP 로 옮겨지는 모양을 본다:
404/403/409(invalid_state·version_conflict)/400, 상세의 처리 상태·이력·할 수 있는 동작, 목록 필터, 재전송, 동시 요청, 저장된 글자.
"""
import secrets
import threading
import uuid

import pytest

from test_api import BASE, DEPT, OTHER_DEPT, adb, client, csrf, env, login_full, mkuser, post, sql1  # noqa: F401


def new_event(adb, severity="LOW", dept=DEPT):
    with adb.cursor() as cur:
        cur.execute("SELECT asset_id FROM assets WHERE department = %s ORDER BY asset_id LIMIT 1", (dept,))
        asset = cur.fetchone()[0]
        cur.execute("SELECT event_type_name FROM event_types ORDER BY 1 LIMIT 1")
        et = cur.fetchone()[0]
        cur.execute("INSERT INTO security_events (asset_id, event_type, severity, status, description, detected_at, source_code) "
                    "VALUES (%s, %s, %s, 'OPEN', %s, now() - interval '1 hour', 'pytest_collected') RETURNING event_id",
                    (asset, et, severity, "api 처리 " + secrets.token_hex(3)))
        return cur.fetchone()[0]


@pytest.fixture(scope="module")
def people(env, adb):
    app, _ = env
    us = {"admin": mkuser(adb, app, "ADMIN"), "an1": mkuser(adb, app, "ANALYST"), "an2": mkuser(adb, app, "ANALYST"),
          "mgr": mkuser(adb, app, "MANAGER", mfa=False), "dept": mkuser(adb, app, "DEPT_USER", DEPT, mfa=False),
          "other": mkuser(adb, app, "DEPT_USER", OTHER_DEPT, mfa=False)}
    cs = {k: login_full(app, adb, u) for k, u in us.items()}
    return us, cs


def detail(c, eid):
    r = c.get(f"/api/v1/events/{eid}")
    assert r.status_code == 200, r.text
    return r.json()


def act(c, eid, path, body=None, version=None):
    if version is None:
        version = detail(c, eid)["case"]["version"]
    return post(c, f"/api/v1/events/{eid}/{path}", {"version": version, **(body or {})})


def test_full_flow_and_detail(env, adb, people):
    us, cs = people
    eid = new_event(adb, "HIGH")
    d = detail(cs["an1"], eid)
    assert d["case"]["state"] == "NEW" and d["case"]["assignee"] is None and d["status"] == "OPEN"
    assert set(d["allowed_actions"]) == {"ASSIGN", "CLAIM", "PROPOSE_CLOSE"}            # HIGH → 바로 종료 없음
    r = act(cs["an1"], eid, "assign", {"assignee_user_id": us["dept"].uid})
    assert r.status_code == 200 and r.json()["state"] == "ASSIGNED", r.text
    d = detail(cs["dept"], eid)
    assert d["case"]["assignee"] == {"user_id": us["dept"].uid, "display_name": "시험 DEPT_USER"}
    assert d["allowed_actions"] == ["START"]
    assert act(cs["dept"], eid, "start").status_code == 200
    v = detail(cs["dept"], eid)["case"]["version"]
    req = str(uuid.uuid4())
    r1 = post(cs["dept"], f"/api/v1/events/{eid}/responses", {"version": v, "action_taken": "패치 적용", "request_id": req})
    r2 = post(cs["dept"], f"/api/v1/events/{eid}/responses", {"version": v, "action_taken": "패치 적용", "request_id": req})
    assert r1.status_code == 200 and r2.status_code == 200, (r1.text, r2.text)
    assert r1.json()["response_id"] == r2.json()["response_id"] and r2.json()["replayed"] is True
    assert act(cs["dept"], eid, "request-review").status_code == 200
    d = detail(cs["an1"], eid)
    assert d["case"]["state"] == "PENDING_REVIEW" and d["case"]["review_kind"] == "COMPLETION" and d["status"] == "IN_PROGRESS"
    assert len([x for x in d["responses"] if x["app_user"]]) == 1
    # 부서 담당자 화면: 이력이 보이고, 사람은 이름만
    dd = detail(cs["dept"], eid)
    assert [h["action"] for h in dd["history"]] == ["ASSIGN", "START", "RESPOND", "REQUEST_REVIEW"]
    for h in dd["history"]:
        assert set(h["actor"]) == {"user_id", "display_name"} and "actor_role" not in h
    assert act(cs["an1"], eid, "close").status_code == 200
    d = detail(cs["an1"], eid)
    assert d["case"]["state"] == "CLOSED" and d["case"]["close_reason"] == "FIXED" and d["status"] == "RESOLVED"
    assert d["allowed_actions"] == ["REOPEN"]
    assert detail(cs["dept"], eid)["allowed_actions"] == []
    assert sql1(adb, "SELECT count(*) FROM fn_verify_audit_chain()")[0] == 0


def test_error_kinds(env, adb, people):
    us, cs = people
    eid = new_event(adb, "CRITICAL")
    hidden = new_event(adb, dept=OTHER_DEPT)
    # 볼 수 없음 → 404 (상세·동작·배정 후보 모두)
    assert cs["dept"].get(f"/api/v1/events/{hidden}").status_code == 404
    r = act(cs["dept"], hidden, "claim", version=1)
    assert r.status_code == 404 and r.json()["error"] == "not_found"
    assert cs["dept"].get(f"/api/v1/events/{hidden}/assignees").status_code == 404
    # 권한 → 403
    r = act(cs["mgr"], eid, "claim")
    assert (r.status_code, r.json()["error"]) == (403, "forbidden") and "조회만" in r.json()["message"]
    r = act(cs["dept"], eid, "claim")
    assert r.status_code == 403
    assert cs["dept"].get(f"/api/v1/events/{eid}/assignees").status_code == 403
    # 상태 → 409 invalid_state
    r = act(cs["an1"], eid, "close")
    assert (r.status_code, r.json()["error"]) == (409, "invalid_state")
    r = act(cs["an1"], eid, "close-now", {"reason": "FALSE_POSITIVE", "note": "오탐"})
    assert (r.status_code, r.json()["error"]) == (409, "invalid_state") and "높음·긴급" in r.json()["message"]
    # 충돌 → 409 version_conflict
    v = detail(cs["an1"], eid)["case"]["version"]
    assert act(cs["an1"], eid, "claim", version=v).status_code == 200
    r = act(cs["an2"], eid, "assign", {"assignee_user_id": us["an2"].uid}, version=v)
    assert (r.status_code, r.json()["error"]) == (409, "version_conflict")
    # 입력 → 400 / 422
    r = act(cs["an1"], eid, "assign", {"assignee_user_id": us["other"].uid})
    assert (r.status_code, r.json()["error"]) == (400, "invalid_input") and "맡을 수 없" in r.json()["message"]
    r = act(cs["an1"], eid, "propose-close", {"reason": "DUPLICATE", "note": "중복", "duplicate_of": eid})
    assert r.status_code == 400 and "자기 자신" in r.json()["message"]
    assert act(cs["an1"], eid, "propose-close", {"reason": "FIXED", "note": "x"}).status_code == 422
    assert act(cs["an1"], eid, "send-back", {"note": ""}).status_code == 422
    r = post(cs["an1"], f"/api/v1/events/{eid}/responses", {"version": 1, "action_taken": "x" * 2001, "request_id": str(uuid.uuid4())})
    assert r.status_code == 422
    # 높음 건: 제안한 사람은 종료 못 함 → 403, 다른 분석가는 됨
    assert act(cs["an1"], eid, "propose-close", {"reason": "FALSE_POSITIVE", "note": "오탐 확인"}).status_code == 200
    r = act(cs["an1"], eid, "close")
    assert r.status_code == 403 and "다른" in r.json()["message"]
    assert "CLOSE" not in detail(cs["an1"], eid)["allowed_actions"]
    assert "CLOSE" in detail(cs["an2"], eid)["allowed_actions"]
    assert act(cs["an2"], eid, "close").status_code == 200


def test_csrf_and_login_required(env, adb, people):
    app, _ = env
    _, cs = people
    eid = new_event(adb)
    r = cs["an1"].post(f"/api/v1/events/{eid}/claim", json={"version": 1})
    assert r.status_code == 403
    anon = client(app)
    r = post(anon, f"/api/v1/events/{eid}/claim", {"version": 1}, token=csrf(anon))
    assert r.status_code == 401


def test_list_filters(env, adb, people):
    us, cs = people
    mine = new_event(adb)
    free = new_event(adb)
    pend = new_event(adb)
    assert act(cs["an1"], mine, "claim").status_code == 200
    assert act(cs["an2"], pend, "propose-close", {"reason": "FALSE_POSITIVE", "note": "오탐"}).status_code == 200

    since = sql1(adb, "SELECT now() - interval '90 minutes'")[0].isoformat()

    def ids(c, **q):
        r = c.get("/api/v1/events", params={"page_size": 100, "since": since, **q})
        assert r.status_code == 200, r.text
        return {i["event_id"]: i for i in r.json()["items"]}

    got = ids(cs["an1"], assignee="me")
    assert mine in got and free not in got and got[mine]["case_state"] == "ASSIGNED"
    assert got[mine]["assignee"]["user_id"] == us["an1"].uid
    assert free in ids(cs["an1"], assignee="none", case_state="NEW")
    assert mine not in ids(cs["an1"], assignee="none")
    assert mine in ids(cs["an1"], assignee=str(us["an1"].uid))
    p = ids(cs["an1"], pending_review="true")
    assert pend in p and mine not in p and all(i["case_state"] == "PENDING_REVIEW" for i in p.values())
    assert ids(cs["an1"], pending_review="true", case_state="NEW") == {}
    assert cs["an1"].get("/api/v1/events", params={"assignee": "x;drop"}).status_code == 422
    assert cs["an1"].get("/api/v1/events", params={"case_state": "DONE"}).status_code == 422
    # 부서 담당자 목록에는 다른 부서 이벤트가 없다
    hidden = new_event(adb, dept=OTHER_DEPT)
    assert hidden not in ids(cs["dept"], assignee="none")


def test_assignees_only_eligible(env, adb, people):
    us, cs = people
    eid = new_event(adb, dept=DEPT)
    r = cs["an1"].get(f"/api/v1/events/{eid}/assignees")
    assert r.status_code == 200
    got = {i["user_id"]: i["role"] for i in r.json()["items"]}
    assert us["dept"].uid in got and us["an1"].uid in got and us["admin"].uid in got
    assert us["other"].uid not in got and us["mgr"].uid not in got


def test_concurrent_claims_one_wins(env, adb, people):
    _, cs = people
    eid = new_event(adb)
    v = detail(cs["an1"], eid)["case"]["version"]
    toks = {k: csrf(cs[k]) for k in ("an1", "an2", "admin")}
    out = {}
    barrier = threading.Barrier(3)

    def go(k):
        barrier.wait()
        out[k] = post(cs[k], f"/api/v1/events/{eid}/claim", {"version": v}, token=toks[k])

    ts = [threading.Thread(target=go, args=(k,)) for k in toks]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    codes = sorted(r.status_code for r in out.values())
    assert codes == [200, 409, 409], {k: r.text for k, r in out.items()}
    assert all(r.json()["error"] in ("version_conflict", "invalid_state") for r in out.values() if r.status_code == 409)
    assert sql1(adb, "SELECT count(*) FROM event_case_history WHERE event_id = %s", (eid,))[0] == 1


def test_stored_text_is_not_executed(env, adb, people):
    """조치 내용·사유는 원문 그대로 저장·JSON 으로만 나간다. 2-5 화면에서 이 글자가 스크립트로 실행되지 않는지 이 이벤트로 확인한다."""
    _, cs = people
    eid = new_event(adb)
    payload = "<script>window.__xss=1</script><img src=x onerror=\"window.__xss=2\">"
    assert act(cs["an1"], eid, "claim").status_code == 200
    assert act(cs["an1"], eid, "start").status_code == 200
    v = detail(cs["an1"], eid)["case"]["version"]
    r = post(cs["an1"], f"/api/v1/events/{eid}/responses",
             {"version": v, "action_taken": payload, "request_id": str(uuid.uuid4())})
    assert r.status_code == 200
    r = cs["an1"].get(f"/api/v1/events/{eid}")
    assert r.headers["content-type"].startswith("application/json")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "script-src 'self'" in r.headers["content-security-policy"] or "default-src" in r.headers["content-security-policy"]
    assert [x["action_taken"] for x in r.json()["responses"] if x["app_user"]] == [payload]
    # HTML 화면 중 이 글자를 그리는 곳이 아직 없다(2-5). 있는 화면들에 새어 나오지 않는지만 본다.
    for path in ("/me",):
        page = cs["an1"].get(path)
        assert "<script>window.__xss" not in page.text


def test_docs_lists_case_endpoints(env, people):
    _, cs = people
    spec = cs["admin"].get("/openapi.json")
    assert spec.status_code == 200
    paths = spec.json()["paths"]
    for p in ("assign", "claim", "start", "responses", "request-review", "propose-close", "close", "close-now",
              "send-back", "reopen", "assignees"):
        assert f"/api/v1/events/{{event_id}}/{p}" in paths, p
    page = cs["admin"].get("/docs").text
    assert "close-now" in page and "send-back" in page


def test_api_admin_case_only_duplicate_is_friendly(env, adb):
    """2-3 C: 대소문자만 다른 아이디로 create-admin → DB 오류 원문이 아니라 알아듣는 문구."""
    from test_api import _admin_script
    app, _ = env
    first = mkuser(adb, app, "ANALYST")
    upper = first.login.upper()
    r = _admin_script(["create-admin", "--login", upper, "--name", "겹침", "--additional", "--password-stdin"],
                      "Case-" + secrets.token_urlsafe(14) + "\n")
    assert r.returncode != 0
    assert "대소문자만 다른" in r.stderr and first.login in r.stderr
    assert "Traceback" not in r.stderr and "UniqueViolation" not in r.stderr and "duplicate key" not in r.stderr
