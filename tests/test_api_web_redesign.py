"""
화면 개편(2026-12-31) — 글자 찾기·빠른 보기·자산 이름, 이벤트 묶음 처리, 할 일의 '바로 하기'와 두 동작 이어 하기.
권한·종료 규칙은 DB 함수가 정한다. 여기서는 새 화면 길이 그 규칙을 건너뛰지 않는지와 다른 부서 것이 새지 않는지를 본다.
"""
import html as htmllib
import re
import secrets
import uuid

import pytest

from app import routes_cases
from app.deps import ApiError
from test_api import DEPT, OTHER_DEPT, adb, client, csrf, env, login_full, mkuser, post, sql1  # noqa: F401
from test_api_cases import new_event, people  # noqa: F401
from test_api_vulns import new_vuln
from test_api_web_fixes import _sim_event, section
from test_api_web_pages import HTML, ev_act, form_token, page, submit, version_in


def state(adb, eid):
    return sql1(adb, "SELECT state FROM event_cases WHERE event_id = %s", (eid,))[0]


def pick(adb, eid):
    return f"{eid}:{sql1(adb, 'SELECT version FROM event_cases WHERE event_id = %s', (eid,))[0]}"


def bulk(c, action, picks, status=200, **fields):
    r = c.post("/events/bulk", data={"csrf": form_token(page(c, "/events")), "action": action, "pick": picks, **fields},
               headers=HTML, follow_redirects=False)
    assert r.status_code == status, (r.status_code, r.text[:1500])
    return r.text


def done(html):
    return int(re.search(r"✓ (\d+)건 처리했습니다", html).group(1))


def ids_in(html):
    return {int(x) for x in re.findall(r'href="/events/(\d+)"', html)}


def respond(c, eid):
    submit(c, f"/events/{eid}/act", ev_act(c, eid, "RESPOND_REVIEW", action_taken="고침", request_id=str(uuid.uuid4())))


# ---------------------------------------------------------------------------
# 찾기
# ---------------------------------------------------------------------------
def test_event_search(env, adb, people):
    _, cs = people
    word = "낱말" + secrets.token_hex(4)
    a, b, other = new_event(adb), new_event(adb), new_event(adb, "LOW", OTHER_DEPT)
    with adb.cursor() as cur:
        for i, t in ((a, word + " 100%_끝"), (b, word + " 100xy끝"), (other, word)):
            cur.execute("UPDATE security_events SET description = %s WHERE event_id = %s", (t, i))
    get = lambda c, **q: c.get("/events", params=q, headers=HTML).text  # noqa: E731
    assert ids_in(get(cs["an1"], q=word)) == {a, b, other}
    assert ids_in(get(cs["dept"], q=word)) == {a, b}                       # 다른 부서 것은 찾기로도 안 나온다
    assert ids_in(get(cs["an1"], q="100%_끝")) == {a}                       # % 와 _ 는 글자 그대로
    assert a in ids_in(get(cs["an1"], q=f"#{a}")) and a in ids_in(get(cs["an1"], q=str(a)))
    name = sql1(adb, "SELECT asset_name FROM assets JOIN security_events USING (asset_id) WHERE event_id = %s", (a,))[0]
    assert ids_in(get(cs["an1"], q=name[:4], assignee="none"))
    assert "조건에 맞는 이벤트가 없습니다." in get(cs["an1"], q="없는말" + secrets.token_hex(6))
    evil = '"><script>x</script>'
    assert "<script" not in get(cs["an1"], q=evil) and htmllib.escape(evil, quote=False)[2:] in get(cs["an1"], q=evil)
    assert cs["an1"].get("/events", params={"q": "a\x00b"}, headers=HTML).status_code in (400, 422)
    assert cs["an1"].get("/events", params={"q": "가" * 101}, headers=HTML).status_code == 422
    j = cs["an1"].get("/api/v1/events", params={"q": word}).json()
    assert {i["event_id"] for i in j["items"]} == {a, b, other}


def test_vuln_search(env, adb, people):
    _, cs = people
    mine, other = new_vuln(adb), new_vuln(adb, dept=OTHER_DEPT)
    word = "낱말" + secrets.token_hex(4)
    with adb.cursor() as cur:
        cur.execute("UPDATE vulnerabilities SET description = %s WHERE vuln_id = ANY(%s)", (word, [mine[1], other[1]]))
    found = lambda c, q: set(re.findall(r'href="/vulns/(\d+)/(\d+)"', c.get("/vulns", params={"q": q}, headers=HTML).text))  # noqa: E731
    s = lambda k: (str(k[0]), str(k[1]))  # noqa: E731
    assert found(cs["an1"], word) == {s(mine), s(other)} and found(cs["dept"], word) == {s(mine)}
    assert s(mine) in found(cs["an1"], f"#{mine[1]}")


def test_quick_views_chips_and_asset_names(env, adb, people):
    _, cs = people
    aid, name = sql1(adb, "SELECT asset_id, asset_name FROM assets WHERE department = %s ORDER BY asset_id LIMIT 1", (DEPT,))
    oname = sql1(adb, "SELECT asset_name FROM assets a WHERE department = %s AND NOT EXISTS "
                      "(SELECT 1 FROM assets b WHERE b.asset_name = a.asset_name AND b.department = %s) LIMIT 1", (OTHER_DEPT, DEPT))[0]
    for base in ("/events", "/vulns"):
        for who, c in cs.items():
            t = page(c, base)
            nav = re.search(r'<ul class="quick">.*?</ul>', t, re.S)[0]
            links = re.findall(r'<a href="([^"]+)"( aria-current="true")?>([^<]+)</a>', nav)
            assert ("내 담당" in nav) == (who != "mgr") and ("내가 종료할 것" in nav) == (who in ("admin", "an1", "an2"))
            for url, _, label in links:
                v = page(c, htmllib.unescape(url))                          # 모든 빠른 보기가 열리고, 열면 그것만 '지금'으로 표시
                if url != "/unfixed":
                    assert re.findall(r'aria-current="true">([^<]+)</a>', re.search(r'<ul class="quick">.*?</ul>', v, re.S)[0]) == [label]
        t = page(cs["an1"], f"{base}?state=OPEN&asset_id={aid}&severity=LOW")
        assert f"자산: {name}" in t and "심각도: 낮음" in t
        off = htmllib.unescape(re.search(r'href="([^"]+)" aria-label="심각도: 낮음 조건 빼기"', t)[1])
        assert f"asset_id={aid}" in off and "severity=LOW" not in off
        assert oname in page(cs["an1"], base) and oname not in page(cs["dept"], base)   # 자산 이름도 볼 수 있는 것만


# ---------------------------------------------------------------------------
# 이벤트 묶음 처리
# ---------------------------------------------------------------------------
def test_event_bulk_flow_and_resend(env, adb, people):
    us, cs = people
    ks = [new_event(adb) for _ in range(3)]
    assert done(bulk(cs["an1"], "CLAIM", [pick(adb, k) for k in ks])) == 3
    assert done(bulk(cs["an1"], "ASSIGN", [pick(adb, k) for k in ks], assignee_user_id=str(us["dept"].uid))) == 3
    assert done(bulk(cs["dept"], "START", [pick(adb, k) for k in ks])) == 3
    picks, batch = [pick(adb, k) for k in ks], str(uuid.uuid4())
    for _ in range(2):                                                     # 두 번 보내도 조치는 한 번
        assert done(bulk(cs["dept"], "RESPOND", picks, action_taken="막음", batch_id=batch)) == 3
    assert sql1(adb, "SELECT count(*) FROM responses WHERE event_id = ANY(%s)", (ks,))[0] == 3
    assert done(bulk(cs["dept"], "REQUEST_REVIEW", [pick(adb, k) for k in ks])) == 3
    assert all(state(adb, k) == "PENDING_REVIEW" for k in ks)


def test_event_bulk_role_scope_stale_and_csrf(env, adb, people):
    us, cs = people
    a, b, other = new_event(adb), new_event(adb), new_event(adb, "LOW", OTHER_DEPT)
    stale = pick(adb, b)
    assert done(bulk(cs["an1"], "ASSIGN", [pick(adb, b)], assignee_user_id=str(us["an2"].uid))) == 1
    t = bulk(cs["an1"], "CLAIM", [pick(adb, a), stale])
    assert done(t) == 1 and "하지 못한 건 1개" in t
    assert done(bulk(cs["an1"], "ASSIGN", [pick(adb, other)], assignee_user_id=str(us["other"].uid))) == 1
    t = bulk(cs["dept"], "START", [pick(adb, other)])
    assert done(t) == 0 and "없거나 볼 수 없는 건입니다" in t and f"이벤트 #{other}" in t and state(adb, other) == "ASSIGNED"
    bulk(cs["dept"], "CLAIM", [pick(adb, a)], status=403), bulk(cs["mgr"], "START", [pick(adb, a)], status=403)
    assert 'name="pick"' not in page(cs["mgr"], "/events")
    r = cs["an1"].post("/events/bulk", data={"action": "START", "pick": [pick(adb, a)]}, headers=HTML)
    assert r.status_code == 403 and state(adb, a) == "ASSIGNED"
    assert "50건까지" in bulk(cs["an1"], "START", [f"{900000 + i}:1" for i in range(51)], status=400)
    bulk(cs["an1"], "START", ["1:2:3"], status=400), bulk(cs["an1"], "START", [], status=400)
    t = cs["an1"].post("/events/bulk", data={"csrf": form_token(page(cs["an1"], "/events")), "action": "START",
                                              "pick": [pick(adb, a)], "back": "https://evil.example/"}, headers=HTML).text
    assert "evil.example" not in t and '<a href="/events">' in t


def test_event_bulk_close_needs_confirm_and_keeps_rules(env, adb, people):
    _, cs = people
    high, low, prop, new = new_event(adb, "HIGH"), new_event(adb), new_event(adb), new_event(adb)
    for k in (high, low):
        submit(cs["an1"], f"/events/{k}/act", ev_act(cs["an1"], k, "CLAIM_START"))
        respond(cs["an1"], k)
    submit(cs["an1"], f"/events/{prop}/act", ev_act(cs["an1"], prop, "PROPOSE_CLOSE", reason="FALSE_POSITIVE", note="오탐"))
    ks = (high, low, prop, new)
    conf = bulk(cs["an1"], "CLOSE", [pick(adb, k) for k in ks])
    assert "2건 종료 — 확정" in conf and "확인 대기가 아닙니다" in conf and "건마다 하나씩 종료합니다" in conf
    assert [state(adb, k) for k in ks] == ["PENDING_REVIEW"] * 3 + ["NEW"]          # 확인 화면만으로는 아무것도 안 닫힌다
    ps = re.findall(r'name="pick" value="([^"]+)"', conf)
    t = bulk(cs["an1"], "CLOSE", ps, confirmed="1")                        # 조치한 사람은 높음 건을 못 닫는다
    assert "다른 관리자·분석가가 종료합니다" in t and state(adb, high) == "PENDING_REVIEW" and state(adb, low) == "CLOSED"
    t = bulk(cs["an2"], "CLOSE", [pick(adb, high), pick(adb, prop)], confirmed="1")  # 확인 화면을 건너뛰어도 제안 건은 빠진다
    assert done(t) == 1 and state(adb, high) == "CLOSED" and state(adb, prop) == "PENDING_REVIEW"


# ---------------------------------------------------------------------------
# 할 일의 바로 하기 · 두 동작 이어 하기
# ---------------------------------------------------------------------------
def test_todo_quick_button_follows_db_rule(env, adb, people):
    us, cs = people
    eid = new_event(adb, "CRITICAL")
    with adb.cursor() as cur:
        cur.execute("UPDATE event_cases SET due_at = '2000-01-01' WHERE event_id = %s", (eid,))
    row = lambda c: re.search(rf'<tr>(?:(?!</tr>).)*href="/events/{eid}"(?:(?!</tr>).)*</tr>', section(page(c, "/todo"), "h-due"), re.S)[0]  # noqa: E731
    assert "맡고 조치 시작" in row(cs["an1"])
    assert "<form" not in row(cs["mgr"]) and "<form" not in row(cs["dept"])
    r = row(cs["an1"])
    submit(cs["an1"], f"/events/{eid}/act", {"csrf": form_token(r), "version": version_in(r), "action": "CLAIM_START"})
    assert state(adb, eid) == "IN_PROGRESS"
    acts = lambda: sql1(adb, "SELECT array_agg(action ORDER BY history_id) FROM event_case_history WHERE event_id = %s", (eid,))[0]  # noqa: E731
    assert acts()[-2:] == ["CLAIM", "START"]                                # 이력은 하나씩 할 때와 같다
    assert "이어서 처리" in row(cs["an1"]) and "<form" not in row(cs["an2"])
    data = ev_act(cs["an1"], eid, "RESPOND_REVIEW", action_taken="차단", request_id=str(uuid.uuid4()))
    submit(cs["an1"], f"/events/{eid}/act", data)
    submit(cs["an1"], f"/events/{eid}/act", data)                           # 두 번 눌러도 조치·완료 요청은 한 번
    assert acts()[-2:] == ["RESPOND", "REQUEST_REVIEW"] and acts().count("RESPOND") == 1
    assert "확인하고 종료" in row(cs["an2"]) and "확인하고 종료" not in row(cs["an1"])
    # 돌려보낸 뒤 옛 화면을 다시 보내도 새 조치 없이 완료 요청이 되지 않는다
    submit(cs["an2"], f"/events/{eid}/act", ev_act(cs["an2"], eid, "SEND_BACK", note="더 확인"))
    r = cs["an1"].post(f"/events/{eid}/act", data=data, headers=HTML, follow_redirects=False)
    assert r.status_code == 409 and state(adb, eid) == "IN_PROGRESS"


def test_combined_action_denied_and_half_done(env, adb, people, monkeypatch):
    us, cs = people
    eid = new_event(adb)
    data = ev_act(cs["an1"], eid, "CLAIM_START")
    data["csrf"] = form_token(page(cs["dept"], "/todo"))
    assert cs["dept"].post(f"/events/{eid}/act", data=data, headers=HTML, follow_redirects=False).status_code == 403
    assert state(adb, eid) == "NEW"
    real = routes_cases.call

    def call(request, s, sql, args, **kw):                                  # 뒤 동작만 막힌 경우(그 사이 다른 사람이 바꿈)
        if "_start(" in sql:
            raise ApiError(409, "version_conflict", "다른 사람이 먼저 바꿨습니다.")
        return real(request, s, sql, args, **kw)

    monkeypatch.setattr(routes_cases, "call", call)
    r = cs["an1"].post(f"/events/{eid}/act", data=ev_act(cs["an1"], eid, "CLAIM_START"), headers=HTML, follow_redirects=False)
    assert r.status_code == 409 and "스스로 맡기까지는 처리했습니다" in r.text and "조치 시작은 하지 못했습니다" in r.text
    assert state(adb, eid) == "ASSIGNED"


def test_vuln_combined_actions(env, adb, people):
    _, cs = people
    a, v = new_vuln(adb)
    path = f"/vulns/{a}/{v}"
    for action, extra in (("CLAIM_START", {}), ("RESPOND_REVIEW", {"action_taken": "올림", "request_id": str(uuid.uuid4())})):
        t = page(cs["an1"], path)
        submit(cs["an1"], path + "/act", {"csrf": form_token(t), "action": action, "version": version_in(t), **extra})
    assert sql1(adb, "SELECT state FROM vuln_cases WHERE asset_id = %s AND vuln_id = %s", (a, v))[0] == "PENDING_REVIEW"
    assert "조치 등록·완료 요청 처리했습니다." in page(cs["an1"], path + "?done=RESPOND_REVIEW")


def test_sim_event_marked_in_combined_todo_table(env, adb, people):
    us, cs = people
    sim = _sim_event(adb)
    submit(cs["an1"], f"/events/{sim}/act", ev_act(cs["an1"], sim, "ASSIGN", assignee_user_id=us["dept"].uid))
    assert "합성</span>" in section(page(cs["dept"], "/todo"), "h-mine")
