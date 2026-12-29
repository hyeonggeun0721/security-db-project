"""
2-5B 웹 화면 — 테스트 클러스터의 API 스크래치 DB 에서 TestClient 로(브라우저 시험은 test_api_web_browser.py).

화면은 JSON API 와 같은 DB 함수를 쓰므로 권한 판단 자체는 DB·JSON 시험이 넓게 본다. 여기서는 화면이 지켜야 할 것을 본다:
로그인·역할별 접근, 폼 흐름(확인 화면·새로 고침·두 번 누르기·버전 충돌 때 입력 보존), 저장된 글자 그대로 표시(XSS),
부서 담당자의 주소 바꾸기, 사용자 관리의 재확인(화면·JSON 모두), CSRF, 숫자 범위, 응답 시간.
"""
import logging
import os
import re
import secrets
import time
import uuid

import pytest

from test_api import BASE, DEPT, OTHER_DEPT, adb, client, csrf, env, login_full, mkuser, post, sql1  # noqa: F401
from test_api_cases import new_event
from test_api_vulns import new_vuln

HTML = {"Accept": "text/html"}


@pytest.fixture(scope="module")
def people(env, adb):
    app, _ = env
    us = {"admin": mkuser(adb, app, "ADMIN"), "an1": mkuser(adb, app, "ANALYST"), "an2": mkuser(adb, app, "ANALYST"),
          "mgr": mkuser(adb, app, "MANAGER", mfa=False), "dept": mkuser(adb, app, "DEPT_USER", DEPT, mfa=False),
          "other": mkuser(adb, app, "DEPT_USER", OTHER_DEPT, mfa=False)}
    cs = {k: login_full(app, adb, u) for k, u in us.items()}
    return us, cs


def page(c, path, status=200):
    r = c.get(path, headers=HTML, follow_redirects=False)
    assert r.status_code == status, (path, r.status_code, r.text[:500])
    return r.text


def form_token(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def version_in(html: str) -> int:
    return int(re.search(r'name="version" value="(\d+)"', html).group(1))


def submit(c, path, data, status=303):
    r = c.post(path, data=data, headers=HTML, follow_redirects=False)
    assert r.status_code == status, (path, r.status_code, r.text[:800])
    return r


def ev_act(c, eid, action, **fields):
    html = page(c, f"/events/{eid}")
    data = {"csrf": form_token(html), "action": action, "version": version_in(html), **fields}
    return data


# ---------------------------------------------------------------------------
# 로그인·역할별 접근
# ---------------------------------------------------------------------------
SCREENS = ["/todo", "/events", "/vulns", "/unfixed", "/stats", "/me"]


def test_login_required_and_role_screens(env, adb, people):
    app, _ = env
    us, cs = people
    anon = client(app)
    for p in SCREENS + ["/admin/users", "/events/1"]:
        r = anon.get(p, headers=HTML, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login", p
    assert anon.get("/", follow_redirects=False).headers["location"] == "/login"
    for k, c in cs.items():
        for p in SCREENS:
            html = page(c, p)
            assert "<script" not in html.lower() and 'style="' not in html, (k, p)
            assert 'aria-current="page"' in html
        admin_menu = 'href="/admin/users"' in page(c, "/todo")
        assert admin_menu == (k == "admin")
        page(c, "/admin/users", 200 if k == "admin" else 403)
        page(c, "/admin/users/new", 200 if k == "admin" else 403)
        assert c.get("/", follow_redirects=False).headers["location"] == "/todo"
    # 2단계 전 세션은 2단계 화면으로
    half = client(app)
    post(half, "/api/v1/auth/login", {"login": us["an1"].login, "password": us["an1"].password})
    assert half.get("/todo", headers=HTML, follow_redirects=False).headers["location"] == "/mfa"


def test_todo_differs_by_role(env, adb, people):
    us, cs = people
    eid = new_event(adb, "HIGH")
    html = page(cs["an1"], "/todo")
    assert "내가 종료할 수 있는 확인 대기" in html and "담당자 없음" in html and f"/events/{eid}" in html
    m = page(cs["mgr"], "/todo")
    assert "조회만" in m and "담당자 없음(신규)" not in m and "내 담당" not in m
    d = page(cs["dept"], "/todo")
    assert "내 담당" in d and "담당자 없음(신규)" not in d and DEPT in d


def test_sim_hidden_by_default_and_counted_same_way(env, adb, people):
    us, cs = people
    with adb.cursor() as cur:
        cur.execute("SELECT asset_id FROM assets WHERE department = %s LIMIT 1", (DEPT,))
        asset = cur.fetchone()[0]
        cur.execute("SELECT event_type_name FROM event_types LIMIT 1")
        et = cur.fetchone()[0]
        cur.execute("INSERT INTO security_events (asset_id, event_type, severity, status, description, detected_at, source_code) "
                    "VALUES (%s, %s, 'LOW', 'OPEN', '[SIM] 합성 화면시험', now(), 'synthetic_generator') RETURNING event_id", (asset, et))
        sim_id = cur.fetchone()[0]
    c = cs["an1"]
    real = page(c, "/events?state=OPEN")                         # 3-1: 기본은 '실제만'(출처 종류 COLLECTED)
    every = page(c, "/events?state=OPEN&kind=all")
    synth = page(c, "/events?state=OPEN&kind=synthetic")
    example = page(c, "/events?state=OPEN&kind=example")
    assert f"/events/{sim_id}\"" not in real and f"/events/{sim_id}\"" in synth
    assert '<strong aria-current="true">실제만</strong>' in real and "숨긴 이벤트:" in real
    total = lambda h: int(re.search(r"모두 (\d+)건", h).group(1)) if "모두 " in h else 0  # noqa: E731
    assert total(every) == total(real) + total(synth) + total(example)
    assert '<span class="tag" title="생성 스크립트가 만든 합성 데이터([SIM])">합성</span>' in synth
    # 옛 주소(sim=)도 오류 없이 같은 뜻으로 — hide=실제만, show=전부, only=합성. 모르는 값은 기본
    assert total(page(c, "/events?state=OPEN&sim=hide")) == total(real)
    assert total(page(c, "/events?state=OPEN&sim=show")) == total(every)
    assert total(page(c, "/events?state=OPEN&sim=only")) == total(synth)
    assert total(page(c, "/events?state=OPEN&sim=zzz")) == total(real)
    page(c, "/todo?sim=show"), page(c, "/stats?sim=hide"), page(c, "/events?kind=nope", 422)
    # JSON 도 같은 규칙(기본 실제만, 옛 sim= 받음)
    j = c.get("/api/v1/events?case_state=OPEN&page_size=1").json()
    assert j["kind"] == "real" and j["total"] == total(real)
    assert j["by_kind"]["synthetic"] == total(synth) and j["by_kind"]["example"] == total(example)
    assert c.get("/api/v1/events?case_state=OPEN&sim=exclude&page_size=1").json()["total"] == total(real)
    assert c.get("/api/v1/events?case_state=OPEN&sim=all&page_size=1").json()["total"] == total(every)
    t = page(c, "/todo")
    assert '<strong aria-current="true">실제만</strong>' in t and "/todo?kind=all" in t
    assert "담당자 없음·기한·열린 건수는 ‘실제만’만 셉니다" in t


def test_empty_real_list_explains_and_links_hidden(env, adb, people):
    """3-1: 실제(수집) 이벤트가 없는 조건에서는 고장처럼 보이지 않게 안내 + 숨긴 예시·합성 건수와 링크."""
    us, cs = people
    aid = sql1(adb, "SELECT e.asset_id FROM security_events e JOIN data_sources s USING (source_code) GROUP BY 1 "
                    "HAVING count(*) FILTER (WHERE s.kind = 'COLLECTED') = 0 AND count(*) FILTER (WHERE s.kind = 'EXAMPLE') > 0 "
                    "ORDER BY 1 LIMIT 1")[0]
    n_ex = sql1(adb, "SELECT count(*) FROM security_events WHERE asset_id = %s AND source_code = 'example_seed'", (aid,))[0]
    html = page(cs["admin"], f"/events?state=&asset_id={aid}")
    assert "아직 수집한 이벤트가 없습니다. 예시·합성은 거르기의 ‘데이터 종류’에서 볼 수 있습니다." in html
    assert f">예시 {n_ex}건</a>" in html and "kind=example" in html
    ex = page(cs["admin"], f"/events?state=&asset_id={aid}&kind=example")
    assert f"모두 {n_ex}건" in ex and '>예시</span>' in ex
    eid = re.search(r'href="/events/(\d+)"', ex).group(1)
    d = page(cs["admin"], f"/events/{eid}")
    assert "손으로 적어 넣은 <strong>예시</strong> 이벤트입니다" in d


def test_list_filters_kept_in_url_and_paging(env, adb, people):
    us, cs = people
    for _ in range(3):
        new_event(adb, "MEDIUM")
    html = page(cs["an1"], "/events?state=OPEN&severity=MEDIUM&department=" + DEPT + "&kind=real")
    assert 'value="MEDIUM" selected' in html and f'value="{DEPT}" selected' in html
    body = html.split("<tbody>")[1].split("</tbody>")[0]
    assert "■ 보통" in body and "▽ 낮음" not in body and "▲ 높음" not in body
    rows = re.findall(r'href="/events/(\d+)"', html)
    assert rows
    # 50건이 넘으면 다음 쪽 주소에 필터가 그대로
    for _ in range(51):
        new_event(adb, "LOW")
    html = page(cs["an1"], "/events?state=OPEN&severity=LOW&kind=real")
    nxt = re.search(r'href="(/events\?[^"]*page=2[^"]*)"', html).group(1).replace("&amp;", "&")
    assert "severity=LOW" in nxt and "state=OPEN" in nxt and "kind=real" in nxt
    page(cs["an1"], nxt)
    page(cs["an1"], "/events?severity=NOPE", 422)
    page(cs["an1"], "/vulns?state=OPEN&severity=LOW")


# ---------------------------------------------------------------------------
# 폼 흐름: 배정 → 시작 → 조치(두 번 보내도 1건) → 완료 요청 → 확인 화면 → 종료
# ---------------------------------------------------------------------------
def test_event_form_flow_confirm_refresh_double_submit(env, adb, people):
    us, cs = people
    eid = new_event(adb, "HIGH")
    an1, dept, an2 = cs["an1"], cs["dept"], cs["an2"]
    # 매니저는 버튼이 없고 이유가 보인다
    m = page(cs["mgr"], f"/events/{eid}")
    assert 'name="action"' not in m and "조회만 할 수 있는 역할입니다." in m
    submit(an1, f"/events/{eid}/act", ev_act(an1, eid, "ASSIGN", assignee_user_id=us["dept"].uid, note="부탁"))
    submit(dept, f"/events/{eid}/act", ev_act(dept, eid, "START"))
    data = ev_act(dept, eid, "RESPOND", action_taken="패치 적용", request_id=str(uuid.uuid4()))
    r1 = submit(dept, f"/events/{eid}/act", data)
    assert r1.headers["location"] == f"/events/{eid}?done=RESPOND"
    r2 = dept.post(f"/events/{eid}/act", data=data, headers=HTML, follow_redirects=False)   # 두 번 누르기·다시 보내기
    assert r2.status_code in (303, 409)
    assert sql1(adb, "SELECT count(*) FROM responses WHERE event_id = %s", (eid,))[0] == 1
    after = page(dept, f"/events/{eid}?done=RESPOND")                # 303 뒤 새로 고침은 GET — 다시 등록 안 됨
    assert "조치 등록 처리했습니다." in after and "조치 1건" in after
    submit(dept, f"/events/{eid}/act", ev_act(dept, eid, "REQUEST_REVIEW"))
    # 높음 + 부서 담당자 조치 → 확인 대기. 분석가가 종료: 첫 POST 는 확인 화면(상태 그대로)
    data = ev_act(an2, eid, "CLOSE", note="확인함")
    conf = submit(an2, f"/events/{eid}/act", data, status=200).text
    assert "확인" in conf and 'name="confirmed" value="1"' in conf
    assert sql1(adb, "SELECT state FROM event_cases WHERE event_id = %s", (eid,))[0] == "PENDING_REVIEW"
    submit(an2, f"/events/{eid}/act", {**data, "confirmed": "1"})
    assert sql1(adb, "SELECT state, closed_by FROM event_cases WHERE event_id = %s", (eid,)) == ("CLOSED", us["an2"].uid)
    # 같은 확인을 다시 보내면(뒤로 가기·새로 고침) 상태 오류로 막히고 두 번 종료되지 않는다
    r = an2.post(f"/events/{eid}/act", data={**data, "confirmed": "1"}, headers=HTML, follow_redirects=False)
    assert r.status_code == 409
    assert sql1(adb, "SELECT count(*) FROM event_case_history WHERE event_id = %s AND action = 'CLOSE'", (eid,))[0] == 1
    hist = page(an1, f"/events/{eid}")
    assert hist.index("배정") < hist.index("조치 시작") < hist.index("완료 요청")


def test_blocked_reason_shown_for_same_cycle_actor(env, adb, people):
    us, cs = people
    eid = new_event(adb, "CRITICAL")
    an1 = cs["an1"]
    submit(an1, f"/events/{eid}/act", ev_act(an1, eid, "CLAIM"))
    submit(an1, f"/events/{eid}/act", ev_act(an1, eid, "START"))
    submit(an1, f"/events/{eid}/act", ev_act(an1, eid, "RESPOND", action_taken="x", request_id=str(uuid.uuid4())))
    submit(an1, f"/events/{eid}/act", ev_act(an1, eid, "REQUEST_REVIEW"))
    html = page(an1, f"/events/{eid}")
    assert 'value="CLOSE"' not in html
    assert "높음·긴급 건은 조치했거나 종료를 제안한 사람이 아닌 다른 관리자·분석가가 종료합니다." in html
    open_ev = new_event(adb, "HIGH")
    assert "바로 종료할 수 없습니다" in page(an1, f"/events/{open_ev}")


def test_version_conflict_keeps_typed_text(env, adb, people):
    us, cs = people
    eid = new_event(adb, "LOW")
    an1, an2 = cs["an1"], cs["an2"]
    stale = ev_act(an1, eid, "PROPOSE_CLOSE", reason="FALSE_POSITIVE", note="내가 쓴 근거 <b>그대로</b>")
    submit(an2, f"/events/{eid}/act", ev_act(an2, eid, "CLAIM"))              # 다른 사람이 먼저 바꿈
    r = an1.post(f"/events/{eid}/act", data=stale, headers=HTML, follow_redirects=False)
    assert r.status_code == 409
    assert "다른 사람이 먼저 바꿨습니다" in r.text and "입력한 내용은 그대로" in r.text
    assert "내가 쓴 근거 &lt;b&gt;그대로&lt;/b&gt;</textarea>" in r.text
    assert version_in(r.text) == stale["version"] + 1                         # 새로 불러온 버전
    assert "배정됨" in r.text


def test_csrf_required_on_forms(env, adb, people):
    us, cs = people
    eid = new_event(adb)
    data = ev_act(cs["an1"], eid, "CLAIM")
    data.pop("csrf")
    assert cs["an1"].post(f"/events/{eid}/act", data=data, headers=HTML, follow_redirects=False).status_code == 403
    data["csrf"] = "x" * 43
    assert cs["an1"].post(f"/events/{eid}/act", data=data, headers=HTML, follow_redirects=False).status_code == 403
    assert sql1(adb, "SELECT state FROM event_cases WHERE event_id = %s", (eid,))[0] == "NEW"
    r = cs["an1"].post(f"/events/{eid}/act", data={**ev_act(cs["an1"], eid, "CLAIM")},
                       headers={**HTML, "Origin": "https://evil.example"}, follow_redirects=False)
    assert r.status_code == 403


# ---------------------------------------------------------------------------
# 취약점: 위험 수용(관리자, 날짜, 확인 화면)
# ---------------------------------------------------------------------------
def test_vuln_risk_acceptance_by_screen(env, adb, people):
    us, cs = people
    aid, vid = new_vuln(adb, "MEDIUM")
    an1, admin = cs["an1"], cs["admin"]
    path = f"/vulns/{aid}/{vid}"
    html = page(an1, path)
    submit(an1, path + "/act", {"csrf": form_token(html), "action": "PROPOSE_CLOSE", "version": version_in(html),
                                "reason": "RISK_ACCEPTED", "note": "보완 통제 있음"})
    html = page(an1, path)
    assert 'value="CLOSE"' not in html and "위험 수용 종료는 관리자만 할 수 있습니다." in html
    html = page(admin, path)
    assert 'type="date" name="accept_until"' in html
    base = {"csrf": form_token(html), "action": "CLOSE", "version": version_in(html), "note": "승인"}
    too_far = (time.strftime("%Y") + "-01-01")
    r = admin.post(path + "/act", data={**base, "accept_until": "2099-01-01", "confirmed": "1"}, headers=HTML)
    assert r.status_code == 400 and "90일 안" in r.text and 'value="2099-01-01"' in r.text
    del too_far
    until = sql1(adb, "SELECT ((now() AT TIME ZONE 'Asia/Seoul')::date + 30)::text")[0]
    conf = submit(admin, path + "/act", {**base, "accept_until": until}, status=200).text
    assert until in conf and "확정" in conf
    submit(admin, path + "/act", {**base, "accept_until": until, "confirmed": "1"})
    row = sql1(adb, "SELECT state, close_reason, accepted_until::text FROM vuln_cases WHERE asset_id = %s AND vuln_id = %s",
               (aid, vid))
    assert row == ("CLOSED", "RISK_ACCEPTED", until)
    assert f"위험 수용 {until}까지" in page(an1, path)


# ---------------------------------------------------------------------------
# 저장된 글자는 글자로(실행되지 않음)
# ---------------------------------------------------------------------------
XSS = '<script>alert(1)</script><img src=x onerror="alert(2)">\'"&'


def test_stored_text_is_escaped_everywhere(env, adb, people):
    app, _ = env
    us, cs = people
    evil_user = mkuser(adb, app, "ANALYST")
    with adb.cursor() as cur:
        cur.execute("UPDATE app_users SET display_name = %s WHERE user_id = %s", ("이름" + XSS, evil_user.uid))
        cur.execute("SELECT asset_id FROM assets WHERE department = %s LIMIT 1", (DEPT,))
        asset = cur.fetchone()[0]
        cur.execute("SELECT event_type_name FROM event_types LIMIT 1")
        et = cur.fetchone()[0]
        cur.execute("INSERT INTO security_events (asset_id, event_type, severity, status, description, detected_at, source_code) "
                    "VALUES (%s, %s, 'LOW', 'OPEN', %s, now(), 'pytest_collected') RETURNING event_id", (asset, et, "설명" + XSS))
        eid = cur.fetchone()[0]
    ec = login_full(app, adb, evil_user)
    submit(ec, f"/events/{eid}/act", ev_act(ec, eid, "CLAIM"))
    submit(ec, f"/events/{eid}/act", ev_act(ec, eid, "START"))
    submit(ec, f"/events/{eid}/act", ev_act(ec, eid, "RESPOND", action_taken="조치" + XSS, request_id=str(uuid.uuid4())))
    submit(ec, f"/events/{eid}/act", ev_act(ec, eid, "PROPOSE_CLOSE", reason="FALSE_POSITIVE", note="사유" + XSS))
    aid, vid = new_vuln(adb, "LOW")
    with adb.cursor() as cur:
        cur.execute("UPDATE asset_vulnerabilities SET observed_detail = %s WHERE asset_id = %s AND vuln_id = %s",
                    ("관측" + XSS, aid, vid))
    for c, path in [(cs["an1"], f"/events/{eid}"), (cs["an1"], "/events?state=OPEN&kind=all"), (cs["an1"], "/todo"),
                    (cs["an1"], f"/vulns/{aid}/{vid}"), (cs["admin"], "/admin/users"),
                    (cs["admin"], f"/admin/users/{evil_user.uid}"), (ec, "/me")]:
        html = page(c, path)
        assert "<script>alert" not in html and "<img src=x" not in html, path
        assert "onerror=\"alert" not in html, path
    html = page(cs["an1"], f"/events/{eid}")
    for prefix in ("설명", "조치", "사유", "이름"):
        assert prefix + "&lt;script&gt;alert(1)&lt;/script&gt;&lt;img src=x onerror=&#34;alert(2)&#34;&gt;&#39;&#34;&amp;" in html, prefix
    assert "관측&lt;script&gt;" in page(cs["an1"], f"/vulns/{aid}/{vid}")


# ---------------------------------------------------------------------------
# 부서 담당자: 주소를 바꿔도 다른 부서·관리 화면·다른 부서 숫자에 닿지 않음
# ---------------------------------------------------------------------------
def test_dept_user_url_tampering(env, adb, people):
    us, cs = people
    dept = cs["dept"]
    other_ev = new_event(adb, "LOW", OTHER_DEPT)
    oaid, ovid = new_vuln(adb, "LOW", OTHER_DEPT)
    page(dept, f"/events/{other_ev}", 404)
    page(dept, f"/vulns/{oaid}/{ovid}", 404)
    page(dept, "/admin/users", 403)
    page(dept, f"/admin/users/{us['admin'].uid}", 403)
    data = ev_act(cs["an1"], other_ev, "CLAIM")
    data["csrf"] = form_token(page(dept, "/todo"))
    assert dept.post(f"/events/{other_ev}/act", data=data, headers=HTML, follow_redirects=False).status_code == 404
    lst = page(dept, f"/events?state=&department={OTHER_DEPT}&kind=all")
    assert "조건에 맞는 이벤트가 없습니다." in lst
    st = page(dept, "/stats?kind=all")
    assert OTHER_DEPT not in st and "내가 볼 수 있는 범위" in st
    mine = sql1(adb, "SELECT count(*) FROM event_cases c JOIN security_events e USING (event_id) JOIN assets a USING (asset_id) "
                     "WHERE a.department = %s", (DEPT,))[0]
    assert f"상태별 건수(모두 {mine}건)" in st


def test_stats_page_numbers_match_json(env, adb, people):
    us, cs = people
    c = cs["an1"]
    j = c.get("/api/v1/stats/cases").json()
    assert j["kind"] == "real"
    html = page(c, "/stats")
    assert f"상태별 건수(모두 {sum(j['events']['by_state'].values())}건)" in html
    assert "<meter" in html and "데이터 종류 ‘실제만’만 셉니다" in html
    assert c.get("/api/v1/stats/cases?sim=exclude").json()["events"] == j["events"]       # 옛 이름
    for part in ("events", "vulnerabilities"):                                                # 3-2: 취약점도 종류로 거른다
        every = c.get("/api/v1/stats/cases?kind=all").json()[part]["by_state"]
        parts = [c.get(f"/api/v1/stats/cases?kind={k}").json()[part]["by_state"] for k in ("real", "example", "synthetic")]
        assert sum(every.values()) > 0 and all(every[st] == sum(p[st] for p in parts) for st in every)


# ---------------------------------------------------------------------------
# 사용자 관리: 재확인(화면·JSON), 자기 자신·마지막 관리자, 임시 비밀번호 비노출
# ---------------------------------------------------------------------------
def _new_user_form(c, pw_current, temp, login=None, role="ANALYST"):
    html = page(c, "/admin/users/new")
    return {"csrf": form_token(html), "login_name": login or ("w" + secrets.token_hex(4)), "display_name": "화면 생성",
            "role": role, "department": "", "staff_id": "", "temporary_password": temp, "temporary_password2": temp,
            "current_password": pw_current}


def test_admin_create_requires_reauth_on_screen(env, adb, people, caplog):
    caplog.set_level(logging.INFO)
    app, _ = env
    adm_u = mkuser(adb, app, "ADMIN")
    adm = login_full(app, adb, adm_u)
    temp = "Temp-" + secrets.token_urlsafe(12)
    before = sql1(adb, "SELECT count(*) FROM auth_events WHERE user_id = %s AND event_type = 'PASSWORD_CHECK_FAIL'",
                  (adm_u.uid,))[0]
    # 현재 비밀번호 없음 → 만들지 않음
    data = _new_user_form(adm, "", temp)
    r = submit(adm, "/admin/users/new", data, status=400)
    assert "현재 비밀번호를 입력하세요." in r.text and temp not in r.text
    assert sql1(adb, "SELECT count(*) FROM app_users WHERE login_name = %s", (data["login_name"],))[0] == 0
    # 틀린 비밀번호 → 실패 횟수에 합산, 만들지 않음, 임시 비밀번호는 다시 나오지 않음
    data = _new_user_form(adm, "wrong-" + secrets.token_hex(4), temp)
    r = submit(adm, "/admin/users/new", data, status=400)
    assert "현재 비밀번호가 맞지 않습니다." in r.text and temp not in r.text and data["login_name"] in r.text
    after = sql1(adb, "SELECT count(*) FROM auth_events WHERE user_id = %s AND event_type = 'PASSWORD_CHECK_FAIL'",
                 (adm_u.uid,))[0]
    assert after == before + 1
    assert sql1(adb, "SELECT failed_count FROM app_login_state WHERE user_id = %s", (adm_u.uid,))[0] == 1
    # 맞는 비밀번호 → 만들어짐, 임시 비밀번호는 응답·주소·로그 어디에도 없음
    data = _new_user_form(adm, adm_u.password, temp)
    r = submit(adm, "/admin/users/new", data)
    loc = r.headers["location"]
    assert re.fullmatch(r"/admin/users/\d+\?done=created", loc) and temp not in loc
    html = page(adm, loc)
    assert temp not in html and "다시 나오지 않습니다" in html
    assert temp not in caplog.text and adm_u.password not in caplog.text
    assert sql1(adb, "SELECT must_change_password FROM app_users WHERE login_name = %s", (data["login_name"],))[0] is True
    assert sql1(adb, "SELECT reauth_at FROM app_sessions WHERE user_id = %s AND revoked_at IS NULL "
                     "ORDER BY session_id DESC LIMIT 1", (adm_u.uid,))[0] is None, "재확인 표시는 한 번 쓰면 지워짐"


def test_admin_json_without_reauth_rejected_and_single_use(env, adb):
    app, _ = env
    adm_u = mkuser(adb, app, "ADMIN")
    adm = login_full(app, adb, adm_u)
    target = mkuser(adb, app, "MANAGER")
    body = lambda: {"login_name": "j" + secrets.token_hex(4), "display_name": "x", "role": "ADMIN",  # noqa: E731
                    "temporary_password": "Temp-" + secrets.token_urlsafe(12)}
    for method, path, b in [("POST", "/api/v1/admin/users", body()),
                            ("PATCH", f"/api/v1/admin/users/{target.uid}", {"role": "ADMIN"}),
                            ("POST", f"/api/v1/admin/users/{target.uid}/reset-password", {"temporary_password": "Temp-" + secrets.token_urlsafe(12)}),
                            ("POST", f"/api/v1/admin/users/{target.uid}/reset-mfa", None)]:
        r = adm.request(method, path, json=b, headers={"X-CSRF-Token": csrf(adm)})
        assert r.status_code == 403 and r.json()["error"] == "reauth_required", (path, r.text)
    assert sql1(adb, "SELECT role FROM app_users WHERE user_id = %s", (target.uid,))[0] == "MANAGER"
    # 이름만 바꾸기·잠금 해제는 재확인 없이 됨
    assert adm.patch(f"/api/v1/admin/users/{target.uid}", json={"display_name": "새 이름"},
                     headers={"X-CSRF-Token": csrf(adm)}).status_code == 200
    # 재확인 1번 = 민감한 동작 1번
    assert post(adm, "/api/v1/auth/reauth", {"password": "nope-" + secrets.token_hex(3)}).status_code == 400
    assert post(adm, "/api/v1/auth/reauth", {"password": adm_u.password}).status_code == 200
    assert post(adm, "/api/v1/admin/users", body()).status_code == 201
    r = post(adm, "/api/v1/admin/users", body())
    assert r.status_code == 403 and r.json()["error"] == "reauth_required"
    # 5분이 지난 재확인은 쓸 수 없음
    assert post(adm, "/api/v1/auth/reauth", {"password": adm_u.password}).status_code == 200
    with adb.cursor() as cur:
        cur.execute("UPDATE app_sessions SET created_at = now() - interval '10 minutes', expires_at = expires_at - interval '10 minutes', reauth_at = now() - interval '6 minutes' WHERE user_id = %s AND reauth_at IS NOT NULL",
                    (adm_u.uid,))
    assert post(adm, f"/api/v1/admin/users/{target.uid}/reset-mfa").json()["error"] == "reauth_required"
    # 다른 사용자의 재확인은 내 세션에 소용없음(세션 단위)
    other_adm_u = mkuser(adb, app, "ADMIN")
    other = login_full(app, adb, other_adm_u)
    assert post(other, "/api/v1/auth/reauth", {"password": other_adm_u.password}).status_code == 200
    assert post(adm, f"/api/v1/admin/users/{target.uid}/reset-mfa").json()["error"] == "reauth_required"


def test_admin_reauth_failures_lock_like_login(env, adb):
    app, _ = env
    adm_u = mkuser(adb, app, "ADMIN")
    adm = login_full(app, adb, adm_u)
    target = mkuser(adb, app, "MANAGER")
    for i in range(5):
        html = page(adm, f"/admin/users/{target.uid}")
        r = adm.post(f"/admin/users/{target.uid}/reset-mfa", data={"csrf": form_token(html), "current_password": f"bad{i}"},
                     headers=HTML, follow_redirects=False)
        if i < 4:
            assert r.status_code == 400 and "현재 비밀번호가 맞지 않습니다." in r.text
    assert r.status_code == 401 and "잠겼습니다" in r.text
    assert sql1(adb, "SELECT locked_until IS NOT NULL FROM app_login_state WHERE user_id = %s", (adm_u.uid,))[0]
    assert adm.get("/api/v1/me").status_code == 401, "잠기면 이 세션도 끝"
    with adb.cursor() as cur:
        cur.execute("UPDATE app_login_state SET locked_until = NULL, failed_count = 0 WHERE user_id = %s", (adm_u.uid,))


def test_admin_screen_self_and_last_admin_explained(env, adb):
    app, _ = env
    adm_u = mkuser(adb, app, "ADMIN")
    adm = login_full(app, adb, adm_u)
    html = page(adm, f"/admin/users/{adm_u.uid}")
    assert "내 계정입니다." in html and "/reset-password" not in html and "/active" not in html
    r = post(adm, "/api/v1/auth/reauth", {"password": adm_u.password})
    assert r.status_code == 200
    r = post(adm, f"/api/v1/admin/users/{adm_u.uid}/reset-password", {"temporary_password": "Temp-" + secrets.token_urlsafe(12)})
    assert r.status_code == 409 and r.json()["error"] == "self_action"
    r = adm.patch(f"/api/v1/admin/users/{adm_u.uid}", json={"role": "ANALYST"}, headers={"X-CSRF-Token": csrf(adm)})
    assert r.status_code == 409 and r.json()["error"] == "self_action"
    # 화면에서 숨긴 필드를 바꿔 보내도 막힘
    r = adm.post(f"/admin/users/{adm_u.uid}/edit", data={"csrf": form_token(html), "display_name": "x", "role": "ANALYST",
                                                         "department": "", "current_password": adm_u.password},
                 headers=HTML, follow_redirects=False)
    assert r.status_code == 409 and "자기 계정은" in r.text
    assert sql1(adb, "SELECT role FROM app_users WHERE user_id = %s", (adm_u.uid,))[0] == "ADMIN"
    # 마지막 관리자: 다른 관리자 화면에서 안내
    with adb.cursor() as cur:
        cur.execute("SELECT user_id FROM app_users WHERE role = 'ADMIN' AND is_active AND user_id <> %s", (adm_u.uid,))
        others = [x[0] for x in cur.fetchall()]
        cur.execute("UPDATE app_users SET is_active = false WHERE user_id = ANY(%s)", (others,))
    try:
        assert "내 계정입니다." in page(adm, f"/admin/users/{adm_u.uid}")
        flags = sql1(adb, "SELECT count(*) FROM app_users WHERE role = 'ADMIN' AND is_active")[0]
        assert flags == 1
    finally:
        with adb.cursor() as cur:
            cur.execute("UPDATE app_users SET is_active = true WHERE user_id = ANY(%s)", (others,))


def test_admin_screen_flows(env, adb):
    app, _ = env
    adm_u = mkuser(adb, app, "ADMIN")
    adm = login_full(app, adb, adm_u)
    target = mkuser(adb, app, "DEPT_USER", DEPT, mfa=False)
    tc = login_full(app, adb, target)
    html = page(adm, f"/admin/users/{target.uid}")
    tok = form_token(html)
    # 역할 변경: 비밀번호 없으면 거부
    r = adm.post(f"/admin/users/{target.uid}/edit", data={"csrf": tok, "display_name": "바뀜", "role": "ANALYST",
                                                          "department": "", "current_password": ""},
                 headers=HTML, follow_redirects=False)
    assert r.status_code == 400 and "역할을 바꾸려면" in r.text
    submit(adm, f"/admin/users/{target.uid}/edit", {"csrf": tok, "display_name": "바뀜", "role": "ANALYST",
                                                    "department": "", "current_password": adm_u.password})
    assert sql1(adb, "SELECT role, display_name FROM app_users WHERE user_id = %s", (target.uid,)) == ("ANALYST", "바뀜")
    assert tc.get("/api/v1/me").status_code == 401, "역할 바뀌면 세션 끊김"
    # 비활성화: 확인 화면 → 확정
    conf = submit(adm, f"/admin/users/{target.uid}/active", {"csrf": tok, "active": "0"}, status=200).text
    assert "비활성화 — 확정" in conf
    assert sql1(adb, "SELECT is_active FROM app_users WHERE user_id = %s", (target.uid,))[0] is True
    submit(adm, f"/admin/users/{target.uid}/active", {"csrf": tok, "active": "0", "confirmed": "1"})
    assert sql1(adb, "SELECT is_active FROM app_users WHERE user_id = %s", (target.uid,))[0] is False
    submit(adm, f"/admin/users/{target.uid}/active", {"csrf": tok, "active": "1"})
    # 비밀번호 초기화(재확인)
    temp = "Temp-" + secrets.token_urlsafe(12)
    submit(adm, f"/admin/users/{target.uid}/reset-password", {"csrf": tok, "temporary_password": temp,
                                                              "temporary_password2": temp, "current_password": adm_u.password})
    assert sql1(adb, "SELECT must_change_password FROM app_users WHERE user_id = %s", (target.uid,))[0] is True
    # 잠금 해제
    with adb.cursor() as cur:
        cur.execute("UPDATE app_login_state SET locked_until = now() + interval '10 minutes' WHERE user_id = %s", (target.uid,))
    assert "잠금 풀기" in page(adm, f"/admin/users/{target.uid}")
    submit(adm, f"/admin/users/{target.uid}/unlock", {"csrf": tok})
    assert sql1(adb, "SELECT locked_until FROM app_login_state WHERE user_id = %s", (target.uid,))[0] is None


def test_me_sessions_revoke(env, adb):
    app, _ = env
    u = mkuser(adb, app, "MANAGER", mfa=False)
    c1, c2 = login_full(app, adb, u), login_full(app, adb, u)
    html = page(c1, "/me")
    assert html.count("/revoke") == 2 and "지금 이 화면" in html
    other = [s for s in c1.get("/api/v1/me/sessions").json()["items"] if not s["is_current"]][0]["session_id"]
    submit(c1, f"/me/sessions/{other}/revoke", {"csrf": form_token(html)})
    assert c2.get("/api/v1/me").status_code == 401
    assert "그 세션을 끊었습니다." in page(c1, "/me?done=revoked")


def test_error_pages(env, adb, people):
    us, cs = people
    h = page(cs["an1"], "/events/999999999", 404)
    assert "찾을 수 없음" in h and "이벤트가 없습니다." in h
    assert "권한 없음" in page(cs["mgr"], "/admin/users", 403)
    assert "찾을 수 없음" in page(cs["an1"], "/nope-page", 404)


# ---------------------------------------------------------------------------
# 응답 시간(이벤트 수천 건)
# ---------------------------------------------------------------------------
def test_screen_response_time_with_thousands_of_events(env, adb, people):
    us, cs = people
    with adb.cursor() as cur:
        cur.execute("SELECT count(*) FROM security_events")
        have = cur.fetchone()[0]
        need = max(0, 5000 - have)
        if need:
            cur.execute("""
                INSERT INTO security_events (asset_id, event_type, severity, status, description, detected_at, source_code)
                SELECT a.asset_id, (SELECT event_type_name FROM event_types ORDER BY 1 LIMIT 1),
                       (ARRAY['LOW','MEDIUM','HIGH','CRITICAL'])[1 + g %% 4], 'OPEN',
                       CASE WHEN g %% 3 = 0 THEN '[SIM] 부하 ' ELSE '부하 ' END || g, now() - (g || ' minutes')::interval,
                       CASE WHEN g %% 3 = 0 THEN 'synthetic_generator' ELSE 'pytest_collected' END
                FROM generate_series(1, %s) g
                JOIN LATERAL (SELECT asset_id FROM assets ORDER BY asset_id OFFSET (g %% 5) LIMIT 1) a ON true""", (need,))
        cur.execute("SELECT count(*) FROM security_events")
        n = cur.fetchone()[0]
        # 확인 대기가 많은 경우(할 일의 '내가 종료할 수 있는 확인 대기'는 건마다 규칙 함수를 부름) — 600건을 확인 대기로
        cur.execute("""
            UPDATE event_cases c SET state = 'PENDING_REVIEW', review_kind = 'COMPLETION', assignee_user_id = %s, legacy = false
            WHERE c.event_id IN (SELECT event_id FROM event_cases WHERE state = 'NEW' ORDER BY event_id DESC LIMIT 600)""",
                    (us["an2"].uid,))
        cur.execute("SELECT count(*) FROM event_cases WHERE state = 'PENDING_REVIEW'")
        pending = cur.fetchone()[0]
    assert n >= 5000 and pending >= 600
    out = {}
    for who in ("an1", "mgr", "dept"):
        for path in ("/todo", "/events?state=OPEN", "/events?state=&kind=all&page=40", "/vulns", "/stats"):
            page(cs[who], path)                                   # 첫 요청(풀 준비) 제외
            ts = []
            for _ in range(5):
                t = time.perf_counter()
                page(cs[who], path)
                ts.append(time.perf_counter() - t)
            out[(who, path)] = sorted(ts)[2]
    print(f"\n[화면 응답 시간, 이벤트 {n}건 · 확인 대기 {pending}건, 중앙값]")
    for k, v in out.items():
        print(f"  {k[0]:4} {k[1]:40} {v * 1000:7.1f} ms")
    # 기준(2-6E, 사용자 결정): 로컬 1초 미만, CI(GitHub Actions 가 넣는 CI 환경변수)에서만 2초 미만.
    # 2-6A 에서 '내가 종료할 확인 대기'에 합성 건도 넣어 fn_case_can 호출이 약 400 → 600 건이 됐다.
    # 측정(분석가 /todo, 이벤트 5,000·확인 대기 600): 로컬 226 ms, CI 1.08 초·1.12 초(같은 커밋 두 번) — CI 기계가 약 5배 느림.
    # 4단계: 확인 대기 건마다 fn_case_can 을 부르는 구조를 한 번에 판정하도록 바꾸고 CI 기준도 1초로 되돌린다.
    # 3-3A(사용자 결정 2026-12-30): 클라우드 세션도 CI 처럼 느려(1.01~1.06초, 바꾸기 전 코드도 1.06초) 2초. 맥은 1초 그대로.
    slow_machine = os.environ.get("CI") or os.environ.get("CLAUDE_CODE_REMOTE") == "true"
    limit = 2.0 if slow_machine else 1.0
    assert max(out.values()) < limit, (limit, out)
