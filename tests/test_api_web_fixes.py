"""
2-6A 화면 고치기 — 2-5 점검에서 찾은 것(등급 정렬·숫자와 링크·배정받은 합성 이벤트·직원 연결·현황 막대·군더더기).
테스트 클러스터의 API 스크래치 DB 에서 TestClient 로. (파일 이름이 test_api_web_* 인 것은 서비스 role 비밀번호를 바꾸는 뒤쪽
모듈보다 먼저 돌게 하려는 것 — test_api_web_pages.py 와 같은 이유)
"""
import html as htmllib
import re
import secrets
import uuid

import pytest

from test_api import DEPT, OTHER_DEPT, adb, client, csrf, env, login_full, mkuser, post, sql1  # noqa: F401
from test_api_cases import new_event
from test_api_vulns import new_vuln
from test_api_web_pages import _new_user_form, ev_act, form_token, page, submit

FAR_PAST = "2000-01-01 00:00:00+09"


@pytest.fixture(scope="module")
def people(env, adb):
    app, _ = env
    us = {"admin": mkuser(adb, app, "ADMIN"), "an1": mkuser(adb, app, "ANALYST"), "an2": mkuser(adb, app, "ANALYST"),
          "mgr": mkuser(adb, app, "MANAGER", mfa=False), "dept": mkuser(adb, app, "DEPT_USER", DEPT, mfa=False),
          "other": mkuser(adb, app, "DEPT_USER", OTHER_DEPT, mfa=False)}
    cs = {k: login_full(app, adb, u) for k, u in us.items()}
    return us, cs


def section(html: str, sid: str) -> str:
    """할 일 화면에서 한 칸(<section aria-labelledby=sid>)만."""
    start = html.index(f'aria-labelledby="{sid}"')
    end = html.find("<section", start + 1)
    return html[start:end if end > 0 else len(html)]


def list_total(html: str) -> int:
    if "조건에 맞는" in html:
        return 0
    return int(re.search(r"모두 (\d+)건 · \d+/\d+쪽", html).group(1))


def tiles(html: str) -> list[tuple[str, int, str, int, str]]:
    """할 일 숫자 칸: (제목, 이벤트 수, 이벤트 링크, 취약점 수, 취약점 링크)."""
    out = []
    for m in re.finditer(r'<(?:a|span) class="tile-main"[^>]*><span>([^<]+)</span> <strong>(\d+)</strong></(?:a|span)>\s*<span class="split">'
                         r'<a href="([^"]+)">이벤트 (\d+)</a> · <a href="([^"]+)">취약점 (\d+)</a>', html):
        title, total, ev_link, ev_n, vu_link, vu_n = m.groups()
        assert int(total) == int(ev_n) + int(vu_n), title
        out.append((title, int(ev_n), htmllib.unescape(ev_link), int(vu_n), htmllib.unescape(vu_link)))
    return out


# ---------------------------------------------------------------------------
# 1. 등급 정렬: 기한이 같으면 긴급 → 높음 → 보통 → 낮음. 15건이 넘어도 긴급이 보인다
# ---------------------------------------------------------------------------
def test_severity_order_when_deadline_ties_and_over_limit(env, adb, people):
    us, cs = people
    lows = [new_event(adb, "LOW") for _ in range(17)]
    med, high, crit = new_event(adb, "MEDIUM"), new_event(adb, "HIGH"), new_event(adb, "CRITICAL")
    ids = [*lows, med, high, crit]
    vlows = [new_vuln(adb, "LOW") for _ in range(16)]
    vcrit = new_vuln(adb, "CRITICAL")
    with adb.cursor() as cur:   # 기한을 모두 같게(가장 이른 날) — 글자 순 정렬이면 CRITICAL 이 맨 뒤로 가 15건 밖으로 밀린다
        cur.execute("UPDATE event_cases SET due_at = %s WHERE event_id = ANY(%s)", (FAR_PAST, ids))
        for a, v in [*vlows, vcrit]:
            cur.execute("UPDATE vuln_cases SET due_date = '2000-01-01' WHERE asset_id = %s AND vuln_id = %s", (a, v))
    t = page(cs["an1"], "/todo")
    for sid in ("h-unassigned", "h-due"):
        sec = section(t, sid)
        ev_rows = [int(x) for x in re.findall(r'href="/events/(\d+)"', sec)]
        assert len(ev_rows) == 15 and ev_rows[:3] == [crit, high, med], (sid, ev_rows[:5])
        vu_rows = re.findall(r'href="/vulns/(\d+)/(\d+)"', sec)
        assert tuple(map(int, vu_rows[0])) == vcrit, sid
    # 목록(기한 급한 순)도 같은 기준
    lst = page(cs["an1"], "/events?state=NEW&assignee=none&kind=real&sort=due")
    assert [int(x) for x in re.findall(r'href="/events/(\d+)"', lst)][:3] == [crit, high, med]
    vl = page(cs["an1"], "/vulns?state=NEW&assignee=none")
    assert tuple(map(int, re.findall(r'href="/vulns/(\d+)/(\d+)"', vl)[0])) == vcrit
    j = cs["an1"].get("/api/v1/vulnerability-cases?state=NEW&assignee=none&page_size=5").json()
    assert (j["items"][0]["asset_id"], j["items"][0]["vuln_id"]) == vcrit
    # 최신순 목록은 시각이 같을 때만 등급을 본다 — 같은 시각 두 건이면 긴급 먼저
    a, b = new_event(adb, "LOW"), new_event(adb, "CRITICAL")
    with adb.cursor() as cur:
        cur.execute("UPDATE security_events SET detected_at = '2099-01-01 00:00+09' WHERE event_id = ANY(%s)", ([a, b],))
    j = cs["an1"].get("/api/v1/events?page_size=2").json()
    assert [i["event_id"] for i in j["items"]] == [b, a]
    with adb.cursor() as cur:   # 다른 시험의 '최신순' 기대를 건드리지 않게 되돌림
        cur.execute("UPDATE security_events SET detected_at = now() - interval '1 hour' WHERE event_id = ANY(%s)", ([a, b],))
        cur.execute("UPDATE event_cases SET due_at = now() + interval '30 days' WHERE event_id = ANY(%s)", (ids,))
        for a_, v_ in [*vlows, vcrit]:
            cur.execute("UPDATE vuln_cases SET due_date = current_date + 60 WHERE asset_id = %s AND vuln_id = %s", (a_, v_))


# ---------------------------------------------------------------------------
# 3. 숫자를 누르면 같은 기준의 목록 — 역할·합성 포함 여부마다 숫자와 목록 건수가 같다
# ---------------------------------------------------------------------------
def _setup_variety(adb, us, cs):
    """각 칸에 0 이 아닌 숫자가 생기게: 내 담당(합성 포함), 확인 대기, 기한 임박, 담당자 없음."""
    an1, an2 = cs["an1"], cs["an2"]
    mine = new_event(adb, "HIGH")
    submit(an1, f"/events/{mine}/act", ev_act(an1, mine, "CLAIM"))
    rev = new_event(adb, "LOW")
    for act in ("CLAIM", "START"):
        submit(an2, f"/events/{rev}/act", ev_act(an2, rev, act))
    submit(an2, f"/events/{rev}/act", ev_act(an2, rev, "RESPOND", action_taken="x", request_id=str(uuid.uuid4())))
    submit(an2, f"/events/{rev}/act", ev_act(an2, rev, "REQUEST_REVIEW"))
    soon = new_event(adb, "CRITICAL")   # 1일 기한 → 임박
    sim = _sim_event(adb)
    submit(an1, f"/events/{sim}/act", ev_act(an1, sim, "ASSIGN", assignee_user_id=us["dept"].uid))
    return mine, rev, soon, sim


def _sim_event(adb, dept=DEPT, sev="LOW"):
    with adb.cursor() as cur:
        cur.execute("SELECT asset_id FROM assets WHERE department = %s ORDER BY asset_id LIMIT 1", (dept,))
        asset = cur.fetchone()[0]
        cur.execute("SELECT event_type_name FROM event_types ORDER BY 1 LIMIT 1")
        et = cur.fetchone()[0]
        cur.execute("INSERT INTO security_events (asset_id, event_type, severity, status, description, detected_at, source_code) "
                    "VALUES (%s, %s, %s, 'OPEN', %s, now(), 'synthetic_generator') RETURNING event_id",
                    (asset, et, sev, "[SIM] 화면 시험 " + secrets.token_hex(3)))
        return cur.fetchone()[0]


def test_todo_numbers_open_lists_with_same_criteria(env, adb, people):
    us, cs = people
    _setup_variety(adb, us, cs)
    checked = 0
    for who in ("an1", "an2", "admin", "mgr", "dept"):
        for q in ("", "?kind=all", "?kind=example", "?kind=synthetic"):
            t = page(cs[who], "/todo" + q)
            ts = tiles(t)
            assert ts, who
            for title, ev_n, ev_link, vu_n, vu_link in ts:
                assert list_total(page(cs[who], ev_link)) == ev_n, (who, q, title, ev_link)
                assert list_total(page(cs[who], vu_link)) == vu_n, (who, q, title, vu_link)
                checked += 1
            # '모두 보기'도 같은 주소(데이터 종류 선택이 사라지지 않음)
            for more in re.findall(r'· <a href="([^"]+)">모두 보기</a>', t):
                more = htmllib.unescape(more)
                assert more in [x[2] for x in ts] + [x[4] for x in ts], (who, q, more)
                if q:
                    assert q[1:] in more or "kind=all" in more, more
    assert checked >= 60


# ---------------------------------------------------------------------------
# 6. 배정받은 합성 이벤트·내가 종료할 합성 확인 대기는 기본 화면에서도 보이고 숫자에 든다
# ---------------------------------------------------------------------------
def test_assigned_sim_event_visible_in_my_todo(env, adb, people):
    us, cs = people
    an1, dept, an2 = cs["an1"], cs["dept"], cs["an2"]
    sim = _sim_event(adb, sev="HIGH")
    before = next(x for x in tiles(page(dept, "/todo")) if x[0] == "내 담당")
    submit(an1, f"/events/{sim}/act", ev_act(an1, sim, "ASSIGN", assignee_user_id=us["dept"].uid))
    t = page(dept, "/todo")                                     # 기본(실제만) 화면
    mine = section(t, "h-mine")
    assert f'href="/events/{sim}"' in mine and "합성</span>" in mine
    after = next(x for x in tiles(t) if x[0] == "내 담당")
    assert after[1] == before[1] + 1
    assert "내 담당는" not in t and "종류와 관계없이 늘 보입니다" in t
    # 부서 담당자가 처리 → 완료 요청 → 다른 분석가의 '내가 종료할 확인 대기'에 합성이어도 보인다
    submit(dept, f"/events/{sim}/act", ev_act(dept, sim, "START"))
    submit(dept, f"/events/{sim}/act", ev_act(dept, sim, "RESPOND", action_taken="조치", request_id=str(uuid.uuid4())))
    submit(dept, f"/events/{sim}/act", ev_act(dept, sim, "REQUEST_REVIEW"))
    rv = section(page(an2, "/todo"), "h-review")
    assert f'href="/events/{sim}"' in rv and "합성</span>" in rv
    # 담당자 없는 합성 건은 여전히 기본 화면의 숫자에서 빠지고, '전부'·'합성'에서만 센다(기한이 없어 목록 끝에 놓일 수 있어 숫자로 본다)
    unassigned = lambda q: next(x for x in tiles(page(an1, "/todo" + q)) if x[0] == "담당자 없음")[1]  # noqa: E731
    real0, all0, syn0 = unassigned(""), unassigned("?kind=all"), unassigned("?kind=synthetic")
    _sim_event(adb)
    assert unassigned("") == real0 and unassigned("?kind=all") == all0 + 1 and unassigned("?kind=synthetic") == syn0 + 1
    assert unassigned("?sim=show") == all0 + 1 and unassigned("?sim=hide") == real0      # 옛 주소


def test_first_login_empty_todo_says_what_next(env, adb, people):
    app, _ = env
    fresh = mkuser(adb, app, "DEPT_USER", OTHER_DEPT, mfa=False)
    t = page(login_full(app, adb, fresh), "/todo")
    assert "아직 배정받은 건이 없습니다" in t and "배정하면 여기에 나타납니다" in t and OTHER_DEPT in t
    fresh_an = mkuser(adb, app, "ANALYST")
    t = page(login_full(app, adb, fresh_an), "/todo")
    assert "‘담당자 없음’에서 건을 열어 배정하거나 스스로 맡을 수 있습니다" in t


# ---------------------------------------------------------------------------
# 2. 현황: 부서 막대 = 열림 ÷ 전체, 숫자 열 제목은 숫자 쪽으로
# ---------------------------------------------------------------------------
def test_stats_department_bar_is_a_ratio(env, adb, people):
    us, cs = people
    html = page(cs["an1"], "/stats?kind=all")
    rows = re.findall(r'<tr><th scope="row">[^<]+</th><td class="num">(\d+)</td><td class="num">\d+</td>'
                      r'<td class="num">\d+</td><td class="num">(\d+)</td>\s*<td class="bar"><meter min="0" max="(\d+)" value="(\d+)"', html)
    assert rows
    for open_, total, mx, val in rows:
        assert int(mx) == max(int(total), 1) and int(val) == int(open_)
    assert '<th scope="col" class="num">열림</th>' in html and "열린 비율(열림 ÷ 전체)" in html


# ---------------------------------------------------------------------------
# 4. 군더더기: 빈 설명 뒤 가운뎃점, '조치 중 → 조치 중'
# ---------------------------------------------------------------------------
def test_no_dangling_dot_and_no_same_state_arrow(env, adb, people):
    us, cs = people
    an1 = cs["an1"]
    eid = new_event(adb, "LOW")
    with adb.cursor() as cur:
        cur.execute("UPDATE security_events SET description = NULL WHERE event_id = %s", (eid,))
    lst = page(an1, f"/events?state=OPEN&kind=all&sort=due&severity=LOW")
    with adb.cursor() as cur:
        cur.execute("SELECT event_type FROM security_events WHERE event_id = %s", (eid,))
        et = cur.fetchone()[0]
    assert f'<td class="desc">{et}<br>' in lst and f'<td class="desc">{et} · <' not in lst
    for a in ("CLAIM", "START"):
        submit(an1, f"/events/{eid}/act", ev_act(an1, eid, a))
    submit(an1, f"/events/{eid}/act", ev_act(an1, eid, "RESPOND", action_taken="x", request_id=str(uuid.uuid4())))
    d = page(an1, f"/events/{eid}")
    assert "조치 중 → 조치 중" not in d and "신규 → 배정됨" in d
    hist = d.split('id="h-hist"')[1]
    assert not re.search(r"(\S+) → \1</td>", hist), "바뀌지 않은 담당·상태는 화살표 없이"


# ---------------------------------------------------------------------------
# 5. 새 사용자의 직원 연결: 이름으로 고르기, 숫자 아님은 거부, 부서·직원 오류 구분
# ---------------------------------------------------------------------------
def test_new_user_staff_picker_and_errors(env, adb, people):
    app, _ = env
    adm_u = mkuser(adb, app, "ADMIN")
    adm = login_full(app, adb, adm_u)
    with adb.cursor() as cur:
        cur.execute("INSERT INTO staff (staff_name, department, role) VALUES (%s, %s, 'ANALYST') RETURNING staff_id",
                    ("직원 연결 시험 " + secrets.token_hex(2), DEPT))
        free = cur.fetchone()[0]
        cur.execute("INSERT INTO staff (staff_name, department, role) VALUES (%s, %s, 'ANALYST') RETURNING staff_id",
                    ("이미 연결 " + secrets.token_hex(2), DEPT))
        taken = cur.fetchone()[0]
        cur.execute("UPDATE app_users SET staff_id = %s WHERE user_id = %s", (taken, adm_u.uid))
        cur.execute("SELECT coalesce(max(staff_id), 0) + 1000 FROM staff")
        missing = cur.fetchone()[0]
    html = page(adm, "/admin/users/new")
    assert f'<option value="{free}"' in html and f'<option value="{taken}"' not in html
    assert "기존 직원 기록" in html and "새 사람이면 비워 두세요" in html
    temp = "Temp-" + secrets.token_urlsafe(12)
    # 숫자가 아님 → 조용히 빈 값으로 만들지 않고 거부
    data = {**_new_user_form(adm, adm_u.password, temp), "staff_id": "12a"}
    r = submit(adm, "/admin/users/new", data, status=400)
    assert "직원 연결은 목록에서 고르세요" in r.text
    assert sql1(adb, "SELECT count(*) FROM app_users WHERE login_name = %s", (data["login_name"],))[0] == 0
    # 없는 직원 번호 → '없는 직원 번호' (부서 오류와 구분)
    data = {**_new_user_form(adm, adm_u.password, temp), "staff_id": str(missing)}
    r = submit(adm, "/admin/users/new", data, status=400)
    assert "없는 직원 번호입니다." in r.text and "없는 부서" not in r.text
    # 고른 직원과 연결돼 만들어짐
    data = {**_new_user_form(adm, adm_u.password, temp), "staff_id": str(free)}
    submit(adm, "/admin/users/new", data)
    assert sql1(adb, "SELECT staff_id FROM app_users WHERE login_name = %s", (data["login_name"],))[0] == free
    assert f'<option value="{free}"' not in page(adm, "/admin/users/new")       # 이제 연결됨 → 목록에서 빠짐
    # JSON: 없는 직원·없는 부서 코드가 다르다
    tok = csrf(adm)
    for body, code in (({"staff_id": missing}, "invalid_staff"), ({"department": "없는부서" + secrets.token_hex(2)}, "invalid_department")):
        assert post(adm, "/api/v1/auth/reauth", {"password": adm_u.password}, tok).status_code == 200
        r = post(adm, "/api/v1/admin/users", {"login_name": "j" + secrets.token_hex(4), "display_name": "j", "role": "DEPT_USER"
                                              if "department" in body else "ANALYST", "temporary_password": temp, **body}, tok)
        assert r.status_code == 400 and r.json()["error"] == code, r.text
    # 관리자 아닌 세션은 직원 목록 함수를 못 부른다
    with adb.cursor() as cur:
        cur.execute("SELECT has_function_privilege('svc_api', 'fn_admin_staff_choices()', 'EXECUTE'), "
                    "has_table_privilege('svc_api', 'staff', 'SELECT')")
        assert cur.fetchone() == (True, False)
    page(cs_an1(people), "/admin/users/new", 403)


def cs_an1(people):
    return people[1]["an1"]
