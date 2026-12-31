"""
2-5B 웹 화면 — 실제 브라우저(Playwright Chromium)로 끝까지 눌러 본다. API 스크래치 DB, 일회용 사용자·시험 데이터만.

1) 역할 4종이 이벤트 하나를 배정 → 조치 → 완료 요청 → 종료까지(매니저는 조회만)
2) 취약점 위험 수용(분석가 제안 → 관리자 날짜 지정 → 확인 화면)
3) 사용자 만들기(재확인) → 첫 로그인 비밀번호 변경 → 2단계 등록(선택)
4) 좁은 화면·키보드·라벨·화면 모드(밝게·어둡게) — 콘솔·CSP 오류 0, 403/500 없음

스크린숏: WEB_SCREENSHOTS=1 이면 screenshots/2-5_*.png 로 저장(시험 데이터만, 비밀번호·QR·복구 코드 화면은 찍지 않음).
"""
import base64
import os
import secrets
import shutil
import time

import pytest

from conftest import API_SCRATCH_DB, PROJECT_ROOT, _connect
from test_api_browser import Watch, browser, server  # noqa: F401

if os.environ.get("SKIP_BROWSER_TESTS") == "1":
    pytest.skip("SKIP_BROWSER_TESTS=1", allow_module_level=True)

from app import passwords, security  # noqa: E402

DEPT, OTHER = "개발팀", "인프라팀"
SAVE = os.environ.get("WEB_SCREENSHOTS") == "1"


class Person:
    def __init__(self, uid, login, pw, role):
        self.uid, self.login, self.pw, self.role, self.secret = uid, login, pw, role, None


def mk(adb, role, dept=None, name=None):
    login = "w" + role[:3].lower() + secrets.token_hex(3)
    pw = "Web-" + secrets.token_urlsafe(12)
    with adb.cursor() as cur:
        cur.execute("INSERT INTO app_users (login_name, display_name, password_hash, role, department) "
                    "VALUES (%s, %s, %s, %s, %s) RETURNING user_id",
                    (login, name or f"시험 {role}", passwords.hash_password(pw), role, dept))
        return Person(cur.fetchone()[0], login, pw, role)


def code_for(adb, p):
    with adb.cursor() as cur:
        cur.execute("SELECT last_used_step FROM app_user_mfa WHERE user_id = %s", (p.uid,))
        row = cur.fetchone()
    last = row[0] if row else None
    t = int(time.time() // 30)
    for s in ((t - 1, t, t + 1) if time.time() % 30 < 20 else (t, t + 1)):       # 30초 경계에 걸리면 앞 단계 코드는 거부된다
        if last is None or s > last:
            return security.totp_at(p.secret, s)
    time.sleep(31)
    return code_for(adb, p)


def login(page, base, adb, p):
    page.goto(f"{base}/login")
    page.get_by_label("아이디").fill(p.login)
    page.get_by_label("비밀번호").fill(p.pw)
    page.get_by_role("button", name="로그인").click()
    page.wait_for_load_state()
    if page.url.endswith("/mfa"):
        if p.secret is None:
            page.get_by_role("button", name="등록 시작").click()
            manual = page.inner_text(".secret").strip()
            p.secret = base64.b32decode(manual + "=" * (-len(manual) % 8))
            page.get_by_label("6자리 코드").fill(security.totp_at(p.secret, int(time.time() // 30)))
            page.get_by_role("button", name="확인").click()
            page.get_by_role("link", name="적어 두었습니다").click()
        else:
            page.get_by_label("인증 앱의 6자리 코드").fill(code_for(adb, p))
            page.get_by_role("button", name="확인", exact=True).click()
    page.wait_for_url(f"{base}/todo")


def shot(page, tmp, name):
    """밝게·어둡게 두 장. 저장 전 화면에 비밀번호 칸 값이 없음을 확인."""
    assert page.evaluate("[...document.querySelectorAll('input[type=password]')].every(e => !e.value)")
    assert page.locator("svg.qr, .codes").count() == 0
    for mode in ("light", "dark"):
        page.emulate_media(color_scheme=mode)
        path = tmp / f"2-5_{name}_{mode}.png"
        page.screenshot(path=str(path), full_page=True)
        if SAVE:
            (PROJECT_ROOT / "screenshots").mkdir(exist_ok=True)
            shutil.copy(path, PROJECT_ROOT / "screenshots" / path.name)
    page.emulate_media(color_scheme="light")


def real_problems(w, expected=()):
    """콘솔 문제 중 의도한 응답 코드(예: 틀린 비밀번호 400)의 'Failed to load resource' 줄은 뺀다 — CSP·스크립트 오류는 그대로."""
    return [x for x in w.problems
            if not any(f"status of {code} " in x and "Failed to load resource" in x for code in expected)]


def a11y_basics(page):
    """보이는 입력 칸은 모두 라벨이 있고, 버튼·링크는 글자가 있고, 문서 언어가 ko."""
    bad = page.evaluate("""() => {
      const out = [];
      for (const el of document.querySelectorAll('input:not([type=hidden]), select, textarea')) {
        if (!(el.labels && el.labels.length) && !el.getAttribute('aria-label')) out.push(el.outerHTML.slice(0, 80));
      }
      for (const el of document.querySelectorAll('button, a[href]')) {
        if (!(el.innerText || el.textContent || '').trim() && !el.getAttribute('aria-label')) out.push(el.outerHTML.slice(0, 80));
      }
      if (document.documentElement.lang !== 'ko') out.push('lang');
      return out; }""")
    assert not bad, bad


def new_event(adb, severity, desc):
    with adb.cursor() as cur:
        cur.execute("SELECT asset_id FROM assets WHERE department = %s ORDER BY asset_id LIMIT 1", (DEPT,))
        aid = cur.fetchone()[0]
        cur.execute("SELECT event_type_name FROM event_types ORDER BY 1 LIMIT 1")
        et = cur.fetchone()[0]
        cur.execute("INSERT INTO security_events (asset_id, event_type, severity, status, description, detected_at, source_code) "
                    "VALUES (%s, %s, %s, 'OPEN', %s, now() - interval '3 hours', 'pytest_collected') RETURNING event_id", (aid, et, severity, desc))
        return cur.fetchone()[0]


@pytest.fixture(scope="module")
def adb(server):
    c = _connect(API_SCRATCH_DB)
    c.autocommit = True
    yield c
    c.close()


@pytest.fixture(scope="module")
def cast(adb):
    return {"admin": mk(adb, "ADMIN", name="시험 관리자"), "analyst": mk(adb, "ANALYST", name="시험 분석가"),
            "manager": mk(adb, "MANAGER", name="시험 매니저"), "dept": mk(adb, "DEPT_USER", DEPT, name="시험 개발팀 담당")}


def test_four_roles_take_event_to_close(server, browser, adb, cast, tmp_path):
    base = server
    eid = new_event(adb, "HIGH", "웹 시험: 로그인 실패가 몰림(시험 데이터)")
    pages, watches = {}, []
    for k, p in cast.items():
        ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 900})
        pg = ctx.new_page()
        watches.append(Watch(pg, base))
        login(pg, base, adb, p)
        pages[k] = pg

    # 분석가: 할 일에서 담당자 없음 → 상세 → 개발팀 담당자에게 배정
    a = pages["analyst"]
    a.goto(f"{base}/todo")
    a.locator("a[href='#p-unassigned']").click()                     # 숫자 칸 → 그 목록만 보임(자바스크립트 없이)
    assert a.locator(".pane:visible").count() == 1 and a.locator("#p-unassigned").is_visible()
    shot(a, tmp_path, "todo_analyst")
    a.locator("#p-unassigned").get_by_role("link", name=f"#{eid}", exact=True).click()
    a.wait_for_url(f"{base}/events/{eid}")
    a11y_basics(a)
    shot(a, tmp_path, "event_detail_new")
    a.locator("summary", has_text="배정").click()
    a.get_by_label("담당자", exact=True).select_option(str(cast["dept"].uid))
    a.locator("#f-as-note").fill("서버 로그 확인 부탁드립니다.")
    a.get_by_role("button", name="배정", exact=True).click()
    a.wait_for_url(f"{base}/events/{eid}?done=ASSIGN")
    assert "배정 처리했습니다." in a.content()

    # 부서 담당자: 할 일의 내 담당 → 조치 시작 → 조치 등록(두 번 눌러도 1건) → 완료 요청
    d = pages["dept"]
    d.goto(f"{base}/todo")
    assert "내 담당" in d.content()
    shot(d, tmp_path, "todo_dept")
    d.locator("a[href='#p-mine']").click()
    d.locator("#p-mine").get_by_role("link", name=f"#{eid}", exact=True).click()
    d.get_by_role("button", name="조치 시작").click()
    d.wait_for_url(f"{base}/events/{eid}?done=START")
    d.get_by_label("한 일(2000자까지)").fill("계정 잠금 정책 적용, 원격 접속 IP 제한.")
    shot(d, tmp_path, "event_detail_respond")
    d.get_by_role("button", name="조치만 등록").dblclick()
    d.wait_for_load_state("networkidle")
    d.wait_for_timeout(500)
    d.goto(f"{base}/events/{eid}")
    with adb.cursor() as cur:
        cur.execute("SELECT count(*) FROM responses WHERE event_id = %s", (eid,))
        assert cur.fetchone()[0] == 1
    d.reload()                                                    # 새로 고침해도 다시 등록 안 됨
    d.get_by_role("button", name="완료 요청", exact=True).click()
    d.wait_for_url(f"{base}/events/{eid}?done=REQUEST_REVIEW")

    # 매니저: 조회만(버튼 없음, 이유 표시), 현황
    m = pages["manager"]
    m.goto(f"{base}/events/{eid}")
    assert m.locator("form[action$='/act']").count() == 0 and "조회만 할 수 있는 역할입니다." in m.content()
    m.goto(f"{base}/stats")
    assert "내가 볼 수 있는 범위" in m.content()
    shot(m, tmp_path, "stats_manager")

    # 관리자: 확인 대기 → 종료(확인 화면) → 확정
    ad = pages["admin"]
    ad.goto(f"{base}/todo")
    assert "내가 종료할 수 있는 확인 대기" in ad.content()
    shot(ad, tmp_path, "todo_admin")
    ad.goto(f"{base}/events/{eid}")
    shot(ad, tmp_path, "event_detail_review")
    ad.locator("#f-cl-n").fill("조치 내용 확인.")
    ad.get_by_role("button", name="종료…(확인 화면)").click()
    assert "이 건을 종료합니다" in ad.content()
    ad.get_by_role("button", name="종료 — 확정").click()
    ad.wait_for_url(f"{base}/events/{eid}?done=CLOSE")
    assert "종료 처리했습니다." in ad.content()
    with adb.cursor() as cur:
        cur.execute("SELECT state, closed_by FROM event_cases WHERE event_id = %s", (eid,))
        assert cur.fetchone() == ("CLOSED", cast["admin"].uid)
    ad.goto(f"{base}/events?state=OPEN")
    shot(ad, tmp_path, "events_list")
    ad.goto(f"{base}/admin/users")
    shot(ad, tmp_path, "admin_users")

    for w in watches:
        assert not real_problems(w, (409,)), w.problems
        # 두 번 누르기의 두 번째 요청은 같은 요청 번호라 그대로 돌아오거나(303) 버전이 바뀌어 409 — 403·500 은 없어야
        assert all(s == 409 and u == f"/events/{eid}/act" for s, u in w.bad), w.bad
        assert all(o == base for _, o in w.posts), w.posts
    for pg in pages.values():
        pg.context.close()


def test_vuln_risk_acceptance_in_browser(server, browser, adb, cast, tmp_path):
    base = server
    with adb.cursor() as cur:
        cur.execute("INSERT INTO vulnerabilities (description, cvss_score, severity, source) "
                    "VALUES ('웹 시험 취약점(시험 데이터)', 5.3, 'MEDIUM', 'MANUAL') RETURNING vuln_id")
        vid = cur.fetchone()[0]
        cur.execute("SELECT asset_id FROM assets WHERE department = %s ORDER BY asset_id LIMIT 1", (DEPT,))
        aid = cur.fetchone()[0]
        cur.execute("INSERT INTO asset_vulnerabilities (asset_id, vuln_id, status, observed_detail) "
                    "VALUES (%s, %s, 'OPEN', 'TLS 1.0 허용(시험)')", (aid, vid))
        cur.execute("SELECT ((now() AT TIME ZONE 'Asia/Seoul')::date + 60)::text")
        until = cur.fetchone()[0]
    ctxs, watches = [], []
    pg = {}
    for k in ("analyst", "admin"):
        ctx = browser.new_context(ignore_https_errors=True)
        ctxs.append(ctx)
        p = ctx.new_page()
        watches.append(Watch(p, base))
        login(p, base, adb, cast[k])
        pg[k] = p
    a = pg["analyst"]
    a.goto(f"{base}/vulns/{aid}/{vid}")
    a.locator("summary", has_text="종료 제안").click()
    a.get_by_label("사유", exact=True).first.select_option("RISK_ACCEPTED")
    a.locator("#f-pc-n").fill("내부망 전용, 보완 통제 있음.")
    a.get_by_role("button", name="종료 제안").click()
    a.wait_for_url(f"{base}/vulns/{aid}/{vid}?done=PROPOSE_CLOSE")
    ad = pg["admin"]
    ad.goto(f"{base}/vulns/{aid}/{vid}")
    a11y_basics(ad)
    shot(ad, tmp_path, "vuln_risk_accept")
    ad.get_by_label("위험 수용 끝나는 날(내일 ~ 90일, 지나면 자동으로 다시 열림)").fill(until)
    ad.get_by_role("button", name="종료…(확인 화면)").click()
    assert until in ad.content()
    shot(ad, tmp_path, "confirm_close")
    ad.get_by_role("button", name="종료 — 확정").click()
    ad.wait_for_url(f"{base}/vulns/{aid}/{vid}?done=CLOSE")
    with adb.cursor() as cur:
        cur.execute("SELECT state, close_reason, accepted_until::text FROM vuln_cases WHERE asset_id = %s AND vuln_id = %s",
                    (aid, vid))
        assert cur.fetchone() == ("CLOSED", "RISK_ACCEPTED", until)
    for w in watches:
        assert not w.problems and not w.bad, (w.problems, w.bad)
    for c in ctxs:
        c.close()


def test_vuln_bulk_assign_in_browser(server, browser, adb, cast, tmp_path):
    """3-2C: 목록에서 고르기 → 묶음 배정 → 결과 화면(자바스크립트 없이)."""
    base = server
    keys = []
    with adb.cursor() as cur:
        cur.execute("SELECT asset_id FROM assets WHERE department = %s ORDER BY asset_id LIMIT 1", (DEPT,))
        aid = cur.fetchone()[0]
        cur.execute("INSERT INTO scan_runs (tool, target_asset_id, target_hostname, scanned_at) "
                    "VALUES ('pytest-web-bulk', %s, 'h', now() - interval '1 day') RETURNING scan_run_id", (aid,))
        run = cur.fetchone()[0]
        for i in range(2):
            cur.execute("INSERT INTO vulnerabilities (description, cvss_score, severity, source) "
                        "VALUES (%s, 7.5, 'HIGH', 'MANUAL') RETURNING vuln_id", (f"묶음 웹 시험 {i}(시험 데이터)",))
            vid = cur.fetchone()[0]
            cur.execute("INSERT INTO asset_vulnerabilities (asset_id, vuln_id, status, observed_detail, scan_run_id) "
                        "VALUES (%s, %s, 'OPEN', 'x', %s)", (aid, vid, run))
            keys.append((aid, vid))
    ctx = browser.new_context(ignore_https_errors=True)
    p = ctx.new_page()
    w = Watch(p, base)
    login(p, base, adb, cast["analyst"])
    p.goto(f"{base}/vulns?state=NEW&severity=HIGH&asset_id={aid}")
    a11y_basics(p)
    for a, v in keys:
        p.locator(f"#pick-{a}-{v}").check()
    p.get_by_label("배정할 담당자").select_option(label="시험 개발팀 담당 (부서 담당자)")
    shot(p, tmp_path, "vuln_bulk_select")
    p.get_by_role("button", name="배정", exact=True).click()
    p.wait_for_load_state()
    assert "2건 처리했습니다" in p.content()
    shot(p, tmp_path, "vuln_bulk_result")
    with adb.cursor() as cur:
        for k in keys:
            cur.execute("SELECT state, assignee_user_id FROM vuln_cases WHERE asset_id = %s AND vuln_id = %s", k)
            assert cur.fetchone() == ("ASSIGNED", cast["dept"].uid)
    assert not w.problems and not w.bad, (w.problems, w.bad)
    ctx.close()


def test_create_user_first_login_and_mfa(server, browser, adb, cast, tmp_path):
    base = server
    admin = cast["admin"]
    ctx = browser.new_context(ignore_https_errors=True)
    ad = ctx.new_page()
    w = Watch(ad, base)
    login(ad, base, adb, admin)
    ad.goto(f"{base}/admin/users/new")
    a11y_basics(ad)
    new_login = "wnew" + secrets.token_hex(3)
    temp = "Temp-" + secrets.token_urlsafe(12)
    ad.get_by_label("아이디(영문·숫자·._@- 3~64자)").fill(new_login)
    ad.get_by_label("이름").fill("새 시험 사용자")
    ad.get_by_label("역할").select_option("DEPT_USER")
    ad.get_by_label("부서(부서 담당자는 필수)").select_option(DEPT)
    ad.get_by_label("임시 비밀번호(12자 이상)").fill(temp)
    ad.get_by_label("한 번 더").fill(temp)
    ad.get_by_label("내 현재 비밀번호").fill("틀린-" + secrets.token_hex(4))
    ad.get_by_role("button", name="만들기").click()
    assert "현재 비밀번호가 맞지 않습니다." in ad.content()
    assert ad.evaluate("[...document.querySelectorAll('input[type=password]')].every(e => !e.value)"), "비밀번호 칸은 비워서 돌려줌"
    assert temp not in ad.content()
    ad.get_by_label("임시 비밀번호(12자 이상)").fill(temp)
    ad.get_by_label("한 번 더").fill(temp)
    ad.get_by_label("내 현재 비밀번호").fill(admin.pw)
    ad.get_by_role("button", name="만들기").click()
    ad.wait_for_url("**/admin/users/*?done=created")
    assert temp not in ad.content() and temp not in ad.url
    shot(ad, tmp_path, "admin_user_detail")
    # 같은 관리자 세션으로 JSON 을 바로 불러도(재확인 없이) 거부
    tok = ad.evaluate("document.querySelector('input[name=csrf]').value")
    r = ctx.request.post(f"{base}/api/v1/admin/users", headers={"X-CSRF-Token": tok, "Origin": base},
                         data={"login_name": "wx" + secrets.token_hex(3), "display_name": "x", "role": "ADMIN",
                               "temporary_password": "Temp-" + secrets.token_urlsafe(12)})
    assert r.status == 403 and r.json()["error"] == "reauth_required"
    ctx.close()
    assert not real_problems(w, (400, 403)), w.problems
    assert [b for b in w.bad if b[0] != 400 and b[1] != "/api/v1/admin/users"] == [], w.bad              # 틀린 비밀번호 400 한 번은 의도

    # 새 사용자: 첫 로그인 → 비밀번호 변경 → (선택) 2단계 등록 → 할 일
    ctx = browser.new_context(ignore_https_errors=True)
    u = ctx.new_page()
    w = Watch(u, base)
    u.goto(f"{base}/login")
    u.get_by_label("아이디").fill(new_login)
    u.get_by_label("비밀번호").fill(temp)
    u.get_by_role("button", name="로그인").click()
    u.wait_for_url(f"{base}/password")
    u.goto(f"{base}/todo")
    u.wait_for_url(f"{base}/password")                                  # 바꾸기 전에는 업무 화면으로 못 감
    new_pw = "Mine-" + secrets.token_urlsafe(12)
    u.get_by_label("지금 비밀번호").fill(temp)
    u.get_by_label("새 비밀번호(12자 이상, 아이디·흔한 비밀번호 불가)").fill(new_pw)
    u.get_by_label("새 비밀번호 확인").fill(new_pw)
    u.get_by_role("button", name="바꾸기").click()
    u.wait_for_url(f"{base}/me?done=password")
    u.get_by_role("link", name="2단계 인증 켜기(선택)").click()
    u.get_by_role("button", name="등록 시작").click()
    manual = u.inner_text(".secret").strip()
    secret = base64.b32decode(manual + "=" * (-len(manual) % 8))
    u.get_by_label("6자리 코드").fill(security.totp_at(secret, int(time.time() // 30)))
    u.get_by_role("button", name="확인").click()
    assert u.locator(".codes li").count() == 10
    u.get_by_role("link", name="적어 두었습니다").click()
    u.wait_for_url(f"{base}/todo")
    with adb.cursor() as cur:
        cur.execute("SELECT u.must_change_password, m.enabled_at IS NOT NULL FROM app_users u "
                    "JOIN app_user_mfa m USING (user_id) WHERE u.login_name = %s", (new_login,))
        assert cur.fetchone() == (False, True)
    u.goto(f"{base}/me")
    shot(u, tmp_path, "me")
    assert not w.problems and not w.bad, (w.problems, w.bad)
    ctx.close()


def test_narrow_screen_keyboard_and_dept_scope(server, browser, adb, cast, tmp_path):
    base = server
    ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 375, "height": 800}, is_mobile=True)
    p = ctx.new_page()
    w = Watch(p, base)
    login(p, base, adb, cast["dept"])
    for path in ("/todo", "/events", "/vulns", "/unfixed", "/stats", "/me"):
        p.goto(base + path)
        over = p.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        assert over <= 1, (path, over)
        a11y_basics(p)
    p.goto(f"{base}/todo")
    shot(p, tmp_path, "todo_narrow")
    # 키보드: 첫 Tab 은 '본문으로 건너뛰기', 메뉴까지 Tab 으로
    p.keyboard.press("Tab")
    assert p.evaluate("document.activeElement.textContent.trim()") == "본문으로 건너뛰기"
    seen = []
    for _ in range(8):
        p.keyboard.press("Tab")
        seen.append(p.evaluate("document.activeElement.textContent.trim()"))
    assert "할 일" in seen and "이벤트" in seen and "내 정보" in seen, seen
    # 부서 담당자: 다른 부서 건·관리 화면은 주소를 바꿔도 막힘
    with adb.cursor() as cur:
        cur.execute("SELECT e.event_id FROM security_events e JOIN assets a USING (asset_id) WHERE a.department = %s LIMIT 1",
                    (OTHER,))
        other_ev = cur.fetchone()[0]
    assert p.goto(f"{base}/events/{other_ev}").status == 404
    assert p.goto(f"{base}/admin/users").status == 403
    assert "권한 없음" in p.content()
    assert not real_problems(w, (403, 404)), w.problems
    assert sorted(s for s, _ in w.bad) == [403, 404], w.bad
    ctx.close()


def test_event_search_filters_and_bulk_in_browser(server, browser, adb, cast, tmp_path):
    """화면 개편: 글자 찾기 → 상세 필터 → 여러 건 골라 맡기·조치 시작 → 할 일에서 바로 하기(자바스크립트 없이)."""
    base, word = server, "찾기" + secrets.token_hex(4)
    ids = [new_event(adb, "MEDIUM", f"{word} {i}") for i in range(3)]
    ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 1360, "height": 900}, java_script_enabled=False)
    p = ctx.new_page()
    login(p, base, adb, cast["analyst"])
    p.goto(f"{base}/events")
    p.get_by_label("찾을 글자").fill(word)
    p.get_by_role("button", name="찾기", exact=True).click()
    assert "모두 3건" in p.content() and p.locator("tbody tr").count() == 3
    assert not p.get_by_label("부서").is_visible()                    # 상세 필터는 접혀 있다가
    p.locator("summary", has_text="상세 필터").click()
    p.get_by_label("부서").select_option(DEPT)
    p.get_by_role("button", name="적용").click()
    assert "모두 3건" in p.content() and p.get_by_role("link", name=f"부서: {DEPT} 조건 빼기").is_visible()
    for i in ids[:2]:
        p.locator(f"#pick-{i}").check()
    p.screenshot(path=str(tmp_path / "events_bulk_open.png"))
    p.locator(f"#pick-{ids[0]}").press("Enter")                       # 고르기 칸에서 Enter 로는 아무것도 처리되지 않는다
    p.wait_for_url(f"{base}/events/bulk")
    assert "처리한 것은 없습니다" in p.content()
    with adb.cursor() as cur:
        cur.execute("SELECT count(*) FROM event_cases WHERE event_id = ANY(%s) AND state <> 'NEW'", (ids,))
        assert cur.fetchone()[0] == 0
    p.get_by_role("link", name="← 목록으로").click()
    for i in ids[:2]:
        p.locator(f"#pick-{i}").check()
    p.screenshot(path=str(tmp_path / "events_bulk.png"), full_page=True)
    p.get_by_role("button", name="맡기", exact=True).click()
    assert "2건 처리했습니다" in p.content()
    p.goto(f"{base}/todo#p-mine")
    p.locator("#p-mine").get_by_role("button", name=f"#{ids[0]} 조치 시작").click()
    p.wait_for_url(f"{base}/events/{ids[0]}?done=START")
    p.get_by_label("한 일(2000자까지)").fill("막음")
    p.get_by_role("button", name="등록하고 완료 요청").click()
    p.wait_for_url(f"{base}/events/{ids[0]}?done=RESPOND_REVIEW")
    with adb.cursor() as cur:
        cur.execute("SELECT state FROM event_cases WHERE event_id = ANY(%s) ORDER BY event_id", (ids,))
        assert [r[0] for r in cur.fetchall()] == ["PENDING_REVIEW", "ASSIGNED", "NEW"]
    ctx.close()
