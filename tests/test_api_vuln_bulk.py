"""
3-2C 취약점 화면 — 프로그램 이름·거르기(이미지·프로그램·마지막 점검), 묶음 처리(배정·조치 시작·조치 등록·완료 요청·종료).
묶음 처리는 건마다 지금 있는 DB 함수를 따로 부른다: 권한·버전·종료 규칙은 건마다 그대로 확인되고, 실패한 건만 이유와 함께 남는다.
"""
import re
import secrets
import threading
import time
import uuid

import pytest

from conftest import API_SCRATCH_DB, _connect
from test_api import DEPT, OTHER_DEPT, adb, client, csrf, env, login_full, mkuser, post, sql1  # noqa: F401
from test_api_vulns import act, detail, people  # noqa: F401
from test_api_web_pages import HTML, form_token, page
from test_image_scan_db import WORKER, f, img, imp, key, ts
from test_image_target_db import g
from test_vuln_cases_db import vset_state

GOSU, CRON = "usr/local/bin/gosu", "usr/local/bin/supercronic"


def scan_vuln(adb, severity="HIGH", dept=DEPT, gone=False):
    """점검에서 온 취약점 처리 건 하나(자기만의 점검 도구 이름이라 다른 시험의 '마지막 점검'에 영향 없음).
    gone=True 면 같은 도구의 더 나중 점검이 있어 '마지막 점검에서 안 나옴'."""
    tool = "pytest-bulk-" + secrets.token_hex(3)
    with adb.cursor() as cur:
        cur.execute("INSERT INTO vulnerabilities (description, cvss_score, severity, source) VALUES (%s, 7.5, %s, 'MANUAL') "
                    "RETURNING vuln_id", ("묶음 시험 " + tool, severity))
        vid = cur.fetchone()[0]
        cur.execute("SELECT asset_id FROM assets WHERE department = %s ORDER BY asset_id LIMIT 1", (dept,))
        aid = cur.fetchone()[0]
        cur.execute("INSERT INTO scan_runs (tool, target_asset_id, target_hostname, scanned_at) VALUES (%s, %s, 'h', now() - interval '2 days') "
                    "RETURNING scan_run_id", (tool, aid))
        run = cur.fetchone()[0]
        cur.execute("INSERT INTO asset_vulnerabilities (asset_id, vuln_id, status, observed_detail, scan_run_id) "
                    "VALUES (%s, %s, 'OPEN', 'x', %s)", (aid, vid, run))
        if gone:
            cur.execute("INSERT INTO scan_runs (tool, target_asset_id, target_hostname, scanned_at) VALUES (%s, %s, 'h', now() - interval '1 day')",
                        (tool, aid))
    return aid, vid


def pick(k, c=None, adb=None):
    ver = sql1(adb, "SELECT version FROM vuln_cases WHERE asset_id = %s AND vuln_id = %s", k)[0]
    return f"{k[0]}:{k[1]}:{ver}"


def bulk(c, action, picks, status=200, **fields):
    html = page(c, "/vulns")
    data = {"csrf": form_token(html), "action": action, "pick": picks, **fields}
    r = c.post("/vulns/bulk", data=data, headers=HTML, follow_redirects=False)
    assert r.status_code == status, (r.status_code, r.text[:1500])
    return r.text


def state(adb, k):
    return sql1(adb, "SELECT state FROM vuln_cases WHERE asset_id = %s AND vuln_id = %s", k)[0]


def done_count(html):
    m = re.search(r"✓ (\d+)건 처리했습니다", html)
    return int(m.group(1)) if m else None


def hist(adb, k):
    return sql1(adb, "SELECT count(*) FROM vuln_case_history WHERE asset_id = %s AND vuln_id = %s", k)[0]


# ---------------------------------------------------------------------------
# 프로그램 이름·거르기
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def programs(env, adb):
    """worker 이미지(개발팀)에 같은 stdlib 취약점이 두 프로그램에 — 화면에서 둘 다 보여야 한다."""
    c = _connect(API_SCRATCH_DB)
    cur = c.cursor()
    py = f("CVE-2095-0003", "wheel", fixed=None)
    py.update(pkg_type="python-pkg", target="Python")
    out = imp(cur, img([g("CVE-2095-0001", inst="v1.24.6", target=GOSU), g("CVE-2095-0001", inst="v1.27.4", target=CRON),
                        f("CVE-2095-0002", "openssl"), py], WORKER, at=ts(minutes=0.5)))
    assert out["new_cases"] == 2, out
    c.commit()
    k1, k2 = key(cur, "CVE-2095-0001", WORKER), key(cur, "CVE-2095-0002", WORKER)
    c.close()
    return k1, k2


def test_program_names_in_list_detail_and_unfixed(env, adb, people, programs):
    _, cs = people
    k1, k2 = programs
    html = page(cs["an1"], f"/vulns?image={k1[0]}")
    assert "gosu, supercronic" in html and "마지막 점검" in html
    html = page(cs["an1"], f"/vulns?image={k1[0]}&program=supercronic")
    assert f"/vulns/{k1[0]}/{k1[1]}" in html and f"/vulns/{k2[0]}/{k2[1]}" not in html
    r = cs["an1"].get("/api/v1/vulnerability-cases", params={"program": "gosu", "page_size": 100})
    items = r.json()["items"]
    assert [(i["asset_id"], i["vuln_id"]) for i in items] == [k1] and items[0]["programs"] == "gosu, supercronic"
    html = page(cs["an1"], f"/vulns/{k1[0]}/{k1[1]}")
    assert GOSU in html and CRON in html and "OS 패키지" not in html
    d = detail(cs["an1"], k1)
    assert {(p["program"], p["installed_version"]) for p in d["packages"]} == {("gosu", "v1.24.6"), ("supercronic", "v1.27.4")}
    assert "wheel (Python)" in page(cs["an1"], "/unfixed")
    assert "OS 패키지" in page(cs["an1"], f"/vulns/{k2[0]}/{k2[1]}")


def test_last_scan_filter(env, adb, people):
    _, cs = people
    seen, gone = scan_vuln(adb), scan_vuln(adb, gone=True)
    r = cs["an1"].get("/api/v1/vulnerability-cases", params={"last_scan": "gone", "page_size": 100, "severity": "HIGH"})
    got = {(i["asset_id"], i["vuln_id"]): i["last_scan"] for i in r.json()["items"]}
    assert got.get(gone) == "gone" and seen not in got
    r = cs["an1"].get("/api/v1/vulnerability-cases", params={"last_scan": "seen", "page_size": 100, "severity": "HIGH"})
    assert seen in {(i["asset_id"], i["vuln_id"]) for i in r.json()["items"]}


# ---------------------------------------------------------------------------
# 묶음 처리
# ---------------------------------------------------------------------------
def test_bulk_assign_start_respond_and_double_submit(env, adb, people):
    us, cs = people
    ks = [scan_vuln(adb) for _ in range(3)]
    html = bulk(cs["an1"], "ASSIGN", [pick(k, adb=adb) for k in ks], assignee_user_id=str(us["dept"].uid), note="묶음 배정")
    assert done_count(html) == 3 and "하지 못한" not in html
    assert all(state(adb, k) == "ASSIGNED" and hist(adb, k) == 1 for k in ks)
    html = bulk(cs["dept"], "START", [pick(k, adb=adb) for k in ks])
    assert done_count(html) == 3 and all(state(adb, k) == "IN_PROGRESS" for k in ks)
    batch = str(uuid.uuid4())
    picks = [pick(k, adb=adb) for k in ks]
    html = bulk(cs["dept"], "RESPOND", picks, action_taken="이미지 다시 빌드(같은 내용)", batch_id=batch)
    assert done_count(html) == 3
    # 같은 화면에서 두 번 보냄(같은 묶음 번호·같은 버전) — 다시 등록하지 않는다
    html = bulk(cs["dept"], "RESPOND", picks, action_taken="이미지 다시 빌드(같은 내용)", batch_id=batch)
    assert done_count(html) == 3 and "이미 등록돼 있어 다시 넣지 않음" in html
    for k in ks:
        assert sql1(adb, "SELECT count(*) FROM vuln_case_responses WHERE asset_id = %s AND vuln_id = %s", k)[0] == 1
        d = detail(cs["an1"], k)
        assert [h["action"] for h in d["history"]][-3:] == ["ASSIGN", "START", "RESPOND"]
    html = bulk(cs["dept"], "REQUEST_REVIEW", [pick(k, adb=adb) for k in ks], note="끝")
    assert done_count(html) == 3 and all(state(adb, k) == "PENDING_REVIEW" for k in ks)


def test_bulk_partial_failure_version_conflict_and_scope(env, adb, people):
    us, cs = people
    a, b = scan_vuln(adb), scan_vuln(adb)
    other = scan_vuln(adb, dept=OTHER_DEPT)
    for k in (a, b, other):
        assert act(cs["an1"], k, "assign", {"assignee_user_id": us["an2"].uid}).status_code == 200
    stale = pick(b, adb=adb)
    for who in ("an1", "an2"):                                     # 목록을 본 뒤 다른 사람이 먼저 바꿈(상태는 그대로, 버전만 다름)
        assert act(cs["an1"], b, "assign", {"assignee_user_id": us[who].uid}).status_code == 200
    html = bulk(cs["an2"], "START", [pick(a, adb=adb), stale, pick(other, adb=adb)])
    assert done_count(html) == 2 and "목록을 본 뒤 상태가 바뀌었습니다" in html
    assert state(adb, a) == state(adb, other) == "IN_PROGRESS" and state(adb, b) == "ASSIGNED"
    # 부서 담당자: 다른 부서 건을 섞어 보내도 그 건만 실패(없거나 볼 수 없음), 이름도 드러나지 않는다
    mine, theirs = scan_vuln(adb), scan_vuln(adb, dept=OTHER_DEPT)
    for k in (mine, theirs):
        assert act(cs["an1"], k, "assign", {"assignee_user_id": (us["dept"] if k == mine else us["other"]).uid}).status_code == 200
    html = bulk(cs["dept"], "START", [pick(mine, adb=adb), pick(theirs, adb=adb)])
    assert done_count(html) == 1 and "없거나 볼 수 없는 건입니다" in html and f"취약점 #{theirs[1]}" in html
    assert state(adb, theirs) == "ASSIGNED"


def test_bulk_role_csrf_and_limit(env, adb, people):
    us, cs = people
    k = scan_vuln(adb)
    v0 = sql1(adb, "SELECT version FROM vuln_cases WHERE asset_id = %s AND vuln_id = %s", k)[0]
    # 매니저는 조회만, 부서 담당자는 배정 못 함
    assert "고르기" not in page(cs["mgr"], "/vulns") or 'name="pick"' not in page(cs["mgr"], "/vulns")
    tok = form_token(page(cs["mgr"], "/vulns"))
    r = cs["mgr"].post("/vulns/bulk", data={"csrf": tok, "action": "START", "pick": [pick(k, adb=adb)]}, headers=HTML)
    assert r.status_code == 403
    html = bulk(cs["dept"], "ASSIGN", [pick(k, adb=adb)], status=403, assignee_user_id=str(us["dept"].uid))
    assert "이 역할은 이 묶음 처리를 할 수 없습니다" in html
    # CSRF 없이·틀린 값
    for bad in ({}, {"csrf": "x" * 43}):
        r = cs["an1"].post("/vulns/bulk", data={"action": "ASSIGN", "pick": [pick(k, adb=adb)], "assignee_user_id": str(us["an2"].uid), **bad},
                           headers=HTML)
        assert r.status_code == 403
    # 51건 — 하나도 처리하지 않는다
    many = [pick(k, adb=adb)] + [f"{k[0]}:{900000 + i}:1" for i in range(50)]
    html = bulk(cs["an1"], "ASSIGN", many, status=400, assignee_user_id=str(us["an2"].uid))
    assert "50건까지" in html
    assert sql1(adb, "SELECT version FROM vuln_cases WHERE asset_id = %s AND vuln_id = %s", k)[0] == v0
    # 조치 등록은 한 일이 있어야
    assert "한 일을 적으세요" in bulk(cs["an1"], "RESPOND", [pick(k, adb=adb)], status=400, batch_id=str(uuid.uuid4()))


def _to_review(cs, us, k, who="an1", propose=None):
    c = cs[who]
    assert act(cs["admin"], k, "assign", {"assignee_user_id": us[who].uid}).status_code == 200
    if propose:
        assert act(c, k, "propose-close", {"reason": propose, "note": "오탐으로 보임"}).status_code == 200
        return
    assert act(c, k, "start").status_code == 200
    assert act(c, k, "responses", {"action_taken": "패키지 올림", "request_id": str(uuid.uuid4())}).status_code == 200
    assert act(c, k, "request-review", {}).status_code == 200


def test_bulk_close_rules(env, adb, people):
    us, cs = people
    gone1, gone2 = scan_vuln(adb, gone=True), scan_vuln(adb, gone=True)
    seen = scan_vuln(adb)
    fp = scan_vuln(adb, gone=True)
    for k in (gone1, gone2, seen):
        _to_review(cs, us, k)
    _to_review(cs, us, fp, propose="FALSE_POSITIVE")
    picks = [pick(k, adb=adb) for k in (gone1, gone2, seen, fp)]
    # 확인 화면이 먼저 — 아직 아무것도 닫지 않는다
    conf = bulk(cs["an1"], "CLOSE", picks)
    assert "묶음 종료 확인" in conf and "2건 종료 — 확정" in conf
    assert "마지막 점검에 아직 나옵니다" in conf and "오탐·위험 수용 제안은 건마다 하나씩" in conf
    assert all(state(adb, k) == "PENDING_REVIEW" for k in (gone1, gone2, seen, fp))
    # 조치한 사람(an1)이 묶음으로 닫으려 하면 건마다 거부
    conf_picks = re.findall(r'name="pick" value="([^"]+)"', conf)
    tok = form_token(conf)
    r = cs["an1"].post("/vulns/bulk", data={"csrf": tok, "action": "CLOSE", "confirmed": "1", "pick": conf_picks}, headers=HTML)
    assert r.status_code == 200 and done_count(r.text) == 0 and r.text.count("다른 관리자·분석가가 종료합니다") == 2
    # 다른 사람(an2): 확정하면 2건만 닫히고, 아직 나오는 건·오탐 제안은 남는다
    conf = bulk(cs["an2"], "CLOSE", picks)
    r = cs["an2"].post("/vulns/bulk", data={"csrf": form_token(conf), "action": "CLOSE", "confirmed": "1",
                                            "pick": re.findall(r'name="pick" value="([^"]+)"', conf)}, headers=HTML)
    assert done_count(r.text) == 2
    assert state(adb, gone1) == state(adb, gone2) == "CLOSED"
    assert state(adb, seen) == state(adb, fp) == "PENDING_REVIEW"
    # 확정 단계에서 바로 보낸(확인 화면을 건너뛴) 요청도 같은 규칙으로 뺀다
    r = cs["admin"].post("/vulns/bulk", data={"csrf": form_token(page(cs["admin"], "/vulns")), "action": "CLOSE", "confirmed": "1",
                                              "pick": [pick(seen, adb=adb), pick(fp, adb=adb)]}, headers=HTML)
    assert done_count(r.text) == 0 and "뺀 건 2개" in r.text
    assert state(adb, seen) == state(adb, fp) == "PENDING_REVIEW"


def test_single_close_warns_when_still_in_scan(env, adb, people):
    us, cs = people
    seen, gone = scan_vuln(adb), scan_vuln(adb, gone=True)
    for k in (seen, gone):
        _to_review(cs, us, k)
    for k, warn in ((seen, True), (gone, False)):
        path = f"/vulns/{k[0]}/{k[1]}"
        html = page(cs["an2"], path)
        ver = sql1(adb, "SELECT version FROM vuln_cases WHERE asset_id = %s AND vuln_id = %s", k)[0]
        r = cs["an2"].post(path + "/act", data={"csrf": form_token(html), "action": "CLOSE", "version": ver, "note": "확인"},
                           headers=HTML, follow_redirects=False)
        assert r.status_code == 200 and "확정" in r.text
        assert ("마지막 점검에 아직 나옵니다" in r.text) is warn
    # 경고만 — 막지는 않는다
    path = f"/vulns/{seen[0]}/{seen[1]}"
    ver = sql1(adb, "SELECT version FROM vuln_cases WHERE asset_id = %s AND vuln_id = %s", seen)[0]
    r = cs["an2"].post(path + "/act", data={"csrf": form_token(page(cs["an2"], path)), "action": "CLOSE", "version": ver,
                                            "note": "확인", "confirmed": "1"}, headers=HTML, follow_redirects=False)
    assert r.status_code == 303 and state(adb, seen) == "CLOSED"


def test_bulk_fifty_timing_and_others_wait(env, adb, people):
    """50건 묶음 배정 시간과, 그동안 다른 사람의 한 건 처리가 기다린 시간(기록용, 넉넉한 상한)."""
    us, cs = people
    ks = [scan_vuln(adb, "LOW") for _ in range(50)]
    other = scan_vuln(adb, "LOW")
    picks = [pick(k, adb=adb) for k in ks]
    html = page(cs["an1"], "/vulns")
    data = {"csrf": form_token(html), "action": "ASSIGN", "pick": picks, "assignee_user_id": str(us["an2"].uid)}
    out = {}

    def run():
        t0 = time.monotonic()
        r = cs["an1"].post("/vulns/bulk", data=data, headers=HTML)
        out["bulk"], out["text"] = time.monotonic() - t0, r.text

    th = threading.Thread(target=run)
    th.start()
    time.sleep(0.05)
    waits = []
    while th.is_alive() and len(waits) < 20:
        t0 = time.monotonic()
        assert act(cs["admin"], other, "assign",
                   {"assignee_user_id": (us["an1"] if len(waits) % 2 == 0 else us["an2"]).uid}).status_code == 200
        waits.append(time.monotonic() - t0)
    th.join()
    assert done_count(out["text"]) == 50
    print(f"\n[묶음 처리] 50건 배정 {out['bulk']:.2f}초, 그동안 다른 한 건 처리 {len(waits)}번 최대 {max(waits or [0]):.2f}초")
    assert out["bulk"] < 30 and max(waits or [0]) < 5


# ---------------------------------------------------------------------------
# 이 화면 모두 고르기 · 모두 풀기 (링크, 자바스크립트 없음)
# ---------------------------------------------------------------------------
def test_select_all_link_checks_only_this_page_and_processes_nothing(env, adb, people):
    us, cs = people
    with adb.cursor() as cur:
        cur.execute("INSERT INTO assets (asset_name, asset_type, department, source_code) VALUES (%s, 'SERVER', %s, 'example_seed') "
                    "RETURNING asset_id", ("고르기 시험 " + secrets.token_hex(3), DEPT))
        aid = cur.fetchone()[0]
        cur.execute("INSERT INTO scan_runs (tool, target_asset_id, target_hostname, scanned_at) VALUES ('pytest-pick', %s, 'h', now()) "
                    "RETURNING scan_run_id", (aid,))
        run = cur.fetchone()[0]
        ks = []
        for i in range(53):
            cur.execute("INSERT INTO vulnerabilities (description, cvss_score, severity, source) VALUES (%s, 5.0, 'LOW', 'MANUAL') "
                        "RETURNING vuln_id", (f"고르기 시험 {i}",))
            vid = cur.fetchone()[0]
            cur.execute("INSERT INTO asset_vulnerabilities (asset_id, vuln_id, status, observed_detail, scan_run_id) "
                        "VALUES (%s, %s, 'OPEN', 'x', %s)", (aid, vid, run))
            ks.append((aid, vid))
        # 하나는 종료된 건
        vset_state(cur, ks[0], "CLOSED", closer=us["admin"].uid)
    before = sql1(adb, "SELECT md5(string_agg(asset_id||':'||vuln_id||':'||state||':'||version, ',' ORDER BY vuln_id)), "
                       "(SELECT count(*) FROM vuln_case_history WHERE asset_id = %s) FROM vuln_cases WHERE asset_id = %s", (aid, aid))
    an1 = cs["an1"]
    base = f"/vulns?state=&asset_id={aid}"
    html = page(an1, base)
    assert "이 화면 모두 고르기" in html and " checked " not in html and "모두 53건" in html
    link = re.search(r'<a href="([^"]+)">이 화면 모두 고르기</a>', html).group(1).replace("&amp;", "&")
    assert "state=&" in link and f"asset_id={aid}" in link and "page=1" in link and "select=all" in link
    html = page(an1, link)
    boxes = r'name="pick" value="[^"]+" id="pick-[^"]+"( checked)?'
    shown = re.findall(boxes, html)
    # 이 쪽에 보이는 50건만(다음 쪽 3건은 아님) — 고른 건수도 그대로 보인다
    assert len(shown) == 50 and all(shown) and "이 화면에서 <strong>50건</strong> 골랐습니다" in html
    # 다음 쪽: 거른 조건 유지, 체크는 없음
    nxt = re.search(r'<a href="([^"]+)" rel="next">', html).group(1).replace("&amp;", "&")
    assert "state=&" in nxt and "select" not in nxt
    assert " checked " not in page(an1, nxt)
    # 다음 쪽에서 모두 고르기: 종료된 건(맨 뒤에 정렬됨)은 고르지 않는다
    html2 = page(an1, nxt + "&select=all")
    closed_box = re.search(rf'id="pick-{aid}-{ks[0][1]}"( checked)?', html2)
    assert len(re.findall(boxes, html2)) == 3 and closed_box and closed_box.group(1) is None
    assert sum(1 for c in re.findall(boxes, html2) if c) == 2 and "이 화면에서 <strong>2건</strong> 골랐습니다" in html2
    # 모두 풀기: 같은 조건·같은 쪽, 체크 없음
    clear = re.search(r'<a href="([^"]+)">모두 풀기</a>', html).group(1).replace("&amp;", "&")
    assert "select" not in clear and "page=1" in clear and f"asset_id={aid}" in clear
    assert " checked " not in page(an1, clear)
    # 링크를 여는 것만으로는 아무것도 처리되지 않는다
    after = sql1(adb, "SELECT md5(string_agg(asset_id||':'||vuln_id||':'||state||':'||version, ',' ORDER BY vuln_id)), "
                      "(SELECT count(*) FROM vuln_case_history WHERE asset_id = %s) FROM vuln_cases WHERE asset_id = %s", (aid, aid))
    assert after == before
    # 매니저(묶음 처리 없음)에게는 고르기 링크도 없다
    assert "이 화면 모두 고르기" not in page(cs["mgr"], base + "&select=all")
