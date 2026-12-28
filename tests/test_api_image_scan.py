"""
3-2 화면·JSON — 취약점 데이터 종류 거르기(기본 실제만), 수정본 없는 취약점 목록, 이미지 자산의 점검 정보, 부서 범위.
"""
import re

import pytest

from conftest import API_SCRATCH_DB, _connect
from test_api import DEPT, OTHER_DEPT, adb, client, csrf, env, login_full, mkuser, post, sql1  # noqa: F401
from test_api_vulns import act, detail, new_vuln, people  # noqa: F401
from test_api_web_fixes import list_total, tiles
from test_api_web_pages import page
from test_image_scan_db import API, PG, WORKER, f, img, imp, key, ts

LIST = "/api/v1/vulnerability-cases"
XSS = "<script>window.__xss=1</script>"


def keys(r):
    assert r.status_code == 200, r.text
    return {(i["asset_id"], i["vuln_id"]) for i in r.json()["items"]}


@pytest.fixture(scope="module")
def scanned(env, adb):
    """이미지 3종 점검 결과를 넣어 둔다: api 는 수정본 있음 1·없음 2(패키지 2개짜리 포함), postgres(인프라팀)는 없음 1."""
    c = _connect(API_SCRATCH_DB)
    cur = c.cursor()
    out = imp(cur, img([f("CVE-2096-0001", "openssl"), f("CVE-2096-0002", "zlib", fixed=None, sev="CRITICAL", title=XSS),
                        f("CVE-2096-0002", "zlib-dev", fixed=None, sev="CRITICAL", title=XSS), f("CVE-2096-0003", "perl", fixed=None)]),
              img([f("CVE-2096-0004", "bash", fixed=None)], PG), img([], WORKER, os_eosl=True))
    assert out["new_cases"] == 1, out
    c.commit()
    ids = dict(zip((API, PG, WORKER), [None] * 3))
    for name in ids:
        cur.execute("SELECT asset_id FROM image_scan_targets WHERE image_name = %s", (name,))
        ids[name] = cur.fetchone()[0]
    k = key(cur, "CVE-2096-0001")
    c.commit()
    c.close()
    return ids, k


@pytest.fixture(scope="module")
def viewers(env, adb):
    app, _ = env
    return {d: login_full(app, adb, mkuser(adb, app, "DEPT_USER", d, mfa=False)) for d in ("개발팀", "인프라팀", "재무팀")
            if sql1(adb, "SELECT count(*) FROM departments WHERE dept_name = %s", (d,))[0]}


def test_list_shows_only_real_by_default(env, adb, people):
    _, cs = people
    real, ex = new_vuln(adb, "HIGH"), new_vuln(adb, "HIGH", example=True)
    q = {"page_size": 100, "severity": "HIGH", "state": "NEW"}
    r = cs["an1"].get(LIST, params=q)
    assert real in keys(r) and ex not in keys(r) and r.json()["kind"] == "real"
    n = r.json()["by_kind"]
    assert n["real"] == r.json()["total"] and n["example"] >= 1 and n["synthetic"] == 0
    r = cs["an1"].get(LIST, params=q | {"kind": "example"})
    assert ex in keys(r) and real not in keys(r) and r.json()["total"] == n["example"]
    r = cs["an1"].get(LIST, params=q | {"kind": "all"})
    assert {real, ex} <= keys(r) and r.json()["total"] == n["real"] + n["example"]
    assert cs["an1"].get(LIST, params={"kind": "synthetic"}).json()["total"] == 0
    assert cs["an1"].get(LIST, params={"kind": "x"}).status_code == 422
    html = page(cs["an1"], "/vulns?state=NEW&severity=HIGH")
    assert f"/vulns/{real[0]}/{real[1]}" in html and f"/vulns/{ex[0]}/{ex[1]}" not in html and "숨긴 취약점" in html
    html = page(cs["an1"], "/vulns?state=NEW&severity=HIGH&kind=example")
    assert f"/vulns/{ex[0]}/{ex[1]}" in html and "예시</span>" in html
    assert "예시</span>" in page(cs["an1"], f"/vulns/{ex[0]}/{ex[1]}")                   # 상세는 종류와 관계없이 열린다


def test_example_assigned_to_me_stays_on_todo(env, adb, people):
    _, cs = people
    k, other = new_vuln(adb, "LOW", example=True), new_vuln(adb, "LOW", example=True)
    before = {x[0]: x for x in tiles(page(cs["an2"], "/todo"))}
    assert act(cs["an2"], k, "claim").status_code == 200
    t = page(cs["an2"], "/todo")
    after = {x[0]: x for x in tiles(t)}
    assert after["내 담당"][3] == before["내 담당"][3] + 1 and f"/vulns/{k[0]}/{k[1]}" in t
    assert list_total(page(cs["an2"], after["내 담당"][4])) == after["내 담당"][3]
    assert f"/vulns/{other[0]}/{other[1]}" not in t                                     # 담당자 없음 칸은 실제만
    assert after["담당자 없음"][3] == before["담당자 없음"][3]


def test_stats_example_counted_only_when_asked(env, adb, people):
    _, cs = people
    get = lambda k: sum(cs["admin"].get("/api/v1/stats/cases", params={"kind": k}).json()["vulnerabilities"]["by_state"].values())  # noqa: E731
    a = {k: get(k) for k in ("real", "example", "all")}
    new_vuln(adb, example=True)
    assert {k: get(k) for k in a} == {"real": a["real"], "example": a["example"] + 1, "all": a["all"] + 1}


def test_unfixed_page_and_json(env, adb, people, scanned):
    _, cs = people
    ids, k = scanned
    r = cs["an1"].get("/api/v1/image-findings/unfixed").json()
    assert [(i["vuln_ref"], i["severity"], len(i["packages"])) for i in r["items"]][0] == ("CVE-2096-0002", "CRITICAL", 2)
    assert r["total"] == 3 and {i["vuln_ref"] for i in r["items"]} == {"CVE-2096-0002", "CVE-2096-0003", "CVE-2096-0004"}
    assert cs["an1"].get("/api/v1/image-findings/unfixed", params={"asset_id": ids[API], "severity": "HIGH"}).json()["total"] == 1
    html = page(cs["an1"], "/unfixed")
    assert "지금 할 수 있는 조치가 없으므로 할 일이 아닙니다" in html and "지원 끝남" in html
    assert "<script>" not in html and "&lt;script&gt;" in html
    main = html[html.index("<main"):]
    assert "method=\"post\"" not in main and "CVE-2096-0001" not in main               # 처리 버튼 없음, 처리 건은 여기 없음
    assert "CVE-2096-0003" not in page(cs["an1"], "/unfixed?severity=CRITICAL")
    page(cs["an1"], "/unfixed?asset_id=x", 422)
    # 수정본 없는 것은 할 일·취약점 목록 어디에도 없다
    for path in ("/todo?kind=all", "/vulns?state=&kind=all&severity=CRITICAL", "/vulns?state=&kind=all&severity=HIGH"):
        assert "CVE-2096-0002" not in page(cs["an1"], path)
    d = detail(cs["an1"], k)
    assert d["source"] == "TRIVY" and d["source_kind"] == "COLLECTED"
    assert [(p["pkg_name"], p["installed_version"], p["fixed_version"], p["in_last_scan"]) for p in d["packages"]] == [("openssl", "1.0", "1.1", True)]
    html = page(cs["an1"], f"/vulns/{k[0]}/{k[1]}")
    assert "영향받는 패키지" in html and "<td>1.1</td>" in html
    assert k in keys(cs["an1"].get(LIST, params={"source": "TRIVY"}))


def test_image_asset_shows_last_scan(env, adb, people, scanned):
    _, cs = people
    ids, _k = scanned
    a = cs["an1"].get(f"/api/v1/assets/{ids[API]}").json()
    s = a["image_scan"]
    assert a["asset_type"] == "CONTAINER_IMAGE" and s["image_digest"] == "sha256:" + "a" * 64 and s["scanned_at"] and s["vuln_db_updated_at"]
    assert (s["fixable"], s["unfixed"], s["unfixed_critical"], s["unfixed_not_in_last_scan"]) == (1, 2, 1, 0)
    other = sql1(adb, "SELECT asset_id FROM assets WHERE asset_type <> 'CONTAINER_IMAGE' ORDER BY 1 LIMIT 1")[0]
    assert "image_scan" not in cs["an1"].get(f"/api/v1/assets/{other}").json()
    got = cs["an1"].get("/api/v1/assets", params={"asset_type": "CONTAINER_IMAGE"}).json()
    assert {i["asset_id"] for i in got["items"]} == set(ids.values())
    html = page(cs["an1"], "/unfixed")
    assert "aaaaaaaaaaaa" in html and html.count("/unfixed?asset_id=") >= 3


def test_other_department_sees_nothing(env, adb, viewers, scanned):
    ids, k = scanned
    dev, infra = viewers["개발팀"], viewers["인프라팀"]
    assert {i["asset_id"] for i in dev.get("/api/v1/image-scans").json()["items"]} == {ids[API], ids[WORKER]}
    assert {i["asset_id"] for i in infra.get("/api/v1/image-scans").json()["items"]} == {ids[PG]}
    assert infra.get("/api/v1/image-findings/unfixed").json()["total"] == 1
    assert infra.get("/api/v1/image-findings/unfixed", params={"asset_id": ids[API]}).json()["total"] == 0
    assert infra.get(f"/api/v1/assets/{ids[API]}").status_code == 404
    assert infra.get(f"/api/v1/assets/{k[0]}/vulnerabilities/{k[1]}").status_code == 404
    html = page(infra, "/unfixed")
    assert API not in html and "CVE-2096-0002" not in html and "CVE-2096-0004" in html
    if "재무팀" in viewers:
        assert "볼 수 있는 이미지 점검 기록이 없습니다" in page(viewers["재무팀"], "/unfixed")


def test_finding_gone_from_last_scan_leaves_unfixed_list(env, adb, people, scanned):
    _, cs = people
    ids, _k = scanned
    c = _connect(API_SCRATCH_DB)
    cur = c.cursor()
    out = imp(cur, img([f("CVE-2096-0001", "openssl"), f("CVE-2096-0003", "perl", fixed=None)], at=ts()))
    assert out["images"][0]["result"] == "imported", out
    c.commit()
    c.close()
    s = cs["an1"].get(f"/api/v1/assets/{ids[API]}").json()["image_scan"]
    assert (s["unfixed"], s["unfixed_not_in_last_scan"]) == (1, 1)
    assert cs["an1"].get("/api/v1/image-findings/unfixed", params={"asset_id": ids[API]}).json()["total"] == 1
