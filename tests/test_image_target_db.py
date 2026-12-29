"""
3-2C V064 이미지 점검 — 프로그램 위치(Trivy Target) 구분. 스크래치 DB 에서만, 테스트마다 rollback.

옛 줄(V063 으로 들어온 언어 패키지 줄)은 V064 가 target_pending 으로 표시한다. 시험에서는 경로 없이 넣은 뒤 같은 표시를 붙여 흉내 낸다.
"""
import copy
import datetime as dt

from test_image_scan_db import API, PG, f, img, imp, key, one, ts
from test_vuln_cases_db import vcase, vhistory, vset_state

GOSU, CRON = "usr/local/bin/gosu", "usr/local/bin/supercronic"


def g(id="CVE-2099-0101", inst="v1.24.6", fixed="1.26.12, 1.27.5", target=None, sev="HIGH"):
    r = f(id, "stdlib", inst=inst, fixed=fixed, sev=sev)
    r["pkg_type"], r["severity_source"] = "gobinary", "ghsa"
    if target:
        r["target"] = target
    return r


def legacy(cur):
    """V064 의 옛 줄 표시와 같게(그 이미지 OS 와 종류가 다른 줄)."""
    cur.execute("UPDATE image_findings SET target_pending = true WHERE pkg_type <> 'debian'")


def rows(cur, ref="CVE-2099-0101", image=PG):
    cur.execute("SELECT f.pkg_target, f.target_pending, f.installed_version, f.first_seen_at, f.first_scan_run_id, f.vuln_id, "
                "f.last_scan_run_id FROM image_findings f JOIN image_scan_targets t USING (asset_id) "
                "WHERE t.image_name = %s AND f.vuln_ref = %s ORDER BY f.pkg_target", (image, ref))
    return cur.fetchall()


def with_targets(image, targets):
    """같은 점검 결과에 경로만 더한 것(가져오기 스크립트처럼 경로를 뺀 순서는 그대로)."""
    out = copy.deepcopy(image)
    for r, t in zip(out["findings"], targets):
        if t:
            r["target"] = t
    return out


def scan_count(cur):
    return one(cur, "SELECT count(*) FROM scan_runs")


# ---------------------------------------------------------------------------
# 새 결과: 같은 번호가 두 프로그램에 있으면 두 줄, 관측값은 예전 글자 그대로
# ---------------------------------------------------------------------------
def test_new_scan_keeps_programs_apart(su):
    cur = su.cursor()
    out = imp(cur, img([f(), g(inst="v1.24.6", target=GOSU), g(inst="v1.27.4", target=CRON)], PG))
    assert out["new_cases"] == 2
    r = rows(cur)
    assert [(x[0], x[1], x[2]) for x in r] == [(GOSU, False, "v1.24.6"), (CRON, False, "v1.27.4")]
    assert one(cur, "SELECT cnt_findings FROM image_scans WHERE image_name = %s", (PG,)) == 3
    c = vcase(cur, key(cur, "CVE-2099-0101", PG))
    # V063 때와 같은 글자 — 패키지(종류·이름)마다 설치 버전을 모아 한 줄
    assert one(cur, "SELECT observed_detail FROM asset_vulnerabilities WHERE asset_id = %s AND vuln_id = %s",
               (c["asset_id"], c["vuln_id"])) == "gobinary stdlib v1.24.6, v1.27.4"


def test_os_package_has_no_target_and_target_is_ignored(su):
    """OS 패키지는 경로를 키에 넣지 않는다(DB 는 들어와도 보관만 — 가져오기 스크립트는 OS 줄에 경로를 보내지 않는다)."""
    cur = su.cursor()
    imp(cur, img([f()], PG))
    assert one(cur, "SELECT pkg_target FROM image_findings WHERE vuln_ref = 'CVE-2099-0001'") == ""


def test_target_too_long_rejected(su):
    cur = su.cursor()
    out = imp(cur, img([g(target="x/" * 120)], PG))
    assert out[0] == "22023" and "경로" in out[1]


# ---------------------------------------------------------------------------
# 옛 결과에 경로 채우기(같은 점검을 경로와 함께 다시 넣음) — 새 회차 없음, 처리 건 그대로
# ---------------------------------------------------------------------------
def test_refill_same_scan_with_targets(su):
    cur = su.cursor()
    old = img([f(), g(inst="v1.24.6"), g(inst="v1.27.4")], PG)
    imp(cur, old)
    legacy(cur)
    k = key(cur, "CVE-2099-0101", PG)
    before = rows(cur)
    assert len(before) == 1 and before[0][1] is True and before[0][2] == "v1.24.6, v1.27.4"
    c0, h0, n0 = vcase(cur, k), vhistory(cur, k), scan_count(cur)
    obs0 = one(cur, "SELECT observed_detail FROM asset_vulnerabilities WHERE asset_id = %s AND vuln_id = %s", k)

    out = imp(cur, with_targets(old, [None, GOSU, CRON]))
    assert [i["result"] for i in out["images"]] == ["targets_filled"] and out["images"][0]["filled"] == 1
    assert out["new_cases"] == 0 and scan_count(cur) == n0
    after = rows(cur)
    assert [(x[0], x[1], x[2]) for x in after] == [(GOSU, False, "v1.24.6"), (CRON, False, "v1.27.4")]
    # 처음 발견·처음 점검·처리 건 연결은 옛 줄 그대로
    assert {x[3:] for x in after} == {before[0][3:]}
    assert vcase(cur, k) == c0 and vhistory(cur, k) == h0
    assert one(cur, "SELECT observed_detail FROM asset_vulnerabilities WHERE asset_id = %s AND vuln_id = %s", k) == obs0
    assert one(cur, "SELECT count(*) FROM image_findings WHERE target_pending") == 0
    # 한 번 더 넣으면 바뀐 것 없음
    assert [i["result"] for i in imp(cur, with_targets(old, [None, GOSU, CRON]))["images"]] == ["unchanged"]


def test_refill_rejected_when_more_than_targets_differ(su):
    cur = su.cursor()
    old = img([f(), g(inst="v1.24.6")], PG)
    imp(cur, old)
    legacy(cur)
    changed = with_targets(old, [None, GOSU])
    changed["findings"][1]["installed"] = "v1.24.7"
    out = imp(cur, changed)
    assert out[0] == "22023" and "내용이 다름" in out[1]
    assert rows(cur)[0][1] is True                      # 아무것도 바뀌지 않음


def test_refill_without_pending_rows_is_rejected(su):
    """V064 뒤에 넣은 결과는 경로만 다른 결과를 다시 넣어도 경로 채우기로 받지 않는다."""
    cur = su.cursor()
    old = img([f(), g()], PG)
    imp(cur, old)
    out = imp(cur, with_targets(old, [None, GOSU]))
    assert out[0] == "22023" and "내용이 다름" in out[1]


# ---------------------------------------------------------------------------
# 옛 줄이 있는 채로 새 점검: 옮겨 적고 "안 나옴"으로 남기지 않는다
# ---------------------------------------------------------------------------
def test_next_scan_adopts_legacy_rows(su):
    cur = su.cursor()
    imp(cur, img([f(), g(inst="v1.24.6, v1.27.4"), g("CVE-2099-0102", inst="v1.24.6")], PG, at=ts(1)))
    legacy(cur)
    first = rows(cur)[0]
    k = key(cur, "CVE-2099-0101", PG)
    c0, h0 = vcase(cur, k), vhistory(cur, k)
    obs0 = one(cur, "SELECT observed_detail FROM asset_vulnerabilities WHERE asset_id = %s AND vuln_id = %s", k)

    out = imp(cur, img([f(), g(inst="v1.24.6", target=GOSU), g(inst="v1.27.4", target=CRON)], PG))
    run = out["images"][0]["scan_run_id"]
    after = rows(cur)
    assert [(x[0], x[1]) for x in after] == [(GOSU, False), (CRON, False)]
    assert all(x[3] == first[3] and x[4] == first[4] and x[5] == first[5] and x[6] == run for x in after)
    # 관측 글자가 같으므로 처리 건은 그대로(마지막 점검 회차만 새로)
    c1 = vcase(cur, k)
    assert (c1["state"], c1["due_date"], c1["version"]) == (c0["state"], c0["due_date"], c0["version"])
    assert vhistory(cur, k) == h0
    assert one(cur, "SELECT observed_detail FROM asset_vulnerabilities WHERE asset_id = %s AND vuln_id = %s", k) == obs0
    assert one(cur, "SELECT fn_vcase_missing_since(%s, %s)", (k[0], run)) is None
    # 이번에 안 나온 옛 줄(CVE-2099-0102)은 그대로 남고, 정말 안 나온 것이다
    r2 = rows(cur, "CVE-2099-0102")
    assert len(r2) == 1 and r2[0][1] is True and r2[0][6] != run


def test_changed_observed_keeps_state_and_deadline(su):
    """설치 버전이 바뀌어 관측 글자가 달라져도 처리 중인 건의 상태·기한은 그대로."""
    cur = su.cursor()
    imp(cur, img([g(inst="v1.24.6", target=GOSU)], PG, at=ts(1)))
    k = key(cur, "CVE-2099-0101", PG)
    vset_state(cur, k, "IN_PROGRESS", assignee=one(cur, "SELECT min(user_id) FROM app_users WHERE role = 'ADMIN'"))
    c0 = vcase(cur, k)
    imp(cur, img([g(inst="v1.24.9", target=GOSU)], PG))
    c1 = vcase(cur, k)
    assert one(cur, "SELECT observed_detail FROM asset_vulnerabilities WHERE asset_id = %s AND vuln_id = %s", k) == "gobinary stdlib v1.24.9"
    assert (c1["state"], c1["due_date"], c1["assignee_user_id"]) == (c0["state"], c0["due_date"], c0["assignee_user_id"])


def test_false_positive_not_reopened_by_target_split(su):
    """오탐으로 닫은 건: 경로가 생겨 줄이 나뉘어도 관측 글자가 같으므로 다시 열리지 않는다(V055 재발견 규칙)."""
    cur = su.cursor()
    imp(cur, img([g(inst="v1.24.6, v1.27.4")], PG, at=ts(1)))
    legacy(cur)
    k = key(cur, "CVE-2099-0101", PG)
    obs = one(cur, "SELECT observed_detail FROM asset_vulnerabilities WHERE asset_id = %s AND vuln_id = %s", k)
    vset_state(cur, k, "CLOSED", closer=one(cur, "SELECT min(user_id) FROM app_users WHERE role = 'ADMIN'"), reason="FALSE_POSITIVE")
    cur.execute("UPDATE vuln_cases SET closed_observed_detail = %s WHERE asset_id = %s AND vuln_id = %s", (obs, *k))
    imp(cur, img([g(inst="v1.24.6", target=GOSU), g(inst="v1.27.4", target=CRON)], PG))
    assert vcase(cur, k)["state"] == "CLOSED"
