"""3-4A 화면·JSON — 실습·시각 불확실 표시, 근거 줄, 수집 상태, 부서 범위."""
import pytest

from conftest import API_SCRATCH_DB, _connect
from linux_log_sim import VM, collect, events
from test_api import adb, env, login_full, mkuser  # noqa: F401
from test_api_web_pages import page


@pytest.fixture(scope="module")
def logged(env, adb):
    c = _connect(API_SCRATCH_DB)
    cur, vm = c.cursor(), VM()
    vm.ssh_fail()
    collect(cur, vm)
    vm.wait(60)
    vm.ssh_fail(n=3)
    vm.sleep(3 * 3600)
    vm.log("sshd-session", "Failed password for invalid user <b>S3cretTyped</b> from 198.51.100.7 port 1 ssh2")
    vm.ssh_fail(n=1, user="<script>x</script>")
    vm.ssh_ok()
    collect(cur, vm)
    vm.wait(10)
    vm.sudo_fail(n=3)
    collect(cur, vm)
    c.commit()
    ids = {x[0]: x[6] for x in events(cur, True)}
    c.commit()
    c.close()
    return ids


@pytest.fixture(scope="module")
def cs(env, adb, logged):
    app, _ = env
    return {"an": login_full(app, adb, mkuser(adb, app, "ANALYST")),
            **{d: login_full(app, adb, mkuser(adb, app, "DEPT_USER", d, mfa=False)) for d in ("인프라팀", "개발팀")}}


def test_marks_in_list_detail_json_and_todo(cs, logged):
    eid = logged["SSH_SUCCESS"]
    items = {i["event_id"]: i for i in cs["an"].get("/api/v1/events", params={"page_size": 100, "severity": "CRITICAL"}).json()["items"]}
    assert items[eid]["lab"] is True and items[eid]["time_uncertain"] is True and items[eid]["source_kind"] == "COLLECTED"
    for path in ("/events?severity=CRITICAL", f"/events/{eid}", "/todo"):
        html = page(cs["an"], path)
        assert f"#{eid}" in html and ">실습</span>" in html and ">시각 불확실</span>" in html, path
    other = [i for i in cs["an"].get("/api/v1/events", params={"page_size": 100, "kind": "all"}).json()["items"] if i["event_id"] not in logged.values()]
    assert other and not any(i["lab"] or i["time_uncertain"] for i in other)


def test_detail_shows_evidence_without_typed_id(cs, logged):
    eid = logged["SSH_BURST"]
    d = cs["an"].get(f"/api/v1/events/{eid}").json()
    assert d["log"]["n_lines"] == 5 == len(d["log"]["lines"]) and d["log"]["earliest_at"] and d["log"]["time_uncertain"]
    assert "S3cretTyped" not in str(d) and any(x["unknown_user"] and x["account"] is None for x in d["log"]["lines"])
    html = page(cs["an"], f"/events/{eid}")
    assert "없는 아이디" in html and "S3cretTyped" not in html and "<script>x" not in html and "실제로는" in html
    html = page(cs["an"], f"/events/{logged['LOCAL_PW']}")
    assert "확인 안 됨" in html and "실제로는" not in html                       # 확실한 이벤트에는 범위를 보이지 않는다
    assert f"/events/{eid}" in page(cs["an"], f"/events/{logged['SSH_SUCCESS']}")


def test_collection_status_screen(cs, logged):
    i = cs["an"].get("/api/v1/linux-logs").json()["items"][0]
    assert i["status"] == "OK" and i["lab"] and i["clock_off"] and i["last_ok_at"]
    html = page(cs["an"], "/stats")
    assert "리눅스 로그 수집" in html and "느림" in html


def test_department_scope(cs, logged):
    eid = logged["SSH_BURST"]
    assert cs["인프라팀"].get(f"/api/v1/events/{eid}").json()["log"]["n_lines"] == 5
    assert cs["개발팀"].get(f"/api/v1/events/{eid}").status_code == 404
    assert cs["개발팀"].get("/api/v1/linux-logs").json()["items"] == []
    assert "리눅스 로그 수집" not in page(cs["개발팀"], "/stats")
