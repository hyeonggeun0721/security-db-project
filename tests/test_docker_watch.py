"""
scripts/docker_watch.py 판정 로직 단위 테스트 (1-5).

Docker·DB·실제 알림·운영 로그는 건드리지 않는다 — 판정 함수에 가짜 입력(docker inspect JSON, 시각, 바이트 수)을 넣고,
시나리오 테스트는 run_checks·notify 를 바꿔 끼우고 --state-file/--log-file 을 임시 경로로 둔다.
"""
import datetime as dt
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import docker_watch as dw  # noqa: E402
from healthcheck import CheckResult  # noqa: E402

KST = dt.timezone(dt.timedelta(hours=9))
NOW = dt.datetime(2026, 12, 23, 15, 0, tzinfo=KST)
NAMES = ("security-db-postgres", "security-db-backup", "security-db-scheduler", "security-db-dashboard", "security-db-api")


def _c(name, status="running", health=None, exit_code=0):
    st = {"Status": status, "ExitCode": exit_code}
    if health:
        st["Health"] = {"Status": health}
    return {"Name": "/" + name, "State": st}


def _all_ok():
    return [_c(NAMES[0], health="healthy"), _c(NAMES[1]), _c(NAMES[2]), _c(NAMES[3], health="healthy"),
            _c(NAMES[4], health="healthy")]


# --- docker ---------------------------------------------------------------------------------
def test_docker_ok():
    assert dw.eval_docker(0, "29.0.1\n", "").status == "OK"


@pytest.mark.parametrize("rc,out,err", [
    (124, "", "20초 안에 응답 없음"),
    (1, "", "Cannot connect to the Docker daemon at unix:///x/docker.sock. Is the docker daemon running?"),
    (127, "", "docker CLI 없음"),
    (0, "", ""),
])
def test_docker_fail(rc, out, err):
    r = dw.eval_docker(rc, out, err)
    assert r.status == "FAIL" and f"rc={rc}" in r.reason


# --- containers -----------------------------------------------------------------------------
def test_containers_all_running_and_healthy():
    assert dw.eval_containers(_all_ok(), NAMES).status == "OK"


@pytest.mark.parametrize("mutate,expect", [
    (lambda cs: cs.pop(2), "security-db-scheduler 없음"),
    (lambda cs: cs.__setitem__(1, _c(NAMES[1], "exited", exit_code=137)), "security-db-backup exited(exit 137)"),
    (lambda cs: cs.__setitem__(0, _c(NAMES[0], health="unhealthy")), "security-db-postgres unhealthy"),
    (lambda cs: cs.__setitem__(3, _c(NAMES[3], health="starting")), "security-db-dashboard starting"),
    (lambda cs: cs.__setitem__(2, _c(NAMES[2], "restarting")), "security-db-scheduler restarting"),
])
def test_containers_fail(mutate, expect):
    cs = _all_ok()
    mutate(cs)
    r = dw.eval_containers(cs, NAMES)
    assert r.status == "FAIL" and expect in r.reason


@pytest.mark.parametrize("dash", [None, "exited", "created"])
def test_dashboard_off_is_not_a_failure(dash):
    # 2-6B: 대시보드는 평소 꺼 둔다 — 없거나 멈춰 있어도 OK, 이유에 '꺼 둠'
    cs = _all_ok()
    if dash is None:
        cs.pop(3)
    else:
        cs[3] = _c(NAMES[3], dash, exit_code=124)
    r = dw.eval_containers(cs, NAMES)
    assert r.status == "OK" and "꺼 둠: dashboard" in r.reason


def test_other_containers_are_not_optional():
    cs = _all_ok()
    cs[4] = _c(NAMES[4], "exited", exit_code=1)
    assert dw.eval_containers(cs, NAMES).status == "FAIL"


def test_containers_without_healthcheck_only_need_running():
    # backup·scheduler 는 헬스체크가 없다 — running 이면 OK
    assert dw.eval_containers([_c(NAMES[1]), _c(NAMES[2])], NAMES[1:3]).status == "OK"


# --- scheduler (alertpoll 신선도) -----------------------------------------------------------
def test_scheduler_recent_alertpoll_ok():
    assert dw.eval_scheduler(NOW - dt.timedelta(minutes=3), NOW).status == "OK"


def test_scheduler_stale_alertpoll_fail():
    r = dw.eval_scheduler(NOW - dt.timedelta(minutes=25), NOW, awake_for=dt.timedelta(hours=3))
    assert r.status == "FAIL" and "25분" in r.reason


def test_scheduler_stale_but_just_woke_skip():
    r = dw.eval_scheduler(NOW - dt.timedelta(hours=2), NOW, awake_for=dt.timedelta(minutes=5))
    assert r.status == "SKIP"


def test_scheduler_no_record_or_db_error_fail():
    assert dw.eval_scheduler(None, NOW).status == "FAIL"
    r = dw.eval_scheduler(None, NOW, err="connection refused")
    assert r.status == "FAIL" and "connection refused" in r.reason


# --- disk -----------------------------------------------------------------------------------
@pytest.mark.parametrize("free_gb,expect", [(46.7, "OK"), (20.0, "OK"), (19.9, "WARN"), (13, "WARN"),
                                            (10.0, "WARN"), (9.9, "FAIL"), (0.5, "FAIL")])
def test_disk_thresholds(free_gb, expect):
    assert dw.eval_disk(int(free_gb * dw.GB)).status == expect


# --- 상태 전이 (중복 방지·악화·복구) -------------------------------------------------------
def test_decide_once_per_day_escalate_and_recover():
    d1, d2 = "2026-12-23", "2026-12-24"
    a, s = dw.decide(None, "WARN", d1)
    assert a == "ALERT"
    a, s = dw.decide(s, "WARN", d1)
    assert a is None                                   # 같은 날 같은 수준은 다시 안 알림
    a, s = dw.decide(s, "FAIL", d1)
    assert a == "ALERT"                                # 나빠지면(WARN→FAIL) 같은 날이라도 알림
    a, s = dw.decide(s, "WARN", d1)
    assert a is None                                   # 좋아졌지만 아직 경고 — 알림 없음
    a, s = dw.decide(s, "SKIP", d1)
    assert a is None and s["status"] == "WARN"         # SKIP 은 상태 유지
    a, s = dw.decide(s, "WARN", d2)
    assert a == "ALERT"                                # 다음 날 다시 1번
    a, s = dw.decide(s, "OK", d2)
    assert a == "RECOVERED"
    a, s = dw.decide(s, "OK", d2)
    assert a is None


# --- 시나리오: 알림 묶음·상태 파일·로그 (실제 Docker·알림 없음) ------------------------------
def test_main_alerts_once_then_recovers(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(dw, "notify", lambda title, msg, subtitle=None: sent.append(title) or ["test"])
    seq = iter([
        [CheckResult("docker", "FAIL", "응답 없음"), CheckResult("containers", "SKIP", "Docker 응답 없음"),
         CheckResult("scheduler", "SKIP", "Docker 응답 없음"), CheckResult("disk", "WARN", "15.0GB")],
        [CheckResult("docker", "FAIL", "응답 없음"), CheckResult("containers", "SKIP", "Docker 응답 없음"),
         CheckResult("scheduler", "SKIP", "Docker 응답 없음"), CheckResult("disk", "WARN", "15.0GB")],
        [CheckResult("docker", "OK", "29"), CheckResult("containers", "OK", "4개"),
         CheckResult("scheduler", "OK", "1분 전"), CheckResult("disk", "OK", "30GB")],
    ])
    monkeypatch.setattr(dw, "run_checks", lambda now, containers: next(seq))
    args = ["docker_watch.py", "--state-file", str(tmp_path / "s.json"), "--log-file", str(tmp_path / "w.log")]
    monkeypatch.setattr(sys, "argv", args)
    assert dw.main() == 1
    assert dw.main() == 1
    assert dw.main() == 0
    assert len(sent) == 2 and "위험 2건" in sent[0] and "복구됨 2건" in sent[1]
    log = (tmp_path / "w.log").read_text(encoding="utf-8").splitlines()
    assert len(log) == 3 and "FAIL" in log[0] and log[2].split()[2] == "OK"


def test_no_restart_commands_in_source():
    # 알리기만 한다 — docker 를 재시작·정지시키는 명령이 코드에 없어야 한다
    src = Path(dw.__file__).read_text(encoding="utf-8")
    for bad in ('"restart"', '"start"', '"stop"', '"kill"', "compose up", '"rm"'):
        assert bad not in src, bad
