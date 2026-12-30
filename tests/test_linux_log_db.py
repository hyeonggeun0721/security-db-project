"""3-4A V067 — 저장·규칙 4개·시각·권한. 스크래치 DB 에서만, svc_linux_log 로 부르고 rollback 한다."""
import copy
import datetime as dt
import json
import random
import time
from pathlib import Path

import psycopg2
import pytest

import linux_log_parse as parse
from linux_log_sim import VM, age, call, collect, events
from test_event_cases_db import call as act, user
from test_service_roles import assert_denied

BURST, SUCC, LOCAL, NEW, ADMIN = "SSH_BURST", "SSH_SUCCESS", "LOCAL_PW", "ACCOUNT_NEW", "ADMIN_GROUP"


@pytest.fixture
def cur(su):
    return su.cursor()


@pytest.fixture
def vm(cur):
    """첫 수집(쌓여 있던 줄)을 끝낸 VM."""
    v = VM()
    v.ssh_fail()
    collect(cur, v)
    v.wait(60)
    return v


def q1(cur, sql, args=None):
    cur.execute(sql, args)
    r = cur.fetchone()
    return r[0] if r and len(r) == 1 else r


def refused(cur, sql, args):
    """svc_linux_log 로 부른 것이 거부됨 → SQLSTATE."""
    cur.execute("SAVEPOINT r")
    try:
        call(cur, sql, args)
    except psycopg2.Error as e:
        cur.execute("ROLLBACK TO r")
        return e.pgcode
    raise AssertionError("거부되지 않음")


IMPORT = "SELECT fn_linux_log_import(%s::jsonb)"


# ---- 규칙
def test_rule1_five_failures_make_one_event_and_group(cur, vm):
    vm.ssh_fail(n=4)
    collect(cur, vm)
    assert events(cur) == []                                             # 4번은 아님
    vm.ssh_fail(n=1)
    collect(cur, vm)
    r = events(cur, True)
    assert [(x[:6]) for x in r] == [(BURST, "198.51.100.7", "무차별대입시도", "MEDIUM", 5, False)]
    vm.ssh_fail(n=20, every=60)                                          # 이어지는 실패는 같은 이벤트
    collect(cur, vm)
    assert [x[4] for x in events(cur, True)] == [25]
    vm.wait(31 * 60)                                                     # 30분 조용하면 끝
    vm.ssh_fail(n=4)
    collect(cur, vm)
    assert len(events(cur)) == 1
    vm.ssh_fail(n=1)
    collect(cur, vm)
    assert [x[4] for x in events(cur, True)] == [25, 5]


def test_rule1_not_for_slow_or_spread_or_forged(cur, vm):
    vm.ssh_fail(n=12, every=151)                                         # 5번째까지 604초
    for i in range(8):
        vm.ssh_fail(f"198.51.100.{20 + i}", n=1)
    for _ in range(10):
        vm.log("sshd-session", "Failed password for user1 from 198.51.100.50 port 1 ssh2", uid=1001, gid=1001, exe="/usr/bin/logger")
    vm.ssh_ok()
    collect(cur, vm)
    assert events(cur) == []


@pytest.mark.parametrize("after,made", [(60, True), (29 * 60, True), (31 * 60, False)])
def test_rule2_success_after_burst(cur, vm, after, made):
    vm.ssh_fail(n=5, every=1)
    vm.wait(after)
    vm.ssh_ok("198.51.100.99")                                           # 다른 주소의 정상 로그인
    vm.ssh_ok()
    collect(cur, vm)
    r = {x[0]: x for x in events(cur, True)}
    assert (SUCC in r) is made
    if made:
        assert r[SUCC][2:4] == ("침입시도", "CRITICAL")
        assert q1(cur, "SELECT parent_event_id FROM linux_auth_events WHERE event_id = %s", (r[SUCC][6],)) == r[BURST][6]


def test_one_mistake_then_login_is_nothing(cur, vm):
    vm.ssh_fail(n=2)
    vm.ssh_ok()
    collect(cur, vm)
    assert events(cur) == []


def test_rule3_counts_wrong_passwords_not_lines(cur, vm):
    vm.sudo_fail(n=2)
    vm.log("sudo", "pam_unix(sudo:auth): authentication failure; logname=user1 uid=1000 euid=0 tty=/dev/pts/1 ruser=user1 rhost=  user=user1", uid=1000, gid=1000)
    vm.log("unix_chkpwd", "password check failed for user (user1)")      # SSH 의 것(_GID 0)
    vm.sudo_fail(gid=1005, n=2)                                          # 다른 사람
    collect(cur, vm)
    assert events(cur) == []
    vm.log("unix_chkpwd", "password check failed for user (root)", gid=1000, exe=None)      # su 실패도 같은 사람 몫
    vm.log("su", "FAILED SU (to root) user1 on pts/1", uid=1000, gid=1000)
    collect(cur, vm)
    r = events(cur, True)
    assert [x[:6] for x in r] == [(LOCAL, "1000", "권한상승시도", "MEDIUM", 3, False)]
    assert q1(cur, "SELECT count(*) FILTER (WHERE counted), count(*) FILTER (WHERE NOT counted) FROM linux_auth_event_lines") == (3, 2)


@pytest.mark.parametrize("group,sev", [("sudo", "HIGH"), ("lxd", "HIGH"), ("docker", "HIGH"), ("adm", "MEDIUM"), ("audio", None)])
def test_rule4_admin_group(cur, vm, group, sev):
    vm.log("usermod", f"add 'user2' to group '{group}'")
    vm.log("usermod", f"add 'user2' to shadow group '{group}'")
    vm.log("gpasswd", f"user user2 added by root to group {group}")      # 다시 넣어도 이어지는 한 이벤트
    collect(cur, vm)
    assert [(x[0], x[2], x[3], x[4]) for x in events(cur, True)] == ([(ADMIN, "권한상승시도", sev, 2)] if sev else [])


def test_rule4_new_account(cur, vm):
    vm.log("useradd", "new user: name=user2, UID=1001, GID=1001, home=/home/user2, shell=/bin/bash, from=/dev/pts/1")
    vm.log("useradd", "new user: name=user3, UID=1002, GID=1002, home=/home/user3, shell=/bin/bash, from=/dev/pts/1")
    collect(cur, vm)
    assert [(x[0], x[1], x[2], x[3]) for x in events(cur, True)] == [(NEW, "user2", "정책위반", "MEDIUM"), (NEW, "user3", "정책위반", "MEDIUM")]


# ---- 시작점: 쌓여 있던 줄
def test_first_collection_is_stored_but_makes_no_events_and_does_not_carry_over(cur):
    v = VM()
    v.ssh_fail(n=50, every=1)
    v.sudo_fail(n=5)
    v.ssh_fail("198.51.100.8", n=4, every=1)
    out = collect(cur, v, max_lines=20)                                  # 여러 번에 나눠 받아도 끝까지 옛 줄
    assert out["rounds"] > 3 and out["events"] == 0 and out["stored"] == 59
    assert q1(cur, "SELECT bool_and(baseline) FROM linux_auth_lines")
    v.ssh_fail("198.51.100.8", n=1)                                      # 앞 4 + 뒤 1 ≠ 5
    v.ssh_ok()                                                           # 시작 전 실패 50번 뒤의 성공
    collect(cur, v)
    assert events(cur) == []
    v.ssh_fail("198.51.100.8", n=4)
    collect(cur, v)
    assert events(cur) == [(BURST, 5, False)]


def test_empty_first_read_is_refused(cur):
    v = VM()
    b = v.build()
    b.update(lines=[], n_lines=0, n_own=0, cursor_out=None, seq_max={})
    assert refused(cur, IMPORT, (json.dumps(b),)) == "22023"


# ---- 같은 결과: 나뉘어·섞여·다시 와도
def scenario(v):
    v.ssh_fail(n=7)
    v.sudo_fail(n=4)
    v.ssh_fail("198.51.100.8", n=3)
    v.ssh_ok()
    v.log("useradd", "new user: name=user2, UID=1001, GID=1001, home=/h, shell=/bin/sh, from=")
    v.log("usermod", "add 'user2' to group 'sudo'")
    v.ssh_fail("198.51.100.8", n=2)
    v.ssh_ok("198.51.100.8")


WANT = [(NEW, 1, False), (ADMIN, 1, False), (LOCAL, 4, False), (BURST, 7, False), (BURST, 5, False), (SUCC, 1, False), (SUCC, 1, False)]


@pytest.mark.parametrize("how", ["one", "shuffled", "chunks", "each_minute"])
def test_same_events_however_the_lines_arrive(cur, vm, how):
    if how == "each_minute":                                             # 만드는 도중 여러 번 수집
        real_wait, left = vm.wait, [0]

        def wait(sec):
            real_wait(sec)
            left[0] += sec
            if left[0] > 23:
                left[0] = 0
                collect(cur, vm)
        vm.wait = wait
    scenario(vm)
    rnd = random.Random(1)
    collect(cur, vm, 6 if how == "chunks" else 5000, (lambda b: rnd.shuffle(b["lines"])) if how == "shuffled" else None)
    got = events(cur)
    assert [x[:2] for x in got] == [x[:2] for x in WANT]
    if how != "chunks":                                                  # 뒤에 더 있는 읽기는 '지금'의 monotonic 을 몰라 표시가 더 붙을 수 있다
        assert got == WANT


def test_resending_and_replaying_changes_nothing(cur, vm):
    vm.ssh_fail(n=5)
    age(cur, vm.real - vm.last_real)
    st = call(cur, "SELECT fn_linux_log_begin(%s)", ("edr-victim",))
    b = vm.build(st["cursor"])
    assert call(cur, IMPORT, (json.dumps(b),))["events"] == 1
    assert call(cur, IMPORT, (json.dumps(b),))["result"] == "unchanged"
    stale = copy.deepcopy(b)
    stale["n_ignored"] += 0
    stale["lines"] = stale["lines"][:1]
    assert refused(cur, IMPORT, (json.dumps(stale),)) == "22023"          # 옛 자리에서 읽은 묶음
    assert events(cur) == [(BURST, 5, False)] and q1(cur, "SELECT count(*) FROM linux_auth_lines WHERE NOT baseline") == 5


def test_interrupted_import_leaves_nothing(cur, vm):
    vm.ssh_fail(n=5)
    before = q1(cur, "SELECT cursor FROM linux_log_state")
    b = vm.build(before)
    cur.execute("SAVEPOINT cut")
    call(cur, IMPORT, (json.dumps(b),))
    cur.execute("ROLLBACK TO cut")                                       # 커밋 전에 끊김
    assert q1(cur, "SELECT cursor FROM linux_log_state") == before and events(cur) == []
    collect(cur, vm)
    assert events(cur) == [(BURST, 5, False)]


def test_lost_cursor_records_gap_and_does_not_duplicate(cur, vm):
    vm.ssh_fail(n=5)
    collect(cur, vm)
    cur.execute("SELECT cursor FROM linux_log_state")
    seen = cur.fetchone()[0]
    vm.rows = [r for r in vm.rows if r["__CURSOR"] != seen]              # 우리가 읽은 마지막 줄만 지워짐 → 앞의 줄이 다시 온다
    vm.ssh_fail(n=2)
    out = collect(cur, vm)
    assert out["stored"] == 2 and events(cur) == [(BURST, 7, False)]
    assert q1(cur, "SELECT count(*), min(reason) FROM linux_log_gaps") == (1, "CURSOR_LOST")
    collect(cur, vm)
    assert q1(cur, "SELECT count(*) FROM linux_log_gaps") == 1


# ---- 시각
def test_sleep_between_failures_is_uncertain_but_reported(cur, vm):
    vm.ssh_fail(n=3)
    vm.sleep(8 * 3600)                                                   # 맥이 잠듦: VM 시계로는 바로 이어진 것처럼 보임
    vm.ssh_fail(n=2)
    vm.ssh_ok()
    collect(cur, vm)                                                     # 깨어난 직후 첫 수집
    assert events(cur) == [(BURST, 5, True), (SUCC, 1, True)]
    assert q1(cur, "SELECT max(latest_at - earliest_at) > interval '7 hours', bool_and(time_uncertain) FROM linux_auth_lines WHERE NOT baseline") == (True, True)


def test_single_line_event_across_sleep_is_marked(cur, vm):
    vm.log("useradd", "new user: name=user2, UID=1001, GID=1001, home=/h, shell=/bin/sh, from=")
    vm.sleep(8 * 3600)
    collect(cur, vm)
    assert events(cur) == [(NEW, 1, True)]


@pytest.mark.parametrize("name,want", [
    ("sudo_three_wrong", [(LOCAL, "MEDIUM", 3)]), ("account_admin_group", [(NEW, "MEDIUM", 1), (ADMIN, "HIGH", 2)]),
    ("fake_logger", []), ("ssh_fail_then_success", []), ("ssh_unknown_user", []), ("sudo_fail_then_success", None), ("sudo_denied_su_fail", None)])
def test_real_samples_through_the_rules(cur, vm, name, want):
    """실제 VM 에서 받은 표본 그대로 → 규칙. 규칙 1·2 는 표본의 횟수가 적어(1~2번) 같은 모양의 만든 줄로 시험한다."""
    raw = (Path(__file__).parent / "fixtures" / "linux_auth" / f"{name}.jsonl").read_bytes()
    now = dt.datetime.now(dt.timezone.utc)
    b = parse.build(raw, host="edr-victim", cursor_in=q1(cur, "SELECT cursor FROM linux_log_state"), mac_before=now, mac_after=now, own_addr=None)
    b["cursor_found"] = True
    call(cur, IMPORT, (json.dumps(b),))
    got = [(x[0], x[3], x[4]) for x in events(cur, True)]
    if want is None:                                                     # 이 표본들에는 그때 만든 계정이 들어 있다. 비밀번호 1번 틀림은 이벤트가 아니다
        assert {x[0] for x in got} == {NEW}
    else:
        assert got == want


def test_sleep_when_collected_in_between_is_certain(cur, vm):
    vm.ssh_fail(n=3)
    collect(cur, vm)
    vm.sleep(8 * 3600)
    collect(cur, vm)                                                     # 잠들기 전후 모두 수집 → 3번과 2번 사이가 8시간임을 안다
    vm.ssh_fail(n=2)
    vm.ssh_ok()
    collect(cur, vm)
    assert events(cur) == []


def test_reboot_with_slow_clock(cur, vm):
    vm.sleep(8 * 3600)
    collect(cur, vm)
    assert float(q1(cur, "SELECT clock_offset_sec FROM linux_log_state")) == pytest.approx(-8 * 3600, abs=5)
    vm.ssh_fail(n=3)
    vm.reboot()                                                          # 벽시계가 8시간 뛰지만 실제로는 20초
    vm.ssh_fail(n=2)
    vm.ssh_ok()
    collect(cur, vm)
    assert events(cur) == [(BURST, 5, False), (SUCC, 1, False)]
    assert q1(cur, "SELECT max(logged_at) - min(logged_at) > interval '7 hours' FROM linux_auth_lines WHERE NOT baseline")      # 원래 시각은 그대로


def test_clock_set_while_running(cur, vm):
    vm.sleep(5700)
    collect(cur, vm)
    vm.ssh_fail(n=3)
    vm.set_clock()                                                       # 켜진 채 95분 앞으로
    vm.ssh_fail(n=2)
    collect(cur, vm)
    assert events(cur) == [(BURST, 5, False)]


def test_clock_ahead_still_allows_response(cur, vm):
    vm.offset = 7200
    # VM 시계가 2시간 빠름
    vm.ssh_fail(n=5)
    collect(cur, vm)
    eid = events(cur, True)[0][6]
    assert q1(cur, "SELECT e.detected_at <= now(), l.last_at > now() FROM security_events e JOIN linux_auth_events l USING (event_id) WHERE event_id = %s", (eid,)) == (True, True)


# ---- 처리 규칙이 그대로 적용되는가
def test_case_rules_apply_and_new_event_after_close(cur, vm):
    vm.log("usermod", "add 'user2' to group 'sudo'")
    vm.ssh_fail(n=5, every=1)
    collect(cur, vm)
    ev = {x[0]: x[6] for x in events(cur, True)}
    # COLLECTED: 기한이 들어온 때부터 붙고 HIGH 는 혼자 종료할 수 없다
    assert q1(cur, "SELECT c.state, c.due_at > now() FROM event_cases c WHERE event_id = %s", (ev[ADMIN],)) == ("NEW", True)
    an, tok = user(cur, "ANALYST")
    assert act(cur, tok, "CLAIM", ev[ADMIN])[0] == "ok"
    assert act(cur, tok, "CLOSE_NOW", ev[ADMIN])[0] != "ok"
    assert act(cur, tok, "CLAIM", ev[BURST])[0] == "ok"
    assert act(cur, tok, "CLOSE_NOW", ev[BURST])[0] == "ok"
    vm.ssh_fail(n=1)
    collect(cur, vm)
    assert [(x[0], x[4]) for x in events(cur, True) if x[0] == BURST] == [(BURST, 5), (BURST, 1)]


def test_lab_asset_created_once_and_others_unchanged(cur, vm):
    vm.ssh_fail(n=5)
    collect(cur, vm)
    assert q1(cur, "SELECT count(*), min(asset_type), min(department), bool_and(is_lab), min(source_code), min(ip_address::text) FROM assets "
                   "WHERE asset_name = 'edr-victim'") == (1, "SERVER", "인프라팀", True, "linux_auth_log", None)
    assert q1(cur, "SELECT count(*) FROM assets WHERE is_lab") == 1


# ---- 권한·거부
def test_role_can_only_call_three_functions(cur, vm):
    for sql in ("SELECT 1 FROM linux_auth_lines", "SELECT 1 FROM security_events", "SELECT fn_linux_rules_apply(1)",
                "INSERT INTO security_events (asset_id, event_type, severity, status, detected_at, source_code) VALUES (1, '침입시도', 'LOW', 'OPEN', now(), 'linux_auth_log')",
                "SELECT fn_purge_linux_log()"):
        assert_denied(cur.connection, "svc_linux_log", sql)
    for role in ("svc_image_scan", "svc_api", "svc_alertpoll", "security_analyst"):
        assert_denied(cur.connection, role, "SELECT fn_linux_log_import('{}'::jsonb)")
        assert_denied(cur.connection, role, "DELETE FROM linux_auth_lines")


def test_other_account_cannot_use_this_source(cur, vm):
    """출처를 속여 넣기: 넣기 권한이 있는 다른 계정이 linux_auth_log 로 적으면 거부된다(V061 규칙)."""
    cur.execute("SELECT asset_id FROM assets WHERE asset_name = 'edr-victim'")
    a = cur.fetchone()[0]
    cur.execute("SAVEPOINT s")
    cur.execute("SET LOCAL ROLE security_analyst")
    with pytest.raises(psycopg2.Error):
        cur.execute("INSERT INTO security_events (asset_id, event_type, severity, status, detected_at, source_code) "
                    "VALUES (%s, '침입시도', 'LOW', 'OPEN', now(), 'linux_auth_log')", (a,))
    cur.execute("ROLLBACK TO s")


@pytest.mark.parametrize("change", [
    {"host": "other"}, {"format": 2}, {"lines": {}}, {"n_lines": -1}, {"boot_id": "x"}, {"cursor_out": "x"}, {"cursor_in": None},
    {"mac_after": "2020-01-01T00:00:00Z", "mac_before": "2020-01-01T00:00:00Z"}, {"seq_max": {"x": "1"}}, {"mono_now": -5}, {"truncated": None}])
def test_bad_batches_refused(cur, vm, change):
    b = vm.build(q1(cur, "SELECT cursor FROM linux_log_state")) | change
    assert refused(cur, IMPORT, (json.dumps(b),)) == "22023"


def test_one_odd_line_is_dropped_not_the_batch(cur, vm):
    vm.ssh_fail(n=5)
    b = vm.build(q1(cur, "SELECT cursor FROM linux_log_state"))
    good = b["lines"][0]
    b["lines"] += [good | {"kind": "X"}, good | {"seq": "a"}, 7, good | {"unknown_user": True, "seq": 9999}, good | {"gid": "x"},
                   good | {"seq": 10001, "account": "u\x1b[31m" + "가" * 500, "addr": "999.1.1.1"}]
    assert call(cur, IMPORT, (json.dumps(b),))["stored"] == 6
    assert q1(cur, "SELECT n_dropped FROM linux_log_collections ORDER BY 1 DESC LIMIT 1") == 5
    acc, addr = q1(cur, "SELECT account, addr FROM linux_auth_lines WHERE seq = 10001")
    assert len(acc) <= 64 and "\x1b" not in acc and addr is None


def test_report_keeps_cursor(cur, vm):
    c = q1(cur, "SELECT cursor FROM linux_log_state")
    call(cur, "SELECT fn_linux_log_report(%s, %s, %s)", ("edr-victim", "OFF", "no_answer"))
    assert q1(cur, "SELECT status, cursor FROM linux_log_state") == ("OFF", c)
    assert refused(cur, "SELECT fn_linux_log_report(%s, %s, %s)", ("edr-victim", "OK", "x")) == "22023"
    assert refused(cur, "SELECT fn_linux_log_report(%s, %s, %s)", ("edr-victim", "ERROR", "나쁜 이유")) == "22023"


# ---- 보존
def test_purge_floor_and_open_case_evidence(cur, vm):
    vm.ssh_fail(n=5)
    vm.ssh_fail("198.51.100.77", n=1)
    collect(cur, vm)
    cur.execute("UPDATE linux_auth_lines SET received_at = received_at - interval '200 days'")
    for bad in ("89 days", "0", None):
        cur.execute("SAVEPOINT p")
        with pytest.raises(psycopg2.Error):
            cur.execute("SELECT fn_purge_linux_log(%s::interval)", (bad,))
        cur.execute("ROLLBACK TO p")
    cur.execute("SET LOCAL ROLE svc_maintenance")
    assert q1(cur, "SELECT fn_purge_linux_log()") == 2                    # 쌓여 있던 1 + 이벤트 없는 1
    cur.execute("RESET ROLE")
    assert q1(cur, "SELECT count(*) FROM linux_auth_lines") == 5          # 열린 건의 근거는 남는다


# ---- 규칙 2 알림
def test_rule2_alert_even_when_clock_is_slow(cur, vm, monkeypatch):
    import alert_poller
    sent = []
    monkeypatch.setattr(alert_poller, "notify", lambda t, m, **kw: sent.append((t, m)) or ["fake"])
    vm.ssh_fail(n=3)
    vm.sleep(8 * 3600)
    vm.log("sshd-session", "Failed password for invalid user S3cretTyped from 198.51.100.7 port 1 ssh2")
    vm.ssh_fail(n=2)
    vm.ssh_ok()
    vm.log("usermod", "add 'user2' to group 'sudo'")
    collect(cur, vm)
    cur.execute("SET LOCAL ROLE svc_alertpoll")
    assert alert_poller.check_events(cur, 2, False)[0] >= 1
    cur.execute("RESET ROLE")
    mine = [x for x in sent if "edr-victim" in x[1]]
    assert len(mine) == 1 and all("[실습]" in t and "[시각 불확실]" in t for t in mine[0])
    assert "S3cretTyped" not in str(sent) and "침입시도" in mine[0][1]


# ---- 많은 줄
def test_large_batches_are_fast(cur, vm, capsys):
    for i in range(10_000):                                              # 2만 줄(실패마다 unix_chkpwd 1줄 + sshd 1줄), 주소 500개
        vm.ssh_fail(f"203.0.{i % 500 // 250}.{i % 250 + 1}", every=0.01)
    t, slow = time.monotonic(), 0.0
    cursor, rounds = q1(cur, "SELECT cursor FROM linux_log_state"), 0
    vm.last_real = vm.real
    while True:
        b = vm.build(cursor)
        t0 = time.monotonic()
        call(cur, IMPORT, (json.dumps(b),))
        slow, rounds = max(slow, time.monotonic() - t0), rounds + 1
        if not b["truncated"]:
            break
        cursor = b["cursor_out"]
    with capsys.disabled():
        print(f"\n[3-4A 성능] 2만 줄 {rounds}번, 가장 느린 묶음 {slow:.2f}초, 전체 {time.monotonic() - t:.2f}초")
    assert len([x for x in events(cur) if x[0] == BURST]) == 500 and slow < 10
