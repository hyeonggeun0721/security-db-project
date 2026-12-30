"""3-4A 맥 수집기 — 가짜 ssh·ping 으로. 실제 VM·launchd 로는 해 보지 않았다."""
import datetime as dt
import plistlib
import stat
from pathlib import Path

import pytest

import collect_linux_log as col
import healthcheck as hc
from linux_log_sim import VM, call as dbcall, events

ROOT = Path(__file__).resolve().parent.parent
MIN = dt.timedelta(minutes=1)


@pytest.fixture(autouse=True)
def vm_host(monkeypatch):
    monkeypatch.setattr(col, "VM_HOST", "192.0.2.1")                     # CI 에는 호스트 키 파일이 없다


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """fake(ssh 셸 본문, ping 종료코드)"""
    def make(body, ping=1):
        for name, text in (("ssh", body), ("ping", f"exit {ping}")):
            p = tmp_path / name
            p.write_text(f"#!/bin/bash\n{text}\n")
            p.chmod(p.stat().st_mode | stat.S_IXUSR)
            monkeypatch.setenv(f"{name.upper()}_BIN", str(p))
    return make


class Calls:
    def __init__(self):
        self.got = []

    def __call__(self, sql, args):
        self.got.append((sql.split("(")[0].split()[-1], args[1:]))
        return {"cursor": None, "started": True} if "begin" in sql else {"stored": 0, "events": 0}


def refuse(msg):
    return f'echo "{msg}" >&2; exit 255'


@pytest.mark.parametrize("body,ping,rc,report", [
    (refuse("ssh: connect to host x port 22: Operation timed out"), 1, 0, ("'OFF'",)),
    (refuse("ssh: connect to host x port 22: No route to host"), 1, 0, ("'OFF'",)),
    (refuse("ssh: connect to host x port 22: Operation timed out"), 0, 1, "ssh_no_answer"),
    (refuse("ssh: connect to host x port 22: Connection refused"), 1, 1, "ssh_refused"),
    (refuse("Host key verification failed."), 1, 1, "host_key_changed"),
    (refuse("secdb-logread@x: Permission denied (publickey)."), 1, 1, "key_rejected"),
    ("echo '{\"secdb_logread\": 1}'; exit 0", 1, 1, "no_end_line"), ("exit 2", 1, 1, "vm_rejected"),
    ("echo '{\"secdb_logread\": 1}'; echo '{\"secdb_logread_end\": 1, \"status\": \"error\", \"reason\": \"timeout\", \"lines\": 0}'; exit 4", 1, 1, "vm_timeout"),
])
def test_off_or_error(fake, body, ping, rc, report):
    fake(body, ping)
    c = Calls()
    assert col.collect(c) == rc
    assert not any("import" in n for n, _ in c.got) and c.got[-1][0] == "fn_linux_log_report"
    if rc:
        assert c.got[-1][1] == (report,)


def test_hung_and_oversized_reads_are_cut(fake, monkeypatch):
    monkeypatch.setattr(col, "READ_SEC", 1)
    fake("exec sleep 30")
    c = Calls()
    t = dt.datetime.now()
    assert col.collect(c) == 1 and c.got[-1][1] == ("read_timeout",) and dt.datetime.now() - t < dt.timedelta(seconds=5)
    monkeypatch.setattr(col, "READ_SEC", 30)
    monkeypatch.setattr(col, "MAX_BYTES", 100_000)
    fake("exec yes")
    assert col.collect(c) == 1 and c.got[-1][1] == ("too_big",)


def test_collects_into_db_through_fake_ssh(su, fake, tmp_path, capsys):
    cur, vm = su.cursor(), VM()

    def call(sql, args):
        return dbcall(cur, sql, args)
    for i in range(2):
        if i:
            vm.log("sudo", "user1 : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/x --password=Hunter2", uid=1000, gid=1000)
        vm.ssh_fail(n=5, every=1)
        cur.execute("SELECT cursor FROM linux_log_state")
        cursor = cur.fetchone()[0]
        (tmp_path / "out").write_bytes(vm.read(cursor))
        fake(f'printf "%s\\n" "$@" > {tmp_path}/args; cat {tmp_path}/out')
        assert col.collect(call) == 0
        args = (tmp_path / "args").read_text().splitlines()
        assert (args[-1] == f"cursor {cursor}") is bool(i) and "StrictHostKeyChecking=yes" in args and "BatchMode=yes" in args
    assert events(cur)[0][:2] == ("SSH_BURST", 5)
    out = capsys.readouterr().out
    assert "Hunter2" not in out and "198.51.100.7" not in out


def test_dry_run_writes_nothing(fake, tmp_path):
    vm = VM()
    (tmp_path / "out").write_bytes(vm.read())
    fake(f"cat {tmp_path}/out")
    c = Calls()
    assert col.collect(c, dry_run=True) == 0 and [n for n, _ in c.got] == ["fn_linux_log_begin"]


def test_second_run_waits_its_turn(tmp_path, monkeypatch, capsys):
    import fcntl
    monkeypatch.setenv("LINUX_LOG_DIR", str(tmp_path))
    monkeypatch.setattr(col, "VM_HOST", "192.0.2.1")
    monkeypatch.setattr(col.db_target_guard, "refusal", lambda *a: None)
    with open(tmp_path / "collect.lock", "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        assert col.main([]) == 0
    assert "이미 도는 중" in capsys.readouterr().out


@pytest.mark.parametrize("text,want", [("192.0.2.5 ssh-ed25519 AAAA\n", "192.0.2.5"), ("[192.0.2.5]:2222 ssh-ed25519 AAAA\n", "192.0.2.5"),
                                       ("", ""), ("|1|abc= ssh-ed25519 AAAA\n", "")])
def test_vm_address_comes_from_pinned_host_key(tmp_path, monkeypatch, text, want):
    (tmp_path / "kh").write_text(text)
    monkeypatch.delenv("VM_HOST", raising=False)
    monkeypatch.setattr(col, "KNOWN", str(tmp_path / "kh"))
    assert col._vm_host() == want


def test_plist_has_paths_only():
    p = plistlib.loads((ROOT / "scripts" / "com.security-db.linuxlog.plist").read_bytes())
    assert p["StartInterval"] == 300 and p["ProgramArguments"][1].endswith("scripts/collect_linux_log.py")
    assert not any("PASSWORD" in k or k == "DISCORD_WEBHOOK_URL" for k in p["EnvironmentVariables"])


@pytest.mark.parametrize("status,since,attempt,awake,want", [
    ("NEVER", None, None, None, "SKIP"), ("OK", 600, 3, None, "OK"), ("OFF", 6000, 3, None, "SKIP"),
    ("ERROR", 5, 3, None, "SKIP"), ("ERROR", 20, 3, None, "FAIL"), ("OK", 600, 45, None, "FAIL"), ("OFF", 600, 45, 2, "SKIP")])
def test_healthcheck_linux_log(status, since, attempt, awake, want):
    now = dt.datetime.now(dt.timezone.utc)
    ago = lambda m: None if m is None else now - m * MIN  # noqa: E731
    r = hc.eval_linux_log([("edr-victim", status, "ssh_refused", ago(since), ago(attempt), ago(attempt))], now,
                          None if awake is None else awake * MIN)
    assert r.status == want, r


def test_healthcheck_role_can_read_state(su):
    cur = su.cursor()
    cur.execute("SET LOCAL ROLE svc_healthcheck")
    assert hc.check_linux_log(su, None, dt.datetime.now(dt.timezone.utc)).status == "SKIP"
