"""3-4A 줄 고르기(linux_log_parse) — 실제 VM 표본(tests/fixtures/linux_auth)과 꾸민 줄. DB 없음."""
import collections
import datetime as dt
import json
from pathlib import Path

import pytest

import linux_log_parse as parse
from linux_log_sim import MAC, VM

FIX = Path(__file__).parent / "fixtures" / "linux_auth"
NOW = dt.datetime.now(dt.timezone.utc)


def build(raw, own=MAC):
    return parse.build(raw, host="edr-victim", cursor_in=None, mac_before=NOW, mac_after=NOW, own_addr=own)


def fx(name, own=None):
    return build((FIX / f"{name}.jsonl").read_bytes(), own)


def kinds(b):
    return dict(collections.Counter(x["kind"] for x in b["lines"]))


def one(ident, msg, own=MAC, **kw):
    vm = VM()
    vm.log(ident, msg, **kw)
    b = build(vm.read(), own)
    return b


# ---- 겹쳐 세지 않기: 사람이 틀린 횟수 = 세는 줄의 수 (SSH 는 SSH_FAIL, sudo·su 는 LOCAL_PW_FAIL)
@pytest.mark.parametrize("name,ssh,local,chkpwd_lines", [
    ("ssh_fail_then_success", 1, 0, None), ("ssh_unknown_user", 2, 0, None), ("sudo_fail_then_success", 0, 1, None),
    ("sudo_three_wrong", 1, 3, 4), ("sudo_denied_su_fail", 0, 1, None)])
def test_each_wrong_password_is_counted_once(name, ssh, local, chkpwd_lines):
    k = kinds(fx(name))
    assert (k.get("SSH_FAIL", 0), k.get("LOCAL_PW_FAIL", 0)) == (ssh, local), k
    if chkpwd_lines:                                     # 저널에는 4줄(SSH 1 + sudo 3)인데 SSH 몫은 빠졌다
        raw = (FIX / f"{name}.jsonl").read_text()
        assert sum('"unix_chkpwd"' in x and "password check failed" in x for x in raw.splitlines()) == chkpwd_lines


def test_missing_exe_is_kept_as_unconfirmed():
    rows = [x for x in fx("sudo_three_wrong")["lines"] if x["kind"] == "LOCAL_PW_FAIL"]
    assert [x["exe_confirmed"] for x in rows].count(False) == 2 and len(rows) == 3 and {x["gid"] for x in rows} == {"1000"}


def test_fake_logger_sample_all_refused():
    b = fx("fake_logger")
    assert b["lines"] == [] and b["n_forged"] >= 1


FAIL = "password check failed for user (user1)"


@pytest.mark.parametrize("kw,ok", [
    (dict(uid=0, gid=1000, exe=None), True),                       # 금방 끝난 진짜
    (dict(uid=0, gid=1000, exe=None, _COMM=None), True),            # 더 빨리 끝나 이름까지 빈 진짜(3-4B 운영에서 버려졌던 줄)
    (dict(uid=1001, gid=1001, exe=None, _COMM=None), False),        # 같은 모양이라도 root 가 보낸 것이 아니면 가짜
    (dict(uid=0, gid=1000), True),
    (dict(uid=1001, gid=1001, exe=None, comm="unix_chkpwd"), False),    # logger 를 unix_chkpwd 로 이름만 바꿔 실행
    (dict(uid=1001, gid=1001), False),                             # 일반 사용자가 진짜 unix_chkpwd 를 직접 실행(컨테이너에서 _UID=자기 번호 확인)
    (dict(uid=0, gid=1000, exe="/usr/bin/logger"), False),
    (dict(uid=0, gid=1000, exe=None, comm="logger"), False)])
def test_chkpwd_real_or_forged(kw, ok):
    b = one("unix_chkpwd", FAIL, **kw)
    assert (len(b["lines"]), b["n_forged"]) == ((1, 0) if ok else (0, 1))


def test_sudo_line_without_name_and_path_is_still_refused():
    """sudo·su 는 _UID 로 가릴 수 없다 — 이름·경로가 모두 비면 받지 않는다."""
    assert one("sudo", "user1 : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id", uid=1001, gid=1001, exe=None, _COMM=None)["n_forged"] == 1


@pytest.mark.parametrize("ident,msg", [
    ("sshd-session", "Accepted password for root from 198.51.100.7 port 1 ssh2"), ("useradd", "new user: name=evil, UID=0, GID=0"),
    ("usermod", "add 'x' to group 'sudo'"), ("sudo", "user1 : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh")])
def test_forged_by_normal_user_refused(ident, msg):
    assert one(ident, msg, uid=1001, gid=1001, exe="/usr/bin/logger")["n_forged"] == 1
    assert one(ident, msg, uid=1001, gid=1001, exe=None, comm="logger")["n_forged"] == 1


def test_unknown_user_id_is_not_kept():
    b = one("sshd-session", "Failed password for invalid user MyS3cretPw from 198.51.100.7 port 22 ssh2")
    assert "MyS3cretPw" not in json.dumps(b)
    x = b["lines"][0]
    assert x["unknown_user"] and x["account"] is None and x["addr"] == "198.51.100.7"
    assert all(x["account"] is None for x in fx("ssh_unknown_user")["lines"] if x.get("unknown_user"))


def test_address_is_read_from_the_end():
    b = one("sshd-session", "Failed password for invalid user x from 203.0.113.99 port 1 ssh2 from 198.51.100.7 port 22 ssh2")
    assert b["lines"][0]["addr"] == "198.51.100.7"


def test_sudo_arguments_are_not_kept():
    b = one("sudo", "user1 : TTY=/dev/pts/1 ; PWD=/home/user1/secretdir ; USER=root ; COMMAND=/usr/bin/mysql -pHunter2", uid=1000, gid=1000)
    assert b["lines"][0]["program"] == "/usr/bin/mysql" and "Hunter2" not in json.dumps(b) and "secretdir" not in json.dumps(b)


def test_group_and_account_sentences():
    b = fx("account_admin_group")
    k = kinds(b)
    assert k["ACCOUNT_NEW"] == 1 and k["GROUP_ADD"] == 2 and k["GROUP_DEL"] == 2 and k["ACCOUNT_DEL"] == 1      # 'shadow group' 줄은 세지 않음


def test_only_collectors_own_login_is_skipped():
    msg = "Accepted {} for {} from {} port 50000 ssh2"
    assert one("sshd-session", msg.format("publickey", "secdb-logread", MAC))["n_own"] == 2       # 이 줄 + 읽을 때의 접속
    for m, u, a in (("publickey", "secdb-logread", "198.51.100.7"), ("password", "secdb-logread", MAC), ("publickey", "user1", MAC)):
        assert kinds(one("sshd-session", msg.format(m, u, a))) == {"SSH_OK": 1}
    assert kinds(one("sshd-session", f"Failed password for secdb-logread from {MAC} port 1 ssh2")) == {"SSH_FAIL": 1}
    assert kinds(one("sshd-session", msg.format("publickey", "secdb-logread", MAC), own=None))["SSH_OK"] == 2


def test_odd_lines_do_not_stop_the_rest():
    vm = VM()
    vm.ssh_fail()
    vm.log("sshd-session", None)
    vm.log("sshd-session", [70, 97, 255, 0])                      # UTF-8 이 아니면 숫자 목록
    vm.log("sshd-session", "Failed password for " + "a" * 300_000 + " from 198.51.100.7 port 1 ssh2")
    vm.log("sshd-session", "Failed password for u\x1b[31m\n from not-an-address port 1 ssh2")
    vm.rows.append({"__CURSOR": "x"})
    vm.ssh_fail()
    raw = vm.read().replace(b'{"__CURSOR": "x"}', b"\xff\xfe{not json")
    b = build(raw)
    assert b["n_dropped"] == 2 and kinds(b)["SSH_FAIL"] == 4 and b["n_lines"] == len(vm.rows)
    assert b["n_lines"] == len(b["lines"]) + b["n_ignored"] + b["n_own"] + b["n_forged"] + b["n_dropped"]


@pytest.mark.parametrize("edit,why", [
    (lambda r: b"\n".join(r.split(b"\n")[:-2]) + b"\n", "no_end_line"), (lambda r: b"", "no_end_line"),
    (lambda r: r.replace(b'"status": "ok", "reason": null', b'"status": "error", "reason": "timeout"'), "vm_timeout"),
    (lambda r: b"\n".join(x for i, x in enumerate(r.split(b"\n")) if i != 1), "line_count_mismatch")])
def test_incomplete_output_is_refused(edit, why):
    vm = VM()
    vm.ssh_fail()
    with pytest.raises(parse.BadRead, match=why):
        build(edit(vm.read()))
