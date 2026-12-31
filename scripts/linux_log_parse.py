"""
linux_log_parse.py — logread(deploy/linux_vm/logread) 출력 → fn_linux_log_import(V067) 에 넣을 묶음 (3-4A). 접속·DB 없음.

고르는 것: 쓰는 줄만, 쓰는 칸만. 원문(MESSAGE)은 어디에도 남기지 않는다.
  - 없는 아이디로 실패한 줄은 아이디를 버린다(비밀번호를 아이디 칸에 치는 일이 흔하다). sudo 줄은 프로그램 경로까지만.
  - 이상한 줄은 그 줄만 버리고 수를 센다.

진짜 줄 가리기 — journald 가 커널에서 받아 붙이는 칸만 믿는다(이름 _COMM 은 누구나 바꿀 수 있다):
  sshd · unix_chkpwd · 계정 변경   _UID 가 0 이어야 한다. root 가 아닌 사용자는 이 값을 0 으로 만들 수 없다.
                                   _EXE 가 있으면 진짜 경로여야 하고, 비었으면(금방 끝난 프로그램) _COMM 만 맞아도 받되 '확인 안 됨'.
                                   더 빨리 끝나면 _COMM 까지 빈다(3-4B 에서 실제로 봄) — _UID 는 보낼 때 커널이 붙인 값이라 이때도 믿고 받는다.
  sudo · su                        _UID 가 실행한 사람 번호라 위 방법을 못 쓴다. _EXE 가 진짜 경로인지만 본다. 그런데 사용자가 su 를
                                   설정한 권한 없이(no_new_privs) 띄워 자기 코드를 끼우면 _EXE 까지 진짜와 같은 가짜를 쓸 수 있다
                                   → 이 줄은 **규칙에서 세지 않고** 참고로만 저장한다.
겹쳐 세지 않기 — 비밀번호를 한 번 틀리면 여러 줄이 남는다. 세는 줄은 하나로 정한다:
  SSH      'Failed password …' 만. 같은 실패의 unix_chkpwd 줄은 _GID 가 0(sshd 가 root 로 부름)이라 버린다.
  sudo·su  unix_chkpwd 의 'password check failed' 만(_GID = 실행한 사람). sudo·su 자신의 줄은 참고(SUDO_FAIL·SU_FAIL).
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re

CURSOR_RE = re.compile(r"s=[0-9a-f]{32};i=[0-9a-f]{1,16};b=[0-9a-f]{32};m=[0-9a-f]{1,16};t=[0-9a-f]{1,16};x=[0-9a-f]{1,16}")
HEX32 = re.compile(r"[0-9a-f]{32}")
OWN_ACCOUNT = "secdb-logread"

# 프로그램 묶음 → (SYSLOG_IDENTIFIER·_COMM 이름, 진짜 경로, root 로 도는가)
_SHADOW = ("useradd", "usermod", "userdel", "gpasswd", "newusers")
FAMILY = {
    "ssh": (("sshd", "sshd-session", "sshd-auth"),
            ("/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth"), True),
    "chkpwd": (("unix_chkpwd",), ("/usr/sbin/unix_chkpwd", "/sbin/unix_chkpwd"), True),
    "shadow": (_SHADOW, tuple(f"{d}/{n}" for d in ("/usr/sbin", "/usr/bin") for n in _SHADOW), True),
    "sudo": (("sudo",), ("/usr/bin/sudo", "/usr/bin/sudo.ws", "/usr/lib/cargo/bin/sudo"), False),
    "su": (("su",), ("/usr/bin/su", "/bin/su", "/usr/lib/cargo/bin/su"), False),
}
_BY_NAME = {n: fam for fam, (names, _, _) in FAMILY.items() for n in names}

# 주소는 줄 끝에서부터 읽는다 — 아이디는 공격자가 쓰는 글자라 'x from 1.2.3.4 port 1 ssh2' 도 들어갈 수 있다
_SSH_FAIL = re.compile(r"Failed (?:password|keyboard-interactive/pam) for (invalid user )?(.*) from (\S+) port \d+(?: ssh2)?", re.S)
_SSH_OK = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port \d+(?: ssh2(?:: .*)?)?", re.S)
_CHKPWD = re.compile(r"password check failed for user \((.+)\)")
_SUDO_RUN = re.compile(r"(\S+) : TTY=.*? ; USER=(\S+) ; COMMAND=(.*)", re.S)
_SUDO_FAIL = re.compile(r"pam_unix\(sudo(?:-i)?:auth\): authentication failure;.* user=(\S+)\s*", re.S)
_SU_FAIL = re.compile(r"FAILED SU \(to (\S+)\) (\S+) on \S+")
_SU_OK = re.compile(r"\(to (\S+)\) (\S+) on \S+")
_NEW_USER = re.compile(r"new user: name=([^,]+), UID=\d+,.*", re.S)
_DEL_USER = re.compile(r"delete user '(.+)'")
_GROUP_ADD = (re.compile(r"add '(.+)' to group '(.+)'"), re.compile(r"user (\S+) added by \S+ to group (\S+)"))
_GROUP_DEL = (re.compile(r"delete '(.+)' from group '(.+)'"), re.compile(r"user (\S+) removed by \S+ from group (\S+)"))


class BadRead(Exception):
    """끝까지 받지 못했거나 모양이 다른 출력 — 커서를 옮기지 않는다. str(e) 는 상태에 적을 짧은 이유."""


def _addr(s: str) -> str | None:
    try:
        a = ipaddress.ip_address(s.split("%", 1)[0])
    except ValueError:
        return None
    return str(getattr(a, "ipv4_mapped", None) or a)


def classify(family: str, msg: str) -> dict | None:
    """줄 하나의 뜻. 쓰지 않는 줄이면 None. '_method' 는 안에서만 쓰고 묶음에 넣지 않는다."""
    if family == "ssh":
        if m := _SSH_FAIL.fullmatch(msg):
            unknown = bool(m[1])
            return {"kind": "SSH_FAIL", "unknown_user": unknown, "account": None if unknown else m[2], "addr": _addr(m[3])}
        if m := _SSH_OK.fullmatch(msg):
            return {"kind": "SSH_OK", "account": m[2], "addr": _addr(m[3]), "_method": m[1]}
    elif family == "chkpwd":
        if m := _CHKPWD.fullmatch(msg):
            return {"kind": "LOCAL_PW_FAIL", "target": m[1]}
    elif family == "sudo":
        if m := _SUDO_RUN.fullmatch(msg):
            prog = (m[3].split() or [""])[0]
            return {"kind": "SUDO_RUN", "account": m[1], "target": m[2], "program": prog[:200] if prog.startswith("/") else None}
        if m := _SUDO_FAIL.fullmatch(msg):
            return {"kind": "SUDO_FAIL", "account": m[1]}
    elif family == "su":
        if m := _SU_FAIL.fullmatch(msg):
            return {"kind": "SU_FAIL", "account": m[2], "target": m[1]}
        if m := _SU_OK.fullmatch(msg):
            return {"kind": "SU_OK", "account": m[2], "target": m[1]}
    elif family == "shadow":
        if m := _NEW_USER.fullmatch(msg):
            return {"kind": "ACCOUNT_NEW", "account": m[1]}
        if m := _DEL_USER.fullmatch(msg):
            return {"kind": "ACCOUNT_DEL", "account": m[1]}
        for kind, pats in (("GROUP_ADD", _GROUP_ADD), ("GROUP_DEL", _GROUP_DEL)):
            for p in pats:
                if m := p.fullmatch(msg):
                    return {"kind": kind, "account": m[1], "group": m[2]}
    return None


def genuine(family: str, row: dict) -> bool | None:
    """True 진짜(경로까지 확인) · False 진짜로 보이나 경로가 비어 확인 안 됨 · None 가짜."""
    names, paths, as_root = FAMILY[family]
    exe = row.get("_EXE")
    if as_root and row.get("_UID") != "0":
        return None
    if exe:
        return True if str(exe).removesuffix(" (deleted)") in paths else None      # 업데이트 직후에는 ' (deleted)' 가 붙는다
    comm = row.get("_COMM")
    return False if comm in names or (comm is None and as_root) else None


def _message(v) -> str | None:
    if isinstance(v, str):
        return v
    if isinstance(v, list) and v and all(isinstance(x, int) and 0 <= x < 256 for x in v):     # UTF-8 이 아닌 글자가 있으면 숫자 목록으로 온다
        return bytes(v).decode("utf-8", "replace")
    return None


def _line(raw: bytes) -> dict | None:
    """journald 항목 하나(필요한 위치 칸까지 확인). 이상하면 None."""
    try:
        d = json.loads(raw)
        if not isinstance(d, dict) or not CURSOR_RE.fullmatch(d["__CURSOR"]) or not HEX32.fullmatch(d["_BOOT_ID"]):
            return None
        d["_wall"], d["_mono"] = int(d["__REALTIME_TIMESTAMP"]), int(d["__MONOTONIC_TIMESTAMP"])
        d["_seq_id"], d["_seq"] = d["__CURSOR"][2:34], int(d["__CURSOR"].split(";")[1][2:], 16)
        return d if 0 < d["_wall"] < 10**16 and 0 <= d["_mono"] < 10**16 else None
    except (ValueError, KeyError, TypeError, RecursionError):
        return None


def build(raw: bytes, *, host: str, cursor_in: str | None, mac_before: dt.datetime, mac_after: dt.datetime,
          own_addr: str | None) -> dict:
    """logread 출력 전체 → 묶음. own_addr 는 수집기(맥)가 VM 에 접속할 때 쓰는 주소."""
    rows = raw.split(b"\n")
    if rows and rows[-1] == b"":
        rows.pop()
    try:
        head, end = json.loads(rows[0]), json.loads(rows[-1])
    except (ValueError, IndexError):
        raise BadRead("no_end_line") from None
    if not isinstance(head, dict) or not isinstance(end, dict) or head.get("secdb_logread") != 1 or end.get("secdb_logread_end") != 1:
        raise BadRead("no_end_line")
    if end.get("status") != "ok":
        raise BadRead("vm_" + (re.sub(r"[^a-z0-9_]", "", str(end.get("reason")).lower())[:30] or "error"))
    body = rows[1:-1]
    if end.get("lines") != len(body):
        raise BadRead("line_count_mismatch")
    boot, vm_now = head.get("boot_id"), head.get("vm_now_usec")
    if not isinstance(boot, str) or not HEX32.fullmatch(boot) or type(vm_now) is not int:
        raise BadRead("bad_header")

    n = {"n_ignored": 0, "n_own": 0, "n_forged": 0, "n_dropped": 0}
    out, seq_max, cursor_out, last = [], {}, None, None
    for r in body:
        d = _line(r)
        if d is None:
            n["n_dropped"] += 1
            continue
        cursor_out = d["__CURSOR"]
        seq_max[d["_seq_id"]] = max(seq_max.get(d["_seq_id"], 0), d["_seq"])
        if d["_BOOT_ID"] == boot:
            last = d
        msg, ident = _message(d.get("MESSAGE")), d.get("SYSLOG_IDENTIFIER")
        if msg is None or not isinstance(ident, str):
            n["n_dropped"] += 1
            continue
        fam = _BY_NAME.get(ident)
        v = classify(fam, msg) if fam else None
        if v is None:
            n["n_ignored"] += 1
            continue
        ok = genuine(fam, d)
        if ok is None:
            n["n_forged"] += 1
            continue
        gid = d.get("_GID") if str(d.get("_GID")).isdigit() else None
        if v["kind"] == "LOCAL_PW_FAIL" and (gid is None or int(gid) == 0):      # SSH(·콘솔 로그인)의 실패 — SSH 는 'Failed password' 로 센다
            n["n_ignored"] += 1
            continue
        method = v.pop("_method", None)
        if v["kind"] == "SSH_OK" and v["account"] == OWN_ACCOUNT and method == "publickey" and own_addr and v["addr"] == own_addr:
            n["n_own"] += 1                       # 다른 주소에서 온 것과 실패한 것은 빼지 않는다
            continue
        out.append({"seq_id": d["_seq_id"], "seq": d["_seq"], "boot": d["_BOOT_ID"], "mono": d["_mono"], "wall": d["_wall"],
                    "gid": gid, "exe_confirmed": ok, **v})

    # 지금의 monotonic: 머리에는 벽시계만 있으므로 마지막 줄(보통 방금 우리가 접속한 줄)의 벽시계−monotonic 으로 바꾼다.
    # 그 줄이 1분보다 오래됐으면 그 사이 벽시계를 맞췄을 수 있어 쓰지 않는다(범위가 넓어질 뿐 틀리지는 않음)
    mono_now = None
    if last is not None and -5_000_000 <= vm_now - last["_wall"] <= 60_000_000:
        mono_now = last["_mono"] + max(vm_now - last["_wall"], 0)
    iso = lambda t: t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")  # noqa: E731
    return {"format": 1, "host": host, "mac_before": iso(mac_before), "mac_after": iso(mac_after), "vm_now_usec": vm_now,
            "boot_id": boot, "mono_now": mono_now, "cursor_in": cursor_in, "cursor_found": head.get("cursor_found"),
            "truncated": end.get("truncated") is not None, "cursor_out": cursor_out, "n_lines": len(body), **n,
            "seq_max": {k: str(v) for k, v in seq_max.items()}, "lines": out}
