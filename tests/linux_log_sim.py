"""3-4A 시험용 가짜 VM: 저널 줄을 만들고 logread 와 같은 모양으로 내보낸다. 실제 시간·꺼진 시간·잠든 시간·벽시계를 따로 흘린다."""
import datetime as dt
import json
import secrets

import linux_log_parse as parse

UTC = dt.timezone.utc
EXE = {"sshd-session": "/usr/lib/openssh/sshd-session", "unix_chkpwd": "/usr/sbin/unix_chkpwd", "sudo": "/usr/lib/cargo/bin/sudo",
       "su": "/usr/bin/su", "useradd": "/usr/sbin/useradd", "usermod": "/usr/sbin/usermod", "gpasswd": "/usr/bin/gpasswd"}
MAC = "192.0.2.10"


class VM:
    """real = 실제로 흐른 초(시험 시작 = 0). 수집할 때마다 '실제 지금' 에 맞추고, DB 에 있던 추정 시각은 그만큼 뒤로 민다."""

    def __init__(self):
        self.real, self.mono, self.offset = 0.0, 100.0, 0.0       # offset = 벽시계 − 실제
        self.seq_id, self.boot, self.seq = secrets.token_hex(16), secrets.token_hex(16), 0
        self.rows, self.last_real = [], None

    # ---- 시간
    def wait(self, sec):
        self.real += sec
        self.mono += sec

    def sleep(self, sec):
        """맥이 잠듦: VM 의 벽시계와 monotonic 이 함께 멈춘다."""
        self.real += sec
        self.offset -= sec

    def set_clock(self):
        self.offset = 0.0

    def reboot(self, off=20):
        self.real += off
        self.boot, self.mono, self.offset = secrets.token_hex(16), 5.0, 0.0

    # ---- 줄
    def log(self, ident, msg, uid=0, gid=0, exe="auto", comm=None, **kw):
        self.seq += 1
        self.wait(0.001)
        mono = int(self.mono * 1e6)
        r = {"__CURSOR": f"s={self.seq_id};i={self.seq:x};b={self.boot};m={mono:x};t=1;x={secrets.token_hex(8)}",
             "_at": self.real + self.offset, "__MONOTONIC_TIMESTAMP": str(mono), "_BOOT_ID": self.boot,
             "SYSLOG_IDENTIFIER": ident, "_COMM": comm or ident, "_UID": str(uid), "_GID": str(gid), "MESSAGE": msg}
        exe = EXE.get(ident) if exe == "auto" else exe
        if exe:
            r["_EXE"] = exe
        self.rows.append(r | kw)

    def ssh_fail(self, addr="198.51.100.7", user="user1", n=1, every=10):
        for _ in range(n):
            self.log("unix_chkpwd", f"password check failed for user ({user})")
            self.log("sshd-session", f"Failed password for {user} from {addr} port 40000 ssh2")
            self.wait(every)

    def ssh_ok(self, addr="198.51.100.7", user="user1"):
        self.log("sshd-session", f"Accepted password for {user} from {addr} port 40000 ssh2")

    def sudo_fail(self, gid=1000, n=1, every=5):
        for i in range(n):
            self.log("unix_chkpwd", "password check failed for user (user1)", gid=gid, exe=None if i % 3 else "auto")
            self.wait(every)

    def own(self):
        self.log("sshd-session", f"Accepted publickey for secdb-logread from {MAC} port 50000 ssh2: ED25519 SHA256:x")

    # ---- 읽기
    def read(self, cursor=None, max_lines=5000):
        self.own()
        i = next((k + 1 for k, r in enumerate(self.rows) if r["__CURSOR"] == cursor), None) if cursor else None
        found = None if not cursor else i is not None
        rows = self.rows[i or 0:]
        cut = rows[:max_lines]
        epoch = dt.datetime.now(UTC).timestamp() - self.real              # 지금 = self.real. 벽시계 값은 내보낼 때 정한다
        body = [json.dumps({k: v for k, v in r.items() if k != "_at"} | ({"__REALTIME_TIMESTAMP": str(int((epoch + r["_at"]) * 1e6))} if "_at" in r else {}))
                for r in cut]
        head = {"secdb_logread": 1, "vm_now_usec": int((epoch + self.real + self.offset + 0.05) * 1e6), "boot_id": self.boot,
                "cursor_found": found, "max_lines": max_lines}
        end = {"secdb_logread_end": 1, "status": "ok", "reason": None, "journalctl_exit": 0, "lines": len(body),
               "bytes": sum(len(b) + 1 for b in body), "truncated": "lines" if len(cut) < len(rows) else None}
        return ("\n".join([json.dumps(head), *body, json.dumps(end)]) + "\n").encode()

    def build(self, cursor=None, max_lines=5000):
        raw = self.read(cursor, max_lines)
        now = dt.datetime.now(UTC)
        return parse.build(raw, host="edr-victim", cursor_in=cursor, mac_before=now - dt.timedelta(seconds=0.3), mac_after=now, own_addr=MAC)


def call(cur, sql, args):
    cur.execute("SET LOCAL ROLE svc_linux_log")
    cur.execute(sql, args)
    out = cur.fetchone()[0]
    cur.execute("RESET ROLE")
    return out


def collect(cur, vm, max_lines=5000, change=None):
    """한 번 수집(끝까지). 앞 수집 뒤 흐른 실제 시간만큼 DB 의 맥 시각 기준값을 과거로 민다(시험이 몇 시간을 기다릴 수 없으므로)."""
    if vm.last_real is not None and vm.real > vm.last_real:
        age(cur, vm.real - vm.last_real)
    vm.last_real = vm.real
    total = {"stored": 0, "events": 0, "rounds": 0}
    while True:
        cursor = call(cur, "SELECT fn_linux_log_begin(%s)", ("edr-victim",))["cursor"]
        b = vm.build(cursor, max_lines)
        if change:
            change(b)
        r = call(cur, "SELECT fn_linux_log_import(%s::jsonb)", (json.dumps(b),))
        total["stored"] += r["stored"]
        total["events"] += r["events"]
        total["rounds"] += 1
        if not b["truncated"]:
            return total


def age(cur, sec):
    cur.execute("UPDATE linux_auth_lines SET logged_at = logged_at - make_interval(secs => %s), earliest_at = earliest_at - make_interval(secs => %s), latest_at = latest_at - make_interval(secs => %s)", (sec, sec, sec))
    cur.execute("UPDATE linux_log_state SET ref_at = ref_at - make_interval(secs => %s)", (sec,))
    cur.execute("""UPDATE linux_auth_streaks s SET
        last_line = (SELECT s.last_line || jsonb_build_object('lo', l.earliest_at, 'hi', l.latest_at) FROM linux_auth_lines l WHERE l.line_id = (s.last_line->>'id')::bigint),
        recent = (SELECT coalesce(jsonb_agg(q.x || jsonb_build_object('lo', l.earliest_at, 'hi', l.latest_at) ORDER BY q.o), '[]')
                  FROM jsonb_array_elements(s.recent) WITH ORDINALITY q(x, o) JOIN linux_auth_lines l ON l.line_id = (q.x->>'id')::bigint)
        WHERE s.last_line IS NOT NULL""")


def events(cur, full=False):
    cur.execute("SELECT le.rule, le.key, e.event_type, e.severity, le.n_lines, le.time_uncertain, le.event_id "
                "FROM linux_auth_events le JOIN security_events e USING (event_id) ORDER BY le.rule, le.key, le.event_id")
    rows = cur.fetchall()
    return rows if full else [(r[0], r[4], r[5]) for r in rows]
