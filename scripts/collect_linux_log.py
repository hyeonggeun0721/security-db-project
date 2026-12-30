#!/usr/bin/env python3
"""
collect_linux_log.py — 실습 VM edr-victim 의 로그인 로그를 읽어 DB 로 넣는다 (3-4A). 맥 전용, launchd 로 5분마다.

  DB 에 저장된 자리(커서) → SSH(강제 명령 logread, 읽기만) → 필요한 칸만 고름(linux_log_parse) → fn_linux_log_import
  - 줄 넣기·커서 옮기기·이벤트 만들기는 DB 안에서 한 트랜잭션. 끝줄이 없거나 실패면 넣지 않고 다음에 같은 자리부터 다시 읽는다.
  - 받은 원문은 파일로 남기지 않는다(sudo 줄에 명령 인자가 있을 수 있음). 출력에도 줄 내용을 찍지 않는다.
  - 한 번에 하나만(잠금), 한 번 읽기 80초·8MB 상한, 뒤에 더 있으면 20번까지 이어 읽는다.
  - VM 이 꺼져 있으면 OFF(고장 아님, 종료코드 0), 켜져 있는데 못 읽으면 ERROR(종료코드 1). 알림은 healthcheck 가 한다.

사용:  python3 scripts/collect_linux_log.py             # DB 접속 설정이 없으면 거부(db_target_guard)
       python3 scripts/collect_linux_log.py --dry-run   # 읽고 건수만 출력. DB 에는 아무것도 쓰지 않음(상태도)
환경변수(파일 경로·주소만): VM_HOST(없으면 고정한 호스트 키 파일에서 읽음), VM_PORT, VM_KEY, VM_KNOWN_HOSTS, LINUX_LOG_DIR(잠금 파일 자리), LINUX_LOG_DB_USER, SSH_BIN, PING_BIN
종료코드: 0 성공·VM 꺼짐·이미 도는 중 · 2 DB 가 묶음을 거부 · 1 그 밖의 실패
"""
import argparse
import datetime as dt
import fcntl
import json
import os
import re
import selectors
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import db_target_guard  # noqa: E402
import linux_log_parse as parse  # noqa: E402

PROJ = Path(__file__).resolve().parent.parent
HOST_NAME = "edr-victim"
VM_PORT = int(os.environ.get("VM_PORT", "22"))
KEY = os.environ.get("VM_KEY", str(PROJ / "secrets" / "linux_vm_logread_ed25519"))
KNOWN = os.environ.get("VM_KNOWN_HOSTS", str(PROJ / "secrets" / "linux_vm_known_hosts"))


def _vm_host():
    """VM 주소는 저장소에 적지 않는다: 환경변수, 없으면 고정한 호스트 키 파일의 첫 칸."""
    if os.environ.get("VM_HOST"):
        return os.environ["VM_HOST"]
    try:
        first = Path(KNOWN).read_text().split()[0]
    except (OSError, IndexError):
        return ""
    m = re.fullmatch(r"\[?([0-9A-Za-z.:-]+?)\]?(?::\d+)?", first.split(",")[0])
    return m[1] if m else ""


VM_HOST = _vm_host()
DB_NAME = os.environ.get("PGDATABASE", "security_db")
DB_USER = os.environ.get("LINUX_LOG_DB_USER") or "svc_linux_log"
READ_SEC = 80                       # logread 는 자리 확인 30초 + 읽기 30초가 상한
MAX_BYTES = 8_388_608 + 65_536      # logread 의 상한 + 머리·끝줄
MAX_ROUNDS = 20


class Off(Exception):
    """VM 이 꺼져 있음(고장 아님)."""


def say(s):
    print(f"{dt.datetime.now():%Y-%m-%d %H:%M:%S} {s}", flush=True)


def ssh_command(cursor):
    return [os.environ.get("SSH_BIN", "/usr/bin/ssh"), "-F", "/dev/null", "-T", "-p", str(VM_PORT), "-i", KEY, "-o", "IdentitiesOnly=yes",
            "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={KNOWN}", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2", "-o", "ClearAllForwardings=yes",
            f"{parse.OWN_ACCOUNT}@{VM_HOST}", *([f"cursor {cursor}"] if cursor else [])]


def own_address():
    """VM 에 접속할 때 쓰는 이 맥의 주소(보내는 것 없음 — UDP connect 는 길만 고른다)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect((VM_HOST, VM_PORT))
            return s.getsockname()[0]
        except OSError:
            return None


def answers_ping():
    try:
        return subprocess.run([os.environ.get("PING_BIN", "/sbin/ping"), "-c", "1", "-t", "2", VM_HOST],
                              capture_output=True, timeout=5).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def ssh_failure(err: str) -> str:
    """ssh 가 접속하지 못한 이유 → ERROR 이유. 꺼져 있으면 Off 를 던진다."""
    if re.search(r"host key verification failed|REMOTE HOST IDENTIFICATION", err, re.I):
        return "host_key_changed"
    if re.search(r"permission denied", err, re.I):
        return "key_rejected"
    if re.search(r"connection refused", err, re.I):
        return "ssh_refused"                        # 켜져 있는데 sshd 가 없음
    if re.search(r"timed out|no route to host|host is down|network is (unreachable|down)", err, re.I):
        if answers_ping():
            return "ssh_no_answer"                  # 켜져 있는데 SSH 만 안 됨
        raise Off
    return "ssh_failed"


def read_vm(cursor):
    """(출력, 접속 직전 시각, 첫 줄을 받은 시각). 실패는 BadRead, 꺼짐은 Off."""
    before = after = dt.datetime.now(dt.timezone.utc)
    deadline = time.monotonic() + READ_SEC
    buf = {"out": bytearray(), "err": bytearray()}
    p = subprocess.Popen(ssh_command(cursor), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout, selectors.EVENT_READ, "out")
            sel.register(p.stderr, selectors.EVENT_READ, "err")
            while sel.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    raise parse.BadRead("read_timeout")
                for key, _ in sel.select(left):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    if key.data == "out" and not buf["out"]:
                        after = dt.datetime.now(dt.timezone.utc)
                    if key.data == "out" or len(buf["err"]) < 8192:
                        buf[key.data] += chunk
                    if len(buf["out"]) > MAX_BYTES:
                        raise parse.BadRead("too_big")
        rc = p.wait(timeout=max(deadline - time.monotonic(), 1))
    except subprocess.TimeoutExpired:
        raise parse.BadRead("read_timeout") from None
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        p.stdout.close()
        p.stderr.close()
    if rc == 255:
        raise parse.BadRead(ssh_failure(buf["err"].decode("utf-8", "replace")))
    if rc != 0:
        try:
            parse.build(bytes(buf["out"]), host=HOST_NAME, cursor_in=cursor, mac_before=before, mac_after=after, own_addr=None)
        except parse.BadRead as e:
            raise parse.BadRead("vm_rejected" if rc == 2 else str(e)) from None
        raise parse.BadRead("vm_exit_code")
    return bytes(buf["out"]), before, after


def collect(call, dry_run=False):
    """call(sql, args) → 첫 칸(커밋까지). 반환: 종료코드."""
    st = call("SELECT fn_linux_log_begin(%s)", (HOST_NAME,))
    cursor, total = st["cursor"], {"stored": 0, "events": 0}
    try:
        for i in range(MAX_ROUNDS):
            raw, before, after = read_vm(cursor)
            b = parse.build(raw, host=HOST_NAME, cursor_in=cursor, mac_before=before, mac_after=after, own_addr=own_address())
            say(f"받음 {b['n_lines']}줄: 쓸 것 {len(b['lines'])} · 안 씀 {b['n_ignored']} · 수집기 접속 {b['n_own']} · "
                f"가짜 {b['n_forged']} · 버림 {b['n_dropped']}{' · 뒤에 더 있음' if b['truncated'] else ''}")
            if b["cursor_found"] is False:
                say("이어 읽을 자리가 VM 에 없음(로그가 지워지거나 돌려짐) — 빠진 구간으로 적는다")
            if dry_run:
                say("(dry-run) DB 에 넣지 않음")
                return 0
            r = call("SELECT fn_linux_log_import(%s::jsonb)", (json.dumps(b),))
            total["stored"] += r["stored"]
            total["events"] += r["events"]
            if not b["truncated"] or b["cursor_out"] is None:
                break
            cursor = b["cursor_out"]
    except Off:
        say("VM 이 꺼져 있음 — 고장 아님")
        if not dry_run:
            call("SELECT fn_linux_log_report(%s, 'OFF', 'no_answer')", (HOST_NAME,))
        return 0
    except parse.BadRead as e:
        say(f"못 읽음({e}) — 자리는 그대로, 다음에 다시 읽는다")
        if not dry_run:
            call("SELECT fn_linux_log_report(%s, 'ERROR', %s)", (HOST_NAME, str(e)))
        return 1
    say(f"끝: 저장 {total['stored']}줄, 새 이벤트 {total['events']}건")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="실습 VM 로그인 로그 수집")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    why = db_target_guard.refusal(DB_NAME, DB_USER)
    if why:
        print(f"중단: {why}", file=sys.stderr)
        return 1
    if not VM_HOST:
        print("중단: VM 주소를 모름 — 호스트 키 파일이 없거나 비었음(VM_HOST 로 줄 수 있음)", file=sys.stderr)
        return 1
    d = Path(os.environ.get("LINUX_LOG_DIR", str(PROJ / "logs" / "linux_vm")))
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(d / "collect.lock", "w") as lock:             # 프로세스가 죽으면 커널이 잠금을 푼다
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            say("이미 도는 중 — 건너뜀")
            return 0
        import psycopg2
        conn = None

        def call(sql, args):
            with conn.cursor() as cur:
                cur.execute(sql, args)
                out = cur.fetchone()[0]
            conn.commit()
            return out
        try:
            conn = psycopg2.connect(dbname=DB_NAME, user=DB_USER, connect_timeout=10)
            return collect(call, a.dry_run)
        except psycopg2.Error as e:
            if e.pgcode == "22023" and conn is not None and not conn.closed:      # 거부가 이어지면 healthcheck 가 알 수 있게
                conn.rollback()
                call("SELECT fn_linux_log_report(%s, 'ERROR', 'db_rejected')", (HOST_NAME,))
            msg = (e.diag.message_primary if e.diag else None) or (str(e).strip().splitlines() or ["DB 오류"])[0]
            print(f"{'거부' if e.pgcode == '22023' else '실패'}: {msg}", file=sys.stderr)
            return 2 if e.pgcode == "22023" else 1
        finally:
            if conn is not None:
                conn.close()


if __name__ == "__main__":
    sys.exit(main())
