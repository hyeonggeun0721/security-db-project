#!/usr/bin/env python3
"""
collect_samples.py — 3-4준비 로그 표본을 남긴다. **edr-victim 에서 root 로만.** 맥의 scripts/vm_collect_samples.sh 가 복사·실행한다.

하는 일: 임시 계정 secdbtest 를 만들어 한두 번씩만 해 보고, 끝나면(실패·Ctrl+C·접속 끊김이어도) 계정·그룹·홈 폴더를 지운다.
  1 계정 만들기  2 권한 없는 sudo 2번  3 su 실패·성공  4 sudo 그룹에 넣기·빼기(usermod·gpasswd)
  5 일반 사용자의 logger 가짜 줄(이름만 / 신원 칸까지 꾸미기 / 프로그램 이름까지 꾸미기)  6 계정 지우기
- 비밀번호는 메모리에서 무작위로 만들고 표준 입력·터미널로만 넘긴다. 출력·파일·명령 인자에 남기지 않는다
  (계정이 있는 동안 /etc/shadow 에 해시만 있고, 지우기 전에 해시도 비워 /etc/shadow- 사본에도 남지 않게 한다).
- 다른 계정, sudo·SSH·auditd 설정, edr-agent 는 건드리지 않는다. 계정 파일이 시작 전과 같은지 끝에 비교한다.
- 끝에 auditd 가 무엇을 남겼는지 **읽기만** 한다(규칙 목록, secdbtest 의 기록). 설정은 바꾸지 않는다.
- 화면에 낸 내용을 --out 파일에도 적는다(맥이 받아 간 뒤 지움). 여기에도 비밀번호는 없다.
- 강제 종료(kill -9)·전원 꺼짐으로 남았으면: sudo python3 collect_samples.py --cleanup
"""
import hashlib, os, pty, pwd, grp, re, secrets, select, shutil, signal, socket, subprocess, sys, time

NAME, HOME, TAG = "secdbtest", "/home/secdbtest", "secdb log sample (temporary)"
FAKE_IP = "203.0.113.9"                      # 문서용 주소(TEST-NET-3). 실제로 쓰이지 않는다
FILES = ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/subuid", "/etc/subgid"]
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "TERM": "dumb"}
PW = secrets.token_urlsafe(24)
OUT = []


def say(msg):
    msg = str(msg).replace(PW, "[가림]")
    OUT.append(msg)
    try:
        print(msg, flush=True)
    except OSError:
        pass                                 # 접속이 끊겨 화면이 없어도 정리는 계속한다


def run(*cmd, data=None, check=True):
    r = subprocess.run(cmd, input=data, text=True, capture_output=True, env=ENV, timeout=30)
    if check and r.returncode:
        raise RuntimeError(f"{cmd[0]} 종료 코드 {r.returncode}: {r.stderr.strip()[:200]}")
    return r


def as_user(cmd, answers=(), want=None):
    """secdbtest 권한으로 새 터미널에서 실행. 비밀번호 물음이 나올 때마다 answers 를 하나씩 넣고, 다 쓰면 Ctrl+C."""
    u = pwd.getpwnam(NAME)
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.initgroups(NAME, u.pw_gid); os.setgid(u.pw_gid); os.setuid(u.pw_uid); os.chdir(HOME)
            for s in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                signal.signal(s, signal.SIG_DFL)
            os.execve(cmd[0], cmd, {**ENV, "HOME": HOME, "USER": NAME, "LOGNAME": NAME, "SHELL": "/bin/bash"})
        finally:
            os._exit(127)
    out, seen, left, rc, end = "", 0, list(answers), None, time.time() + 25
    try:
        while time.time() < end:
            if select.select([fd], [], [], 0.2)[0]:
                try:
                    b = os.read(fd, 4096)
                except OSError:
                    b = b""
                if not b:
                    break
                out += b.decode("utf-8", "replace")
                n = len(re.findall(r"(?i)password[^\n]*:", out))
                if n > seen:
                    seen = n
                    time.sleep(0.4)          # 화면 표시(echo)가 꺼진 뒤에 넣는다
                    os.write(fd, (left.pop(0) + "\n").encode() if left else b"\x03")
        end = time.time() + 5
        while rc is None and time.time() < end:
            p, st = os.waitpid(pid, os.WNOHANG)
            rc = os.waitstatus_to_exitcode(st) if p else None
            time.sleep(0.05)
    finally:
        if rc is None:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            os.waitpid(pid, 0)
        os.close(fd)
    text = " / ".join(x.strip() for x in out.splitlines() if x.strip())
    say(f"    종료 코드 {rc} | {text[:220]}")
    if rc is None:
        raise RuntimeError("시간 안에 끝나지 않음")
    if want and not want(rc):
        raise RuntimeError(f"예상과 다른 종료 코드 {rc}")


def exists():
    try:
        return pwd.getpwnam(NAME)
    except KeyError:
        return None


def has_group():
    try:
        grp.getgrnam(NAME); return True
    except KeyError:
        return False


def cleanup():
    """여러 번 불러도 된다. 이 스크립트가 만든 계정(설명 칸으로 확인)만 지운다."""
    u = exists()
    if u:
        if u.pw_gecos != TAG or u.pw_dir != HOME:
            say("중단: 이 스크립트가 만든 secdbtest 가 아니라서 지우지 않음"); return False
        for i in range(6):
            try:
                run("loginctl", "terminate-user", NAME, check=False)
            except Exception:
                pass
            try:
                run("pkill", "-KILL", "-u", str(u.pw_uid), check=False); time.sleep(0.5)
                if i == 0:
                    run("usermod", "--password", "!", NAME, check=False)
                run("userdel", "--remove", NAME, check=False)
            except Exception as e:
                say(f"    다시 시도: {type(e).__name__}")
            if not exists():
                break
            time.sleep(1)
        if not exists() and os.path.isdir(HOME) and not os.path.islink(HOME) and os.stat(HOME).st_uid == u.pw_uid:
            shutil.rmtree(HOME, ignore_errors=True)
        if not exists() and has_group():
            run("groupdel", NAME, check=False)
    ok = not exists() and not has_group() and not os.path.lexists(HOME)
    say(f">>> 정리: 계정 {'남음!' if exists() else '없음'} · 그룹 {'남음!' if has_group() else '없음'} · 홈 폴더 {'남음!' if os.path.lexists(HOME) else '없음'}")
    return ok


def digest():
    return {f: hashlib.sha256(open(f, "rb").read()).hexdigest() for f in FILES if os.path.exists(f)}


def audit_view(uid, since):
    """auditd 읽기만: 지금 규칙과, 시험 계정이 남긴 기록. 화면에는 요약, 자세한 것은 OUT 에만."""
    r = run("auditctl", "-l", check=False)
    OUT.append("--- auditctl -l\n" + (r.stdout or r.stderr)[:6000])
    kinds, lines = {}, []
    for path in ("/var/log/audit/audit.log.1", "/var/log/audit/audit.log"):
        if not os.path.exists(path):
            continue
        with open(path, errors="replace") as f:
            for l in f:
                m = re.match(r"type=(\S+) msg=audit\((\d+)", l)
                if m and int(m[2]) >= since and (re.search(rf"\b(uid|euid|auid|id)={uid}\b", l) or NAME in l):
                    kinds[m[1]] = kinds.get(m[1], 0) + 1
                    lines.append(l.strip()[:600])
    say(f">>> auditd 에 남은 시험 계정 기록: {kinds or '없음'}")
    OUT.append("--- audit 기록\n" + "\n".join(lines[:150]).replace(PW, "[가림]"))


def write_out(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w") as f:
        os.fchmod(fd, 0o644)
        f.write("\n".join(OUT) + "\n")


def main():
    if os.geteuid() != 0 or socket.gethostname() != "edr-victim":
        sys.exit("중단: edr-victim 에서 sudo 로만 실행합니다")
    if sys.argv[1:] == ["--cleanup"]:
        sys.exit(0 if cleanup() else 1)
    if exists() or has_group() or os.path.lexists(HOME):
        sys.exit("중단: secdbtest 계정·그룹·홈 폴더가 이미 있습니다. 아무것도 바꾸지 않았습니다")

    def stop(sig, _):
        raise KeyboardInterrupt(f"신호 {sig}")
    SIGS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
    for s in SIGS:
        signal.signal(s, stop)

    denied = lambda rc: rc != 0
    ok0 = lambda rc: rc == 0
    wrong = secrets.token_urlsafe(12)
    lg = "/usr/bin/logger"
    fail_line = f"Failed password for invalid user fake from {FAKE_IP} port 22 ssh2"

    def fake_plain():
        as_user([lg, "-t", "sshd-session", "-p", "auth.info", fail_line], want=ok0)
        as_user([lg, "-t", "sudo", "-p", "authpriv.notice", "pam_unix(sudo:auth): authentication failure; logname=fake uid=1000 euid=0 tty=/dev/pts/9 ruser=fake rhost=  user=fake"], want=ok0)
        as_user([lg, "-t", "useradd", "-p", "authpriv.info", "new user: name=fake, UID=4242, GID=4242, home=/home/fake, shell=/bin/sh, from=/dev/pts/9"], want=ok0)

    def fake_fields():
        as_user(["/bin/sh", "-c", "printf '%s\\n' \"$1\" SYSLOG_IDENTIFIER=sshd-session PRIORITY=6 _UID=0 _COMM=sshd-session _EXE=/usr/lib/openssh/sshd-session _SYSTEMD_UNIT=ssh.service | /usr/bin/logger --journald",
                 "sh", "MESSAGE=" + fail_line], want=ok0)

    def fake_name():
        as_user(["/bin/cp", lg, HOME + "/sshd-session"], want=ok0)
        for _ in range(2):
            as_user([HOME + "/sshd-session", "-t", "sshd-session", "-p", "auth.info", fail_line], want=ok0)

    steps = [
        ("1 계정 만들기", lambda: (run("useradd", "--create-home", "--shell", "/bin/bash", "--comment", TAG, NAME),
                              run("chpasswd", data=f"{NAME}:{PW}\n"))),
        ("2-1 권한 없는 sudo", lambda: as_user(["/usr/bin/sudo", "id"], [PW], denied)),
        ("2-2 권한 없는 sudo 한 번 더", lambda: as_user(["/usr/bin/sudo", "id"], [PW], denied)),
        ("3-1 su 실패 (root 로, 틀린 비밀번호)", lambda: as_user(["/usr/bin/su", "-", "root", "-c", "true"], [wrong], denied)),
        ("3-2 su 성공 (자기 자신으로)", lambda: as_user(["/usr/bin/su", "-", NAME, "-c", "true"], [PW], ok0)),
        ("4-1 관리자 그룹에 넣기 (usermod)", lambda: run("usermod", "-aG", "sudo", NAME)),
        ("4-2 관리자 그룹에서 빼기 (gpasswd)", lambda: run("gpasswd", "-d", NAME, "sudo")),
        ("4-3 관리자 그룹에 넣기 (gpasswd)", lambda: run("gpasswd", "-a", NAME, "sudo")),
        ("4-4 관리자 그룹에서 빼기 (gpasswd)", lambda: run("gpasswd", "-d", NAME, "sudo")),
        ("5-1 가짜 줄: 이름만 꾸밈", fake_plain),
        ("5-2 가짜 줄: 신원 칸까지 꾸밈", fake_fields),
        ("5-3 가짜 줄: 프로그램 이름까지 꾸밈", fake_name),
    ]
    before, bad, stopped, uid, t0 = digest(), [], False, None, int(time.time())
    try:
        for title, fn in steps:
            say(f"[{time.strftime('%H:%M:%S', time.gmtime())}] {title}")
            try:
                fn()
            except Exception as e:
                bad.append(title); say(f"    ❌ {type(e).__name__}: {e}")
                if title.startswith("1 "):
                    break
            time.sleep(1)
    except KeyboardInterrupt:
        stopped = True
    finally:
        for s in SIGS:
            signal.signal(s, signal.SIG_IGN)
        if stopped:
            say("중간에 멈춤 — 정리합니다")
        uid = exists().pw_uid if exists() else None
        say(f"[{time.strftime('%H:%M:%S', time.gmtime())}] 6 계정 지우기")
        cleaned = cleanup()
        after = digest()
        same = [f for f in before if before[f] == after.get(f)]
        say(f">>> 계정 파일이 시작 전과 같음: {len(same)}/{len(before)}" + ("" if len(same) == len(before) else f" — 다름: {sorted(set(before) - set(same))}"))
        left = [l for l in open("/etc/shadow-") if l.startswith(NAME + ":$")] if os.path.exists("/etc/shadow-") else []
        if left:
            say(">>> ⚠️ /etc/shadow- 사본에 해시가 남음")
    good = cleaned and not bad and not stopped and len(same) == len(before) and not left
    say("완료: 모두 됐습니다" if good else f"끝났지만 확인 필요: 안 된 단계 {bad or '없음'}, 정리 {'됨' if cleaned else '안 됨!'}")
    try:
        if uid is not None:
            audit_view(uid, t0)
    except Exception as e:
        say(f">>> auditd 읽기 못 함: {type(e).__name__}")
    if len(sys.argv) == 3 and sys.argv[1] == "--out":
        try:
            write_out(sys.argv[2])
        except OSError as e:
            say(f">>> 결과 파일 못 씀: {e}")
    sys.exit(0 if good else 1)


if __name__ == "__main__":
    main()
