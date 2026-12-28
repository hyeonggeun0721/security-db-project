#!/usr/bin/env python3
"""
docker_watch.py — Docker 바깥(맥 launchd)에서 컨테이너 운영을 지켜보는 감시 (1-5, 5분 주기)

배경: 헬스체크(healthcheck.py)는 스케줄러 컨테이너 안에서 돈다. Docker Desktop 이 멈추거나 스케줄러가 죽으면
  헬스체크와 알림도 함께 멈춘다. 이 스크립트는 Docker 밖(맥 launchd: com.security-db.dockerwatch)에서
  그 상황을 알린다. **알리기만 한다 — 컨테이너나 Docker 를 자동으로 재시작하지 않는다.**

■ 점검 항목 (OK / WARN / FAIL / SKIP + 사유)
  docker      `docker info` 가 제한시간(DOCKER_TIMEOUT) 안에 응답
  containers  db·backup·scheduler·api 가 running, 헬스체크가 있는 컨테이너는 healthy.
              dashboard 는 2-6 부터 **평소에 꺼 둔다**(compose profile) — 꺼져 있거나 없으면 정상, 켜져 있을 때만 healthy 확인
  scheduler   job_runs 의 마지막 alertpoll(2분 주기)이 10분 안 — 스케줄러가 실제로 잡을 돌리는지
              (컨테이너 db 127.0.0.1:5434, svc_healthcheck 읽기 전용, sslmode=verify-full)
  disk        맥 디스크 여유: 20GB 미만 WARN, 10GB 미만 FAIL(위험). GB = 10^9 바이트
  Docker 가 응답하지 않으면 containers·scheduler 는 SKIP(원인 하나로 알림 셋이 가지 않게).

■ 알림 — healthcheck.py 의 방식 재사용
  맥 팝업 + Discord(alert_notifier.notify). 같은 점검이 계속 나쁘면 하루 1번, 더 나빠지면(WARN→FAIL) 그때 한 번 더,
  OK 로 돌아오면 '복구됨' 1번. 잠자기 유예: 깨어난 지 30분 미만이면 scheduler 신선도는 SKIP
  (잠자는 동안 Docker VM 도 멈춰 alertpoll 이 밀린다 — 1-3·1-4 에서 관찰).
  상태 파일 logs/dockerwatch_state.json, 한 줄 로그 logs/dockerwatch.log (DB 가 아니라 파일 — Docker 가 죽어도 기록).

사용:
  python scripts/docker_watch.py              # 점검 + 알림 + 상태·로그
  python scripts/docker_watch.py --dry-run    # 결과만 출력
  (시험은 --state-file / --log-file 을 임시 경로로. DOCKER_WATCH_CONTAINERS 로 감시 대상 이름을 바꿀 수 있다)
환경변수: DOCKER_WATCH_CONTAINERS(쉼표 구분), DOCKER_BIN, DISCORD_WEBHOOK_URL_FILE, PGPASSFILE 등 libpq 변수
종료코드: FAIL 이 없으면 0, 하나라도 있으면 1 (WARN 만이면 0).
"""
import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from alert_notifier import notify  # noqa: E402
import db_target_guard  # noqa: E402
from healthcheck import (CheckResult, _health_logger, awake_duration, fmt_td,  # noqa: E402
                         in_wake_grace, load_state, save_state)

PROJ = Path(__file__).resolve().parent.parent
DEFAULT_STATE_FILE = PROJ / "logs" / "dockerwatch_state.json"
DEFAULT_LOG_FILE = PROJ / "logs" / "dockerwatch.log"

DEFAULT_CONTAINERS = ("security-db-postgres", "security-db-backup", "security-db-scheduler", "security-db-dashboard",
                      "security-db-api")
# 2-6B: 평소 꺼 두는 것 — 꺼짐·없음은 장애가 아니다. 켜져 있으면 다른 것과 같이 본다
OPTIONAL_CONTAINERS = ("security-db-dashboard",)
DOCKER_TIMEOUT = 20                         # 초. Docker Desktop 이 멈추면 CLI 가 무한정 기다린다
ALERTPOLL_MAX_AGE = dt.timedelta(minutes=10)
GB = 1_000_000_000
DISK_WARN = 20 * GB
DISK_FAIL = 10 * GB
DISK_PATH = "/System/Volumes/Data" if os.path.isdir("/System/Volumes/Data") else "/"

RANK = {"OK": 0, "WARN": 1, "FAIL": 2}


def docker_bin():
    for c in (os.environ.get("DOCKER_BIN"), shutil.which("docker"), "/usr/local/bin/docker",
              "/Applications/Docker.app/Contents/Resources/bin/docker"):
        if c and os.path.exists(c):
            return c
    return "docker"


def run_docker(args, timeout=DOCKER_TIMEOUT):
    """(returncode, stdout, stderr). 시간 초과는 rc=124, 실행 파일 없음은 rc=127."""
    try:
        p = subprocess.run([docker_bin(), *args], capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"{timeout}초 안에 응답 없음"
    except FileNotFoundError:
        return 127, "", "docker CLI 없음"


# --- 판정 (순수 함수 — tests/test_docker_watch.py 가 가짜 입력으로 시험) ---------------------
def eval_docker(rc, out, err):
    if rc == 0 and out.strip():
        return CheckResult("docker", "OK", f"Docker 응답 (서버 {out.strip()})")
    first = (err or out).strip().splitlines()
    return CheckResult("docker", "FAIL", f"Docker 응답 없음 (rc={rc}: {first[0][:150] if first else '출력 없음'})")


def eval_containers(inspected, expected, optional=OPTIONAL_CONTAINERS):
    """inspected: docker inspect JSON 목록(없는 컨테이너는 빠져 있음). expected: 감시할 이름들.
    optional: 평소 꺼 두는 컨테이너 — 없거나 running 이 아니면 '꺼짐'으로만 적고, running 일 때만 healthy 를 본다."""
    by_name = {c.get("Name", "").lstrip("/"): c for c in inspected}
    bad, ok, off = [], [], []
    for name in expected:
        c = by_name.get(name)
        st = (c or {}).get("State") or {}
        status = st.get("Status", "?")
        if name in optional and (c is None or status != "running"):
            off.append(name)
            continue
        if c is None:
            bad.append(f"{name} 없음")
            continue
        health = (st.get("Health") or {}).get("Status")
        if status != "running":
            bad.append(f"{name} {status}" + (f"(exit {st.get('ExitCode')})" if status == "exited" else ""))
        elif health not in (None, "healthy"):
            bad.append(f"{name} {health}")
        else:
            ok.append(name)
    if bad:
        return CheckResult("containers", "FAIL", ", ".join(bad))
    tail = f", 꺼 둠: {', '.join(n.removeprefix('security-db-') for n in off)}" if off else ""
    return CheckResult("containers", "OK", f"{len(ok)}개 실행 중(헬스체크 있는 것은 healthy){tail}")


def eval_scheduler(last_alertpoll, now, awake_for=None, err=None):
    if err:
        return CheckResult("scheduler", "FAIL", f"job_runs 조회 실패: {err}")
    if last_alertpoll is None:
        return CheckResult("scheduler", "FAIL", "alertpoll 실행 기록 없음")
    age = now - last_alertpoll
    if age <= ALERTPOLL_MAX_AGE:
        return CheckResult("scheduler", "OK", f"마지막 alertpoll {fmt_td(age)} 전")
    if in_wake_grace(awake_for):
        return CheckResult("scheduler", "SKIP",
                           f"마지막 alertpoll {fmt_td(age)} 전이지만 깨어난 지 {fmt_td(awake_for)} — 밀린 잡 대기")
    return CheckResult("scheduler", "FAIL", f"마지막 alertpoll {fmt_td(age)} 전 (기준 {fmt_td(ALERTPOLL_MAX_AGE)})")


def eval_disk(free_bytes):
    gb = free_bytes / GB
    if free_bytes < DISK_FAIL:
        return CheckResult("disk", "FAIL", f"디스크 여유 {gb:.1f}GB — 위험(10GB 미만)")
    if free_bytes < DISK_WARN:
        return CheckResult("disk", "WARN", f"디스크 여유 {gb:.1f}GB — 경고(20GB 미만)")
    return CheckResult("disk", "OK", f"디스크 여유 {gb:.1f}GB")


def decide(prev, status, today):
    """
    (action, new_state). action: 'ALERT' | 'RECOVERED' | None   — healthcheck.decide 에 WARN 단계를 더한 것
      WARN/FAIL : 오늘 아직 안 알렸거나, 오늘 알린 것보다 나빠졌으면(WARN→FAIL) 알림
      OK        : 직전이 WARN/FAIL 이면 '복구됨' 한 번
      SKIP      : 판정 보류 — 상태 그대로
    """
    prev = prev or {"status": "OK", "last_alert": None}
    if status == "SKIP":
        return None, prev
    if status in ("WARN", "FAIL"):
        worse = RANK[status] > RANK.get(prev.get("status"), 0)
        if prev.get("last_alert") == today and not worse:
            return None, {"status": status, "last_alert": today}
        return "ALERT", {"status": status, "last_alert": today}
    if prev.get("status") in ("WARN", "FAIL"):
        return "RECOVERED", {"status": "OK", "last_alert": None}
    return None, {"status": "OK", "last_alert": None}


# --- 수집 ---------------------------------------------------------------------------------
def last_alertpoll():
    """(마지막 alertpoll 종료 시각 | None, 오류 문자열 | None)."""
    try:
        import psycopg2
        conn = psycopg2.connect(dbname=os.environ.get("PGDATABASE", "security_db"),
                                user=os.environ.get("DOCKER_WATCH_DB_USER", "svc_healthcheck"),
                                connect_timeout=5, options="-c statement_timeout=10000")
    except Exception as e:
        return None, (str(e).strip().splitlines() or [type(e).__name__])[0][:150]
    try:
        cur = conn.cursor()
        cur.execute("SELECT max(finished_at) FROM job_runs WHERE job = 'alertpoll'")
        return cur.fetchone()[0], None
    except Exception as e:
        return None, (str(e).strip().splitlines() or [type(e).__name__])[0][:150]
    finally:
        conn.close()


def run_checks(now, containers):
    results = []
    rc, out, err = run_docker(["info", "--format", "{{.ServerVersion}}"])
    d = eval_docker(rc, out, err)
    results.append(d)
    if d.status == "OK":
        rc, out, err = run_docker(["inspect", *containers])
        try:
            inspected = json.loads(out) if out.strip() else []   # 없는 이름이 있으면 rc=1 이지만 나머지는 나온다
        except ValueError:
            inspected = []
        results.append(eval_containers(inspected, containers))
        ts, qerr = last_alertpoll()
        results.append(eval_scheduler(ts, now, awake_duration(now), qerr))
    else:
        results.append(CheckResult("containers", "SKIP", "Docker 응답 없음"))
        results.append(CheckResult("scheduler", "SKIP", "Docker 응답 없음"))
    results.append(eval_disk(shutil.disk_usage(DISK_PATH).free))
    return results


def main():
    ap = argparse.ArgumentParser(description="Docker 바깥 감시 (알림만, 자동 재시작 없음)")
    ap.add_argument("--dry-run", action="store_true", help="알림·상태파일·로그 기록 없이 결과만 출력")
    ap.add_argument("--state-file", default=str(DEFAULT_STATE_FILE))
    ap.add_argument("--log-file", default=str(DEFAULT_LOG_FILE))
    a = ap.parse_args()

    why = db_target_guard.refusal(None, os.environ.get("DOCKER_WATCH_DB_USER", "svc_healthcheck"))
    if why:
        print(f"거부: {why}", file=sys.stderr)        # 점검·알림·상태 기록 없이 끝낸다
        return 2
    containers = tuple(c.strip() for c in os.environ.get("DOCKER_WATCH_CONTAINERS", "").split(",") if c.strip()) \
        or DEFAULT_CONTAINERS
    now = dt.datetime.now().astimezone()
    results = run_checks(now, containers)
    for r in results:
        print(f"  {r.status:<4}  {r.name:<10} {r.reason}")
    fails = [r for r in results if r.status == "FAIL"]
    if a.dry_run:
        print(f"[dry-run] FAIL {len(fails)}건 — 알림/상태 기록 안 함")
        return 1 if fails else 0

    state = load_state(a.state_file)
    today = now.date().isoformat()
    alert, recovered = [], []
    for r in results:
        action, state[r.name] = decide(state.get(r.name), r.status, today)
        if action == "ALERT":
            alert.append(r)
        elif action == "RECOVERED":
            recovered.append(r)
    if alert:
        level = "위험" if any(r.status == "FAIL" for r in alert) else "경고"
        notify(f"🚨 security_db 바깥 감시 — {level} {len(alert)}건",
               "\n".join(f"[{r.name}] {r.status} {r.reason}" for r in alert),
               subtitle=", ".join(r.name for r in alert))
    if recovered:
        notify(f"✅ security_db 바깥 감시 — 복구됨 {len(recovered)}건",
               "\n".join(f"[{r.name}] {r.reason}" for r in recovered),
               subtitle=", ".join(r.name for r in recovered))
    save_state(a.state_file, state)

    worst = max((RANK.get(r.status, 0) for r in results), default=0)
    summary = " ".join(f"{r.name}={r.status}" for r in results)
    line = (f"{now:%Y-%m-%d %H:%M:%S}  {('OK  ', 'WARN', 'FAIL')[worst]}  {summary}  "
            f"| 알림 {len(alert)} 복구 {len(recovered)}")
    bad = [r for r in results if r.status in ("WARN", "FAIL")]
    if bad:
        line += "  | " + "; ".join(f"{r.name}: {r.reason}" for r in bad)
    _health_logger(a.log_file).info(line)
    print(line)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
