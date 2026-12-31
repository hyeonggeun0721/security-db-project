"""
awake_clock.py — "깨어 있던 시간" 재기 (3-4B). 헬스체크가 짧은 주기 잡의 밀림을 잠든 시간을 빼고 판정하는 데 쓴다.

왜: 맥이 잠들면 컨테이너의 잡도 멈춘다. 벽시계로만 재면 잠깐씩 자는 동안 매시간 잡이 한두 번 빠져 거짓 고장 알림이 온다.
    잡 기록의 공백으로 잠을 짐작하는 방법(1-6)은 맥이 자는 중에도 잠깐씩 깨는(DarkWake) 날에는 틀린다.
어떻게: CLOCK_MONOTONIC 은 잠든 동안 멈춘다(Docker VM 도 함께 멈춤 — 2026-12-31 실측: 벽시계 172시간 동안 61시간).
    supercronic 의 예약도 이 시계로 돈다. 2분마다 도는 alert_poller 와 헬스체크가 "벽시계·이 시계·부팅 번호" 한 줄을 남기고,
    두 줄 사이에 이 시계가 간 만큼만 깨어 있던 시간으로 센다.
모르면 짧게 보지 않는다: 기록이 없는 구간은 벽시계 그대로 센다(고장을 숨기지 않는 쪽).
"""
import fcntl
import os
import sys
import time
from pathlib import Path

DEFAULT_FILE = Path(__file__).resolve().parent.parent / "logs" / "awake_clock.tsv"
KEEP_SEC = 3 * 86400
TRIM_BYTES = 400_000


def path():
    return Path(os.environ.get("AWAKE_CLOCK_FILE") or DEFAULT_FILE)


def read_clock():
    """(벽시계 초, 잠들면 멈추는 시계 초, 부팅 번호)"""
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        boot = "-"
    return time.time(), time.clock_gettime(time.CLOCK_MONOTONIC), boot


def parse(text):
    out = []
    for ln in text.splitlines():
        f = ln.split("\t")
        try:
            if len(f) == 3 and f[2]:
                out.append((float(f[0]), float(f[1]), f[2]))
        except ValueError:
            continue                       # 쓰다가 끊긴 줄
    return out


def load(p=None):
    try:
        return parse(Path(p or path()).read_text(encoding="utf-8"))
    except OSError:
        return []


def sample(p=None, clock=None):
    """지금 시계를 한 줄 남긴다. 실패해도 부른 잡을 멈추지 않는다(그 구간은 벽시계로 세게 될 뿐)."""
    try:
        w, m, boot = clock or read_clock()
        with open(p or path(), "a+", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            if f.tell() > TRIM_BYTES:
                f.seek(0)
                keep = [s for s in parse(f.read()) if s[0] >= w - KEEP_SEC]
                f.seek(0)
                f.truncate()
                f.writelines(f"{a:.0f}\t{b:.0f}\t{c}\n" for a, b, c in keep)
            f.write(f"{w:.0f}\t{m:.0f}\t{boot}\n")
    except OSError as e:
        print(f"awake_clock: 기록 못 함({type(e).__name__})", file=sys.stderr)


def awake_seconds(samples, since, now):
    """since(벽시계 초)부터 now(read_clock 값)까지 깨어 있던 초. 확실하지 않으면 길게 잡고, 벽시계보다 길 수는 없다."""
    pts = [s for s in samples if s[0] <= now[0]] + [now]
    if since >= now[0]:
        return 0.0
    total = max(pts[0][0] - since, 0.0)    # 첫 기록보다 앞은 모른다 → 벽시계
    for (w0, m0, b0), (w1, m1, b1) in zip(pts, pts[1:]):
        wall = w1 - max(w0, since)
        if wall <= 0:
            continue
        # 부팅이 바뀌었으면 새로 켜진 뒤의 시간만(꺼져 있던 동안에는 잡도 돌 수 없다)
        ran = m1 - m0 if b0 == b1 and m1 >= m0 else m1
        total += min(ran, wall)
    return min(total, now[0] - since)
