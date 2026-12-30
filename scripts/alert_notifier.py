#!/usr/bin/env python3
"""
alert_notifier.py — 여러 채널로 알림을 시도하는 모듈 (+ CLI).

채널 (있는 것만, 순서대로 시도 — 하나 실패해도 다음 진행):
  1. macOS 네이티브 알림  (osascript display notification) — 맥에서만, 리눅스(컨테이너)는 자동으로 건너뜀
  2. Slack Incoming Webhook — 환경변수 SLACK_WEBHOOK_URL 있으면
  3. 이메일(SMTP)         — 환경변수 ALERT_SMTP_HOST / ALERT_SMTP_PORT / ALERT_SMTP_USER /
                             ALERT_SMTP_PASS / ALERT_SMTP_FROM / ALERT_SMTP_TO 있으면
  4. Discord 웹훅 (1-3)   — DISCORD_WEBHOOK_URL 또는 그 값을 담은 파일 경로 DISCORD_WEBHOOK_URL_FILE
                             (스케줄러 컨테이너는 compose secrets 파일). embed 1개, 전체 2000자 이내로 자름,
                             타임아웃 10초 + 429/5xx/네트워크 오류 재시도. 웹훅 URL 은 어떤 로그에도 남기지 않는다.
어떤 채널을 썼든 항상 logs/alerts.log 에 기록한다.

프로그램에서:
    from alert_notifier import notify
    channels = notify("제목", "본문", subtitle="...", url="...")   # 실제 발송된 채널 리스트 반환

CLI:
    python3 scripts/alert_notifier.py --title "T" --message "M" [--subtitle S] [--url U]
"""
import argparse
import datetime as dt
import json
import logging
import os
import smtplib
import subprocess
import sys
import time
from email.mime.text import MIMEText
from logging.handlers import RotatingFileHandler
from pathlib import Path

PROJ = Path(__file__).resolve().parent.parent
LOG_DIR = PROJ / "logs"
ALERT_LOG = LOG_DIR / "alerts.log"

# logs/alerts.log 에 항상 기록하되 무한 append 되지 않도록 5MB 씩 5개까지 회전한다
# (alerts.log, alerts.log.1 ... alerts.log.5). 라인 포맷/내용은 기존과 동일하게 유지.
LOG_DIR.mkdir(exist_ok=True)
_logger = logging.getLogger("alert_notifier")
_logger.setLevel(logging.INFO)
_logger.propagate = False
if not _logger.handlers:
    _h = RotatingFileHandler(ALERT_LOG, maxBytes=5_000_000, backupCount=5, encoding="utf-8")
    _h.setFormatter(logging.Formatter("%(message)s"))  # 타임스탬프는 메시지에 이미 포함
    _logger.addHandler(_h)


def _log(line):
    _logger.info(line)


def _macos(title, message, subtitle=None):
    if sys.platform != "darwin":
        return False
    # osascript 문자열 이스케이프 (따옴표/역슬래시)
    def esc(s):
        return (s or "").replace("\\", "\\\\").replace('"', '\\"')
    script = f'display notification "{esc(message)}" with title "{esc(title)}"'
    if subtitle:
        script += f' subtitle "{esc(subtitle)}"'
    script += ' sound name "Ping"'
    try:
        r = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def _slack(title, message, url=None):
    hook = os.environ.get("SLACK_WEBHOOK_URL", "").strip()
    if not hook:
        return False
    try:
        import requests
    except ImportError:
        return False
    text = f"*{title}*\n{message}" + (f"\n<{url}|열기>" if url else "")
    try:
        r = requests.post(hook, json={"text": text}, timeout=10)
        return r.status_code // 100 == 2
    except Exception:
        return False


def _email(title, message):
    host = os.environ.get("ALERT_SMTP_HOST", "").strip()
    to = os.environ.get("ALERT_SMTP_TO", "").strip()
    if not host or not to:
        return False
    port = int(os.environ.get("ALERT_SMTP_PORT", "587"))
    user = os.environ.get("ALERT_SMTP_USER", "")
    pw = os.environ.get("ALERT_SMTP_PASS", "")
    frm = os.environ.get("ALERT_SMTP_FROM", user or "security-db@localhost")
    try:
        msg = MIMEText(message, "plain", "utf-8")
        msg["Subject"] = title
        msg["From"] = frm
        msg["To"] = to
        with smtplib.SMTP(host, port, timeout=15) as s:
            s.ehlo()
            try:
                s.starttls()
                s.ehlo()
            except Exception:
                pass
            if user:
                s.login(user, pw)
            s.sendmail(frm, [a.strip() for a in to.split(",")], msg.as_string())
        return True
    except Exception:
        return False


# --- Discord ----------------------------------------------------------------
DISCORD_LIMIT = 2000          # 한 메시지의 표시 텍스트 상한(제목 + 본문 + 꼬리말)
DISCORD_TIMEOUT = 10
DISCORD_RETRIES = 3
DISCORD_BACKOFF = 1.0         # 재시도 간격(초) 기본값. 429 는 응답의 retry_after 를 따른다(최대 10초)


def _secret(var):
    """환경변수 값, 없으면 VAR_FILE 이 가리키는 파일 내용. 둘 다 없으면 ''."""
    v = os.environ.get(var, "").strip()
    if v:
        return v
    path = os.environ.get(var + "_FILE", "").strip()
    if path:
        try:
            with open(path, encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            return ""
    return ""


COLORS = {"alert": 0xD64045, "info": 0x3B82F6, "ok": 0x3BA55D}      # 빨강 · 파랑 · 초록


def _discord_payload(title, message, subtitle=None, url=None, level=None):
    """embed 1개. 제목·본문·꼬리말 합이 DISCORD_LIMIT 을 넘지 않게 본문을 자른다. 멘션은 끈다."""
    title = (title or "")[:256]
    footer = (subtitle or "")[:200]
    budget = DISCORD_LIMIT - len(title) - len(footer)
    desc = message or ""
    if len(desc) > budget:
        desc = desc[:max(budget - 1, 0)] + "…"
    # level 을 주지 않은 옛 호출: 제목에 "복구" 가 있으면 초록(장애 복구). "복구 코드" 로그인은 부르는 쪽이 alert 를 준다
    color = COLORS[level or ("ok" if "복구" in title else "alert")]
    embed = {"title": title, "description": desc, "color": color}
    if footer:
        embed["footer"] = {"text": footer}
    if url:
        embed["url"] = url
    return {"embeds": [embed], "allowed_mentions": {"parse": []}}


def _discord(title, message, subtitle=None, url=None, level=None):
    hook = _secret("DISCORD_WEBHOOK_URL")
    if not hook:
        return False
    if not hook.startswith(("https://", "http://")) or "\n" in hook:
        # 파일에 URL 대신 다른 내용이 들어간 경우 — 내용은 남기지 않고 형식 문제만 기록
        _log(f"{_now()}  discord 웹훅 값이 URL 형식이 아님 — 전송 안 함 (DISCORD_WEBHOOK_URL[_FILE] 확인)")
        return False
    try:
        import requests
    except ImportError:
        return False
    payload = _discord_payload(title, message, subtitle, url, level)
    for attempt in range(1, DISCORD_RETRIES + 1):
        wait = DISCORD_BACKOFF * attempt
        try:
            r = requests.post(hook, json=payload, timeout=DISCORD_TIMEOUT)
        except requests.RequestException as e:
            # 예외 문자열엔 URL 이 들어갈 수 있어 종류만 남긴다
            _log(f"{_now()}  discord 전송 오류 {type(e).__name__} (시도 {attempt}/{DISCORD_RETRIES})")
        else:
            if r.status_code // 100 == 2:
                return True
            if r.status_code == 429:
                try:
                    wait = min(float(r.json().get("retry_after", wait)), 10.0)
                except ValueError:
                    pass
            elif r.status_code < 500:
                _log(f"{_now()}  discord 거부 HTTP {r.status_code} — 재시도 안 함")
                return False
            _log(f"{_now()}  discord HTTP {r.status_code} (시도 {attempt}/{DISCORD_RETRIES})")
        if attempt < DISCORD_RETRIES:
            time.sleep(wait)
    return False


def _now():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def notify(title, message, subtitle=None, url=None, level=None):
    """가능한 모든 채널로 알림. 실제 발송에 성공한 채널 이름 리스트 반환. level: alert(빨강) · info(파랑) · ok(초록), Discord 색만 바뀐다."""
    used = []
    if _macos(title, message, subtitle):
        used.append("macos")
    if _slack(title, message, url):
        used.append("slack")
    if _email(title, f"{message}" + (f"\n\n{url}" if url else "")):
        used.append("email")
    if _discord(title, message, subtitle, url, level):
        used.append("discord")

    ts = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    _log(f"{ts}  channels={','.join(used) or 'NONE'}  title={title!r}  msg={message!r}")
    return used


def main():
    ap = argparse.ArgumentParser(description="알림 발송 (여러 채널 시도)")
    ap.add_argument("--title", required=True)
    ap.add_argument("--message", required=True)
    ap.add_argument("--subtitle", default=None)
    ap.add_argument("--url", default=None)
    a = ap.parse_args()
    used = notify(a.title, a.message, subtitle=a.subtitle, url=a.url)
    print(f"발송 채널: {', '.join(used) or '(없음)'}   로그: {ALERT_LOG}")
    return 0 if used else 1


if __name__ == "__main__":
    sys.exit(main())
