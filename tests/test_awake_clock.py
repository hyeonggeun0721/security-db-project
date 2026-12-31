"""3-4B 깨어 있던 시간(awake_clock)과 그것으로 하는 헬스체크 판정. DB 없음."""
import datetime as dt

import awake_clock as ac
import healthcheck as hc

NOW = dt.datetime(2026, 12, 31, 13, 30, tzinfo=dt.timezone(dt.timedelta(hours=9)))
T = NOW.timestamp()
MIN = 60
D = dt.timedelta


def day(sleeps, start=T - 24 * 3600, boot="a", step=120):
    """start 부터 T 까지 2분마다 한 줄. sleeps: [(시작, 끝)] 동안에는 줄도 없고 시계도 멈춘다. → (기록, 지금 시계)"""
    out, w, m = [], start, 1000.0
    while w < T:
        hit = next((s for s in sleeps if s[0] <= w < s[1]), None)
        if hit:
            w = hit[1]
            continue
        out.append((w, m, boot))
        nxt = min(w + step, T)
        cut = next((s for s in sleeps if w < s[0] < nxt), None)
        m += (cut[0] if cut else nxt) - w
        w = cut[1] if cut else nxt
    return out, (T, m, boot)


def verdict(sleeps, ages, awake_for=None):
    """ages: {잡: 마지막 성공부터 벽시계로 지난 시간}. 나머지 잡은 방금 성공."""
    samples, clock = day(sleeps)
    last = {j: NOW - ages.get(j, D(minutes=1)) for j in hc.JOB_PERIODS}
    return hc.eval_jobs({j: (t, 0, "ok") for j, t in last.items()}, last, NOW, awake_for, hc.awake_age_fn(NOW, samples, clock))


def test_awake_equals_wall_when_never_slept():
    s, now = day([])
    assert abs(ac.awake_seconds(s, T - 3 * 3600, now) - 3 * 3600) < 1


def test_sleep_is_not_counted_even_with_short_wakes():
    # 90초 자고 8초 깨는 것을 되풀이하던 12-31 아침 모양: 공백이 15분보다 짧아 1-6 의 '재개' 판정에 안 걸린다
    sleeps = [(T - 7200 + i * 600, T - 7200 + i * 600 + 590) for i in range(6)]
    s, now = day(sleeps)
    got = ac.awake_seconds(s, T - 7200, now)
    assert 3600 <= got <= 3600 + 6 * 10 + 120


def test_false_alarm_of_dec31_is_gone():
    """마지막 성공 2시간 16분 전, 그 사이 약 80분을 잤다 → 옛 규칙은 FAIL, 이제 OK 이고 까닭을 적는다."""
    age = {"deadline_refresh": D(hours=2, minutes=16)}
    r = verdict([(T - 134 * MIN, T - 54 * MIN)], age)
    assert r.status == "OK" and "deadline_refresh" in r.reason and "잠들어" in r.reason
    last = {j: NOW - age.get(j, D(minutes=1)) for j in hc.JOB_PERIODS}
    assert hc.eval_jobs({j: (t, 0, "") for j, t in last.items()}, last, NOW).status == "FAIL"


def test_real_stop_is_still_reported_awake_or_after_sleep():
    r = verdict([], {"deadline_refresh": D(hours=2, minutes=16)})                      # 내내 깨어 있었다
    assert r.status == "FAIL" and "deadline_refresh: 마지막 성공 2시간 16분 전" in r.reason
    r = verdict([(T - 9 * 3600, T - 3 * 3600)], {"pgbackrest_check": D(hours=10)})     # 6시간 잤지만 깨어서도 4시간
    assert r.status == "FAIL" and "깨어 있던 시간 4시간" in r.reason
    r = verdict([], {"alertpoll": D(minutes=15)})
    assert r.status == "FAIL" and "alertpoll" in r.reason


def test_daily_jobs_stay_on_wall_clock():
    sleeps = [(T - 23 * 3600, T - 3600)]
    assert verdict(sleeps, {"backup": D(hours=49)}).status == "FAIL"


def test_failed_run_is_never_hidden():
    samples, clock = day([(T - 5 * 3600, T - 600)])
    last = {j: NOW - D(minutes=1) for j in hc.JOB_PERIODS}
    latest = {j: (t, 0, "") for j, t in last.items()} | {"refresh_risk": (NOW, 1, "boom")}
    assert hc.eval_jobs(latest, last, NOW, None, hc.awake_age_fn(NOW, samples, clock)).status == "FAIL"


def test_unknown_past_counts_as_wall_clock():
    """기록이 없으면(처음 배포, 파일 유실) 예전처럼 벽시계 — 고장을 숨기지 않는다."""
    assert ac.awake_seconds([], T - 7200, (T, 50.0, "a")) == 7200
    age = hc.awake_age_fn(NOW, [], (T, 50.0, "a"))
    assert age(NOW - D(hours=3)) == D(hours=3)
    s = [(T - 600, 400.0, "a")]                                                        # 10분 전부터만 기록
    assert abs(ac.awake_seconds(s, T - 7200, (T, 1000.0, "a")) - 7200) < 1


def test_reboot_counts_only_time_since_boot():
    s = [(T - 7200, 90000.0, "a")]
    assert ac.awake_seconds(s, T - 7000, (T, 300.0, "b")) == 300.0


def test_never_longer_than_wall():
    s = [(T - 3600, 0.0, "a")]
    assert ac.awake_seconds(s, T - 600, (T, 3600.0, "a")) == 600.0
    assert ac.awake_seconds(s, T + 5, (T, 3600.0, "a")) == 0.0


def test_sample_file_roundtrip_trim_and_bad_lines(tmp_path, capsys):
    f = tmp_path / "c.tsv"
    ac.sample(f, (T, 10.0, "a"))
    f.write_text(f.read_text() + "깨진 줄\n1\t2\n")
    ac.sample(f, (T + 120, 130.0, "a"))
    assert ac.load(f) == [(T, 10.0, "a"), (T + 120, 130.0, "a")]
    old = "".join(f"{T - 9 * 86400 + i:.0f}\t{i}\t{'b' * 36}\n" for i in range(9000))
    f.write_text(old)
    ac.sample(f, (T, 5.0, "c"))
    assert ac.load(f) == [(T, 5.0, "c")]                                                # 3일 지난 것은 지움
    ac.sample(tmp_path / "없는폴더" / "x", (T, 1.0, "a"))                                 # 못 써도 멈추지 않음
    assert "기록 못 함" in capsys.readouterr().err
    assert ac.load(tmp_path / "없음") == []


def test_match_pending_and_linux_log_use_awake_time():
    assert hc.eval_match_pending(1, D(hours=3), 0, None, D(minutes=10)).status == "OK"
    assert hc.eval_match_pending(1, D(hours=3), 0, None, D(minutes=31)).status == "FAIL"
    row = lambda st, m: [("vm", st, "ssh_failed", NOW - D(minutes=m), NOW - D(minutes=m), NOW - D(minutes=m))]  # noqa: E731
    short, real = (lambda t: D(minutes=5)), (lambda t: NOW - t)
    assert hc.eval_linux_log(row("OK", 180), NOW, None, short).status == "OK"
    assert hc.eval_linux_log(row("OK", 180), NOW, None, real).status == "FAIL"
    assert hc.eval_linux_log(row("ERROR", 20), NOW, None, short).status == "SKIP"
    assert hc.eval_linux_log(row("ERROR", 20), NOW, None, real).status == "FAIL"
