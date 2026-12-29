"""
3-2 이미지 점검 스크립트 — Trivy 결과 읽기, 가져오기 명령, scan_images.sh(가짜 docker), 헬스체크, NVD 나눠 처리.
진짜 Docker·Trivy 는 쓰지 않는다(진짜 결과로 보는 것은 3-2B). 결과 모양은 Trivy v0.77.0 소스의 pkg/types/report.go·
integration/testdata/*.json.golden 과 같게 작게 만들었다.
"""
import copy
import datetime as dt
import json
import os
import plistlib
import re
import stat
import subprocess
import sys
import time

import pytest

from conftest import LOCK_SCRATCH_DB, PROJECT_ROOT, _connect

sys.path.insert(0, str(PROJECT_ROOT / "scripts"))
import healthcheck as hc  # noqa: E402
import import_image_scan as iis  # noqa: E402
import nvd_sync  # noqa: E402

REF = "security-db/api:2-2"
UTC = dt.timezone.utc


def now(minutes=0):
    return (dt.datetime.now(UTC) - dt.timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")


def version():
    return {"Version": "0.77.0", "VulnerabilityDB": {"Version": 2, "NextUpdate": now(), "UpdatedAt": now(300), "DownloadedAt": now(5)}}


def vuln(id="CVE-2099-0001", pkg="openssl", sev="HIGH", fixed="3.0.2", **kw):
    v = {"VulnerabilityID": id, "PkgID": f"{pkg}@3.0.1", "PkgName": pkg, "InstalledVersion": "3.0.1", "Status": "fixed",
         "SeveritySource": "debian", "PrimaryURL": "javascript:alert(1)", "Title": "제목\x1b[31m", "Description": "긴 설명",
         "Severity": sev, "CVSS": {"nvd": {"V3Score": 8.1}, "redhat": {"V3Score": 5.0}}, "References": ["http://x"],
         "PublishedDate": "2099-01-02T03:04:05Z", "LastModifiedDate": "2099-01-03T00:00:00Z"} | kw
    if fixed:
        v["FixedVersion"] = fixed
    return v


def report(ref=REF, vulns=None, lang=(), **meta):
    return {"SchemaVersion": 2, "Trivy": {"Version": "0.77.0"}, "ReportID": "x", "CreatedAt": now(1), "ArtifactName": "/in/x.tar",
            "ArtifactType": "container_image",
            "Metadata": {"OS": {"Family": "debian", "Name": "12.5"}, "ImageID": "sha256:" + "c" * 64, "RepoTags": [ref]} | meta,
            "Results": [
                {"Target": "x (debian 12.5)", "Class": "os-pkgs", "Type": "debian", "Packages": [{"Name": "openssl"}, {"Name": "zlib"}],
                 "Vulnerabilities": [vuln()] if vulns is None else vulns},
                {"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg", "Packages": [{"Name": "pip"}], "Vulnerabilities": list(lang)}]}


def parse(data, ref=REF):
    return iis.parse_report(ref, data, *iis.parse_version(version()))


# ---------------------------------------------------------------------------
# 결과 읽기
# ---------------------------------------------------------------------------
def test_parse_picks_only_needed_fields():
    d = report(vulns=[vuln(), vuln("CVE-2099-0002", sev="MEDIUM"), vuln("CVE-2099-0003", "zlib", "CRITICAL", None, Status="will_not_fix",
                                                                     CVSS={"ghsa": {"V40Score": 9.3}})],
               lang=[vuln("GHSA-aaaa-bbbb-cccc", "pip", CVSS=None, SeveritySource="ghsa")])
    out = parse(d)
    assert (out["image"], out["ref"], out["os_name"], out["os_packages"], out["lang_packages"], out["os_eosl"]) == \
        ("security-db/api", REF, "debian 12.5", 2, 1, False)
    got = {f["id"]: f for f in out["findings"]}
    assert set(got) == {"CVE-2099-0001", "CVE-2099-0003", "GHSA-aaaa-bbbb-cccc"}          # 보통은 빠진다
    a = got["CVE-2099-0001"]
    assert (a["cvss"], a["published"], a["fixed"], a["severity_source"]) == (8.1, "2099-01-02", "3.0.2", "debian")
    assert "\x1b" not in a["title"] and "javascript" not in json.dumps(out) and "http" not in json.dumps(out)
    assert (got["CVE-2099-0003"]["fixed"], got["CVE-2099-0003"]["cvss"], got["CVE-2099-0003"]["status"]) == (None, 9.3, "will_not_fix")
    assert got["GHSA-aaaa-bbbb-cccc"]["cvss"] is None and got["GHSA-aaaa-bbbb-cccc"]["pkg_type"] == "python-pkg"
    assert iis.summarize(out) == {"critical_fixable": 0, "critical_unfixed": 1, "high_fixable": 2, "high_unfixed": 0}


def test_order_of_findings_does_not_matter():
    vs = [vuln(), vuln("CVE-2099-0002", "zlib"), vuln("CVE-2099-0001", "zlib")]
    a, b = report(vulns=vs), report(vulns=vs[::-1])
    b["CreatedAt"] = a["CreatedAt"]
    v = iis.parse_version(version())
    assert iis.parse_report(REF, a, *v) == iis.parse_report(REF, b, *v)


def test_lang_findings_carry_program_location_os_do_not():
    """3-2C(V064): 언어 패키지는 Target(프로그램 위치)을 보낸다. OS 패키지의 Target(태그·OS 버전 글자)은 보내지 않는다.
    경로를 뺀 순서는 경로가 없던 때(V063)와 같다 — 그때 넣은 결과에 경로만 채울 수 있게."""
    d = report(vulns=[vuln()], lang=[vuln("CVE-2099-0005", "stdlib", PkgID="stdlib@v1.27.4")])
    d["Results"][1]["Target"], d["Results"][1]["Type"] = "usr/local/bin/supercronic", "gobinary"
    d["Results"].append({"Target": "usr/local/bin/gosu", "Class": "lang-pkgs", "Type": "gobinary", "Packages": [{"Name": "stdlib"}],
                         "Vulnerabilities": [vuln("CVE-2099-0005", "stdlib")]})
    out = parse(d)
    got = [(x["id"], x["pkg_type"], x.get("target")) for x in out["findings"]]
    assert ("CVE-2099-0001", "debian", None) in got
    assert sorted(t for i, p, t in got if p == "gobinary") == ["usr/local/bin/gosu", "usr/local/bin/supercronic"]
    stripped = [{k: v for k, v in x.items() if k != "target"} for x in out["findings"]]
    assert stripped == sorted(stripped, key=lambda r: json.dumps(r, sort_keys=True, ensure_ascii=False))
    d["Results"][2]["Target"] = ""
    with pytest.raises(iis.Rejected, match="Target"):
        parse(d)


def broken(**kw):
    d = report()
    for path, val in kw.items():
        node, keys = d, path.split("__")
        for k in keys[:-1]:
            node = node[k]
        node[keys[-1]] = val
    return d


@pytest.mark.parametrize("data,why", [
    (broken(SchemaVersion=1), "SchemaVersion"), (broken(ArtifactType="filesystem"), "SchemaVersion"),
    (broken(Metadata__RepoTags=["security-db/worker:2-2"]), "RepoTags"), (broken(Metadata__RepoTags=None), "RepoTags"),
    (broken(Metadata__OS=None), "OS"), (broken(Results=None), "비었음"), (broken(Results="x"), "형식"),
    (broken(Trivy={"Version": "0.1"}), "버전"), (report(vulns=[vuln(InstalledVersion="")]), "빠진 발견"),
])
def test_parse_rejects(data, why):
    with pytest.raises(iis.Rejected, match=why):
        parse(copy.deepcopy(data))


def test_default_registry_prefix_is_accepted():
    assert parse(report(RepoTags=["docker.io/security-db/api:2-2"]))["image"] == "security-db/api"


def test_version_file_without_db_is_rejected():
    with pytest.raises(iis.Rejected):
        iis.parse_version({"Version": "0.77.0"})


# ---------------------------------------------------------------------------
# 가져오기 명령 — 시험 DB 에 실제로
# ---------------------------------------------------------------------------
def write(d, name, data):
    p = d / name
    p.write_text(json.dumps(data), encoding="utf-8")
    return str(p)


@pytest.fixture
def target(lock_scratch_db, monkeypatch):
    """가져오기 스크립트가 시험 DB 에 svc_image_scan 권한으로 붙게 한다(비밀번호 없이 SET ROLE)."""
    import psycopg2
    real = psycopg2.connect

    def connect(**kw):
        if "user" not in kw:                                       # 시험 자신의 연결
            return real(**kw)
        assert kw["user"] == "svc_image_scan"
        c = real(dbname=LOCK_SCRATCH_DB)
        with c.cursor() as cur:
            cur.execute("SET ROLE svc_image_scan")
        c.commit()
        return c
    monkeypatch.setattr(iis, "DB_NAME", LOCK_SCRATCH_DB)
    monkeypatch.setattr(iis.db_target_guard, "refusal", lambda *a: None)
    monkeypatch.setattr(psycopg2, "connect", connect)
    return lock_scratch_db


def test_import_command_end_to_end(target, tmp_path, capsys):
    v = write(tmp_path, "v.json", version())
    good = write(tmp_path, "api.json", report(vulns=[vuln(), vuln("CVE-2099-0002", "zlib", fixed=None)]))
    args = ["--version-file", v, "--report", f"{REF}={good}"]

    def n():
        c = _connect(target)
        with c.cursor() as cur:
            cur.execute("SELECT (SELECT count(*) FROM image_scans), (SELECT count(*) FROM image_findings), "
                        "(SELECT count(*) FROM vuln_cases c JOIN image_scan_targets t USING (asset_id))")
            r = cur.fetchone()
        c.close()
        return r
    assert iis.main([*args, "--dry-run"]) == 0 and n() == (0, 0, 0)
    assert "높음: 있음 1 / 없음 1" in capsys.readouterr().out
    old = version()
    old["VulnerabilityDB"]["UpdatedAt"] = "2020-01-01T00:00:00Z"
    assert iis.main(["--version-file", write(tmp_path, "old.json", old), "--report", f"{REF}={good}"]) == 2
    assert "너무 오래됨" in capsys.readouterr().err and n() == (0, 0, 0)
    assert iis.main(args) == 0 and n() == (1, 2, 1)
    assert "새 처리 건 1" in capsys.readouterr().out
    assert iis.main(args) == 0 and n() == (1, 2, 1)
    assert "바뀐 것 없음" in capsys.readouterr().out


def test_import_command_rejects_broken_file(tmp_path, capsys):
    p = tmp_path / "x.json"
    p.write_text("{ 끊긴")
    assert iis.main(["--version-file", write(tmp_path, "v.json", version()), "--report", f"{REF}={p}"]) == 2
    assert "읽을 수 없음" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# scan_images.sh — 가짜 docker 로
# ---------------------------------------------------------------------------
SH = PROJECT_ROOT / "scripts" / "scan_images.sh"
FAKE_DOCKER = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps(a) + "\n")
if a[0] == "image":
    print(os.environ.get("FAKE_SIZE", "1000000"))
elif a[0] == "save":
    open(a[2], "w").write("tar")
elif a[0] == "run":
    if "version" in a:
        print("{}")
    elif "--input" in a:
        if os.environ.get("FAKE_FAIL"):
            sys.exit(1)
        out = next(v.rsplit(":", 1)[0] for v in a if v.endswith(":/out"))
        open(os.path.join(out, os.path.basename(a[a.index("--output") + 1])), "w").write("{}")
'''
FAKE_PY = '#!/bin/bash\necho "$@" >> "$FAKE_LOG.py"\nexit ${FAKE_IMPORT_RC:-0}\n'


@pytest.fixture
def sh(tmp_path):
    for name, text in (("docker", FAKE_DOCKER), ("py", FAKE_PY)):
        (tmp_path / name).write_text(text)
        (tmp_path / name).chmod(0o755)
    base, log = tmp_path / "scan", tmp_path / "log"

    def run(*args, **env):
        r = subprocess.run(["bash", str(SH), *args], capture_output=True, text=True, timeout=60,
                           env={"PATH": os.environ["PATH"], "HOME": str(tmp_path), "DOCKER_BIN": str(tmp_path / "docker"),
                                "PYTHON": str(tmp_path / "py"), "IMAGE_SCAN_DIR": str(base), "FAKE_LOG": str(log), **env})
        calls = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
        py = (tmp_path / "log.py").read_text() if (tmp_path / "log.py").exists() else ""
        for p in (log, tmp_path / "log.py"):
            p.unlink(missing_ok=True)
        assert not list(base.glob("work.*")) and not (base / "lock").exists() or "이미 도는 중" in r.stdout   # 임시 파일·잠금 정리
        return r, calls, py
    run.base = base
    return run


def enough_disk(path):
    s = os.statvfs(path)
    return s.f_bavail * s.f_frsize > 13e9


needs_disk = pytest.mark.skipif(not enough_disk("/tmp"), reason="디스크 여유 13GB 미만")


@needs_disk
def test_scan_runs_trivy_without_socket_and_with_least_privilege(sh):
    r, calls, py = sh()
    assert r.returncode == 0, r.stdout + r.stderr
    runs = [c for c in calls if c[0] == "run"]
    assert len(runs) == 5                                                   # DB 받기, 버전, 이미지 3
    for c in runs:
        text = " ".join(c)
        assert "docker.sock" not in text and "--privileged" not in text
        assert {"--read-only", "--rm"} <= set(c) and "--cap-drop ALL" in text and "no-new-privileges" in text and "--user" in c
        assert re.search(r"trivy@sha256:[0-9a-f]{64} ", text)
    nets = [c[c.index("--network") + 1] for c in runs]
    assert nets == ["bridge", "none", "none", "none", "none"]
    assert not any(v.endswith((":/in:ro", ":/out")) for v in runs[0])       # 인터넷이 되는 단계에는 이미지가 안 보인다
    for c in runs[2:]:
        assert any(v.endswith(":/in:ro") for v in c) and "--skip-db-update" in c and "HIGH,CRITICAL" in c
    assert [c[3] for c in calls if c[0] == "save"] == ["security-db/api:2-2",
                                                       "security-db/postgres:15.20-pgvector0.8.0-pgbackrest2.60.2-3-2c", "security-db/worker:3-2c"]
    assert py.count("--report") == 3 and "--dry-run" not in py
    assert abs(int((sh.base / "last_success").read_text()) - time.time()) < 60
    assert stat.S_IMODE(sh.base.stat().st_mode) == 0o700


@needs_disk
def test_no_import_only_counts_and_keeps_stamp_untouched(sh):
    r, _, py = sh("--no-import")
    assert r.returncode == 0 and "--dry-run" in py and not (sh.base / "last_success").exists()


@needs_disk
@pytest.mark.parametrize("env,rc", [({"FAKE_FAIL": "1"}, 1), ({"FAKE_IMPORT_RC": "2"}, 2)])
def test_failure_cleans_up_and_does_not_count_as_success(sh, env, rc):
    r, _, _ = sh(**env)
    assert r.returncode == rc and "실패" in r.stdout and not (sh.base / "last_success").exists()


@needs_disk
def test_if_due_only_after_seven_days(sh):
    sh.base.mkdir()
    stamp = sh.base / "last_success"
    stamp.write_text(str(int(time.time()) - 6 * 86400))
    r, calls, _ = sh("--if-due")
    assert r.returncode == 0 and "할 때가 아님" in r.stdout and calls == []
    stamp.write_text(str(int(time.time()) - 7 * 86400 + 5))                  # 같은 시각에 깨어났는데 몇 초 이른 경우
    r, calls, _ = sh("--if-due")
    assert r.returncode == 0 and len(calls) > 5
    stamp.write_text("망가짐")
    assert len(sh("--if-due")[1]) > 5


def test_not_enough_disk_does_not_start(sh):
    r, calls, py = sh(FAKE_SIZE=str(10 ** 15))
    assert r.returncode == 1 and "디스크 여유가 모자라" in r.stdout
    assert not [c for c in calls if c[0] in ("save", "run")] and py == ""


@needs_disk
def test_second_run_skips_while_first_is_alive_and_dead_lock_is_removed(sh):
    lock = sh.base / "lock"
    lock.mkdir(parents=True)
    (lock / "pid").write_text(str(os.getpid()))
    r, calls, _ = sh()
    assert r.returncode == 0 and "이미 도는 중" in r.stdout and calls == [] and lock.exists()
    dead = subprocess.Popen(["true"])
    dead.wait()
    (lock / "pid").write_text(str(dead.pid))
    r, calls, _ = sh()
    assert r.returncode == 0 and len(calls) > 5 and not lock.exists()


@needs_disk
def test_only_recent_own_results_are_kept(sh):
    res = sh.base / "results"
    for i in range(1, 11):
        (res / f"202601{i:02d}T000000Z").mkdir(parents=True)
    (res / "내가-둔-폴더").mkdir()
    assert sh()[0].returncode == 0
    names = sorted(p.name for p in res.iterdir())
    assert len(names) == 9 and "내가-둔-폴더" in names and "20260104T000000Z" in names and "20260103T000000Z" not in names


def test_compose_images_match_db_targets(su):
    imgs = set(re.findall(r"^\s*image:\s*(security-db/[^\s:]+):", (PROJECT_ROOT / "compose.yaml").read_text(), flags=re.M))
    cur = su.cursor()
    cur.execute("SELECT image_name FROM image_scan_targets")
    assert {r[0] for r in cur.fetchall()} == imgs


def test_launchd_file_wakes_daily_and_holds_no_secret():
    p = plistlib.loads((PROJECT_ROOT / "scripts" / "com.security-db.imagescan.plist").read_bytes())
    assert p["ProgramArguments"][-2:] == ["/Users/summer/security_db_project/scripts/scan_images.sh", "--if-due"]
    assert set(p["StartCalendarInterval"]) == {"Hour", "Minute"} and p["EnvironmentVariables"]["PGPORT"] == "5434"
    assert not any("PASSWORD" in k or k.endswith("_URL") for k in p["EnvironmentVariables"])


# ---------------------------------------------------------------------------
# 헬스체크
# ---------------------------------------------------------------------------
def test_healthcheck_image_scan_rules():
    t = dt.datetime.now(UTC)
    d = lambda n: t - dt.timedelta(days=n)  # noqa: E731
    assert hc.eval_image_scan([("a", None), ("b", None)], t).status == "SKIP"            # 한 번도 안 돎
    assert hc.eval_image_scan([("a", d(9)), ("b", d(1))], t).status == "OK"
    r = hc.eval_image_scan([("a", d(11)), ("b", d(1))], t)
    assert r.status == "FAIL" and "a:" in r.reason and "b:" not in r.reason
    assert hc.eval_image_scan([("a", None), ("b", d(1))], t).status == "FAIL"
    assert hc.eval_image_scan([("a", d(11))], t, dt.timedelta(minutes=5)).status == "SKIP"   # 막 깨어남


def test_healthcheck_image_scan_as_service_role(su):
    cur = su.cursor()
    cur.execute("SET LOCAL ROLE svc_healthcheck")
    assert hc.check_image_scan(su, None, dt.datetime.now(UTC)).status == "SKIP"
    assert hc.check_image_scan(None, "x", dt.datetime.now(UTC)).status == "FAIL"


# ---------------------------------------------------------------------------
# NVD 나눠 처리
# ---------------------------------------------------------------------------
@pytest.fixture
def nvd(lock_scratch_db, monkeypatch):
    import psycopg2
    real = psycopg2.connect

    def connect(**kw):
        if "user" not in kw:
            return real(**kw)
        c = real(dbname=LOCK_SCRATCH_DB)
        with c.cursor() as cur:
            cur.execute("SET ROLE svc_nvd")
        c.commit()
        return c
    monkeypatch.setattr(nvd_sync.psycopg2, "connect", connect)
    clock, asked = [0.0], []
    monkeypatch.setattr(nvd_sync.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(nvd_sync.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    monkeypatch.setattr(nvd_sync, "SLEEP_SEC", 6.0)

    def fetch(cve):
        clock[0] += 1
        asked.append(cve)
        return "SYNCED", {"metrics": {}, "descriptions": [], "references": []}
    monkeypatch.setattr(nvd_sync, "fetch_cve", fetch)
    c = _connect(lock_scratch_db)
    c.autocommit = True
    with c.cursor() as cur:
        cur.execute("DELETE FROM nvd_cve_details WHERE cve_id LIKE 'CVE-2097-%'")
        cur.execute("INSERT INTO vulnerabilities (cve_id, severity) SELECT 'CVE-2097-' || lpad(i::text, 5, '0'), 'HIGH' "
                    "FROM generate_series(1, 800) i ON CONFLICT DO NOTHING")
        yield cur, asked, clock
        cur.execute("DELETE FROM vulnerabilities WHERE cve_id LIKE 'CVE-2097-%'")
    c.close()


def test_nvd_sync_splits_800_over_days_within_job_limit(nvd):
    cur, asked, clock = nvd
    limit = int(re.search(r"nvd_sync\)\s+ROLE=\S+\s+LIMIT=(\d+)", (PROJECT_ROOT / "scripts" / "run_job.sh").read_text()).group(1))
    for _day in range(3):
        t0 = clock[0]
        nvd_sync.main()
        assert clock[0] - t0 < limit - 900                                  # 마지막 한 건이 최악으로 늦어도 제한 안
    mine = [a for a in asked if a.startswith("CVE-2097-")]
    assert set(mine) == {f"CVE-2097-{i:05d}" for i in range(1, 801)}         # 3일이면 800건을 다 받는다
    cur.execute("SELECT count(*) FROM nvd_cve_details WHERE cve_id LIKE 'CVE-2097-%' AND nvd_status = 'SYNCED'")
    assert cur.fetchone()[0] == 800


def test_nvd_sync_asks_missing_then_errors_then_oldest(nvd):
    cur, asked, _ = nvd
    cur.execute("INSERT INTO nvd_cve_details (cve_id, nvd_status, synced_at) SELECT cve_id, 'SYNCED', now() - interval '1 day' "
                "FROM vulnerabilities WHERE cve_id LIKE 'CVE-2097-%'")
    cur.execute("UPDATE nvd_cve_details SET synced_at = now() - interval '9 day' WHERE cve_id = 'CVE-2097-00700'")
    cur.execute("UPDATE nvd_cve_details SET nvd_status = 'ERROR', synced_at = now() WHERE cve_id = 'CVE-2097-00600'")
    cur.execute("UPDATE nvd_cve_details SET nvd_status = 'PENDING', synced_at = now() WHERE cve_id = 'CVE-2097-00500'")
    cur.execute("DELETE FROM nvd_cve_details WHERE cve_id = 'CVE-2097-00400'")
    nvd_sync.main()
    assert [a for a in asked if a.startswith("CVE-2097-")][:4] == ["CVE-2097-00500", "CVE-2097-00400", "CVE-2097-00600", "CVE-2097-00700"]
