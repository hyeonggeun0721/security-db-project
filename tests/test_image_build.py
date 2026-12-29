"""
3-2C 이미지 고치기 — Dockerfile 이 정한 방법을 지키는지(정적) + 만든 이미지의 gosu 대체 스크립트(도커가 있을 때).
"""
import re
import shutil
import subprocess

import pytest

from conftest import PROJECT_ROOT

PG_DF = (PROJECT_ROOT / "deploy/postgres/Dockerfile").read_text(encoding="utf-8")
WK_DF = (PROJECT_ROOT / "deploy/worker/Dockerfile").read_text(encoding="utf-8")
COMPOSE = (PROJECT_ROOT / "compose.yaml").read_text(encoding="utf-8")
START, END = "# ---- supercronic: 고정한 소스 커밋을 고쳐진 Go 로 직접 빌드 (3-2C)", "# " + "-" * 96


def stage(text):
    i = text.index(START)
    return text[i:text.index(END, i)]


def test_supercronic_stage_is_identical_and_pinned():
    a, b = stage(PG_DF), stage(WK_DF)
    assert a == b                                                  # 두 이미지가 같은 방법으로
    assert re.search(r"^FROM golang:1\.27\.\d+-bookworm@sha256:[0-9a-f]{64} AS supercronic$", a, re.M)
    assert re.search(r"^ARG SUPERCRONIC_COMMIT=[0-9a-f]{40}$", a, re.M)
    assert "GOTOOLCHAIN=local" in a and "go mod verify" in a and 'test "$(git rev-parse HEAD)" = "${SUPERCRONIC_COMMIT}"' in a
    assert "go1\\.27\\.5" in a and "-test /tmp/ct" in a
    for df in (PG_DF, WK_DF):
        assert "releases/download" not in df                       # 공식 바이너리를 받지 않는다
        assert "COPY --from=supercronic /out/supercronic /usr/local/bin/supercronic" in df
        froms = re.findall(r"^FROM (\S+)", df, re.M)
        assert len(froms) >= 2 and not froms[-1].startswith("golang")          # 빌드 도구(Go)는 최종 이미지에 없음


def test_gosu_replaced_with_whiteout_then_script():
    i, j = PG_DF.index("RUN rm /usr/local/bin/gosu"), PG_DF.index("COPY --chmod=755 gosu-setpriv.sh /usr/local/bin/gosu")
    assert i < j
    script = (PROJECT_ROOT / "deploy/postgres/gosu-setpriv.sh").read_text(encoding="utf-8")
    assert '[ "$1" != "postgres" ]' in script and "--init-groups" not in script.split("set -eu", 1)[1].split("\n#")[0]
    assert "exec setpriv --reuid=postgres --regid=postgres" in script


def test_worker_drops_setuptools_and_wheel():
    assert "pip uninstall -y setuptools wheel" in WK_DF and '! python -c "import setuptools"' in WK_DF


def test_compose_uses_new_tags():
    tags = set(re.findall(r"image: (security-db/\S+)", COMPOSE))
    assert tags == {"security-db/postgres:15.20-pgvector0.8.0-pgbackrest2.60.2-3-2c", "security-db/worker:3-2c", "security-db/api:2-2"}


IMG = "security-db/postgres:15.20-pgvector0.8.0-pgbackrest2.60.2-3-2c"


def run(args):
    return subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh", IMG, "-c", args],
                          capture_output=True, text=True, timeout=120)


@pytest.mark.skipif(not shutil.which("docker"), reason="docker 없음")
def test_gosu_script_in_built_image():
    if subprocess.run(["docker", "image", "inspect", IMG], capture_output=True).returncode != 0:
        pytest.skip("이미지 없음")
    r = run("gosu postgres sh -c 'id -u; id -g; id -G; echo $HOME; grep CapEff /proc/self/status'")
    assert r.returncode == 0, r.stderr
    assert r.stdout.split("\n")[:4] == ["999", "999", "999 101", "/var/lib/postgresql"]
    assert "0000000000000000" in r.stdout
    for bad in ("gosu nobody true", "gosu postgres:postgres true", "gosu 0 true", "gosu postgres"):
        r = run(bad)
        assert r.returncode == 64 and "gosu postgres 명령" in r.stderr, (bad, r.returncode, r.stderr)
    r = run("su postgres -s /bin/sh -c 'gosu postgres true'")
    assert r.returncode == 64 and "root 에서만" in r.stderr
    assert run("head -c 2 /usr/local/bin/gosu").stdout == "#!"
