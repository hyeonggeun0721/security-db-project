"""2-3 C: 접속 설정 없이(맥 기본 5432 → 잠가 둔 옛 DB) 헬스체크·바깥 감시를 돌리면 점검·알림 전에 거부."""
import sys

import psycopg2
import pytest

from conftest import MAINT_DB, PROJECT_ROOT, _connect

sys.path.insert(0, str(PROJECT_ROOT / "scripts"))
import db_target_guard  # noqa: E402
import docker_watch as dw  # noqa: E402
import healthcheck as hc  # noqa: E402

RO_DB = "security_db_pytest_readonly"


def _no_target(monkeypatch):
    for k in ("PGHOST", "PGPORT"):
        monkeypatch.delenv(k, raising=False)


@pytest.mark.parametrize("mod,name", [(hc, "healthcheck.py"), (dw, "docker_watch.py")])
def test_no_connection_settings_refused_before_any_check(tmp_path, monkeypatch, mod, name):
    _no_target(monkeypatch)
    monkeypatch.setattr(mod, "notify", lambda *a, **kw: pytest.fail("거부인데 알림"))
    monkeypatch.setattr(mod, "run_checks", lambda *a, **kw: pytest.fail("거부인데 점검"))
    state, log = tmp_path / "s.json", tmp_path / "l.log"
    monkeypatch.setattr(sys, "argv", [name, "--state-file", str(state), "--log-file", str(log)])
    assert mod.main() == 2
    assert not state.exists() and not log.exists()


def test_only_one_of_host_port_is_enough(monkeypatch):
    _no_target(monkeypatch)
    monkeypatch.setenv("PGPORT", "1")          # 접속 실패 = 진짜 장애 → 거부 아님(점검이 FAIL 로 알림)
    assert db_target_guard.refusal("nope") is None


@pytest.fixture
def readonly_db():
    c = _connect(MAINT_DB)
    c.autocommit = True
    with c.cursor() as cur:
        cur.execute(f"DROP DATABASE IF EXISTS {RO_DB}")
        cur.execute(f"CREATE DATABASE {RO_DB} TEMPLATE template0")
        cur.execute(f"ALTER DATABASE {RO_DB} SET default_transaction_read_only = on")
    try:
        yield RO_DB
    finally:
        with c.cursor() as cur:
            cur.execute(f"DROP DATABASE IF EXISTS {RO_DB}")
        c.close()


def test_locked_readonly_db_refused(readonly_db, tmp_path, monkeypatch):
    assert "읽기 전용" in db_target_guard.refusal(readonly_db)
    monkeypatch.setenv("PGDATABASE", readonly_db)
    monkeypatch.setattr(dw, "notify", lambda *a, **kw: pytest.fail("거부인데 알림"))
    monkeypatch.setattr(dw, "run_checks", lambda *a, **kw: pytest.fail("거부인데 점검"))
    monkeypatch.setenv("DOCKER_WATCH_DB_USER", "postgres")
    monkeypatch.setattr(sys, "argv", ["docker_watch.py", "--state-file", str(tmp_path / "s"), "--log-file", str(tmp_path / "l")])
    assert dw.main() == 2
    monkeypatch.setattr(hc, "notify", lambda *a, **kw: pytest.fail("거부인데 알림"))
    monkeypatch.setattr(hc, "run_checks", lambda *a, **kw: pytest.fail("거부인데 점검"))
    monkeypatch.setattr(sys, "argv", ["healthcheck.py", "--database", readonly_db, "--state-file", str(tmp_path / "s"),
                                      "--log-file", str(tmp_path / "l")])
    assert hc.main() == 2


def test_writable_db_passes(scratch_db):
    assert db_target_guard.refusal(scratch_db) is None
