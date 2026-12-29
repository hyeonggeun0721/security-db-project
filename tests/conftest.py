"""
pytest 회귀 스위트 — 마이그레이션 검증절(-- @migrate:verify) 중 보안·무결성상 중요한
8가지를 자동 pass/fail 로 옮긴 것.

■ 라이브 DB(security_db) 는 이 스위트의 접속 대상이 아니다 — 코드로 보장한다:
  - 접속 가능한 dbname 은 상수 두 개뿐이다:
      SCRATCH_DB = "security_db_pytest"  (테스트 대상, 세션마다 새로 만들고 끝나면 DROP)
      MAINT_DB   = "template1"           (CREATE/DROP DATABASE 발행용, 항상 존재)
  - _connect() 는 그 외 dbname 을 받으면 RuntimeError 를 던진다. "security_db" 는 명시적으로 차단.
  - 테스트/픽스처 어디에도 dbname 을 인자로 바꿀 여지를 두지 않았다.

■ 테스트 전용 클러스터에서만 돈다 (1-2): role 은 클러스터 전체 객체라, 스크래치 DB 를 만들며 V016 이
  다시 실행되면 **같은 클러스터의 운영 role 비밀번호가 V016 값으로 바뀐다**(1-1 에서 발견).
  그래서 scratch_db 는 어떤 DB 작업보다 먼저 `SHOW cluster_name` 만 실행해 값이 TEST_CLUSTER_NAME
  ("security_db_test", compose 의 db-test 가 설정)이 아니면 아무것도 바꾸지 않고 pytest.exit 한다.
  실행은 scripts/run_tests.sh (db-test 를 띄우고 pytest 후 내림).

■ 접속 자격증명: libpq 표준 PG* 환경변수(PGHOST/PGPORT/PGUSER/PGPASSWORD/PGSSLMODE/PGSSLROOTCERT)를
  psycopg2 가 알아서 읽는다(run_tests.sh / CI 가 db-test 값으로 지정).

■ 세션 픽스처 scratch_db:
  0) cluster_name 확인 — 테스트 클러스터가 아니면 즉시 중단(쓰기 전)
  1) security_db_pytest 를 DROP(있으면) 후 CREATE ... TEMPLATE template0
  2) CREATE EXTENSION vector
  3) python3 scripts/migrate.py up --database security_db_pytest --skip-verify
     (--skip-verify: 검증절의 \\! 서브셸이 다른 DB 로 접속하는 부작용을 막는다)
  4) yield
  5) 성공/실패 무관하게 security_db_pytest 를 DROP
     (환경변수 PYTEST_KEEP_DB 가 있으면 디버깅용으로 남긴다)
"""
import contextlib
import os
import subprocess
import sys
from pathlib import Path

import psycopg2
from psycopg2 import sql
import pytest

SCRATCH_DB = "security_db_pytest"
API_SCRATCH_DB = "security_db_pytest_api"   # API 시험(2-2B) 전용 — 앱이 자기 연결로 커밋하므로 다른 시험과 나눈다
LOCK_SCRATCH_DB = "security_db_pytest_lock"  # 동시 실행·교착 시험(2-5A) 전용 — 여러 연결이 실제로 커밋한다
UPGRADE_SCRATCH_DB = "security_db_pytest_upgrade"  # V064 까지만 적용한 DB 를 V065 로 옮기는 시험(3-3A) 전용
LIVE_DB_FORBIDDEN = "security_db"     # 라이브 — 절대 접속 금지
MAINT_DB = "template1"               # CREATE/DROP DATABASE 발행 전용 (항상 존재)
TEST_CLUSTER_NAME = "security_db_test"   # compose db-test 의 -c cluster_name — 이 클러스터에서만 실행

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _connect(dbname):
    """허용된 dbname 만 접속한다. 그 외(특히 라이브 security_db)는 즉시 차단."""
    if dbname == LIVE_DB_FORBIDDEN:
        raise RuntimeError("안전장치: 라이브 DB(security_db) 접속은 이 스위트에서 금지됨")
    if dbname not in (SCRATCH_DB, API_SCRATCH_DB, LOCK_SCRATCH_DB, UPGRADE_SCRATCH_DB, MAINT_DB):
        raise RuntimeError(
            f"안전장치: 허용 dbname 은 {SCRATCH_DB!r}·{API_SCRATCH_DB!r}·{LOCK_SCRATCH_DB!r}·{UPGRADE_SCRATCH_DB!r} 또는 유지보수용 {MAINT_DB!r} 뿐 (요청: {dbname!r})"
        )
    return psycopg2.connect(dbname=dbname)


def _subprocess_env(dbname=SCRATCH_DB):
    """migrate.py 서브프로세스용 env. homebrew/apt 의 psql 경로를 PATH 앞에 얹는다."""
    env = os.environ.copy()
    for cand in (
        "/opt/homebrew/opt/postgresql@15/bin",
        "/usr/local/opt/postgresql@15/bin",
        "/usr/lib/postgresql/15/bin",
    ):
        if Path(cand).is_dir():
            env["PATH"] = cand + os.pathsep + env.get("PATH", "")
    env["PGDATABASE"] = dbname
    return env


def _assert_test_cluster():
    """어떤 쓰기보다 먼저: 접속한 클러스터가 테스트 전용인지 확인. 아니면 세션 전체를 멈춘다."""
    conn = _connect(MAINT_DB)
    try:
        with conn.cursor() as cur:
            cur.execute("SHOW cluster_name")
            name = cur.fetchone()[0]
    finally:
        conn.close()
    if name != TEST_CLUSTER_NAME:
        pytest.exit(
            f"안전장치: cluster_name={name!r} — 테스트 전용 클러스터({TEST_CLUSTER_NAME!r})가 아니라 중단한다. "
            "운영 클러스터에서 돌리면 스크래치 DB 마이그레이션(V016)이 클러스터 전체 role 비밀번호를 바꾼다. "
            "scripts/run_tests.sh 로 실행할 것.",
            returncode=2,
        )


def _drop_scratch(dbname=SCRATCH_DB):
    maint = _connect(MAINT_DB)
    maint.autocommit = True
    try:
        with maint.cursor() as cur:
            cur.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = %s AND pid <> pg_backend_pid()",
                (dbname,),
            )
            cur.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(dbname)))
    finally:
        maint.close()


# 3-1(V061): 시험에서 '수집(실제)' 이벤트가 필요할 때 쓰는 출처. 시험 DB 에만 만든다(운영에는 가짜 수집 출처를 두지 않음).
# writer_role 이 없어 superuser(시험 픽스처)만 이 출처로 넣을 수 있다.
TEST_SRC = "pytest_collected"


def _add_test_source(dbname):
    c = _connect(dbname)
    c.autocommit = True
    try:
        with c.cursor() as cur:
            cur.execute("INSERT INTO data_sources (source_code, kind, writer_role, label, description) "
                        "VALUES (%s, 'COLLECTED', NULL, '시험 수집', 'pytest 전용 수집 출처 — 시험 DB 에만 있음')", (TEST_SRC,))
    finally:
        c.close()


def _migrate_up(dbname, sql_dir=None):
    return subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "scripts" / "migrate.py"), "up", "--database", dbname, "--skip-verify",
         "--sql-dir", str(sql_dir or PROJECT_ROOT / "sql")],
        capture_output=True, text=True, env=_subprocess_env(dbname), cwd=str(PROJECT_ROOT),
    )


def _provision(dbname, sql_dir=None):
    """빈 스크래치 DB 를 만들고 전체 마이그레이션(본문만)을 적용한다. sql_dir 을 주면 그 폴더의 파일만."""
    _drop_scratch(dbname)
    maint = _connect(MAINT_DB)
    maint.autocommit = True
    try:
        with maint.cursor() as cur:
            cur.execute(sql.SQL("CREATE DATABASE {} TEMPLATE template0").format(sql.Identifier(dbname)))
    finally:
        maint.close()
    s = _connect(dbname)
    s.autocommit = True
    try:
        with s.cursor() as cur:
            cur.execute("CREATE EXTENSION IF NOT EXISTS vector")
    finally:
        s.close()
    r = _migrate_up(dbname, sql_dir)
    if r.returncode != 0:
        _drop_scratch(dbname)
        raise RuntimeError(
            f"migrate.py up ({dbname}) 실패 (exit {r.returncode}):\n"
            f"--- stdout ---\n{r.stdout[-4000:]}\n--- stderr ---\n{r.stderr[-4000:]}"
        )
    _add_test_source(dbname)


@pytest.fixture(scope="session")
def api_scratch_db():
    """API 시험용 스크래치 DB + svc_api·svc_auth 임시 비밀번호(테스트 클러스터에만, 끝나면 다시 NULL)."""
    _assert_test_cluster()
    _provision(API_SCRATCH_DB)
    import secrets as _secrets
    pw = {r: _secrets.token_urlsafe(24) for r in ("svc_api", "svc_auth")}
    c = _connect(MAINT_DB)
    c.autocommit = True
    try:
        with c.cursor() as cur:
            for role, p in pw.items():
                cur.execute(sql.SQL("ALTER ROLE {} PASSWORD %s").format(sql.Identifier(role)), (p,))
    finally:
        c.close()
    try:
        yield API_SCRATCH_DB, pw
    finally:
        c = _connect(MAINT_DB)
        c.autocommit = True
        try:
            with c.cursor() as cur:
                for role in pw:
                    cur.execute(sql.SQL("ALTER ROLE {} PASSWORD NULL").format(sql.Identifier(role)))
        finally:
            c.close()
        if not os.environ.get("PYTEST_KEEP_DB"):
            _drop_scratch(API_SCRATCH_DB)


@pytest.fixture(scope="module")
def lock_scratch_db():
    """동시 실행 시험용 스크래치 DB(모듈마다 새로). 연결이 각자 커밋하므로 다른 시험 DB 와 나눈다."""
    _assert_test_cluster()
    _provision(LOCK_SCRATCH_DB)
    try:
        yield LOCK_SCRATCH_DB
    finally:
        if not os.environ.get("PYTEST_KEEP_DB"):
            _drop_scratch(LOCK_SCRATCH_DB)


@pytest.fixture(scope="session")
def scratch_db():
    # ---------- guard (쓰기 전) ----------
    _assert_test_cluster()
    # ---------- provision ----------
    _drop_scratch()
    maint = _connect(MAINT_DB)
    maint.autocommit = True
    try:
        with maint.cursor() as cur:
            cur.execute(
                sql.SQL("CREATE DATABASE {} TEMPLATE template0").format(sql.Identifier(SCRATCH_DB))
            )
    finally:
        maint.close()

    s = _connect(SCRATCH_DB)
    s.autocommit = True
    try:
        with s.cursor() as cur:
            cur.execute("CREATE EXTENSION IF NOT EXISTS vector")
    finally:
        s.close()

    r = subprocess.run(
        [
            sys.executable,
            str(PROJECT_ROOT / "scripts" / "migrate.py"),
            "up",
            "--database",
            SCRATCH_DB,
            "--skip-verify",
        ],
        capture_output=True,
        text=True,
        env=_subprocess_env(),
        cwd=str(PROJECT_ROOT),
    )
    if r.returncode != 0:
        _drop_scratch()
        raise RuntimeError(
            f"migrate.py up (스크래치 DB) 실패 (exit {r.returncode}):\n"
            f"--- stdout ---\n{r.stdout[-4000:]}\n--- stderr ---\n{r.stderr[-4000:]}"
        )
    _add_test_source(SCRATCH_DB)

    try:
        yield SCRATCH_DB
    finally:
        # ---------- teardown (성공/실패 무관) ----------
        if os.environ.get("PYTEST_KEEP_DB"):
            print(f"\n[conftest] PYTEST_KEEP_DB 설정됨 — {SCRATCH_DB} 를 DROP 하지 않고 남깁니다.")
        else:
            _drop_scratch()


@pytest.fixture
def su(scratch_db):
    """슈퍼유저 커넥션(스크래치 DB). autocommit=False — 각 테스트 끝에 rollback 하므로
    테스트가 만든 위반/조작 데이터는 다음 테스트로 넘어가지 않는다."""
    conn = _connect(SCRATCH_DB)
    conn.autocommit = False
    try:
        yield conn
    finally:
        conn.rollback()
        conn.close()


@pytest.fixture
def set_role():
    """
    RLS/RBAC 테스트용. 열린 트랜잭션 안에서 SET LOCAL ROLE 을 걸어준다.
    사용:
        with set_role(su, "dept_infra") as cur:
            cur.execute("SELECT count(*) FROM security_events")

    블록은 자기완결적이다: 빠져나올 때 conn.rollback() 을 호출해 SET LOCAL ROLE 을 풀고,
    블록 안에서 한 쓰기(INSERT 등)는 모두 되돌린다. 따라서 슈퍼유저 사전 셋업과 role 조회를
    한 트랜잭션에 묶어야 하는 테스트에는 쓰지 않는다(현재 그런 테스트는 없다).
    """
    @contextlib.contextmanager
    def _ctx(conn, role):
        cur = conn.cursor()
        cur.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))
        try:
            yield cur
        finally:
            cur.close()
            conn.rollback()

    return _ctx
