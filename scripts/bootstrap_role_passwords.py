#!/usr/bin/env python3
"""
bootstrap_role_passwords.py — 운영 role 6종의 비밀번호를 암호학적 랜덤값으로 로테이션

■ 왜 필요한가 (보안 감사 결과)
  sql/V016__auth_hardening.sql 에 6개 운영 role 의 비밀번호가
    <역할명>#Tmp-2026!chg  (예: Analyst#Tmp-2026!chg)
  패턴으로 평문 커밋돼 있다. "임시 예시, 운영 반영 시 교체" 주석이 있지만 실제로 교체된
  적이 없다. 패턴이 예측 가능해 저장소 접근자는 즉시 전 계정 비밀번호를 유추할 수 있다.
  이 스크립트로 각 role 에 secrets.token_urlsafe(24) 급 랜덤 비밀번호를 새로 걸어
  V016 의 노출된 값을 무력화한다.

■ 현재 로컬 인증은 trust 다 (pg_hba.conf)
  즉 지금은 비밀번호 값 자체가 검증되지 않으므로, 이 로테이션은 "trust → scram-sha-256
  전환 이후"를 대비한 선제 조치다. 전환 절차는 V016 주석 / RUN_ORDER.md 참고.
  password_encryption=scram-sha-256 이라 ALTER ROLE ... WITH PASSWORD 는 SCRAM
  검증자로 저장된다.

■ 절대 하지 말 것
  - 새 고정 비밀번호를 다시 SQL/코드/커밋 메시지에 하드코딩. (그러면 같은 문제 반복.)
  - 생성된 비밀번호를 로그/터미널 스크롤백 외의 곳에 무심코 남기기.

■ 사전 준비
  pip install psycopg2-binary --break-system-packages   # 이미 설치돼 있으면 불필요
  # 접속: 로컬 trust 라 자격증명 불필요. 원격/scram 이면 PGHOST/PGUSER + ~/.pgpass(chmod 600).
  # 이 스크립트는 ALTER ROLE 권한이 있는 계정(기본: 슈퍼유저 summer)으로 접속해야 한다.

■ 사용법
  python3 scripts/bootstrap_role_passwords.py --dry-run        # 대상 role 만 출력, 변경 없음
  python3 scripts/bootstrap_role_passwords.py                  # 6종 로테이션, 새 비밀번호를 터미널에 1회만 출력
  python3 scripts/bootstrap_role_passwords.py --roles security_admin dept_infra
  python3 scripts/bootstrap_role_passwords.py --save-to-file secrets/roles_2026-09-08.txt
  python3 scripts/bootstrap_role_passwords.py --save-to-file secrets/roles_x.txt --no-print   # 화면 출력 없이 파일(600)로만

  # 잡별 서비스 role(V039 + synth 의 svc_event_ingest) — libpq 표준 pgpass 로 저장
  PGHOST=localhost PGPORT=5434 PGUSER=postgres PGSSLMODE=verify-full PGSSLROOTCERT=deploy/certs/ca.crt \
    python3 scripts/bootstrap_role_passwords.py --service-roles \
      --pgpass-file secrets/pgpass --pgpass-host localhost --pgpass-port 5434 --no-print
  → secrets/pgpass(600) 의 해당 host:port:db:role 줄만 교체(다른 줄 유지). 스크립트는
    PGPASSFILE=secrets/pgpass + 잡별 *_DB_USER 로 접속한다(.env.example). 1-3 스케줄러 컨테이너에 secret 으로 마운트.

  # 비밀번호는 그대로 두고 접속 주소만 다른 pgpass 를 만든다 (DB 접속·변경 없음) — 1-3 스케줄러 컨테이너용
  python3 scripts/bootstrap_role_passwords.py --derive-pgpass localhost:5434 db:5432 \
      --pgpass-file secrets/pgpass --derive-out secrets/pgpass_container
  # 일부 role 만 (1-4 backup 컨테이너: 유닉스 소켓은 pgpass 의 host 가 localhost)
  python3 scripts/bootstrap_role_passwords.py --derive-pgpass localhost:5434 localhost:5432 \
      --derive-roles svc_pgbackrest svc_jobmon --pgpass-file secrets/pgpass --derive-out secrets/pgpass_backup
  # 1-5 dashboard 컨테이너: svc_dashboard 한 줄만
  python3 scripts/bootstrap_role_passwords.py --derive-pgpass localhost:5434 db:5432 \
      --derive-roles svc_dashboard --pgpass-file secrets/pgpass --derive-out secrets/pgpass_dashboard

  기본은 파일로 저장하지 않는다. 출력된 비밀번호를 즉시 비밀번호 관리자(1Password 등)에
  넣어야 하며, 스크립트를 다시 돌리기 전에는 재조회할 수 없다.
  --save-to-file 은 .gitignore 로 걸린 위치(secrets/ 등)만 허용한다.
"""
import argparse
import os
import secrets
import subprocess
import sys

import psycopg2
from psycopg2 import sql

DEFAULT_ROLES = [
    "security_analyst",
    "security_admin",
    "security_manager",
    "dept_infra",
    "dept_dev",
    "dept_sales",
]

# 잡별 최소권한 role: V039 8개 + synth(V029). --service-roles 로 대상 지정
SERVICE_ROLES = [
    "svc_event_ingest",
    "svc_threatlink",
    "svc_alertpoll",
    "svc_epss",
    "svc_nvd",
    "svc_healthcheck",
    "svc_auditverify",
    "svc_maintenance",
    "svc_kisa_import",
    "svc_jobmon",        # V041 잡 실행 기록(job_runs)
    "svc_backup",        # V041 pg_dump 전용(1-4 pgBackRest 전까지)
    "svc_pgbackrest",    # V042 pgBackRest 전용(backup 컨테이너, 유닉스 소켓)
    "svc_dashboard",     # V043 SOC 대시보드 읽기 전용(dashboard 컨테이너)
    "svc_deadline",      # V055 처리 기한 잡(위험 수용 만료·요약 알림)
    "svc_loginwatch",    # V059 로그인 이상 알림(함수 2개만)
    "svc_image_scan",    # V063 이미지 점검 가져오기(함수 1개만)
    "svc_linux_log",     # V067 실습 VM 로그인 로그 가져오기(함수 3개만)
]

DB_NAME = os.environ.get("PGDATABASE", "security_db")


def _pgpass_escape(v: str) -> str:
    """pgpass 필드 이스케이프 (\\ 와 : )."""
    return v.replace("\\", "\\\\").replace(":", "\\:")


def _write_secret_file(path: str, text: str):
    """600 으로 처음부터 만들고 원자적으로 교체(쓰다 죽어도 기존 파일 온전)."""
    d = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(d, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def derive_pgpass(src_path, src_hostport, dst_hostport, out_path, roles=None):
    """src 의 host:port 줄을 dst host:port 로 바꿔 out 에 쓴다(비밀번호·role·db 그대로). roles 가 있으면 그 role 줄만. 반환: 줄 수."""
    sh, sp = src_hostport.rsplit(":", 1)
    dh, dp = dst_hostport.rsplit(":", 1)
    out = ["# libpq pgpass — " + dst_hostport + " 용 (bootstrap_role_passwords.py --derive-pgpass, 커밋 금지)\n"]
    for line in open(src_path):
        if line.startswith("#") or not line.strip():
            continue
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[0] == sh and parts[1] == sp:
            if roles and parts[2].split(":", 2)[1] not in roles:
                continue
            rest = parts[2] if parts[2].endswith("\n") else parts[2] + "\n"
            out.append(f"{dh}:{dp}:{rest}")
    _write_secret_file(out_path, "".join(out))
    return len(out) - 1


def update_pgpass(path, host, port, database, generated):
    """pgpass 의 (host, port, db, role) 이 같은 줄만 새 값으로 바꾸고 나머지 줄은 그대로 둔다."""
    keep = []
    if os.path.exists(path):
        for line in open(path):
            parts = line.rstrip("\n").split(":")
            if len(parts) >= 5 and parts[0] == host and parts[1] == str(port) and parts[2] == database \
                    and parts[3] in generated:
                continue
            keep.append(line if line.endswith("\n") else line + "\n")
    if not keep:
        keep.append("# libpq pgpass — host:port:database:username:password (bootstrap_role_passwords.py 관리, 커밋 금지)\n")
    for role, pw in generated.items():
        keep.append(f"{host}:{port}:{database}:{role}:{_pgpass_escape(pw)}\n")
    _write_secret_file(path, "".join(keep))


def _git_ignored(path: str) -> bool:
    """git 이 이 경로를 무시(ignore)하는지 확인. git 밖이거나 오류면 False(안전측)."""
    try:
        repo_root = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        r = subprocess.run(
            ["git", "check-ignore", "-q", os.path.abspath(path)],
            cwd=repo_root,
        )
        return r.returncode == 0
    except Exception:
        return False


def main():
    ap = argparse.ArgumentParser(
        description="운영 role 비밀번호를 암호학적 랜덤값으로 로테이션",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--roles", nargs="+", default=None,
                    help=f"대상 role (기본: {' '.join(DEFAULT_ROLES)})")
    ap.add_argument("--service-roles", action="store_true",
                    help=f"잡별 서비스 role 대상: {' '.join(SERVICE_ROLES)}")
    ap.add_argument("--pgpass-file", metavar="PATH", default=None,
                    help="libpq pgpass 형식으로 저장/갱신 (.gitignore 로 걸린 위치만, 600)")
    ap.add_argument("--pgpass-host", default=os.environ.get("PGHOST", "localhost"))
    ap.add_argument("--pgpass-port", default=os.environ.get("PGPORT", "5432"))
    ap.add_argument("--derive-pgpass", nargs=2, metavar=("SRC_HOST:PORT", "DST_HOST:PORT"),
                    help="DB 접속 없이 --pgpass-file 의 SRC 줄을 DST 주소로 복사해 --derive-out 에 쓴다(비밀번호 유지)")
    ap.add_argument("--derive-out", metavar="PATH", default=None)
    ap.add_argument("--derive-roles", nargs="+", default=None, metavar="ROLE",
                    help="--derive-pgpass 에서 이 role 줄만 옮긴다(기본: 전부)")
    ap.add_argument("--database", default=DB_NAME)
    ap.add_argument("--dry-run", action="store_true",
                    help="대상 role 만 출력하고 비밀번호 생성/변경을 하지 않음")
    ap.add_argument("--save-to-file", metavar="PATH", default=None,
                    help="생성된 비밀번호를 이 경로에 저장 (.gitignore 로 걸린 위치만 허용)")
    ap.add_argument("--no-print", action="store_true",
                    help="새 비밀번호를 화면에 출력하지 않음 (--save-to-file 필수). 터미널 스크롤백·로그에 남기지 않을 때")
    a = ap.parse_args()

    if a.derive_pgpass:
        if not (a.pgpass_file and a.derive_out):
            sys.exit("거부: --derive-pgpass 는 --pgpass-file(원본)과 --derive-out(대상)이 필요하다")
        if not _git_ignored(a.derive_out):
            sys.exit(f"거부: '{a.derive_out}' 가 .gitignore 로 걸려 있지 않습니다.")
        n = derive_pgpass(a.pgpass_file, a.derive_pgpass[0], a.derive_pgpass[1], a.derive_out, a.derive_roles)
        if a.derive_roles and n != len(set(a.derive_roles)):
            sys.exit(f"거부: 요청한 role {len(set(a.derive_roles))}개 중 {n}개만 원본에 있다 — {a.derive_out} 확인")
        print(f"(파생 pgpass: {a.derive_out} — {a.derive_pgpass[0]} → {a.derive_pgpass[1]} {n}줄, chmod 600, DB 변경 없음)")
        return

    if a.roles and a.service_roles:
        sys.exit("거부: --roles 와 --service-roles 는 함께 쓸 수 없다")
    a.roles = a.roles or (SERVICE_ROLES if a.service_roles else DEFAULT_ROLES)
    if a.no_print and not (a.save_to_file or a.pgpass_file):
        sys.exit("거부: --no-print 는 --save-to-file 또는 --pgpass-file 과 함께 써야 한다(아니면 비밀번호를 영영 알 수 없음)")

    if a.dry_run:
        print(f"[dry-run] DB={a.database}  로테이션 대상 {len(a.roles)}개:")
        for r in a.roles:
            print(f"  - {r}")
        print("\n[dry-run] 실제 비밀번호 생성/변경은 하지 않았습니다.")
        return

    for path in (a.save_to_file, a.pgpass_file):
        if path and not _git_ignored(path):
            sys.exit(f"거부: 저장 경로 '{path}' 가 .gitignore 로 걸려 있지 않습니다. secrets/ 같은 무시 위치를 쓰세요.")
    if a.save_to_file and not _git_ignored(a.save_to_file):
        sys.exit(
            f"거부: --save-to-file 경로 '{a.save_to_file}' 가 .gitignore 로 걸려 있지 않습니다.\n"
            f"       secrets/ 같이 무시되는 위치를 쓰거나, .gitignore 에 먼저 추가하세요.\n"
            f"       (비밀번호 파일이 실수로 커밋되는 걸 막기 위한 안전장치)"
        )

    # 접속: 로컬 trust 면 자격증명 불필요. 원격/scram 이면 PG* 환경변수/.pgpass 사용.
    conn = psycopg2.connect(dbname=a.database)
    conn.autocommit = False

    generated = {}
    try:
        with conn.cursor() as cur:
            # 대상 role 실재 확인
            cur.execute(
                "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s)",
                (a.roles,),
            )
            found = {r[0] for r in cur.fetchall()}
            missing = [r for r in a.roles if r not in found]
            if missing:
                sys.exit(f"거부: 존재하지 않는 role: {', '.join(missing)}")

            for role in a.roles:
                new_pw = secrets.token_urlsafe(24)
                # role 이름 = 식별자(안전한 quoting), 비밀번호 = 파라미터 바인딩. 문자열 concat 금지.
                cur.execute(
                    sql.SQL("ALTER ROLE {} WITH PASSWORD %s").format(sql.Identifier(role)),
                    (new_pw,),
                )
                generated[role] = new_pw
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    print(f"✔ DB={a.database}  {len(generated)}개 role 비밀번호 로테이션 완료 "
          f"(scram-sha-256 검증자로 저장됨): {', '.join(generated)}\n")
    if not a.no_print:
        print("=" * 68)
        print("아래 비밀번호는 지금 이 화면에서만 볼 수 있습니다. 다시 조회 불가.")
        print("즉시 비밀번호 관리자(1Password 등)에 저장하세요.")
        print("=" * 68)
        for role, pw in generated.items():
            print(f"  {role:<18} {pw}")
        print("=" * 68)

    if a.save_to_file:
        # 처음부터 600 으로 만든다(쓴 뒤 chmod 하면 그 사이 다른 사용자가 읽을 틈이 생김)
        _write_secret_file(a.save_to_file,
                           "# security_db 운영 role 비밀번호 (bootstrap_role_passwords.py 생성)\n"
                           "# 이 파일은 .gitignore 로 제외됨. 관리자에 옮긴 뒤 삭제 권장.\n"
                           + "".join(f"{role}\t{pw}\n" for role, pw in generated.items()))
        print(f"(저장됨: {a.save_to_file}, chmod 600 — 관리자에 옮긴 뒤 삭제 권장)")

    if a.pgpass_file:
        update_pgpass(a.pgpass_file, a.pgpass_host, a.pgpass_port, a.database, generated)
        print(f"(pgpass 갱신: {a.pgpass_file} — {a.pgpass_host}:{a.pgpass_port}:{a.database} 의 "
              f"{len(generated)}개 role 줄, chmod 600)")

    print("\n다음 단계: sql/V037__rotate_exposed_role_passwords.sql 을 migrate.py 로 적용해")
    print("           'V016 값은 폐기됨' 을 스키마(role 코멘트)에 기록하세요.")


if __name__ == "__main__":
    main()
