"""
set_dashboard_password.py — SOC 대시보드 로그인 비밀번호를 사용자가 직접 정한다 (1-5)

  python scripts/set_dashboard_password.py                     # 입력 2번(화면에 안 보임) → secrets/dashboard_auth_hash
  python scripts/set_dashboard_password.py --out secrets/x     # 다른 위치(.gitignore 로 걸린 곳만)
  docker compose up -d --force-recreate dashboard              # 새 해시 반영

  - 비밀번호는 getpass 로만 받는다(화면·셸 기록·인자에 남지 않음). 두 번 입력이 같아야 하고 12자 이상.
  - 저장하는 것은 bcrypt 해시 한 줄뿐(평문 저장 없음). 파일은 처음부터 600 으로 만들고 원자적으로 교체한다.
  - .gitignore 로 걸리지 않은 경로에는 쓰지 않는다.
  - --password-stdin: 표준입력 첫 줄을 비밀번호로 쓴다(자동 시험용 — 일회용 비밀번호에만).
  compose 는 .env 의 DASHBOARD_AUTH_HASH_SECRET_FILE 이 가리키는 파일을 secret 으로 넘긴다(sql/RUN_ORDER.md 「대시보드 컨테이너」).
"""
import argparse
import getpass
import os
import sys

import bcrypt

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bootstrap_role_passwords import _git_ignored, _write_secret_file  # noqa: E402

DEFAULT_OUT = os.path.join("secrets", "dashboard_auth_hash")
MIN_LEN = 12


def make_hash(password: str) -> str:
    if len(password) < MIN_LEN:
        raise ValueError(f"비밀번호는 {MIN_LEN}자 이상이어야 한다")
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("ascii")


def save_hash(path: str, hashed: str):
    if not hashed.startswith("$2"):
        raise ValueError("bcrypt 해시가 아님")
    _write_secret_file(path, hashed + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--password-stdin", action="store_true", help="표준입력 첫 줄 사용(자동 시험용)")
    a = ap.parse_args()

    if not _git_ignored(a.out):
        sys.exit(f"거부: '{a.out}' 가 .gitignore 로 걸려 있지 않다 — secrets/ 아래를 쓴다")

    if a.password_stdin:
        pw = sys.stdin.readline().rstrip("\n")
    else:
        pw = getpass.getpass("대시보드 비밀번호(12자 이상): ")
        if pw != getpass.getpass("한 번 더: "):
            sys.exit("두 입력이 다르다 — 저장하지 않음")
    try:
        hashed = make_hash(pw)
    except ValueError as e:
        sys.exit(f"거부: {e}")
    save_hash(a.out, hashed)
    print(f"저장: {a.out} (bcrypt 해시만, chmod 600). 반영: docker compose up -d --force-recreate dashboard")


if __name__ == "__main__":
    main()
