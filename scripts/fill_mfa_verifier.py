#!/usr/bin/env python3
"""
fill_mfa_verifier.py — V065 이전에 2단계를 등록한 사용자의 확인값(sha256(비밀키))을 한 번 채운다(3-3A).

V065 를 적용하면 DB 가 2단계 비밀키를 직접 확인한다. 확인값이 없는 계정은 2단계를 통과할 수 없으므로(복구 코드는 됨)
**V065 적용 직후, API 를 다시 켜기 전에** 돌린다. 여러 번 돌려도 된다(이미 맞는 행은 그대로).

  python3 scripts/fill_mfa_verifier.py            # 미리 보기(바꾸지 않음)
  python3 scripts/fill_mfa_verifier.py --apply    # 실제로 채움

- DB 접속은 libpq 환경변수(PGHOST·PGPORT·PGUSER·PGDATABASE·PGPASSFILE·PGSSL*) — app_user_mfa 를 고칠 수 있는 관리 계정으로.
- 비밀키·확인값·키 값은 출력하지 않는다(사용자 번호와 건수만). DB 에는 sha256 만 바인드 인자로 보낸다.
- 하나라도 풀 수 없거나 이미 있는 확인값과 다르면 아무것도 바꾸지 않는다. 한 트랜잭션.
"""
from __future__ import annotations

import argparse
import hmac
import sys
from pathlib import Path

import psycopg2

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "api"))
from app import config, security  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--key-file", default="secrets/api_mfa_key")
    ap.add_argument("--apply", action="store_true", help="실제로 채운다(없으면 미리 보기)")
    a = ap.parse_args()

    keys = security.Keys(config.load_mfa_keys(a.key_file), b"\0" * 32)          # HMAC 은 쓰지 않는다
    conn = psycopg2.connect("")
    ok = filled = bad = 0
    try:
        with conn, conn.cursor() as cur:
            cur.execute("SELECT user_id, secret_ciphertext, secret_sha256 FROM app_user_mfa ORDER BY user_id FOR UPDATE")
            for uid, blob, have in cur.fetchall():
                try:
                    want = security.totp_verifier(keys.decrypt_totp(uid, bytes(blob)))
                except Exception as e:  # noqa: BLE001
                    bad += 1
                    print(f"  사용자 #{uid}: 풀 수 없음({type(e).__name__}) — 키 파일을 확인")
                    continue
                if have is not None:
                    if hmac.compare_digest(bytes(have), want):
                        ok += 1
                    else:
                        bad += 1
                        print(f"  사용자 #{uid}: 이미 있는 확인값이 암호문과 다름 — 확인 필요")
                    continue
                if a.apply:
                    cur.execute("UPDATE app_user_mfa SET secret_sha256 = %s WHERE user_id = %s AND secret_sha256 IS NULL", (want, uid))
                filled += 1
            if bad:
                raise SystemExit(f"문제가 있는 행 {bad}건 — 아무것도 바꾸지 않았습니다")
    finally:
        conn.close()
    print(f"이미 있음 {ok}건 · {'채움' if a.apply else '채울 것(미리 보기)'} {filled}건")
    return 0


if __name__ == "__main__":
    sys.exit(main())
