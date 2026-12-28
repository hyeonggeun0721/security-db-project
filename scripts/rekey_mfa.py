#!/usr/bin/env python3
"""
rekey_mfa.py — 2단계(TOTP) 비밀키 암호화 키 교체의 마지막 단계(2-6C 보안 점검에서 추가).

키 교체 순서(RUN_ORDER.md 「키 교체」):
  1) secrets/api_mfa_key 맨 위에 새 줄 "<새 번호>:<새 키>" 를 넣고 옛 줄은 아래에 남긴다 → docker compose restart api
     (이때부터 새로 등록하는 2단계는 새 키로, 옛 것은 옛 키로 풀린다)
  2) 이 스크립트로 옛 키로 암호화된 행을 새 키로 다시 암호화한다(기본은 미리 보기, --apply 로 실제 변경)
  3) 옛 키로 된 행이 0 이 된 것을 확인한 뒤 키 파일에서 옛 줄을 지우고 → docker compose restart api

- DB 접속은 libpq 환경변수(PGHOST·PGPORT·PGUSER·PGDATABASE·PGPASSFILE·PGSSL*) — app_user_mfa 를 고칠 수 있는 관리 계정으로.
  API 계정(svc_api·svc_auth)에는 이 표의 직접 권한이 없다.
- 비밀키·키 값은 출력하지 않는다. 사용자 번호와 키 번호, 건수만.
- 행마다 '읽은 암호문과 같을 때만' 바꾼다(그 사이 사용자가 다시 등록했으면 건드리지 않음). 한 트랜잭션.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import psycopg2

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "api"))
from app import config, security  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--key-file", default="secrets/api_mfa_key")
    ap.add_argument("--apply", action="store_true", help="실제로 바꾼다(없으면 미리 보기)")
    a = ap.parse_args()

    mfa = config.load_mfa_keys(a.key_file)
    current = mfa[-1][0]
    keys = security.Keys(mfa, b"\0" * 32)          # HMAC 은 쓰지 않는다
    conn = psycopg2.connect("")
    by_kid: dict[int, int] = {}
    changed = failed = 0
    try:
        with conn, conn.cursor() as cur:
            cur.execute("SELECT user_id, secret_ciphertext FROM app_user_mfa ORDER BY user_id FOR UPDATE")
            for uid, blob in cur.fetchall():
                blob = bytes(blob)
                kid = blob[1] if len(blob) > 1 else -1
                by_kid[kid] = by_kid.get(kid, 0) + 1
                if kid == current:
                    continue
                try:
                    secret = keys.decrypt_totp(uid, blob)
                except Exception as e:  # noqa: BLE001
                    failed += 1
                    print(f"  사용자 #{uid}: 풀 수 없음(키 번호 {kid}, {type(e).__name__}) — 키 파일에 옛 키가 있는지 확인")
                    continue
                if a.apply:
                    cur.execute("UPDATE app_user_mfa SET secret_ciphertext = %s WHERE user_id = %s AND secret_ciphertext = %s",
                                (keys.encrypt_totp(uid, secret), uid, blob))
                    changed += cur.rowcount
                else:
                    changed += 1
            if failed:
                raise SystemExit(f"풀 수 없는 행 {failed}건 — 아무것도 바꾸지 않았습니다")
    finally:
        conn.close()
    print(f"현재 키 번호 {current}. 키 번호별 행: {dict(sorted(by_kid.items()))}")
    print(f"{'다시 암호화함' if a.apply else '다시 암호화할 것(미리 보기)'}: {changed}건")
    return 0


if __name__ == "__main__":
    sys.exit(main())
