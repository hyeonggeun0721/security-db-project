"""설정 — 환경변수(비밀 아님) + secret 파일(비밀). 비밀값은 이 모듈 밖으로 문자열로 흘리지 않는다(로그·repr 금지)."""
from __future__ import annotations

import base64
import os
from dataclasses import dataclass, field


class SecretError(RuntimeError):
    """비밀 파일을 읽을 수 없음. 메시지에 값은 넣지 않는다."""


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError as e:
        raise SecretError(f"비밀 파일을 읽을 수 없음: {path} ({e.__class__.__name__})") from None


def pgpass_password(path: str, user: str) -> str:
    """libpq pgpass 형식(host:port:db:user:password)에서 user 의 비밀번호. host·port·db 는 보지 않는다(파일이 API 전용)."""
    for line in _read(path).splitlines():
        if not line or line.startswith("#"):
            continue
        # 이스케이프(\: \\)를 고려해 나눈다
        parts, cur, esc = [], [], False
        for ch in line:
            if esc:
                cur.append(ch)
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == ":" and len(parts) < 4:
                parts.append("".join(cur))
                cur = []
            else:
                cur.append(ch)
        parts.append("".join(cur))
        if len(parts) == 5 and parts[3] == user:
            return parts[4]
    raise SecretError(f"{path} 에 {user} 줄이 없음")


def load_mfa_keys(path: str) -> dict[int, bytes]:
    """'<번호>:<base64 32바이트>' 줄들. 첫 줄이 새로 암호화할 때 쓰는 키, 나머지는 복호화만(키 교체용)."""
    keys: dict[int, bytes] = {}
    order: list[int] = []
    for line in _read(path).splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        kid_s, _, b64 = line.partition(":")
        try:
            kid = int(kid_s)
            raw = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
        except ValueError:
            raise SecretError(f"{path}: 형식 오류(번호:base64)") from None
        if not 1 <= kid <= 255 or len(raw) != 32:
            raise SecretError(f"{path}: 키 번호 1~255, 키 32바이트여야 함")
        keys[kid] = raw
        order.append(kid)
    if not keys:
        raise SecretError(f"{path}: 키 없음")
    keys[0] = keys[order[0]]          # 0 = 현재 키(암호화용) 별칭
    keys[-1] = bytes([order[0]])      # 현재 키 번호
    return keys


def load_raw_key(path: str) -> bytes:
    b64 = _read(path).strip()
    try:
        raw = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
    except ValueError:
        raise SecretError(f"{path}: base64 형식 오류") from None
    if len(raw) < 32:
        raise SecretError(f"{path}: 32바이트 이상이어야 함")
    return raw


@dataclass(frozen=True)
class Settings:
    db_host: str = "db"
    db_port: int = 5432
    db_name: str = "security_db"
    db_sslmode: str = "verify-full"
    db_sslrootcert: str = "/run/secrets/db_ca_crt"
    pgpass_file: str = "/run/secrets/pgpass_api"
    mfa_key_file: str = "/run/secrets/api_mfa_key"
    hmac_key_file: str = "/run/secrets/api_hmac_key"
    allowed_hosts: tuple[str, ...] = ("localhost:8443",)
    origin: str = "https://localhost:8443"
    api_role: str = "svc_api"
    auth_role: str = "svc_auth"
    pool_min: int = 1
    pool_max: int = 8
    max_body_bytes: int = 64 * 1024
    hash_concurrency: int = 4           # argon2id 1회 64 MiB — 동시에 이 이상 돌리지 않는다
    totp_issuer: str = "security_db"
    extra: dict = field(default_factory=dict)

    @classmethod
    def from_env(cls) -> "Settings":
        e = os.environ.get
        return cls(
            db_host=e("API_DB_HOST", "db"),
            db_port=int(e("API_DB_PORT", "5432")),
            db_name=e("API_DB_NAME", "security_db"),
            db_sslmode=e("API_DB_SSLMODE", "verify-full"),
            db_sslrootcert=e("API_DB_SSLROOTCERT", "/run/secrets/db_ca_crt"),
            pgpass_file=e("API_PGPASS_FILE", "/run/secrets/pgpass_api"),
            mfa_key_file=e("API_MFA_KEY_FILE", "/run/secrets/api_mfa_key"),
            hmac_key_file=e("API_HMAC_KEY_FILE", "/run/secrets/api_hmac_key"),
            allowed_hosts=tuple(h.strip() for h in e("API_ALLOWED_HOSTS", "localhost:8443").split(",") if h.strip()),
            origin=e("API_ORIGIN", "https://localhost:8443"),
            pool_max=int(e("API_POOL_MAX", "8")),
        )
