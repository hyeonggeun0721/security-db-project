"""비밀번호: argon2id 계산 + 정책. 맞는지는 DB 가 판단한다(V065) — 여기서는 결과값만 만든다. FastAPI 에 의존하지 않는다(첫 관리자 스크립트 scripts/api_admin.py 도 같이 쓴다)."""
from __future__ import annotations

import base64
import hashlib
import re
import secrets
import threading
from pathlib import Path

from argon2.low_level import ARGON2_VERSION, Type, hash_secret_raw

MIN_LEN = 12
MAX_LEN = 128           # 아주 긴 입력으로 해시 비용을 키우는 것을 막는다

# argon2id(RFC 9106 의 낮은 메모리 권장값): t=3, m=64 MiB, p=4. DB 의 제약(app_users_password_hash_phc)도 이 값만 받는다 —
# 바꾸려면 새 마이그레이션과 함께(모두 같은 조건이어야 있는 아이디를 구별할 수 없다)
MEMORY_KIB, TIME_COST, PARALLELISM, HASH_LEN, SALT_LEN = 65536, 3, 4, 32, 16

_COMMON_FILE = Path(__file__).with_name("common_passwords.txt")
_SEQUENCES = ("0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz2wsx3edc")


def _load_common() -> frozenset[str]:
    words = set()
    for line in _COMMON_FILE.read_text(encoding="utf-8").splitlines():
        w = line.strip().lower()
        if w and not w.startswith("#"):
            words.add(w)
    return frozenset(words)


COMMON = _load_common()


def policy_error(password: str, login_name: str = "", display_name: str = "") -> str | None:
    """정책 위반이면 사용자에게 보여 줄 이유, 통과면 None. 비밀번호 자체는 메시지에 넣지 않는다."""
    if not isinstance(password, str):
        return "비밀번호 형식이 올바르지 않습니다."
    n = len(password)
    if n < MIN_LEN:
        return f"비밀번호는 {MIN_LEN}자 이상이어야 합니다."
    if n > MAX_LEN:
        return f"비밀번호는 {MAX_LEN}자 이하여야 합니다."
    if password != password.strip():
        return "비밀번호 앞뒤에 공백을 둘 수 없습니다."
    if any(ord(c) < 32 for c in password):
        return "비밀번호에 제어 문자를 넣을 수 없습니다."
    low = password.lower()
    for name in (login_name, display_name):
        name = (name or "").strip().lower()
        if len(name) >= 3 and name in low:
            return "비밀번호에 아이디나 이름을 넣을 수 없습니다."
    core = re.sub(r"[\W\d_]+$", "", re.sub(r"^[\W\d_]+", "", low))   # 앞뒤 숫자·기호를 뗀 본체
    if low in COMMON or core in COMMON or low.replace(" ", "") in COMMON:
        return "너무 흔한 비밀번호입니다."
    if len(set(low)) <= 3:
        return "같은 문자를 반복한 비밀번호는 쓸 수 없습니다."
    if len(_strip_sequences(low)) < 6:
        return "키보드·숫자 순서가 대부분인 비밀번호는 쓸 수 없습니다."
    return None


def _strip_sequences(low: str) -> str:
    """순서 문자열(1234·abcd·qwer… 정방향·역방향) 4자 이상 조각과 기호를 지운 나머지."""
    rest = re.sub(r"[\W_]+", "", low)
    for seq in _SEQUENCES:
        for s in (seq, seq[::-1]):
            for k in range(len(s), 3, -1):
                for i in range(len(s) - k + 1):
                    rest = rest.replace(s[i:i + k], "")
    return rest


_slots: threading.BoundedSemaphore | None = None


def set_concurrency(n: int) -> None:
    """argon2 동시 실행 상한(메모리 64 MiB × n)."""
    global _slots
    _slots = threading.BoundedSemaphore(max(1, n))


def _guard():
    return _slots if _slots is not None else _NullCtx()


class _NullCtx:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def derive(password: str, salt: bytes) -> bytes:
    """argon2id 결과값(32바이트). **비밀번호만큼 민감하다** — 바인드 인자로 DB 확인 함수에만 넘기고, 저장·기록하지 않는다."""
    if len(salt) != SALT_LEN:
        raise ValueError("소금값 길이")
    raw = (password if isinstance(password, str) else "")[:MAX_LEN].encode("utf-8", "surrogatepass")
    with _guard():
        return hash_secret_raw(raw, salt, TIME_COST, MEMORY_KIB, PARALLELISM, HASH_LEN, Type.ID, ARGON2_VERSION)


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode().rstrip("=")


def hash_password(password: str) -> str:
    """새 비밀번호의 저장값: 결과값이 아니라 sha256(결과값). 이 글자로는 로그인할 수 없다."""
    salt = secrets.token_bytes(SALT_LEN)
    verifier = hashlib.sha256(derive(password, salt)).digest()
    return f"$argon2id-sha256$v={ARGON2_VERSION}$m={MEMORY_KIB},t={TIME_COST},p={PARALLELISM}${_b64(salt)}${_b64(verifier)}"
