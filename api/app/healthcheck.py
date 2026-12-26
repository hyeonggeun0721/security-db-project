"""컨테이너 헬스체크: 컨테이너 안에서 HTTPS /healthz (개발용 CA 로 인증서 검증, Host 는 허용 목록의 첫 값)."""
import http.client
import os
import ssl
import sys


def main() -> int:
    host = os.environ.get("API_ALLOWED_HOSTS", "localhost:8443").split(",")[0].strip()
    ctx = ssl.create_default_context(cafile=os.environ.get("API_DB_SSLROOTCERT", "/run/secrets/db_ca_crt"))
    try:
        c = http.client.HTTPSConnection("127.0.0.1", 8443, timeout=4, context=ctx)
        c.request("GET", "/healthz", headers={"Host": host})
        return 0 if c.getresponse().status == 200 else 1
    except (OSError, http.client.HTTPException):
        return 1


if __name__ == "__main__":
    sys.exit(main())
