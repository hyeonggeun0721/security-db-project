"""
2-2 수정 — 실제 브라우저(Playwright Chromium)로 API 화면의 폼을 끝까지 눌러 본다. db-test 의 API 스크래치 DB, 일회용 사용자.

httpx(TestClient) 시험은 브라우저가 스스로 붙이는 헤더(Origin·Sec-Fetch-*·Referer)를 재현하지 못해
`Referrer-Policy: no-referrer` → 같은 사이트 폼에도 `Origin: null` → 403 을 놓쳤다. 여기서는 브라우저가 보낸 그대로 확인한다.

서버: 같은 앱(create_app)을 uvicorn(TLS) 으로 이 프로세스의 스레드에서 띄운다(127.0.0.1, 빈 포트, 일회용 자체 서명 인증서).
Chromium 은 그 인증서를 믿지 않으므로 ignore_https_errors — https 출처·`__Host-`·Secure 쿠키 동작은 그대로다.
Chromium 이 없으면 실패한다(끄려면 SKIP_BROWSER_TESTS=1 — CI 는 설치함).
"""
import base64
import datetime as dt
import ipaddress
import logging
import os
import secrets
import socket
import sys
import threading
import time

import pytest

from conftest import API_SCRATCH_DB, PROJECT_ROOT, _connect

if os.environ.get("SKIP_BROWSER_TESTS") == "1":          # 명시적으로 끌 때만 건너뛴다(없다고 조용히 넘어가지 않게)
    pytest.skip("SKIP_BROWSER_TESTS=1", allow_module_level=True)
from playwright import sync_api  # noqa: E402
sys.path.insert(0, str(PROJECT_ROOT / "api"))
import uvicorn  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from app import config as api_config  # noqa: E402
from app import passwords, security  # noqa: E402
from app.main import create_app  # noqa: E402


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _self_signed(d):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    (d / "tls.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "tls.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
    return str(d / "tls.crt"), str(d / "tls.key")


@pytest.fixture(scope="module")
def server(api_scratch_db, tmp_path_factory):
    dbname, pw = api_scratch_db
    d = tmp_path_factory.mktemp("apibrowser")
    (d / "pgpass").write_text("".join(f"localhost:5435:{dbname}:{r}:{p}\n" for r, p in pw.items()))
    (d / "mfa").write_text("1:" + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=") + "\n")
    (d / "hmac").write_text(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode() + "\n")
    port = _free_port()
    base = f"https://localhost:{port}"
    s = api_config.Settings(
        db_host=os.environ.get("PGHOST", "localhost"), db_port=int(os.environ.get("PGPORT", "5435")), db_name=dbname,
        db_sslrootcert=os.environ.get("PGSSLROOTCERT", str(PROJECT_ROOT / "deploy/certs/ca.crt")),
        pgpass_file=str(d / "pgpass"), mfa_key_file=str(d / "mfa"), hmac_key_file=str(d / "hmac"),
        allowed_hosts=(f"localhost:{port}",), origin=base, pool_max=4)
    crt, key = _self_signed(d)
    srv = uvicorn.Server(uvicorn.Config(create_app(s), host="127.0.0.1", port=port, ssl_certfile=crt, ssl_keyfile=key,
                                        log_level="warning", access_log=False, server_header=False))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(200):
        if srv.started:
            break
        time.sleep(0.05)
    assert srv.started, "uvicorn 이 뜨지 않음"
    yield base
    srv.should_exit = True
    t.join(timeout=10)


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch(args=["--host-resolver-rules=MAP localhost 127.0.0.1"])
        except Exception as e:  # noqa: BLE001 — 브라우저 바이너리 없음
            pytest.fail(f"Chromium 을 띄우지 못함 — `python -m playwright install chromium` (끄려면 SKIP_BROWSER_TESTS=1): "
                        f"{str(e).splitlines()[0][:200]}")
        yield b
        b.close()


@pytest.fixture
def adb(server):
    c = _connect(API_SCRATCH_DB)
    c.autocommit = True
    yield c
    c.close()


def _user(adb, role="ADMIN"):
    login = "br" + secrets.token_hex(4)
    pw = "Brow-" + secrets.token_urlsafe(12)
    with adb.cursor() as cur:
        cur.execute("INSERT INTO app_users (login_name, display_name, password_hash, role) VALUES (%s, %s, %s, %s) "
                    "RETURNING user_id", (login, "브라우저 시험", passwords.hash_password(pw), role))
        return cur.fetchone()[0], login, pw


def _code(adb, uid, secret):
    """DB 의 last_used_step 보다 큰, 지금 허용되는(앞뒤 1단계) 코드."""
    with adb.cursor() as cur:
        cur.execute("SELECT last_used_step FROM app_user_mfa WHERE user_id = %s", (uid,))
        row = cur.fetchone()
    last = row[0] if row else None
    t = int(time.time() // 30)
    for s in ((t - 1, t, t + 1) if time.time() % 30 < 20 else (t, t + 1)):       # 30초 경계에 걸리면 앞 단계 코드는 거부된다
        if last is None or s > last:
            return security.totp_at(secret, s)
    pytest.skip("같은 30초 안에 2단계를 너무 많이 함")


class Watch:
    """콘솔 오류·경고, 페이지 예외, 우리 서버로 간 POST 의 Origin, 4xx/5xx 응답을 모은다."""

    def __init__(self, page, base):
        self.problems, self.posts, self.bad = [], [], []
        page.on("console", lambda m: m.type in ("error", "warning") and self.problems.append(f"console {m.type}: {m.text}"))
        page.on("pageerror", lambda e: self.problems.append(f"pageerror: {e}"))
        page.on("request", lambda r: r.method == "POST" and r.url.startswith(base)
                and self.posts.append((r.url[len(base):], r.headers.get("origin"))))
        page.on("response", lambda r: r.url.startswith(base) and r.status >= 400
                and self.bad.append((r.status, r.url[len(base):])))


def test_browser_full_form_flow(server, browser, adb, caplog):
    caplog.set_level(logging.INFO, logger="api")
    base = server
    uid, login, pw = _user(adb)
    ctx = browser.new_context(ignore_https_errors=True)
    page = ctx.new_page()
    w = Watch(page, base)

    # 1) 로그인 → 2단계 등록 시작 화면
    page.goto(f"{base}/login")
    page.fill("input[name=login]", login)
    page.fill("input[name=password]", pw)
    with page.expect_response(f"{base}/login") as ri:
        page.click("button[type=submit]")
    r = ri.value
    assert r.status == 303, f"로그인 폼 POST → {r.status}, 브라우저가 보낸 Origin={r.request.headers.get('origin')!r}"
    page.wait_for_url(f"{base}/mfa")
    assert "등록 시작" in page.content()

    # 2) 등록(QR) → 코드 → 복구 코드 10개
    page.click("text=등록 시작")
    page.wait_for_selector("svg")
    manual = page.inner_text(".secret").strip()
    secret = base64.b32decode(manual + "=" * (-len(manual) % 8))
    page.fill("input[name=code]", security.totp_at(secret, int(time.time() // 30)))
    page.click("button[type=submit]")
    page.wait_for_selector("li code")
    assert page.locator("li code").count() == 10

    # 3) 계속 → 할 일(2-5 첫 화면) → 내 정보
    page.click("text=적어 두었습니다")
    page.wait_for_url(f"{base}/todo")
    page.goto(f"{base}/me")
    assert login in page.content()

    # 쿠키 속성(브라우저가 실제로 저장한 값)
    cookies = {c["name"]: c for c in ctx.cookies(base)}
    sid = cookies["__Host-sid"]
    assert sid["secure"] and sid["httpOnly"] and sid["sameSite"] == "Strict" and sid["path"] == "/"
    assert sid["domain"] == "localhost", "호스트 전용(Domain 속성 없음)"
    assert 0 < sid["expires"] - time.time() <= 8 * 3600 + 60

    # 4) 비밀번호 변경 → 세션 새 토큰
    page.click("text=비밀번호 변경")
    page.wait_for_url(f"{base}/password")
    new_pw = "Next-" + secrets.token_urlsafe(12)
    page.fill("input[name=current_password]", pw)
    page.fill("input[name=new_password]", new_pw)
    page.fill("input[name=new_password2]", new_pw)
    page.click("form[action='/password'] button[type=submit]")
    page.wait_for_url(f"{base}/me?done=password")
    assert {c["name"]: c for c in ctx.cookies(base)}["__Host-sid"]["value"] != sid["value"]

    # 5) 로그아웃 → 로그인 화면
    page.click("form[action='/logout'] button")
    page.wait_for_url(f"{base}/login")
    assert "__Host-sid" not in {c["name"] for c in ctx.cookies(base)}

    # 6) 새 비밀번호로 다시 로그인 → 2단계 확인 → 내 정보
    page.fill("input[name=login]", login)
    page.fill("input[name=password]", new_pw)
    page.click("button[type=submit]")
    page.wait_for_url(f"{base}/mfa")
    page.fill("form[action='/mfa/verify'] input[name=code]", _code(adb, uid, secret))
    page.click("form[action='/mfa/verify'] button[type=submit]")
    page.wait_for_url(f"{base}/todo")
    assert "할 일" in page.content()

    # 브라우저가 보낸 Origin 은 모두 우리 출처(null 아님), 4xx/5xx·콘솔 오류·CSP 위반 없음
    assert len(w.posts) == 7, w.posts
    assert all(o == base for _, o in w.posts), w.posts
    assert not w.bad, w.bad
    assert not w.problems, w.problems
    assert page.evaluate("document.referrer") is not None
    resp = page.request.get(f"{base}/login")
    assert resp.headers["referrer-policy"] == "same-origin"
    assert "거부 " not in caplog.text
    ctx.close()


def test_browser_null_and_cross_origin_still_403(server, browser, adb, caplog):
    caplog.set_level(logging.INFO, logger="api")
    base = server
    _, login, pw = _user(adb, "MANAGER")
    ctx = browser.new_context(ignore_https_errors=True)
    page = ctx.new_page()
    page.goto(f"{base}/login")
    token = page.locator("input[name=csrf]").get_attribute("value")

    # (a) 쿠키·CSRF 값은 모두 맞고 Origin 만 null → 403 bad_origin
    r = ctx.request.post(f"{base}/login", form={"csrf": token, "login": login, "password": pw},
                         headers={"Origin": "null"}, max_redirects=0)
    assert r.status == 403
    # (b) 다른 출처가 보낸 Origin → 403
    r = ctx.request.post(f"{base}/login", form={"csrf": token, "login": login, "password": pw},
                         headers={"Origin": "https://evil.example"}, max_redirects=0)
    assert r.status == 403

    # (c) 실제 다른 사이트 페이지의 폼이 우리 로그인으로 제출(브라우저가 Origin·Sec-Fetch-Site 를 붙임) → 403
    evil = (f'<!doctype html><form method="post" action="{base}/login">'
            f'<input name="csrf" value="{token}"><input name="login" value="{login}">'
            f'<input name="password" value="{pw}"><button id="go">go</button></form>')
    page.route("https://evil.example/**", lambda route: route.fulfill(status=200, content_type="text/html", body=evil))
    page.goto("https://evil.example/")
    with page.expect_response(f"{base}/login") as ri:
        page.click("#go")
    assert ri.value.status == 403
    assert ri.value.request.headers.get("origin") == "https://evil.example"

    # (d) Origin 이 같아도 CSRF 값이 틀리면 403 csrf
    r = ctx.request.post(f"{base}/login", form={"csrf": security.new_token(), "login": login, "password": pw},
                         headers={"Origin": base}, max_redirects=0)
    assert r.status == 403

    # 서버 로그: 종류만(토큰·비밀번호 값 없음)
    assert caplog.text.count("거부 bad_origin POST /login") == 3
    assert caplog.text.count("거부 csrf POST /login") == 1
    assert token not in caplog.text and pw not in caplog.text
    # 로그인은 일어나지 않았다
    with adb.cursor() as cur:
        cur.execute("SELECT count(*) FROM auth_events e JOIN app_users u USING (user_id) "
                    "WHERE u.login_name = %s AND e.event_type = 'LOGIN_OK'", (login,))
        assert cur.fetchone()[0] == 0
    ctx.close()
