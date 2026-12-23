"""
SOC 대시보드 섹션별 스크린샷 (Playwright, 시스템 Chrome).

사용:
  export SOC_DASHBOARD_AUTH_HASH='<bcrypt 해시>'          # 대시보드 쪽 (soc_dashboard.py 로그인 게이트)
  streamlit run scripts/soc_dashboard.py --server.port 8502 --server.headless true &
  SOC_DASHBOARD_SHOOT_PW='<위 해시의 평문>' python scripts/_shoot_dashboard.py
  → screenshots/soc_*.png (SOC_DASHBOARD_SHOT_DIR 로 다른 폴더 지정 가능 — 시험 때 저장소 이미지를 덮지 않게).
  렌더 중 Streamlit 예외 박스가 하나라도 있거나 9개 섹션 중 하나라도 못 찾으면 exit 1.
  컨테이너(1-5): SOC_DASHBOARD_URL=http://127.0.0.1:8501/ (기본값)
"""
import os
import pathlib
import sys

from playwright.sync_api import sync_playwright

OUT = pathlib.Path(os.environ.get("SOC_DASHBOARD_SHOT_DIR")
                   or pathlib.Path(__file__).resolve().parent.parent / "screenshots"); OUT.mkdir(exist_ok=True)
URL = os.environ.get("SOC_DASHBOARD_URL", "http://127.0.0.1:8501/")
PW = os.environ.get("SOC_DASHBOARD_SHOOT_PW")   # 로그인 게이트(V037) 통과용 — 코드/파일에 두지 않는다

failed = []
with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome", headless=True, args=["--no-sandbox"])
    page = browser.new_page(viewport={"width": 1600, "height": 5600}, device_scale_factor=2)
    page.set_default_timeout(25000)
    page.goto(URL, wait_until="domcontentloaded", timeout=30000)
    page.wait_for_selector('[data-testid="stAppViewContainer"]', timeout=25000)

    # 로그인 게이트
    pw_box = page.locator('input[type="password"]')
    try:
        pw_box.wait_for(timeout=10000)
        if not PW:
            sys.exit("로그인 화면이 떴지만 SOC_DASHBOARD_SHOOT_PW 가 없음")
        pw_box.fill(PW)
        pw_box.press("Enter")
        print("OK login")
    except Exception:
        print("login form 없음 — 이미 인증된 세션으로 간주")

    try:
        page.wait_for_selector('.soc-table', timeout=25000)
    except Exception as e:
        print("warn soc-table:", e)
    page.wait_for_timeout(8000)

    # 전체 (긴 뷰포트 한 장)
    page.screenshot(path=str(OUT / "soc_dashboard_full.png"))
    print("OK full (tall viewport)")

    # 섹션별 (soc_dashboard.py 의 st.title / st.subheader 순서)
    for fname, heading in [
        ("a_summary_cards", "security_db · SOC 대시보드"),
        ("b_f_severity_attack", "b. 심각도별 이벤트 분포"),
        ("f_attack_tactics", "f. MITRE ATT&CK 전술별 이벤트 분포"),
        ("c_asset_risk", "c. 자산별 위험도 Top N"),
        ("d_daily_trend", "d. 일별 이벤트 추이"),
        ("e_mismatch", "e. CVSS · 심각도 불일치"),
        ("h_epss_priority", "h. EPSS 악용확률 기반 우선순위"),
        ("g_audit_log", "g. 최근 감사 로그 20건"),
        ("i_threat_matching", "i. 유사 사례 매칭"),
    ]:
        try:
            page.set_viewport_size({"width": 1600, "height": 1400})
            loc = page.get_by_role("heading", name=heading, exact=False).first
            loc.scroll_into_view_if_needed(timeout=8000)
            page.wait_for_timeout(1200)
            page.screenshot(path=str(OUT / f"soc_{fname}.png"))
            print("OK", fname)
        except Exception as e:
            failed.append(fname)
            print("skip", fname, repr(e))

    # 렌더 오류 검사: st.exception / st.error 박스
    n_exc = page.locator('[data-testid="stException"]').count()
    n_err = page.locator('[data-testid="stAlertContentError"]').count()
    print(f"stException={n_exc} stError={n_err}")
    browser.close()

print("DONE")
sys.exit(1 if (failed or n_exc or n_err) else 0)
