"""
nvd_sync.py - NVD REST API 2.0 로 기존 vulnerabilities.cve_id 의 공식 상세를 가져와
             nvd_cve_details 테이블에 UPSERT 한다 (재실행 가능 / idempotent).

사전 준비:
    nvd_integration.sql 을 먼저 실행 (테이블/뷰 생성)
    pip install requests psycopg2-binary   (이미 설치돼 있으면 생략)

API 키:
    환경변수 NVD_API_KEY 가 있으면 헤더에 실어 보내고 요청 간 0.6초 대기,
    없으면 6초 대기 (NVD 권장 레이트리밋).
        export NVD_API_KEY=xxxxxxxx-xxxx-...   # https://nvd.nist.gov/developers/request-an-api-key

한 번에 다 못 하면 나눠서(3-2):
    이미지 점검으로 CVE 가 수백 건이 되면 하루 잡 제한(run_job.sh LIMIT=3600초)을 넘는다. 키가 없으면 한 건에 약 7초
    (대기 6초 + 응답) → 500건이면 약 58분. 그래서 NVD_SYNC_BUDGET_SEC(기본 2400초 = 40분, 약 340건)까지만 하고 남은 것은 다음 날 잇는다.
    순서: 아직 못 받은 것 → 지난번 오류 → 받은 지 오래된 것. 20건마다 저장하므로 중간에 끊겨도 앞의 것은 남는다.

실행:
    python3 nvd_sync.py
"""

import os
import sys
import time
import datetime as dt

import requests
import psycopg2
from psycopg2.extras import execute_values

DB_NAME = os.environ.get("PGDATABASE", "security_db")   # ETL: 로컬 trust 로 소유자 접속(읽기/쓰기).
# 잡 전용 최소권한 role(V039). 없으면 libpq 기본(PGUSER/OS 사용자) — 비밀번호는 PGPASSFILE(secrets/pgpass)
DB_USER = os.environ.get("NVD_DB_USER") or None
# 운영 시엔 비밀번호를 코드에 넣지 말고 PGPASSWORD/PGUSER/PGHOST 환경변수나 ~/.pgpass(chmod 600) 사용.
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

API_KEY = os.environ.get("NVD_API_KEY", "").strip()
SLEEP_SEC = 0.6 if API_KEY else 6.0
HEADERS = {"apiKey": API_KEY} if API_KEY else {}
REQUEST_TIMEOUT = 40
# 한 건이 최악(4번 모두 시간 초과)이면 4분쯤 걸린다 — 제한 3600초까지 20분을 남긴다
BUDGET_SEC = float(os.environ.get("NVD_SYNC_BUDGET_SEC") or 2400)
SAVE_EVERY = 20
TARGET_SQL = """
SELECT v.cve_id FROM vulnerabilities v LEFT JOIN nvd_cve_details n ON n.cve_id = v.cve_id
WHERE v.cve_id IS NOT NULL
ORDER BY CASE WHEN n.nvd_status IS NULL OR n.nvd_status = 'PENDING' THEN 0 WHEN n.nvd_status = 'ERROR' THEN 1 ELSE 2 END,
         n.synced_at, v.cve_id
"""


def pick_metric(cve: dict):
    """metrics 에서 CVSS v3.1 -> v3.0 -> v2.0 순으로 basescore/severity/vector 추출."""
    metrics = cve.get("metrics", {})
    for key, version in (("cvssMetricV31", "3.1"),
                         ("cvssMetricV30", "3.0"),
                         ("cvssMetricV2", "2.0")):
        if metrics.get(key):
            entry = metrics[key][0]
            data = entry.get("cvssData", {})
            severity = data.get("baseSeverity") or entry.get("baseSeverity")  # v2 는 entry 쪽에 있음
            return (data.get("baseScore"), severity, version, data.get("vectorString"))
    return (None, None, None, None)


def parse_iso(s):
    if not s:
        return None
    # NVD 는 타임존 없는 UTC ISO ("2021-12-10T10:15:09.143") 로 준다
    try:
        return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def fetch_cve(cve_id: str):
    """단일 CVE 조회. (status, dict|None) 반환. 429/403 은 백오프 재시도."""
    for attempt in range(1, 5):
        try:
            r = requests.get(NVD_URL, params={"cveId": cve_id},
                             headers=HEADERS, timeout=REQUEST_TIMEOUT)
        except requests.RequestException as e:
            print(f"    ! 요청 예외({attempt}/4): {e}")
            time.sleep(SLEEP_SEC * attempt)
            continue

        if r.status_code == 200:
            data = r.json()
            if data.get("totalResults", 0) == 0 or not data.get("vulnerabilities"):
                return ("NOT_FOUND", None)
            return ("SYNCED", data["vulnerabilities"][0]["cve"])

        if r.status_code in (403, 429):
            wait = SLEEP_SEC * (attempt + 1) + 5
            print(f"    ! 레이트리밋({r.status_code}) - {wait:.0f}s 대기 후 재시도")
            time.sleep(wait)
            continue

        print(f"    ! HTTP {r.status_code}: {r.text[:160]}")
        return ("ERROR", None)

    return ("ERROR", None)


UPSERT_SQL = """
INSERT INTO nvd_cve_details
    (cve_id, nvd_cvss_score, nvd_severity, nvd_cvss_version, nvd_vector_string,
     nvd_description, nvd_published_date, nvd_last_modified, nvd_reference_urls,
     nvd_status, synced_at)
VALUES %s
ON CONFLICT (cve_id) DO UPDATE SET
    nvd_cvss_score     = EXCLUDED.nvd_cvss_score,
    nvd_severity       = EXCLUDED.nvd_severity,
    nvd_cvss_version   = EXCLUDED.nvd_cvss_version,
    nvd_vector_string  = EXCLUDED.nvd_vector_string,
    nvd_description    = EXCLUDED.nvd_description,
    nvd_published_date = EXCLUDED.nvd_published_date,
    nvd_last_modified  = EXCLUDED.nvd_last_modified,
    nvd_reference_urls = EXCLUDED.nvd_reference_urls,
    nvd_status         = EXCLUDED.nvd_status,
    synced_at          = EXCLUDED.synced_at;
"""


def save(rows):
    """저장할 때만 잠깐 연결한다(NVD 를 기다리는 동안 트랜잭션을 열어 두지 않는다)."""
    if not rows:
        return
    conn = psycopg2.connect(dbname=DB_NAME, user=DB_USER)
    try:
        with conn, conn.cursor() as cur:
            execute_values(cur, UPSERT_SQL, rows)
    finally:
        conn.close()


def main():
    print(f"NVD API 키: {'사용 (요청 간 0.6s)' if API_KEY else '미사용 (요청 간 6s)'}")

    # 대상만 읽고 연결을 닫는다 — NVD 응답을 기다리는 동안(평소 2분, 느리면 10분 넘음) 트랜잭션을 열어 두면
    # svc_nvd 의 idle_in_transaction_session_timeout 에 끊긴다(2026-12-26 catchup 실행 2번 실패). 저장할 때 다시 연결.
    conn = psycopg2.connect(dbname=DB_NAME, user=DB_USER)
    with conn, conn.cursor() as cur:
        cur.execute(TARGET_SQL)
        cve_ids = [row[0] for row in cur.fetchall()]
    conn.close()
    print(f"대상 CVE {len(cve_ids)}건 (시간 한도 {BUDGET_SEC:.0f}초)\n")

    rows = []
    counts = {"SYNCED": 0, "NOT_FOUND": 0, "ERROR": 0}
    started, done = time.monotonic(), 0

    for i, cve_id in enumerate(cve_ids, 1):
        if time.monotonic() - started >= BUDGET_SEC:
            print(f"시간 한도에 닿음 — 남은 {len(cve_ids) - done}건은 다음 실행에서 이어서")
            break
        now = dt.datetime.now(dt.timezone.utc)
        print(f"[{i}/{len(cve_ids)}] {cve_id} ...", end=" ", flush=True)
        status, cve = fetch_cve(cve_id)
        counts[status] += 1

        if status == "SYNCED":
            score, severity, version, vector = pick_metric(cve)
            descs = cve.get("descriptions", [])
            en_desc = next((d["value"] for d in descs if d.get("lang") == "en"), None)
            refs = [ref["url"] for ref in cve.get("references", [])]
            rows.append((
                cve_id, score, severity, version, vector,
                en_desc, parse_iso(cve.get("published")), parse_iso(cve.get("lastModified")),
                refs, "SYNCED", now,
            ))
            print(f"OK  cvss={score} severity={severity} (v{version}) refs={len(refs)}")
        else:
            rows.append((cve_id, None, None, None, None, None, None, None, None, status, now))
            print(status)
        done += 1
        if len(rows) >= SAVE_EVERY:
            save(rows)
            rows = []

        if i < len(cve_ids):
            time.sleep(SLEEP_SEC)

    save(rows)
    conn = psycopg2.connect(dbname=DB_NAME, user=DB_USER)
    cur = conn.cursor()

    # 결과 요약
    cur.execute("""
        SELECT count(*) FILTER (WHERE nvd_status='SYNCED'),
               count(*) FILTER (WHERE nvd_status='NOT_FOUND'),
               count(*) FILTER (WHERE nvd_status='ERROR'),
               max(synced_at)
        FROM nvd_cve_details
    """)
    s, nf, err, last = cur.fetchone()
    cur.execute("SELECT count(*) FROM vw_cvss_nvd_mismatch")
    mismatch = cur.fetchone()[0]

    print("\n=== 동기화 결과 ===")
    print(f"  이번 실행 {done}/{len(cve_ids)}건: SYNCED={counts['SYNCED']}  NOT_FOUND={counts['NOT_FOUND']}  ERROR={counts['ERROR']}")
    print(f"  nvd_cve_details 누적: SYNCED={s}  NOT_FOUND={nf}  ERROR={err}  (synced_at={last})")
    print(f"  vw_cvss_nvd_mismatch 불일치 건수: {mismatch}")

    cur.close()
    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
