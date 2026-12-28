"""
soc_dashboard.py - security_db SOC 대시보드 (Streamlit + psycopg2 + plotly.graph_objects)

■ 로그인 게이트 (앱 레벨 방어; DB 레벨 최소권한(svc_dashboard, V043)과 함께 = defense in depth)
    비밀번호 설정(사용자가 직접 입력, 해시만 저장):
        python scripts/set_dashboard_password.py          # → secrets/dashboard_auth_hash (600)
    해시 주입: SOC_DASHBOARD_AUTH_HASH_FILE(파일 경로, 컨테이너는 compose secret) 또는 SOC_DASHBOARD_AUTH_HASH(값).
    - 비밀번호는 bcrypt 해시로만 다룬다(평문 비교 없음). 해시는 코드에 넣지 않는다.
    - 해시가 없으면 대시보드를 열지 않고 에러 후 중단한다(fail-closed).

실행 (1-5 부터 컨테이너가 기본):
    docker compose up -d dashboard        # http://127.0.0.1:8501 (sql/RUN_ORDER.md 「대시보드 컨테이너」)
    # 호스트에서 직접(개발용):
    SOC_DASHBOARD_AUTH_HASH_FILE=secrets/dashboard_auth_hash streamlit run scripts/soc_dashboard.py

DB 접속 계정 = SOC_DASHBOARD_DB_USER (컨테이너: svc_dashboard, 기본값은 사람용 security_manager):
    svc_dashboard(V043)는 이 파일의 쿼리가 읽는 컬럼·뷰만 SELECT 할 수 있고 쓰기 권한이 하나도 없다
    (default_transaction_read_only=on). security_events / responses 의 RLS 는 SELECT 전용 정책
    p_events_svc_dashboard / p_responses_svc_dashboard 로 전사 조회한다.
    쿼리를 추가하면 V043 의 GRANT 와 tests/test_service_roles.py 의 DASHBOARD_QUERIES 도 함께 고친다.

참고: 이 환경의 plotly.express 는 xarray/구버전 numpy 충돌로 import 불가라
      plotly.graph_objects 로 직접 그린다.
"""

import decimal
import os

import bcrypt
import pandas as pd
import psycopg2
import plotly.graph_objects as go
import streamlit as st

# 비밀번호는 코드에 넣지 않는다 — 컨테이너는 PGPASSFILE(compose secret → /run/app/pgpass) + PGSSLMODE 등 libpq 환경변수.
DB_DSN = dict(
    dbname=os.environ.get("PGDATABASE", "security_db"),
    user=os.environ.get("SOC_DASHBOARD_DB_USER", "security_manager"),
)

SEV_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEV_COLORS = {"LOW": "#3BA55D", "MEDIUM": "#E3B341", "HIGH": "#E8833A", "CRITICAL": "#D64045", "N/A": "#9AA0A6"}
RISK_COLORS = {"LOW": "#3BA55D", "MEDIUM": "#E3B341", "HIGH": "#E8833A", "CRITICAL": "#D64045"}

st.set_page_config(page_title="security_db SOC 대시보드", layout="wide")

# =====================================================================
# 로그인 게이트 — DB 접속/쿼리가 실행되기 전에 여기서 차단한다.
#   · 앱 레벨 방어. DB 레벨 최소권한(svc_dashboard)은 그대로 → defense in depth.
#   · 비밀번호는 bcrypt 해시로만 비교. 해시는 파일(SOC_DASHBOARD_AUTH_HASH_FILE) 또는 환경변수로만 주입.
#   · 해시 미설정 시 fail-closed (그냥 열어주지 않는다).
# =====================================================================
def _load_auth_hash():
    path = os.environ.get("SOC_DASHBOARD_AUTH_HASH_FILE")
    if path:
        try:
            with open(path, encoding="utf-8") as f:
                return f.read().strip() or None
        except OSError:
            return None
    return os.environ.get("SOC_DASHBOARD_AUTH_HASH") or None


_AUTH_HASH = _load_auth_hash()

if not _AUTH_HASH:
    st.error(
        "로그인 비밀번호가 설정되지 않아 대시보드를 열지 않습니다 — 호스트에서 아래 명령으로 "
        "비밀번호를 정한 뒤 대시보드를 다시 시작하세요:\n\n"
        "```\n"
        "python scripts/set_dashboard_password.py\n"
        "docker compose up -d --force-recreate dashboard\n"
        "```"
    )
    st.stop()

if not st.session_state.get("authenticated", False):
    st.title("🛡️ SOC 대시보드 로그인")
    _pw = st.text_input("비밀번호", type="password")
    if _pw:
        try:
            _ok = bcrypt.checkpw(_pw.encode("utf-8"), _AUTH_HASH.encode("utf-8"))
        except ValueError:
            st.error("로그인 해시 형식이 올바르지 않습니다 (bcrypt 해시가 아님).")
            _ok = False
        if _ok:
            st.session_state["authenticated"] = True
            st.rerun()
        else:
            st.error("비밀번호가 올바르지 않습니다.")
    st.stop()

with st.sidebar:
    if st.button("로그아웃"):
        st.session_state.clear()
        st.rerun()


@st.cache_resource
def get_conn():
    conn = psycopg2.connect(**DB_DSN)
    conn.set_session(readonly=True, autocommit=True)
    return conn


def q(sql):
    with get_conn().cursor() as cur:
        cur.execute(sql)
        cols = [c[0] for c in cur.description]
        rows = cur.fetchall()
    return pd.DataFrame(rows, columns=cols)


_TABLE_CSS = (
    "<style>.soc-table{border-collapse:collapse;width:100%;font-size:13px;"
    "font-family:-apple-system,Segoe UI,sans-serif}"
    ".soc-table th,.soc-table td{border:1px solid #e4e6eb;padding:5px 9px;text-align:left;"
    "white-space:nowrap}.soc-table th{background:#f3f4f6;font-weight:600}"
    ".soc-table tr:nth-child(even){background:#fafbfc}</style>"
)


def show(df, **_):
    """이 환경은 pyarrow 21 + pandas 1.4 조합이라 st.dataframe(내부적으로 pa.Table.from_pandas)
    이 깨진다(Input object was not a NumPy array). 그래서 pyarrow 를 안 타는
    df.to_html() 로 정적 테이블을 렌더한다. (읽기 전용 대시보드라 정렬/필터 UI는 불필요)"""
    d = df.reset_index(drop=True).copy()
    for c in d.columns:
        if d[c].dtype == object:
            d[c] = d[c].apply(lambda v: "" if v is None else str(v))
    st.markdown(_TABLE_CSS + d.to_html(index=False, escape=True, border=0, classes="soc-table"),
                unsafe_allow_html=True)


def bar(x, y, colors, horizontal=False, height=340, text=None):
    fig = go.Figure()
    if horizontal:
        fig.add_bar(y=x, x=y, orientation="h", marker_color=colors,
                    text=text if text is not None else y, textposition="auto")
        fig.update_layout(yaxis=dict(autorange="reversed"))
    else:
        fig.add_bar(x=x, y=y, marker_color=colors,
                    text=text if text is not None else y, textposition="auto")
    fig.update_layout(height=height, margin=dict(t=10, b=10, l=10, r=10), showlegend=False)
    return fig


st.title("🛡️ security_db · SOC 대시보드")

# --------------------------------------------------- 사이드바: 합성(SIM) 데이터 필터
# 기본값 OFF(제외). 이유: 이 대시보드는 "실제 프로젝트 데이터"(ATT&CK 매핑·의도된 급증
# 시나리오가 있는 큐레이션된 이벤트)를 보여주는 게 1차 목적이다. 합성 이벤트는
# 파이프라인이 살아있음을 보여주는 스캐폴딩이라 vuln_id/ATT&CK 가 없어 e/f 섹션을
# "(미매핑)" 으로 희석시킨다. 데모에서 "피드가 흐른다"를 보이고 싶을 때만 켠다.
_SYN_SRC = "(SELECT source_code FROM data_sources WHERE kind = 'SYNTHETIC')"
_SYN_EV = f"(SELECT event_id FROM security_events WHERE source_code IN {_SYN_SRC})"
with st.sidebar:
    st.header("표시 옵션")
    include_sim = st.checkbox(
        "합성(시뮬레이션) 데이터 포함 보기", value=False,
        help="끄면 출처 종류가 '합성'(V061 data_sources)인 이벤트와 그 대응을 "
             "모든 집계·차트·표에서 제외합니다. 손으로 적은 예시 이벤트는 '예시'로 남습니다.")
    try:
        _sim_e = int(q(f"SELECT count(*) c FROM security_events WHERE source_code IN {_SYN_SRC}")["c"][0])
        _sim_r = int(q(f"SELECT count(*) c FROM responses WHERE event_id IN {_SYN_EV}")["c"][0])
        st.caption(f"합성 이벤트 {_sim_e}건 / 대응 {_sim_r}건 · 현재 "
                   + (":green[**포함**]" if include_sim else ":orange[**제외**]"))
    except Exception:
        pass

# 필터 조각 — 3-1(V061): 설명 글자('[SIM]') 대신 출처 종류로 가린다
_EVT = "" if include_sim else f" AND e.source_code NOT IN {_SYN_SRC}"
_EVT_BARE = "" if include_sim else f" AND source_code NOT IN {_SYN_SRC}"
_EVT_W = "" if include_sim else f" WHERE source_code NOT IN {_SYN_SRC}"
# audit_log: 대상이 합성 이벤트/그 대응인 변경행을 제외 (합성 행은 삭제 안 됨)
_AUD_W = "" if include_sim else (
    " WHERE NOT (table_name='security_events' AND row_pk::int IN "
    f"{_SYN_EV})"
    "   AND NOT (table_name='responses' AND row_pk::int IN "
    f"(SELECT response_id FROM responses WHERE event_id IN {_SYN_EV}))")

st.caption(f"접속 계정: `{DB_DSN['user']}` (전사 조회 · 읽기 전용) · "
           f"합성데이터 {'포함' if include_sim else '제외'} · "
           f"새로고침 {pd.Timestamp.now():%Y-%m-%d %H:%M:%S}")

# ------------------------------------------------------------------ a. 요약 카드
open_events = int(q(f"SELECT count(*) c FROM security_events WHERE status='OPEN'{_EVT_BARE}")["c"][0])
crit_assets = int(q("SELECT count(*) c FROM vw_asset_risk_score WHERE risk_label='CRITICAL'")["c"][0])
new_24h = int(q(f"SELECT count(*) c FROM security_events WHERE detected_at >= now() - interval '24 hours'{_EVT_BARE}")["c"][0])
try:
    audit_changes = int(q(f"SELECT count(*) c FROM audit_log{_AUD_W}")["c"][0])
    audit_label = "감사로그 변경 건수(누적)"
except Exception:
    audit_changes, audit_label = -1, "감사로그(권한 없음)"

c1, c2, c3, c4 = st.columns(4)
c1.metric("미해결(OPEN) 이벤트", open_events)
c2.metric("CRITICAL 위험 자산", crit_assets)
c3.metric("최근 24h 신규 이벤트", new_24h)
c4.metric(audit_label, audit_changes)
st.divider()

# ------------------------------------------------------- b, f  심각도 / ATT&CK
colb, colf = st.columns(2)
with colb:
    st.subheader("b. 심각도별 이벤트 분포")
    df = q(f"SELECT severity, count(*) AS events FROM security_events{_EVT_W} GROUP BY severity")
    df = df.set_index("severity").reindex(SEV_ORDER).fillna(0).reset_index()
    st.plotly_chart(bar(df["severity"].tolist(), df["events"].astype(int).tolist(),
                        [SEV_COLORS[s] for s in df["severity"]]), use_container_width=True)
with colf:
    st.subheader("f. MITRE ATT&CK 전술별 이벤트 분포")
    df = q(f"""
        SELECT COALESCE(v.attack_tactic, '(미매핑)') AS tactic, count(*) AS events
        FROM security_events e
        LEFT JOIN vulnerabilities v ON v.vuln_id = e.vuln_id
        WHERE true{_EVT}
        GROUP BY 1 ORDER BY events DESC
    """)
    st.plotly_chart(bar(df["tactic"].tolist(), df["events"].astype(int).tolist(),
                        "#E8833A", horizontal=True), use_container_width=True)
st.divider()

# --------------------------------------------------------- c. 자산 위험도 Top N
st.subheader("c. 자산별 위험도 Top N (vw_asset_risk_score)")
topn = st.slider("Top N", 5, 14, 10)
df = q("""
    SELECT asset_name, department, importance_level, open_vuln_count,
           max_open_cvss, risk_score, risk_label
    FROM vw_asset_risk_score
    ORDER BY risk_score DESC, asset_name
""").head(topn).iloc[::-1]
st.plotly_chart(
    bar(df["asset_name"].tolist(), df["risk_score"].astype(float).tolist(),
        [RISK_COLORS[l] for l in df["risk_label"]], horizontal=True,
        height=max(300, 42 * len(df))),
    use_container_width=True)
st.caption("색상: 🟩 LOW · 🟨 MEDIUM · 🟧 HIGH · 🟥 CRITICAL  (risk_score = importance_level × 미해결 최대 CVSS)")
show(df.iloc[::-1], use_container_width=True, hide_index=True)
st.divider()

# ----------------------------------------------------------- d. 일별 이벤트 추이
st.subheader("d. 일별 이벤트 추이 (detected_at)")
df = q(f"""
    SELECT date_trunc('day', detected_at)::date AS day, count(*) AS events
    FROM security_events{_EVT_W} GROUP BY 1 ORDER BY 1
""")
fig = go.Figure(go.Scatter(x=df["day"], y=df["events"], mode="lines+markers",
                           line=dict(color="#4C78A8", width=2)))
fig.update_layout(height=320, margin=dict(t=10, b=10))
st.plotly_chart(fig, use_container_width=True)
st.caption("※ 급증 구간(결제API서버 2025-08-14=8건, 사내DB서버 2025-09-01=5건)이 피크로 나타남")
st.divider()

# ------------------------------------------- e. CVSS-심각도 불일치 (내부 + NVD)
st.subheader("e. CVSS · 심각도 불일치")
st.markdown("**e-1. vw_cvss_severity_mismatch** — 내부 점수(cvss_score) ↔ 라벨(severity) 정합성")
df1 = q("""
    SELECT source_table, record_id, ref_code, cvss_score,
           labeled_severity, expected_severity, severity_gap
    FROM vw_cvss_severity_mismatch
    ORDER BY severity_gap DESC, source_table, record_id
""")
show(df1)
st.caption(f"{len(df1)}건")
st.markdown("**e-2. vw_cvss_nvd_mismatch** — 우리 평가치 ↔ NVD 공식값 (severity 불일치 또는 CVSS 0.5+ 차이)")
df2 = q("""
    SELECT cve_id, our_cvss, our_severity, nvd_cvss, nvd_severity,
           nvd_cvss_version, cvss_abs_diff, severity_gap
    FROM vw_cvss_nvd_mismatch
    ORDER BY cvss_abs_diff DESC, severity_gap DESC
""")
show(df2)
st.caption(f"{len(df2)}건 · 출처: nvd_cve_details (NVD REST API 2.0)")
st.divider()

# ----------------------------------------- h. EPSS 우선순위 (CVSS × EPSS)
st.subheader("h. EPSS 악용확률 기반 우선순위 (CVSS × EPSS)")
st.caption("priority_score = cvss_score × epss_score  ·  EPSS = 향후 30일 내 악용 활동 관측 확률(FIRST.org)  ·  "
           "🔴 epss_over_cvss = CVSS 는 LOW/MEDIUM 인데 EPSS 백분위 상위 10%")
dfp = q("""
    SELECT cve_id, source, cvss_score AS cvss, cvss_severity, epss_score, epss_percentile,
           priority_score, epss_band, epss_over_cvss, open_on_assets
    FROM vw_priority_vulnerabilities
""")
colh1, colh2 = st.columns(2)
with colh1:
    st.markdown("**h-1. priority(CVSS×EPSS) 상위** — '실제 악용' 반영")
    top_p = dfp.sort_values("priority_score", ascending=False).head(8).copy()
    top_p.insert(0, "", top_p["epss_over_cvss"].map(lambda b: "🔴" if b else ""))
    show(top_p[["", "cve_id", "cvss", "cvss_severity", "epss_score",
               "epss_band", "priority_score", "open_on_assets"]])
with colh2:
    st.markdown("**h-2. CVSS 상위** — 같은 데이터, CVSS 만으로 정렬(대조군)")
    top_c = dfp.sort_values(["cvss", "priority_score"], ascending=False).head(8)
    show(top_c[["cve_id", "cvss", "cvss_severity", "epss_score",
                "priority_score", "epss_band"]])
n_over = int(dfp["epss_over_cvss"].sum()) if len(dfp) else 0
if n_over:
    gems = dfp[dfp["epss_over_cvss"]].sort_values("epss_percentile", ascending=False)
    lines = " · ".join(f"{r.cve_id}(CVSS {r.cvss} {r.cvss_severity}, EPSS 백분위 {r.epss_percentile:.3f})"
                       for r in gems.itertuples())
    st.warning(f"🔴 CVSS 로는 후순위지만 실제 악용 상위인 취약점 {n_over}건: {lines}")
else:
    st.info("현재 데이터에 'CVSS 낮음 + EPSS 상위 10%' 케이스 없음. (EPSS 미제공/저 EPSS)")
st.caption(f"{len(dfp)}건 · 출처: nvd_cve_details.epss_* (FIRST.org EPSS API) · KISA SCAN 행은 CVE 없어 제외")
st.divider()

# ------------------------------------------------------- g. 최근 감사 로그 20건
st.subheader("g. 최근 감사 로그 20건 (audit_log)")
try:
    dfa = q(f"""
        SELECT changed_at, table_name, operation, row_pk, changed_by
        FROM audit_log{_AUD_W} ORDER BY changed_at DESC, audit_id DESC LIMIT 20
    """)
    if dfa.empty:
        st.info("audit_log 가 비어 있습니다 (트리거는 활성).")
    else:
        show(dfa, use_container_width=True, height=420, hide_index=True)
except Exception as ex:
    st.warning(f"audit_log 조회 불가: {ex}")

st.divider()

# --------------------------------------------- i. 유사 사례 매칭 (수동 링크 vs 모델 자동 매칭)
st.subheader("i. 유사 사례 매칭 — 수동 연결(ground truth) vs 자동 매칭(모델 예측)")
st.caption("i-0 은 threat_reports.related_event_id 로 **사람이 직접 확인해 이어 둔** 이벤트↔리포트 "
           "쌍(정답). i-1/i-2 는 event_threat_linker.py 가 임베딩 코사인 유사도로 **모델이 알아서 "
           "찾아낸** 매칭(event_threat_matches). i-0 표의 '자동매칭 재현' 컬럼이 정답 대비 모델 재현율을 "
           "보여준다. PAST_EVENT 유사도가 THREAT_REPORT 보다 구조적으로 높게 나오는 경향이 있어(같은 "
           "이벤트 카탈로그 안에서 비교) i-1/i-2 를 각자 상위 N건으로 나눠서 보여준다.")

# ---- i-0. 수동 연결 (ground truth) ----
st.markdown("**i-0. 수동 연결 (ground truth)** — `threat_reports.related_event_id` 로 사람이 확인한 정답 쌍")
try:
    df_gt = q("""
        SELECT tr.report_id, tr.title AS report_title,
               tr.related_event_id AS event_id,
               left(coalesce(e.description,''), 55) AS event_description,
               e.detected_at,
               CASE WHEN EXISTS (
                   SELECT 1 FROM event_threat_matches m
                   WHERE m.match_type = 'THREAT_REPORT'
                     AND m.event_id = tr.related_event_id
                     AND m.matched_report_id = tr.report_id
               ) THEN 'O' ELSE 'X' END AS "자동매칭_재현"
        FROM threat_reports tr
        LEFT JOIN security_events e ON e.event_id = tr.related_event_id
        WHERE tr.related_event_id IS NOT NULL
        ORDER BY tr.report_id
    """)
    if df_gt.empty:
        st.caption("related_event_id 가 채워진 리포트가 없습니다.")
    else:
        show(df_gt, use_container_width=True, height=320, hide_index=True)
        _hit = int((df_gt["자동매칭_재현"] == "O").sum())
        st.caption(f"정답 {len(df_gt)}쌍 중 i-1(모델 자동매칭)이 같은 리포트를 잡아낸 건 "
                   f"**{_hit}건** (재현율 {_hit/len(df_gt)*100:.0f}%). "
                   "X 는 사람은 이었지만 모델이 임계값·TOP_K 안에서 못 찾은 쌍.")
except Exception as ex:
    st.warning(f"i-0 조회 불가: {ex}")

st.markdown("---")
st.markdown("**자동 매칭 (모델 예측)** — 아래 i-1/i-2 는 `event_threat_matches` (모델이 찾아낸 것)")


def _etm_query(match_type, limit):
    return q(f"""
        SELECT m.event_id, e.detected_at, e.severity AS event_severity,
               left(coalesce(e.description,''), 60) AS event_description,
               CASE WHEN m.match_type = 'THREAT_REPORT' THEN m.matched_report_title
                    ELSE left(coalesce(m.matched_event_description,''), 60) END AS matched_with,
               round(m.similarity, 3) AS similarity
        FROM vw_event_threat_matches m
        JOIN security_events e ON e.event_id = m.event_id
        {_EVT_W}{" AND" if _EVT_W else " WHERE"} m.match_type = '{match_type}'
        ORDER BY m.similarity DESC
        LIMIT {limit}
    """)


try:
    df_report = _etm_query("THREAT_REPORT", 15)
    df_past = _etm_query("PAST_EVENT", 15)

    if df_report.empty and df_past.empty:
        st.info("아직 저장된 매칭이 없습니다. `python3 scripts/event_threat_linker.py` 를 먼저 실행하세요 "
                "(launchd 로 자동화하려면 `com.security-db.threatlink.plist`, 10분 주기).")
    else:
        st.markdown("**i-1. THREAT_REPORT** — 과거 위협 인텔리전스 리포트와의 매칭")
        if df_report.empty:
            st.caption("매칭 없음 (임계값 미만이거나 threat_reports 와 무관한 이벤트뿐).")
        else:
            show(df_report, use_container_width=True, height=300, hide_index=True)
            st.caption(f"상위 {len(df_report)}건 (유사도순)")

        st.markdown("**i-2. PAST_EVENT** — 이미 임베딩된 다른 이벤트와의 매칭 (반복/유사 패턴 탐지)")
        if df_past.empty:
            st.caption("매칭 없음.")
        else:
            show(df_past, use_container_width=True, height=300, hide_index=True)
            st.caption(f"상위 {len(df_past)}건 (유사도순) · 유사도 0.9+ 는 서로 다른 자산에서 같은 "
                       "공격 패턴이 반복됐다는 신호(실제 캠페인일 수도, 합성 데이터라면 템플릿 재사용일 수도). "
                       "V035(ko-sroberta) 이후 문장 평탄화로 인한 유사도 1.000 인위적 중복은 없음.")
except Exception as ex:
    st.warning(f"event_threat_matches 조회 불가 (V033 마이그레이션 적용 여부 확인): {ex}")
st.divider()

# ------------------------------------------- 부록. NVD 신규 CVE 워치 후보
with st.expander("부록 · NVD 신규 CVE 워치 후보 (nvd_watch_candidates)"):
    try:
        dfw = q("""
            SELECT cve_id, matched_keywords, nvd_cvss_score, nvd_severity,
                   nvd_published_date::date AS published, review_status
            FROM nvd_watch_candidates ORDER BY nvd_cvss_score DESC NULLS LAST
        """)
        show(dfw, use_container_width=True, height=300, hide_index=True)
        st.caption(f"{len(dfw)}건 · 분석가 검토 큐 (자동 병합 안 함)")
    except Exception as ex:
        st.warning(f"nvd_watch_candidates 조회 불가: {ex}")
