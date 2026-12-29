#!/usr/bin/env python3
"""
import_image_scan.py — Trivy 이미지 점검 결과(JSON)를 security_db 로 가져오기 (3-2, V063)

Trivy 결과(형식 SchemaVersion 2, `trivy image --format json`)를 읽어 필요한 칸만 뽑고, DB 함수 fn_image_scan_import() 를
**한 번** 부른다. 전부 들어가거나 전혀 안 들어간다. 최종 확인(이미지 이름·시각·DB 날짜·갑자기 0건 등)은 DB 함수가 한다 —
이 스크립트가 쓰는 계정 svc_image_scan 은 그 함수 실행 말고는 아무것도 못 한다.

  - 높음·긴급만 가져온다. 등급은 Trivy 가 고른 값(Severity, 출처는 SeveritySource) 그대로.
  - CVSS 점수는 NVD → 등급 출처 → redhat → ghsa → 나머지(이름순) 중 처음 있는 V3(없으면 V4.0). 없으면 비워 둔다.
  - Trivy 결과의 링크(PrimaryURL·References)와 긴 설명은 가져오지 않는다.
  - 취약점 DB 날짜는 결과 파일에 없어 `trivy version --format json` 출력(--version-file)에서 읽는다.

사용:
  python scripts/import_image_scan.py --version-file version.json --report security-db/api:2-2=api.json [--report ...] [--dry-run]
    --dry-run              DB 에 접속하지 않고 이미지별 건수만 출력(가져오기 전 확인용)
    --confirm-zero IMAGE   지난번에 많던 것이 0건이 된 이미지를 확인했음(이미지 이름, 태그 없이)
환경변수: PGHOST·PGPORT 등 libpq 표준, IMAGE_SCAN_DB_USER(기본 svc_image_scan)
종료코드: 0 성공(같은 결과라 바뀐 것 없음 포함), 2 결과를 거부, 1 그 밖의 실패(접속 등)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import db_target_guard  # noqa: E402

DB_NAME = os.environ.get("PGDATABASE", "security_db")
DB_USER = os.environ.get("IMAGE_SCAN_DB_USER") or "svc_image_scan"
MAX_FILE = 200 * 1024 * 1024
SEVERITIES = ("HIGH", "CRITICAL")
PKG_CLASSES = ("os-pkgs", "lang-pkgs")
CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


class Rejected(Exception):
    """결과를 받아들일 수 없음 — 아무것도 넣지 않는다."""


def _load(path):
    p = Path(path)
    try:
        if p.stat().st_size > MAX_FILE:
            raise Rejected(f"{p.name}: 파일이 너무 큼")
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise Rejected(f"{p.name}: JSON 으로 읽을 수 없음({type(e).__name__})") from None
    if not isinstance(data, dict):
        raise Rejected(f"{p.name}: 형식이 다름")
    return data


def _obj(v):
    return v if isinstance(v, dict) else {}


def _list(v, what):
    if v is None:
        return []
    if not isinstance(v, list) or not all(isinstance(x, dict) for x in v):
        raise Rejected(f"{what} 형식이 다름")
    return v


def _text(v, limit):
    """글자면 제어 문자를 빈칸으로 바꾸고 자른다(DB 도 다시 한다). 아니면 None."""
    if not isinstance(v, str):
        return None
    return CTRL.sub(" ", v).strip()[:limit] or None


def _cvss(v):
    table = _obj(v.get("CVSS"))
    order = ["nvd", v.get("SeveritySource"), "redhat", "ghsa", *sorted(table)]
    for src in order:
        entry = _obj(table.get(src)) if isinstance(src, str) else {}
        for key in ("V3Score", "V40Score"):
            s = entry.get(key)
            if isinstance(s, (int, float)) and not isinstance(s, bool) and 0 < s <= 10:
                return round(float(s), 1)
    return None


def parse_version(data):
    """`trivy version --format json` → (Trivy 버전, 취약점 DB 갱신 시각)"""
    version, updated = data.get("Version"), _obj(data.get("VulnerabilityDB")).get("UpdatedAt")
    if not isinstance(version, str) or not isinstance(updated, str):
        raise Rejected("버전 파일에 Version 또는 VulnerabilityDB.UpdatedAt 이 없음(취약점 DB 를 받지 못했을 수 있음)")
    return version, updated


def _strip_registry(ref):
    """Docker 가 앞에 붙이는 기본 저장소 이름만 뗀다."""
    for prefix in ("docker.io/library/", "docker.io/"):
        if ref.startswith(prefix):
            return ref[len(prefix):]
    return ref


def parse_report(ref, data, version, db_updated):
    """Trivy 결과 하나 → fn_image_scan_import 의 images 원소. ref = 우리가 점검하려던 이미지(이름:태그)."""
    if data.get("SchemaVersion") != 2 or data.get("ArtifactType") != "container_image":
        raise Rejected(f"{ref}: Trivy 이미지 결과(SchemaVersion 2)가 아님")
    trivy = _obj(data.get("Trivy")).get("Version")
    if trivy is not None and trivy != version:
        raise Rejected(f"{ref}: 결과의 Trivy 버전이 버전 파일과 다름")
    meta = _obj(data.get("Metadata"))
    tags = meta.get("RepoTags")
    if not isinstance(tags, list) or ref not in [_strip_registry(t) for t in tags if isinstance(t, str)]:
        raise Rejected(f"{ref}: 결과가 이 이미지의 것이 아님(RepoTags)")
    os_info = _obj(meta.get("OS"))
    family, name = _text(os_info.get("Family"), 40), _text(os_info.get("Name"), 40)
    if not family or not name or family == "none":
        raise Rejected(f"{ref}: OS 를 알아보지 못함")

    counts = dict.fromkeys(PKG_CLASSES, 0)
    findings = []
    for res in _list(data.get("Results"), f"{ref}: Results"):
        cls = res.get("Class")
        if cls not in PKG_CLASSES:
            continue
        counts[cls] += len(_list(res.get("Packages"), f"{ref}: Packages"))
        for v in _list(res.get("Vulnerabilities"), f"{ref}: Vulnerabilities"):
            if v.get("Severity") not in SEVERITIES:
                continue
            row = {
                "id": v.get("VulnerabilityID"), "pkg_type": res.get("Type"), "pkg_name": v.get("PkgName"),
                "installed": v.get("InstalledVersion"), "severity": v["Severity"],
            }
            if not all(isinstance(x, str) and x.strip() for x in row.values()):
                raise Rejected(f"{ref}: 번호·패키지·버전이 빠진 발견이 있음")
            row["pkg_name"], row["pkg_type"] = CTRL.sub(" ", row["pkg_name"]), CTRL.sub(" ", row["pkg_type"])
            row["installed"] = _text(row["installed"], 200)
            published = _text(v.get("PublishedDate"), 40)
            row |= {
                "fixed": _text(v.get("FixedVersion"), 300), "status": _text(v.get("Status"), 40),
                "severity_source": _text(v.get("SeveritySource"), 40), "cvss": _cvss(v),
                "title": _text(v.get("Title"), 300) or _text(v.get("Description"), 300),
                "published": published[:10] if published and re.match(r"\d{4}-\d\d-\d\d", published) else None,
            }
            if cls == "lang-pkgs":        # 3-2C(V064): 어느 프로그램·위치의 것인지. OS 패키지의 Target 은 태그·OS 버전 글자라 보내지 않는다
                row["target"] = _text(res.get("Target"), 200)
                if not row["target"]:
                    raise Rejected(f"{ref}: 언어 패키지의 위치(Target)가 없음")
            findings.append(row)
    if counts["os-pkgs"] == 0:
        raise Rejected(f"{ref}: 결과가 비었음(OS 패키지를 하나도 못 찾음)")
    # 같은 결과 = 같은 내용. 경로(target)를 뺀 순서는 V063 때와 같게 둔다 — 그때 넣은 결과를 경로와 함께 다시 넣으면
    # DB 가 경로만 뺀 해시로 같은 점검인지 알아보고 경로만 채운다(V064)
    findings.sort(key=lambda r: (json.dumps({k: v for k, v in r.items() if k != "target"}, sort_keys=True, ensure_ascii=False),
                                 r.get("target") or ""))
    return {
        "image": ref.rsplit(":", 1)[0], "ref": ref, "digest": meta.get("ImageID"), "trivy_version": version,
        "db_updated_at": db_updated, "scanned_at": data.get("CreatedAt"), "os_name": f"{family} {name}",
        "os_eosl": os_info.get("EOSL") is True, "os_packages": counts["os-pkgs"], "lang_packages": counts["lang-pkgs"],
        "findings": findings,
    }


def summarize(img):
    """이미지별 건수(취약점 번호 기준 — 패키지 여러 개는 하나)."""
    by = {}
    for f in img["findings"]:
        g = by.setdefault(f["id"], {"crit": False, "fix": False})
        g["crit"] |= f["severity"] == "CRITICAL"
        g["fix"] |= f["fixed"] is not None
    n = lambda crit, fix: sum(1 for g in by.values() if g["crit"] == crit and g["fix"] == fix)  # noqa: E731
    return {"critical_fixable": n(True, True), "critical_unfixed": n(True, False),
            "high_fixable": n(False, True), "high_unfixed": n(False, False)}


def build_batch(version_file, reports):
    version, db_updated = parse_version(_load(version_file))
    return {"format": 1, "images": [parse_report(ref, _load(path), version, db_updated) for ref, path in reports]}


def import_batch(conn, batch, confirm_zero=()):
    with conn.cursor() as cur:
        cur.execute("SELECT fn_image_scan_import(%s::jsonb, %s)", (json.dumps(batch, ensure_ascii=False), list(confirm_zero)))
        out = cur.fetchone()[0]
    conn.commit()
    return out


def _report_arg(s):
    ref, sep, path = s.partition("=")
    if not sep or not re.fullmatch(r"[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9_][A-Za-z0-9._-]*", ref):
        raise argparse.ArgumentTypeError("이름:태그=결과파일 형식이어야 합니다")
    return ref, path


def main(argv=None):
    ap = argparse.ArgumentParser(description="Trivy 이미지 점검 결과 가져오기")
    ap.add_argument("--version-file", required=True, help="trivy version --format json 출력")
    ap.add_argument("--report", action="append", type=_report_arg, required=True, metavar="이름:태그=파일")
    ap.add_argument("--confirm-zero", action="append", default=[], metavar="이미지")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    try:
        batch = build_batch(a.version_file, a.report)
    except Rejected as e:
        print(f"거부: {e}", file=sys.stderr)
        return 2
    for img in batch["images"]:
        s = summarize(img)
        print(f"{img['ref']}  {img['os_name']}{' (지원 종료)' if img['os_eosl'] else ''}  점검 {img['scanned_at']}  DB {img['db_updated_at']}")
        print(f"  긴급: 고친 버전 있음 {s['critical_fixable']} / 없음 {s['critical_unfixed']}   "
              f"높음: 있음 {s['high_fixable']} / 없음 {s['high_unfixed']}   (패키지 줄 {len(img['findings'])})")
    if a.dry_run:
        print("(dry-run) DB 에 넣지 않음")
        return 0

    why = db_target_guard.refusal(DB_NAME, DB_USER)
    if why:
        print(f"중단: {why}", file=sys.stderr)
        return 1
    import psycopg2
    conn = None
    try:
        conn = psycopg2.connect(dbname=DB_NAME, user=DB_USER, connect_timeout=10)
        out = import_batch(conn, batch, a.confirm_zero)
    except psycopg2.Error as e:
        msg = (e.diag.message_primary if e.diag else None) or str(e).strip().splitlines()[0]
        print(f"{'거부' if e.pgcode == '22023' else '실패'}: {msg}", file=sys.stderr)
        return 2 if e.pgcode == "22023" else 1
    finally:
        if conn is not None:
            conn.close()
    for r in out["images"]:
        if r["result"] == "unchanged":
            print(f"{r['image']}: 이미 넣은 결과 — 바뀐 것 없음")
        elif r["result"] == "targets_filled":
            print(f"{r['image']}: 이미 넣은 결과 — 프로그램 위치만 채움(옛 줄 {r['filled']}개)")
        else:
            print(f"{r['image']}: 넣음(회차 {r['scan_run_id']}) — 열린 처리 건 {r['open_cases']}, "
                  f"그중 이번 점검에 안 나온 것 {r['open_not_in_scan']}, 수정본 없음 {r['unfixed']}")
    print(f"새 처리 건 {out['new_cases']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
