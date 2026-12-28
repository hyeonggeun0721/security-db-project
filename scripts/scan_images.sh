#!/bin/bash
# =====================================================================
# scan_images.sh — compose 가 쓰는 이미지 3종을 Trivy 로 점검하고 DB 로 가져온다 (3-2, 맥 전용)
#
#   compose.yaml 의 security-db/* 이미지 → docker save 로 꺼낸 파일 → digest 로 고정한 Trivy 컨테이너 → import_image_scan.py
#
#   - Trivy 컨테이너에 Docker 소켓을 주지 않는다. 루트 파일시스템 읽기 전용, 권한(capability) 0, 일반 사용자.
#   - 두 단계로 나눈다: ① 취약점 DB 받기 = 인터넷은 되지만 우리 이미지는 안 보임, ② 검사 = 이미지는 보이지만 네트워크 없음.
#   - 결과는 logs/image_scan/results/<시각>/ (gitignore, 700). 고치지 않은 취약점 목록이 들어 있으니 밖에 올리지 않는다. 최근 8번만 둔다.
#   - 꺼낸 이미지 파일·Trivy 작업 파일은 성공·실패와 관계없이 끝날 때 지운다. 취약점 DB 캐시만 남긴다.
#   - 디스크 여유가 모자라면(이미지 크기 합 × 2 + 2GB 를 쓰고도 10GB 가 남지 않으면) 시작하지 않는다.
#   - 한 번에 하나만 돈다.
#
# 사용:  bash scripts/scan_images.sh                       # 점검 + 가져오기
#        bash scripts/scan_images.sh --no-import           # 점검하고 건수만 출력(DB 에 넣지 않음)
#        bash scripts/scan_images.sh --if-due              # 마지막 성공이 7일 지났을 때만(launchd 가 매일 부른다)
#        bash scripts/scan_images.sh --confirm-zero security-db/api   # 많던 것이 0건이 된 것을 확인했음
#   --no-import 로 만든 결과를 나중에 넣기: 끝에 출력되는 import_image_scan.py 명령을 그대로 쓴다.
# 종료코드: 0 성공·할 때가 아님·이미 도는 중, 2 결과 거부, 1 그 밖의 실패
# =====================================================================
set -euo pipefail
umask 077

# Trivy 0.77.0 (2026-12-01). 2026-12-28 에 ghcr.io 와 Docker Hub 의 digest 가 같음을 확인. 올릴 때는 두 곳을 다시 비교하고 이 줄만 바꾼다
TRIVY_IMAGE="ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"

PROJ="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASE="${IMAGE_SCAN_DIR:-$PROJ/logs/image_scan}"
DOCKER="${DOCKER_BIN:-docker}"
PY="${PYTHON:-$PROJ/.venv/bin/python}"
STAMP="$BASE/last_success"
DUE_SEC=$((7 * 86400 - 3600))          # 7일. 매일 같은 시각에 깨어나므로 몇 초 모자라 하루 밀리지 않게 1시간 덜 센다
KEEP_FREE_KB=$((10 * 1000 * 1000))     # 다 쓰고도 남겨 둘 여유(바깥 감시의 '위험' 기준 10GB)
DB_KB=$((2 * 1000 * 1000))             # 취약점 DB·작업 파일 몫
KEEP_RESULTS=8

IF_DUE=0; IMPORT=1; CONFIRM=()
while [ $# -gt 0 ]; do
    case "$1" in
        --if-due) IF_DUE=1 ;;
        --no-import) IMPORT=0 ;;
        --confirm-zero) [ $# -ge 2 ] || { echo "--confirm-zero 뒤에 이미지 이름이 필요합니다" >&2; exit 1; }
                        CONFIRM+=(--confirm-zero "$2"); shift ;;
        *) echo "모르는 옵션: $1" >&2; exit 1 ;;
    esac
    shift
done

say() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*"; }

START="$(date +%s)"
if [ "$IF_DUE" = 1 ] && [ -f "$STAMP" ]; then
    LAST="$(tr -cd '0-9' < "$STAMP" | cut -c1-12)"
    if [ -n "$LAST" ] && [ "$LAST" -le "$START" ] && [ $((START - LAST)) -lt "$DUE_SEC" ]; then
        say "할 때가 아님 — 마지막 성공 $(((START - LAST) / 86400))일 전"
        exit 0
    fi
fi

mkdir -p "$BASE" "$BASE/cache" "$BASE/results"
chmod 700 "$BASE"

# --- 하나만 돌게 (macOS 에는 flock 이 없어 mkdir 로). 죽은 프로세스가 남긴 잠금은 걷어 낸다 ---
LOCK="$BASE/lock"
if ! mkdir "$LOCK" 2>/dev/null; then
    OTHER="$(cat "$LOCK/pid" 2>/dev/null || true)"
    if [ -z "$OTHER" ] || kill -0 "$OTHER" 2>/dev/null; then
        # pid 가 아직 안 적힌 잠금은 막 시작한 것일 수 있다 — 10분이 넘었을 때만 버려진 것으로 본다
        if [ -n "$OTHER" ] || [ -z "$(find "$LOCK" -maxdepth 0 -mmin +10 2>/dev/null)" ]; then
            say "이미 도는 중 — 건너뜀"
            exit 0
        fi
    fi
    say "끝나지 않고 죽은 실행의 잠금을 걷어 냄"
    rm -f "$LOCK/pid"; rmdir "$LOCK" 2>/dev/null || true
    mkdir "$LOCK" 2>/dev/null || { say "이미 도는 중 — 건너뜀"; exit 0; }
fi
echo $$ > "$LOCK/pid"

WORK=""; OK=0
CNAME="security-db-trivy-$$"
finish() {
    rc=$?
    trap - EXIT
    "$DOCKER" rm -f "$CNAME" >/dev/null 2>&1 || true        # 중간에 끊긴 우리 컨테이너만
    if [ -n "$WORK" ]; then rm -rf "$WORK"; fi
    rm -f "$LOCK/pid"; rmdir "$LOCK" 2>/dev/null || true
    if [ "$OK" != 1 ]; then
        say "실패(종료코드 $rc) — DB 에는 아무것도 넣지 않았음"
        if [ "$IF_DUE" = 1 ]; then      # 자동 실행일 때만 알린다. 취약점 내용은 넣지 않는다
            "$PY" -c 'import sys; sys.path.insert(0, sys.argv[1]); from alert_notifier import notify
notify("security_db 이미지 점검 실패", "자동 점검이 끝까지 돌지 못했습니다(종료코드 " + sys.argv[2] + "). 로그: security-db-imagescan.out.log·err.log")' \
                "$PROJ/scripts" "$rc" || true
        fi
        [ "$rc" != 0 ] || rc=1
    fi
    exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
WORK="$(mktemp -d "$BASE/work.XXXXXX")"
# 갑자기 꺼져 남은 옛 작업 폴더(이미지 파일) 정리 — 잠금을 쥐고 있으므로 쓰는 중인 것은 없다
for d in "$BASE"/work.*; do [ "$d" = "$WORK" ] || rm -rf "$d"; done

case "$TRIVY_IMAGE" in *@sha256:*) ;; *) say "Trivy 이미지가 digest 로 고정돼 있지 않음"; exit 1 ;; esac
"$DOCKER" info >/dev/null 2>&1 || { say "Docker 가 응답하지 않음"; exit 1; }

IMAGES=()
while IFS= read -r i; do IMAGES+=("$i"); done < <(sed -n 's/^[[:space:]]*image:[[:space:]]*\(security-db\/[^[:space:]]*\).*/\1/p' "$PROJ/compose.yaml" | sort -u)
[ "${#IMAGES[@]}" = 3 ] || { say "compose.yaml 의 security-db/* 이미지가 3개가 아님(${#IMAGES[@]}개)"; exit 1; }

# --- 디스크 ---
SUM=0
for i in "${IMAGES[@]}"; do
    SIZE="$("$DOCKER" image inspect --format '{{.Size}}' "$i")" || { say "이미지가 없음: $i"; exit 1; }
    SUM=$((SUM + SIZE / 1000))
done
NEED=$((SUM * 2 + DB_KB + KEEP_FREE_KB))
FREE="$(df -Pk "$BASE" | awk 'NR == 2 { print $4 }')"
if [ "$FREE" -lt "$NEED" ]; then
    say "디스크 여유가 모자라 시작하지 않음: 여유 $((FREE / 1000000))GB, 필요 $((NEED / 1000000))GB"
    exit 1
fi

# --- Trivy ---
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$BASE/results/$TS"
mkdir -p "$OUT" "$WORK/in" "$WORK/tmp"
trivy() {      # trivy <네트워크> <추가 마운트…> -- <trivy 인자…>
    local net="$1"; shift
    local mounts=()
    while [ "$1" != "--" ]; do mounts+=(-v "$1"); shift; done
    shift
    "$DOCKER" run --rm --name "$CNAME" --network "$net" --read-only --cap-drop ALL --security-opt no-new-privileges \
        --user "$(id -u):$(id -g)" --pids-limit 512 --memory 4g --cpus 2 --tmpfs /tmp:rw,noexec,nosuid,size=64m \
        -e HOME=/tmp -e TMPDIR=/work -v "$WORK/tmp:/work" -v "$BASE/cache:/cache" ${mounts[@]+"${mounts[@]}"} \
        "$TRIVY_IMAGE" --cache-dir /cache --quiet "$@"
}

say "취약점 DB 받기"
trivy bridge -- image --download-db-only --disable-telemetry --skip-version-check
trivy none -- version --format json > "$OUT/version.json"

REPORTS=()
for i in "${IMAGES[@]}"; do
    f="$(echo "$i" | tr '/:' '__')"
    say "검사 $i"
    "$DOCKER" save -o "$WORK/in/$f.tar" "$i"
    trivy none "$WORK/in:/in:ro" "$OUT:/out" -- image --input "/in/$f.tar" --format json --output "/out/$f.json" \
        --scanners vuln --severity HIGH,CRITICAL --list-all-pkgs --timeout 15m \
        --skip-db-update --skip-java-db-update --offline-scan --disable-telemetry --skip-version-check
    rm -f "$WORK/in/$f.tar"
    REPORTS+=(--report "$i=$OUT/$f.json")
done

# --- 가져오기 (접속 설정이 없으면 운영 컨테이너 DB. 비밀번호는 PGPASSFILE) ---
export PGHOST="${PGHOST:-localhost}" PGPORT="${PGPORT:-5434}" PGSSLMODE="${PGSSLMODE:-verify-full}"
export PGSSLROOTCERT="${PGSSLROOTCERT:-$PROJ/deploy/certs/ca.crt}" PGPASSFILE="${PGPASSFILE:-$PROJ/secrets/pgpass}"
unset PGPASSWORD PGUSER || true
IMP=("$PROJ/scripts/import_image_scan.py" --version-file "$OUT/version.json" "${REPORTS[@]}")
if [ "$IMPORT" = 0 ]; then
    "$PY" "${IMP[@]}" --dry-run
    say "넣으려면:"
    printf '  %q' "$PY" "${IMP[@]}"; echo
else
    "$PY" "${IMP[@]}" ${CONFIRM[@]+"${CONFIRM[@]}"}
    echo "$START" > "$STAMP.tmp"
    mv "$STAMP.tmp" "$STAMP"
fi

# 우리가 만든 결과 폴더(20xxxxxxTxxxxxxZ)만, 최근 것을 남기고 지운다
N=0
for d in $(ls -1r "$BASE/results" | grep -E '^[0-9]{8}T[0-9]{6}Z$'); do
    N=$((N + 1))
    [ "$N" -le "$KEEP_RESULTS" ] || rm -rf "$BASE/results/$d"
done
OK=1
say "끝"
