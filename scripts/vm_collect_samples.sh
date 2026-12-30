#!/bin/bash
# =====================================================================
# vm_collect_samples.sh — 맥에서 실행. collect_samples.py 를 edr-victim 에 복사 → sudo 로 실행 → 복사본 삭제(3-4준비).
#   bash scripts/vm_collect_samples.sh [--cleanup]
# 비밀번호는 사용자가 두 번 친다: SSH(summer) 한 번, sudo 한 번. 저장하지 않는다.
# VM 의 호스트 키는 secrets/linux_vm_known_hosts 에 고정한 것만 받는다.
# =====================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOST="${VM_HOST:-192.168.128.3}"; PORT="${VM_PORT:-22}"; WHO="${VM_USER:-summer}"
KH="${VM_KNOWN_HOSTS:-$ROOT/secrets/linux_vm_known_hosts}"
ARG="--out ~/secdb_collect_result.txt"; [ "${1:-}" = "--cleanup" ] && ARG="--cleanup"
F=secdb_collect_samples.py
R=secdb_collect_result.txt
SAVE="${VM_SAVE_DIR:-$ROOT/logs/linux_vm}"          # gitignore
T="$(mktemp -d /tmp/secdbvm.XXXXXX)" || exit 1
O=(-F /dev/null -p "$PORT" -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$KH" -o PubkeyAuthentication=no
   -o ConnectTimeout=8 -o ControlMaster=auto -o "ControlPath=$T/c" -o ControlPersist=120 -o LogLevel=ERROR)
trap 'ssh "${O[@]}" -O exit "$WHO@$HOST" >/dev/null 2>&1; rm -rf "$T"' EXIT
echo ">>> 1/2 복사 — VM 의 $WHO 비밀번호를 치세요"
ssh "${O[@]}" "$WHO@$HOST" "umask 077; rm -f ~/$R; cat > ~/$F" < "$ROOT/deploy/linux_vm/collect_samples.py" || { echo "복사 실패 — VM 은 바뀌지 않았습니다"; exit 1; }
echo ">>> 2/2 실행 — sudo 가 물으면 같은 비밀번호를 한 번 더 치세요"
ssh -t "${O[@]}" "$WHO@$HOST" "sudo python3 ~/$F $ARG; r=\$?; rm -f ~/$F; exit \$r"
rc=$?
if [ "$ARG" != "--cleanup" ]; then
    umask 077; mkdir -p "$SAVE"; W="$SAVE/collect_$(date +%Y%m%d_%H%M%S).txt"
    if ssh "${O[@]}" -o BatchMode=yes "$WHO@$HOST" "cat ~/$R && rm -f ~/$R" > "$W" 2>/dev/null; then echo ">>> 결과를 맥에 저장했습니다"; else rm -f "$W"; echo ">>> 결과 파일은 받지 못했습니다(로그에서 확인)"; fi
fi
echo ">>> 끝 (종료 코드 $rc)"
exit $rc
