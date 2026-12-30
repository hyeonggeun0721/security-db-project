#!/bin/bash
# vm_update_logread.sh — 맥에서 실행. edr-victim 에 이미 설치된 logread(강제 명령) 파일 하나만 저장소의 것으로 바꾼다.
# 계정·키·권한·sshd 설정은 그대로다. 되돌리기: 옛 logread 로 이 스크립트를 다시 돌리거나 uninstall_logread.sh.
# 비밀번호는 사용자가 두 번 친다(SSH, sudo). 저장하지 않는다.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOST="${VM_HOST:-192.168.128.3}"; PORT="${VM_PORT:-22}"; WHO="${VM_USER:-summer}"
KH="${VM_KNOWN_HOSTS:-$ROOT/secrets/linux_vm_known_hosts}"
SRC="$ROOT/deploy/linux_vm/logread"; F=secdb_logread_new; DST=/usr/local/lib/secdb-logread/logread
bash -n "$SRC" || exit 1
SUM="$(shasum -a 256 "$SRC" 2>/dev/null || sha256sum "$SRC")"; SUM="${SUM%% *}"
T="$(mktemp -d /tmp/secdbvm.XXXXXX)" || exit 1
O=(-F /dev/null -p "$PORT" -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$KH" -o PubkeyAuthentication=no
   -o ConnectTimeout=8 -o ControlMaster=auto -o "ControlPath=$T/c" -o ControlPersist=60 -o LogLevel=ERROR)
trap 'ssh "${O[@]}" -O exit "$WHO@$HOST" >/dev/null 2>&1; rm -rf "$T"' EXIT
echo ">>> 1/2 복사 — VM 의 $WHO 비밀번호를 치세요"
ssh "${O[@]}" "$WHO@$HOST" "umask 077; cat > ~/$F" < "$SRC" || { echo "복사 실패 — VM 은 바뀌지 않았습니다"; exit 1; }
echo ">>> 2/2 바꾸기 — sudo 가 물으면 같은 비밀번호를 한 번 더 치세요"
# root 가 먼저 자기 폴더에 옮긴 뒤 그 파일의 해시를 확인하고 바꿔 끼운다(확인과 사용 사이에 바뀌지 않게)
ssh -t "${O[@]}" "$WHO@$HOST" "sudo sh -c '[ \"\$(hostname)\" = edr-victim ] && [ -f $DST ] && install -o root -g root -m 0755 \"\$1\" $DST.new && echo \"$SUM  $DST.new\" | sha256sum -c --quiet && mv $DST.new $DST && ls -l $DST && echo 완료: 바꿨습니다 || { rm -f $DST.new; echo 실패: 바꾸지 않았습니다; exit 1; }' sh ~/$F; r=\$?; rm -f ~/$F; exit \$r"
rc=$?; echo ">>> 끝 (종료 코드 $rc)"; exit $rc
