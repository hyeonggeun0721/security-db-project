#!/bin/bash
# =====================================================================
# install_logread.sh — edr-victim 에 읽기 전용 로그 길을 만든다(3-4준비). **edr-victim 에서 sudo 로** 실행.
#
#   sudo bash install_logread.sh <맥에서 만든 공개키 파일>
#
# 바뀌는 것(이것뿐):
#   - 시스템 계정 secdb-logread (+ 같은 이름의 그룹). 비밀번호 잠김, 셸 /bin/sh(강제 명령 실행용), sudo 그룹 아님.
#     보조 그룹은 systemd-journal 하나(로그 읽기 전용).
#   - /var/lib/secdb-logread/             root:root 0755  (홈. 계정 자신은 쓸 수 없음)
#   - /var/lib/secdb-logread/.ssh/        root:root 0755
#   - /var/lib/secdb-logread/.ssh/authorized_keys  root:root 0644
#       restrict,from="192.168.128.1",command="/usr/local/lib/secdb-logread/logread" <공개키>
#   - /usr/local/lib/secdb-logread/        root:root 0755
#   - /usr/local/lib/secdb-logread/logread  root:root 0755 (강제 명령)
# 바꾸지 않는 것: sshd 설정, 다른 계정(summer 등), sudo 설정, auditd, journald 설정, 방화벽, edr-agent.
# 되돌리기: sudo bash uninstall_logread.sh
# =====================================================================
set -euo pipefail
export LC_ALL=C

NAME=secdb-logread
HOME_DIR=/var/lib/secdb-logread
LIB=/usr/local/lib/secdb-logread
MAC_IP=192.168.128.1
HERE="$(cd "$(dirname "$0")" && pwd)"

die() { echo "중단: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "sudo 로 실행해야 합니다 (sudo bash $0 <공개키 파일>)"
[ "$#" = 1 ] || die "공개키 파일 하나를 주세요"
PUB="$1"
[ -f "$PUB" ] || die "공개키 파일이 없습니다: $PUB"
[ -f "$HERE/logread" ] || die "같은 폴더에 logread 파일이 없습니다"
[ "$(hostname)" = edr-victim ] || die "edr-victim 에서만 실행합니다 (지금: $(hostname))"

KEY="$(tr -d '\r' < "$PUB")"
[ "$(printf '%s\n' "$KEY" | wc -l)" = 1 ] || die "공개키 파일은 한 줄이어야 합니다"
[[ "$KEY" =~ ^ssh-ed25519\ [A-Za-z0-9+/]{68}\ [A-Za-z0-9@._-]{1,64}$ ]] || die "ssh-ed25519 공개키 한 줄 모양이 아닙니다"

getent group systemd-journal >/dev/null || die "systemd-journal 그룹이 없습니다"
if getent passwd "$NAME" >/dev/null || getent group "$NAME" >/dev/null; then
    die "$NAME 계정이나 그룹이 이미 있습니다. 먼저 uninstall_logread.sh 로 지운 뒤 다시 실행하세요"
fi
[ ! -e "$HOME_DIR" ] || die "$HOME_DIR 가 이미 있습니다"
[ ! -e "$LIB" ] || die "$LIB 가 이미 있습니다"

echo ">>> 계정 $NAME 만들기 (시스템 계정, 비밀번호 잠김)"
useradd --system --user-group --no-create-home --home-dir "$HOME_DIR" --shell /bin/sh \
        --groups systemd-journal --comment "security_db log reader (read-only)" "$NAME"
passwd --lock "$NAME" >/dev/null

echo ">>> 파일 놓기"
install -d -o root -g root -m 0755 "$HOME_DIR" "$HOME_DIR/.ssh" "$LIB"
install -o root -g root -m 0755 "$HERE/logread" "$LIB/logread"
TMP="$(mktemp)"
printf 'restrict,from="%s",command="%s/logread" %s\n' "$MAC_IP" "$LIB" "$KEY" > "$TMP"
install -o root -g root -m 0644 "$TMP" "$HOME_DIR/.ssh/authorized_keys"
rm -f "$TMP"

echo ">>> 확인"
id "$NAME"
passwd --status "$NAME"
ls -ld "$HOME_DIR" "$HOME_DIR/.ssh" "$LIB"
ls -l "$HOME_DIR/.ssh/authorized_keys" "$LIB/logread"
echo "완료. 되돌리기: sudo bash uninstall_logread.sh"
