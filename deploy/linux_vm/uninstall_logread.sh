#!/bin/bash
# =====================================================================
# uninstall_logread.sh — install_logread.sh 가 만든 것을 지운다(3-4준비). **edr-victim 에서 sudo 로** 실행.
#
#   sudo bash uninstall_logread.sh
#
# 지우는 것: secdb-logread 계정과 같은 이름의 그룹(그 계정의 systemd-journal 그룹 가입도 함께 사라짐),
#            /var/lib/secdb-logread (홈·authorized_keys), /usr/local/lib/secdb-logread (강제 명령).
#            그 계정으로 돌고 있는 접속이 있으면 먼저 끊는다.
# 남는 것:   journald·auth.log 에 남은 기록(계정을 만들고 지운 줄, 접속 줄) — 로그는 지우지 않는다.
#            맥의 키(secrets/linux_vm_*)는 맥에서 따로 지운다.
#            VM 홈 폴더로 복사해 온 설치 파일들은 지우지 않는다(필요 없으면 직접 rm).
# 다른 계정·sshd 설정·sudo 설정·auditd·journald·edr-agent 는 건드리지 않는다.
# =====================================================================
set -uo pipefail
export LC_ALL=C

NAME=secdb-logread
HOME_DIR=/var/lib/secdb-logread
LIB=/usr/local/lib/secdb-logread

[ "$(id -u)" = 0 ] || { echo "중단: sudo 로 실행해야 합니다" >&2; exit 1; }
[ "$(hostname)" = edr-victim ] || { echo "중단: edr-victim 에서만 실행합니다" >&2; exit 1; }

if getent passwd "$NAME" >/dev/null; then
    echo ">>> $NAME 접속 끊기"
    pkill -KILL -u "$NAME" 2>/dev/null || true
    echo ">>> 계정 $NAME 지우기"
    userdel "$NAME"
else
    echo "계정 $NAME 없음 (건너뜀)"
fi
if getent group "$NAME" >/dev/null; then
    groupdel "$NAME"
fi

for d in "$HOME_DIR" "$LIB"; do
    case "$d" in
        /var/lib/secdb-logread|/usr/local/lib/secdb-logread) ;;
        *) echo "중단: 예상과 다른 경로 $d" >&2; exit 1 ;;
    esac
    if [ -e "$d" ]; then
        echo ">>> $d 지우기"
        rm -rf -- "$d"
    fi
done

echo ">>> 확인 (모두 '없음' 이어야 함)"
getent passwd "$NAME" >/dev/null && echo "계정 남음!" || echo "계정 없음"
getent group "$NAME" >/dev/null && echo "그룹 남음!" || echo "그룹 없음"
[ -e "$HOME_DIR" ] && echo "$HOME_DIR 남음!" || echo "$HOME_DIR 없음"
[ -e "$LIB" ] && echo "$LIB 남음!" || echo "$LIB 없음"
