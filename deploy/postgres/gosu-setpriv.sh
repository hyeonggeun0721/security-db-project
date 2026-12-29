#!/bin/sh
# gosu 대체 (3-2C) — Go 로 만든 gosu 대신 Debian util-linux 의 setpriv 를 exec 한다.
#
# 왜: gosu 1.20 은 Go 1.24.6 으로 만들어져 Go 표준 라이브러리 취약점(높음 30건)이 남고, gosu 개발자는 gosu 에
#     해당하지 않는 Go 취약점으로는 새 판을 내지 않는다. 그래서 이 이미지에서는 gosu 를 쓰지 않는다.
# 부르는 곳: 공식 docker-entrypoint.sh(`exec gosu postgres "$BASH_SOURCE" "$@"`), deploy/backup/entrypoint.sh(`exec gosu postgres "$@"`).
# 받는 형식은 `gosu postgres 명령 [인자…]` 하나뿐 — 다른 사용자·`사용자:그룹`·숫자 id 는 거부한다.
# gosu 와 같게: 실제·실효 uid/gid 를 postgres 로, 추가 그룹은 /etc/group 에서 postgres 가 속한 그룹(주 그룹 제외), HOME 은 passwd 의 홈.
# capability 는 setpriv 가 root → 일반 사용자로 바꿀 때 커널 규칙대로 모두 떨어진다(gosu 와 같음, 넓어지지 않음).
set -eu
if [ "$#" -lt 2 ] || [ "$1" != "postgres" ]; then
    echo "gosu(setpriv 대체): 'gosu postgres 명령 [인자…]' 만 받습니다" >&2
    exit 64
fi
if [ "$(id -u)" != "0" ]; then
    echo "gosu(setpriv 대체): root 에서만 부릅니다" >&2
    exit 64
fi
shift
HOME="$(getent passwd postgres | cut -d: -f6)"
export HOME
# 추가 그룹: gosu 와 같이 주 그룹(postgres)을 빼고 /etc/group 에서 postgres 가 속한 그룹만(지금은 ssl-cert).
# setpriv --init-groups 는 주 그룹도 추가 그룹에 넣어 gosu 와 달라지므로 쓰지 않는다
primary="$(id -g postgres)"
groups="$(id -G postgres | tr ' ' '\n' | grep -vx "$primary" | paste -sd, -)"
if [ -n "$groups" ]; then
    exec setpriv --reuid=postgres --regid=postgres --groups="$groups" -- "$@"
fi
exec setpriv --reuid=postgres --regid=postgres --clear-groups -- "$@"
