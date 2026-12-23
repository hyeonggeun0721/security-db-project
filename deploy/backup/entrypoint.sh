#!/bin/sh
# backup 컨테이너 시작 (1-4): root 로 비밀을 tmpfs 에 postgres 소유 600 으로 넣은 뒤 postgres(비root)로 내려간다.
#   - pgpass(svc_pgbackrest·svc_jobmon 두 줄)  → /run/app/pgpass
#   - 저장소 암호화 키                        → /run/pgbackrest/conf.d/cipher.conf (PGBACKREST_CONFIG_INCLUDE_PATH)
#   compose 파일 기반 secrets 는 바인드 마운트라 맥 소유권 그대로 보여 postgres 가 못 읽는다 → 시작 시 복사.
#   비밀은 tmpfs 에만 — 이미지·볼륨·환경변수(docker inspect)에 남지 않는다.
set -eu

install -d -o postgres -g postgres -m 700 /run/app /run/pgbackrest/conf.d
if [ -s /run/secrets/pgpass ]; then
    install -o postgres -g postgres -m 600 /run/secrets/pgpass /run/app/pgpass
else
    echo "backup entrypoint: /run/secrets/pgpass 없음" >&2
fi
if [ -s /run/secrets/pgbackrest_cipher ]; then
    ( umask 077; printf '[global]\nrepo1-cipher-pass=%s\n' "$(cat /run/secrets/pgbackrest_cipher)" > /run/pgbackrest/conf.d/cipher.conf )
    chown postgres:postgres /run/pgbackrest/conf.d/cipher.conf
else
    echo "backup entrypoint: 저장소 암호화 키 없음 — 백업·복원 불가" >&2
fi
# 드릴 복원 공간(tmpfs)과 저장소 볼륨
chown postgres:postgres /drill /var/lib/pgbackrest
chmod 700 /drill

exec gosu postgres "$@"
