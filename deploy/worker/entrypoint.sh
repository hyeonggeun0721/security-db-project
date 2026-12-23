#!/bin/sh
# 스케줄러·대시보드 컨테이너 시작: root 로 secrets 를 app 소유·600 으로 복사한 뒤 app(비root)으로 내려가 실행한다.
#   - compose 파일 기반 secrets 는 바인드 마운트라 호스트 소유권(맥 uid)·권한 그대로 보인다. libpq 는 0600 이
#     아닌 pgpass 를 무시하고, app 은 남의 600 파일을 못 읽으므로 db 의 인증서 처리와 같이 시작 시 복사한다.
#   - 복사본은 /run/app(tmpfs) 에만 둔다 — 이미지·볼륨에 남지 않는다.
set -eu

install -d -o app -g app -m 700 /run/app
chown app:app /run/app && chmod 700 /run/app            # tmpfs 마운트가 먼저 있으면 install -d 가 속성을 안 바꿀 수 있음

if [ -s /run/secrets/pgpass ]; then
    install -o app -g app -m 600 /run/secrets/pgpass /run/app/pgpass
else
    echo "entrypoint: /run/secrets/pgpass 없음 — DB 접속 불가" >&2
fi
[ -s /run/secrets/ca_crt ] && install -o app -g app -m 644 /run/secrets/ca_crt /run/app/ca.crt
# Discord 웹훅은 선택. 비어 있으면(자리표시 파일) 복사하지 않는다 → alert_notifier 가 채널을 건너뜀
if [ -s /run/secrets/discord_webhook_url ]; then
    install -o app -g app -m 600 /run/secrets/discord_webhook_url /run/app/discord_webhook_url
fi

# 대시보드 로그인 해시(1-5, dashboard 컨테이너만). 비어 있으면(자리표시 파일) 복사하지 않는다 → 대시보드는 열리지 않음
if [ -s /run/secrets/dashboard_auth_hash ]; then
    install -o app -g app -m 600 /run/secrets/dashboard_auth_hash /run/app/dashboard_auth_hash
fi

# 이름 있는 볼륨(로그·상태, 백업, 모델 캐시)은 app 이 쓸 수 있게
# (dashboard 는 루트 파일시스템이 읽기 전용이라 건너뛴다 — 쓰기 가능한 경우에만)
for d in /app/logs /backups /hfcache; do
    if [ -d "$d" ] && [ -w "$d" ]; then chown app:app "$d"; fi
done

# 환경변수도 app 기준으로 — HOME 이 /root 로 남으면 libpq 가 /root/.postgresql/postgresql.crt 를 열다
# Permission denied 로 접속 자체가 실패한다(1-3 첫 기동에서 발생).
export HOME=/app USER=app LOGNAME=app
exec setpriv --reuid=app --regid=app --init-groups --inh-caps=-all "$@"
