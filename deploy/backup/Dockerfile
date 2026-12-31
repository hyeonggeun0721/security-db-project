# 백업 컨테이너 이미지 (3-4B) — DB 이미지 + 이 저장소의 백업 스크립트·crontab. 패키지는 아무것도 더하지 않는다.
#
# 왜: 예전에는 스크립트를 파일 하나씩 컨테이너에 연결했다. git 이 그 파일을 새로 만들면(브랜치 바꾸기·고치기) 컨테이너는 지워진 옛 파일을
#     가리켜 'not found' 가 된다(2026-12-31 01:20~12:48 pgBackRest 잡이 멈춤). 폴더로 연결하면 브랜치를 바꾸는 순간 시험하지 않은
#     스크립트가 운영 백업에서 돈다. 그래서 scheduler 처럼 이미지에 넣고, 바꾸려면 다시 빌드해 교체한다.
# 빌드:  docker compose build backup      (DB 이미지가 먼저 있어야 한다: docker compose build db)
# Trivy 점검(scan_images.sh)은 'security-db/*' 이미지만 본다. 이 이미지의 패키지는 거기서 보는 DB 이미지와 같아 따로 보지 않는다
#     → 여기에 패키지를 설치하지 말 것(tests/test_image_build.py 가 막는다).
ARG PG_IMAGE=security-db/postgres:15.20-pgvector0.8.0-pgbackrest2.60.2-3-2c
FROM ${PG_IMAGE}
COPY scripts/run_job.sh scripts/pitr_drill.sh scripts/catchup.sh scripts/catchup_plan.sql /deploy/scripts/
COPY deploy/backup/entrypoint.sh deploy/backup/crontab /deploy/backup/
RUN chown -R root:root /deploy && chmod -R u=rwX,go=rX /deploy && chmod 755 /deploy/scripts/*.sh /deploy/backup/entrypoint.sh
