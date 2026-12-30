# 리눅스 로그인 로그 표본 (3-4준비, 2026-12-30)

실습용 VM(Ubuntu 26.04, OpenSSH 10.2p1, sudo-rs 0.2.13)에서 사용자가 직접 한두 번씩 해 보고 `deploy/linux_vm/logread` 로 읽은 줄이다.
`scripts/vm_sanitize_samples.py` 로 계정·호스트·주소·boot id·커서·키 지문을 바꾸고 sudo 의 경로와 인자를 지웠다. 칸 이름, 순서, 시각, PID 는 그대로다.
모양은 logread 출력과 같다(첫 줄 머리, 로그, 끝줄). 머리와 끝줄의 숫자는 잘라 낸 줄에 맞춰 다시 만들었다.

| 파일 | 한 일 | 볼 것 |
|---|---|---|
| ssh_fail_then_success | 비밀번호 1번 틀리고 성공 | 실패는 `Failed password` 만 센다(`authentication failure` 는 같은 실패) |
| ssh_unknown_user | 없는 아이디로 2번 틀림 | `Failed password for invalid user` 2줄. `PAM 1 more…` 는 세지 않는다 |
| ssh_collector_key | 수집기 자신의 접속 | 저장·규칙에서 뺄 줄 |
| sudo_fail_then_success | sudo 1번 틀리고 성공, 시스템 계정 생성 | sudo 의 `_UID` 는 실행한 사람(1000) |
| sudo_three_wrong | sudo 한 번에 3번 틀림 | **sudo 줄은 1개뿐**, `unix_chkpwd` 는 3개(맨 앞 1개는 SSH 실패의 것, `_GID=0`) |
| sudo_denied_su_fail | 권한 없는 sudo 2번, su 실패·성공 | **거부된 sudo 는 한 줄도 없다.** su 실패는 2줄(`FAILED SU` 만 센다) |
| account_admin_group | 계정 만들기·관리자 그룹 넣고 빼기·지우기 | usermod 와 gpasswd 의 문장이 다르다 |
| fake_logger | 일반 사용자가 쓴 가짜 줄 6개 | 전부 `_UID=1001`. 진짜 sshd 성공·실패 줄은 `_UID=0` |
| reboot_clock_jump | 시계가 8시간 13분 느린 채 재부팅 | 재부팅에서 시각이 8시간 17분 뛴다 |
| wall_clock_jump_same_boot | 켜진 채 시각을 맞춤(10-08) | 벽시계는 95분 뛰고 `__MONOTONIC_TIMESTAMP` 는 4초만 지남 |
