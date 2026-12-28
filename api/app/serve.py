"""API 서버 실행 — `python -m app.serve` (2-6C 보안 점검에서 바꿈).

uvicorn 명령줄 대신 여기서 띄우는 이유: 받기 시한을 가진 HTTP 프로토콜 클래스를 쓰기 위해서다(명령줄 --http 는 이름만 받는다).

- **요청 받기 시한(RECEIVE_DEADLINE, 10초)**: 연결이 열린 뒤(또는 앞 응답이 끝난 뒤) 이 시간 안에 요청을 다 보내지 않으면
  (헤더가 안 끝났거나 본문을 덜 보냄) 연결을 닫는다. uvicorn 에는 헤더 시한이 없어, 헤더를 끝내지 않은 연결 64개만 열어 두면
  --limit-concurrency 64 때문에 다른 모든 요청이 503 이 되던 것(점검 C-3)을 막는다. 본문 상한은 64 KiB 라 10초면 충분하다.
- **동시 처리 상한은 연결이 아니라 처리 중인 요청 수**로 센다(main.InFlightLimit, 64). uvicorn 의 limit_concurrency 는 열린 연결까지
  세므로 쓰지 않는다. 열린 채 아무것도 안 보내는 연결은 위 시한과 keep-alive 5초가 정리한다.
- 나머지 옵션은 예전 명령줄과 같다(서버 헤더·접근 로그·프록시 헤더 끔, keep-alive 5초, h11 미완성 이벤트 16 KiB).
"""
from __future__ import annotations

import os

import h11
import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

RECEIVE_DEADLINE = float(os.environ.get("API_RECEIVE_DEADLINE", "10"))


class DeadlineH11Protocol(H11Protocol):
    """요청을 다 받기 전(IDLE·SEND_BODY)에 시한이 지나면 연결을 닫는다. 요청을 다 받은 뒤 처리 시간은 재지 않는다."""

    _deadline_task = None

    def connection_made(self, transport):  # type: ignore[override]
        super().connection_made(transport)
        self._arm_deadline()

    def on_response_complete(self) -> None:
        super().on_response_complete()
        self._arm_deadline()                    # keep-alive 다음 요청도 같은 시한

    def connection_lost(self, exc) -> None:
        if self._deadline_task is not None:
            self._deadline_task.cancel()
            self._deadline_task = None
        super().connection_lost(exc)

    def _arm_deadline(self) -> None:
        if self._deadline_task is not None:
            self._deadline_task.cancel()
        self._deadline_task = self.loop.call_later(RECEIVE_DEADLINE, self._on_deadline)

    def _on_deadline(self) -> None:
        self._deadline_task = None
        if self.transport.is_closing():
            return
        if self.conn.their_state in (h11.IDLE, h11.SEND_BODY):
            self.transport.close()


def config() -> uvicorn.Config:
    return uvicorn.Config(
        "app.main:create_app", factory=True, host="0.0.0.0", port=8443,
        ssl_certfile="/run/secrets/api_tls_crt", ssl_keyfile="/run/secrets/api_tls_key",
        server_header=False, access_log=False, proxy_headers=False,
        timeout_keep_alive=5, h11_max_incomplete_event_size=16384,
        http=DeadlineH11Protocol,
    )


if __name__ == "__main__":
    uvicorn.Server(config()).run()
