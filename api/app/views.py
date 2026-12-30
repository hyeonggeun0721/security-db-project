"""화면 공용: 한국어 표시 이름, 시각(KST) 표시, 로그인 확인, 쪽 넘김 주소. 판단(권한·상태)은 DB 함수가 하고 여기서는 보여 주기만."""
from __future__ import annotations

import datetime as dt
from urllib.parse import urlencode

from fastapi import HTTPException, Request

from . import deps
from .deps import ApiError
from .services import Session

KST = dt.timezone(dt.timedelta(hours=9), "KST")      # 서머타임 없음 — 이미지에 시간대 DB 가 없어도 되게

STATE = {"NEW": "신규", "ASSIGNED": "배정됨", "IN_PROGRESS": "조치 중", "PENDING_REVIEW": "확인 대기", "CLOSED": "종료",
         "OPEN": "열린 것 전부"}
# 색만으로 구분하지 않게 기호를 함께 쓴다
SEVERITY = {"CRITICAL": "▲▲ 긴급", "HIGH": "▲ 높음", "MEDIUM": "■ 보통", "LOW": "▽ 낮음"}
SEVERITY_PLAIN = {"CRITICAL": "긴급", "HIGH": "높음", "MEDIUM": "보통", "LOW": "낮음"}
ROLE = {"ADMIN": "관리자", "ANALYST": "분석가", "MANAGER": "매니저(조회)", "DEPT_USER": "부서 담당자"}
ACTION = {"ASSIGN": "배정", "CLAIM": "스스로 맡기", "START": "조치 시작", "RESPOND": "조치 등록",
          "REQUEST_REVIEW": "완료 요청", "PROPOSE_CLOSE": "종료 제안", "CLOSE": "종료", "CLOSE_NOW": "바로 종료",
          "SEND_BACK": "돌려보내기", "REOPEN": "다시 열기", "AUTO_UNASSIGN": "담당자 자동 해제",
          "AUTO_REOPEN": "자동으로 다시 열림", "REDETECTED": "다시 발견", "DEADLINE_SHORTENED": "기한 앞당김",
          "LEGACY_EXPIRY_SET": "이전 데이터 만료일 지정"}
REASON = {"FIXED": "조치 완료", "FALSE_POSITIVE": "오탐", "DUPLICATE": "중복", "RISK_ACCEPTED": "위험 수용"}
REVIEW_KIND = {"COMPLETION": "완료 확인", "CLOSE_PROPOSAL": "종료 제안 확인", "PROPOSAL": "종료 제안 확인"}

# 리눅스 로그인 로그(3-4)
LOG_KIND = {"SSH_FAIL": "로그인 실패", "SSH_OK": "로그인 성공", "LOCAL_PW_FAIL": "비밀번호 틀림(sudo·su)", "SUDO_FAIL": "sudo 가 남긴 실패 줄",
            "SU_FAIL": "su 가 남긴 실패 줄", "SUDO_RUN": "sudo 실행", "SU_OK": "su 성공", "ACCOUNT_NEW": "계정 생성",
            "ACCOUNT_DEL": "계정 삭제", "GROUP_ADD": "그룹에 추가", "GROUP_DEL": "그룹에서 뺌"}
LOG_STATUS = {"NEVER": "아직 시작 전", "OK": "정상", "OFF": "서버가 꺼져 있음(고장 아님)", "ERROR": "⚠ 켜져 있는데 못 읽음"}


def kst(value, fmt: str = "%Y-%m-%d %H:%M") -> str:
    if value is None:
        return "—"
    if isinstance(value, dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=dt.timezone.utc)
        return value.astimezone(KST).strftime(fmt)
    if isinstance(value, dt.date):
        return value.strftime("%Y-%m-%d")
    return str(value)


def today_kst() -> dt.date:
    return dt.datetime.now(KST).date()


def label(table: dict, key) -> str:
    if key is None:
        return "—"
    return table.get(key, str(key))


def setup(templates) -> None:
    env = templates.env
    env.globals.update(STATE=STATE, SEVERITY=SEVERITY, SEVERITY_PLAIN=SEVERITY_PLAIN, ROLE=ROLE, ACTION=ACTION,
                       REASON=REASON, REVIEW_KIND=REVIEW_KIND, LOG_KIND=LOG_KIND, LOG_STATUS=LOG_STATUS, label=label)
    env.filters["kst"] = kst
    env.filters["kdate"] = lambda v: kst(v, "%Y-%m-%d")


def _go(url: str):
    return HTTPException(status_code=303, headers={"Location": url})


def page_user(request: Request) -> Session:
    """화면용 로그인 확인: 로그인 전이면 로그인 화면으로, 2단계·임시 비밀번호가 남았으면 그 화면으로 보낸다."""
    s = deps.current_session(request)
    if s is None:
        raise _go("/login")
    if s.needs_mfa:
        raise _go("/mfa")
    if s.must_change_password:
        raise _go("/password")
    return s


def page_admin(request: Request) -> Session:
    s = page_user(request)
    if s.role != "ADMIN":
        raise ApiError(403, "forbidden", "관리자만 볼 수 있는 화면입니다.")
    return s


def qs(params: dict, **override) -> str:
    """현재 필터를 그대로 두고 일부만 바꾼 주소 뒤쪽(?…). 빈 값은 뺀다."""
    merged = {**params, **override}
    # state 는 기본값이 OPEN 이라 '전부'(빈 값)를 빼면 다음 쪽·고르기 링크에서 OPEN 으로 바뀐다 — 빈 값도 남긴다(3-2C)
    return "?" + urlencode({k: v for k, v in merged.items() if v not in (None, "", False) or (k == "state" and v == "")})
