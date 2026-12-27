"""허니토큰 탐지 모듈: 교체된 토큰을 Redis에 등록하고, 다시 쓰이면 보안 이벤트를 남긴다."""
import json
import logging
import sys
import time

import redis

log = logging.getLogger("honeytoken")


def configure_logging():
    """이벤트를 한 줄 JSON으로 stdout에 쓴다. 수집과 알림은 로그 플랫폼(SIEM)이 맡는다."""
    if not log.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("%(message)s"))
        log.addHandler(handler)
        log.setLevel(logging.INFO)
        log.propagate = False


def emit(level, event, **fields):
    log.log(level, json.dumps({"time": round(time.time(), 3), "event": event, **fields}, ensure_ascii=False))


class Detector:
    def __init__(self, client, retention, grace):
        self.redis = client
        self.retention = retention
        self.grace = grace

    def register(self, claims):
        # nx: 재전송된 등록 요청이 유예 시간을 다시 늘리지 못하게 한다.
        self.redis.set(f"honeytoken:{claims['jti']}", time.time(), ex=self.retention, nx=True)

    def lookup(self, claims):
        """허니토큰이면 "honeytoken", 등록 직후 유예 시간이면 "grace", 아니면 None."""
        try:
            registered = self.redis.get(f"honeytoken:{claims['jti']}")
        except redis.RedisError as error:
            # 탐지는 인증에 덧붙인 계층이므로 Redis 장애가 서비스 장애로 번지지 않게 한다.
            emit(logging.ERROR, "honeytoken.store_unavailable", error=type(error).__name__)
            return None
        if registered is None:
            return None
        # 교체 직전에 보낸 정상 요청이 늦게 도착할 수 있어 등록 직후에는 함정으로 쓰지 않는다.
        return "honeytoken" if time.time() - float(registered) >= self.grace else "grace"

    def report(self, reason, claims, request):
        """토큰 원문은 그 자체가 자격 증명이므로 남기지 않고 jti로 추적한다."""
        emit(
            logging.WARNING, "token.suspicious",
            reason=reason, severity="high" if reason == "honeytoken" else "low",
            jti=claims["jti"], sub=claims["sub"], sid=claims["sid"],
            username=claims.get("preferred_username"), client_id=claims.get("azp"),
            ip=request.remote_addr, user_agent=request.headers.get("User-Agent"),
            method=request.method, path=request.path,
        )
