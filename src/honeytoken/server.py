"""자원 서버. 논문 4.1의 순서대로 허니토큰을 먼저 검사하고, 아니면 introspection으로 유효성을 확인한다."""
import logging
import os
import random
import time
from collections import defaultdict, deque

import redis
from flask import Flask, g, jsonify, request
from werkzeug.middleware.proxy_fix import ProxyFix

from .detector import Detector, configure_logging, emit
from .honeypot import Honeypot
from .tokens import AuthServerUnavailable, InvalidToken, TokenVerifier

# 보호할 자원의 예시
DOCUMENTS = {"d-1": {"title": "회의록", "content": "다음 회의는 월요일 10시."}}


def from_env():
    env = os.environ
    issuer = env["OIDC_ISSUER"].rstrip("/")
    verifier = TokenVerifier(
        issuer, env.get("OIDC_INTERNAL_URL", issuer).rstrip("/"),
        env["OIDC_CLIENT_ID"], env["OIDC_CLIENT_SECRET"],
    )
    detector = Detector(
        redis.Redis.from_url(env["REDIS_URL"], socket_timeout=1, socket_connect_timeout=1),
        retention=int(env.get("HONEYTOKEN_RETENTION_SECONDS", 7 * 86400)),
        grace=float(env.get("HONEYTOKEN_GRACE_SECONDS", 10)),
    )
    return verifier, detector, Honeypot(env.get("HONEYPOT_URL"))


def create_app(verifier=None, detector=None, honeypot=None):
    if verifier is None:
        verifier, detector, honeypot = from_env()
    configure_logging()
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    proxies = int(os.environ.get("TRUSTED_PROXY_COUNT", 0))
    if proxies:  # 신뢰하는 프록시가 있을 때만 X-Forwarded-For로 공격자 IP를 읽는다.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxies)

    @app.errorhandler(InvalidToken)
    def denied(_error):
        # 거부 이유를 구분해 주지 않는다. 허니팟 없이 허니토큰을 거부할 때도 단서가 남지 않는다.
        response = jsonify(error="invalid_token")
        response.headers["WWW-Authenticate"] = 'Bearer error="invalid_token"'
        return response, 401

    @app.errorhandler(AuthServerUnavailable)
    @app.errorhandler(redis.RedisError)
    def unavailable(error):
        emit(logging.ERROR, "dependency.unavailable", error=type(error.__cause__ or error).__name__, path=request.path)
        return jsonify(error="temporarily_unavailable"), 503

    # 허니팟이 실제 API보다 빠르거나 느리면 응답 시간만으로 들킨다. 최근 실제 응답 시간에 맞춰 답한다.
    durations = defaultdict(lambda: deque(maxlen=500))

    @app.after_request
    def match_timing(response):
        recent = durations[request.method, request.endpoint]
        if "claims" in g:
            recent.append(time.perf_counter() - g.started)
        elif "lured" in g and recent:
            ready = g.started + random.choice(recent)
            # sleep은 0.1ms쯤 늦게 깨어나므로 마지막 0.3ms는 직접 기다린다.
            time.sleep(max(0, ready - time.perf_counter() - 0.0003))
            while time.perf_counter() < ready:
                pass
        return response

    @app.before_request
    def authenticate():
        g.started = time.perf_counter()
        # 라우트마다 붙이지 않고 전체에 적용해, 공격자가 없는 경로를 뒤지는 행동도 허니팟이 받는다.
        if request.path == "/healthz":
            return None
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer":
            raise InvalidToken
        token = token.strip()
        claims = verifier.authenticate(token)
        state = detector.lookup(claims)
        if state:
            detector.report(state, claims, request)
        if state == "honeytoken":
            decoy = honeypot.respond(claims, request)
            if decoy is None:
                raise InvalidToken
            g.lured = True
            return decoy
        if claims["exp"] <= time.time():
            # 등록되지 않은 만료 토큰은 정상 사용자의 것일 수 있어 가짜 데이터를 주지 않고 거부한다.
            detector.report("expired", claims, request)
            raise InvalidToken
        if not verifier.is_active(token):
            raise InvalidToken
        g.claims = claims
        return None

    @app.post("/session/rotated")  # 경로나 응답에 허니토큰이라는 단서를 남기지 않는다.
    def rotated():
        """클라이언트가 재발급을 마친 뒤 새 토큰으로 인증하고 이전 토큰을 등록한다."""
        body = request.get_json(silent=True)
        previous = body.get("previous_token") if isinstance(body, dict) else None
        if not isinstance(previous, str):
            return jsonify(error="invalid_request"), 400
        try:
            old = verifier.authenticate(previous)
        except InvalidToken:
            return jsonify(error="invalid_request"), 400
        new = g.claims
        # 같은 로그인 세션의 더 오래된 토큰만 받는다. 남의 토큰이나 현재 토큰을 함정으로 만들 수 없다.
        same_session = all(old.get(k) == new.get(k) for k in ("sub", "sid", "azp"))
        if not same_session or old["jti"] == new["jti"] or old["iat"] > new["iat"]:
            return jsonify(error="invalid_request"), 400
        detector.register(old)
        return "", 204

    @app.get("/api/me")
    def me():
        return jsonify(sub=g.claims["sub"], username=g.claims.get("preferred_username"))

    @app.get("/api/documents")
    def documents():
        return jsonify([{"id": key, "title": doc["title"]} for key, doc in DOCUMENTS.items()])

    @app.get("/api/documents/<doc_id>")
    def document(doc_id):
        if doc_id not in DOCUMENTS:
            return jsonify(error="not_found"), 404
        return jsonify(id=doc_id, **DOCUMENTS[doc_id])

    @app.get("/healthz")
    def healthz():
        return jsonify(status="ok")

    return app
