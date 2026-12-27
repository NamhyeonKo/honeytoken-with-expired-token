"""자원 서버. 논문 4.1의 순서대로 허니토큰을 먼저 검사하고, 아니면 introspection으로 유효성을 확인한다."""
import functools
import os
import time

import redis
from flask import Flask, g, jsonify, request
from werkzeug.middleware.proxy_fix import ProxyFix

from .detector import Detector, configure_logging
from .tokens import AuthServerUnavailable, InvalidToken, TokenVerifier


def from_env():
    env = os.environ
    issuer = env["OIDC_ISSUER"].rstrip("/")
    verifier = TokenVerifier(
        issuer, env.get("OIDC_INTERNAL_URL", issuer).rstrip("/"),
        env["OIDC_CLIENT_ID"], env["OIDC_CLIENT_SECRET"],
    )
    detector = Detector(
        redis.Redis.from_url(env["REDIS_URL"], socket_timeout=1, socket_connect_timeout=1),
        retention=int(env.get("HONEYTOKEN_RETENTION_SECONDS", 30 * 86400)),
        grace=float(env.get("HONEYTOKEN_GRACE_SECONDS", 5)),
    )
    return verifier, detector


def create_app(verifier=None, detector=None):
    if verifier is None:
        verifier, detector = from_env()
    configure_logging()
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    proxies = int(os.environ.get("TRUSTED_PROXY_COUNT", 0))
    if proxies:  # 신뢰하는 프록시가 있을 때만 X-Forwarded-For로 공격자 IP를 읽는다.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxies)

    @app.errorhandler(InvalidToken)
    def denied(_error):
        # 허니토큰도 다른 거부와 똑같이 응답해야 공격자가 탐지 사실을 알 수 없다.
        response = jsonify(error="invalid_token")
        response.headers["WWW-Authenticate"] = 'Bearer error="invalid_token"'
        return response, 401

    @app.errorhandler(AuthServerUnavailable)
    @app.errorhandler(redis.RedisError)
    def unavailable(_error):
        return jsonify(error="temporarily_unavailable"), 503

    def require_token(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            scheme, _, token = request.headers.get("Authorization", "").partition(" ")
            if scheme.lower() != "bearer":
                raise InvalidToken
            claims = verifier.authenticate(token.strip())
            if detector.is_honeytoken(claims):
                detector.report("rotated", claims, request)
                raise InvalidToken
            if claims["exp"] <= time.time():
                detector.report("expired", claims, request)
                raise InvalidToken
            if not verifier.is_active(token.strip()):
                raise InvalidToken
            g.claims = claims
            return view(*args, **kwargs)
        return wrapper

    @app.post("/session/rotated")  # 경로나 응답에 허니토큰이라는 단서를 남기지 않는다.
    @require_token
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
    @require_token
    def me():
        return jsonify(sub=g.claims["sub"], username=g.claims.get("preferred_username"))

    @app.get("/healthz")
    def healthz():
        return jsonify(status="ok")

    return app
