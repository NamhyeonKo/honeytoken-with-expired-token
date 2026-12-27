"""권한 서버와 자원 서버를 합친 PoC (논문 그림 1)."""
import os
import secrets
import time
import uuid

import jwt
from flask import Flask, jsonify, request

from .store import Store

ACCESS_TTL = 300  # 초


def load_secret():
    secret = os.environ.get("HONEYTOKEN_SECRET", "")
    if len(secret.encode()) < 32:
        raise SystemExit("HONEYTOKEN_SECRET을 32바이트 이상으로 설정하세요: export HONEYTOKEN_SECRET=$(openssl rand -hex 32)")
    return secret


def db_path():
    return os.environ.get("HONEYTOKEN_DB", "honeytoken.db")


def new_jti():
    """무작위 값이라 토큰을 디코딩해도 허니토큰인지 알 수 없다."""
    return uuid.uuid4().hex


def make_token(secret, user, jti, issued=None):
    issued = int(time.time() if issued is None else issued)
    claims = {"sub": user, "iat": issued, "exp": issued + ACCESS_TTL, "jti": jti}
    return jwt.encode(claims, secret, algorithm="HS256")


def create_app(secret=None, db=None):
    app = Flask(__name__)
    secret = secret or load_secret()
    store = Store(db or db_path())

    def denied():
        # 위조, 만료, 허니토큰 모두 같은 응답이어야 공격자가 탐지 사실을 알 수 없다.
        response = jsonify(error="invalid_token")
        response.headers["WWW-Authenticate"] = 'Bearer error="invalid_token"'
        return response, 401

    def token_response(access, **extra):
        return jsonify(access_token=access, token_type="Bearer", expires_in=ACCESS_TTL, **extra)

    def body_field(name):
        body = request.get_json(silent=True)
        value = body.get(name) if isinstance(body, dict) else None
        return value if isinstance(value, str) and value else None

    @app.post("/token")
    def issue():
        # ponytail: PoC라서 로그인 절차가 없다. 실제 서비스에서는 사용자 인증 뒤에 발급할 것.
        user = body_field("user")
        if user is None:
            return jsonify(error="invalid_request"), 400
        jti, refresh_token = new_jti(), secrets.token_urlsafe(32)
        store.add_session(refresh_token, user, jti)
        return token_response(make_token(secret, user, jti), refresh_token=refresh_token)

    @app.post("/token/refresh")
    def refresh():
        token = body_field("refresh_token")
        if token is None:
            return jsonify(error="invalid_request"), 400
        jti = new_jti()
        user = store.rotate(token, jti)
        if user is None:
            return jsonify(error="invalid_grant"), 400
        return token_response(make_token(secret, user, jti))

    @app.get("/api/data")
    def data():
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer":
            return denied()
        try:
            # 만료된 토큰도 탐지 대상이므로 서명만 먼저 검증한다. 위조 토큰은 여기서 걸러진다.
            claims = jwt.decode(
                token.strip(), secret, algorithms=["HS256"],
                options={"verify_exp": False, "require": ["sub", "exp", "jti"]},
            )
        except jwt.InvalidTokenError:
            return denied()

        # 토큰 문자열이 아니라 jti로 찾는다. 구버전 PyJWT는 base64url 끝 비트만 바꾼 변형 토큰도 유효하다고 보기 때문이다.
        reason = store.honeytoken_reason(claims["jti"])
        if reason is None and claims["exp"] <= time.time():
            reason = "expired"
        if reason:
            store.record(claims["jti"], claims["sub"], reason, request.remote_addr, request.headers.get("User-Agent"))
            return denied()
        return jsonify(user=claims["sub"], data="protected resource")

    return app
