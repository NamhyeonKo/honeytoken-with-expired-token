"""자원 서버 단위 테스트. 권한 서버만 가짜이고 서명 검증, 탐지, 등록 규칙은 실제 코드로 검사한다."""
import json
import logging
import time
import uuid

import fakeredis
import jwt
import pytest
import redis
import requests
from cryptography.hazmat.primitives.asymmetric import rsa

from honeytoken.detector import Detector
from honeytoken.server import create_app
from honeytoken.tokens import TokenVerifier

ISSUER, API = "https://idp.example/realms/demo", "honeytoken-api"
KEY, OTHER_KEY = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))


def make_token(key=KEY, age=0, ttl=300, **claims):
    now = int(time.time()) - age
    return jwt.encode({
        "iss": ISSUER, "aud": API, "azp": "honeytoken-cli", "sub": "alice-id", "sid": "session-1",
        "preferred_username": "alice", "jti": uuid.uuid4().hex, "iat": now, "exp": now + ttl, **claims,
    }, key, algorithm="RS256", headers={"kid": "k1"})


class Idp:
    """introspection 응답을 흉내 낸다. inactive에 넣은 토큰은 로그아웃된 것으로 본다."""
    def __init__(self):
        self.inactive, self.calls, self.down = set(), 0, False

    def post(self, _url, data, auth, timeout):
        self.calls += 1
        if self.down:
            raise requests.ConnectionError
        assert auth == (API, "secret")
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps({"active": data["token"] not in self.inactive}).encode()
        return response


@pytest.fixture
def idp(monkeypatch):
    idp = Idp()
    monkeypatch.setattr("honeytoken.tokens.requests.post", idp.post)
    return idp


@pytest.fixture
def detector():
    return Detector(fakeredis.FakeRedis(), retention=3600, grace=0)


@pytest.fixture
def client(idp, detector, monkeypatch):
    verifier = TokenVerifier(ISSUER, ISSUER, API, "secret")
    monkeypatch.setattr(verifier.jwks, "get_signing_key_from_jwt", lambda _token: KEY.public_key())
    return create_app(verifier, detector).test_client()


@pytest.fixture
def events(client):
    """client가 로거를 설정한 뒤에 붙어야 한다."""
    records = []

    class Capture(logging.Handler):
        def emit(self, record):
            assert "\n" not in record.getMessage()
            records.append(json.loads(record.getMessage()))
    handler, log = Capture(), logging.getLogger("honeytoken")
    log.addHandler(handler)
    yield records
    log.removeHandler(handler)


def call(client, token):
    return client.get("/api/me?q=1", headers={"Authorization": f"Bearer {token}", "User-Agent": "attacker\t"})


def register(client, current, previous):
    return client.post("/session/rotated", json={"previous_token": previous}, headers={"Authorization": f"Bearer {current}"})


# --- 논문 [표 1] ---

def test_valid_token_is_allowed(client, events):
    res = call(client, make_token())
    assert res.status_code == 200 and res.get_json()["username"] == "alice"
    assert events == []


def test_expired_token_is_denied_and_logged(client, events):
    assert call(client, make_token(age=3600)).status_code == 401
    assert [(e["reason"], e["severity"]) for e in events] == [("expired", "low")]


def test_previous_token_is_detected_after_rotation(client, idp, events):
    old, new = make_token(age=200, jti="old-jti"), make_token()
    assert register(client, new, old).status_code == 204
    assert call(client, new).status_code == 200
    idp.calls = 0
    assert call(client, old).status_code == 401  # 아직 만료 전이고 권한 서버도 유효하다고 보는 토큰
    assert idp.calls == 0  # 허니토큰은 introspection보다 먼저 걸러진다
    [event] = events
    assert event.items() >= {
        "event": "honeytoken.used", "reason": "rotated", "severity": "high", "jti": "old-jti",
        "username": "alice", "sid": "session-1", "ip": "127.0.0.1", "path": "/api/me",
    }.items()
    assert old not in json.dumps(event)


@pytest.mark.parametrize("token", [
    make_token(key=OTHER_KEY),
    make_token(iss="https://evil.example"),
    make_token(aud="another-api"),
    jwt.encode({"sub": "alice-id"}, "x" * 32, algorithm="HS256"),
    jwt.encode({"sub": "alice-id"}, None, algorithm="none"),
    "garbage", "",
])
def test_forged_token_is_denied_without_log(client, events, token):
    assert call(client, token).status_code == 401
    assert events == []


def test_introspection_failure_is_denied(client, idp, events):
    token = make_token()
    idp.inactive.add(token)  # 로그아웃 등으로 만료 전에 무효가 된 토큰
    assert call(client, token).status_code == 401
    assert events == []


def test_denials_are_indistinguishable(client, idp):
    old, new, revoked = make_token(age=200), make_token(), make_token()
    register(client, new, old)
    idp.inactive.add(revoked)
    responses = [call(client, t) for t in (old, revoked, make_token(age=3600), make_token(key=OTHER_KEY), "x")]
    responses.append(client.get("/api/me"))
    assert len({(r.status_code, r.data, str(sorted(r.headers))) for r in responses}) == 1


# --- 등록 규칙: 남의 토큰이나 현재 쓰는 토큰을 함정으로 만들 수 없어야 한다 ---

@pytest.mark.parametrize("previous", [
    make_token(age=200, sub="bob-id"),
    make_token(age=200, sid="session-2"),
    make_token(age=200, azp="another-client"),
    make_token(age=-60),
    make_token(age=200, key=OTHER_KEY),
    "garbage", None, 1,
])
def test_registration_rejects_foreign_or_newer_tokens(client, detector, previous):
    assert register(client, make_token(), previous).status_code == 400
    assert detector.redis.keys() == []


def test_registration_rejects_the_current_token(client):
    token = make_token()
    assert register(client, token, token).status_code == 400
    assert call(client, token).status_code == 200


def test_registration_requires_a_live_token(client, idp, events):
    first, second, third = make_token(age=250), make_token(age=200), make_token()
    register(client, third, second)
    assert register(client, second, first).status_code == 401  # 허니토큰으로는 등록할 수 없다
    assert [e["path"] for e in events] == ["/session/rotated"]


def test_an_expired_previous_token_can_be_registered(client, events):
    old = make_token(age=3600)
    assert register(client, make_token(), old).status_code == 204
    call(client, old)
    assert events[0]["reason"] == "rotated"


# --- 운영 조건 ---

def test_grace_period_allows_in_flight_requests(client, detector, events):
    detector.grace = 0.2
    old, new = make_token(age=200), make_token()
    register(client, new, old)
    assert call(client, old).status_code == 200
    time.sleep(0.15)
    register(client, new, old)  # 다시 등록해도 유예 시간은 늘어나지 않는다
    time.sleep(0.1)
    assert call(client, old).status_code == 401
    assert len(events) == 1


def test_registration_expires(client, detector):
    old = make_token(age=200, jti="old")
    register(client, make_token(), old)
    assert 0 < detector.redis.ttl("honeytoken:old") <= 3600


def test_redis_outage_does_not_block_users(client, detector, events, monkeypatch):
    def fail(*_args, **_kwargs):
        raise redis.ConnectionError
    monkeypatch.setattr(detector.redis, "get", fail)
    monkeypatch.setattr(detector.redis, "set", fail)
    assert call(client, make_token()).status_code == 200
    assert events[0]["event"] == "honeytoken.store_unavailable"
    assert register(client, make_token(), make_token(age=200)).status_code == 503


def test_auth_server_outage_fails_closed(client, idp):
    idp.down = True
    assert call(client, make_token()).status_code == 503


def test_jwks_outage_fails_closed(idp, detector, monkeypatch):
    verifier = TokenVerifier(ISSUER, ISSUER, API, "secret")

    def fail(_token):
        raise jwt.PyJWKClientConnectionError("down")
    monkeypatch.setattr(verifier.jwks, "get_signing_key_from_jwt", fail)
    assert call(create_app(verifier, detector).test_client(), make_token()).status_code == 503


@pytest.mark.parametrize("count, ip", [(None, "127.0.0.1"), ("1", "203.0.113.7")])
def test_forwarded_ip_is_used_only_behind_a_trusted_proxy(idp, detector, monkeypatch, capsys, count, ip):
    if count:
        monkeypatch.setenv("TRUSTED_PROXY_COUNT", count)
    seen = []
    monkeypatch.setattr(detector, "report", lambda _reason, _claims, request: seen.append(request.remote_addr))
    verifier = TokenVerifier(ISSUER, ISSUER, API, "secret")
    monkeypatch.setattr(verifier.jwks, "get_signing_key_from_jwt", lambda _token: KEY.public_key())
    create_app(verifier, detector).test_client().get(
        "/api/me", headers={"Authorization": f"Bearer {make_token(age=3600)}", "X-Forwarded-For": "203.0.113.7"})
    assert seen == [ip]
