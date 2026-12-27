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

from honeytoken import honeypot as honeypot_module
from honeytoken.detector import Detector
from honeytoken.honeypot import Honeypot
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

    def post(self, session, _url, data, timeout):
        self.calls += 1
        if self.down:
            raise requests.ConnectionError
        assert session.auth == (API, "secret")
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps({"active": data["token"] not in self.inactive}).encode()
        return response


@pytest.fixture
def idp(monkeypatch):
    idp = Idp()
    monkeypatch.setattr(requests.Session, "post", lambda session, url, **kwargs: idp.post(session, url, **kwargs))
    return idp


@pytest.fixture
def detector():
    return Detector(fakeredis.FakeRedis(), retention=3600, grace=0)


class Decoy:
    """자원 서버가 허니팟에 보내는 HTTP 요청을 실제 허니팟 앱으로 전달한다."""
    def __init__(self):
        self.app, self.requests, self.down = honeypot_module.create_app(), [], False

    def request(self, method, url, params, data, headers, timeout, allow_redirects):
        if self.down:
            raise requests.ConnectionError
        self.requests.append(headers)
        path = url.removeprefix("http://honeypot")
        result = self.app.test_client().open(path, method=method, query_string=params.decode("latin-1"), data=data, headers=headers)
        response = requests.Response()
        response.status_code, response._content = result.status_code, result.data
        response.headers.update(result.headers)
        return response


@pytest.fixture
def decoy(monkeypatch):
    decoy = Decoy()
    monkeypatch.setattr(requests.Session, "request", lambda _session, method, url, **kwargs: decoy.request(method, url, **kwargs))
    return decoy


@pytest.fixture
def app_factory(idp, detector, decoy, monkeypatch):
    verifier = TokenVerifier(ISSUER, ISSUER, API, "secret")
    monkeypatch.setattr(verifier.jwks, "get_signing_key_from_jwt", lambda _token: KEY.public_key())
    return lambda url: create_app(verifier, detector, Honeypot(url)).test_client()


@pytest.fixture
def client(app_factory):
    return app_factory("http://honeypot")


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


def call(client, token, path="/api/me?q=1"):
    return client.get(path, headers={"Authorization": f"Bearer {token}", "User-Agent": "attacker\t"})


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


def test_previous_token_becomes_a_honeytoken(client, idp, decoy, events):
    old, new = make_token(age=200, jti="old-jti"), make_token()
    assert register(client, new, old).status_code == 204
    assert call(client, new).status_code == 200
    idp.calls = 0
    res = call(client, old)
    assert res.status_code == 200 and res.get_json() == {"sub": "alice-id", "username": "alice"}
    assert idp.calls == 0  # 허니토큰은 introspection보다 먼저 걸러진다
    detected, activity = events
    assert detected.items() >= {
        "event": "token.suspicious", "reason": "honeytoken", "severity": "high", "jti": "old-jti",
        "username": "alice", "sid": "session-1", "ip": "127.0.0.1", "path": "/api/me",
    }.items()
    assert activity.items() >= {"event": "honeypot.request", "jti": "old-jti", "path": "/api/me", "query": "q=1"}.items()
    assert old not in json.dumps(events) and old not in json.dumps(decoy.requests)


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


# --- 디셉션: 공격자는 진짜 데이터를 볼 수 없고, 허니팟에 있다는 것도 알 수 없어야 한다 ---

@pytest.fixture
def honeytoken(client):
    token = make_token(age=200)
    register(client, make_token(), token)
    return token


def shape(value):
    if isinstance(value, dict):
        return {k: shape(v) for k, v in value.items()}
    return [shape(value[0])] if isinstance(value, list) else type(value)


def test_attacker_only_sees_decoy_documents(client, honeytoken):
    real, fake = (call(client, t, "/api/documents").get_json() for t in (make_token(), honeytoken))
    assert not {d["id"] for d in real} & {d["id"] for d in fake}
    real_doc = call(client, make_token(), f"/api/documents/{real[0]['id']}").get_json()
    fake_doc = call(client, honeytoken, f"/api/documents/{fake[0]['id']}").get_json()
    assert (shape(real), shape(real_doc)) == (shape(fake), shape(fake_doc))
    assert call(client, honeytoken, f"/api/documents/{real[0]['id']}").status_code == 404


@pytest.mark.parametrize("method, path", [
    ("GET", "/api/me"), ("GET", "/api/documents"), ("GET", "/api/documents/none"), ("GET", "/api/admin"),
    ("DELETE", "/api/documents"), ("POST", "/api/me"), ("GET", "/"), ("GET", "/api/a%3Fb%23c"),
])
def test_honeypot_looks_like_the_real_server(client, honeytoken, method, path):
    real, fake = (client.open(path, method=method, headers={"Authorization": f"Bearer {t}"}) for t in (make_token(), honeytoken))
    assert real.status_code == fake.status_code
    assert set(real.headers.keys()) == set(fake.headers.keys())
    assert real.headers["Content-Type"] == fake.headers["Content-Type"] and real.headers.get("Allow") == fake.headers.get("Allow")


def test_attacker_activity_is_recorded(client, honeytoken, events):
    client.post("/api/admin/users?role=root", data=b"name=evil\n\xff" + b"A" * 5000, headers={"Authorization": f"Bearer {honeytoken}"})
    activity = events[-1]
    assert (activity["method"], activity["path"], activity["query"]) == ("POST", "/api/admin/users", "role=root")
    assert activity["body"].startswith("name=evil") and len(activity["body"]) == 1000


def test_honeytoken_keeps_luring_after_it_expires(client, events):
    old = make_token(age=3600)
    assert register(client, make_token(), old).status_code == 204
    assert call(client, old).status_code == 200
    assert events[0]["reason"] == "honeytoken"


@pytest.mark.parametrize("url, down", [(None, False), ("http://honeypot", True)])
def test_without_a_honeypot_the_token_is_denied(app_factory, decoy, events, url, down):
    decoy.down = down
    client = app_factory(url)
    old = make_token(age=200)
    register(client, make_token(), old)
    denied = call(client, old)
    assert (denied.status_code, denied.data) == (401, call(client, "x").data)
    assert events[0]["reason"] == "honeytoken"


def test_denials_are_indistinguishable(client, idp):
    revoked = make_token()
    idp.inactive.add(revoked)
    responses = [call(client, t) for t in (revoked, make_token(age=3600), make_token(key=OTHER_KEY), "x")]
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


def test_a_honeytoken_cannot_register_others(client, detector):
    first, second, third = make_token(age=250, jti="first"), make_token(age=200), make_token()
    register(client, third, second)
    assert register(client, second, first).status_code == 204  # 성공한 것처럼 보이지만 허니팟이 답한 것
    assert not detector.redis.exists("honeytoken:first")


# --- 운영 조건 ---

def test_grace_period_serves_in_flight_requests(client, detector, decoy, events):
    detector.grace = 0.2
    old, new = make_token(age=200), make_token()
    register(client, new, old)
    assert call(client, old).status_code == 200 and not decoy.requests
    assert [(e["reason"], e["severity"]) for e in events] == [("grace", "low")]
    time.sleep(0.15)
    register(client, new, old)  # 다시 등록해도 유예 시간은 늘어나지 않는다
    time.sleep(0.1)
    call(client, old)
    assert events[1]["reason"] == "honeytoken" and decoy.requests


def test_honeypot_response_time_follows_the_real_one(client, honeytoken, detector, monkeypatch):
    lookup = detector.lookup

    def slow_for_real_tokens(claims):
        state = lookup(claims)
        if state is None:
            time.sleep(0.05)
        return state
    monkeypatch.setattr(detector, "lookup", slow_for_real_tokens)
    call(client, make_token())
    start = time.perf_counter()
    call(client, honeytoken)
    assert 0.05 <= time.perf_counter() - start < 0.2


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


def test_auth_server_outage_fails_closed(client, idp, events):
    idp.down = True
    assert call(client, make_token()).status_code == 503
    assert (events[0]["event"], events[0]["error"]) == ("dependency.unavailable", "ConnectionError")


def test_jwks_outage_fails_closed(idp, detector, monkeypatch):
    verifier = TokenVerifier(ISSUER, ISSUER, API, "secret")

    def fail(_token):
        raise jwt.PyJWKClientConnectionError("down")
    monkeypatch.setattr(verifier.jwks, "get_signing_key_from_jwt", fail)
    assert call(create_app(verifier, detector, Honeypot()).test_client(), make_token()).status_code == 503


@pytest.mark.parametrize("count, ip", [(None, "127.0.0.1"), ("1", "203.0.113.7")])
def test_forwarded_ip_is_used_only_behind_a_trusted_proxy(idp, detector, monkeypatch, capsys, count, ip):
    if count:
        monkeypatch.setenv("TRUSTED_PROXY_COUNT", count)
    seen = []
    monkeypatch.setattr(detector, "report", lambda _reason, _claims, request: seen.append(request.remote_addr))
    verifier = TokenVerifier(ISSUER, ISSUER, API, "secret")
    monkeypatch.setattr(verifier.jwks, "get_signing_key_from_jwt", lambda _token: KEY.public_key())
    create_app(verifier, detector, Honeypot()).test_client().get(
        "/api/me", headers={"Authorization": f"Bearer {make_token(age=3600)}", "X-Forwarded-For": "203.0.113.7"})
    assert seen == [ip]
