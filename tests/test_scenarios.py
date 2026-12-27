"""논문 [표 1]의 기능 검증 시나리오와 구분 불가능성 검증."""
import time
from concurrent.futures import ThreadPoolExecutor

import jwt
import pytest

from honeytoken.app import create_app, make_token, new_jti
from honeytoken.monitor import format_event
from honeytoken.plant import plant
from honeytoken.store import Store

SECRET = "test-secret-that-is-at-least-32-bytes"
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "t.db")


@pytest.fixture
def client(store):
    return create_app(SECRET, store.path).test_client()


def login(client, user="user01"):
    return client.post("/token", json={"user": user}).get_json()


def refresh(client, tokens):
    return client.post("/token/refresh", json={"refresh_token": tokens["refresh_token"]})


def access(client, token):
    return client.get("/api/data", headers={"Authorization": f"Bearer {token}", "User-Agent": "attacker"})


def reasons(store):
    return [e["reason"] for e in store.events()]


# --- 논문 [표 1] ---

def test_valid_token_is_allowed(client, store):
    res = access(client, login(client)["access_token"])
    assert res.status_code == 200 and res.get_json()["user"] == "user01"
    assert reasons(store) == []


def test_expired_token_is_denied_and_logged(client, store):
    token = make_token(SECRET, "user01", new_jti(), issued=time.time() - 3600)
    assert access(client, token).status_code == 401
    assert reasons(store) == ["expired"]


def test_previous_token_becomes_honeytoken_on_refresh(client, store):
    old = login(client)
    new = refresh(client, old).get_json()
    assert access(client, new["access_token"]).status_code == 200
    assert access(client, old["access_token"]).status_code == 401  # 아직 만료 전이어도 거부
    [event] = store.events()
    assert (event["reason"], event["user"], event["user_agent"]) == ("rotated", "user01", "attacker")
    assert event["jti"] == jwt.decode(old["access_token"], options={"verify_signature": False})["jti"]


def test_forged_token_is_denied_without_log(client, store):
    forged = make_token("another-secret-that-is-32-bytes-long!", "user01", new_jti(), issued=0)
    assert access(client, forged).status_code == 401
    assert reasons(store) == []


# --- 구분 불가능성: 공격자는 응답이나 토큰 내용으로 허니토큰을 알아챌 수 없어야 한다 ---

def test_denials_are_indistinguishable(client, store):
    old = login(client)
    refresh(client, old)
    tokens = {
        "rotated": old["access_token"],
        "planted": plant(SECRET, store, "admin"),
        "expired": make_token(SECRET, "user01", new_jti(), issued=0),
        "forged": make_token("another-secret-that-is-32-bytes-long!", "user01", new_jti()),
        "garbage": "x",
    }
    seen = {(r.status_code, r.data, str(sorted(r.headers))) for r in (access(client, t) for t in tokens.values())}
    assert len(seen) == 1
    assert reasons(store) == ["rotated", "planted", "expired"]


def test_honeytoken_has_the_same_shape_as_a_normal_token(client, store):
    def shape(token):
        claims = jwt.decode(token, options={"verify_signature": False})
        return jwt.get_unverified_header(token), {k: (type(v), len(str(v))) for k, v in claims.items()}, claims["exp"] - claims["iat"]
    assert shape(plant(SECRET, store, "user01")) == shape(login(client)["access_token"])


# --- 우회와 잘못된 입력 ---

def test_reencoded_signature_is_never_accepted(client):
    old = login(client)
    refresh(client, old)
    token = old["access_token"]
    variant = token[:-1] + B64[B64.index(token[-1]) ^ 1]  # 사용되지 않는 끝 비트만 변경
    assert variant != token
    assert access(client, variant).status_code == 401


@pytest.mark.parametrize("header", [None, "", "Bearer", "Bearer ", "Basic abc", "Bearer a b c"])
def test_malformed_authorization_header(client, header):
    assert client.get("/api/data", headers={"Authorization": header} if header is not None else {}).status_code == 401


@pytest.mark.parametrize("path", ["/token", "/token/refresh"])
@pytest.mark.parametrize("body", [None, [], {}, {"user": 1, "refresh_token": 1}])
def test_bad_request_body(client, path, body):
    assert client.post(path, json=body).status_code == 400


def test_unknown_refresh_token(client):
    assert refresh(client, {"refresh_token": "nope"}).status_code == 400


def test_concurrent_refreshes_leave_one_live_token(client, store):
    old = login(client)
    app = client.application
    with ThreadPoolExecutor(8) as pool:
        new = list(pool.map(lambda _: refresh(app.test_client(), old).get_json()["access_token"], range(16)))
    assert [access(client, t).status_code for t in new].count(200) == 1


def test_short_secret_is_rejected(monkeypatch, tmp_path):
    monkeypatch.setenv("HONEYTOKEN_SECRET", "short")
    with pytest.raises(SystemExit):
        create_app(db=tmp_path / "x.db")


def test_monitor_alerts_once_on_repeated_use(client, store):
    token = plant(SECRET, store, "admin\x1b[2J")
    for _ in range(3):
        access(client, token)
    lines = [format_event(e) for e in store.events()]
    assert ["[경고]" in line for line in lines] == [False, True, False]
    assert "\x1b" not in "".join(lines)
