"""탈취한 토큰의 재사용 공격을 실제 Keycloak과 자원 서버로 재현한다.

docker compose up 상태에서 실행한다. 브라우저 대신 로그인 폼을 스크립트로 제출하며, CI의 통합 테스트로도 쓰인다.
"""
import html
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin

import requests

from honeytoken.client import login

ISSUER, API = "http://localhost:8080/realms/demo", "http://localhost:8000"
PASSWORD = os.environ["DEMO_USER_PASSWORD"]
GRACE = float(os.environ.get("HONEYTOKEN_GRACE_SECONDS", 10))


def submit_login_form(url):
    page = requests.get(url, timeout=10)
    action = html.unescape(re.search(r'<form[^>]*\baction="([^"]+)"', page.text)[1])
    # Keycloak 쿠키는 Secure라서 requests가 http 주소로 보내지 않는다. 로컬 실행이므로 직접 넣는다.
    cookies = "; ".join(f"{c.name}={c.value}" for c in page.cookies)
    result = requests.post(urljoin(url, action), data={"username": "alice", "password": PASSWORD},
                           headers={"Cookie": cookies}, allow_redirects=False, timeout=10)
    requests.get(result.headers["Location"], timeout=10)


def attack(token, path="/api/documents"):
    return requests.get(API + path, headers={"Authorization": f"Bearer {token}", "User-Agent": "attacker"}, timeout=10)


def step(message, response, expected):
    body = response.json() if response.headers["Content-Type"] == "application/json" else ""
    print(f"{message}: {response.status_code} {body}")
    assert response.status_code == expected


def main():
    user = login(ISSUER, "honeytoken-cli", API, leeway=0,
                 open_url=lambda url: threading.Thread(target=submit_login_form, args=(url,)).start())
    step("정상 사용자 접근", user.get(f"{API}/api/documents"), 200)

    stolen = user.token["access_token"]
    step("재발급 전, 탈취한 토큰 (막지 못하는 구간)", attack(stolen), 200)

    user.leeway = 300  # 만료가 임박한 상황을 만들어 여러 스레드가 동시에 재발급을 시도하게 한다
    with ThreadPoolExecutor(8) as pool:
        def call(_):
            response = user.get(f"{API}/api/me")
            user.leeway = 0
            return response.status_code
        statuses = list(pool.map(call, range(8)))
    assert user.token["access_token"] != stolen and set(statuses) == {200}, statuses
    print(f"토큰 재발급과 동시 요청 8개: {statuses}")

    time.sleep(GRACE + 0.5)
    print("\n--- 재발급 후: 탈취한 토큰은 허니토큰이 되고, 공격자는 허니팟에서 가짜 데이터를 본다 ---")
    lure = attack(stolen)
    step("공격자가 문서 목록 조회", lure, 200)
    step("공격자가 문서 열람", attack(stolen, f"/api/documents/{lure.json()[0]['id']}"), 200)
    step("공격자가 관리자 경로 탐색", attack(stolen, "/api/admin?debug=1"), 404)
    print()
    real = user.get(f"{API}/api/documents")
    step("정상 사용자는 영향 없음", real, 200)
    assert real.json() != lure.json()

    current = user.token["access_token"]
    requests.post(f"{ISSUER}/protocol/openid-connect/logout", timeout=10,
                  data={"client_id": "honeytoken-cli", "refresh_token": user.token["refresh_token"]}).raise_for_status()
    step("로그아웃 후, 만료 전 토큰 (introspection)", attack(current), 401)


if __name__ == "__main__":
    main()
