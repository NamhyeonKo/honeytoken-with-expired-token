"""CLI 클라이언트. 만료 전에 토큰을 재발급하고, 이전 토큰을 자원 서버에 등록한다."""
import argparse
import http.server
import logging
import threading
import time
import webbrowser

import requests
from authlib.common.security import generate_token
from authlib.integrations.requests_client import OAuth2Session

log = logging.getLogger(__name__)
TIMEOUT = 10  # 초


class RotatingSession(OAuth2Session):
    """만료 leeway초 전에 토큰을 자동으로 재발급하는 세션."""

    def __init__(self, *args, rotated_url, **kwargs):
        super().__init__(*args, default_timeout=TIMEOUT, **kwargs)
        self.rotated_url = rotated_url
        self._lock = threading.RLock()

    def ensure_active_token(self, token=None):
        # refresh token은 한 번만 쓸 수 있어, 스레드들이 동시에 재발급하면 세션이 끊긴다.
        with self._lock:
            return super().ensure_active_token()

    def refresh_token(self, *args, **kwargs):
        with self._lock:
            previous = self.token["access_token"]
            token = super().refresh_token(*args, **kwargs)
            self._register(previous, token["access_token"])
            return token

    def _register(self, previous, current):
        # 등록에 실패해도 사용자의 작업은 계속한다. 이전 토큰은 만료된 뒤에 쓰이면 'expired'로 기록된다.
        try:
            requests.post(
                self.rotated_url, json={"previous_token": previous},
                headers={"Authorization": f"Bearer {current}"}, timeout=TIMEOUT,
            ).raise_for_status()
        except requests.RequestException as error:
            log.warning("이전 토큰을 등록하지 못했습니다: %s", error)


def login(issuer, client_id, api_url, open_url=webbrowser.open, leeway=60):
    """브라우저로 로그인한다 (Authorization Code + PKCE, RFC 8252 루프백 리다이렉트)."""
    response = requests.get(f"{issuer}/.well-known/openid-configuration", timeout=TIMEOUT)
    response.raise_for_status()
    metadata = response.json()
    received = []

    class Callback(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            found = self.path.startswith("/callback?")
            if found:
                received.append(self.path)
            self.send_response(200 if found else 404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write("로그인이 끝났습니다. 이 창을 닫아도 됩니다.".encode() if found else b"")

        def log_message(self, *_args):  # 인증 코드가 터미널에 남지 않게 한다.
            pass

    with http.server.HTTPServer(("127.0.0.1", 0), Callback) as server:
        server.timeout = 1
        origin = f"http://127.0.0.1:{server.server_port}"
        session = RotatingSession(
            client_id, scope="openid", redirect_uri=f"{origin}/callback", code_challenge_method="S256",
            token_endpoint=metadata["token_endpoint"], token_endpoint_auth_method="none",
            rotated_url=f"{api_url}/session/rotated", leeway=leeway,
        )
        verifier = generate_token(48)
        url, state = session.create_authorization_url(metadata["authorization_endpoint"], code_verifier=verifier)
        open_url(url)
        deadline = time.monotonic() + 300
        while not received:
            if time.monotonic() > deadline:
                raise TimeoutError("5분 안에 로그인이 끝나지 않았습니다.")
            server.handle_request()
    session.fetch_token(authorization_response=origin + received[0], state=state, code_verifier=verifier)
    return session


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--issuer", default="http://localhost:8080/realms/demo")
    parser.add_argument("--client-id", default="honeytoken-cli")
    parser.add_argument("--api", default="http://localhost:8000")
    parser.add_argument("--interval", type=float, default=30, help="API 호출 간격(초)")
    args = parser.parse_args()
    logging.basicConfig(format="%(levelname)s %(message)s")
    session = login(args.issuer, args.client_id, args.api)
    try:
        while True:
            response = session.get(f"{args.api}/api/me")
            print(time.strftime("%H:%M:%S"), response.status_code, response.text.strip(), flush=True)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
