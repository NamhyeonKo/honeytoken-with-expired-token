"""허니팟: 허니토큰을 쓴 공격자에게 진짜 API처럼 응답하고 행동을 기록한다.

자원 서버와 분리된 프로세스로 실행하며, 실제 데이터나 자격 증명에 접근할 수 없다.
"""
import json
import logging
from urllib.parse import quote

import requests
from flask import Flask, Response, jsonify, request

from .detector import configure_logging, emit

CLAIMS_HEADER = "X-Decoy-Claims"
TIMEOUT = 3  # 초

# 공격자가 더 둘러보게 만드는 가짜 문서. 진짜 API의 응답과 필드가 같아야 한다.
DECOYS = {
    "d-1042": {"title": "VPN 접속 안내", "content": "신규 입사자는 보안팀에 계정을 신청하세요."},
    "d-1057": {"title": "운영 DB 이관 계획", "content": "이관 일정: 토요일 02:00. 담당자 목록은 별도 공유."},
    "d-1063": {"title": "협력사 연락처", "content": "담당자 변경 중. 최신본은 다음 주에 업데이트 예정."},
}


class Honeypot:
    """자원 서버가 쓰는 허니팟 연결. url이 없으면 유인하지 않고 거부한다."""

    def __init__(self, url=None):
        self.url = url and url.rstrip("/")
        self.session = requests.Session()

    def respond(self, claims, incoming):
        """공격자의 요청을 허니팟에 넘기고 그 응답을 돌려준다. 허니팟을 쓸 수 없으면 None."""
        if not self.url:
            return None
        identity = {"jti": claims["jti"], "sub": claims["sub"], "username": claims.get("preferred_username")}
        try:
            # 토큰은 넘기지 않는다. 허니팟이 침해돼도 자격 증명이 새지 않아야 한다.
            decoy = self.session.request(
                incoming.method, self.url + quote(incoming.path), params=incoming.query_string,
                data=incoming.get_data(), timeout=TIMEOUT, allow_redirects=False,
                headers={"Content-Type": incoming.headers.get("Content-Type", ""), CLAIMS_HEADER: json.dumps(identity)},
            )
        except requests.RequestException as error:
            emit(logging.ERROR, "honeypot.unavailable", error=type(error).__name__)
            return None
        kept = {k: decoy.headers[k] for k in ("Content-Type", "Allow") if k in decoy.headers}
        return Response(decoy.content, decoy.status_code, kept)


def create_app():
    configure_logging()
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

    def identity():
        return json.loads(request.headers.get(CLAIMS_HEADER, "{}"))

    @app.before_request
    def record():
        if request.path != "/healthz":
            emit(logging.WARNING, "honeypot.request", jti=identity().get("jti"), method=request.method, path=request.path,
                 query=request.query_string.decode("latin-1"), body=request.get_data()[:1000].decode("utf-8", "replace"))

    @app.get("/api/me")
    def me():
        # 토큰에 적힌 값이라 공격자도 이미 알고 있다. 다르게 답하면 오히려 의심을 산다.
        return jsonify(sub=identity().get("sub"), username=identity().get("username"))

    @app.get("/api/documents")
    def documents():
        return jsonify([{"id": key, "title": doc["title"]} for key, doc in DECOYS.items()])

    @app.get("/api/documents/<doc_id>")
    def document(doc_id):
        if doc_id not in DECOYS:
            return jsonify(error="not_found"), 404
        return jsonify(id=doc_id, **DECOYS[doc_id])

    @app.post("/session/rotated")
    def rotated():
        return "", 204

    @app.get("/healthz")
    def healthz():
        return jsonify(status="ok")

    return app
