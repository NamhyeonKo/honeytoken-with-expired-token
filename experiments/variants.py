"""실험용 자원 서버: VARIANT에 없는 검사 단계를 끈다. 서명 검증은 항상 한다."""
import os

from honeytoken import server


def create_app():
    verifier, detector, honeypot = server.from_env()
    enabled = os.environ["VARIANT"].split("+")
    if "redis" not in enabled:
        detector.lookup = lambda _claims: None
    if "introspection" not in enabled:
        verifier.is_active = lambda _token: True
    return server.create_app(verifier, detector, honeypot)
