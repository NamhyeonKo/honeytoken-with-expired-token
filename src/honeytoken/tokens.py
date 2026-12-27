"""권한 서버가 발급한 토큰 검증: 서명은 JWKS로, 현재 유효한지는 introspection(RFC 7662)으로 확인한다."""
import jwt
import requests

TIMEOUT = 3  # 초


class InvalidToken(Exception):
    pass


class AuthServerUnavailable(Exception):
    pass


class TokenVerifier:
    def __init__(self, issuer, internal_url, client_id, client_secret):
        """internal_url: 서버끼리 통신할 때 쓰는 권한 서버 주소. issuer는 토큰의 iss 값과 같아야 한다."""
        self.issuer = issuer
        self.client_id = client_id
        self.introspection_url = f"{internal_url}/protocol/openid-connect/token/introspect"
        self.auth = (client_id, client_secret)
        self.jwks = jwt.PyJWKClient(f"{internal_url}/protocol/openid-connect/certs", timeout=TIMEOUT)

    def authenticate(self, token):
        """우리 권한 서버가 이 API용으로 발급한 토큰인지 확인한다. 만료 여부는 호출한 쪽이 판단한다."""
        try:
            key = self.jwks.get_signing_key_from_jwt(token)
            return jwt.decode(
                token, key, algorithms=["RS256"], issuer=self.issuer, audience=self.client_id,
                options={"verify_exp": False, "require": ["exp", "iat", "jti", "sub", "sid"]},
            )
        except jwt.PyJWKClientConnectionError as error:
            raise AuthServerUnavailable from error
        except jwt.PyJWTError as error:
            raise InvalidToken from error

    def is_active(self, token):
        try:
            response = requests.post(self.introspection_url, data={"token": token}, auth=self.auth, timeout=TIMEOUT)
            response.raise_for_status()
            return response.json().get("active") is True
        except requests.RequestException as error:
            raise AuthServerUnavailable from error
