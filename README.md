# 만료된 Access Token의 허니토큰화

[![test](https://github.com/NamhyeonKo/honeytoken-with-expired-token/actions/workflows/test.yml/badge.svg)](https://github.com/NamhyeonKo/honeytoken-with-expired-token/actions/workflows/test.yml)

OAuth 2.0 access token을 재발급할 때 **이전 토큰을 허니토큰으로 등록**해, 탈취한 토큰을 쓰는 공격자를 탐지합니다. 권한 서버는 고치지 않고 자원 서버와 클라이언트에만 적용합니다.

> **논문**: 「만료된 Access Token의 허니토큰화: 디셉션 기반 비인가 탐지 기법 연구」, CISC-S'25 (2025 정보보호학회 하계학술대회) · [PDF](CISC-S_25_paper_146.pdf)

## 동작 방식

```mermaid
sequenceDiagram
    participant A as 공격자
    participant C as 클라이언트
    participant K as 권한 서버 (Keycloak)
    participant R as 자원 서버
    participant D as 허니토큰 DB (Redis)
    C->>K: 만료 전 재발급 요청
    K-->>C: 새 토큰
    C->>R: 새 토큰으로 인증하고 이전 토큰 등록 요청
    R->>D: 이전 토큰의 jti 저장
    A->>R: 탈취한 이전 토큰으로 API 호출
    R->>D: 허니토큰인지 조회
    D-->>R: 일치
    Note over R: 보안 이벤트 기록
    R-->>A: 401 (다른 거부와 동일)
```

허니토큰이 아니면 권한 서버의 introspection(RFC 7662)으로 유효성을 확인한 뒤 요청을 처리합니다.

| 요청에 쓰인 토큰 | 응답 | 보안 이벤트 |
|---|---|---|
| 정상 토큰 | 200 | 없음 |
| 재발급으로 교체된 토큰 | 401 | `rotated`, 심각도 high |
| 등록되지 않은 채 만료된 토큰 | 401 | `expired`, 심각도 low |
| 위조되거나 로그아웃된 토큰 | 401 | 없음 |

## 실행

Docker와 [uv](https://docs.astral.sh/uv/)가 필요합니다.

```bash
git clone https://github.com/NamhyeonKo/honeytoken-with-expired-token.git
cd honeytoken-with-expired-token

# 비밀 값 생성
for v in KEYCLOAK_ADMIN_PASSWORD API_CLIENT_SECRET DEMO_USER_PASSWORD; do
  echo "$v=$(openssl rand -hex 24)"
done > .env

docker compose up -d --build --wait
```

**공격 재현**: 로그인, 재발급, 탈취한 토큰 재사용을 차례로 실행합니다.

```bash
uv run --extra client --env-file .env examples/replay_attack.py
docker compose logs api --no-log-prefix | grep honeytoken.used
```

```json
{"time": 1798387158.391, "event": "honeytoken.used", "reason": "rotated", "severity": "high", "jti": "…", "sub": "…", "sid": "…", "username": "alice", "client_id": "honeytoken-cli", "ip": "172.21.0.1", "user_agent": "attacker", "method": "GET", "path": "/api/me"}
```

**브라우저로 로그인**: 사용자는 `alice`, 비밀번호는 `.env`의 `DEMO_USER_PASSWORD`입니다.

```bash
uv run --extra client honeytoken-client
```

종료하고 데이터를 지우려면 `docker compose down -v`를 실행합니다.

## 설계 결정

| 상황 | 선택 | 이유 |
|---|---|---|
| 클라이언트가 등록을 요청 | 같은 사용자, 같은 로그인 세션의 더 오래된 토큰만 허용 | 남의 토큰을 함정으로 만들어 접속을 끊는 공격을 막음 |
| 재발급 직전에 보낸 요청이 늦게 도착 | 등록 후 5초 동안은 탐지하지 않음 | 정상 사용자를 공격자로 오인하지 않음 |
| Redis 장애 | 탐지를 건너뛰고 오류 로그를 남김 | 탐지 계층의 장애가 서비스 장애로 번지지 않음 |
| 권한 서버 장애 | 503으로 거부 | 확인하지 못한 토큰은 통과시키지 않음 |
| 이벤트 로그 | 토큰 원문 대신 `jti` 기록 | 로그가 유출돼도 토큰이 새지 않음 |
| 공격자에게 보이는 정보 | 응답을 통일하고 등록 경로를 `/session/rotated`로 지음 | 탐지 사실을 숨김 |

## 설정

| 자원 서버 환경 변수 | 설명 |
|---|---|
| `OIDC_ISSUER` | 토큰의 `iss`와 같은 권한 서버 주소 |
| `OIDC_INTERNAL_URL` | 서버 간 통신용 주소. 기본값은 `OIDC_ISSUER` |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | introspection용 자격 증명. ID는 토큰의 `aud`에 있어야 함 |
| `REDIS_URL` | 허니토큰 DB 주소 |
| `HONEYTOKEN_GRACE_SECONDS` | 유예 시간, 기본값 5. 0이면 논문처럼 즉시 탐지 |
| `HONEYTOKEN_RETENTION_SECONDS` | 허니토큰 보존 기간, 기본값 30일 |
| `TRUSTED_PROXY_COUNT` | 앞단 프록시 수, 기본값 0. 공격자 IP를 정확히 기록하는 데 필요 |

## 구조

```text
src/honeytoken/
├── server.py     자원 서버: 검사 순서, 등록 API
├── detector.py   허니토큰 등록과 조회, 보안 이벤트
├── tokens.py     서명 검증(JWKS), introspection
└── client.py     로그인(PKCE), 만료 전 재발급, 이전 토큰 등록
deploy/realm.json          Keycloak 설정
examples/replay_attack.py  공격 재현, 통합 테스트
tests/                     단위 테스트
```

단위 테스트는 `uv run --all-extras pytest`로 실행합니다.

## 논문과 다른 점

- 유예 시간과 등록 권한 검사를 추가했습니다.
- 로그에 토큰 값 대신 `jti`를 남깁니다. 논문의 디버깅 페이지는 만들지 않았고, 로그 수집 도구로 보내는 것을 전제로 합니다.
- 허니팟 연계(그림 1의 7단계)는 구현하지 않았습니다.

## 한계

- 재발급 전에 아직 유효한 토큰을 쓰는 공격자는 탐지하지 못합니다. refresh token 탈취도 다루지 않습니다.
- 클라이언트가 등록하지 못하면 이전 토큰은 만료 전까지 유효하고, 만료 후에는 `expired`로만 탐지됩니다.
- `expired`는 시계 오차나 재발급 실패로도 생기므로 그 자체로 공격이라고 볼 수 없습니다.
- 허니토큰은 introspection을 거치지 않아 응답이 조금 빠릅니다. 응답 시간을 정밀하게 재는 공격자는 구분할 수도 있습니다.
- `compose.yaml`은 로컬 실행용입니다. 운영에서는 Keycloak을 운영 모드로 띄우고 TLS, 외부 DB, 비밀 관리 도구를 사용해야 합니다.

## 라이선스

코드는 [MIT License](LICENSE)입니다. 논문 PDF(`CISC-S_25_paper_146.pdf`)는 포함되지 않으며, 저작권은 저작권자에게 있습니다.
