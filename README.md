# 만료된 Access Token의 허니토큰화

[![test](https://github.com/NamhyeonKo/honeytoken-with-expired-token/actions/workflows/test.yml/badge.svg)](https://github.com/NamhyeonKo/honeytoken-with-expired-token/actions/workflows/test.yml)

탈취된 access token을 막기만 하는 대신 **함정으로 씁니다.** 토큰을 재발급하면 이전 토큰이 허니토큰이 되고, 이를 쓴 공격자는 거부되는 대신 허니팟으로 넘어가 가짜 데이터를 보게 됩니다. 그동안의 행동은 모두 기록됩니다.

> **논문**: 「만료된 Access Token의 허니토큰화: 디셉션 기반 비인가 탐지 기법 연구」, CISC-S'25 (2025 정보보호학회 하계학술대회) · [PDF](CISC-S_25_paper_146.pdf)

**이력**: 2025년 논문에서 기법을 제안하고 Flask 시뮬레이션으로 검증했습니다. 당시 실험 코드는 남아 있지 않아, 2026년에 Keycloak과 격리된 허니팟을 사용하는 현재 구조로 다시 구현했습니다.

## 동작 방식

```mermaid
sequenceDiagram
    participant A as 공격자
    participant C as 클라이언트
    participant K as 권한 서버 (Keycloak)
    participant R as 자원 서버
    participant D as 허니토큰 DB (Redis)
    participant H as 허니팟
    C->>K: 만료 전 재발급 요청
    K-->>C: 새 토큰
    C->>R: 새 토큰으로 인증하고 이전 토큰 등록 요청
    R->>D: 이전 토큰의 jti 저장
    A->>R: 탈취한 이전 토큰으로 API 호출
    R->>D: 허니토큰인지 조회
    D-->>R: 일치
    R->>H: 요청 전달 (토큰은 제외)
    H-->>R: 가짜 데이터
    R-->>A: 200 (정상 응답처럼 보임)
```

허니토큰이 아니면 권한 서버의 introspection(RFC 7662)으로 유효성을 확인한 뒤 요청을 처리합니다.

| 요청에 쓰인 토큰 | 공격자가 보는 것 | 보안 이벤트 |
|---|---|---|
| 정상 토큰 | 실제 데이터 | 없음 |
| **허니토큰** (교체된 이전 토큰) | **허니팟의 가짜 데이터** | `honeytoken`, 심각도 high + 허니팟에서의 행동 기록 |
| 등록되지 않은 채 만료된 토큰 | 401 | `expired`, 심각도 low |
| 위조되거나 로그아웃된 토큰 | 401 | 없음 |

### 왜 거부하지 않고 유인하는가

교체된 토큰의 재사용을 찾아 거부하는 방식은 refresh token에서 이미 쓰입니다. 하지만 거부하는 순간 공격자는 토큰이 쓸모없다는 것을 알고 다른 수단으로 옮겨 갑니다. 허니토큰은 공격자가 성공했다고 믿게 해 시간을 벌고, 무엇을 노리는지 관찰합니다. 실제 자원에는 닿지 못합니다.

논문이 따르는 허니오브젝트의 두 원칙(Juels, 2014)은 이렇게 구현했습니다.

- **구분 불가능성**: 허니토큰은 권한 서버가 발급했던 진짜 토큰 그대로입니다. 허니팟은 실제 API와 같은 경로, 상태 코드, 응답 형식을 씁니다.
- **비밀성**: 허니토큰 여부는 서버의 DB에만 있습니다. 등록 경로(`/session/rotated`)와 응답에도 단서를 남기지 않습니다.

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
```

공격자의 행동은 허니팟 로그에 남고, 자원 서버의 탐지 이벤트와 `jti`로 이어집니다.

```bash
docker compose logs api honeypot --no-log-prefix | grep '"event"'
```

```json
{"event": "token.suspicious", "reason": "honeytoken", "severity": "high", "jti": "onrtac:1380…", "sid": "K11-…", "username": "alice", "ip": "172.21.0.1", "user_agent": "attacker", "method": "GET", "path": "/api/admin", …}
{"event": "honeypot.request", "jti": "onrtac:1380…", "method": "GET", "path": "/api/admin", "query": "debug=1", "body": "", …}
```

**브라우저로 로그인**: 사용자는 `alice`, 비밀번호는 `.env`의 `DEMO_USER_PASSWORD`입니다.

```bash
uv run --extra client honeytoken-client
```

종료하고 데이터를 지우려면 `docker compose down -v`를 실행합니다.

## 설계 결정

| 상황 | 선택 | 이유 |
|---|---|---|
| 정상 사용자가 만료된 토큰을 씀 | 등록된 허니토큰만 허니팟으로 보냄 | 정상 사용자에게 가짜 데이터를 주지 않음 |
| 재발급 직전에 보낸 요청이 늦게 도착 | 등록 후 5초 동안은 정상 처리하고 기록만 함 | 정상 사용자를 공격자로 오인하지 않음 |
| 클라이언트가 등록을 요청 | 같은 사용자, 같은 로그인 세션의 더 오래된 토큰만 허용 | 남의 토큰을 함정으로 만드는 공격을 막음 |
| 허니팟이 침해됨 | 별도 네트워크에 격리하고 토큰을 넘기지 않음 | 실제 시스템으로 넘어오지 못하게 함 |
| 허니팟 장애 | 401로 거부 | 어떤 경우에도 실제 데이터는 주지 않음 |
| Redis 장애 | 탐지를 건너뛰고 오류 로그를 남김 | 탐지 계층의 장애가 서비스 장애로 번지지 않음 |
| 권한 서버 장애 | 503으로 거부 | 확인하지 못한 토큰은 통과시키지 않음 |
| 탐지 로그 | 토큰 원문 대신 `jti` 기록 | 로그가 유출돼도 토큰이 새지 않음 |

## 설정

| 자원 서버 환경 변수 | 설명 |
|---|---|
| `OIDC_ISSUER` | 토큰의 `iss`와 같은 권한 서버 주소 |
| `OIDC_INTERNAL_URL` | 서버 간 통신용 주소. 기본값은 `OIDC_ISSUER` |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | introspection용 자격 증명. ID는 토큰의 `aud`에 있어야 함 |
| `REDIS_URL` | 허니토큰 DB 주소 |
| `HONEYPOT_URL` | 허니팟 주소. 없으면 유인하지 않고 401로 거부 |
| `HONEYTOKEN_GRACE_SECONDS` | 유예 시간, 기본값 5. 0이면 논문처럼 등록 즉시 허니토큰이 됨 |
| `HONEYTOKEN_RETENTION_SECONDS` | 허니토큰 보존 기간, 기본값 7일 |
| `TRUSTED_PROXY_COUNT` | 앞단 프록시 수, 기본값 0. 공격자 IP를 정확히 기록하는 데 필요 |

## 구조

```text
src/honeytoken/
├── server.py     자원 서버: 검사 순서, 등록 API
├── detector.py   허니토큰 등록과 조회, 보안 이벤트
├── honeypot.py   허니팟: 가짜 데이터 응답, 공격자 행동 기록
├── tokens.py     서명 검증(JWKS), introspection
└── client.py     로그인(PKCE), 만료 전 재발급, 이전 토큰 등록
deploy/realm.json          Keycloak 설정
examples/replay_attack.py  공격 재현, 통합 테스트
tests/                     단위 테스트
```

단위 테스트는 `uv run --all-extras pytest`로 실행합니다.

## 논문과 다른 점

- 유예 시간과 등록 권한 검사를 추가했습니다.
- 등록되지 않은 만료 토큰은 허니토큰으로 다루지 않고 거부한 뒤 기록합니다.
- 로그에 토큰 값 대신 `jti`를 남깁니다. 디버깅 페이지는 만들지 않았고, 로그 수집 도구로 보내는 것을 전제로 합니다.

## 한계

- 재발급 전에 아직 유효한 토큰을 쓰는 공격자는 탐지하지 못합니다. refresh token 탈취도 다루지 않습니다.
- JWT의 만료 시각을 확인하는 공격자는 만료된 토큰이 통하는 것을 의심할 수 있습니다. 재발급 전에 본 데이터와 허니팟의 데이터를 비교해도 차이를 알 수 있습니다.
- 허니팟의 데이터는 고정된 예시입니다. 실제로 쓰려면 서비스에 맞는 가짜 데이터가 필요합니다.
- 정상 클라이언트에 이전 토큰을 계속 쓰는 버그가 있으면 사용자가 가짜 데이터를 보게 됩니다. 처음에는 `HONEYPOT_URL` 없이 운영하며 오탐을 확인하는 편이 안전합니다.
- 오탐률과 지연 시간은 측정하지 않았습니다. `compose.yaml`은 로컬 실행용이며, 운영에는 TLS와 Keycloak 운영 모드 등이 필요합니다.

## 라이선스

코드는 [MIT License](LICENSE)입니다. 논문 PDF(`CISC-S_25_paper_146.pdf`)는 포함되지 않으며, 저작권은 저작권자에게 있습니다.
