# 만료된 Access Token의 허니토큰화

[![test](https://github.com/NamhyeonKo/honeytoken-with-expired-token/actions/workflows/test.yml/badge.svg)](https://github.com/NamhyeonKo/honeytoken-with-expired-token/actions/workflows/test.yml)

OAuth 2.0에서 access token을 재발급할 때 **이전 토큰을 버리지 않고 허니토큰으로 등록**해, 탈취한 토큰을 쓰는 공격자를 탐지하는 PoC입니다.

> **논문**: 「만료된 Access Token의 허니토큰화: 디셉션 기반 비인가 탐지 기법 연구」, CISC-S'25 (2025 정보보호학회 하계학술대회) · [PDF](CISC-S_25_paper_146.pdf)

## 동작 방식

```mermaid
sequenceDiagram
    participant U as 정상 사용자
    participant S as 서버
    participant D as 허니토큰 DB
    participant A as 공격자
    U->>S: POST /token/refresh
    S->>D: 이전 토큰을 허니토큰으로 등록
    S-->>U: 새 access token
    A->>S: GET /api/data (탈취한 이전 토큰)
    S->>D: 허니토큰 확인, 탐지 기록 저장
    S-->>A: 401 invalid_token (평범한 거부와 동일)
```

정상 사용자는 재발급 후 새 토큰만 쓰므로, 이전 토큰이 다시 쓰이면 탈취를 의심할 수 있습니다.

| 요청에 쓰인 토큰 | 응답 | 탐지 기록 (`reason`) |
|---|---|---|
| 정상 토큰 | 200 | 없음 |
| 재발급으로 교체된 이전 토큰 | 401 | `rotated` |
| 일부러 심어 둔 미끼 토큰 | 401 | `planted` |
| 교체 없이 만료된 토큰 | 401 | `expired` |
| 위조 토큰 | 401 | 없음 |

**구분 불가능성**: 401 응답은 모두 똑같고 토큰의 `jti`도 무작위 값입니다. 응답이나 토큰 내용만으로는 허니토큰인지 알 수 없습니다.

## 실행

Python 3.10 이상이 필요합니다.

```bash
git clone https://github.com/NamhyeonKo/honeytoken-with-expired-token.git
cd honeytoken-with-expired-token
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

export HONEYTOKEN_SECRET=$(openssl rand -hex 32)
flask --app honeytoken.app run --port 8000
```

다른 터미널에서 같은 폴더로 이동해 탐지 기록을 봅니다.

```bash
source .venv/bin/activate
python -m honeytoken.monitor
```

세 번째 터미널에서 공격을 재현합니다.

```bash
json() { python3 -c "import json,sys; print(json.load(sys.stdin)['$1'])"; }
api=http://127.0.0.1:8000

# 로그인 후 토큰 재발급: 이 순간 OLD가 허니토큰이 됩니다
RES=$(curl -s $api/token -H 'Content-Type: application/json' -d '{"user":"user01"}')
OLD=$(echo "$RES" | json access_token)
REFRESH=$(echo "$RES" | json refresh_token)
NEW=$(curl -s $api/token/refresh -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$REFRESH\"}" | json access_token)

curl -s $api/api/data -H "Authorization: Bearer $NEW"   # 정상 사용자: 200
curl -s $api/api/data -H "Authorization: Bearer $OLD"   # 공격자: 401, 모니터에 탐지 표시
```

미끼 토큰을 만들어 저장소나 설정 파일에 심어 둘 수도 있습니다. 서버와 같은 `HONEYTOKEN_SECRET`이 필요합니다.

```bash
python -m honeytoken.plant admin@example.com
```

| 환경 변수 | 설명 |
|---|---|
| `HONEYTOKEN_SECRET` | 필수. JWT 서명 키, 32바이트 이상 |
| `HONEYTOKEN_DB` | 선택. SQLite 파일 경로, 기본값 `honeytoken.db` |

## 구조

```text
src/honeytoken/
├── app.py       토큰 발급, 재발급, 보호된 API
├── store.py     세션, 허니토큰, 탐지 기록 (SQLite)
├── plant.py     미끼 토큰 생성
└── monitor.py   탐지 기록 출력, 같은 토큰이 2회 쓰이면 경고
tests/           논문 [표 1] 시나리오와 우회 시도 검증
```

테스트는 `pip install pytest && pytest`로 실행합니다.

## 논문과 다른 점

- 논문 그림 1에서는 클라이언트가 이전 토큰의 등록을 요청합니다. 여기서는 서버가 재발급과 등록을 한 트랜잭션으로 처리해, 클라이언트가 등록을 빠뜨리거나 악용할 수 없습니다.
- 권한 서버와 자원 서버를 하나로 합쳤고, introspection API 대신 서명을 직접 검증합니다.
- 허니팟 연계(그림 1의 7단계)는 구현하지 않았습니다.

## 한계

- **오탐**: 재발급 직전에 보낸 요청이 늦게 도착하면 정상 사용자도 `rotated`로 기록됩니다. `expired`는 시계 오차나 재발급 실패로도 생기므로 신뢰도가 더 낮습니다.
- **미탐**: 재발급 전에 유효한 토큰을 쓰는 공격자는 탐지하지 못합니다. refresh token 탈취도 다루지 않습니다.
- **PoC입니다**: `/token`에는 사용자 인증이 없습니다. 실제 서비스에 그대로 쓰지 마세요.

## 라이선스

코드는 [MIT License](LICENSE)입니다. 논문 PDF(`CISC-S_25_paper_146.pdf`)는 포함되지 않으며, 저작권은 저작권자에게 있습니다.
