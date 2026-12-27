"""탐지 기록을 실시간으로 출력한다: python -m honeytoken.monitor"""
import time

from .app import db_path
from .store import Store

ALERT_HITS = 2  # 같은 토큰이 이 횟수만큼 쓰이면 경고


def format_event(event):
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(event["time"]))
    # user와 User-Agent는 외부에서 온 값이라 repr로 출력해 터미널 제어 문자를 막는다.
    line = (f"{when} [탐지] reason={event['reason']} user={event['user']!r} jti={event['jti']} "
            f"ip={event['ip']} ua={event['user_agent']!r}")
    if event["hits"] == ALERT_HITS:
        line += f"\n[경고] 토큰 {event['jti']}이(가) {ALERT_HITS}회 사용됨"
    return line


def main():
    store, last = Store(db_path()), 0
    print("[시작] 탐지 기록 모니터링 (Ctrl+C로 종료)", flush=True)
    while True:
        for event in store.events(last):
            last = event["id"]
            print(format_event(event), flush=True)
        time.sleep(1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
