"""미끼용 만료 토큰을 만들어 허니토큰 DB에 등록한다: python -m honeytoken.plant <user>"""
import sys
import time

from .app import db_path, load_secret, make_token, new_jti
from .store import Store

DAY = 86400


def plant(secret, store, user):
    jti = new_jti()
    store.plant(jti)
    return make_token(secret, user, jti, issued=time.time() - 5 * DAY)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python -m honeytoken.plant <user>")
    print(plant(load_secret(), Store(db_path()), sys.argv[1]))
