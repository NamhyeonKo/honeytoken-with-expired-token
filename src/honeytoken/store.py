"""허니토큰 DB: 세션, 허니토큰 목록, 탐지 기록을 SQLite 파일 하나에 저장한다."""
import hashlib
import sqlite3
import time
from contextlib import closing, contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    refresh_hash TEXT PRIMARY KEY, user TEXT NOT NULL, access_jti TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS honeytokens (
    jti TEXT PRIMARY KEY, reason TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, time REAL NOT NULL, jti TEXT NOT NULL, user TEXT NOT NULL,
    reason TEXT NOT NULL, ip TEXT, user_agent TEXT);
"""


def _hash(refresh_token):
    return hashlib.sha256(refresh_token.encode()).hexdigest()


class Store:
    # ponytail: 허니토큰을 지우지 않으므로 DB가 계속 커진다. 운영하려면 보존 기간을 두고 삭제할 것.
    def __init__(self, path):
        self.path = str(path)
        with self._tx() as db:
            for statement in SCHEMA.split(";"):
                db.execute(statement)

    @contextmanager
    def _tx(self):
        with closing(sqlite3.connect(self.path, isolation_level=None)) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")

    def add_session(self, refresh_token, user, access_jti):
        with self._tx() as db:
            db.execute("INSERT INTO sessions VALUES (?, ?, ?)", (_hash(refresh_token), user, access_jti))

    def rotate(self, refresh_token, new_jti):
        """세션의 access token을 교체하고 이전 토큰을 허니토큰으로 등록한다. 모르는 세션이면 None."""
        with self._tx() as db:
            key = _hash(refresh_token)
            row = db.execute("SELECT user, access_jti FROM sessions WHERE refresh_hash = ?", (key,)).fetchone()
            if row is None:
                return None
            db.execute("INSERT INTO honeytokens VALUES (?, 'rotated', ?)", (row["access_jti"], time.time()))
            db.execute("UPDATE sessions SET access_jti = ? WHERE refresh_hash = ?", (new_jti, key))
            return row["user"]

    def plant(self, jti):
        with self._tx() as db:
            db.execute("INSERT INTO honeytokens VALUES (?, 'planted', ?)", (jti, time.time()))

    def honeytoken_reason(self, jti):
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT reason FROM honeytokens WHERE jti = ?", (jti,)).fetchone()
        return row[0] if row else None

    def record(self, jti, user, reason, ip, user_agent):
        with self._tx() as db:
            db.execute(
                "INSERT INTO events (time, jti, user, reason, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?)",
                (time.time(), jti, user, reason, ip, user_agent),
            )

    def events(self, after_id=0):
        """after_id 이후의 기록. hits는 그 시점까지 같은 토큰이 사용된 횟수."""
        with closing(sqlite3.connect(self.path)) as db:
            db.row_factory = sqlite3.Row
            return db.execute(
                "SELECT e.*, (SELECT COUNT(*) FROM events p WHERE p.jti = e.jti AND p.id <= e.id) AS hits "
                "FROM events e WHERE e.id > ? ORDER BY e.id",
                (after_id,),
            ).fetchall()
