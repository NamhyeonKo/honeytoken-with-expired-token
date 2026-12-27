"""논문 후속 평가. 사용법은 experiments/README.md 참고."""
import csv
import http.client
import json
import os
import pathlib
import random
import subprocess
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor

import requests
from requests.adapters import HTTPAdapter

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "examples"))
from replay_attack import ISSUER, submit_login_form  # noqa: E402

from honeytoken.client import login  # noqa: E402

RESULTS = pathlib.Path(__file__).parent / "results"
COMPOSE = ["docker", "compose", "-f", "compose.yaml", "-f", "experiments/compose.yaml"]
VARIANTS = {"signature": 8001, "redis": 8002, "introspection": 8003, "full": 8004}
REAL_DOC = "d-1"


def compose(*args):
    return subprocess.run([*COMPOSE, *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def write(name, header, rows):
    with open(RESULTS / name, "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(header)
        writer.writerows(rows)
    print(f"{name}: {len(rows)} rows", flush=True)


def new_session(port, leeway=0):
    return login(ISSUER, "honeytoken-cli", f"http://localhost:{port}", leeway=leeway,
                 open_url=lambda url: threading.Thread(target=submit_login_form, args=(url,)).start())


def set_token_lifespan(seconds):
    base = ISSUER.split("/realms/")[0]
    token = requests.post(f"{base}/realms/master/protocol/openid-connect/token", timeout=10, data={
        "grant_type": "password", "client_id": "admin-cli", "username": "admin",
        "password": os.environ["KEYCLOAK_ADMIN_PASSWORD"]}).json()["access_token"]
    requests.put(f"{base}/admin/realms/demo", json={"accessTokenLifespan": seconds}, timeout=10,
                 headers={"Authorization": f"Bearer {token}"}).raise_for_status()


# --- 실험 1: 오탐 ---

class SlowNetwork(HTTPAdapter):
    """토큰이 붙은 뒤 서버에 닿기까지의 지연을 흉내 낸다."""
    def send(self, request, **kwargs):
        delay = random.lognormvariate(-3.0, 1.0) if random.random() > 0.01 else random.uniform(1, 8)
        time.sleep(delay)
        return super().send(request, **kwargs)


def false_positives(seconds=60, clients=20, threads=8, rotate_every=5,
                    conditions=(("grace0", 8005, 1), ("grace5", 8006, 2)), output="1_false_positives.csv"):
    summary, lags, late = [], [], []
    for service, port, db in conditions:
        sessions = [new_session(port) for _ in range(clients)]
        outcomes, lock, started = Counter(), threading.Lock(), time.time()
        stop = started + seconds

        def use(session):
            session.mount("http://", SlowNetwork(pool_maxsize=threads))
            while time.time() < stop:
                response = session.get(f"http://localhost:{port}/api/documents")
                kind = str(response.status_code)
                if response.status_code == 200:
                    kind = "real" if response.json()[0]["id"] == REAL_DOC else "decoy"
                with lock:
                    outcomes[kind] += 1
                time.sleep(random.uniform(0, 0.4))

        def rotate(session):
            count = 0
            time.sleep(random.uniform(0, rotate_every))
            while time.time() < stop:
                session.refresh_token()
                count += 1
                time.sleep(rotate_every)
            return count

        with ThreadPoolExecutor(clients * (threads + 1)) as pool:
            rotations = [pool.submit(rotate, s) for s in sessions]
            users = [pool.submit(use, s) for s in sessions for _ in range(threads)]
            for future in users:
                future.result()
            rotated = sum(f.result() for f in rotations)
        total = sum(outcomes.values())
        summary.append((service, total, rotated, outcomes["real"], outcomes["decoy"], total - outcomes["real"] - outcomes["decoy"]))
        print(summary[-1], flush=True)
        if service == "grace0":  # 등록 뒤 도착까지 걸린 시간을 남기면 다른 유예 시간의 오탐도 계산할 수 있다
            for line in compose("logs", "api-grace0", "--no-log-prefix").splitlines():
                event = json.loads(line) if line.startswith("{") else {}
                if event.get("reason") == "honeytoken" and event["time"] >= started:
                    late.append(event)
            keys = sorted({f"honeytoken:{e['jti']}" for e in late})
            values = compose("exec", "-T", "redis", "redis-cli", "-n", str(db), "mget", *keys).split() if keys else []
            registered = dict(zip(keys, map(float, values)))
            lags = [(round(e["time"] - registered[f"honeytoken:{e['jti']}"], 3),) for e in late]
    write(output, ["condition", "requests", "rotations", "real", "decoy", "other"], summary)
    if lags:
        write("1_late_arrivals.csv", ["seconds_after_registration"], lags)


# --- 실험 2: 탐지 범위 ---

def coverage(ttl=30, rotation=24, per_rate_clients=20, samples=200):
    set_token_lifespan(ttl)
    try:
        rows, lock = [], threading.Lock()
        delays = [0, 0.25, 0.5, 0.75, 1.0, 1.5]  # 재발급 주기에 대한 비율
        finished = threading.Event()
        groups = {}
        for failure in (0, 0.01, 0.1):
            groups[failure] = [new_session(8007, leeway=ttl - rotation) for _ in range(per_rate_clients)]
            for session in groups[failure]:
                register = session._register
                session._register = lambda *a, f=failure, r=register: None if random.random() < f else r(*a)

        def keep_alive(session):
            while not finished.is_set():
                session.ensure_active_token()
                time.sleep(0.1)

        def attack(failure, ratio):
            time.sleep(random.uniform(rotation, 2 * rotation))  # 재발급 주기 안의 무작위 시점에 훔친다
            token = random.choice(groups[failure]).token["access_token"]
            time.sleep(ratio * rotation)
            response = requests.get("http://localhost:8007/api/documents", headers={"Authorization": f"Bearer {token}"}, timeout=20)
            outcome = str(response.status_code)
            if response.status_code == 200:
                outcome = "real" if response.json()[0]["id"] == REAL_DOC else "decoy"
            with lock:
                rows.append((failure, ratio, outcome))

        jobs = [(f, d) for f in groups for d in delays for _ in range(samples)]
        with ThreadPoolExecutor(3 * per_rate_clients) as clients, ThreadPoolExecutor(len(jobs)) as attackers:
            for session in (s for group in groups.values() for s in group):
                clients.submit(keep_alive, session)
            for future in [attackers.submit(attack, *job) for job in jobs]:
                future.result()
            finished.set()
        counts = Counter(rows)
        write("2_coverage.csv", ["registration_failure", "delay_ratio", "outcome", "count"], [(*k, n) for k, n in sorted(counts.items())])
    finally:
        set_token_lifespan(300)


# --- 실험 3, 4: 응답 시간 ---

def timed(connection, token):
    start = time.perf_counter()
    connection.request("GET", "/api/documents", headers={"Authorization": f"Bearer {token}"})
    response = connection.getresponse()
    response.read()
    if response.status != 200:
        raise RuntimeError(response.status)
    return (time.perf_counter() - start) * 1000


def hammer(port, token, seconds, threads):
    def loop(_):
        connection, count, stop = http.client.HTTPConnection("localhost", port), 0, time.perf_counter() + seconds
        while time.perf_counter() < stop:
            timed(connection, token)
            count += 1
        return count
    with ThreadPoolExecutor(threads) as pool:
        return sum(pool.map(loop, range(threads)))


def performance(rounds=5, requests_per_round=600, seconds=5, suffix=""):
    token = new_session(8004).token["access_token"]
    latencies, throughput = [], []
    with ProcessPoolExecutor(4) as pool:
        for round_ in range(rounds):
            for name in random.sample(list(VARIANTS), len(VARIANTS)):
                connection = http.client.HTTPConnection("localhost", VARIANTS[name])
                for _ in range(50):
                    timed(connection, token)
                latencies += [(name, round_, round(timed(connection, token), 3)) for _ in range(requests_per_round)]
                done = sum(f.result() for f in [pool.submit(hammer, VARIANTS[name], token, seconds, 4) for _ in range(4)])
                throughput.append((name, round_, round(done / seconds, 1)))
    write(f"3_latency{suffix}.csv", ["variant", "round", "ms"], latencies)
    write(f"3_throughput{suffix}.csv", ["variant", "round", "requests_per_second"], throughput)


def redis_scale():
    output = compose("exec", "-T", "api-full", "/app/.venv/bin/python", "/experiments/redis_scale.py")
    (RESULTS / "3_redis_scale.csv").write_text(output)
    print(output, flush=True)


def indistinguishability(pairs=3000, output="4_timing.csv"):
    session = new_session(8004)
    old = session.token["access_token"]
    session.refresh_token()
    tokens = {"real": session.token["access_token"], "decoy": old}
    time.sleep(6)  # api-full의 유예 시간 5초
    connection, rows = http.client.HTTPConnection("localhost", 8004), []
    for _ in range(100):
        timed(connection, tokens["real"]), timed(connection, tokens["decoy"])
    for _ in range(pairs):
        for name in random.sample(["real", "decoy"], 2):
            rows.append((name, round(timed(connection, tokens[name]), 3)))
    write(output, ["server", "ms"], rows)


def after_fixes():
    """첫 측정에서 찾은 문제를 고친 뒤 다시 잰다."""
    false_positives(conditions=(("grace10", 8008, 4),), output="1_false_positives_after.csv")
    performance(suffix="_after")
    indistinguishability(output="4_timing_after.csv")


EXPERIMENTS = {f.__name__: f for f in (false_positives, coverage, performance, redis_scale, indistinguishability, after_fixes)}

if __name__ == "__main__":
    random.seed(20261228)
    RESULTS.mkdir(exist_ok=True)
    for name in sys.argv[1:] or EXPERIMENTS:
        print(f"== {name}", flush=True)
        EXPERIMENTS[name]()
