"""실험 3: 허니토큰 수에 따른 조회 시간과 메모리. api 컨테이너 안에서 실행해 CSV를 출력한다."""
import time
import uuid

import redis

db = redis.Redis("redis-scale")
db.flushall()
print("keys,round,p50_us,p95_us,memory_mb")
known, total = [], 0
for target in (1_000, 100_000, 1_000_000):
    while total < target:
        pipe = db.pipeline(transaction=False)
        for _ in range(min(10_000, target - total)):
            jti = f"onrtac:{uuid.uuid4()}"
            if len(known) < 5_000:
                known.append(jti)
            pipe.set(f"honeytoken:{jti}", time.time(), ex=7 * 86400)
            total += 1
        pipe.execute()
    memory = db.info("memory")["used_memory"] / 1e6
    for round_ in range(5):
        samples = []
        for i in range(4_000):  # 절반은 있는 키, 절반은 없는 키
            key = known[i % len(known)] if i % 2 else f"onrtac:{uuid.uuid4()}"
            start = time.perf_counter()
            db.get(f"honeytoken:{key}")
            samples.append((time.perf_counter() - start) * 1e6)
        samples.sort()
        print(f"{total},{round_},{samples[2000]:.1f},{samples[3800]:.1f},{memory:.1f}")
