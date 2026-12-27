"""results/의 원본 데이터로 표를 출력하고 그래프를 그린다.

uv run --with matplotlib experiments/analyze.py
"""
import csv
import math
import pathlib
import random
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

RESULTS = pathlib.Path(__file__).parent / "results"
BLUE, ORANGE, INK, MUTED, GRID, SURFACE = "#257de0", "#f47230", "#191919", "#666666", "#e7e7e7", "#ffffff"
BLUES = ["#84b9f3", "#338ced", "#0f4a96"]  # 단계가 있는 값은 한 색의 농도로 구분
plt.rcParams.update({
    "font.family": ["Apple SD Gothic Neo", "NanumGothic", "sans-serif"], "axes.unicode_minus": False, "font.size": 11,
    "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
    "text.color": INK, "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": MUTED, "axes.edgecolor": GRID,
    "axes.spines.top": False, "axes.spines.right": False, "axes.titlelocation": "left", "axes.titlesize": 12,
})


def read(name):
    with open(RESULTS / name) as file:
        return list(csv.DictReader(file))


def quantile(values, q):
    values = sorted(values)
    return values[min(len(values) - 1, int(q * len(values)))]


def wilson(hits, total, z=1.96):
    """비율의 95% 신뢰구간."""
    p, n = hits / total, total
    middle = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0, middle - half), min(1, middle + half)


def auc(a, b):
    """b에서 뽑은 값이 a보다 클 확률. 방향을 모르므로 0.5 이상으로 맞춘다."""
    ranked = sorted([(v, 0) for v in a] + [(v, 1) for v in b])
    total, i = 0.0, 0
    while i < len(ranked):
        j = i
        while j < len(ranked) and ranked[j][0] == ranked[i][0]:
            j += 1
        total += sum(kind for _, kind in ranked[i:j]) * (i + j + 1) / 2
        i = j
    value = (total - len(b) * (len(b) + 1) / 2) / (len(a) * len(b))
    return max(value, 1 - value)


def false_positives():
    print("\n## 1. 오탐")
    rows = {r["condition"]: r for name in ("1_false_positives.csv", "1_false_positives_after.csv") for r in read(name)}
    for name, row in rows.items():
        total, decoy = int(row["requests"]), int(row["decoy"])
        low, high = wilson(decoy, total)
        print(f"{name}: 요청 {total}, 재발급 {row['rotations']}, 오탐 {decoy} ({decoy / total:.3%}, 95% CI {low:.3%}~{high:.3%}), 기타 {row['other']}")
    total = int(rows["grace0"]["requests"])
    lags = [float(r["seconds_after_registration"]) for r in read("1_late_arrivals.csv")]
    print(f"등록 후 도착: {len(lags)}건, 최대 {max(lags):.1f}초")
    points = [g / 10 for g in range(0, 101)]
    rates = [sum(lag >= g for lag in lags) / total * 100 for g in points]
    for g in (0, 1, 2, 5, 8, 10):
        print(f"  유예 {g}초: {sum(lag >= g for lag in lags)}건, {sum(lag >= g for lag in lags) / total:.3%}")
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    ax.plot(points, rates, color=BLUE, linewidth=2)
    for g in (0, 1, 5):
        rate = rates[g * 10]
        ax.plot(g, rate, "o", color=BLUE, markersize=8, markeredgecolor=SURFACE, markeredgewidth=2)
        ax.annotate(f"{g}초: {rate:.2f}%", (g, rate), xytext=(8, 8), textcoords="offset points")
    ax.set(xlabel="유예 시간 (초)", ylabel="요청당 오탐률 (%)", title="유예 시간을 둘수록 정상 사용자의 오탐이 줄어든다", ylim=(0, 1.6))
    return fig, "1_false_positives.png"


def coverage():
    print("\n## 2. 탐지 범위")
    counts = defaultdict(lambda: defaultdict(int))
    for r in read("2_coverage.csv"):
        counts[float(r["registration_failure"]), float(r["delay_ratio"])][r["outcome"]] += int(r["count"])
    failures = sorted({f for f, _ in counts})
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    xs = [x / 100 for x in range(0, 151)]
    ax.plot(xs, [100 * min(1, max(0, x - 0.5 / 24)) for x in xs], color=MUTED, linewidth=1.5, linestyle=(0, (6, 4)), label="이론값 (등록 실패 0%)")
    for color, failure in zip(BLUES, failures):
        points = []
        for (f, delay), outcome in sorted(counts.items()):
            if f != failure:
                continue
            n = sum(outcome.values())
            rate, theory = outcome["decoy"] / n, min(1, max(0, delay - 0.5 / 24))
            low, high = wilson(outcome["decoy"], n)
            print(f"등록 실패 {f:.0%}, 지연 {delay:.2f}주기: 탐지 {rate:.1%} (95% CI {low:.0%}~{high:.0%}), 이론 {theory:.1%}, 차이 {rate - theory:+.1%}p, {dict(outcome)}")
            points.append((delay, rate * 100))
        ax.plot(*zip(*points), color=color, linewidth=2, marker="o", markersize=8, markeredgecolor=SURFACE, markeredgewidth=2, label=f"등록 실패 {failure:.0%}")
    ax.set(xlabel="훔친 뒤 사용하기까지 걸린 시간 (재발급 주기 = 1)", ylabel="허니팟으로 유인된 비율 (%)", title="늦게 쓸수록 잡히고, 바로 쓰면 잡지 못한다", ylim=(0, 105))
    ax.legend(frameon=False, loc="lower right")
    return fig, "2_coverage.png"


def latency_table(names, suffix):
    data, rate = defaultdict(list), defaultdict(list)
    for r in read(f"3_latency{suffix}.csv"):
        data[r["variant"]].append(float(r["ms"]))
    for r in read(f"3_throughput{suffix}.csv"):
        rate[r["variant"]].append(float(r["requests_per_second"]))
    base = quantile(data["signature"], 0.95)
    for key, label in names:
        p50, p95, p99 = (quantile(data[key], q) for q in (0.5, 0.95, 0.99))
        print(f"{label}: p50 {p50:.2f} p95 {p95:.2f} p99 {p99:.2f} ms (p95 {p95 - base:+.2f}), 처리량 중앙값 {quantile(rate[key], 0.5):.0f}/s (범위 {min(rate[key]):.0f}~{max(rate[key]):.0f})")
    print(f"introspection 뒤에 Redis를 더할 때 p95: {quantile(data['full'], .95) - quantile(data['introspection'], .95):+.2f} ms")
    return data


def performance():
    names = [("signature", "서명 검증만"), ("redis", "+ Redis"), ("introspection", "+ introspection"), ("full", "전체")]
    for suffix, label in (("", "첫 측정"), ("_after", "연결 재사용 후")):
        print(f"\n## 3. 성능 ({label})")
        data = latency_table(names, suffix)
    scale = defaultdict(list)
    for r in read("3_redis_scale.csv"):
        scale[int(r["keys"])].append((float(r["p50_us"]), float(r["p95_us"]), float(r["memory_mb"])))
    for keys, values in scale.items():
        print(f"키 {keys:,}개: 조회 p50 {quantile([v[0] for v in values], .5):.0f}µs, p95 {quantile([v[1] for v in values], .5):.0f}µs, 메모리 {values[0][2]:.1f}MB")
    fig, ax = plt.subplots(figsize=(6.4, 3.0))
    values = [quantile(data[k], 0.5) for k, _ in names]
    ax.barh([label for _, label in names], values, height=0.5, color=BLUE)
    for i in range(len(names)):
        ax.annotate(f"{values[i]:.2f}ms", (values[i], i), xytext=(6, 0), textcoords="offset points", va="center")
    ax.invert_yaxis()
    ax.spines["bottom"].set_visible(False)
    ax.set(xticks=[], xlim=(0, max(values) * 1.35), title="응답 시간 중앙값: 비용은 대부분 introspection에서 나온다")
    ax.tick_params(length=0)
    return fig, "3_latency.png"


def indistinguishability():
    fig, axes = plt.subplots(1, 2, figsize=(8.6, 3.6), sharey=True, sharex=True)
    for ax, suffix, label in zip(axes, ("", "_after"), ("첫 측정", "응답 시간을 맞춘 뒤")):
        print(f"\n## 4. 구분 불가능성 ({label})")
        data = defaultdict(list)
        for r in read(f"4_timing{suffix}.csv"):
            data[r["server"]].append(float(r["ms"]))
        for name, values in sorted(data.items()):
            print(f"{name}: p50 {quantile(values, .5):.2f} p95 {quantile(values, .95):.2f} ms")
        rng, scores = random.Random(0), {}
        for k in (1, 5, 10, 30):
            medians = {n: [quantile(rng.sample(v, k), .5) for _ in range(3000)] if k > 1 else v for n, v in data.items()}
            scores[k] = auc(medians["real"], medians["decoy"])
            print(f"요청 {k}개로 구분: AUC {scores[k]:.3f}")
        for color, (name, server) in zip((BLUE, ORANGE), (("real", "실제 API"), ("decoy", "허니팟"))):
            values = sorted(data[name])
            ax.plot(values, [100 * (i + 1) / len(values) for i in range(len(values))], color=color, linewidth=2, label=server)
        ax.set(xlim=(1, 3), ylim=(0, 100), xlabel="응답 시간 (ms)", title=f"{label} (AUC {scores[1]:.2f})")
    axes[0].set_ylabel("누적 비율 (%)")
    axes[0].legend(frameon=False, loc="lower right")
    return fig, "4_timing.png"


if __name__ == "__main__":
    for experiment in (false_positives, coverage, performance, indistinguishability):
        fig, name = experiment()
        for ax in fig.axes:
            if name != "3_latency.png":
                ax.grid(axis="y", color=GRID, linewidth=0.8)
                ax.set_axisbelow(True)
        fig.tight_layout()
        fig.savefig(RESULTS / name, dpi=160)
