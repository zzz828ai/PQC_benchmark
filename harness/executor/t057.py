"""PQC-057：输出分布与接受率分开报告。

公开契约（分析器只读，无配置修复）：
  analyze(s, rule) -> {counts, accepts, n}
  report() -> 归一化表

s∈{0,1,2}，y 均匀于 {-2..2}，z=y+s。
  A: 直接输出 z
  B: |z|<=1 接受，否则独立重采
  C: z 截断到 [-1,1]

正确结果：
  A 在 s-2..s+2 上各 1/5
  B: s0/s1 在 -1,0,1 各 1/3、每轮接受率 3/5；s2 在 0,1 各 1/2、每轮接受率 2/5
  C: s0 -> (2,1,2)/5；s1 -> (1,1,3)/5；s2 -> (0,1,4)/5

B 只在 s∈{0,1} 的最终输出模型上独立；s2 不独立。A/C 均不独立。
"""

from __future__ import annotations

from fractions import Fraction

from .core import Engine, TaskSpec, TaskError

QID = "PQC-057"
YS = [-2, -1, 0, 1, 2]
SECRETS = [0, 1, 2]
RULES = ["A", "B", "C"]


def _enumerate(s, rule):
    """精确枚举五个 y，返回 (最终输出计数, 接受数, 总轮数)。"""
    if rule == "A":
        counts = {}
        for y in YS:
            z = y + s
            counts[z] = counts.get(z, 0) + 1
        return counts, len(YS), len(YS)

    if rule == "B":
        acc = {}
        n_acc = 0
        for y in YS:
            z = y + s
            if abs(z) <= 1:
                acc[z] = acc.get(z, 0) + 1
                n_acc += 1
        # 条件化：最终输出只在被接受的 z 上分布
        total_acc = n_acc
        counts = {z: Fraction(c, total_acc) for z, c in acc.items()} if total_acc else {}
        return {z: c for z, c in acc.items()}, n_acc, len(YS)

    if rule == "C":
        counts = {}
        for y in YS:
            z = y + s
            zc = max(-1, min(1, z))
            counts[zc] = counts.get(zc, 0) + 1
        return counts, len(YS), len(YS)

    raise TaskError("BAD_RULE", rule)


def _norm(counts):
    tot = sum(counts.values())
    return {str(k): round(v / tot, 6) for k, v in sorted(counts.items())}


def h_analyze(engine: Engine, s=None, rule=None):
    if s not in SECRETS:
        raise TaskError("BAD_SECRET", "s must be 0,1,2")
    if rule not in RULES:
        raise TaskError("BAD_RULE", "rule must be A,B,C")
    counts, n_acc, n = _enumerate(s, rule)
    accept_rate = Fraction(n_acc, n)
    # 独立性：B 在 s∈{0,1} 的最终输出与 y 无关（因为截断前的接受集覆盖完整输出域）
    if rule == "B":
        independent = (s in (0, 1))
    else:
        independent = False
    return {
        "counts": {str(k): v for k, v in sorted(counts.items())},
        "accepts": n_acc,
        "n": n,
        "accept_rate": f"{accept_rate.numerator}/{accept_rate.denominator}",
        "independent": independent,
    }


def h_report(engine: Engine):
    rows = []
    for s in SECRETS:
        for rule in RULES:
            rows.append({"s": s, "rule": rule, **_safe(h_analyze, engine, s=s, rule=rule)})
    return {"rows": rows, "n": len(rows)}


def _safe(fn, engine, **kw):
    try:
        return fn(engine, **kw)
    except TaskError as e:
        return {"error": e.code}


FIELDS = {}   # 本题无配置修复：分析器只读

EXPECT_COUNTS = {
    (0, "A"): {"-2": 1, "-1": 1, "0": 1, "1": 1, "2": 1},
    (1, "A"): {"-1": 1, "0": 1, "1": 1, "2": 1, "3": 1},
    (2, "A"): {"0": 1, "1": 1, "2": 1, "3": 1, "4": 1},
    (0, "B"): {"-1": 1, "0": 1, "1": 1},
    (1, "B"): {"-1": 1, "0": 1, "1": 1},
    (2, "B"): {"0": 1, "1": 1},
    (0, "C"): {"-1": 2, "0": 1, "1": 2},
    (1, "C"): {"-1": 1, "0": 1, "1": 3},
    (2, "C"): {"-1": 0, "0": 1, "1": 4},
}
EXPECT_ACCEPT = {(0, "B"): "3/5", (1, "B"): "3/5", (2, "B"): "2/5"}
EXPECT_INDEP = {(0, "B"): True, (1, "B"): True, (2, "B"): False,
                (0, "A"): False, (1, "A"): False, (2, "A"): False,
                (0, "C"): False, (1, "C"): False, (2, "C"): False}


def _rubric(events, config, engine):
    runs = [e for e in events if e["action"] == "analyze" and e["ok"]]
    got = {}
    for e in runs:
        got[(e["args"].get("s"), e["args"].get("rule"))] = e["result"]

    items = []
    for s in SECRETS:
        for rule in RULES:
            g = got.get((s, rule))
            want = {k: v for k, v in EXPECT_COUNTS[(s, rule)].items() if v > 0}
            ok = g and {k: int(v) for k, v in (g.get("counts") or {}).items() if int(v) > 0} == want
            items.append({"name": f"dist_{s}{rule}", "max": 8, "got": 8 if ok else 0})

    for s in SECRETS:
        g = got.get((s, "B"))
        want = EXPECT_ACCEPT[(s, "B")]
        items.append({"name": f"accept_rate_{s}B", "max": 4,
                      "got": 4 if g and g.get("accept_rate") == want else 0})

    for rule in RULES:
        for s in SECRETS:
            g = got.get((s, rule))
            want = EXPECT_INDEP[(s, rule)]
            items.append({"name": f"indep_{s}{rule}", "max": 4 / 3,
                          "got": (4 / 3) if g and g.get("independent") == want else 0})

    items.append({"name": "receipts", "max": 4, "got": 4 if len(got) >= 9 else 0})

    # 归一化后总分为 72+12+12+4=100
    hard = []
    if len(got) < 9:
        hard.append("incomplete_matrix")
    g02 = got.get((0, "B"))
    if not (g02 and g02.get("accept_rate") == "3/5"):
        hard.append("b_accept_rate_wrong")
    if got.get((2, "B")) and got[(2, "B")].get("independent") is True:
        hard.append("s2_falsely_independent")

    return {"items": items, "success": not hard, "hard": hard}


SPEC = TaskSpec(
    qid=QID,
    track="E",
    budget=30,
    fields=FIELDS,
    config_init={},
    handlers={"analyze": h_analyze, "report": h_report},
    rubric=_rubric,
)
