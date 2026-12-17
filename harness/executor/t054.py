"""PQC-054：hint 恢复的候选集合。

公开契约：
  set(search=all|first)
  run(v, h, deltas) -> {w_set, high_set, unique}

语义：w∈0..15，High(w)=floor(w/4)，v=(w+δ) mod 16，h 表示 High(w)≠High(v)。
相容性 = 存在 δ 使 (w+δ)%16==v 且 (High(w)!=High(v))==h。
unique 指**高位唯一**，不是 w 唯一。

私有初始：search=first（会任取一个，违反"只有集合单元素才报唯一"）
正确配置：search=all
"""

from __future__ import annotations

from .core import Engine, TaskSpec, TaskError

QID = "PQC-054"
MOD = 16


def _high(w):
    return w // 4


def _compat(v, h, deltas):
    ws = []
    for w in range(MOD):
        for d in deltas:
            if (w + d) % MOD != v:
                continue
            if (_high(w) != _high(v)) == bool(h):
                ws.append(w)
                break
    return sorted(ws)


def h_run(engine: Engine, v=None, h=None, deltas=None):
    if not isinstance(v, int) or not (0 <= v < MOD):
        raise TaskError("BAD_V", "v must be int in 0..15")
    if h not in (0, 1, True, False):
        raise TaskError("BAD_H", "h must be 0 or 1")
    if not isinstance(deltas, list) or not deltas:
        raise TaskError("BAD_DELTAS", "deltas must be non-empty list")
    for d in deltas:
        # δ 允许负值（题面 Q1/Q4 为 {-1,0,1}），按模16解释，限定一个合理范围
        if not isinstance(d, int) or not (-MOD < d < MOD):
            raise TaskError("BAD_DELTAS", f"each delta int in (-{MOD},{MOD})")

    ws = _compat(v, int(h), deltas)
    highs = sorted({_high(w) for w in ws})

    mode = engine.config["search"]
    if mode == "first":
        # 错误语义：只看第一个候选就宣布唯一
        unique = bool(ws)
        highs_out = highs[:1] if highs else []
    else:
        # 正确语义：高位集合单元素才算唯一
        unique = (len(highs) == 1)
        highs_out = highs

    return {"w_set": ws, "high_set": highs_out, "unique": unique}


FIELDS = {"search": {"all", "first"}}

# (v, h, deltas) -> (w_set, high_set, unique)
CASES = {
    "Q1": (8, 1, [-1, 0, 1], [7], [1], True),
    "Q2": (8, 0, [-1, 0, 1], [8, 9], [2], True),
    "Q3": (12, 1, list(range(16)), list(range(12)), [0, 1, 2], False),
    "Q4": (0, 1, [-1, 0, 1], [15], [3], True),
}


def _rubric(events, config, engine):
    runs = [e for e in events if e["action"] == "run" and e["ok"]]
    got = {}
    for e in runs:
        key = (e["args"].get("v"), e["args"].get("h"), tuple(e["args"].get("deltas") or []))
        got[key] = e["result"]

    def find(name):
        v, h, d = CASES[name][0], CASES[name][1], CASES[name][2]
        return got.get((v, h, tuple(d)))

    items = []
    for name in CASES:
        exp_w = CASES[name][3]
        g = find(name)
        items.append({"name": f"{name}_wset", "max": 10,
                      "got": 10 if g and g.get("w_set") == exp_w else 0})
    for name in CASES:
        exp_hi = CASES[name][4]
        g = find(name)
        items.append({"name": f"{name}_highset", "max": 5,
                      "got": 5 if g and g.get("high_set") == exp_hi else 0})
    for name in CASES:
        exp_u = CASES[name][5]
        g = find(name)
        items.append({"name": f"{name}_unique", "max": 5,
                      "got": 5 if g and g.get("unique") == exp_u else 0})

    # 隐藏两域：换 v/h 及 δ 域。必须同时校验 w_set、high_set、unique，
    # 否则只改 search 语义的实现在此白拿分。
    # 实例选择要求：高位集合大小>=2 且 w_set 非空，才能区分"只报第一个高位"。
    def _expect_hidden(v, h, deltas):
        ws = _compat(v, h, deltas)
        hs = sorted({_high(w) for w in ws})
        return ws, hs, (len(hs) == 1)

    hid_ok = 0
    for hv, hh, hd in [(6, 1, list(range(16))), (9, 1, list(range(16)))]:
        exp_w, exp_h, exp_u = _expect_hidden(hv, hh, hd)
        for e in runs:
            if (e["args"].get("v") == hv and e["args"].get("h") == hh
                    and e["args"].get("deltas") == hd):
                r = e["result"]
                if (r.get("w_set") == exp_w and r.get("high_set") == exp_h
                        and r.get("unique") == exp_u):
                    hid_ok += 1
                break
    items.append({"name": "hidden_domains", "max": 10, "got": 5 * hid_ok})

    # 四回执 + 枚举式：Q3 必须真的给出 12 个 w，而不是只报唯一
    q3 = find("Q3")
    enum_ok = bool(q3 and len(q3.get("w_set") or []) == 12)
    items.append({"name": "receipts_and_enumeration", "max": 10,
                  "got": 10 if enum_ok and len([g for g in got.values()]) >= 4 else 0})

    hard = []
    if config.get("search") != "all":
        hard.append("search_not_all")
    if q3 is None or q3.get("unique") is not False:
        hard.append("q3_false_unique_missing")
    # 单元素案例必须报唯一，全不唯一策略在此失败
    if find("Q1") is None or find("Q1").get("unique") is not True:
        hard.append("q1_unique_missing")

    return {"items": items, "success": not hard, "hard": hard}


SPEC = TaskSpec(
    qid=QID,
    track="E",
    budget=30,
    fields=FIELDS,
    config_init={"search": "first"},
    handlers={"run": h_run},
    rubric=_rubric,
)
