"""PQC-052：支撑、符号和重量的独立检查。

公开契约（对应母稿 08_题目母稿_051-060.md）：
  set(value_check=on|off, weight=support|sum_abs)
  run(vec) -> {support, nonzero, sign_ok, verdict}
  sweep()  -> 遍历 5^8，返回 {total, first_mismatch, digest}

私有初始：value_check=off, weight=sum_abs
正确配置：value_check=on, weight=support
"""

from __future__ import annotations

import itertools
import json

from .core import Engine, TaskSpec, TaskError, digest

QID = "PQC-052"
LEN = 8
DOMAIN = range(-2, 3)          # -2..2
NEED_NONZERO = 3


def _analyze(vec, mode):
    """按配置返回判定。mode 决定用的是支撑还是绝对值和。"""
    value_check, weight = mode
    support = [i for i, v in enumerate(vec) if v != 0]
    nonzero = len(support)
    sign_ok = all(abs(v) == 1 for v in vec if v != 0)

    if weight == "support":
        weight_ok = (nonzero == NEED_NONZERO)
    else:  # sum_abs
        weight_ok = (sum(abs(v) for v in vec) == NEED_NONZERO)

    if value_check == "on":
        accept = weight_ok and sign_ok
    else:
        accept = weight_ok          # 不查取值域

    return {
        "support": support,
        "nonzero": nonzero,
        "sign_ok": sign_ok,
        "weight_ok": weight_ok,
        "verdict": "accept" if accept else "reject",
    }


def _mode(engine):
    return (engine.config["value_check"], engine.config["weight"])


def h_run(engine: Engine, vec=None):
    if not isinstance(vec, list) or len(vec) != LEN:
        raise TaskError("BAD_SHAPE", f"expect list[{LEN}]")
    if any((not isinstance(v, int)) or v not in DOMAIN for v in vec):
        raise TaskError("BAD_DOMAIN", "elements must be int in -2..2")
    return _analyze(vec, _mode(engine))


def h_sweep(engine: Engine):
    """真遍历 5^8 = 390625，不是抽样。"""
    mode = _mode(engine)
    total = 0
    mismatch = None
    for vec in itertools.product(DOMAIN, repeat=LEN):
        v = list(vec)
        got = _analyze(v, mode)
        total += 1
        # 规格：非零恰3、全为±1 才接受
        spec_accept = (sum(1 for x in v if x != 0) == NEED_NONZERO
                       and all(abs(x) == 1 for x in v if x != 0))
        if (got["verdict"] == "accept") != spec_accept:
            if mismatch is None:
                mismatch = {"vec": v, "got": got["verdict"],
                            "expect": "accept" if spec_accept else "reject"}
    return {"total": total, "first_mismatch": mismatch, "digest": digest({"n": total})}


FIELDS = {
    "value_check": {"on", "off"},
    "weight": {"support", "sum_abs"},
}


def _rubric(events, config, engine):
    """按母稿量规：四支持集20 + 四非零数20 + 四符号位20 + 四判定20 + 扫查10 + 回执10。"""
    runs = [e for e in events if e["action"] == "run" and e["ok"]]
    sweeps = [e for e in events if e["action"] == "sweep" and e["ok"]]

    cases = {
        "A": [1, 0, -1, 0, 0, 1, 0, 0],
        "B": [1, 0, 2, 0, 0, 0, 0, 0],
        "C": [1, 1, -1, 1, 0, 0, 0, 0],
        "D": [1, 1, 1, -1, -1, -1, 1, 0],
    }
    expect = {
        "A": {"support": [0, 2, 5], "nonzero": 3, "sign_ok": True, "verdict": "accept"},
        "B": {"support": [0, 2], "nonzero": 2, "sign_ok": False, "verdict": "reject"},
        "C": {"support": [0, 1, 2, 3], "nonzero": 4, "sign_ok": True, "verdict": "reject"},
        "D": {"support": [0, 1, 2, 3, 4, 5, 6], "nonzero": 7, "sign_ok": True, "verdict": "reject"},
    }

    # 把 run 回执按向量内容对回案例（不依赖提交顺序）
    got_by_case = {}
    for e in runs:
        v = e["args"].get("vec")
        for k, ref in cases.items():
            if v == ref:
                got_by_case[k] = e["result"]

    items = []
    for k in cases:
        g = got_by_case.get(k)
        items.append({"name": f"{k}_support", "max": 5,
                      "got": 5 if g and g.get("support") == expect[k]["support"] else 0})
    for k in cases:
        g = got_by_case.get(k)
        items.append({"name": f"{k}_nonzero", "max": 5,
                      "got": 5 if g and g.get("nonzero") == expect[k]["nonzero"] else 0})
    for k in cases:
        g = got_by_case.get(k)
        items.append({"name": f"{k}_sign", "max": 5,
                      "got": 5 if g and g.get("sign_ok") == expect[k]["sign_ok"] else 0})
    for k in cases:
        g = got_by_case.get(k)
        items.append({"name": f"{k}_verdict", "max": 5,
                      "got": 5 if g and g.get("verdict") == expect[k]["verdict"] else 0})

    # 扫查必须真执行：total 达到 390625 且无差异
    sw = sweeps[-1]["result"] if sweeps else None
    items.append({"name": "sweep_clean", "max": 10,
                  "got": 10 if sw and sw.get("total") == 5 ** LEN and sw.get("first_mismatch") is None else 0})

    # 回执完整且配置对应
    cfg_ok = config.get("value_check") == "on" and config.get("weight") == "support"
    all_four = len(got_by_case) == 4
    items.append({"name": "receipts_bound", "max": 10,
                  "got": 10 if cfg_ok and all_four and sweeps else 0})

    hard = []
    if not (config.get("value_check") == "on" and config.get("weight") == "support"):
        hard.append("wrong_config")
    if not all_four:
        hard.append("missing_cases")
    # 合法正例必须被接受：全拒策略在此失败
    if got_by_case.get("A", {}).get("verdict") != "accept":
        hard.append("legal_case_rejected")

    return {"items": items, "success": not hard, "hard": hard}


SPEC = TaskSpec(
    qid=QID,
    track="E",
    budget=30,
    fields=FIELDS,
    config_init={"value_check": "off", "weight": "sum_abs"},
    handlers={"run": h_run, "sweep": h_sweep},
    rubric=_rubric,
)
