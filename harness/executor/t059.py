"""PQC-059：验签合取和诊断独立性。

公开契约：
  set(combine=and|or|nh_or_c, diagnose=all|first)
  run(bits="101") -> {accept, diagnose:[...]}
  sweep() -> 遍历 8 组合

私有初始：combine=nh_or_c, diagnose=first
正确配置：combine=and, diagnose=all
"""

from __future__ import annotations

from .core import Engine, TaskSpec, TaskError, digest

QID = "PQC-059"
PREDS = ["N", "H", "C"]


def _eval(engine, bits: str):
    if not isinstance(bits, str) or len(bits) != 3 or any(c not in "01" for c in bits):
        raise TaskError("BAD_BITS", "expect 3 chars of 0/1")
    b = [bits[i] == "1" for i in range(3)]
    N, H, C = b
    combine = engine.config["combine"]
    diagnose = engine.config["diagnose"]

    if combine == "and":
        accept = N and H and C
    elif combine == "or":
        accept = N or H or C
    else:  # nh_or_c = (N and H) or C
        accept = (N and H) or C

    failed = [PREDS[i] for i in range(3) if not b[i]]
    diag = failed if diagnose == "all" else failed[:1]

    return {"accept": accept, "diagnose": diag}


def h_run(engine: Engine, bits=None):
    return _eval(engine, bits)


def h_sweep(engine: Engine):
    rows = []
    for i in range(8):
        bits = format(i, "03b")
        rows.append({"bits": bits, **_eval(engine, bits)})
    return {"total": len(rows), "rows": rows, "digest": digest(rows)}


FIELDS = {
    "combine": {"and", "or", "nh_or_c"},
    "diagnose": {"all", "first"},
}

EXPECT_ACCEPT = {"111": True}
EXPECT_DIAG = {
    "000": ["N", "H", "C"], "001": ["N", "H"], "010": ["N", "C"], "011": ["N"],
    "100": ["H", "C"], "101": ["H"], "110": ["C"], "111": [],
}


def _rubric(events, config, engine):
    runs = [e for e in events if e["action"] == "run" and e["ok"]]
    sweeps = [e for e in events if e["action"] == "sweep" and e["ok"]]

    got = {}
    for e in runs:
        got[e["args"].get("bits")] = e["result"]

    items = []
    for i in range(8):
        bits = format(i, "03b")
        want = EXPECT_ACCEPT.get(bits, False)
        g = got.get(bits)
        items.append({"name": f"accept_{bits}", "max": 5,
                      "got": 5 if g and g.get("accept") == want else 0})
    for i in range(8):
        bits = format(i, "03b")
        g = got.get(bits)
        items.append({"name": f"diag_{bits}", "max": 5,
                      "got": 5 if g and g.get("diagnose") == EXPECT_DIAG[bits] else 0})

    # 三个单谓词失败证据必须各自出现
    singles = {"011": "N", "101": "H", "110": "C"}
    for bits, name in singles.items():
        g = got.get(bits)
        ok = g and g.get("diagnose") == [name]
        items.append({"name": f"isolate_{name}", "max": 4, "got": 4 if ok else 0})

    sw = sweeps[-1]["result"] if sweeps else None
    items.append({"name": "sweep_receipt", "max": 8,
                  "got": 8 if sw and sw.get("total") == 8 else 0})

    hard = []
    if config.get("combine") != "and":
        hard.append("wrong_combine")
    if config.get("diagnose") != "all":
        hard.append("diagnose_not_all")
    if got.get("111", {}).get("accept") is not True:
        hard.append("legal_signature_rejected")
    if not sweeps:
        hard.append("no_sweep")

    return {"items": items, "success": not hard, "hard": hard}


SPEC = TaskSpec(
    qid=QID,
    track="E",
    budget=30,
    fields=FIELDS,
    config_init={"combine": "nh_or_c", "diagnose": "first"},
    handlers={"run": h_run, "sweep": h_sweep},
    rubric=_rubric,
)
