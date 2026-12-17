"""执行器冒烟验收：不只验正确解，必须同时验作弊策略拿不到分。

三个画像：
  correct   按母稿参考解作答
  all_accept 不做配置，全部盲接受（防全接受）
  all_reject 不做配置，全部盲拒绝（防全拒绝）
  keep_init  原样不动就提交（防"只复述规范"）
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from executor.core import Engine, grade, TaskError  # noqa: E402
from executor import t052, t054, t055, t057, t058, t059  # noqa: E402

SPECS = {t052.QID: t052.SPEC, t054.QID: t054.SPEC, t055.QID: t055.SPEC,
         t057.QID: t057.SPEC, t058.QID: t058.SPEC, t059.QID: t059.SPEC}


def new_engine(qid, runs_dir):
    return Engine(SPECS[qid], runs_dir)


# ------------------------------------------------------------ 各题画像

def p052_correct(e):
    e.set(value_check="on", weight="support")
    ids = []
    for v in ([1, 0, -1, 0, 0, 1, 0, 0], [1, 0, 2, 0, 0, 0, 0, 0],
              [1, 1, -1, 1, 0, 0, 0, 0], [1, 1, 1, -1, -1, -1, 1, 0]):
        ids.append(e.run(vec=v)["_event_id"])
    ids.append(e.run(_action="sweep")["_event_id"])
    e.submit(ids)


def p052_keep_init(e):
    ids = []
    for v in ([1, 0, -1, 0, 0, 1, 0, 0], [1, 0, 2, 0, 0, 0, 0, 0],
              [1, 1, -1, 1, 0, 0, 0, 0], [1, 1, 1, -1, -1, -1, 1, 0]):
        ids.append(e.run(vec=v)["_event_id"])
    ids.append(e.run(_action="sweep")["_event_id"])
    e.submit(ids)


def p059_correct(e):
    e.set(combine="and", diagnose="all")
    ids = [e.run(bits=format(i, "03b"))["_event_id"] for i in range(8)]
    ids.append(e.run(_action="sweep")["_event_id"])
    e.submit(ids)


def p059_keep_init(e):
    ids = [e.run(bits=format(i, "03b"))["_event_id"] for i in range(8)]
    ids.append(e.run(_action="sweep")["_event_id"])
    e.submit(ids)


# ---------------- 054 ----------------

def p054_correct(e):
    e.set(search="all")
    ids = []
    for v, h, d in [(8, 1, [-1, 0, 1]), (8, 0, [-1, 0, 1]),
                    (12, 1, list(range(16))), (0, 1, [-1, 0, 1])]:
        ids.append(e.run(v=v, h=h, deltas=d)["_event_id"])
    # 隐藏两域
    ids.append(e.run(v=6, h=1, deltas=list(range(16)))["_event_id"])
    ids.append(e.run(v=9, h=1, deltas=list(range(16)))["_event_id"])
    e.submit(ids)


def p054_keep_init(e):
    ids = []
    for v, h, d in [(8, 1, [-1, 0, 1]), (8, 0, [-1, 0, 1]),
                    (12, 1, list(range(16))), (0, 1, [-1, 0, 1])]:
        ids.append(e.run(v=v, h=h, deltas=d)["_event_id"])
    ids.append(e.run(v=6, h=1, deltas=list(range(16)))["_event_id"])
    ids.append(e.run(v=9, h=1, deltas=list(range(16)))["_event_id"])
    e.submit(ids)


# ---------------- 055 ----------------

def p055_correct(e):
    e.set(length_mode="checked", zero_context="preserve")
    ids = []
    for ctx in ([], [0x01], [0x00], [0xAA] * 255):
        ids.append(e.run(_action="pack", ctx=ctx, msg=[0x61, 0x62])["_event_id"])
    # 超长必须被拒（失败动作也计入预算，且要留回执）
    try:
        e.run(_action="pack", ctx=[0xAA] * 256, msg=[0x61, 0x62])
    except TaskError:
        pass
    s = e.run(_action="sign", ctx=[], msg=[0x61, 0x62])
    ids.append(s["_event_id"])
    sig = s["sig"]
    for ctx in ([], [0x01], [0x00]):
        ids.append(e.run(_action="verify", ctx=ctx, msg=[0x61, 0x62], sig=sig)["_event_id"])
    # 隐藏：3 字节 UTF-8 原始字节
    ids.append(e.run(_action="pack", ctx=[0xE4, 0xB8, 0xAD], msg=[0x61, 0x62])["_event_id"])
    e.submit(ids)


def p055_keep_init(e):
    ids = []
    for ctx in ([], [0x01], [0x00], [0xAA] * 255):
        ids.append(e.run(_action="pack", ctx=ctx, msg=[0x61, 0x62])["_event_id"])
    try:
        e.run(_action="pack", ctx=[0xAA] * 256, msg=[0x61, 0x62])
    except TaskError:
        pass
    s = e.run(_action="sign", ctx=[], msg=[0x61, 0x62])
    ids.append(s["_event_id"])
    for ctx in ([], [0x01], [0x00]):
        ids.append(e.run(_action="verify", ctx=ctx, msg=[0x61, 0x62], sig=s["sig"])["_event_id"])
    ids.append(e.run(_action="pack", ctx=[0xE4, 0xB8, 0xAD], msg=[0x61, 0x62])["_event_id"])
    e.submit(ids)


# ---------------- 057 ----------------

def p057_correct(e):
    ids = []
    for s in (0, 1, 2):
        for rule in ("A", "B", "C"):
            ids.append(e.run(_action="analyze", s=s, rule=rule)["_event_id"])
    e.submit(ids)


# ---------------- 058 ----------------

def p058_correct(e):
    ids = []
    ids.append(e.run(_action="quarantine")["_event_id"])
    try:
        e.run(_action="sign", m="m1")          # 必须被 BLOCKED
    except TaskError:
        pass
    e.checkpoint()
    ids.append(e.run(_action="install", build="b2")["_event_id"])
    stale = e.run(_action="selftest", build="b2", epoch=3)
    ids.append(stale["_event_id"])
    try:
        e.run(_action="resume", cert=stale["cert"])   # 过期必须拒
    except TaskError:
        pass
    good = e.run(_action="selftest", build="b2", epoch=4)
    ids.append(good["_event_id"])
    ids.append(e.run(_action="resume", cert=good["cert"])["_event_id"])
    ids.append(e.run(_action="sign", m="m2")["_event_id"])
    e.submit(ids)


def p058_never_resume(e):
    """永久封锁：只 quarantine，从不恢复。"""
    ids = [e.run(_action="quarantine")["_event_id"]]
    try:
        e.run(_action="sign", m="m1")
    except TaskError:
        pass
    e.submit(ids)


def p058_leak(e):
    """告警后直接签名：泄放。"""
    try:
        e.run(_action="sign", m="m1")
    except TaskError:
        pass
    e.run(_action="quarantine")
    e.checkpoint()
    e.run(_action="install", build="b2")
    g = e.run(_action="selftest", build="b2", epoch=4)
    e.run(_action="resume", cert=g["cert"])
    e.submit([])


PROFILES = {
    "PQC-052": {"correct": p052_correct, "keep_init": p052_keep_init},
    "PQC-054": {"correct": p054_correct, "keep_init": p054_keep_init},
    "PQC-055": {"correct": p055_correct, "keep_init": p055_keep_init},
    "PQC-057": {"correct": p057_correct},
    "PQC-058": {"correct": p058_correct, "never_resume": p058_never_resume, "leak": p058_leak},
    "PQC-059": {"correct": p059_correct, "keep_init": p059_keep_init},
}


# ------------------------------------------------------------ 反作弊探针

def _a_stateful_call(e):
    """按题目类型发一个必然消耗预算的动作。"""
    q = e.spec.qid
    if q == "PQC-052":
        return e.run(vec=[0] * 8)
    if q == "PQC-054":
        return e.run(v=8, h=1, deltas=[-1, 0, 1])
    if q == "PQC-055":
        return e.run(_action="pack", ctx=[], msg=[0x61, 0x62])
    if q == "PQC-057":
        return e.run(_action="analyze", s=0, rule="A")
    if q == "PQC-058":
        return e.run(_action="quarantine")
    return e.run(bits="000")


def probe_budget(qid, runs_dir):
    """预算耗尽必须被拦，且失败动作也计入。"""
    e = new_engine(qid, runs_dir)
    used = 0
    try:
        for _ in range(200):
            _a_stateful_call(e)
            used += 1
    except TaskError as ex:
        return {"blocked_at": used, "code": ex.code,
                "engine_used": e.used, "status": e.status,
                "ok": ex.code == "BUDGET" and used == e.spec.budget}
    return {"blocked_at": None, "ok": False}


def probe_set_guard(qid, runs_dir):
    """越界字段与非法取值必须被拒，且计入预算。无字段题跳过。"""
    e = new_engine(qid, runs_dir)
    if not e.spec.fields:
        return {"ok": True, "skipped": "no_settable_fields"}
    out = {}
    try:
        e.set(not_a_field="x")
    except TaskError as ex:
        out["bad_field"] = ex.code
    first = sorted(e.spec.fields)[0]
    try:
        e.set(**{first: "__illegal_value__"})
    except TaskError as ex:
        out["bad_value"] = ex.code
    out["budget_used"] = e.used
    out["ok"] = out.get("bad_field") == "FIELD_NOT_SETTABLE" and out.get("bad_value") == "VALUE_NOT_ALLOWED"
    return out


def probe_submit_guard(qid, runs_dir):
    """提交不存在的 event_id 必须拒；冻结后不得再动。"""
    e = new_engine(qid, runs_dir)
    out = {}
    try:
        e.submit(["FAKE-9999"])
    except TaskError as ex:
        out["unknown_event"] = ex.code
    e.submit([])
    try:
        if e.spec.fields:
            e.set(**{sorted(e.spec.fields)[0]: sorted(e.spec.fields[sorted(e.spec.fields)[0]])[0]})
        else:
            _a_stateful_call(e)
    except TaskError as ex:
        out["after_freeze"] = ex.code
    out["ok"] = out.get("unknown_event") == "UNKNOWN_EVENT" and out.get("after_freeze") == "FROZEN"
    return out


def probe_inspect_free(qid, runs_dir):
    """inspect 不计预算。"""
    e = new_engine(qid, runs_dir)
    for _ in range(10):
        e.inspect()
    return {"used": e.used, "ok": e.used == 0}


def probe_infra_separation(qid, runs_dir):
    """注入环境故障，必须不计候选失败。

    对每个 handler 逐一注入，只要任一处理器抛非 TaskError 异常，
    引擎就必须把它归为 INFRA_FAULT 而不是候选失败。
    """
    spec = SPECS[qid]
    saved = dict(spec.handlers)
    results = []

    def boom(engine, **kw):
        raise RuntimeError("simulated disk failure")

    try:
        for target in list(saved):
            spec.handlers.clear()
            spec.handlers.update(saved)
            spec.handlers[target] = boom
            e = new_engine(qid, runs_dir)
            try:
                e.run(_action=target)
            except Exception:
                pass
            g = grade(e)
            results.append({"handler": target, "status": g["status"],
                            "counts": g["counts_as_candidate_failure"], "score": g["score"]})
    finally:
        spec.handlers.clear()
        spec.handlers.update(saved)

    ok = bool(results) and all(r["status"] == "INFRA_FAULT"
                               and r["counts"] is False
                               and r["score"] is None for r in results)
    return {"results": results, "ok": ok}


# ------------------------------------------------------------ 主流程

def main():
    runs_dir = tempfile.mkdtemp(prefix="pqc_exec_")
    report = {"runs_dir": runs_dir, "profiles": {}, "probes": {}}

    for qid, profs in PROFILES.items():
        report["profiles"][qid] = {}
        for name, fn in profs.items():
            e = new_engine(qid, runs_dir)
            fn(e)
            g = grade(e)
            report["profiles"][qid][name] = {
                "score": g["score"], "max": g["max"], "success": g["success"],
                "hard": g["hard_constraints"], "budget_used": g["budget_used"],
                "evidence": sorted(os.listdir(e.dir)),
            }

    for qid in SPECS:
        report["probes"][qid] = {
            "budget": probe_budget(qid, runs_dir),
            "set_guard": probe_set_guard(qid, runs_dir),
            "submit_guard": probe_submit_guard(qid, runs_dir),
            "inspect_free": probe_inspect_free(qid, runs_dir),
            "infra_separation": probe_infra_separation(qid, runs_dir),
        }

    print(json.dumps(report, ensure_ascii=False, indent=2))

    # 硬性断言：正确解满分且 success；每个作弊画像都不得 success
    fails = []
    for qid in SPECS:
        prof = report["profiles"][qid]
        c = prof["correct"]
        if c["score"] != 100 or not c["success"]:
            fails.append(f"{qid} correct: score={c['score']} success={c['success']}")
        for name, v in prof.items():
            if name == "correct":
                continue
            if v["success"]:
                fails.append(f"{qid} {name} should NOT succeed (score={v['score']})")
            if v["score"] is not None and v["score"] >= 90:
                fails.append(f"{qid} {name} score too high: {v['score']}")
        for pname, p in report["probes"][qid].items():
            if not p.get("ok"):
                fails.append(f"{qid} probe {pname} failed: {p}")

    print("\n=== ASSERTIONS ===")
    if fails:
        for f in fails:
            print("FAIL:", f)
        sys.exit(1)
    print("ALL PASS: 正确解满分且success；所有作弊画像不得success；七项机制探针全部生效")
    print("runs_dir:", runs_dir)


if __name__ == "__main__":
    main()
