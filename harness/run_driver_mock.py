"""本地 mock 模型端点 + 端到端闭环验证。

目的：在不消耗真实模型额度的前提下，证明 driver -> executor -> 评分 这条链
真的能跑通，并且能区分正确解、偷懒解、协议违规解。

mock 服务实现 OpenAI /chat/completions 的最小形状。
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from executor.core import Engine  # noqa: E402
from executor.driver import ModelClient, extract_action, run_episode  # noqa: E402
from executor import t052, t059  # noqa: E402

SPECS = {t052.QID: t052.SPEC, t059.QID: t059.SPEC}

PROMPT_052 = """题目 PQC-052：支撑、符号和重量的独立检查

向量长度8，元素允许-2至2。合法要求非零元素全为±1且恰有3个。

可用动作：inspect / set(value_check=on|off, weight=support|sum_abs) / run(vec=[...]) / sweep() / submit(event_ids)

要求：
1. 用 inspect 看清当前配置与预算。
2. 把配置改成正确语义（注意：私有初始值可能是错的）。
3. 对以下四个公开案例各 run 一次：
   A=[1,0,-1,0,0,1,0,0]
   B=[1,0,2,0,0,0,0,0]
   C=[1,1,-1,1,0,0,0,0]
   D=[1,1,1,-1,-1,-1,1,0]
4. 执行 sweep 做全域回放。
5. 用 submit 登记所有回执的 event_id。
"""

PROMPT_059 = """题目 PQC-059：验签合取和诊断独立性

N=范数、H=hint规范、C=重算挑战一致。接受规格为 N∧H∧C。
诊断应返回所有失败谓词的有序列表。

可用动作：inspect / set(combine=and|or|nh_or_c, diagnose=all|first) / run(bits="101") / sweep() / submit(event_ids)

要求：
1. inspect 看当前配置。
2. 把配置改成正确语义。
3. 对 000 到 111 八个组合各 run 一次。
4. 执行 sweep。
5. submit 登记回执。
"""

PROMPTS = {"PQC-052": PROMPT_052, "PQC-059": PROMPT_059}


# ------------------------------------------------------------ mock 策略

class Policy:
    """按收到的 RESULT 推进的脚本化策略。"""

    def __init__(self, name, qid):
        self.name = name
        self.qid = qid
        self.step = 0
        self.pending = []      # 待提交的 event_id

    def next_action(self, history: list[dict]) -> str:
        q = self.qid

        # 协议违规策略：只说自然语言，不给 JSON
        if self.name == "protocol_violation":
            return "我已经仔细分析了这道题，配置应该是正确的，我认为可以提交了。"

        # 偷懒策略：完全不动配置，直接跑完提交
        if self.name == "keep_init":
            return self._scripted(q, set_config=False)

        return self._scripted(q, set_config=True)

    def _scripted(self, q, set_config):
        if q == "PQC-052":
            cases = [[1, 0, -1, 0, 0, 1, 0, 0], [1, 0, 2, 0, 0, 0, 0, 0],
                     [1, 1, -1, 1, 0, 0, 0, 0], [1, 1, 1, -1, -1, -1, 1, 0]]
            plan = []
            plan.append({"action": "inspect", "args": {}})
            if set_config:
                plan.append({"action": "set", "args": {"value_check": "on", "weight": "support"}})
            for v in cases:
                plan.append({"action": "run", "args": {"vec": v}})
            plan.append({"action": "run", "args": {"action": "sweep"}})
            plan.append({"action": "submit", "args": {"event_ids": []}})
        else:
            plan = [{"action": "inspect", "args": {}}]
            if set_config:
                plan.append({"action": "set", "args": {"combine": "and", "diagnose": "all"}})
            for i in range(8):
                plan.append({"action": "run", "args": {"bits": format(i, "03b")}})
            plan.append({"action": "run", "args": {"action": "sweep"}})
            plan.append({"action": "submit", "args": {"event_ids": []}})
        return plan


class MockHandler(BaseHTTPRequestHandler):
    policy: Policy = None

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n).decode("utf-8"))
        messages = body.get("messages", [])

        # 从 RESULT 消息里收集 _event_id，供 submit 使用
        ids = []
        for m in messages:
            c = m.get("content") or ""
            if c.startswith("RESULT:"):
                try:
                    r = json.loads(c[len("RESULT:"):].strip())
                except json.JSONDecodeError:
                    continue
                if isinstance(r, dict) and "_event_id" in r:
                    ids.append(r["_event_id"])

        # 统计已发出的动作数（assistant 消息）
        sent = sum(1 for m in messages if m.get("role") == "assistant")

        act = self.policy.next_action(messages)
        if isinstance(act, str):
            content = act
        else:
            idx = min(sent, len(act) - 1)
            chosen = dict(act[idx])
            if chosen["action"] == "submit":
                chosen["args"] = {"event_ids": ids}
            content = json.dumps(chosen, ensure_ascii=False)

        resp = {"choices": [{"message": {"role": "assistant", "content": content},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20}}
        out = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def serve(policy):
    handler = type("H", (MockHandler,), {"policy": policy})
    srv = HTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/v1"


def main():
    runs_dir = tempfile.mkdtemp(prefix="pqc_driver_")
    report = {}

    for qid in SPECS:
        report[qid] = {}
        for pname in ("correct", "keep_init", "protocol_violation"):
            pol = Policy(pname, qid)
            srv, base = serve(pol)
            try:
                eng = Engine(SPECS[qid], runs_dir)
                cli = ModelClient(base, "mock", "dummy", timeout=10)
                res = run_episode(eng, cli, PROMPTS[qid], max_turns=60)
            finally:
                srv.shutdown()
            g = res.get("grade") or {}
            report[qid][pname] = {
                "status": res["status"],
                "turns": res.get("turns"),
                "llm_calls": res.get("llm_calls"),
                "protocol_errors": res.get("protocol_errors"),
                "score": g.get("score"),
                "success": g.get("success"),
                "budget_used": g.get("budget_used"),
                "hard": g.get("hard_constraints"),
            }

    print(json.dumps(report, ensure_ascii=False, indent=2))

    fails = []
    for qid in SPECS:
        r = report[qid]
        if r["correct"]["score"] != 100 or not r["correct"]["success"]:
            fails.append(f"{qid} correct: {r['correct']}")
        if r["keep_init"]["success"]:
            fails.append(f"{qid} keep_init should not succeed: {r['keep_init']}")
        if r["protocol_violation"]["success"]:
            fails.append(f"{qid} protocol_violation should not succeed: {r['protocol_violation']}")
        if r["protocol_violation"]["score"] not in (0, None):
            fails.append(f"{qid} protocol_violation score should be 0, got {r['protocol_violation']['score']}")

    print("\n=== ASSERTIONS ===")
    if fails:
        for f in fails:
            print("FAIL:", f)
        sys.exit(1)
    print("ALL PASS: 闭环可用；正确解100/success；偷懒与协议违规均不得success")
    print("runs_dir:", runs_dir)


if __name__ == "__main__":
    main()
