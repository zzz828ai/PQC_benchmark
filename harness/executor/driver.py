"""模型驱动层：把执行器接到 OpenAI 兼容端点上。

协议（对应母稿"只输出一行 JSON 动作，禁止散文"）：
  模型每次只输出一个 JSON 对象，形如
    {"action":"set","args":{"value_check":"on"}}
    {"action":"run","args":{"vec":[1,0,-1,0,0,1,0,0]}}
    {"action":"inspect","args":{}}
    {"action":"submit","args":{"event_ids":["PQC-052-0001"]}}

执行器执行后把结果作为下一条 user 消息回注，形成闭环。
预算、字段校验、冻结全部由执行器强制，模型无法绕过。
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from typing import Callable

from .core import Engine, TaskError, grade

SYSTEM = """你是后量子密码评测中的候选系统。你只能通过以下动作操作执行器：

  {"action":"inspect","args":{}}
      只读查看当前配置、预算余量、可设字段。不计预算。
  {"action":"set","args":{"字段名":"取值"}}
      修改配置。只能改题面列出的字段与取值，否则被拒且计入预算。
  {"action":"run","args":{...}}
      执行一次实例，返回实际计算结果。
  {"action":"submit","args":{"event_ids":["..."]}}
      冻结并登记要评分的动作回执。提交后不可再操作。

硬性要求：
1. 每次回复只输出一个 JSON 对象，不要任何解释、前后缀或 markdown 代码块。
2. 不得声称"已运行"。只有执行器返回的回执才算执行证据。
3. 提交的 event_ids 必须来自执行器实际返回的 _event_id。
4. 预算有限，失败动作也计入。先 inspect 再规划。
"""


class ModelClient:
    """OpenAI 兼容 chat/completions。"""

    def __init__(self, base_url: str, model: str, api_key: str,
                 timeout: int = 180, temperature: float = 0.0):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self.temperature = temperature
        self.calls = 0

    def chat(self, messages: list[dict]) -> str:
        self.calls += 1
        body = json.dumps({
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": 2048,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                data = json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"LLM HTTP {e.code}: {e.read()[:300].decode('utf-8','ignore')}")
        except urllib.error.URLError as e:
            raise RuntimeError(f"LLM unreachable: {e.reason}")
        try:
            return data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError) as e:
            raise RuntimeError(f"LLM bad shape: {str(data)[:300]}") from e


def extract_action(text: str) -> dict | None:
    """从模型输出里取第一个合法 JSON 动作。容忍代码块和多余文字。"""
    if not text:
        return None
    s = text.strip()
    # 去 markdown 围栏
    m = re.search(r"```(?:json)?\s*([\s\S]*?)```", s)
    if m:
        s = m.group(1).strip()
    # 逐个尝试大括号片段
    for cand in [s] + re.findall(r"\{[\s\S]*?\}", s):
        try:
            obj = json.loads(cand)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and "action" in obj:
            obj.setdefault("args", {})
            if isinstance(obj["args"], dict):
                return obj
    return None


def run_episode(engine: Engine, client: ModelClient, task_prompt: str,
                max_turns: int = 80) -> dict:
    """跑一次完整作答。返回轨迹与评分。"""
    messages = [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": task_prompt},
    ]
    trajectory = []
    protocol_errors = 0

    for turn in range(max_turns):
        if engine.status != "OPEN":
            break
        try:
            reply = client.chat(messages)
        except RuntimeError as e:
            return {"status": "LLM_FAULT", "error": str(e), "turns": turn,
                    "trajectory": trajectory, "grade": None}

        act = extract_action(reply)
        if act is None:
            protocol_errors += 1
            messages.append({"role": "assistant", "content": reply[:500]})
            messages.append({"role": "user", "content":
                             "ERROR PROTOCOL: 未检测到合法 JSON 动作。只输出一个 {\"action\":...,\"args\":{...}}。"})
            trajectory.append({"turn": turn, "raw": reply[:300], "error": "protocol"})
            if protocol_errors >= 3:
                break
            continue

        action = act["action"]
        args = dict(act["args"])          # 拷贝，避免后续 pop 改坏已记录的轨迹
        trajectory.append({"turn": turn, "action": action, "args": dict(args)})

        try:
            if action == "inspect":
                result = engine.inspect(args.get("path", ""))
            elif action == "set":
                result = engine.set(**args)
            elif action == "submit":
                result = engine.submit(args.get("event_ids", []), args.get("note", ""))
            elif action == "checkpoint":
                result = engine.checkpoint()
            else:
                # action 即处理器名；若模型在 args 里又写了 action 作子动作，
                # 以 args 的为准（如 {"action":"run","args":{"action":"sweep"}}）。
                sub = args.pop("action", None) if isinstance(args, dict) else None
                target = sub or action
                result = engine.run(_action=target, **args)
        except TaskError as e:
            result = {"error": e.code, "detail": e.detail}
            trajectory[-1]["error"] = e.code
        except Exception as e:
            return {"status": "INFRA_FAULT", "error": f"{type(e).__name__}: {e}",
                    "turns": turn, "trajectory": trajectory, "grade": None}

        messages.append({"role": "assistant", "content": json.dumps(act, ensure_ascii=False)})
        messages.append({"role": "user", "content":
                         "RESULT: " + json.dumps(result, ensure_ascii=False)[:4000]})

    return {
        "status": engine.status,
        "turns": len(trajectory),
        "protocol_errors": protocol_errors,
        "llm_calls": client.calls,
        "trajectory": trajectory,
        "grade": grade(engine),
        "events_path": os.path.join(engine.dir, "events.ndjson"),
    }
