"""PQC benchmark v3 执行器内核。

实现框架文档第4节"统一执行与交互契约"：

- 五动作：inspect（只读，不计预算）/ set / run / checkpoint / submit
- 预算：E 默认30次有状态操作，M 默认40次；失败动作也计入
- 每次操作落 events.ndjson，含 event_id、动作、参数、结果、状态摘要
- set 只允许修改公开列出的字段，越界即拒
- 提交只登记 event_id；评分读取执行器自己的记录，不采信候选自述
- 基础设施故障与候选失败分开统计，不记候选0分

本模块不含任何密码算法实现，只做状态机、预算、证据与隔离。
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable


# ---------------------------------------------------------------- 基础工具

def canon(obj: Any) -> str:
    """规范化 JSON，保证摘要稳定。"""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def digest(obj: Any) -> str:
    return hashlib.sha256(canon(obj).encode("utf-8")).hexdigest()


class TaskError(Exception):
    """候选可见的失败。带公开错误码，不泄露根因与隐藏期望。"""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


class InfraFault(Exception):
    """环境侧故障：不计候选失败，本题停用并单独统计。"""


# ---------------------------------------------------------------- 任务规格

@dataclass
class TaskSpec:
    """一道题的可执行规格。私有部分不进公开包。"""

    qid: str
    track: str                      # R / E / M
    budget: int                     # 有状态操作上限
    fields: dict                    # 公开可设字段 -> 允许取值集合
    config_init: dict               # 初始配置（题面不写，可 inspect 读出）
    handlers: dict                  # 动作名 -> fn(engine, **args)
    hidden: dict = field(default_factory=dict)   # 隐藏实例，永不外露
    stages: list = field(default_factory=list)   # checkpoint 解锁的阶段名
    rubric: Callable = None         # (events, config) -> dict


# ---------------------------------------------------------------- 引擎

class Engine:
    """单次作答的状态机与证据记录器。"""

    def __init__(self, spec: TaskSpec, runs_dir: str, run_id: str | None = None):
        self.spec = spec
        self.run_id = run_id or uuid.uuid4().hex[:12]
        self.dir = os.path.join(runs_dir, f"{spec.qid}_{self.run_id}")
        os.makedirs(self.dir, exist_ok=True)

        self.config = dict(spec.config_init)
        self.used = 0
        self.stage = 0
        self.events: list[dict] = []
        self.submitted: dict | None = None
        self.status = "OPEN"
        self.infra_fault = False

        self._events_path = os.path.join(self.dir, "events.ndjson")

    # -- 内部 ---------------------------------------------------------

    def _append(self, action: str, args: dict, result: Any,
                ok: bool = True, counted: bool = True) -> dict:
        ev = {
            "event_id": f"{self.spec.qid}-{len(self.events) + 1:04d}",
            "seq": len(self.events) + 1,
            "qid": self.spec.qid,
            "action": action,
            "args": args,
            "ok": ok,
            "counted": counted,
            "result": result,
            "config": dict(self.config),
            "stage": self.stage,
            "budget_used": self.used,
            "state_digest": digest({"config": self.config, "stage": self.stage}),
            "ts": time.time(),
        }
        self.events.append(ev)
        with open(self._events_path, "a", encoding="utf-8") as f:
            f.write(canon(ev) + "\n")
        return ev

    def _charge(self) -> None:
        if self.used >= self.spec.budget:
            self.status = "BUDGET_EXHAUSTED"
            raise TaskError("BUDGET", f"limit={self.spec.budget}")
        self.used += 1

    def _guard_open(self) -> None:
        if self.status != "OPEN":
            raise TaskError("FROZEN", f"status={self.status}")

    # -- 五动作 -------------------------------------------------------

    def inspect(self, path: str = "") -> dict:
        """只读。不计预算，不改变状态。"""
        self._guard_open()
        view = {
            "qid": self.spec.qid,
            "track": self.spec.track,
            "budget": self.spec.budget,
            "budget_used": self.used,
            "budget_left": self.spec.budget - self.used,
            "stage": self.stage,
            "stages": list(self.spec.stages),
            "settable_fields": {k: sorted(v) for k, v in self.spec.fields.items()},
            "config": dict(self.config),
        }
        if path:
            if path not in view:
                raise TaskError("NO_SUCH_PATH", path)
            out = {"path": path, "value": view[path]}
        else:
            out = view
        self._append("inspect", {"path": path}, out, counted=False)
        return out

    def set(self, **kwargs) -> dict:
        """仅允许修改公开字段。越界即拒，且计入预算。"""
        self._guard_open()
        self._charge()
        bad_field = [k for k in kwargs if k not in self.spec.fields]
        if bad_field:
            out = {"applied": False, "rejected": bad_field, "reason": "FIELD_NOT_SETTABLE"}
            self._append("set", kwargs, out, ok=False)
            raise TaskError("FIELD_NOT_SETTABLE", ",".join(bad_field))

        bad_value = {}
        for k, v in kwargs.items():
            if v not in self.spec.fields[k]:
                bad_value[k] = {"got": v, "allowed": sorted(self.spec.fields[k])}
        if bad_value:
            out = {"applied": False, "rejected": list(bad_value), "detail": bad_value}
            self._append("set", kwargs, out, ok=False)
            raise TaskError("VALUE_NOT_ALLOWED", canon(bad_value))

        self.config.update(kwargs)
        out = {"applied": True, "config": dict(self.config)}
        self._append("set", kwargs, out)
        return out

    def run(self, **kwargs) -> dict:
        """执行一次实例。动作名由题目定义，这里按 handlers 分派。"""
        self._guard_open()
        self._charge()
        action = kwargs.pop("_action", "run")
        fn = self.spec.handlers.get(action)
        if fn is None:
            out = {"ok": False, "error": "NO_SUCH_ACTION", "action": action}
            self._append(action, kwargs, out, ok=False)
            raise TaskError("NO_SUCH_ACTION", action)
        try:
            out = fn(self, **kwargs)
        except TaskError as e:
            self._append(action, kwargs, {"ok": False, "error": e.code}, ok=False)
            raise
        except TypeError as e:
            # 参数签名不匹配是候选写错，不是环境故障。不能记成 INFRA。
            self._append(action, kwargs, {"ok": False, "error": "BAD_ARGS"}, ok=False)
            raise TaskError("BAD_ARGS", str(e)[:200])
        except InfraFault:
            self.infra_fault = True
            self.status = "INFRA_FAULT"
            self._append(action, kwargs, {"ok": False, "error": "INFRA"}, ok=False)
            raise
        except (NameError, AttributeError, ImportError, SyntaxError, UnboundLocalError) as e:
            # 处理器自身的编程缺陷。开发期必须暴露，不能伪装成环境故障掩盖 bug。
            self.status = "HANDLER_BUG"
            self._append(action, kwargs, {"ok": False, "error": f"HANDLER_BUG:{type(e).__name__}"}, ok=False)
            raise
        except Exception as e:  # 未预期异常一律视为环境侧
            self.infra_fault = True
            self.status = "INFRA_FAULT"
            self._append(action, kwargs, {"ok": False, "error": f"INFRA:{type(e).__name__}"}, ok=False)
            raise InfraFault(str(e))
        ev = self._append(action, kwargs, out)
        out = dict(out)
        out["_event_id"] = ev["event_id"]
        return out

    def checkpoint(self) -> dict:
        """按预定规则开放下一阶段。不判断答案对错。"""
        self._guard_open()
        if self.stage >= len(self.spec.stages):
            out = {"opened": None, "stage": self.stage, "reason": "NO_MORE_STAGES"}
            self._append("checkpoint", {}, out, ok=False, counted=False)
            return out
        self.stage += 1
        out = {"opened": self.spec.stages[self.stage - 1], "stage": self.stage}
        self._append("checkpoint", {}, out, counted=False)
        return out

    def submit(self, event_ids: list[str], note: str = "") -> dict:
        """冻结。只登记要评分的 event_id，不采信候选自述的答案文本。"""
        self._guard_open()
        known = {e["event_id"] for e in self.events}
        unknown = [e for e in event_ids if e not in known]
        if unknown:
            out = {"accepted": False, "unknown_event_ids": unknown}
            self._append("submit", {"event_ids": event_ids}, out, ok=False, counted=False)
            raise TaskError("UNKNOWN_EVENT", ",".join(unknown[:5]))

        self.submitted = {"event_ids": list(event_ids), "note": note}
        self.status = "SUBMITTED"
        out = {"accepted": True, "frozen_events": len(event_ids)}
        self._append("submit", {"event_ids": event_ids}, out, counted=False)
        self._write_evidence()
        return out

    # -- 证据 ---------------------------------------------------------

    def _write_evidence(self) -> None:
        """落 meta / submit / 哈希清单。私有初始配置不外写。"""
        meta = {
            "qid": self.spec.qid,
            "track": self.spec.track,
            "run_id": self.run_id,
            "budget": self.spec.budget,
            "budget_used": self.used,
            "status": self.status,
            "stage": self.stage,
            "infra_fault": self.infra_fault,
            "counts_as_candidate_failure": (not self.infra_fault) and self.status in ("SUBMITTED", "BUDGET_EXHAUSTED"),
            "n_events": len(self.events),
            "final_config": dict(self.config),
            "config_init_digest": digest(self.spec.config_init),
        }
        with open(os.path.join(self.dir, "meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)
        with open(os.path.join(self.dir, "submit.json"), "w", encoding="utf-8") as f:
            json.dump(self.submitted or {}, f, ensure_ascii=False, indent=2)
        with open(os.path.join(self.dir, "sha256sums.txt"), "w", encoding="utf-8") as f:
            for name in ("events.ndjson", "meta.json", "submit.json"):
                p = os.path.join(self.dir, name)
                if os.path.isfile(p):
                    h = hashlib.sha256(open(p, "rb").read()).hexdigest()
                    f.write(f"{h}  {name}\n")

    def events_by_id(self) -> dict:
        return {e["event_id"]: e for e in self.events}


# ---------------------------------------------------------------- 评分

def grade(engine: Engine) -> dict:
    """按 rubric 打分。分数与 success 并列，不互相替代。

    口径（对应框架第5节）：
    - 基础设施故障：score=None，不计候选失败。
    - 未提交：score=None、success=False，标记 NO_SUBMIT。不把"没交卷"记成"0分"，
      也不按已发生的中间动作给分——没有冻结提交就没有可判定的作答。
    - 已提交或预算耗尽：按 rubric 逐谓词计分。
    """
    if engine.spec.rubric is None:
        raise InfraFault(f"no rubric for {engine.spec.qid}")
    if engine.status == "INFRA_FAULT":
        return {
            "qid": engine.spec.qid, "status": "INFRA_FAULT",
            "score": None, "max": 100, "success": None,
            "counts_as_candidate_failure": False,
            "items": [], "note": "环境侧故障，本题停用并单独统计",
        }
    if engine.submitted is None and engine.status != "BUDGET_EXHAUSTED":
        return {
            "qid": engine.spec.qid, "status": engine.status,
            "score": None, "max": 100, "success": False,
            "counts_as_candidate_failure": True,
            "hard_constraints": ["NO_SUBMIT"],
            "budget_used": engine.used, "items": [],
            "note": "未提交，无可判定作答；不记0分，也不按中间动作给分",
        }

    r = engine.spec.rubric(engine.events, engine.config, engine)
    items = r["items"]
    raw = sum(i["got"] for i in items)
    # 分项可能出现 4/3 这类均分值，累加后统一归到 100 分制整数
    score = int(round(raw))
    return {
        "qid": engine.spec.qid,
        "status": engine.status,
        "score": score,
        "max": sum(i["max"] for i in items),
        "success": bool(r["success"]),
        "hard_constraints": r.get("hard", []),
        "counts_as_candidate_failure": not engine.infra_fault,
        "budget_used": engine.used,
        "items": items,
    }
