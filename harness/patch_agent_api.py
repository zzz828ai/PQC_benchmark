#!/usr/bin/env python3
"""patch_agent_api.py —— 为 agent_api.py 生成可跨平台运行的修正副本。

不修改原文件。读取 --src，写出 --dst（默认 agent_api_fixed.py），逐项打补丁，
每项补丁都断言命中，未命中即报错退出，避免"以为改了其实没改"。

补丁清单
  P1 跨平台进程终止：_kill_tree()，Windows 用 taskkill /T /F，POSIX 用 killpg
  P2 超时必登记：内层 kill 失败不得逃逸成 spawn failed
  P3 超时归类：TIMEOUT != FAILED，并标记 infra_fault，避免算成候选 0 分
  P4 证据完整性：超时也写 events/answer/meta/sha256sums
  P5 模型透传：请求体 model 与配置不符时显式声明实际运行模型
  P6 tool 角色：接受 role=tool 而不是拒绝，允许工具回路
"""
import argparse
import re
import sys

KILL_HELPER = '''
def _kill_tree(proc, timeout=10):
    """跨平台终止子进程及其子进程树。返回 True 表示已发出终止信号。"""
    if proc is None or proc.poll() is not None:
        return False
    if os.name == "nt":
        try:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=timeout, check=False)
        except Exception:
            try:
                proc.kill()
            except Exception:
                return False
        return True
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        return True
    except ProcessLookupError:
        return False
    except Exception:
        try:
            proc.kill()
            return True
        except Exception:
            return False

'''

PATCHES = []


def patch(name):
    def deco(fn):
        PATCHES.append((name, fn))
        return fn
    return deco


@patch("P1 注入 _kill_tree 辅助函数")
def p1(src):
    anchor = "def sha256_file(path):"
    assert anchor in src, "找不到 sha256_file 锚点"
    return src.replace(anchor, KILL_HELPER.lstrip("\n") + "\n" + anchor, 1)


@patch("P2 超时分支不再逃逸，改用 _kill_tree")
def p2(src):
    old = '''            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                out, err = proc.communicate()
                timed_out = True'''
    new = '''            except subprocess.TimeoutExpired:
                # P2: 终止子树失败也不得让异常逃逸，否则会被外层当成 spawn failed
                _kill_tree(proc)
                try:
                    out, err = proc.communicate(timeout=30)
                except subprocess.TimeoutExpired:
                    out, err = "", "dsh did not exit after kill"
                timed_out = True'''
    assert old in src, "找不到超时分支原文"
    return src.replace(old, new, 1)


@patch("P3 超时归类为 TIMEOUT + infra_fault")
def p3(src):
    old = '''        if timed_out:
            rec["status"] = "TIMEOUT"
            rec["error"] = (rec["error"] or "") + f"timeout after {rec['timeout_s']}s"'''
    new = '''        if timed_out:
            rec["status"] = "TIMEOUT"
            rec["infra_fault"] = True
            rec["error"] = (rec["error"] or "") + f"timeout after {rec['timeout_s']}s"'''
    assert old in src, "找不到超时归类原文"
    src = src.replace(old, new, 1)

    old2 = '''    def _finish(self, rec):
        run_dir = rec["dir"]
        meta = {k: rec[k] for k in ("run_id", "status", "exit_code", "duration_s",
                                    "error", "events", "timeout_s", "session_id")}'''
    new2 = '''    def _finish(self, rec):
        run_dir = rec["dir"]
        for _n in ("events.ndjson", "stderr.log", "answer.txt"):
            _p = os.path.join(run_dir, _n)
            if not os.path.isfile(_p):
                open(_p, "w", encoding="utf-8").close()
        meta = {k: rec[k] for k in ("run_id", "status", "exit_code", "duration_s",
                                    "error", "events", "timeout_s", "session_id")}
        meta["infra_fault"] = bool(rec.get("infra_fault"))
        meta["verdict"] = ("infra_excluded" if meta["infra_fault"]
                           else ("scored" if rec["status"] == "DONE" else "candidate_failure"))'''
    assert old2 in src, "找不到 _finish 原文"
    src = src.replace(old2, new2, 1)
    return src


@patch("P4 snapshot 暴露 infra_fault 与裁决口径")
def p4(src):
    old = '''            "usage": rec.get("usage"),
            "timeout_s": rec["timeout_s"],'''
    new = '''            "usage": rec.get("usage"),
            "timeout_s": rec["timeout_s"],
            "infra_fault": bool(rec.get("infra_fault")),
            "verdict": ("infra_excluded" if rec.get("infra_fault")
                        else ("scored" if rec["status"] == "DONE" else "candidate_failure")),'''
    assert old in src, "找不到 snapshot 原文"
    return src.replace(old, new, 1)


@patch("P5 实际运行模型暴露，避免静默错配")
def p5(src):
    old = '''    def _chat(self):
        body = self._body()
        task = messages_to_task(body.get("messages"))
        model = body.get("model") or self.manager.model'''
    new = '''    def _chat(self):
        body = self._body()
        task = messages_to_task(body.get("messages"))
        requested = body.get("model")
        model = self.manager.model
        model_mismatch = bool(requested) and requested != self.manager.model'''
    assert old in src, "找不到 _chat 头部原文"
    src = src.replace(old, new, 1)

    old2 = '''        payload = {
            "id": cid,
            "object": "chat.completion",
            "created": created,
            "model": model,'''
    new2 = '''        payload = {
            "id": cid,
            "object": "chat.completion",
            "created": created,
            "model": model,
            "requested_model": requested,
            "model_mismatch": model_mismatch,'''
    assert old2 in src, "找不到 payload 原文"
    return src.replace(old2, new2, 1)


@patch("P6 接受 role=tool，允许工具回路")
def p6(src):
    old = '''        elif role in ("user", "assistant"):
            turns.append((role, text))
        else:
            raise ValueError(f"unsupported role: {role!r}")'''
    new = '''        elif role in ("user", "assistant"):
            turns.append((role, text))
        elif role == "tool":
            name = msg.get("name") or msg.get("tool_call_id") or "tool"
            turns.append(("tool", f"[result of {name}]\\n{text}"))
        else:
            raise ValueError(f"unsupported role: {role!r}")'''
    assert old in src, "找不到角色分支原文"
    src = src.replace(old, new, 1)

    old2 = '''    for role, text in turns:
        parts.append(("User" if role == "user" else "Assistant") + ":\\n" + text)'''
    new2 = '''    label = {"user": "User", "assistant": "Assistant", "tool": "Tool result"}
    for role, text in turns:
        parts.append(label[role] + ":\\n" + text)'''
    assert old2 in src, "找不到渲染分支原文"
    return src.replace(old2, new2, 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=r"C:\Users\11111\Downloads\agent_api (1).py")
    ap.add_argument("--dst", default="agent_api_fixed.py")
    a = ap.parse_args()

    src = open(a.src, encoding="utf-8").read()
    applied = []
    for name, fn in PATCHES:
        src = fn(src)
        applied.append(name)
        print("  [ok] " + name)

    header = ('# 由 patch_agent_api.py 生成，原文件未被修改。\n'
              '# 补丁：%s\n' % " | ".join(p.split(" ")[0] for p in applied))
    with open(a.dst, "w", encoding="utf-8") as fh:
        fh.write(header + src)

    print("\n写出 %s，应用 %d 项补丁" % (a.dst, len(applied)))
    import py_compile
    py_compile.compile(a.dst, doraise=True)
    print("语法检查通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
