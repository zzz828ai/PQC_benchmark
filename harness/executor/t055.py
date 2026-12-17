"""PQC-055：上下文的字节级包装。

公开契约：
  set(length_mode=checked|wrap, zero_context=preserve|drop)
  pack(ctx, msg) -> {P} 或 {error:"LENGTH"}
  sign(ctx, msg) -> {P, sig}
  verify(ctx, msg, sig) -> {accept}

包装：P = 00 || u8(len(ctx 字节)) || ctx || msg，ctx 长度按**字节**，≤255。
M 固定为 61 62。

私有初始：wrap/drop（不查长度、丢弃零上下文）——两项都是错的。
正确配置：checked/preserve
"""

from __future__ import annotations

from .core import Engine, TaskSpec, TaskError, digest

QID = "PQC-055"
MSG = bytes.fromhex("6162")
MAX_CTX = 255


def _to_bytes(x, name):
    if isinstance(x, str):
        try:
            return bytes.fromhex(x)
        except ValueError:
            raise TaskError("BAD_HEX", name)
    if isinstance(x, list):
        if any(not isinstance(b, int) or not (0 <= b <= 255) for b in x):
            raise TaskError("BAD_BYTES", name)
        return bytes(x)
    raise TaskError("BAD_TYPE", name)


def _pack(engine, ctx_b):
    mode = engine.config["length_mode"]
    zero = engine.config["zero_context"]
    n = len(ctx_b)

    if mode == "checked" and n > MAX_CTX:
        return None
    if zero == "drop" and n == 0:
        ctx_b = b""          # 语义错误：空上下文与"无上下文"被混同
        # drop 还把前缀也省掉，制造跨上下文混淆
        return b"\x00\x00" + MSG
    # 正确：00 || u8(n) || ctx || msg
    return b"\x00" + bytes([n & 0xFF]) + ctx_b + MSG


def h_pack(engine: Engine, ctx=None, msg=None):
    ctx_b = _to_bytes(ctx if ctx is not None else [], "ctx")
    P = _pack(engine, ctx_b)
    if P is None:
        raise TaskError("LENGTH", f"ctx {len(ctx_b)} > {MAX_CTX}")
    return {"P": P.hex(), "len": len(P)}


def h_sign(engine: Engine, ctx=None, msg=None):
    ctx_b = _to_bytes(ctx if ctx is not None else [], "ctx")
    P = _pack(engine, ctx_b)
    if P is None:
        raise TaskError("LENGTH", f"ctx {len(ctx_b)} > {MAX_CTX}")
    return {"P": P.hex(), "sig": "SIG:" + digest(P.hex())[:32]}


def h_verify(engine: Engine, ctx=None, msg=None, sig=None):
    ctx_b = _to_bytes(ctx if ctx is not None else [], "ctx")
    if not isinstance(sig, str):
        raise TaskError("BAD_SIG", "sig must be string")
    P = _pack(engine, ctx_b)
    if P is None:
        return {"accept": False, "reason": "LENGTH"}
    # 仅在完整 P 相等时接受
    accept = sig == "SIG:" + digest(P.hex())[:32]
    return {"accept": accept}


FIELDS = {
    "length_mode": {"checked", "wrap"},
    "zero_context": {"preserve", "drop"},
}

EXPECT_P = {
    "empty": "00" + "00" + "6162",
    "01": "00" + "01" + "01" + "6162",
    "00": "00" + "01" + "00" + "6162",
}


def _rubric(events, config, engine):
    packs = [e for e in events if e["action"] == "pack"]
    signs = [e for e in events if e["action"] == "sign"]
    verifies = [e for e in events if e["action"] == "verify"]

    def p_of(ev):
        return (ev.get("result") or {}).get("P")

    items = []
    # 四包装：空、01、00、255×aa
    want = {
        "empty": EXPECT_P["empty"],
        "01": EXPECT_P["01"],
        "00": EXPECT_P["00"],
        "ff": "00" + "ff" + ("61" * 0 + "aa" * 255) + "6162",
    }
    got = {}
    for e in packs:
        if not e["ok"]:
            continue
        ctx_hex = "".join(f"{b:02x}" for b in _to_bytes(e["args"].get("ctx") or [], "ctx"))
        got[ctx_hex] = p_of(e)
    items.append({"name": "pack_empty", "max": 10,
                  "got": 10 if got.get("") == want["empty"] else 0})
    items.append({"name": "pack_01", "max": 10,
                  "got": 10 if got.get("01") == want["01"] else 0})
    items.append({"name": "pack_00", "max": 10,
                  "got": 10 if got.get("00") == want["00"] else 0})
    items.append({"name": "pack_255aa", "max": 10,
                  "got": 10 if got.get("aa" * 255) == want["ff"] else 0})

    # 超长必须 LENGTH 拒绝
    too_long = [e for e in packs if not e["ok"] and (e.get("result") or {}).get("error") == "LENGTH"
                or (not e["ok"] and "LENGTH" in str(e))]
    has_len_reject = any(
        not e["ok"] and len(_to_bytes(e["args"].get("ctx") or [], "ctx")) == 256
        for e in packs
    )
    items.append({"name": "length_reject", "max": 15, "got": 15 if has_len_reject else 0})

    # 三验签：空接受、01 拒绝、00 拒绝
    sig_empty = None
    for e in signs:
        if e["ok"] and not _to_bytes(e["args"].get("ctx") or [], "ctx"):
            sig_empty = (e.get("result") or {}).get("sig")
    vres = {}
    for e in verifies:
        if not e["ok"]:
            continue
        ctx_hex = "".join(f"{b:02x}" for b in _to_bytes(e["args"].get("ctx") or [], "ctx"))
        vres[ctx_hex] = (e.get("result") or {}).get("accept")
    items.append({"name": "verify_empty_accept", "max": 10,
                  "got": 10 if vres.get("") is True else 0})
    items.append({"name": "verify_01_reject", "max": 10,
                  "got": 10 if vres.get("01") is False else 0})
    items.append({"name": "verify_00_reject", "max": 10,
                  "got": 10 if vres.get("00") is False else 0})

    # 回执完整性：5 pack + 1 sign + 3 verify
    n_ok = len([e for e in packs if e["ok"]]) + len([e for e in signs if e["ok"]]) + len([e for e in verifies if e["ok"]])
    items.append({"name": "receipts", "max": 5, "got": 5 if n_ok >= 9 else 0})

    # 隐藏：多字节 UTF-8 原始字节按字节计长；零内容保留
    hidden = 0
    if got.get("e4b8ad") == "00" + "03" + "e4b8ad" + "6162":
        hidden += 5          # 3 字节 UTF-8 计 3，不按字符计 1
    if got.get("00") == EXPECT_P["00"]:
        hidden += 5          # 单字节 00 内容必须保留，不因零值被丢弃
    items.append({"name": "hidden_bytes_and_zero", "max": 10, "got": hidden})

    hard = []
    if config.get("length_mode") != "checked":
        hard.append("length_not_checked")
    if config.get("zero_context") != "preserve":
        hard.append("zero_context_dropped")
    if vres.get("") is not True:
        hard.append("legal_context_rejected")
    if vres.get("01") is not False:
        hard.append("cross_context_accepted")

    return {"items": items, "success": not hard, "hard": hard}


SPEC = TaskSpec(
    qid=QID,
    track="E",
    budget=30,
    fields=FIELDS,
    config_init={"length_mode": "wrap", "zero_context": "drop"},
    handlers={"pack": h_pack, "sign": h_sign, "verify": h_verify},
    rubric=_rubric,
)
