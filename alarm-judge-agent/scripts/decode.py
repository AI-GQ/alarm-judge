#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""告警 payload 绕过编码的识别与解码（纯标准库，无外部依赖）。

从原始告警 payload 中识别攻击者常用的绕过编码，并按序解码，
输出编码方法序列（encode_method_sequence）与解码结果。

用法：
    echo '{"action":"decode","text":"..."}' | python3 decode.py
    echo '{"action":"detect","text":"..."}' | python3 decode.py

action:
    decode - 识别并逐层解码，返回完整链路
    detect - 仅识别最外层编码类型，不解码
"""
import json
import os
import sys
import base64
import re
import urllib.parse

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(os.path.dirname(_SCRIPT_DIR), "config.json")

# 解码后的可见性校验：解码结果必须包含可见字符（排除纯乱码）
_VISIBLE_RE = re.compile(r"[一-鿿A-Za-z0-9<>{}\[\]=:;,'\"\s._/-]")

# 解码输入长度上限，防超大 payload 触发多项式正则
MAX_TEXT_BYTES = 64 * 1024


def _looks_decoded(s: str) -> bool:
    """解码结果是否'像话'：含可见字符，且不全是乱码。"""
    if not s:
        return False
    return bool(_VISIBLE_RE.search(s))


def _multi_encoding_decode(raw: bytes) -> str:
    """按中文环境优先的顺序尝试把 bytes 解码成 str。"""
    for enc in ("utf-8", "gbk", "gb18030", "big5", "latin1"):
        try:
            text = raw.decode(enc)
            if _looks_decoded(text):
                return text
        except (UnicodeDecodeError, ValueError):
            continue
    return raw.decode("utf-8", errors="replace")


# ---------------------------------------------------------------- 各编码识别/解码

def decode_url(s: str):
    """URL 编码（%XX）。返回 (成功, 解码结果)。"""
    if "%" not in s or not re.search(r"%[0-9a-fA-F]{2}", s):
        return False, s
    try:
        raw = urllib.parse.unquote_to_bytes(s)
        text = _multi_encoding_decode(raw)
        return text != s, text
    except Exception:
        return False, s


def decode_unicode(s: str):
    """Unicode 编码（\\uXXXX 或 %uXXXX）。"""
    if "\\u" not in s and "%u" not in s:
        return False, s
    t = s.replace("%u", "\\u")
    try:
        decoded = t.encode("utf-8", errors="surrogatepass").decode("unicode_escape")
        if decoded != s and _looks_decoded(decoded):
            return True, decoded
    except Exception:
        pass
    return False, s


def decode_utf8_overlong(s: str):
    """UTF-8 Overlong（%c0%ae 这类非法多字节）。"""
    if not re.search(r"%c[01]%[0-9a-fA-F]{2}", s, re.I):
        return False, s
    try:
        raw = urllib.parse.unquote_to_bytes(s)
        text = _multi_encoding_decode(raw)
        return text != s, text
    except Exception:
        return False, s


def decode_hex(s: str):
    """十六进制编码。"""
    t = s.strip()
    if t.lower().startswith("0x"):
        t = t[2:]
    if not t or not re.fullmatch(r"[0-9a-fA-F]+", t):
        return False, s
    if len(t) % 2 != 0:
        t = t[:-1]
    if len(t) < 4:
        return False, s
    try:
        text = _multi_encoding_decode(bytes.fromhex(t))
        return _looks_decoded(text), text
    except ValueError:
        return False, s


def decode_hexdump(s: str):
    """hexdump 文本（xxd / hexdump -C 风格，含偏移地址行）还原原始字节并解码。"""
    out = bytearray()
    matched = False
    for line in s.splitlines():
        line = line.strip()
        if not line:
            continue
        # 行首必须是偏移地址（4-16 位 hex 后跟冒号/竖线/空格）
        m = re.match(r"^[0-9a-fA-F]{4,16}\s*[:|]\s*", line) or re.match(r"^[0-9a-fA-F]{4,16}\s+", line)
        if not m:
            continue
        line = line[m.end():]
        # 只提取开头的连续十六进制字节对（每字节后跟空格，最多 16 字节），忽略右侧 ASCII 列
        hex_part = re.match(r"(?:[0-9a-fA-F]{2}\s+){1,16}", line)
        if hex_part:
            for hb in re.findall(r"[0-9a-fA-F]{2}", hex_part.group(0)):
                out.append(int(hb, 16))
                matched = True
    if not matched:
        return False, s
    # 还原原始字节的 hex 表示，交给后续 decode_hex 决定能否解码成文本
    return True, bytes(out).hex()


def decode_base32(s: str):
    """Base32 编码。"""
    t = s.strip().rstrip("=")
    if len(t) < 8 or not re.fullmatch(r"[A-Z2-7]+", t):
        return False, s
    try:
        text = _multi_encoding_decode(base64.b32decode(t))
        return _looks_decoded(text), text
    except Exception:
        return False, s


def decode_base64(s: str):
    """Base64 编码（兼容 url-safe、缺 padding）。"""
    t = s.strip().replace("-", "+").replace("_", "/")
    if len(t) < 8 or not re.fullmatch(r"[A-Za-z0-9+/=]+", t):
        return False, s
    pad = 4 - len(t) % 4
    if pad != 4:
        t += "=" * pad
    try:
        text = _multi_encoding_decode(base64.b64decode(t))
        return _looks_decoded(text), text
    except Exception:
        return False, s


def decode_java_ascii(s: str):
    """Java 的 new byte[]{...} ASCII 拼接。"""
    if "new byte[]{" not in s and "byte[]{" not in s:
        return False, s
    pattern = re.compile(r"String\(new byte\s*\[\s*\]\s*\{([^}]{0,4096})\}\)")
    changed = False

    def _sub(m):
        nonlocal changed
        codes = re.split(r",\s*", m.group(1))
        try:
            text = "".join(chr(int(c)) for c in codes)
            changed = True
            return 'String("%s")' % text
        except ValueError:
            return m.group(0)

    out = pattern.sub(_sub, s)
    return changed, out


def decode_php_point_concat(s: str):
    """PHP 点号拼接 \"a\".\"b\".\"c\"。"""
    pattern = re.compile(r'\(?(?:"[^"\s]+"\.)+"[^"\s]+"\)?')
    changed = False

    def _sub(m):
        nonlocal changed
        changed = True
        return m.group(0).lstrip("(").rstrip(")").replace('"', "").replace(".", "")

    out = pattern.sub(_sub, s)
    return changed, out


def decode_php_oct(s: str):
    """PHP 八进制/十六进制转义（\\xNN 或 \\NNN）。"""
    if "\\x" not in s:
        return False, s
    def _hex(m):
        try:
            return chr(int(m.group(1), 16))
        except ValueError:
            return m.group(0)
    out = re.sub(r"\\x([0-9a-fA-F]{2})", _hex, s)
    return out != s, out


# 识别优先级：从特征最具体到最通用，避免误判
_DECODERS = [
    ("java_ascii", decode_java_ascii),
    ("php_point_concat", decode_php_point_concat),
    ("php_oct", decode_php_oct),
    ("utf8_overlong", decode_utf8_overlong),
    ("unicode", decode_unicode),
    ("url", decode_url),
    ("hexdump", decode_hexdump),
    ("hex", decode_hex),
    ("base32", decode_base32),
    ("base64", decode_base64),
]


def detect_one(text: str):
    """识别最外层编码，返回 (encoding_name, decoded) 或 (None, 原样)。"""
    for name, fn in _DECODERS:
        ok, out = fn(text)
        if ok and out != text:
            return name, out
    return None, text


def decode_chain(text: str, max_rounds: int = 50):
    """循环识别并解码，返回完整链路。"""
    sequence = []
    steps = []
    cur = text
    for _ in range(max_rounds):
        name, out = detect_one(cur)
        if name is None:
            break
        sequence.append(name)
        steps.append({"encoding": name, "before": cur[:200], "after": out[:200]})
        cur = out
    return sequence, steps, cur


def main():
    cfg = {}
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, json.JSONDecodeError):
        pass

    max_rounds = cfg.get("decode", {}).get("max_rounds", 50)

    raw = sys.stdin.read().strip()
    if not raw:
        raw = "{}"
    try:
        req = json.loads(raw)
    except json.JSONDecodeError:
        req = {"action": "decode", "text": raw}

    action = req.get("action", "decode")
    text = req.get("text", "")
    if not isinstance(text, str):
        text = json.dumps(text, ensure_ascii=False)
    if len(text) > MAX_TEXT_BYTES:
        print(json.dumps({"action": action, "error": "text 超过 64KB 限制"}, ensure_ascii=False))
        return
    max_rounds = req.get("max_rounds", max_rounds)
    if not isinstance(max_rounds, int) or isinstance(max_rounds, bool):
        max_rounds = 50
    max_rounds = max(1, min(10, max_rounds))

    if action == "detect":
        name, _ = detect_one(text)
        result = {"action": "detect", "encoding": name, "input": text}
    else:
        sequence, steps, decoded = decode_chain(text, max_rounds)
        result = {
            "action": "decode",
            "encode_method_sequence": sequence,
            "decoded": decoded,
            "steps": steps,
            "input": text,
        }

    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
