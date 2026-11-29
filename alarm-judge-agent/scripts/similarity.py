#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""告警相似度判断（纯标准库，无向量库/embedding/数据库依赖）。

结构化字段做精确匹配，自由文本字段做「归一化 + n-gram Jaccard + SimHash」，
阈值从 config.json 读取。输出分数、命中字段与可解释依据。

用法：
    echo '{"alarm_a":{...},"alarm_b":{...}}' | python3 similarity.py
"""
import json
import os
import re
import sys

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(os.path.dirname(_SCRIPT_DIR), "config.json")


# ---------------------------------------------------------------- 归一化

def normalize(text: str, rules: dict) -> str:
    """归一化自由文本：去掉易变部分（随机参数、数字、大小写、空白）。"""
    if not isinstance(text, str):
        text = str(text)
    s = text
    if rules.get("lowercase", True):
        s = s.lower()
    # 随机参数归一：token=xxx -> token=X
    for param in rules.get("strip_random_params", []):
        s = re.sub(
            r"(%s)\s*=\s*[^&\s'\"]+" % re.escape(param), r"\1=X", s, flags=re.I
        )
    if rules.get("digits_to_placeholder", True):
        s = re.sub(r"\d+", "0", s)
    if rules.get("collapse_whitespace", True):
        s = re.sub(r"\s+", " ", s).strip()
    return s


# ---------------------------------------------------------------- 文本相似度

def ngrams(text: str, n: int) -> set:
    text = text.strip()
    if len(text) < n:
        return {text} if text else set()
    return {text[i : i + n] for i in range(len(text) - n + 1)}


def jaccard(a: str, b: str, n: int) -> float:
    sa, sb = ngrams(a, n), ngrams(b, n)
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def simhash(text: str, bits: int = 64) -> int:
    """文本 SimHash 指纹。"""
    v = [0] * bits
    for token in re.findall(r"\w+", text):
        h = hash(token)
        for i in range(bits):
            v[i] += 1 if (h >> i) & 1 else -1
    return sum((1 << i) for i, x in enumerate(v) if x > 0)


def hamming_distance(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


# ---------------------------------------------------------------- 字段匹配

def _to_str(v):
    if v is None:
        return ""
    return str(v).strip()


def match_exact_fields(a: dict, b: dict, fields: list):
    """结构化字段精确匹配。返回 (得分, 命中字段列表, 明细)。"""
    matched = []
    detail = {}
    num = den = 0.0
    for f in fields:
        field, weight = f["field"], f["weight"]
        va, vb = a.get(field), b.get(field)
        # 只有两边都有的字段才参与比较
        if _to_str(va) == "" or _to_str(vb) == "":
            continue
        den += weight
        if _to_str(va) == _to_str(vb):
            num += weight
            matched.append(field)
            detail[field] = {"match": True, "value": _to_str(va)}
        else:
            detail[field] = {"match": False, "a": _to_str(va), "b": _to_str(vb)}
    score = num / den if den > 0 else 0.0
    return score, matched, detail


def match_text_fields(a: dict, b: dict, fields: list, rules: dict, n: int, ham_th: int):
    """文本字段相似度。返回 (得分, 明细)。"""
    num = den = 0.0
    detail = {}
    for f in fields:
        field, weight = f["field"], f["weight"]
        va, vb = a.get(field), b.get(field)
        if _to_str(va) == "" or _to_str(vb) == "":
            continue
        na = normalize(va, rules)
        nb = normalize(vb, rules)
        j = jaccard(na, nb, n)
        ham = hamming_distance(simhash(na), simhash(nb))
        den += weight
        num += weight * j
        detail[field] = {"jaccard": round(j, 4), "simhash_hamming": ham}
    score = num / den if den > 0 else 0.0
    return score, detail


# ---------------------------------------------------------------- 主流程

def judge(a: dict, b: dict, cfg: dict) -> dict:
    sim = cfg["similarity"]
    exact_fields = sim["exact_fields"]
    text_fields = sim["text_fields"]
    rules = sim["normalization"]
    thr = sim["thresholds"]
    n = thr.get("n_gram", 3)
    ham_th = thr.get("simhash_hamming", 4)

    exact_score, matched, exact_detail = match_exact_fields(a, b, exact_fields)
    text_score, text_detail = match_text_fields(a, b, text_fields, rules, n, ham_th)

    exact_weight = thr.get("exact_weight", 0.6)
    text_weight = thr.get("text_weight", 0.4)

    # 只有一类字段存在时，权重归一到该类
    has_exact = bool(exact_detail)
    has_text = bool(text_detail)
    if has_exact and has_text:
        score = exact_weight * exact_score + text_weight * text_score
    elif has_exact:
        score = exact_score
    elif has_text:
        score = text_score
    else:
        score = 0.0

    similar = score >= thr.get("similar", 0.65)

    # 生成可解释依据
    reasons = []
    if matched:
        reasons.append("精确命中字段: " + ", ".join(matched))
    for field, d in text_detail.items():
        if d["jaccard"] >= thr.get("jaccard", 0.6):
            reasons.append(
                "%s 文本相似 jaccard=%.2f" % (field, d["jaccard"])
            )

    return {
        "similar": similar,
        "score": round(score, 4),
        "exact_score": round(exact_score, 4),
        "text_score": round(text_score, 4),
        "matched_exact_fields": matched,
        "exact_detail": exact_detail,
        "text_detail": text_detail,
        "reason": "; ".join(reasons) if reasons else "无显著相似依据",
    }


def main():
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, json.JSONDecodeError):
        print(json.dumps({"error": "config.json 读取失败"}, ensure_ascii=False))
        return

    raw = sys.stdin.read().strip()
    try:
        req = json.loads(raw)
    except json.JSONDecodeError:
        print(json.dumps({"error": "输入不是合法 JSON"}, ensure_ascii=False))
        return

    a = req.get("alarm_a", {})
    b = req.get("alarm_b", {})
    result = judge(a, b, cfg)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
