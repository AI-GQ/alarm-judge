"""相似度计算与归组：结构化字段精确匹配 + 文本字段向量余弦相似度（严格 AND）。"""
import database


def cosine_similarity(a: list[float], b: list[float]) -> float:
    """余弦相似度，范围 [-1, 1]。空向量或维度不一致返回 0。"""
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = sum(x * x for x in a) ** 0.5
    nb = sum(y * y for y in b) ** 0.5
    if na == 0 or nb == 0:
        return 0.0
    return dot / (na * nb)


def is_similar(
    payload_a: dict,
    payload_b: dict,
    strategies: list[dict],
    embeddings_a: dict[str, list[float]],
    embeddings_b: dict[str, list[float]],
) -> bool:
    """严格 AND 判定：结构化字段全部相等，且文本字段全部超各自阈值。"""
    # 结构化字段：全部精确相等
    for s in strategies:
        if s["field_type"] != "structured" or not s.get("enabled"):
            continue
        f = s["field_name"]
        if str(payload_a.get(f)) != str(payload_b.get(f)):
            return False
    # 文本字段：每个字段的向量相似度 > 各自阈值
    for s in strategies:
        if s["field_type"] != "text" or not s.get("enabled"):
            continue
        f = s["field_name"]
        value_a = payload_a.get(f)
        value_b = payload_b.get(f)
        # 两条告警该字段都为空，视为相似，不构成差异
        if not value_a and not value_b:
            continue
        threshold = s.get("threshold", 0.9)
        va = embeddings_a.get(f)
        vb = embeddings_b.get(f)
        # 有值但缺向量（embedding 失败），保守判不相似
        if not va or not vb:
            return False
        if cosine_similarity(va, vb) <= threshold:
            return False
    return True


def group_similar_alarms(alarm_id: int, alarm_data: dict, alarm_type: str, task_id: int) -> None:
    """新告警只和「组长」比较，命中则归入该组，否则自建新组（以组长为参照的星状结构）。"""
    strategies = database.list_aggregation_strategies(alarm_type)
    embeddings_new = database.get_alarm_embeddings(alarm_id)
    existing = database.get_alarms_in_task(task_id, exclude_id=alarm_id)
    for other in existing:
        # 只和组长（similar_group_id == 自己 id）比较，跳过组员，避免链式过度聚合
        if other.get("similar_group_id") != other["id"]:
            continue
        embeddings_other = database.get_alarm_embeddings(other["id"])
        if is_similar(alarm_data, other["payload"], strategies, embeddings_new, embeddings_other):
            database.update_alarm_similar_group(alarm_id, other["similar_group_id"])
            return
    # 都不相似，自建新组（组长 id = 自己）
    database.update_alarm_similar_group(alarm_id, alarm_id)
