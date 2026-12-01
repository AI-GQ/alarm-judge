from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path

DB_PATH = Path(__file__).parent / "app.db"


_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32


def _hash_password(password: str) -> str:
    """scrypt 带随机盐哈希，格式：scrypt$salt_hex$hash_hex。"""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${salt.hex()}${digest.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    """校验 scrypt 格式密码，用常量时间比较。"""
    try:
        _, salt_hex, hash_hex = stored.split("$")
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except (ValueError, TypeError):
        return False
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return hmac.compare_digest(digest, expected)


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def _retry_on_lock(fn, *args, retries: int = 5, delay: float = 1.0, **kwargs):
    """写库遇锁冲突时延时重试，重试耗尽后抛出原异常。"""
    last_exc: sqlite3.OperationalError | None = None
    for attempt in range(retries):
        try:
            return fn(*args, **kwargs)
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower():
                raise
            last_exc = exc
            if attempt < retries - 1:
                time.sleep(delay)
    raise last_exc


def init_db() -> None:
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS import_tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uuid TEXT NOT NULL UNIQUE,
                filenames TEXT NOT NULL,
                file_count INTEGER NOT NULL,
                alarm_count INTEGER NOT NULL,
                status TEXT NOT NULL,
                error TEXT,
                created_at TEXT NOT NULL,
                judge_enabled INTEGER NOT NULL DEFAULT 0,
                judge_total INTEGER NOT NULL DEFAULT 0,
                judge_done INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        # 迁移：旧库补齐研判进度字段
        task_cols = [r["name"] for r in conn.execute("PRAGMA table_info(import_tasks)")]
        if "judge_enabled" not in task_cols:
            conn.execute("ALTER TABLE import_tasks ADD COLUMN judge_enabled INTEGER NOT NULL DEFAULT 0")
        if "judge_total" not in task_cols:
            conn.execute("ALTER TABLE import_tasks ADD COLUMN judge_total INTEGER NOT NULL DEFAULT 0")
        if "judge_done" not in task_cols:
            conn.execute("ALTER TABLE import_tasks ADD COLUMN judge_done INTEGER NOT NULL DEFAULT 0")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alarms (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uuid TEXT NOT NULL UNIQUE,
                task_id INTEGER NOT NULL,
                sip TEXT,
                sport INTEGER,
                dip TEXT,
                dport INTEGER,
                host TEXT,
                vuln_type TEXT,
                vuln_name TEXT,
                req_method TEXT,
                uri TEXT,
                file_name TEXT,
                status_code INTEGER,
                category TEXT,
                last_access_time INTEGER,
                data TEXT NOT NULL,
                normalized TEXT,
                similar_group_id INTEGER,
                FOREIGN KEY (task_id) REFERENCES import_tasks (id)
            )
            """
        )
        # 迁移：旧库补齐相似组字段
        alarm_cols = [r["name"] for r in conn.execute("PRAGMA table_info(alarms)")]
        if "similar_group_id" not in alarm_cols:
            conn.execute("ALTER TABLE alarms ADD COLUMN similar_group_id INTEGER")
        if "normalized" not in alarm_cols:
            conn.execute("ALTER TABLE alarms ADD COLUMN normalized TEXT")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS judgements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alarm_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                alert_conclusion TEXT,
                behavioral_result TEXT,
                detailed_analysis TEXT,
                analysis TEXT,
                advice TEXT,
                error TEXT,
                run_id TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (alarm_id) REFERENCES alarms (id)
            )
            """
        )
        # 迁移：旧库补齐 run_id 字段
        judge_cols = [r["name"] for r in conn.execute("PRAGMA table_info(judgements)")]
        if "run_id" not in judge_cols:
            conn.execute("ALTER TABLE judgements ADD COLUMN run_id TEXT")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS aggregation_strategies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alarm_type TEXT NOT NULL,
                field_name TEXT NOT NULL,
                field_type TEXT NOT NULL,
                threshold REAL DEFAULT 0.6,
                enabled INTEGER NOT NULL DEFAULT 1,
                UNIQUE(alarm_type, field_name)
            )
            """
        )
        agg_count = conn.execute("SELECT COUNT(*) FROM aggregation_strategies").fetchone()[0]
        if agg_count == 0:
            conn.executemany(
                """
                INSERT INTO aggregation_strategies (alarm_type, field_name, field_type, threshold)
                VALUES (?, ?, ?, ?)
                """,
                [
                    ("webattack", "req_body", "text", 0.9),
                    ("webattack", "uri", "text", 0.9),
                    ("webattack", "rsp_body", "text", 0.9),
                    ("webattack", "http_status", "structured", 0),
                    ("webattack", "threat_name", "structured", 0),
                    ("webattack", "rule_id", "structured", 0),
                    ("webattack", "attack_result", "structured", 0),
                    ("ioc", "protocol", "structured", 0),
                    ("ioc", "ioc_value", "structured", 0),
                    ("ioc", "attacker", "structured", 0),
                    ("ioc", "threat_name", "structured", 0),
                    ("ioc", "attack_result", "structured", 0),
                ],
            )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alarm_embeddings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alarm_id INTEGER NOT NULL,
                field_name TEXT NOT NULL,
                embedding TEXT NOT NULL,
                UNIQUE(alarm_id, field_name)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id INTEGER NOT NULL,
                group_id INTEGER NOT NULL,
                is_valid INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL,
                event_title TEXT,
                severity TEXT,
                event_summary TEXT,
                advice TEXT,
                result_json TEXT,
                run_id TEXT,
                error TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (task_id) REFERENCES import_tasks (id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ingest_strategies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                mappings TEXT NOT NULL,
                sample_keys TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        admin_password = os.environ.get("ADMIN_PASSWORD")
        if not admin_password:
            raise RuntimeError("未配置环境变量 ADMIN_PASSWORD，请设置初始管理员密码后再启动")
        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?", ("admin",)
        ).fetchone()
        if existing is None:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                ("admin", _hash_password(admin_password)),
            )
        conn.commit()


def verify_user(username: str, password: str) -> bool:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
    if row is None:
        return False
    return _verify_password(password, row["password_hash"])


def create_import_task(
    task_uuid: str, filenames_json: str, file_count: int, alarm_count: int,
    status: str, error_json: str | None, created_at: str,
    judge_enabled: int = 0, judge_total: int = 0,
) -> int:
    with get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO import_tasks
                (uuid, filenames, file_count, alarm_count, status, error, created_at,
                 judge_enabled, judge_total, judge_done)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (task_uuid, filenames_json, file_count, alarm_count, status, error_json, created_at,
             judge_enabled, judge_total),
        )
        conn.commit()
        return cur.lastrowid


def increment_judge_done(task_id: int) -> None:
    def _do():
        with get_connection() as conn:
            conn.execute(
                "UPDATE import_tasks SET judge_done = judge_done + 1 WHERE id = ?",
                (task_id,),
            )
            conn.commit()
    _retry_on_lock(_do)


def insert_alarm(task_id: int, alarm_uuid: str, fields: dict, data_json: str, normalized_json: str | None = None) -> int:
    with get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO alarms
                (uuid, task_id, sip, sport, dip, dport, host, vuln_type, vuln_name,
                 req_method, uri, file_name, status_code, category, last_access_time, data, normalized)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alarm_uuid,
                task_id,
                fields.get("sip"),
                fields.get("sport"),
                fields.get("dip"),
                fields.get("dport"),
                fields.get("host"),
                fields.get("vuln_type"),
                fields.get("vuln_name"),
                fields.get("req_method"),
                fields.get("uri"),
                fields.get("file_name"),
                fields.get("status_code"),
                fields.get("category"),
                fields.get("last_access_time"),
                data_json,
                normalized_json,
            ),
        )
        conn.commit()
        return cur.lastrowid


def list_tasks() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM import_tasks ORDER BY id DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def get_task(task_id: int) -> dict | None:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM import_tasks WHERE id = ?", (task_id,)
        ).fetchone()
    return dict(row) if row else None


def list_alarms(task_id: int | None = None) -> list[dict]:
    with get_connection() as conn:
        if task_id is None:
            rows = conn.execute("SELECT * FROM alarms ORDER BY id DESC").fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM alarms WHERE task_id = ? ORDER BY id DESC", (task_id,)
            ).fetchall()
    return [dict(r) for r in rows]


def get_alarm(alarm_id: int) -> dict | None:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM alarms WHERE id = ?", (alarm_id,)
        ).fetchone()
    return dict(row) if row else None


def parse_standard_fields(alarm: dict) -> dict:
    """从告警记录解析标准字段：优先 normalized（范化结果），旧数据 fallback 到原始 data。"""
    for key in ("normalized", "data"):
        raw = alarm.get(key)
        if not raw:
            continue
        try:
            d = json.loads(raw)
            if isinstance(d, dict) and d:
                return d
        except (json.JSONDecodeError, TypeError):
            continue
    return {}


def create_judgement(alarm_id: int, status: str, created_at: str) -> int:
    def _do():
        with get_connection() as conn:
            cur = conn.execute(
                "INSERT INTO judgements (alarm_id, status, created_at) VALUES (?, ?, ?)",
                (alarm_id, status, created_at),
            )
            conn.commit()
            return cur.lastrowid
    return _retry_on_lock(_do)


def update_judgement(
    judgement_id: int, status: str, conclusion: dict | None = None, error: str | None = None,
    run_id: str | None = None,
) -> None:
    def _do():
        with get_connection() as conn:
            if conclusion is not None:
                conn.execute(
                    """
                    UPDATE judgements SET
                        status = ?,
                        alert_conclusion = ?,
                        behavioral_result = ?,
                        detailed_analysis = ?,
                        analysis = ?,
                        advice = ?,
                        run_id = ?
                    WHERE id = ?
                    """,
                    (
                        status,
                        conclusion.get("alert_conclusion"),
                        conclusion.get("behavioral_result"),
                        conclusion.get("detailed_analysis"),
                        conclusion.get("analysis"),
                        json.dumps(conclusion.get("advice"), ensure_ascii=False),
                        run_id,
                        judgement_id,
                    ),
                )
            else:
                conn.execute(
                    "UPDATE judgements SET status = ?, error = ?, run_id = ? WHERE id = ?",
                    (status, error, run_id, judgement_id),
                )
            conn.commit()
    _retry_on_lock(_do)


def get_latest_judgement(alarm_id: int) -> dict | None:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM judgements WHERE alarm_id = ? ORDER BY id DESC LIMIT 1",
            (alarm_id,),
        ).fetchone()
    if row is None:
        return None
    j = dict(row)
    if j.get("advice"):
        try:
            j["advice"] = json.loads(j["advice"])
        except json.JSONDecodeError:
            pass
    return j


def get_latest_judgements(alarm_ids: list[int]) -> dict[int, dict]:
    """批量获取每个告警的最新一条研判记录，返回 {alarm_id: judgement}。"""
    result: dict[int, dict] = {}
    if not alarm_ids:
        return result
    with get_connection() as conn:
        placeholders = ",".join("?" for _ in alarm_ids)
        rows = conn.execute(
            f"""
            SELECT j.* FROM judgements j
            JOIN (
                SELECT alarm_id, MAX(id) AS max_id FROM judgements
                WHERE alarm_id IN ({placeholders})
                GROUP BY alarm_id
            ) latest ON j.id = latest.max_id
            """,
            alarm_ids,
        ).fetchall()
    for r in rows:
        j = dict(r)
        if j.get("advice"):
            try:
                j["advice"] = json.loads(j["advice"])
            except json.JSONDecodeError:
                pass
        result[j["alarm_id"]] = j
    return result


def list_judgements(alarm_id: int) -> list[dict]:
    """获取某告警的全部研判记录（按时间倒序）。"""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM judgements WHERE alarm_id = ? ORDER BY id DESC",
            (alarm_id,),
        ).fetchall()
    result = []
    for r in rows:
        j = dict(r)
        if j.get("advice"):
            try:
                j["advice"] = json.loads(j["advice"])
            except json.JSONDecodeError:
                pass
        result.append(j)
    return result


def list_aggregation_strategies(alarm_type: str | None = None) -> list[dict]:
    """列出聚合策略配置（可按告警类型过滤）。"""
    with get_connection() as conn:
        if alarm_type:
            rows = conn.execute(
                "SELECT * FROM aggregation_strategies WHERE alarm_type = ? ORDER BY field_type, id",
                (alarm_type,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM aggregation_strategies ORDER BY alarm_type, field_type, id"
            ).fetchall()
    return [dict(r) for r in rows]


def add_aggregation_strategy(alarm_type: str, field_name: str, field_type: str, threshold: float) -> int:
    def _do():
        with get_connection() as conn:
            cur = conn.execute(
                "INSERT INTO aggregation_strategies (alarm_type, field_name, field_type, threshold) VALUES (?, ?, ?, ?)",
                (alarm_type, field_name, field_type, threshold),
            )
            conn.commit()
            return cur.lastrowid
    return _retry_on_lock(_do)


def update_aggregation_strategy(strategy_id: int, threshold: float | None = None, enabled: int | None = None) -> None:
    def _do():
        with get_connection() as conn:
            if threshold is not None:
                conn.execute(
                    "UPDATE aggregation_strategies SET threshold = ? WHERE id = ?",
                    (threshold, strategy_id),
                )
            if enabled is not None:
                conn.execute(
                    "UPDATE aggregation_strategies SET enabled = ? WHERE id = ?",
                    (enabled, strategy_id),
                )
            conn.commit()
    _retry_on_lock(_do)


def delete_aggregation_strategy(strategy_id: int) -> None:
    def _do():
        with get_connection() as conn:
            conn.execute("DELETE FROM aggregation_strategies WHERE id = ?", (strategy_id,))
            conn.commit()
    _retry_on_lock(_do)


def save_alarm_embedding(alarm_id: int, field_name: str, embedding: list[float]) -> int:
    def _do():
        with get_connection() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO alarm_embeddings (alarm_id, field_name, embedding) VALUES (?, ?, ?)",
                (alarm_id, field_name, json.dumps(embedding)),
            )
            conn.commit()
    _retry_on_lock(_do)


def get_alarm_embeddings(alarm_id: int) -> dict[str, list[float]]:
    """获取某告警的字段向量，返回 {field_name: vector}。"""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT field_name, embedding FROM alarm_embeddings WHERE alarm_id = ?",
            (alarm_id,),
        ).fetchall()
    result = {}
    for r in rows:
        try:
            result[r["field_name"]] = json.loads(r["embedding"])
        except (json.JSONDecodeError, TypeError):
            pass
    return result


def get_alarms_in_task(task_id: int, exclude_id: int | None = None) -> list[dict]:
    """获取同任务的告警（含 id、payload 标准字段、similar_group_id）。"""
    with get_connection() as conn:
        if exclude_id is not None:
            rows = conn.execute(
                "SELECT id, data, normalized, similar_group_id FROM alarms WHERE task_id = ? AND id != ?",
                (task_id, exclude_id),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, data, normalized, similar_group_id FROM alarms WHERE task_id = ?",
                (task_id,),
            ).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        d["payload"] = parse_standard_fields({"normalized": d.pop("normalized"), "data": d.pop("data")})
        result.append(d)
    return result


def update_alarm_similar_group(alarm_id: int, group_id: int) -> None:
    def _do():
        with get_connection() as conn:
            conn.execute("UPDATE alarms SET similar_group_id = ? WHERE id = ?", (group_id, alarm_id))
            conn.commit()
    _retry_on_lock(_do)


def get_similar_group_alarms(group_id: int) -> list[int]:
    """获取相似组内所有告警 id（按 id 升序）。"""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id FROM alarms WHERE similar_group_id = ? ORDER BY id",
            (group_id,),
        ).fetchall()
    return [r["id"] for r in rows]


def get_group_first_conclusion(group_id: int) -> dict | None:
    """获取相似组内最早研判成功的告警结论。"""
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT j.* FROM judgements j
            JOIN alarms a ON j.alarm_id = a.id
            WHERE a.similar_group_id = ? AND j.status = 'success'
            ORDER BY j.id ASC LIMIT 1
            """,
            (group_id,),
        ).fetchone()
    if row is None:
        return None
    j = dict(row)
    if j.get("advice"):
        try:
            j["advice"] = json.loads(j["advice"])
        except json.JSONDecodeError:
            pass
    return j


def get_alarm_similar_group(alarm_id: int) -> int | None:
    """获取告警的相似组 id。"""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT similar_group_id FROM alarms WHERE id = ?", (alarm_id,)
        ).fetchone()
    return row["similar_group_id"] if row else None


def get_similar_groups(task_id: int) -> list[dict]:
    """获取任务下的相似组：每个组长及其组员（相似告警），字段为标准字段。"""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id, similar_group_id, data, normalized FROM alarms WHERE task_id = ? ORDER BY id",
            (task_id,),
        ).fetchall()
    alarms = []
    for r in rows:
        a = dict(r)
        a.update(parse_standard_fields({"normalized": a.pop("normalized"), "data": a.pop("data")}))
        alarms.append(a)
    groups = []
    for a in alarms:
        if a["similar_group_id"] == a["id"]:
            members = [x for x in alarms if x["similar_group_id"] == a["id"] and x["id"] != a["id"]]
            groups.append({"leader": a, "members": members})
    return groups


def get_group_alarm_judgements(group_id: int) -> dict[int, dict]:
    """获取相似组内所有告警（含组长）的最新研判，返回 {alarm_id: judgement}。"""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id FROM alarms WHERE id = ? OR similar_group_id = ? ORDER BY id",
            (group_id, group_id),
        ).fetchall()
    return get_latest_judgements([r["id"] for r in rows])


def create_event(task_id: int, group_id: int, is_valid: int, status: str, created_at: str) -> int:
    def _do():
        with get_connection() as conn:
            cur = conn.execute(
                "INSERT INTO events (task_id, group_id, is_valid, status, created_at) VALUES (?, ?, ?, ?, ?)",
                (task_id, group_id, is_valid, status, created_at),
            )
            conn.commit()
            return cur.lastrowid
    return _retry_on_lock(_do)


def update_event(
    event_id: int,
    status: str | None = None,
    title: str | None = None,
    severity: str | None = None,
    summary: str | None = None,
    advice: list | None = None,
    result_json: str | None = None,
    run_id: str | None = None,
    error: str | None = None,
) -> None:
    def _do():
        with get_connection() as conn:
            fields = []
            values = []
            if status is not None:
                fields.append("status = ?")
                values.append(status)
            if title is not None:
                fields.append("event_title = ?")
                values.append(title)
            if severity is not None:
                fields.append("severity = ?")
                values.append(severity)
            if summary is not None:
                fields.append("event_summary = ?")
                values.append(summary)
            if advice is not None:
                fields.append("advice = ?")
                values.append(json.dumps(advice, ensure_ascii=False))
            if result_json is not None:
                fields.append("result_json = ?")
                values.append(result_json)
            if run_id is not None:
                fields.append("run_id = ?")
                values.append(run_id)
            if error is not None:
                fields.append("error = ?")
                values.append(error)
            if not fields:
                return
            values.append(event_id)
            conn.execute(f"UPDATE events SET {', '.join(fields)} WHERE id = ?", values)
            conn.commit()
    _retry_on_lock(_do)


def list_events(task_id: int) -> list[dict]:
    """列出任务下的事件（按 id 升序）。"""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM events WHERE task_id = ? ORDER BY id",
            (task_id,),
        ).fetchall()
    result = []
    for r in rows:
        e = dict(r)
        if e.get("advice"):
            try:
                e["advice"] = json.loads(e["advice"])
            except json.JSONDecodeError:
                pass
        result.append(e)
    return result


def create_ingest_strategy(name: str, mappings: list, sample_keys: list, created_at: str) -> int:
    def _do():
        with get_connection() as conn:
            cur = conn.execute(
                "INSERT INTO ingest_strategies (name, mappings, sample_keys, created_at) VALUES (?, ?, ?, ?)",
                (name, json.dumps(mappings, ensure_ascii=False), json.dumps(sample_keys, ensure_ascii=False), created_at),
            )
            conn.commit()
            return cur.lastrowid
    return _retry_on_lock(_do)


def update_ingest_strategy(strategy_id: int, name: str, mappings: list, sample_keys: list) -> None:
    def _do():
        with get_connection() as conn:
            conn.execute(
                "UPDATE ingest_strategies SET name = ?, mappings = ?, sample_keys = ? WHERE id = ?",
                (name, json.dumps(mappings, ensure_ascii=False), json.dumps(sample_keys, ensure_ascii=False), strategy_id),
            )
            conn.commit()
    _retry_on_lock(_do)


def list_ingest_strategies() -> list[dict]:
    """列出所有范化策略（mappings/sample_keys 反序列化）。"""
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM ingest_strategies ORDER BY id").fetchall()
    result = []
    for r in rows:
        s = dict(r)
        for k in ("mappings", "sample_keys"):
            try:
                s[k] = json.loads(s[k])
            except (json.JSONDecodeError, TypeError):
                s[k] = [] if k == "sample_keys" else s[k]
        result.append(s)
    return result


def get_ingest_strategy(strategy_id: int) -> dict | None:
    """获取单个范化策略（mappings/sample_keys 反序列化）。"""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM ingest_strategies WHERE id = ?", (strategy_id,)
        ).fetchone()
    if row is None:
        return None
    s = dict(row)
    for k in ("mappings", "sample_keys"):
        try:
            s[k] = json.loads(s[k])
        except (json.JSONDecodeError, TypeError):
            s[k] = [] if k == "sample_keys" else s[k]
    return s


def delete_ingest_strategy(strategy_id: int) -> None:
    def _do():
        with get_connection() as conn:
            conn.execute("DELETE FROM ingest_strategies WHERE id = ?", (strategy_id,))
            conn.commit()
    _retry_on_lock(_do)
