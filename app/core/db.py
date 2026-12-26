import json
import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional

# Project root directory for consistent SQLite database file location
BASE_DIR = Path(__file__).resolve().parent.parent.parent
DB_PATH = os.getenv("SQLITE_DB_PATH", str(BASE_DIR / "llmops.db"))

_init_lock = threading.Lock()
_initialized_paths: set = set()


def init_db():
    """Veritabanını ve denetim log tablosunu (audit_logs) başlatır, eksik kolonları otomatik ekler."""
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    try:
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                status TEXT,
                threat_score REAL,
                pii_count INTEGER,
                gateway_latency_ms REAL,
                llm_latency_ms REAL,
                total_tokens INTEGER,
                estimated_cost_usd REAL DEFAULT 0.0,
                pii_types TEXT DEFAULT '{}',
                model TEXT DEFAULT 'gpt-3.5-turbo'
            )
        ''')

        # Mevcut veritabanı tabloları için geriye dönük uyumlu kolon göçü (migration)
        cursor.execute("PRAGMA table_info(audit_logs)")
        existing_cols = {row[1] for row in cursor.fetchall()}
        migrations = {
            "estimated_cost_usd": "ALTER TABLE audit_logs ADD COLUMN estimated_cost_usd REAL DEFAULT 0.0",
            "pii_types": "ALTER TABLE audit_logs ADD COLUMN pii_types TEXT DEFAULT '{}'",
            "model": "ALTER TABLE audit_logs ADD COLUMN model TEXT DEFAULT 'gpt-3.5-turbo'",
        }
        for col, ddl in migrations.items():
            if col not in existing_cols:
                cursor.execute(ddl)
        conn.commit()
    finally:
        conn.close()
    _initialized_paths.add(DB_PATH)


def _ensure_db():
    """Şema kontrolünü süreç başına yalnızca bir kez yapar (her istekte PRAGMA çalıştırmaz)."""
    if DB_PATH not in _initialized_paths:
        with _init_lock:
            if DB_PATH not in _initialized_paths:
                init_db()


def log_request(
    status: str,
    threat_score: float,
    pii_count: int,
    gateway_latency: float,
    llm_latency: float,
    total_tokens: int,
    estimated_cost_usd: float = 0.0,
    pii_types: Optional[Dict[str, int]] = None,
    model: str = "gpt-3.5-turbo",
):
    """
    Her API isteğinin güvenlik, maliyet ve performans telemetrisini kaydeder.
    Not: Prompt veya yanıt içeriği ASLA kaydedilmez (zero-content audit).
    Senkron bir fonksiyondur; async endpoint'lerden threadpool üzerinden çağrılmalıdır.
    """
    _ensure_db()
    conn = sqlite3.connect(DB_PATH, timeout=5)
    try:
        conn.execute(
            '''
            INSERT INTO audit_logs
            (timestamp, status, threat_score, pii_count, gateway_latency_ms, llm_latency_ms,
             total_tokens, estimated_cost_usd, pii_types, model)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''',
            (
                datetime.now().isoformat(),
                status,
                threat_score,
                pii_count,
                gateway_latency,
                llm_latency,
                total_tokens,
                round(estimated_cost_usd, 6),
                json.dumps(pii_types or {}, ensure_ascii=False),
                model or "gpt-3.5-turbo",
            ),
        )
        conn.commit()
    finally:
        conn.close()


def get_db_path() -> str:
    """Aktif veritabanı dosya yolunu döner."""
    return DB_PATH


def get_telemetry_summary() -> Dict[str, object]:
    """Prometheus /metrics uç noktası için zero-content denetim tablosundan özet metrikleri toplar."""
    _ensure_db()
    conn = sqlite3.connect(DB_PATH, timeout=5)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT status,
                   COUNT(*),
                   COALESCE(SUM(pii_count), 0),
                   COALESCE(SUM(total_tokens), 0),
                   COALESCE(SUM(estimated_cost_usd), 0.0),
                   COALESCE(AVG(gateway_latency_ms), 0.0),
                   COALESCE(MAX(gateway_latency_ms), 0.0)
            FROM audit_logs
            GROUP BY status
            """
        )
        by_status: Dict[str, int] = {}
        total_req = 0
        total_pii = 0
        total_tokens = 0
        total_cost = 0.0
        weighted_lat_sum = 0.0
        max_lat = 0.0
        for st, cnt, pii_s, tok_s, cost_s, avg_l, max_l in cur.fetchall():
            st_key = str(st or "UNKNOWN")
            c = int(cnt)
            by_status[st_key] = c
            total_req += c
            total_pii += int(pii_s)
            total_tokens += int(tok_s)
            total_cost += float(cost_s)
            weighted_lat_sum += float(avg_l) * c
            if float(max_l) > max_lat:
                max_lat = float(max_l)

        cur.execute("SELECT pii_types FROM audit_logs WHERE pii_count > 0")
        pii_by_type: Dict[str, int] = {}
        for (raw_json,) in cur.fetchall():
            try:
                parsed = json.loads(raw_json or "{}")
                for k, v in parsed.items():
                    pii_by_type[str(k)] = pii_by_type.get(str(k), 0) + int(v)
            except Exception:
                continue

        return {
            "total_requests": total_req,
            "by_status": by_status,
            "total_pii_masked": total_pii,
            "pii_by_type": pii_by_type,
            "total_tokens": total_tokens,
            "total_cost_usd": round(total_cost, 6),
            "avg_gateway_latency_ms": round(weighted_lat_sum / total_req, 3) if total_req else 0.0,
            "max_gateway_latency_ms": round(max_lat, 3),
        }
    finally:
        conn.close()
