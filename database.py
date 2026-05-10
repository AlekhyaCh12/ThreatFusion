import sqlite3
from datetime import datetime

DB_NAME = "ThreadFusion.db"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS threats (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        text TEXT,
        source TEXT,
        threat_probability REAL,
        attack_category TEXT,
        predicted_actor TEXT,
        attribution_confidence REAL,
        risk_score REAL,
        timestamp TEXT
    )
    """)

    conn.commit()
    conn.close()


def insert_threat(record):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
    INSERT INTO threats (
        text, source, threat_probability,
        attack_category, predicted_actor,
        attribution_confidence, risk_score,
        timestamp
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        record["text"],
        record["source"],
        record["threat_probability"],
        record["attack_category"],
        record["predicted_actor"],
        record["attribution_confidence"],
        record["risk_score"],
        datetime.now().isoformat()
    ))

    conn.commit()
    conn.close()


def get_all_logs():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM threats ORDER BY id DESC")
    rows = cursor.fetchall()

    conn.close()

    logs = []

    for row in rows:
        logs.append({
            "id": row[0],
            "text": row[1],
            "source": row[2],
            "threat_probability": row[3],
            "attack_category": row[4],
            "predicted_actor": row[5],
            "attribution_confidence": row[6],
            "risk_score": row[7],
            "timestamp": row[8]
        })

    return logs
