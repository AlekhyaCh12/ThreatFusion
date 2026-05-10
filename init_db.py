import sqlite3

conn = sqlite3.connect("threatfusion.db")
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    text TEXT,
    prediction BOOLEAN,
    confidence REAL,
    category TEXT,
    actor TEXT,
    motivation TEXT,
    risk_score REAL,
    timestamp TEXT
)
""")

conn.commit()
conn.close()

print("✅ Database & logs table created successfully!")