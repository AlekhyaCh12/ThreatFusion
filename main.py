from fastapi import FastAPI
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi import FastAPI
import sqlite3

from database import init_db, insert_threat, get_all_logs
from risk_engine import analyze_text

# ==============================
# Initialize App
# ==============================

app = FastAPI(title="ThreatFusion 2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# mount static folder
app.mount("/static", StaticFiles(directory="static"), name="static")

# initialize database
init_db()

# ==============================
# Request Model
# ==============================

class ThreatRequest(BaseModel):
    text: str
    source: str = "twitter"

# ==============================
# UI Homepage
# ==============================

@app.get("/")
def serve_dashboard():
    return FileResponse("static/index.html")

# ==============================
# Analyze Endpoint
# ==============================

@app.post("/analyze")
def analyze(request: ThreatRequest):

    result = analyze_text(request.text, request.source)

    insert_threat({
        "text": request.text,
        "source": request.source,
        "threat_probability": result["confidence"],
        "attack_category": result["prediction"],
        "predicted_actor": result["probable_actor"],
        "attribution_confidence": 0.0,
        "risk_score": result["risk_score"]
    })

    return result

# ==============================
# Logs Endpoint
# ==============================


@app.get("/logs")
def get_logs():
    import sqlite3

    conn = sqlite3.connect("threatfusion.db")
    cursor = conn.cursor()

    cursor.execute("""
        SELECT id, text, prediction, confidence, category, risk_score, timestamp
        FROM logs
        ORDER BY id DESC
        LIMIT 50
    """)

    rows = cursor.fetchall()
    conn.close()

    logs = []
    for row in rows:
        logs.append({
            "id": row[0],
            "text": row[1],
            "prediction": row[2],
            "confidence": row[3],
            "category": row[4],
            "risk_score": row[5],
            "timestamp": row[6]
        })

    return logs