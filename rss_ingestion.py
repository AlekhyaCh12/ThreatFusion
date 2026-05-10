import feedparser
import requests
import time
import sqlite3
from datetime import datetime

API_URL = "http://127.0.0.1:8000/analyze"

FEEDS = [
    "https://feeds.feedburner.com/TheHackersNews",
    "https://www.bleepingcomputer.com/feed/",
    "https://krebsonsecurity.com/feed/"
]

processed_titles = set()

THREAT_KEYWORDS = [
    "ransomware", "malware", "attack", "exploit",
    "breach", "phishing", "botnet", "ddos", "zero-day"
]


def enhance_prediction(title, prediction, confidence, category):
    title_lower = title.lower()
    keyword_hit = any(k in title_lower for k in THREAT_KEYWORDS)

    if not prediction and keyword_hit and confidence < 0.6:
        return True, category if category else "Suspicious Activity"

    return prediction, category


def save_to_db(data):
    conn = sqlite3.connect("threatfusion.db")
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO logs 
        (text, prediction, confidence, category, actor, motivation, risk_score, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        data["text"],
        data["prediction"],
        data["confidence"],
        data["category"],
        data["actor"],
        data["motivation"],
        data["risk_score"],
        data["timestamp"]
    ))

    conn.commit()
    conn.close()


def fetch_and_analyze():
    print("\n🔄 Fetching new threats...\n")

    for url in FEEDS:
        feed = feedparser.parse(url)

        for entry in feed.entries[:5]:
            title = entry.title
            summary = entry.summary if "summary" in entry else ""

            content = f"{title}. {summary}"

            if title in processed_titles:
                continue

            processed_titles.add(title)

            try:
                response = requests.post(API_URL, json={"text": content})

                if response.status_code == 200:
                    result = response.json()

                    prediction = result.get("prediction") == "Threat"
                    confidence = result.get("confidence")
                    category = result.get("threat_type")
                    actor = result.get("probable_actor")
                    motivation = result.get("motivation")
                    risk = result.get("risk_score")

                    prediction, category = enhance_prediction(
                        title, prediction, confidence, category
                    )

                    if not category or category in ["None", "benign", None]:
                        category = "Unknown Threat"

                    # 🔥 SAVE TO DATABASE
                    save_to_db({
                        "text": content,
                        "prediction": prediction,
                        "confidence": confidence,
                        "category": category,
                        "actor": actor,
                        "motivation": motivation,
                        "risk_score": risk,
                        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    })

                    print("📰 TITLE:", title)
                    print("⚠️ Threat:", prediction)
                    print("📊 Confidence:", confidence)
                    print("📂 Category:", category)
                    print("🔥 Risk:", risk)
                    print("💾 Saved to DB")
                    print("-" * 80)

                else:
                    print("❌ API Error:", response.status_code)

            except Exception as e:
                print("❌ Request failed:", str(e))


if __name__ == "__main__":
    while True:
        fetch_and_analyze()
        print("\n⏳ Waiting 60 seconds...\n")
        time.sleep(60)