import torch
import torch.nn.functional as F
from model_loader import (
    model,
    tokenizer,
    device,
    attack_label_encoder,
    mitre_classes,
    refined_actor_centroids
)

THREAT_THRESHOLD = 0.65

source_reliability = {
    "twitter": 0.6,
    "phishing_email": 0.8,
    "cve": 0.9
}

# Actor Motivation Mapping
ACTOR_MOTIVATION = {
    "APT28": "Espionage",
    "APT29": "Espionage",
    "Lazarus Group": "Financial Gain",
    "FIN7": "Financial Gain",
    "Anonymous": "Hacktivism"
}

def get_text_embedding(text):

    encoding = tokenizer(
        text,
        truncation=True,
        padding="max_length",
        max_length=128,
        return_tensors="pt"
    )

    input_ids = encoding["input_ids"].to(device)
    attention_mask = encoding["attention_mask"].to(device)

    with torch.no_grad():
        outputs = model.encoder(input_ids=input_ids, attention_mask=attention_mask)

    last_hidden = outputs.last_hidden_state
    mask = attention_mask.unsqueeze(-1)
    masked = last_hidden * mask

    summed = torch.sum(masked, dim=1)
    counts = torch.clamp(mask.sum(dim=1), min=1e-9)

    mean_pooled = summed / counts
    normalized = F.normalize(mean_pooled, p=2, dim=1)

    return normalized


def predict_actor(text, threshold=0.4):

    text_emb = get_text_embedding(text)

    best_score = -1
    best_actor = "Unknown"

    for apt_name, centroid in refined_actor_centroids.items():
        similarity = torch.cosine_similarity(text_emb, centroid).item()
        if similarity > best_score:
            best_score = similarity
            best_actor = apt_name

    if best_score < threshold:
        best_actor = "Unknown"

    return best_actor, round(best_score, 4)


def analyze_text(text, source="twitter"):

    encoding = tokenizer(
        text,
        truncation=True,
        padding="max_length",
        max_length=128,
        return_tensors="pt"
    )

    input_ids = encoding["input_ids"].to(device)
    attention_mask = encoding["attention_mask"].to(device)

    with torch.no_grad():
        binary_logits, attack_logits, mitre_logits = model(input_ids, attention_mask)

    threat_probs = F.softmax(binary_logits, dim=1)
    P_t = threat_probs[0][1].item()

    label = "Threat" if P_t > THREAT_THRESHOLD else "Non-Threat"

    if label == "Non-Threat":
        return {
            "prediction": label,
            "confidence": round(P_t, 4),
            "threat_type": "None",
            "probable_actor": "Unknown",
            "motivation": "None",
            "risk_score": round(P_t * 10, 2)
        }

    # ---------------------------
    # Base threat type from model
    # ---------------------------
    attack_pred = torch.argmax(attack_logits, dim=1).item()
    threat_type = attack_label_encoder.inverse_transform([attack_pred])[0]

    text_lower = text.lower()

    # ---------------------------
    # Enhance threat type logic
    # ---------------------------
    if "ransom" in text_lower or "encrypt" in text_lower:
        threat_type = "Ransomware"

    elif "phishing" in text_lower:
        threat_type = "Phishing"

    elif "credential" in text_lower or "identity" in text_lower:
        threat_type = "Identity Theft"

    elif "cve" in text_lower or "exploit" in text_lower:
        threat_type = "Vulnerability Exploit"

    elif "lateral movement" in text_lower or "pivot" in text_lower:
        threat_type = "Lateral Movement"

    elif threat_type == "other_threat":
        threat_type = "General Cyber Threat"

    # ---------------------------
    # Actor Attribution (strict)
    # ---------------------------
    actor, confidence = predict_actor(text)

    motivation = ACTOR_MOTIVATION.get(actor, "Not Determined")

    # ---------------------------
    # Risk Calculation
    # ---------------------------
    mitre_probs = torch.sigmoid(mitre_logits)
    severity = 0.8 if mitre_probs.sum() > 0.5 else 0.4

    risk_raw = (0.5 * P_t) + (0.3 * severity) + (0.2 * confidence)
    risk_score = round(risk_raw * 10, 2)

    return {
        "prediction": label,
        "confidence": round(P_t, 4),
        "threat_type": threat_type,
        "probable_actor": actor,
        "motivation": motivation,
        "risk_score": risk_score
    }
