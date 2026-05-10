import torch
import torch.nn as nn
import pickle
from transformers import AutoModel, AutoTokenizer

# ==============================
# Configuration
# ==============================

MODEL_NAME = "distilbert-base-multilingual-cased"
MODEL_PATH = "models/best_threatfusion_model.pt"

device = torch.device("cpu")

# ==============================
# Load Encoders & Artifacts
# ==============================

with open("models/attack_label_encoder.pkl", "rb") as f:
    attack_label_encoder = pickle.load(f)

with open("models/mitre_classes.pkl", "rb") as f:
    mitre_classes = pickle.load(f)

with open("models/refined_centroids.pkl", "rb") as f:
    refined_actor_centroids = pickle.load(f)

for k in refined_actor_centroids:
    refined_actor_centroids[k] = refined_actor_centroids[k].to(device)

# ==============================
# Model Definition
# ==============================

class ThreatFusionModel(nn.Module):
    def __init__(self, model_name, num_attack_classes, num_mitre_classes):
        super().__init__()
        self.encoder = AutoModel.from_pretrained(model_name)
        hidden_size = self.encoder.config.hidden_size

        self.binary_head = nn.Linear(hidden_size, 2)
        self.attack_head = nn.Linear(hidden_size, num_attack_classes)
        self.mitre_head = nn.Linear(hidden_size, num_mitre_classes)

        self.dropout = nn.Dropout(0.3)

    def forward(self, input_ids, attention_mask):
        outputs = self.encoder(input_ids=input_ids, attention_mask=attention_mask)
        cls_output = outputs.last_hidden_state[:, 0]
        cls_output = self.dropout(cls_output)

        binary_logits = self.binary_head(cls_output)
        attack_logits = self.attack_head(cls_output)
        mitre_logits = self.mitre_head(cls_output)

        return binary_logits, attack_logits, mitre_logits


# ==============================
# Load Model
# ==============================

model = ThreatFusionModel(
    MODEL_NAME,
    num_attack_classes=len(attack_label_encoder.classes_),
    num_mitre_classes=len(mitre_classes)
)

model.load_state_dict(torch.load(MODEL_PATH, map_location=device))
model.to(device)
model.eval()

tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
