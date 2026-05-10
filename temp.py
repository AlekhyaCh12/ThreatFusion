import pickle

with open("models/attack_label_encoder.pkl", "rb") as f:
    enc = pickle.load(f)

print(enc.classes_)
