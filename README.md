# ThreatFusion: Intelligent Framework for Adaptive Cyber Threat Detection

## Overview
ThreatFusion is an AI-powered cyber threat intelligence system designed to detect, classify, and profile cybersecurity threats from unstructured text data using Natural Language Processing and Deep Learning.

The system integrates multiple cybersecurity data sources such as:
- Phishing Emails
- CVE Vulnerability Feeds
- RSS Cybersecurity Threat Feeds
- User Input Text

ThreatFusion uses a DistilBERT transformer-based NLP model for contextual threat analysis and multi-task classification.

---

## Features
- Real-time Cyber Threat Detection
- Multi-source Threat Intelligence Fusion
- DistilBERT-based NLP Classification
- MITRE ATT&CK Mapping
- Threat Actor Attribution
- Risk Scoring Engine
- RSS Feed Integration
- FastAPI Backend
- SQLite Threat Logging
- Interactive Dashboard for Monitoring

---

## Technologies Used

### Programming & Frameworks
- Python
- FastAPI
- PyTorch
- HuggingFace Transformers
- SQLite

### Libraries
- NumPy
- scikit-learn
- feedparser
- httpx

### AI / NLP
- DistilBERT
- Transformer-based NLP
- Contextual Embeddings
- Multi-task Classification

---

## System Architecture

The system follows a multi-layered pipeline:

1. Data Collection
2. Text Preprocessing
3. Tokenization using BERT Tokenizer
4. DistilBERT Embedding Generation
5. Threat Classification
6. MITRE ATT&CK Mapping
7. Risk Score Calculation
8. Threat Actor Attribution
9. Database Logging
10. Dashboard Visualization

---

## Modules

### Threat Detection Module
Detects whether the input represents a cyber threat or non-threat.

### Attack Classification Module
Classifies attacks into categories such as:
- Phishing
- Malware
- Exploitation
- Suspicious Activity

### Risk Engine
Calculates risk score based on:
- Threat Probability
- Severity
- Actor Confidence

### Actor Attribution
Uses cosine similarity against predefined embeddings to identify probable threat actors.

### RSS Intelligence Module
Continuously ingests cybersecurity news from live RSS feeds.

---

## Dataset Sources
- Kaggle Phishing Email Dataset
- CISA CVE Database
- RSS Cybersecurity Feeds
- User-provided Threat Text

---

## Performance Metrics

### Binary Classification
- Accuracy: 94.63%
- Precision: 90.69%
- Recall: 97.70%
- F1 Score: 94.07%

### Attack Classification
- Accuracy: 98.11%

---

## Project Structure

ThreatFusion/

├── models/

├── static/

├── papers & report/

├── database.py

├── init_db.py

├── main.py

├── model_loader.py

├── requirements.txt

├── risk_engine.py

├── rss_ingestion.py

└── README.md

---

## Installation

### Clone Repository

git clone https://github.com/AlekhyaCh12/ThreatFusion.git

### Navigate to Project

cd ThreatFusion

### Install Dependencies

pip install -r requirements.txt

### Run Application

uvicorn main:app --reload

---

## Future Enhancements
- Dark Web Threat Intelligence Integration
- Multilingual Threat Detection
- Cloud Deployment
- Graph-based Threat Analysis
- Advanced Threat Actor Profiling

---

## Authors
- Ch. Alekhya
- I. Ashritha

## License
This project is developed for academic and research purposes.
