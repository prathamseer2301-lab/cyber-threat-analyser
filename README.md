# AI Cybersecurity Threat Analyser

AI-powered network threat detection system using Random Forest ML and Google Gemini AI.

## What it detects
- DoS (Denial of Service) attacks
- SQL Injection attacks
- Phishing attacks
- Port Scan attacks

## Results
- Random Forest Accuracy: 99%
- Detects 4 attack types from network traffic patterns

## How it works
1. Analyses network log features (duration, bytes, connections, packet rate)
2. Random Forest ML model classifies traffic as normal or attack type
3. SHAP explainability shows which features triggered the detection
4. Google Gemini AI explains the threat in plain English with defence recommendations

## Tech Stack
- Python 3.12, scikit-learn, SHAP, pandas, matplotlib, Streamlit, Google Gemini AI

## How to run
streamlit run app.py
