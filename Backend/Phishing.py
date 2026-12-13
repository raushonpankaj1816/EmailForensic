import os
import json
from pathlib import Path

import joblib
import pandas as pd
from dotenv import load_dotenv
from groq import Groq

try:
    from Email_parser import parse_email
    from Mlanalysis.extract_feature import extract_features
    from model import Phising_indicate
except ImportError:
    from Backend.Email_parser import parse_email
    from Backend.Mlanalysis.extract_feature import extract_features
    from Backend.model import Phising_indicate

# Default model preserved from original configuration
DEFAULT_GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")

FEATURE_COLUMNS = [
    "url_count",
    "ip_url_count",
    "suspicious_tld_count",
    "long_url_count",
    "urgent_count",
    "credential_count",
    "threat_count",
    "reply_to_mismatch",
    "attachment_count",
    "suspicious_attachment_count",
    "text_length",
    "exclamation_count"
]

_model_cache = None


def load_phishing_model(model_path: str | Path | None = None):
    """
    Loads and caches the trained scikit-learn phishing model.
    Resolves paths reliably relative to this module.
    """
    global _model_cache

    if model_path is None:
        model_path = Path(__file__).resolve().parent / "dataset" / "phishing_model.pkl"
    else:
        model_path = Path(model_path)

    if not model_path.exists():
        raise FileNotFoundError(f"Phishing model file not found at: {model_path}")

    if _model_cache is None:
        _model_cache = joblib.load(model_path)

    return _model_cache


def analyze_phishing(
    email_input: dict | str | Path,
    model_path: str | Path | None = None,
    api_key: str | None = None,
    llm_model: str | None = None,
    client: Groq | None = None,
) -> dict:
    """
    Runs ML phishing prediction and optional AI reasoning on email data or path.
    Returns structured prediction, scores, extracted features, and AI analysis.
    """
    load_dotenv()

    if isinstance(email_input, dict):
        email_data = email_input
    else:
        email_data = parse_email(email_input)

    # 1. Extract numerical features
    features = extract_features(email_data)

    feature_values = [features[col] for col in FEATURE_COLUMNS]
    feature_df = pd.DataFrame([feature_values], columns=FEATURE_COLUMNS)

    # 2. Predict with ML model
    model = load_phishing_model(model_path)
    prediction = model.predict(feature_df)
    probability = model.predict_proba(feature_df)

    phishing_score = float(probability[0][1] * 100)
    legitimate_score = float(probability[0][0] * 100)
    is_phishing = bool(prediction[0] == 1)

    # 3. AI Reasoning (if legitimate score < 75%)
    explanation = None
    ai_analysis = None

    if legitimate_score >= 75:
        explanation = "This is LEGITIMATE EMAIL ✅"
    else:
        resolved_api_key = api_key or os.getenv("GROQ_API_KEY")

        if resolved_api_key or client is not None:
            if client is None:
                # EF-016: bound each LLM request so a slow provider cannot hang analysis forever.
                client = Groq(api_key=resolved_api_key, timeout=90.0, max_retries=2)

            email_text = email_data.get("body", "") or ""
            subject = email_data.get("subject", "") or ""
            sender = email_data.get("from", "") or ""

            prompt = f"""
You are an expert email security analyst.

Analyze this email for phishing and social-engineering indicators.

Subject:
{subject}

Sender:
{sender}

Body:
{email_text}

Machine Learning Analysis:
Phishing Score: {phishing_score:.2f}%
Legitimate Score: {legitimate_score:.2f}%

Extracted Features:
{features}

Analyze these indicators:

1. suspicious sender
2. spoofed sender
3. lookalike domain
4. malicious URL
5. shortened URL
6. obfuscated URL
7. suspicious attachment
8. fake login pages
9. credential harvesting
10. suspicious redirects

For malicious URL, shortened URL, and obfuscated URL,
return the actual URL if one exists. Otherwise return an empty list.

For the other indicators, provide the explanation in a single sentence.

Do not invent information that is not present in the email.
"""

            schema = Phising_indicate.model_json_schema()
            active_model = llm_model or DEFAULT_GROQ_MODEL

            response = client.chat.completions.create(
                model=active_model,
                messages=[
                    {
                        "role": "system",
                        "content": "You are an expert email security analyst."
                    },
                    {
                        "role": "user",
                        "content": prompt
                    }
                ],
                temperature=0,
                response_format={
                    "type": "json_schema",
                    "json_schema": {
                        "name": "email_text_analysis",
                        "schema": schema
                    }
                }
            )

            raw_ai = response.choices[0].message.content
            if raw_ai:
                try:
                    ai_analysis = json.loads(raw_ai)
                except Exception:
                    ai_analysis = raw_ai

            explanation = "Suspicious or phishing indicators detected by ML model."
        else:
            explanation = "Suspicious/phishing indicators detected by ML model (GROQ_API_KEY not configured for deep AI reasoning)."

    return {
        "prediction": int(prediction[0]),
        "is_phishing": is_phishing,
        "phishing_score": round(phishing_score, 2),
        "legitimate_score": round(legitimate_score, 2),
        "verdict": "PHISHING EMAIL" if is_phishing else "LEGITIMATE EMAIL",
        "features": features,
        "explanation": explanation,
        "ai_analysis": ai_analysis
    }


if __name__ == "__main__":
    base_dir = Path(__file__).resolve().parent
    file_path = base_dir / "Requirement" / "Email.eml"

    print(f"Testing Phishing analysis on: {file_path}")
    try:
        result = analyze_phishing(file_path)
        print("\n===== PHISHING RESULT =====")
        print(f"Verdict: {result['verdict']}")
        print(f"Phishing Score: {result['phishing_score']}%")
        print(f"Legitimate Score: {result['legitimate_score']}%")
        print(f"Explanation: {result['explanation']}")
        if result['ai_analysis']:
            print(f"AI Analysis: {json.dumps(result['ai_analysis'], indent=2)}")
    except Exception as e:
        print(f"Error during phishing analysis: {e}")