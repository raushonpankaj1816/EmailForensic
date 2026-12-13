import os
import json
from pathlib import Path

from dotenv import load_dotenv
from groq import Groq

try:
    from Email_parser import parse_email
    from model import EmailTextAnalysis
    from Social_Engineering import analyze_social_engineering
    from Mlanalysis.extract_feature import extract_features
except ImportError:
    from Backend.Email_parser import parse_email
    from Backend.model import EmailTextAnalysis
    from Backend.Social_Engineering import analyze_social_engineering
    from Backend.Mlanalysis.extract_feature import extract_features


# Default model preserved from original configuration
DEFAULT_GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")


def analyze_email_detection(
    email_data: dict | None = None,
    subject: str | None = None,
    body: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    client: Groq | None = None,
) -> EmailTextAnalysis:
    """
    Analyzes subject and body text for phishing, fraud, and social engineering indicators.
    Callable from other Python modules and services.
    """
    load_dotenv()
    resolved_api_key = api_key or os.getenv("GROQ_API_KEY")

    if client is None:
        if not resolved_api_key:
            raise ValueError("GROQ_API_KEY not found in environment or arguments")
        # EF-016: bound each LLM request so a slow provider cannot hang analysis forever.
        client = Groq(api_key=resolved_api_key, timeout=90.0, max_retries=2)

    groq_model = model or DEFAULT_GROQ_MODEL

    if email_data is not None:
        resolved_subject = email_data.get("subject") or ""
        resolved_body = email_data.get("body") or ""
    else:
        resolved_subject = subject or ""
        resolved_body = body or ""

    # =========================================================
    # SYSTEM PROMPT
    # =========================================================

    system_prompt = """
You are an Email Security Analysis Engine.

Analyze the SUBJECT and BODY of an email for:

- phishing
- fraud
- social engineering
- credential theft
- financial scams
- suspicious instructions

Analyze ONLY the information provided.

Do not invent information.

Do not assume an email is malicious simply because
it contains a URL or attachment.


=========================================================
SUBJECT ANALYSIS
=========================================================

Analyze the subject for:

1. urgency
2. threats
3. financial requests
4. credential requests
5. unusual language



=========================================================
BODY ANALYSIS
=========================================================

Analyze the body for:

1. urgency
2. fear
3. pressure
4. financial requests
5. password requests
6. OTP requests
7. fake verification
8. impersonation
9. social engineering
10. suspicious instructions
11. phishing indicator


=========================================================
THREAT SCORE
=========================================================

Assign threat_score between 0 and 100.

0-20   = very low threat
21-40  = low threat
41-60  = medium threat
61-80  = high threat
81-100 = critical threat


=========================================================
SAFE SCORE
=========================================================

safe_score must be:

100 - threat_score

Therefore:

threat_score + safe_score = 100


=========================================================
RISK LEVEL
=========================================================

Use:

0-40   = low
41-60  = medium
61-80  = high
81-100 = critical


=========================================================
REASONS
=========================================================

Provide concise reasons explaining the detected
indicators and the assigned threat score.

Only mention evidence actually present in the email.


=========================================================
OUTPUT
=========================================================

Return ONLY valid JSON.

The JSON must follow the requested schema exactly.
"""

    # =========================================================
    # USER PROMPT
    # =========================================================

    user_prompt = f"""
Analyze this email.

================ SUBJECT ================

{resolved_subject}

================ BODY ================

{resolved_body}
"""

    # =========================================================
    # JSON SCHEMA
    # =========================================================

    schema = EmailTextAnalysis.model_json_schema()

    # =========================================================
    # GROQ API CALL
    # =========================================================

    response = client.chat.completions.create(
        model=groq_model,
        messages=[
            {
                "role": "system",
                "content": system_prompt
            },
            {
                "role": "user",
                "content": user_prompt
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

    raw_result = response.choices[0].message.content

    if not raw_result:
        raise ValueError("AI returned an empty response")

    result_dict = json.loads(raw_result)

    return EmailTextAnalysis.model_validate(result_dict)


if __name__ == "__main__":
    base_dir = Path(__file__).resolve().parent
    file_path = base_dir / "Requirement" / "Email.eml"

    email_data = parse_email(file_path)

    features = extract_features(email_data)
    print("+++++++++++++++++++++++++++++++++++++")
    print(features)
    print("+++++++++++++++++++++++++++++++++++=++")

    subject = email_data.get("subject") or ""
    body = email_data.get("body") or ""

    try:
        analysis = analyze_email_detection(email_data)

        print("\n")
        print("=" * 60)
        print("              EMAIL AI ANALYSIS")
        print("=" * 60)

        print("\n========== SUBJECT ANALYSIS ==========\n")
        print("Urgency:", analysis.subject_analysis.urgency)
        print("Threats:", analysis.subject_analysis.threats)
        print("Financial Request:", analysis.subject_analysis.financial_request)
        print("Credential Request:", analysis.subject_analysis.credential_request)
        print("Unusual Language:", analysis.subject_analysis.unusual_language)

        print("\n========== BODY ANALYSIS ==========\n")
        print("Urgency:", analysis.body_analysis.urgency)
        print("Fear:", analysis.body_analysis.fear)
        print("Pressure:", analysis.body_analysis.pressure)
        print("Financial Request:", analysis.body_analysis.financial_request)
        print("Password Request:", analysis.body_analysis.password_request)
        print("OTP Request:", analysis.body_analysis.otp_request)
        print("Fake Verification:", analysis.body_analysis.fake_verification)
        print("Impersonation:", analysis.body_analysis.impersonation)
        print("Social Engineering:", analysis.body_analysis.social_engineering)
        print("Suspicious Instructions:", analysis.body_analysis.suspicious_instructions)
        print("Phishing indicator:", analysis.body_analysis.phishing_indicator)

        print("\n========== RISK ASSESSMENT ==========\n")
        print("Threat Score:", analysis.threat_score, "/ 100")
        print("Safe Score:", analysis.safe_score, "/ 100")
        print("Risk Level:", analysis.risk_level)

        print("\n========== REASONS ==========\n")
        for reason in analysis.reasons:
            print("-", reason)

        print("\n" + "=" * 60)

        if analysis.body_analysis.social_engineering:
            print("Social Engineering: TRUE")
            social_analysis = analyze_social_engineering(subject, body)
            print(social_analysis)
        else:
            print("Social Engineering: FALSE")

    except Exception as e:
        print(f"Error during detection engine analysis: {e}")
