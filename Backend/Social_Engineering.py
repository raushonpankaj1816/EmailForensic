import os
import json
from pathlib import Path

from dotenv import load_dotenv
from groq import Groq

try:
    from Email_parser import parse_email
    from model import SocialEngineeringAnalysis
except ImportError:
    from Backend.Email_parser import parse_email
    from Backend.model import SocialEngineeringAnalysis

# Default model preserved from original configuration
DEFAULT_GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")


def analyze_social_engineering(
    subject: str,
    body: str,
    api_key: str | None = None,
    model: str | None = None,
    client: Groq | None = None,
) -> SocialEngineeringAnalysis:
    """
    Analyzes email subject and body for social engineering indicators using Groq LLM.
    Callable from other modules and services.
    """
    load_dotenv()
    resolved_api_key = api_key or os.getenv("GROQ_API_KEY")

    if client is None:
        if not resolved_api_key:
            raise ValueError("GROQ_API_KEY not found in environment or arguments")
        # EF-016: bound each LLM request so a slow provider cannot hang analysis forever.
        client = Groq(api_key=resolved_api_key, timeout=90.0, max_retries=2)

    groq_model = model or DEFAULT_GROQ_MODEL

    system_prompt = """
You are a cybersecurity analyst specializing in
social engineering and email fraud detection.

Analyze the given email subject and body.

Identify these psychological manipulation techniques:

1. Urgency
   Example: "Transfer ₹50,000 immediately."

2. Authority impersonation
   Example: "This is the Director. Keep this confidential."

3. Fear
   Example: "Your account will be permanently blocked."

4. Reward
   Example: "You have won ₹10 lakh."

5. Secrecy
   Example: "Do not inform anyone about this transaction."

#important

For each technique, determine whether it is present.

Rules:
- Use only information present in the email.
- Do not invent evidence.
- Provide evidence from the email.
- Explain why the detected techniques are social engineering.
- If multiple techniques are present, detect all of them.
- Calculate a social engineering score from 0 to 100.

Score:
0-20   = Very Low
21-40  = Low
41-60  = Medium
61-80  = High
81-100 = Critical

#important
Explanation:summary in only one line

Return only JSON matching the provided schema.
"""

    user_prompt = f"""
Analyze this email for social engineering.

SUBJECT:
{subject}

BODY:
{body}
"""

    schema = SocialEngineeringAnalysis.model_json_schema()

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
                "name": "social_engineering_analysis",
                "schema": schema
            }
        }
    )

    raw_result = response.choices[0].message.content

    if not raw_result:
        raise ValueError("Empty response from Groq")

    result = json.loads(raw_result)

    return SocialEngineeringAnalysis.model_validate(result)


if __name__ == "__main__":
    base_dir = Path(__file__).resolve().parent
    file_path = base_dir / "Requirement" / "Email.eml"

    email_data = parse_email(file_path)
    subject = email_data.get("subject") or ""
    body = email_data.get("body") or ""

    try:
        res = analyze_social_engineering(subject, body)
        print(res)
    except Exception as e:
        print(f"Error during social engineering analysis: {e}")
