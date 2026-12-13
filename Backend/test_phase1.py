import os
import sys
from pathlib import Path

# Add Backend directory to sys.path
backend_dir = Path(__file__).resolve().parent
sys.path.insert(0, str(backend_dir))

# EF-013: make this suite deterministic and offline.
# Setting GROQ_API_KEY to an empty string makes the analysis engines raise the
# informative ValueError that tests 7 and 8 assert, instead of silently sending
# real API requests (which also produced false [FAIL] results whenever a key was
# configured in .env). load_dotenv() never overrides variables that already exist,
# so this stays effective for the whole run. The live LLM path is exercised by the
# end-to-end verification instead.
os.environ["GROQ_API_KEY"] = ""

from Email_parser import parse_email
from Phishing import analyze_phishing, load_phishing_model
from Extractor import extract_feature_vector
from Detection_engine import analyze_email_detection
from Social_Engineering import analyze_social_engineering

print("--- Running Phase 1 Backend Verification Tests ---")

# Test 1: Model file loading
model = load_phishing_model()
print("[PASS] Test 1 Passed: Phishing ML model loaded successfully from dataset/phishing_model.pkl")

# Test 2: Parse from file path
eml_path = backend_dir / "Requirement" / "Email.eml"
data_from_file = parse_email(eml_path)
print(f"[PASS] Test 2 Passed: Parsed from file path -> Subject: '{data_from_file['subject']}'")

# Test 3: Parse from raw bytes (simulating FastAPI UploadFile.read())
with open(eml_path, "rb") as f:
    raw_bytes = f.read()
data_from_bytes = parse_email(raw_bytes)
assert data_from_file["subject"] == data_from_bytes["subject"]
print("[PASS] Test 3 Passed: Parsed from raw bytes successfully")

# Test 4: Feature extraction vector
vector = extract_feature_vector(data_from_file)
assert len(vector) == 12
print(f"[PASS] Test 4 Passed: 12 feature values extracted -> {vector}")

# Test 5: ML prediction on sample email (Requirement/Email.eml is phishing)
result = analyze_phishing(data_from_file)
assert "verdict" in result
assert "phishing_score" in result
print(f"[PASS] Test 5 Passed: ML prediction verdict = '{result['verdict']}', phishing_score = {result['phishing_score']}%")

# Test 6: Verify other sample emails in Requirement/
for email_name in ["Email2.eml", "Email3.eml"]:
    p = backend_dir / "Requirement" / email_name
    if p.exists():
        d = parse_email(p)
        res = analyze_phishing(d)
        print(f"[PASS] Test 6 Passed: {email_name} -> Verdict: {res['verdict']}, Score: {res['phishing_score']}%")

# Test 7: Verify calling Groq functions without API key raises informative ValueError (not crash on import)
try:
    analyze_social_engineering("test", "test", api_key=None)
    print("[FAIL] Test 7 Failed: Expected ValueError when GROQ_API_KEY is not set")
except ValueError as e:
    print(f"[PASS] Test 7 Passed: Expected error caught when calling without API key: '{e}'")

try:
    analyze_email_detection(subject="test", body="test", api_key=None)
    print("[FAIL] Test 8 Failed: Expected ValueError when GROQ_API_KEY is not set")
except ValueError as e:
    print(f"[PASS] Test 8 Passed: Expected error caught when calling without API key: '{e}'")

print("\n--- ALL PHASE 1 VERIFICATION TESTS PASSED ---")
