"""
EmailForensic backend API integration tests (EF-014).

Runs against the FastAPI app in-process using starlette's TestClient, so no
server, no network calls, and no LLM usage are required. Assertions cover the
validation paths, history/stats/indicators/report endpoints, and CORS.

Usage:
    python test_api_integration.py
"""

import os
import sys
from pathlib import Path

backend_dir = Path(__file__).resolve().parent
sys.path.insert(0, str(backend_dir))

# EF-013/EF-014: keep this suite deterministic and offline. An empty key makes
# the analysis endpoints return their honest 503 "AI not configured" response
# instead of spending real Groq quota. load_dotenv() never overrides existing
# variables, so this holds for the whole run. The live LLM path is exercised by
# the end-to-end verification instead.
os.environ["GROQ_API_KEY"] = ""

from fastapi.testclient import TestClient  # noqa: E402

from main import app  # noqa: E402

client = TestClient(app)

PASS_COUNT = 0
FAIL_COUNT = 0


def check(name, condition, detail=""):
    global PASS_COUNT, FAIL_COUNT
    if condition:
        PASS_COUNT += 1
        print(f"[PASS] {name}")
    else:
        FAIL_COUNT += 1
        print(f"[FAIL] {name} {detail}")


def main():
    # --- health -----------------------------------------------------------
    response = client.get("/api/health")
    body = response.json()
    check("health returns 200", response.status_code == 200, f"got {response.status_code}")
    check("health reports ok", body.get("status") == "ok", body)
    check("health exposes ai/database flags", "ai_configured" in body and "database" in body, body)

    # --- CORS (EF-001) ---------------------------------------------------
    allowed = client.get("/api/health", headers={"Origin": "http://localhost:5173"})
    check(
        "CORS allows dev origin 5173",
        allowed.headers.get("access-control-allow-origin") == "http://localhost:5173",
        allowed.headers.get("access-control-allow-origin"),
    )
    denied = client.get("/api/health", headers={"Origin": "http://evil.example"})
    check(
        "CORS rejects unknown origin",
        denied.headers.get("access-control-allow-origin") is None,
        denied.headers.get("access-control-allow-origin"),
    )

    # --- history ----------------------------------------------------------
    response = client.get("/api/analysis-history", params={"limit": 5, "offset": 0})
    payload = response.json()
    check("history list returns 200", response.status_code == 200, response.status_code)
    check("history list has items array", isinstance(payload.get("items"), list), payload.keys())

    response = client.get("/api/analysis-history/does-not-exist")
    check("unknown history id returns 404", response.status_code == 404, response.status_code)

    # --- stats / indicators (EF-002, EF-008) ------------------------------
    response = client.get("/api/stats/summary")
    summary = response.json()
    check("stats summary returns 200", response.status_code == 200, response.status_code)
    check(
        "stats summary has expected keys",
        all(key in summary for key in ("total", "by_risk", "by_verdict", "high_risk_count")),
        summary.keys(),
    )

    response = client.get("/api/indicators", params={"limit": 5})
    indicators = response.json()
    check("indicators returns 200", response.status_code == 200, response.status_code)
    check("indicators has items/count", "items" in indicators and "count" in indicators, indicators.keys())

    response = client.get("/api/indicators", params={"indicator_type": "bogus"})
    check("invalid indicator_type returns 400", response.status_code == 400, response.status_code)

    # --- report export (EF-006) ------------------------------------------
    response = client.get("/api/reports/export.csv")
    check("csv export returns 200", response.status_code == 200, response.status_code)
    check("csv export media type", response.headers.get("content-type", "").startswith("text/csv"), response.headers.get("content-type"))
    check("csv export has header row", response.text.splitlines()[0].startswith("analysis_id,"), response.text[:80])
    check(
        "csv export has attachment disposition",
        "attachment" in response.headers.get("content-disposition", ""),
        response.headers.get("content-disposition"),
    )

    response = client.get("/api/reports/export.csv", params={"date_from": "notadate"})
    check("invalid date_from returns 400", response.status_code == 400, response.status_code)

    response = client.get("/api/reports/export.csv", params={"risk_level": "bogus"})
    check("invalid risk_level returns 400", response.status_code == 400, response.status_code)

    response = client.get("/api/reports/export.csv", params={"risk_level": "critical,high"})
    check("multi risk_level export accepted", response.status_code == 200, response.status_code)

    # --- upload validation -----------------------------------------------
    response = client.post("/api/analyze-email", files={"file": ("note.txt", b"hello", "text/plain")})
    check("non-.eml upload returns 400", response.status_code == 400, response.status_code)

    response = client.post("/api/analyze-email", files={"file": ("empty.eml", b"", "message/rfc822")})
    check("empty .eml returns 400", response.status_code == 400, response.status_code)

    response = client.post("/api/analyze-email")
    check("missing file returns 422", response.status_code == 422, response.status_code)

    # --- intel validation -------------------------------------------------
    response = client.get("/api/ip-intelligence/not-an-ip")
    check("invalid IP returns 400", response.status_code == 400, response.status_code)

    response = client.get("/api/domain-intelligence/not a domain")
    check("invalid domain returns 400", response.status_code == 400, response.status_code)

    # --- text analysis validation + honest 503 without a key (EF-004) -----
    response = client.post("/api/analyze-text", json={"text": ""})
    check("empty analyze-text returns 422", response.status_code == 422, response.status_code)

    response = client.post("/api/analyze-text", json={"text": "Please verify your account immediately."})
    check("analyze-text without API key returns 503", response.status_code == 503, response.status_code)
    check(
        "503 explains missing AI configuration",
        "GROQ_API_KEY" in response.json().get("detail", ""),
        response.json(),
    )

    # --- social engineering validation (EF-003) ---------------------------
    response = client.post("/api/analyze-social-engineering", json={"subject": "", "body": ""})
    check("empty social body returns 422", response.status_code == 422, response.status_code)

    response = client.post("/api/analyze-social-engineering", json={"subject": "hi", "body": "act now or else"})
    check("social without API key returns 503", response.status_code == 503, response.status_code)

    # --- oversized upload (EF-015) ---------------------------------------
    big = b"x" * (10 * 1024 * 1024 + 1)
    response = client.post("/api/analyze-email", files={"file": ("big.eml", big, "message/rfc822")})
    check("oversized upload returns 413", response.status_code == 413, response.status_code)

    print()
    print(f"--- {PASS_COUNT} passed, {FAIL_COUNT} failed ---")
    if FAIL_COUNT:
        sys.exit(1)
    print("--- ALL API INTEGRATION TESTS PASSED ---")


if __name__ == "__main__":
    main()
