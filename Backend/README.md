# EmailForensic — Backend

FastAPI service powering the MailShield AI frontend: email forensics, ML phishing
detection, social-engineering analysis, IP/domain intelligence, and the
MySQL-backed analysis history.

## Run

```powershell
cd Backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt      # or: uv sync (uv.lock is kept in sync)
copy .env.example .env               # fill GROQ_API_KEY + MySQL credentials
uvicorn main:app --host 127.0.0.1 --port 8000
```

On startup the app idempotently creates its MySQL schema (`initialize_database()`),
so no manual migration step is required.

## Configuration (`.env`)

| Variable | Purpose |
|---|---|
| `GROQ_API_KEY` | Enables the three LLM analysis calls. Absent/empty → analysis endpoints return `503` with a clear message. |
| `GROQ_MODEL` | Groq model name used by the engines. |
| `MYSQL_HOST` / `MYSQL_PORT` / `MYSQL_DATABASE` / `MYSQL_USER` / `MYSQL_PASSWORD` | MySQL connection for analysis history. |
| `CORS_ORIGINS` | Optional comma-separated allowed origins (default: localhost/127.0.0.1 on ports 5173 and 5174). |

**Never commit `.env`.** It is gitignored; only `.env.example` (placeholders) is tracked.

## Tests

```powershell
python test_phase1.py            # fixture/ML/engine unit tests — offline, no API usage
python test_api_integration.py   # API validation + integration tests — offline, in-process
```

Both suites are deterministic: they blank `GROQ_API_KEY` in-process so no real
Groq requests are made. Live LLM behaviour is verified separately end-to-end.

## Notes

- The service has **no authentication** — run it on loopback only (`127.0.0.1`).
- Uploads are capped at 10 MB (`413` beyond that); LLM calls use a 90 s timeout
  with 2 retries so requests cannot hang indefinitely.
- External providers: `ipapi.co` (IP intel, free tier rate limits), `dns.google`
  and `rdap.org` (domain intel).
- Full project setup and API table: see the root `README.md`.
