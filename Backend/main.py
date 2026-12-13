import json
import logging
import os
import re
import sys
from ipaddress import ip_address
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from dotenv import load_dotenv
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from database import (
    fetch_analysis_by_id,
    fetch_analysis_history,
    fetch_history_for_export,
    fetch_indicators,
    get_connection,
    initialize_database,
    persist_analysis_record,
    summarize_analyses,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("emailforensic")

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

load_dotenv(BACKEND_DIR / ".env")

try:
    from Email_parser import parse_email
    from Detection_engine import analyze_email_detection
    from Phishing import analyze_phishing
    from Social_Engineering import analyze_social_engineering
except ImportError:
    from Backend.Email_parser import parse_email
    from Backend.Detection_engine import analyze_email_detection
    from Backend.Phishing import analyze_phishing
    from Backend.Social_Engineering import analyze_social_engineering

app = FastAPI(title="EmailForensic Backend")

try:
    initialize_database()
except Exception as exc:  # pragma: no cover - initialization should fail gracefully
    print(f"Warning: MySQL initialization failed during startup: {exc}")

# EF-001: the Vite dev server defaults to port 5173 while older configs used 5174.
# Origins are configurable via CORS_ORIGINS (comma-separated) without exposing secrets.
_DEFAULT_CORS_ORIGINS = [
    f"http://localhost:{port}" for port in (5173, 5174)
] + [
    f"http://127.0.0.1:{port}" for port in (5173, 5174)
]
_configured_origins = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", "").split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_configured_origins or _DEFAULT_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # EF-015: cap .eml uploads at 10 MB
URL_PATTERN = re.compile(r'https?://[^\s<>"\']+')


def _safe_error_detail(exc: Exception, prefix: str) -> str:
    """EF-019: log the full traceback server-side, return a truncated message."""
    logger.exception("%s: %s", prefix, exc)
    message = str(exc).strip().replace("\n", " ")
    if len(message) > 300:
        message = message[:300] + "..."
    return f"{prefix} ({type(exc).__name__}): {message}" if message else f"{prefix} ({type(exc).__name__})"


class TextAnalysisRequest(BaseModel):
    """Payload for analysing pasted email text instead of an uploaded .eml file."""

    text: str = Field(min_length=1, max_length=200_000)
    subject: str = Field(default="", max_length=1000)


class SocialEngineeringRequest(BaseModel):
    subject: str = Field(default="", max_length=1000)
    body: str = Field(min_length=1, max_length=200_000)


def _risk_level_for_ip_payload(payload):
    security = payload.get("security") or {}
    risk_score = 0

    if payload.get("proxy") or security.get("proxy"):
        risk_score += 3
    if payload.get("hosting") or security.get("hosting"):
        risk_score += 2
    if payload.get("vpn") or security.get("vpn"):
        risk_score += 2
    if payload.get("tor") or security.get("tor"):
        risk_score += 3
    if payload.get("mobile"):
        risk_score += 1

    if risk_score >= 6:
        return "high"
    if risk_score >= 3:
        return "medium"
    return "low"


def _lookup_ip_intelligence(ip_value):
    normalized_ip = str(ip_address(ip_value))
    request = Request(
        f"https://ipapi.co/{normalized_ip}/json/",
        headers={"User-Agent": "EmailForensic/1.0"},
    )

    try:
        with urlopen(request, timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        # EF-017: free-tier providers rate limit aggressively; surface it clearly.
        if exc.code == 429:
            raise RuntimeError(
                "The IP intelligence provider rate limit was reached (HTTP 429). "
                "Please wait a moment and retry."
            ) from exc
        raise RuntimeError(
            f"The IP intelligence provider returned HTTP {exc.code}. Please retry shortly."
        ) from exc
    except (URLError, ValueError, TimeoutError) as exc:
        raise RuntimeError(f"Failed to query IP intelligence provider: {exc}") from exc

    if payload.get("error") or payload.get("status") == "fail":
        detail = payload.get("reason") or payload.get("message") or "No data available for the provided IP."
        raise RuntimeError(detail)

    security = payload.get("security") or {}
    latitude = payload.get("latitude")
    longitude = payload.get("longitude")

    threat_rating = _risk_level_for_ip_payload(payload)
    map_url = None
    if latitude is not None and longitude is not None:
        map_url = f"https://www.google.com/maps?q={latitude},{longitude}&z=6&output=embed"

    return {
        "ip": normalized_ip,
        "status": "online",
        "threat_rating": threat_rating,
        "ip_type": "IPv6" if ip_address(normalized_ip).version == 6 else "IPv4",
        "continent": payload.get("continent_code") or "Unknown",
        "country": payload.get("country_name") or payload.get("country") or "Unknown",
        "region": payload.get("region") or payload.get("region_code") or "Unknown",
        "city": payload.get("city") or "Unknown",
        "postal_code": payload.get("postal") or "Unknown",
        "latitude": latitude,
        "longitude": longitude,
        "timezone": payload.get("timezone") or "Unknown",
        "isp": payload.get("org") or payload.get("isp") or "Unknown",
        "organization": payload.get("org") or payload.get("isp") or "Unknown",
        "asn": payload.get("asn") or "Unknown",
        "as_name": payload.get("as_name") or "Unknown",
        "proxy": bool(payload.get("proxy") or security.get("proxy")),
        "hosting": bool(payload.get("hosting") or security.get("hosting")),
        "vpn": bool(payload.get("vpn") or security.get("vpn")),
        "tor_exit_node": bool(payload.get("tor") or security.get("tor")),
        "map_url": map_url,
        "country_code": payload.get("country_code") or "Unknown",
        "asn_org": payload.get("asn") or "Unknown",
    }


def _normalize_domain_input(value):
    candidate = (value or "").strip().lower().rstrip(".")
    if not candidate:
        return ""

    if "://" in candidate:
        parsed = urlsplit(candidate)
        candidate = parsed.netloc or parsed.path
    candidate = candidate.replace("[", "").replace("]", "")
    candidate = candidate.split("/")[0].split("?")[0].split("#")[0].split(":")[0]
    return candidate


def _is_safe_domain(domain_value):
    domain = _normalize_domain_input(domain_value)
    if not domain or len(domain) > 253:
        return False
    if domain in {"localhost", "localdomain"}:
        return False
    if domain.startswith(".") or domain.endswith("."):
        return False
    try:
        ip_address(domain)
        return False
    except ValueError:
        pass

    labels = domain.split(".")
    if len(labels) < 2:
        return False

    for label in labels:
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not re.fullmatch(r"[A-Za-z0-9-]+", label):
            return False

    return True


def _fetch_json(url, timeout=10):
    request = Request(url, headers={"User-Agent": "EmailForensic/1.0"})
    with urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _lookup_dns_records(domain):
    records = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": []}
    for record_type in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            payload = _fetch_json(f"https://dns.google/resolve?name={quote(domain)}&type={record_type}", timeout=8)
        except (HTTPError, URLError, ValueError, TimeoutError):
            continue

        for answer in payload.get("Answer", []):
            if isinstance(answer, dict):
                data = answer.get("data")
                if data is not None:
                    records[record_type].append(str(data).rstrip("."))

        if record_type == "MX":
            for answer in payload.get("Answer", []):
                if isinstance(answer, dict):
                    data = answer.get("data")
                    if data:
                        try:
                            priority, target = data.split(" ", 1)
                            records["MX"].append({"priority": int(priority), "target": target.rstrip(".")})
                        except ValueError:
                            records["MX"].append({"target": data.rstrip(".")})

    return records


def _lookup_rdap(domain):
    rdap_url = f"https://rdap.org/domain/{domain}"
    try:
        payload = _fetch_json(rdap_url, timeout=10)
    except (HTTPError, URLError, ValueError, TimeoutError):
        return {"status": "unavailable", "details": "RDAP metadata was not available for this domain."}

    entities = payload.get("entities") or []
    registrar = None
    for entity in entities:
        roles = [str(role).lower() for role in entity.get("roles", [])]
        if "registrar" in roles or "billing" in roles:
            registrar = entity.get("handle") or entity.get("vcardArray") or entity.get("name") or "Unknown"
            break

    events = payload.get("events") or []
    registration_date = None
    expire_date = None
    updated_date = None
    for event in events:
        action = str(event.get("eventAction", "")).lower()
        if action == "registration":
            registration_date = event.get("eventDate")
        elif action == "expiration":
            expire_date = event.get("eventDate")
        elif action == "last changed":
            updated_date = event.get("eventDate")

    nameservers = [name.get("ldhName") or name.get("handle") or name.get("name") for name in (payload.get("nameservers") or [])]

    return {
        "status": payload.get("status") or "unknown",
        "registrar": registrar,
        "registration_date": registration_date,
        "updated_date": updated_date,
        "expiration_date": expire_date,
        "nameservers": nameservers,
        "raw_rdap": payload,
    }


@app.get("/api/health")
def health_check():
    """Liveness plus non-secret capability flags used by the dashboard/settings UI."""
    ai_configured = bool(os.getenv("GROQ_API_KEY"))

    database_status = "ok"
    try:
        connection = get_connection()
        connection.close()
    except Exception as exc:  # pragma: no cover - reported, never raises
        logger.warning("Health check: database unreachable: %s", exc)
        database_status = "unavailable"

    return {
        "status": "ok",
        "service": "EmailForensic backend",
        "message": "Backend is running.",
        "ai_configured": ai_configured,
        "database": database_status,
    }


@app.get("/api/ip-intelligence/{ip}")
def ip_intelligence(ip: str):
    try:
        ip_address(ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IP address: {ip}") from exc

    try:
        return _lookup_ip_intelligence(ip)
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.get("/api/domain-intelligence/{domain}")
def domain_intelligence(domain: str):
    normalized_domain = _normalize_domain_input(domain)
    if not _is_safe_domain(normalized_domain):
        raise HTTPException(status_code=400, detail=f"Invalid domain: {domain}")

    dns_records = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": []}
    status = "ok"
    error_message = None

    try:
        dns_records = _lookup_dns_records(normalized_domain)
    except Exception as exc:  # pragma: no cover - external lookup safety
        status = "warning"
        error_message = str(exc)

    try:
        rdap_data = _lookup_rdap(normalized_domain)
    except Exception as exc:  # pragma: no cover - external lookup safety
        rdap_data = {"status": "unavailable", "details": str(exc)}

    nameservers = dns_records.get("NS", [])
    if not nameservers and rdap_data.get("nameservers"):
        nameservers = rdap_data["nameservers"]

    return {
        "domain": normalized_domain,
        "status": status,
        "http_status": "ok" if status == "ok" else "warning",
        "lookup_status": "healthy" if status == "ok" else "warning",
        "dns_records": dns_records,
        "nameservers": nameservers,
        "rdap": rdap_data,
        "registration_date": rdap_data.get("registration_date"),
        "registrar": rdap_data.get("registrar"),
        "lookup_error": error_message,
        "notes": "Domain intelligence provides infrastructure metadata only and should not be used to infer exact attacker identity or physical location.",
    }


def _build_text_parsed_email(text: str, subject: str) -> dict:
    """Shape pasted text like a parsed .eml so every engine can consume it (EF-004)."""
    return {
        "from": None,
        "to": None,
        "cc": None,
        "bcc": None,
        "subject": subject or None,
        "date": None,
        "reply_to": None,
        "return_path": None,
        "message_id": None,
        "received": [],
        "Content-type": "text/plain",
        "mime-version": None,
        "authentication": {"spf": ["none"], "dkim": ["none"], "dmarc": ["none"]},
        "body": text,
        "urls": URL_PATTERN.findall(text),
        "attachments": [],
    }


def _run_full_analysis(parsed_email: dict, file_name: str) -> dict:
    """
    Runs detection, ML phishing, and social-engineering analysis and persists
    the result. Shared by the .eml upload and pasted-text endpoints so both
    return an identical response shape.
    """
    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        raise HTTPException(
            status_code=503,
            detail="AI analysis is not configured. Set GROQ_API_KEY in the backend environment before calling this endpoint.",
        )

    subject = parsed_email.get("subject") or ""
    body = parsed_email.get("body") or ""

    try:
        detection_result = analyze_email_detection(email_data=parsed_email, api_key=api_key)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=_safe_error_detail(exc, "Detection analysis failed")) from exc

    try:
        phishing_result = analyze_phishing(parsed_email, api_key=api_key)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=_safe_error_detail(exc, "Phishing analysis failed")) from exc

    try:
        social_result = analyze_social_engineering(subject, body, api_key=api_key)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=_safe_error_detail(exc, "Social engineering analysis failed")) from exc

    response = {
        "file_name": file_name,
        "parsed_email": {
            "from": parsed_email.get("from"),
            "to": parsed_email.get("to"),
            "cc": parsed_email.get("cc"),
            "bcc": parsed_email.get("bcc"),
            "subject": parsed_email.get("subject"),
            "date": parsed_email.get("date"),
            "reply_to": parsed_email.get("reply_to"),
            "return_path": parsed_email.get("return_path"),
            "message_id": parsed_email.get("message_id"),
            "received": parsed_email.get("received"),
            "content_type": parsed_email.get("Content-type"),
            "mime_version": parsed_email.get("mime-version"),
            "authentication": parsed_email.get("authentication"),
            "body": parsed_email.get("body"),
            "urls": parsed_email.get("urls"),
            "attachments": parsed_email.get("attachments"),
        },
        "detection_result": detection_result.model_dump() if hasattr(detection_result, "model_dump") else detection_result,
        "phishing_result": phishing_result,
        "social_engineering_result": social_result.model_dump() if hasattr(social_result, "model_dump") else social_result,
    }

    try:
        # EF-027: this helper already runs inside a threadpool (the endpoints
        # below wrap it with run_in_threadpool), so the blocking MySQL write
        # never touches the event loop — call it directly.
        response["analysis_id"] = persist_analysis_record(response)
    except Exception as exc:  # pragma: no cover - persistence must not break analysis
        logger.warning("History persistence failed: %s", exc)
        response["analysis_id"] = None

    return response


@app.post("/api/analyze-email")
async def analyze_email(file: UploadFile = File(...)):
    if file is None:
        raise HTTPException(status_code=400, detail="No email file was uploaded.")

    filename = (file.filename or "").lower()
    if not filename.endswith(".eml"):
        raise HTTPException(status_code=400, detail="Only .eml uploads are supported.")

    # EF-015: read at most one byte over the limit so oversized uploads are rejected
    # without buffering the whole body in memory.
    contents = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(contents) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Uploaded email file exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.",
        )
    if not contents:
        raise HTTPException(status_code=400, detail="Uploaded email file is empty.")

    try:
        parsed_email = parse_email(contents)
    except Exception as exc:  # thin API validation layer
        raise HTTPException(status_code=400, detail=_safe_error_detail(exc, "Failed to parse uploaded email")) from exc

    return await run_in_threadpool(_run_full_analysis, parsed_email, file.filename)


@app.post("/api/analyze-text")
async def analyze_text(request: TextAnalysisRequest):
    """
    Analyses pasted email text (subject + body) through the same three engines
    as the .eml upload. Powers the paste boxes in the dashboard and email
    analysis pages (EF-004).
    """
    parsed_email = _build_text_parsed_email(request.text.strip(), request.subject.strip())
    return await run_in_threadpool(_run_full_analysis, parsed_email, "pasted-text")


@app.post("/api/analyze-social-engineering")
async def analyze_social_engineering_endpoint(request: SocialEngineeringRequest):
    """Standalone social-engineering analysis for the Social Engineering page (EF-003)."""
    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        raise HTTPException(
            status_code=503,
            detail="AI analysis is not configured. Set GROQ_API_KEY in the backend environment before calling this endpoint.",
        )

    try:
        result = await run_in_threadpool(
            analyze_social_engineering,
            request.subject.strip(),
            request.body.strip(),
            api_key=api_key,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=_safe_error_detail(exc, "Social engineering analysis failed")) from exc

    return result.model_dump() if hasattr(result, "model_dump") else result


@app.get("/api/analysis-history")
def get_analysis_history(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    risk_level: str | None = Query(default=None, alias="risk_level"),
):
    try:
        rows = fetch_analysis_history(limit=limit, offset=offset, risk_level=risk_level)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=_safe_error_detail(exc, "Unable to fetch analysis history")) from exc

    return {"items": rows, "count": len(rows), "limit": limit, "offset": offset}


@app.get("/api/analysis-history/{analysis_id}")
def get_analysis_history_item(analysis_id: str):
    record = fetch_analysis_by_id(analysis_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Analysis record not found.")
    return record


@app.get("/api/stats/summary")
def get_stats_summary():
    """Aggregate counters for the dashboard and reports pages (EF-002, EF-006)."""
    try:
        return summarize_analyses()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=_safe_error_detail(exc, "Unable to build statistics summary")) from exc


@app.get("/api/indicators")
def get_indicators(
    limit: int = Query(default=50, ge=1, le=500),
    indicator_type: str | None = Query(default=None),
):
    """Stored indicators of compromise joined with their analysis (EF-008)."""
    if indicator_type and indicator_type not in {"email", "domain", "url", "ip"}:
        raise HTTPException(status_code=400, detail="indicator_type must be one of: email, domain, url, ip.")
    try:
        rows = fetch_indicators(limit=limit, indicator_type=indicator_type)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=_safe_error_detail(exc, "Unable to fetch indicators")) from exc

    return {"items": rows, "count": len(rows)}


@app.get("/api/reports/export.csv")
def export_reports_csv(
    risk_level: str | None = Query(default=None),
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
):
    """CSV export of analysis history for the Reports page (EF-006)."""
    import csv
    import io

    for label, value in (("date_from", date_from), ("date_to", date_to)):
        if value and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            raise HTTPException(status_code=400, detail=f"{label} must be formatted as YYYY-MM-DD.")

    # Comma-separated severity list, e.g. "critical,high"
    risk_levels = [level.strip().lower() for level in (risk_level or "").split(",") if level.strip()]
    invalid_levels = [level for level in risk_levels if level not in {"low", "medium", "high", "critical"}]
    if invalid_levels:
        raise HTTPException(
            status_code=400,
            detail="risk_level entries must be one of: low, medium, high, critical.",
        )

    try:
        rows = fetch_history_for_export(risk_levels=risk_levels, date_from=date_from, date_to=date_to)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=_safe_error_detail(exc, "Unable to export report data")) from exc

    buffer = io.StringIO()
    fieldnames = [
        "analysis_id",
        "file_name",
        "sender_email",
        "sender_domain",
        "subject",
        "risk_level",
        "threat_score",
        "safe_score",
        "phishing_verdict",
        "created_at",
    ]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({key: row.get(key) for key in fieldnames})

    return Response(
        content=buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="emailforensic_report.csv"'},
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=False)
