import json
import logging
import os
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import mysql.connector
from mysql.connector import Error as MySQLError

logger = logging.getLogger(__name__)


def get_mysql_config() -> Dict[str, Any]:
    return {
        "host": os.getenv("MYSQL_HOST", "localhost"),
        "port": int(os.getenv("MYSQL_PORT", "3306")),
        "database": os.getenv("MYSQL_DATABASE", "emailforensic"),
        "user": os.getenv("MYSQL_USER", "root"),
        "password": os.getenv("MYSQL_PASSWORD", ""),
        "autocommit": True,
        "charset": "utf8mb4",
        "use_pure": True,
    }


def get_connection():
    return mysql.connector.connect(**get_mysql_config())


def ensure_database() -> None:
    config = get_mysql_config()
    server_config = {key: value for key, value in config.items() if key != "database"}

    connection = mysql.connector.connect(**server_config)
    try:
        with connection.cursor() as cursor:
            cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{config['database']}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
    finally:
        connection.close()


def initialize_database() -> None:
    ensure_database()
    connection = get_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS email_analyses (
                    id BIGINT NOT NULL AUTO_INCREMENT,
                    analysis_id VARCHAR(64) NOT NULL,
                    file_name VARCHAR(255) NULL,
                    sender_email VARCHAR(255) NULL,
                    sender_domain VARCHAR(255) NULL,
                    subject VARCHAR(500) NULL,
                    message_id VARCHAR(255) NULL,
                    risk_level VARCHAR(32) NULL,
                    threat_score INT DEFAULT 0,
                    safe_score INT DEFAULT 0,
                    phishing_verdict VARCHAR(64) NULL,
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    result_snapshot JSON NOT NULL,
                    PRIMARY KEY (id),
                    UNIQUE KEY uq_analysis_id (analysis_id),
                    KEY idx_email_analyses_created_at (created_at),
                    KEY idx_email_analyses_risk_level (risk_level)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS analysis_indicators (
                    id BIGINT NOT NULL AUTO_INCREMENT,
                    analysis_id VARCHAR(64) NOT NULL,
                    indicator_type VARCHAR(32) NOT NULL,
                    indicator_value VARCHAR(500) NOT NULL,
                    normalized_value VARCHAR(500) NULL,
                    is_high_risk TINYINT(1) DEFAULT 0,
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (id),
                    KEY idx_analysis_indicators_analysis_id (analysis_id),
                    KEY idx_analysis_indicators_type (indicator_type),
                    CONSTRAINT fk_analysis_indicators_analysis
                        FOREIGN KEY (analysis_id) REFERENCES email_analyses(analysis_id)
                        ON DELETE CASCADE ON UPDATE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """
            )
    finally:
        connection.close()


def _safe_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _sanitize_attachments(value: Any) -> Any:
    if isinstance(value, list):
        sanitized = []
        for item in value:
            if isinstance(item, dict):
                sanitized_item = {}
                for key, inner_value in item.items():
                    if key.lower() in {"content", "data", "raw_content", "body", "bytes"}:
                        continue
                    sanitized_item[key] = inner_value
                sanitized.append(sanitized_item)
            else:
                sanitized.append(str(item))
        return sanitized
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if key.lower() in {"content", "data", "raw_content", "body", "bytes"}:
                continue
            cleaned[key] = item
        return cleaned
    return value


def _sanitize_snapshot(response: Dict[str, Any]) -> Dict[str, Any]:
    sanitized = json.loads(json.dumps(response, default=str))

    parsed_email = sanitized.get("parsed_email") or {}
    if isinstance(parsed_email, dict):
        for key in ["body", "bcc", "raw_mime", "raw_email", "full_content"]:
            parsed_email.pop(key, None)

        attachments = parsed_email.get("attachments")
        if attachments is not None:
            parsed_email["attachments"] = _sanitize_attachments(attachments)

        if "authentication" in parsed_email and isinstance(parsed_email["authentication"], dict):
            for key in ["dkim", "spf", "dmarc"]:
                parsed_email["authentication"].pop(key, None) if isinstance(parsed_email["authentication"], dict) else None

    return sanitized


def _normalize_indicator(value: Any) -> Optional[str]:
    cleaned = _safe_text(value)
    if cleaned is None:
        return None
    return cleaned.lower()


def _extract_email_candidates(value: Any) -> List[str]:
    if value is None:
        return []

    if isinstance(value, (list, tuple, set)):
        candidates = []
        for item in value:
            candidates.extend(_extract_email_candidates(item))
        return candidates

    text = _safe_text(value)
    if not text:
        return []

    normalized = text.strip().strip("<>").strip()
    if "@" in normalized:
        matches = re.findall(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}", normalized)
        if matches:
            return [match.strip().lower() for match in matches]

    matches = re.findall(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}", text)
    return [match.strip().lower() for match in matches]


def _extract_sender_email(value: Any) -> Optional[str]:
    if value is None:
        return None

    text = _safe_text(value)
    if not text:
        return None

    matches = _extract_email_candidates(text)
    if matches:
        return matches[0]

    cleaned = text.replace("<", " ").replace(">", " ").strip()
    match = re.search(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}", cleaned)
    if not match:
        return None
    return match.group(0).lower()


def _extract_domain_from_email(value: Any) -> Optional[str]:
    email_value = _extract_sender_email(value)
    if not email_value or "@" not in email_value:
        return None
    return email_value.split("@", 1)[1].lower().strip("<>").strip()


def _extract_indicators(parsed_email: Dict[str, Any], risk_level: Optional[str] = None) -> List[Dict[str, Any]]:
    indicators: List[Dict[str, Any]] = []
    seen = set()
    is_high_risk = str(risk_level or "").lower() in {"high", "critical"}

    def append_entry(indicator_type: str, value: Any, normalized: Optional[str] = None, is_indicator_high_risk: bool = False) -> None:
        if value is None:
            return
        text_value = _safe_text(value)
        if text_value is None:
            return

        key = (indicator_type, (normalized or text_value).lower())
        if key in seen:
            return
        seen.add(key)

        indicator = {
            "indicator_type": indicator_type,
            "indicator_value": text_value,
            "normalized_value": (normalized or text_value).lower(),
            "is_high_risk": 1 if is_indicator_high_risk else 0,
        }
        indicators.append(indicator)

    sender = parsed_email.get("from")
    sender_email = _extract_sender_email(sender)
    if sender_email:
        append_entry("email", sender_email, _normalize_indicator(sender_email), is_high_risk)
        sender_domain = _extract_domain_from_email(sender)
        if sender_domain:
            append_entry("domain", sender_domain, sender_domain.lower(), is_high_risk)

    reply_to = parsed_email.get("reply_to")
    reply_email = _extract_sender_email(reply_to)
    if reply_email:
        append_entry("email", reply_email, _normalize_indicator(reply_email), is_high_risk)
        reply_domain = _extract_domain_from_email(reply_to)
        if reply_domain:
            append_entry("domain", reply_domain, reply_domain.lower(), is_high_risk)

    for raw_url in parsed_email.get("urls") or []:
        url_text = _safe_text(raw_url)
        if not url_text:
            continue
        append_entry("url", url_text, url_text.lower(), is_high_risk)
        try:
            hostname = urlsplit(url_text).hostname
            if hostname:
                append_entry("domain", hostname, hostname.lower(), is_high_risk)
        except ValueError:
            pass

        for match in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", url_text):
            append_entry("ip", match, match.lower(), is_high_risk)

    recipient_values = []
    for key in ("to", "cc", "bcc"):
        recipient_values.extend(_extract_email_candidates(parsed_email.get(key)))

    for email_address in recipient_values:
        append_entry("email", email_address, _normalize_indicator(email_address), is_high_risk)

    return indicators


def persist_analysis_record(response: Dict[str, Any]) -> Optional[str]:
    config = get_mysql_config()
    if not config.get("database"):
        logger.warning("MySQL database name is not configured; skipping history persistence.")
        return None

    sanitized = _sanitize_snapshot(response)
    parsed_email = sanitized.get("parsed_email") or {}
    detection_result = sanitized.get("detection_result") or {}
    phishing_result = sanitized.get("phishing_result") or {}

    sender_email = _extract_sender_email(parsed_email.get("from"))
    sender_domain = _extract_domain_from_email(parsed_email.get("from"))

    analysis_id = os.urandom(8).hex()
    file_name = _safe_text(response.get("file_name")) or "unknown.eml"
    subject = _safe_text(parsed_email.get("subject"))
    message_id = _safe_text(parsed_email.get("message_id"))
    risk_level = _safe_text(detection_result.get("risk_level"))
    threat_score = int(detection_result.get("threat_score") or 0)
    safe_score = int(detection_result.get("safe_score") or 0)
    phishing_verdict = _safe_text(phishing_result.get("verdict"))
    is_high_risk = str(risk_level or "").lower() in {"high", "critical"}

    connection = None
    try:
        connection = get_connection()
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO email_analyses (
                    analysis_id, file_name, sender_email, sender_domain,
                    subject, message_id, risk_level, threat_score, safe_score,
                    phishing_verdict, created_at, result_snapshot
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW(), %s)
                """,
                (
                    analysis_id,
                    file_name,
                    sender_email,
                    sender_domain,
                    subject,
                    message_id,
                    risk_level,
                    threat_score,
                    safe_score,
                    phishing_verdict,
                    json.dumps(sanitized, ensure_ascii=False),
                ),
            )

            for entry in _extract_indicators(parsed_email, risk_level=risk_level):
                cursor.execute(
                    """
                    INSERT INTO analysis_indicators (
                        analysis_id, indicator_type, indicator_value,
                        normalized_value, is_high_risk, created_at
                    ) VALUES (%s, %s, %s, %s, %s, NOW())
                    """,
                    (
                        analysis_id,
                        entry["indicator_type"],
                        entry["indicator_value"],
                        entry["normalized_value"],
                        entry["is_high_risk"],
                    ),
                )
    except MySQLError as exc:
        logger.exception("MySQL persistence failed for email analysis: %s", exc)
        return None
    finally:
        if connection is not None and connection.is_connected():
            connection.close()

    return analysis_id


def fetch_analysis_history(limit: int = 50, offset: int = 0, risk_level: Optional[str] = None) -> List[Dict[str, Any]]:
    connection = get_connection()
    try:
        with connection.cursor(dictionary=True) as cursor:
            query = """
                SELECT id, analysis_id, file_name, sender_email, sender_domain, subject,
                       message_id, risk_level, threat_score, safe_score, phishing_verdict,
                       created_at
                FROM email_analyses
            """
            params: List[Any] = []

            if risk_level:
                query += " WHERE risk_level = %s"
                params.append(risk_level)

            query += " ORDER BY created_at DESC LIMIT %s OFFSET %s"
            params.extend([limit, offset])
            cursor.execute(query, params)
            return cursor.fetchall()
    except MySQLError as exc:
        logger.exception("Failed to fetch analysis history: %s", exc)
        return []
    finally:
        if connection.is_connected():
            connection.close()


def fetch_analysis_by_id(analysis_id: str) -> Optional[Dict[str, Any]]:
    connection = get_connection()
    try:
        with connection.cursor(dictionary=True) as cursor:
            cursor.execute(
                """
                SELECT id, analysis_id, file_name, sender_email, sender_domain, subject,
                       message_id, risk_level, threat_score, safe_score,
                       phishing_verdict, created_at, result_snapshot
                FROM email_analyses
                WHERE analysis_id = %s
                LIMIT 1
                """,
                (analysis_id,),
            )
            row = cursor.fetchone()
            if row is None:
                return None

            if isinstance(row.get("result_snapshot"), str):
                row["result_snapshot"] = json.loads(row["result_snapshot"])
            return row
    except MySQLError as exc:
        logger.exception("Failed to fetch analysis by ID %s: %s", analysis_id, exc)
        return None
    finally:
        if connection.is_connected():
            connection.close()


def summarize_analyses() -> Dict[str, Any]:
    """
    Aggregate counters for the dashboard/reports pages (EF-002, EF-006).
    Computed in SQL so correctness does not depend on client-side pagination.
    """
    connection = get_connection()
    try:
        with connection.cursor(dictionary=True) as cursor:
            cursor.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN risk_level = 'critical' THEN 1 ELSE 0 END) AS critical,
                    SUM(CASE WHEN risk_level = 'high' THEN 1 ELSE 0 END) AS high,
                    SUM(CASE WHEN risk_level = 'medium' THEN 1 ELSE 0 END) AS medium,
                    SUM(CASE WHEN risk_level = 'low' THEN 1 ELSE 0 END) AS low,
                    SUM(CASE WHEN phishing_verdict = 'PHISHING EMAIL' THEN 1 ELSE 0 END) AS phishing,
                    MAX(created_at) AS last_analysis_at
                FROM email_analyses
                """
            )
            row = cursor.fetchone() or {}

            cursor.execute(
                """
                SELECT phishing_verdict AS verdict, COUNT(*) AS count
                FROM email_analyses
                WHERE phishing_verdict IS NOT NULL
                GROUP BY phishing_verdict
                """
            )
            verdict_rows = cursor.fetchall()
    except MySQLError as exc:
        logger.exception("Failed to build analysis summary: %s", exc)
        raise
    finally:
        if connection.is_connected():
            connection.close()

    def _as_int(value: Any) -> int:
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0

    by_risk = {
        "critical": _as_int(row.get("critical")),
        "high": _as_int(row.get("high")),
        "medium": _as_int(row.get("medium")),
        "low": _as_int(row.get("low")),
        "unknown": _as_int(row.get("total"))
        - _as_int(row.get("critical"))
        - _as_int(row.get("high"))
        - _as_int(row.get("medium"))
        - _as_int(row.get("low")),
    }
    by_verdict = {
        str(entry.get("verdict")): _as_int(entry.get("count")) for entry in verdict_rows
    }

    high_risk_count = by_risk["critical"] + by_risk["high"]
    phishing_count = by_verdict.get("PHISHING EMAIL", 0)

    return {
        "total": _as_int(row.get("total")),
        "by_risk": by_risk,
        "by_verdict": by_verdict,
        "high_risk_count": high_risk_count,
        "threats_detected": by_risk["critical"] + by_risk["high"] + by_risk["medium"],
        "phishing_count": phishing_count,
        "safe_count": by_verdict.get("LEGITIMATE EMAIL", 0),
        "last_analysis_at": row.get("last_analysis_at"),
    }


def fetch_indicators(limit: int = 50, indicator_type: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Recent indicators of compromise joined with their parent analysis
    (EF-008: feeds the Threat Intelligence 'Known Indicators' table).
    """
    connection = get_connection()
    try:
        with connection.cursor(dictionary=True) as cursor:
            query = """
                SELECT i.indicator_type, i.indicator_value, i.normalized_value,
                       i.is_high_risk, i.created_at,
                       a.risk_level, a.phishing_verdict, a.analysis_id, a.subject
                FROM analysis_indicators i
                JOIN email_analyses a ON a.analysis_id = i.analysis_id
            """
            params: List[Any] = []
            if indicator_type:
                query += " WHERE i.indicator_type = %s"
                params.append(indicator_type)
            query += " ORDER BY i.created_at DESC LIMIT %s"
            params.append(limit)
            cursor.execute(query, params)
            return cursor.fetchall()
    except MySQLError as exc:
        logger.exception("Failed to fetch indicators: %s", exc)
        raise
    finally:
        if connection.is_connected():
            connection.close()


def fetch_history_for_export(
    risk_levels: Optional[List[str]] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Rows for CSV report export (EF-006). Dates are 'YYYY-MM-DD' strings and
    risk_levels is a list such as ['critical', 'high'].
    """
    connection = get_connection()
    try:
        with connection.cursor(dictionary=True) as cursor:
            query = """
                SELECT analysis_id, file_name, sender_email, sender_domain, subject,
                       risk_level, threat_score, safe_score, phishing_verdict, created_at
                FROM email_analyses
            """
            conditions: List[str] = []
            params: List[Any] = []

            if risk_levels:
                placeholders = ", ".join(["%s"] * len(risk_levels))
                conditions.append(f"risk_level IN ({placeholders})")
                params.extend(risk_levels)
            if date_from:
                conditions.append("created_at >= %s")
                params.append(date_from)
            if date_to:
                conditions.append("created_at < DATE_ADD(%s, INTERVAL 1 DAY)")
                params.append(date_to)

            if conditions:
                query += " WHERE " + " AND ".join(conditions)
            query += " ORDER BY created_at DESC"

            cursor.execute(query, params)
            return cursor.fetchall()
    except MySQLError as exc:
        logger.exception("Failed to fetch history for export: %s", exc)
        raise
    finally:
        if connection.is_connected():
            connection.close()
