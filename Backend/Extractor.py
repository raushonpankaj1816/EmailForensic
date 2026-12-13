from pathlib import Path

try:
    from Email_parser import parse_email
    from Mlanalysis.extract_feature import extract_features
except ImportError:
    from Backend.Email_parser import parse_email
    from Backend.Mlanalysis.extract_feature import extract_features


def extract_feature_vector(email_data: dict) -> list:
    """
    Extracts ordered 12-element numerical feature vector for the ML model.
    """
    features = extract_features(email_data)
    return [
        features["url_count"],
        features["ip_url_count"],
        features["suspicious_tld_count"],
        features["long_url_count"],
        features["urgent_count"],
        features["credential_count"],
        features["threat_count"],
        features["reply_to_mismatch"],
        features["attachment_count"],
        features["suspicious_attachment_count"],
        features["text_length"],
        features["exclamation_count"],
    ]


if __name__ == "__main__":
    base_dir = Path(__file__).resolve().parent
    file_path = base_dir / "Requirement" / "Email.eml"

    email_data = parse_email(file_path)
    feature_values = extract_feature_vector(email_data)
    print("Feature vector:", feature_values)
