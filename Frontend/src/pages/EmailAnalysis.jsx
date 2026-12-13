import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { apiPost, apiPostForm } from "../api/client";
import "./EmailAnalysis.css";

function isValidIpv4(value) {
  if (typeof value !== "string") return false;

  const octets = value.split(".");
  if (octets.length !== 4) return false;

  return octets.every((octet) => {
    if (!/^\d+$/.test(octet)) return false;
    const numeric = Number(octet);
    return numeric >= 0 && numeric <= 255;
  });
}

function extractDomainCandidates(value) {
  if (typeof value !== "string") return [];

  const cleaned = value
    .toLowerCase()
    .replace(/\s+/g, "")
    .replace(/.*@/, "")
    .replace(/^[^a-z0-9.-]+/, "")
    .replace(/[^a-z0-9.-]+$/g, "");

  if (!cleaned || cleaned === "localhost") return [];

  const matches = (cleaned.match(/[a-z0-9.-]+\.[a-z]{2,63}/gi) || [])
    .filter((candidate) => {
      const lower = candidate.toLowerCase();
      return !/^\d+(\.\d+){3}$/.test(lower)
        && !lower.startsWith(".")
        && !lower.endsWith(".")
        && !lower.includes(":")
        && lower.includes(".");
    })
    .filter((candidate) => !candidate.split(".").some((label) => label.startsWith("-") || label.endsWith("-")));

  return matches.filter((candidate, index, arr) => arr.indexOf(candidate) === index);
}

function extractDomainsFromUrls(urls) {
  const detected = [];

  urls.forEach((urlValue) => {
    try {
      const parsed = new URL(urlValue);
      const hostname = parsed.hostname.toLowerCase();
      if (!hostname || hostname === "localhost") return;
      if (hostname.includes(":") || !/^([a-z0-9-]+\.)+[a-z]{2,63}$/i.test(hostname)) return;
      if (hostname.split(".").some((label) => label.startsWith("-") || label.endsWith("-"))) return;
      if (!detected.includes(hostname)) detected.push(hostname);
    } catch {
      extractDomainCandidates(urlValue).forEach((candidate) => {
        if (!detected.includes(candidate)) detected.push(candidate);
      });
    }
  });

  return detected;
}

function isPublicIpv4(value) {
  if (!isValidIpv4(value)) return false;

  const octets = value.split(".").map(Number);
  const ranges = [
    [[0, 0, 0, 0], [0, 255, 255, 255]],
    [[10, 0, 0, 0], [10, 255, 255, 255]],
    [[100, 64, 0, 0], [100, 127, 255, 255]],
    [[127, 0, 0, 0], [127, 255, 255, 255]],
    [[169, 254, 0, 0], [169, 254, 255, 255]],
    [[172, 16, 0, 0], [172, 31, 255, 255]],
    [[192, 0, 0, 0], [192, 0, 0, 255]],
    [[192, 0, 2, 0], [192, 0, 2, 255]],
    [[192, 88, 99, 0], [192, 88, 99, 255]],
    [[192, 168, 0, 0], [192, 168, 255, 255]],
    [[198, 18, 0, 0], [198, 19, 255, 255]],
    [[198, 51, 100, 0], [198, 51, 100, 255]],
    [[203, 0, 113, 0], [203, 0, 113, 255]],
    [[224, 0, 0, 0], [239, 255, 255, 255]],
    [[240, 0, 0, 0], [255, 255, 255, 255]],
  ];

  const inRange = (ip, start, end) =>
    octets.every((part, index) => part >= start[index] && part <= end[index]);

  return !ranges.some(([start, end]) => inRange(octets, start, end));
}

function extractPublicIpv4FromUrls(urls) {
  const found = [];

  urls.forEach((urlValue) => {
    const matches = urlValue.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];

    matches.forEach((candidate) => {
      if (isPublicIpv4(candidate) && !found.includes(candidate)) {
        found.push(candidate);
      }
    });
  });

  return found;
}

function EmailAnalysis() {
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [selectedFile, setSelectedFile] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  const parsedEmail = result?.parsed_email ?? {};
  const detectionResult = result?.detection_result ?? {};
  const phishingResult = result?.phishing_result ?? {};
  const socialEngineeringResult = result?.social_engineering_result ?? {};

  const threatScore = Number(detectionResult.threat_score ?? 0);
  const safeScore = Number(detectionResult.safe_score ?? 0);
  const riskLevel = detectionResult.risk_level ?? "Not available";
  const reasons = Array.isArray(detectionResult.reasons) ? detectionResult.reasons.filter(Boolean) : [];
  const phishingVerdict = phishingResult.verdict ?? "Not available";
  const phishingScore = Number(phishingResult.phishing_score ?? 0);
  const socialScore = Number(socialEngineeringResult.social_engineering_score ?? 0);
  const auth = parsedEmail.authentication ?? {};
  const urls = Array.isArray(parsedEmail.urls) ? parsedEmail.urls : [];
  const attachments = Array.isArray(parsedEmail.attachments) ? parsedEmail.attachments : [];
  const detectedIps = extractPublicIpv4FromUrls(urls);
  const domainCandidates = [
    ...urls,
    parsedEmail.from || "",
    parsedEmail.reply_to || "",
  ];
  const detectedDomains = Array.from(new Set(domainCandidates.flatMap((value) => extractDomainsFromUrls([value]))));

  const handleFileChange = (event) => {
    const file = event.target.files?.[0];

    if (!file) {
      setSelectedFile(null);
      return;
    }

    if (!file.name.toLowerCase().endsWith(".eml")) {
      setSelectedFile(null);
      setError("Please choose a valid .eml file.");
      return;
    }

    setSelectedFile(file);
    setError("");
  };

  const handleAnalyze = async () => {
    // EF-004: the Analyze button now honours both inputs — an uploaded .eml file
    // (primary flow) or pasted email text, which goes to /api/analyze-text.
    if (!selectedFile && !email.trim()) {
      setError("Select an .eml file or paste the email content before analyzing.");
      return;
    }

    setIsLoading(true);
    setError("");
    setResult(null);

    try {
      let payload;

      if (selectedFile) {
        const formData = new FormData();
        formData.append("file", selectedFile);
        payload = await apiPostForm("/api/analyze-email", formData);
      } else {
        payload = await apiPost("/api/analyze-text", { text: email });
      }

      setResult(payload);
    } catch (fetchError) {
      setError(fetchError.message || "Unable to reach the backend analysis service.");
    } finally {
      setIsLoading(false);
    }
  };

  const statusLabel = isLoading ? "ANALYZING" : result ? "ANALYSIS COMPLETE" : error ? "ERROR" : "WAITING FOR INPUT";
  const resultClassName = isLoading ? "loading" : error ? "danger" : result ? "success" : "";

  const renderWaitingState = () => (
    <div className="waiting-state">
      <div className="scanner-icon">⌁</div>
      <h3>{isLoading ? "Analyzing uploaded email..." : error ? "Analysis could not complete" : "No analysis results available yet"}</h3>
      <p>
        {error
          ? error
          : isLoading
            ? "The backend is processing the email and computing detection, phishing, and social-engineering results."
            : "Choose an .eml file or paste the email content above to begin inspection."}
      </p>
    </div>
  );

  const renderAnalysisContent = () => (
    <div className="analysis-content">
      <div className="risk-panel">
        <p className="risk-title">THREAT SCORE</p>
        <div className="risk-score">
          <strong>{threatScore}</strong>
          <span>/100</span>
        </div>
        <div className="risk-level">{riskLevel}</div>
      </div>

      <div className="indicators">
        <div className="indicator danger-indicator">
          <span className="indicator-icon">!</span>
          <div className="indicator-info">
            <strong>Phishing verdict</strong>
            <span>{phishingVerdict}</span>
          </div>
          <b>{phishingScore}%</b>
        </div>

        <div className="indicator warning-indicator">
          <span className="indicator-icon">⚑</span>
          <div className="indicator-info">
            <strong>Safe score</strong>
            <span>Residual safe confidence</span>
          </div>
          <b>{safeScore}</b>
        </div>

        <div className="indicator safe-indicator">
          <span className="indicator-icon">✓</span>
          <div className="indicator-info">
            <strong>Social engineering</strong>
            <span>Risk assessment score</span>
          </div>
          <b>{socialScore}</b>
        </div>

        {reasons.slice(0, 4).map((reason, index) => (
          <div key={`${reason}-${index}`} className="indicator warning-indicator">
            <span className="indicator-icon">{index + 1}</span>
            <div className="indicator-info">
              <strong>Reason {index + 1}</strong>
              <span>{reason}</span>
            </div>
            <b>OBS</b>
          </div>
        ))}
      </div>
    </div>
  );

  return (
    <div className="email-analysis">
      {/* EF-010: page title/subtitle live in the shared topbar (MainLayout);
          only the page-specific engine status badge remains here. */}
      <header className="analysis-header">
        <div className="engine-status">
          <span className="status-light"></span>
          STATUS: {statusLabel}
        </div>
      </header>

      <section className="email-input-card">
        <div className="card-header">
          <div className="card-heading">
            <span className="step-number">01</span>
            <div>
              <p className="section-label">INPUT</p>
              <h2>Suspicious Email</h2>
            </div>
          </div>

          <span className="secure-label">{statusLabel}</span>
        </div>

        <textarea
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="Paste the email content to begin analysis, or select an .eml file below..."
        />

        <div className="input-footer">
          <div className="file-picker-wrapper">
            <label className="file-picker">
              <input type="file" accept=".eml" onChange={handleFileChange} />
              <span>{selectedFile ? selectedFile.name : "Select .eml file"}</span>
            </label>
          </div>

          <span className="character-count">{email.length} characters</span>
        </div>

        {error && <div className="analysis-error">{error}</div>}

        <div className="input-footer submit-row">
          <span className="character-count">
            {selectedFile
              ? `Ready: ${selectedFile.name}`
              : email.trim()
                ? "Ready: pasted text"
                : "No input selected"}
          </span>

          <button
            className="analyze-button"
            disabled={(!selectedFile && !email.trim()) || isLoading}
            onClick={handleAnalyze}
          >
            <span>{isLoading ? "ANALYZING..." : "ANALYZE EMAIL"}</span>
            <span className="button-arrow">→</span>
          </button>
        </div>
      </section>

      <section className="analysis-result-card">
        <div className="card-header">
          <div className="card-heading">
            <span className="step-number">02</span>
            <div>
              <p className="section-label">FORENSIC RESULT</p>
              <h2>Threat Analysis</h2>
            </div>
          </div>

          <span className={`result-status ${resultClassName}`}>{result ? "RESULTS LOADED" : isLoading ? "LOADING" : error ? "ERROR" : "NO DATA"}</span>
        </div>

        {!result && !isLoading && !error ? renderWaitingState() : null}
        {isLoading ? renderWaitingState() : null}
        {error && !isLoading ? renderWaitingState() : null}
        {result && renderAnalysisContent()}
      </section>

      {result && (
        <section className="forensic-grid">
          <div className="forensic-card">
            <p className="section-label">IDENTITY</p>
            <h3>Sender Information</h3>
            <div className="data-row">
              <span>Sender</span>
              <strong>{parsedEmail.from || "Not available"}</strong>
            </div>
            <div className="data-row">
              <span>Reply-To</span>
              <strong>{parsedEmail.reply_to || "Not available"}</strong>
            </div>
            <div className="data-row">
              <span>Subject</span>
              <strong>{parsedEmail.subject || "Not available"}</strong>
            </div>
          </div>

          <div className="forensic-card">
            <p className="section-label">NETWORK</p>
            <h3>Infrastructure</h3>
            <div className="data-row">
              <span>URLs</span>
              <strong>{urls.length > 0 ? urls.join(", ") : "Not available"}</strong>
            </div>
            <div className="data-row">
              <span>Investigate IP</span>
              {detectedIps.length > 0 ? (
                <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", justifyContent: "flex-end" }}>
                  {detectedIps.map((ip) => (
                    <button
                      type="button"
                      key={ip}
                      onClick={() => navigate(`/ip-intelligence?ip=${encodeURIComponent(ip)}`)}
                      style={{
                        background: "rgba(63, 215, 255, 0.12)",
                        color: "#3fd7ff",
                        border: "1px solid rgba(63, 215, 255, 0.3)",
                        borderRadius: "8px",
                        padding: "6px 10px",
                        fontSize: "12px",
                        fontWeight: 700,
                        cursor: "pointer",
                      }}
                    >
                      Investigate {ip}
                    </button>
                  ))}
                </div>
              ) : (
                <strong>No public IPv4s detected</strong>
              )}
            </div>
            <div className="data-row">
              <span>Investigate Domain</span>
              {detectedDomains.length > 0 ? (
                <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", justifyContent: "flex-end" }}>
                  {detectedDomains.map((domain) => (
                    <button
                      type="button"
                      key={domain}
                      onClick={() => navigate(`/threat-intelligence?domain=${encodeURIComponent(domain)}`)}
                      style={{
                        background: "rgba(155, 139, 255, 0.12)",
                        color: "#c7b8ff",
                        border: "1px solid rgba(155, 139, 255, 0.3)",
                        borderRadius: "8px",
                        padding: "6px 10px",
                        fontSize: "12px",
                        fontWeight: 700,
                        cursor: "pointer",
                      }}
                    >
                      Investigate {domain}
                    </button>
                  ))}
                </div>
              ) : (
                <strong>No valid domains detected</strong>
              )}
            </div>
            <div className="data-row">
              <span>Attachments</span>
              <strong>{attachments.length > 0 ? attachments.map((item) => item.filename || "Attachment").join(", ") : "None"}</strong>
            </div>
            <div className="data-row">
              <span>Body</span>
              <strong>{parsedEmail.body ? String(parsedEmail.body).slice(0, 80) : "Not available"}</strong>
            </div>
          </div>

          <div className="forensic-card">
            <p className="section-label">AUTHENTICATION</p>
            <h3>Email Security</h3>
            <div className="data-row">
              <span>SPF</span>
              <strong className={auth.spf && auth.spf[0] === "pass" ? "pass" : "warning"}>{auth.spf ? auth.spf.join(", ") : "Not checked"}</strong>
            </div>
            <div className="data-row">
              <span>DKIM</span>
              <strong className={auth.dkim && auth.dkim[0] === "pass" ? "pass" : "warning"}>{auth.dkim ? auth.dkim.join(", ") : "Not checked"}</strong>
            </div>
            <div className="data-row">
              <span>DMARC</span>
              <strong className={auth.dmarc && auth.dmarc[0] === "pass" ? "pass" : "warning"}>{auth.dmarc ? auth.dmarc.join(", ") : "Not checked"}</strong>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}

export default EmailAnalysis;