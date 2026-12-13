import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { apiGet, apiPost } from "../api/client";
import "./Dashboard.css";

function StatCard({ stat, index }) {
  return (
    <div
      className={`stat-card tone-${stat.tone}`}
      style={{ animationDelay: `${index * 70}ms` }}
    >
      <div className="stat-top">
        <span className="stat-label">{stat.label}</span>
        <span className={`stat-icon tone-${stat.tone}`}>
          {stat.id === "scans" && "◎"}
          {stat.id === "threats" && "⚠"}
          {stat.id === "highrisk" && "☠"}
          {stat.id === "phishing" && "◈"}
        </span>
      </div>
      <strong className="stat-value">{stat.value}</strong>
    </div>
  );
}

function Dashboard() {
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [summary, setSummary] = useState(null);
  const [recent, setRecent] = useState([]);
  const [health, setHealth] = useState(null);
  const [pageError, setPageError] = useState("");
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [analysisError, setAnalysisError] = useState("");
  const [result, setResult] = useState(null);

  // EF-002: live stats, recent analyses, and service health instead of hard-coded zeros.
  useEffect(() => {
    const load = async () => {
      try {
        const [summaryPayload, historyPayload, healthPayload] = await Promise.all([
          apiGet("/api/stats/summary"),
          apiGet("/api/analysis-history", { limit: "5", offset: "0" }),
          apiGet("/api/health").catch(() => null),
        ]);
        setSummary(summaryPayload);
        setRecent(Array.isArray(historyPayload.items) ? historyPayload.items : []);
        setHealth(healthPayload);
        setPageError("");
      } catch (loadError) {
        setPageError(loadError.message || "Unable to reach the backend service.");
      }
    };

    load();
  }, []);

  const stats = [
    { id: "scans", label: "Emails Analyzed", value: summary?.total ?? "—", tone: "cyan" },
    { id: "threats", label: "Threats Detected", value: summary?.threats_detected ?? "—", tone: "danger" },
    { id: "highrisk", label: "High Risk Cases", value: summary?.high_risk_count ?? "—", tone: "warning" },
    { id: "phishing", label: "Phishing Cases", value: summary?.phishing_count ?? "—", tone: "purple" },
  ];

  const handleAnalyze = async () => {
    if (!email.trim()) return;

    setIsAnalyzing(true);
    setAnalysisError("");
    setResult(null);

    try {
      const payload = await apiPost("/api/analyze-text", { text: email });
      setResult(payload);
    } catch (analyzeError) {
      setAnalysisError(analyzeError.message || "Unable to reach the backend analysis service.");
    } finally {
      setIsAnalyzing(false);
    }
  };

  const verdict = result?.phishing_result?.verdict || result?.detection_result?.verdict || null;
  const threatScore = result?.detection_result?.threat_score ?? null;
  const riskLevel = result?.detection_result?.risk_level || null;

  const authState = (value) => {
    const text = Array.isArray(value) ? value.join(", ") : "";
    if (!text) return { label: "Not checked", tone: "neutral" };
    if (text.includes("pass")) return { label: text, tone: "ok" };
    return { label: text, tone: "warn" };
  };
  const auth = result?.parsed_email?.authentication || {};
  const spf = authState(auth.spf);
  const dkim = authState(auth.dkim);
  const dmarc = authState(auth.dmarc);
  const urlCount = Array.isArray(result?.parsed_email?.urls) ? result.parsed_email.urls.length : 0;

  const riskTone = (level) => {
    if (level === "critical" || level === "high") return "danger";
    if (level === "medium") return "warning";
    if (level === "low") return "safe";
    return "pending";
  };

  const serviceStatus = (ok, label) => ({
    dot: ok ? "ok" : "down",
    text: ok ? "Operational" : label,
  });

  const services = [
    { name: "Email Analysis", ...serviceStatus(health?.status === "ok", health ? "Unavailable" : "Unknown") },
    { name: "Threat Detection", ...serviceStatus(health?.status === "ok", health ? "Unavailable" : "Unknown") },
    { name: "AI Engine", ...serviceStatus(Boolean(health?.ai_configured), health?.ai_configured ? "Not configured" : "Unknown") },
    { name: "Database", ...serviceStatus(health?.database === "ok", health ? "Unavailable" : "Unknown") },
  ];

  return (
    <>
      <section className="stats-grid">
        {stats.map((stat, i) => (
          <StatCard stat={stat} index={i} key={stat.id} />
        ))}
      </section>

      {pageError && <div className="analysis-error">{pageError}</div>}

      <div className="content-grid">
        <div className="content-main">
          <section className="analyzer-card">
            <div className="section-heading">
              <div>
                <p className="eyebrow">LIVE ANALYSIS</p>
                <h2>Analyze Suspicious Email</h2>
                <p className="description">
                  Paste the email content below to identify potential threats.
                </p>
              </div>

              <span className="live-badge">
                <span className="live-dot" /> READY
              </span>
            </div>

            <textarea
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="Paste email content here..."
              aria-label="Email content to analyze"
            />

            <div className="analyzer-actions">
              <span className="char-count">{email.length} characters</span>

              <div className="analyzer-buttons">
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => {
                    setEmail("");
                    setResult(null);
                    setAnalysisError("");
                  }}
                  disabled={!email && !result}
                >
                  Clear
                </button>
                <button
                  type="button"
                  className="btn-primary"
                  disabled={!email.trim() || isAnalyzing}
                  onClick={handleAnalyze}
                >
                  {isAnalyzing ? "Analyzing..." : "Analyze Email →"}
                </button>
              </div>
            </div>
          </section>

          <section className="result-card">
            <div className="card-title">
              <h2>Analysis Result</h2>
              <span className={`risk ${riskTone(riskLevel)}`}>
                {result ? (riskLevel ? riskLevel.toUpperCase() : verdict || "ANALYZED") : "NO DATA"}
              </span>
            </div>

            {!result && !analysisError && (
              <p className="empty-result">
                {isAnalyzing
                  ? "The backend is analyzing the pasted content..."
                  : "No analysis results available yet."}
              </p>
            )}

            {analysisError && <p className="empty-result">{analysisError}</p>}

            {result && (
              <div className="empty-result" style={{ textAlign: "left" }}>
                <p>
                  <strong>Verdict:</strong> {verdict || "Unknown"}
                  {threatScore !== null && (
                    <>
                      {" · "}
                      <strong>Threat score:</strong> {threatScore} / 100
                    </>
                  )}
                </p>
                {result.social_engineering_result?.explanation && (
                  <p>
                    <strong>Social engineering:</strong>{" "}
                    {result.social_engineering_result.explanation}
                  </p>
                )}
                <p className="char-count">
                  Full report saved to history
                  {result.analysis_id ? ` · ${result.analysis_id}` : ""} — open Analysis History for the complete forensic record.
                </p>
                <button type="button" className="btn-secondary" onClick={() => navigate("/history")}>
                  Open Analysis History →
                </button>
              </div>
            )}
          </section>

          <section className="table-card">
            <div className="card-title">
              <h2>Recent Email Analyses</h2>
              <span>{recent.length} RECORDS</span>
            </div>

            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Email / Subject</th>
                    <th>Sender</th>
                    <th>Threat Type</th>
                    <th>Risk Score</th>
                    <th>Status</th>
                    <th>Date</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {recent.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="empty-table-cell">
                        {pageError ? "History unavailable." : "No investigations yet."}
                      </td>
                    </tr>
                  ) : (
                    recent.map((record) => (
                      <tr key={record.analysis_id || record.id}>
                        <td>{record.subject || record.file_name || "No subject"}</td>
                        <td>{record.sender_email || "Unknown"}</td>
                        <td>{record.phishing_verdict || "Unknown"}</td>
                        <td>{record.threat_score ?? 0}</td>
                        <td>{record.risk_level || "Unknown"}</td>
                        <td>{record.created_at ? new Date(record.created_at).toLocaleString() : "Unknown"}</td>
                        <td>
                          <button
                            type="button"
                            className="btn-secondary"
                            onClick={() => navigate("/history")}
                          >
                            View
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>

        <div className="content-side">
          <section className="checks-card">
            <div className="card-title">
              <h2>Security Checks</h2>
              <span>{result ? "LATEST ANALYSIS" : "NO ANALYSIS YET"}</span>
            </div>

            <div className="check">
              <span className={`check-icon ${result ? (spf.tone === "ok" ? "ok" : spf.tone === "warn" ? "warn" : "neutral") : "neutral"}`}>
                {result ? (spf.tone === "ok" ? "✓" : spf.tone === "warn" ? "!" : "—") : "—"}
              </span>
              <div>
                <strong>SPF Verification</strong>
                <small>Status: {result ? spf.label : "Not available"}</small>
              </div>
            </div>

            <div className="check">
              <span className={`check-icon ${result ? (dkim.tone === "ok" ? "ok" : dkim.tone === "warn" ? "warn" : "neutral") : "neutral"}`}>
                {result ? (dkim.tone === "ok" ? "✓" : dkim.tone === "warn" ? "!" : "—") : "—"}
              </span>
              <div>
                <strong>DKIM Verification</strong>
                <small>Status: {result ? dkim.label : "Not available"}</small>
              </div>
            </div>

            <div className="check">
              <span className={`check-icon ${result ? (dmarc.tone === "ok" ? "ok" : dmarc.tone === "warn" ? "warn" : "neutral") : "neutral"}`}>
                {result ? (dmarc.tone === "ok" ? "✓" : dmarc.tone === "warn" ? "!" : "—") : "—"}
              </span>
              <div>
                <strong>DMARC Validation</strong>
                <small>Status: {result ? dmarc.label : "Not available"}</small>
              </div>
            </div>

            <div className="check">
              <span className={`check-icon ${result ? (urlCount > 0 ? "warn" : "ok") : "neutral"}`}>
                {result ? (urlCount > 0 ? "!" : "✓") : "—"}
              </span>
              <div>
                <strong>URL Analysis</strong>
                <small>Status: {result ? `${urlCount} URL(s) found` : "Not available"}</small>
              </div>
            </div>
          </section>

          <section className="activity-card">
            <div className="card-title">
              <h2>Threat Activity</h2>
              <span>{summary ? `${summary.total} TOTAL` : "NO DATA"}</span>
            </div>

            {summary && summary.total > 0 ? (
              <div className="empty-chart-state">
                <span className="empty-state-icon">◷</span>
                <p>
                  {summary.phishing_count} phishing · {summary.safe_count} legitimate · last
                  analysis {summary.last_analysis_at ? new Date(summary.last_analysis_at).toLocaleString() : "unknown"}
                </p>
              </div>
            ) : (
              <div className="empty-chart-state">
                <span className="empty-state-icon">◷</span>
                <p>{pageError ? "Statistics unavailable." : "No data available yet."}</p>
              </div>
            )}
          </section>

          <section className="distribution-card">
            <div className="card-title">
              <h2>Threat Distribution</h2>
            </div>

            {summary && summary.total > 0 ? (
              <div className="empty-distribution-state">
                <span className="empty-state-icon">◫</span>
                <p>
                  Critical {summary.by_risk?.critical ?? 0} · High {summary.by_risk?.high ?? 0} ·
                  Medium {summary.by_risk?.medium ?? 0} · Low {summary.by_risk?.low ?? 0}
                </p>
              </div>
            ) : (
              <div className="empty-distribution-state">
                <span className="empty-state-icon">◫</span>
                <p>{pageError ? "Statistics unavailable." : "No data available yet."}</p>
              </div>
            )}
          </section>

          <section className="status-card">
            <div className="card-title">
              <h2>Security Status</h2>
              <span className="status-pill">
                {health ? (health.status === "ok" ? "Operational" : "Degraded") : "Unknown"}
              </span>
            </div>

            {services.map((service) => (
              <div className="service-row" key={service.name}>
                <span className={`status-dot small ${service.dot}`} />
                {service.name}
                <span className="service-status">{service.text}</span>
              </div>
            ))}
          </section>
        </div>
      </div>
    </>
  );
}

export default Dashboard;
