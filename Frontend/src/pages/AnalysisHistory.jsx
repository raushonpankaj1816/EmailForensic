import { useEffect, useMemo, useState } from "react";
import { apiGet } from "../api/client";
import "./AnalysisHistory.css";

export default function AnalysisHistory() {
  const [searchTerm, setSearchTerm] = useState("");
  const [riskFilter, setRiskFilter] = useState("All");
  const [detectionFilter, setDetectionFilter] = useState("All");
  const [dateFilter, setDateFilter] = useState("All Time");
  const [records, setRecords] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selectedRecord, setSelectedRecord] = useState(null);
  const [recordLoading, setRecordLoading] = useState(false);
  const [recordError, setRecordError] = useState("");
  // EF-026: capture "now" once instead of calling the impure Date.now() during render.
  const [now] = useState(() => new Date());

  const loadRecordDetail = async (analysisId) => {
    if (!analysisId) return;
    setRecordLoading(true);
    setRecordError("");
    setSelectedRecord(null);
    try {
      const payload = await apiGet(`/api/analysis-history/${encodeURIComponent(analysisId)}`);
      setSelectedRecord(payload);
    } catch (fetchError) {
      setRecordError(fetchError.message || "Unable to load the analysis record.");
    } finally {
      setRecordLoading(false);
    }
  };

  useEffect(() => {
    const loadHistory = async () => {
      try {
        setLoading(true);
        setError("");

        const payload = await apiGet("/api/analysis-history", {
          limit: "50",
          offset: "0",
          risk_level: riskFilter !== "All" ? riskFilter : "",
        });

        setRecords(Array.isArray(payload.items) ? payload.items : []);
      } catch (fetchError) {
        setError(fetchError.message || "Unable to reach the backend history service.");
        setRecords([]);
      } finally {
        setLoading(false);
      }
    };

    loadHistory();
  }, [riskFilter]);

  const filteredRecords = useMemo(() => {
    const query = searchTerm.trim().toLowerCase();

    return records.filter((record) => {
      const sender = String(record.sender_email || "").toLowerCase();
      const subject = String(record.subject || "").toLowerCase();
      const analysisId = String(record.analysis_id || "").toLowerCase();
      const risk = String(record.risk_level || "").toLowerCase();
      const detection = String(record.phishing_verdict || "").toLowerCase();
      const dateText = String(record.created_at || "").toLowerCase();

      const matchesSearch = !query || [sender, subject, analysisId, risk, detection, dateText].some((value) => value.includes(query));
      const matchesRisk = riskFilter === "All" || risk === riskFilter.toLowerCase();
      const matchesDetection = detectionFilter === "All" || detection.includes(detectionFilter.toLowerCase());

      let matchesDate = true;
      if (dateFilter !== "All Time") {
        const timestamp = new Date(record.created_at || now);
        const diffDays = (now - timestamp) / (1000 * 60 * 60 * 24);

        if (dateFilter === "Today") matchesDate = diffDays <= 1;
        if (dateFilter === "Last 7 Days") matchesDate = diffDays <= 7;
        if (dateFilter === "Last 30 Days") matchesDate = diffDays <= 30;
      }

      return matchesSearch && matchesRisk && matchesDetection && matchesDate;
    });
  }, [records, searchTerm, riskFilter, detectionFilter, dateFilter, now]);

  const totalAnalyses = records.length;
  const threatsDetected = records.filter((record) => (String(record.risk_level || "").toLowerCase() === "high" || String(record.risk_level || "").toLowerCase() === "medium")).length;
  const highRisk = records.filter((record) => String(record.risk_level || "").toLowerCase() === "high").length;
  const safeAnalyses = records.filter((record) => String(record.risk_level || "").toLowerCase() === "low").length;

  const handleResetFilters = () => {
    setSearchTerm("");
    setRiskFilter("All");
    setDetectionFilter("All");
    setDateFilter("All Time");
  };

  return (
    <div className="analysis-history-container">
      <div className="analysis-history-stats-grid">
        <div className="analysis-history-stat-card">
          <div className="analysis-history-stat-header">
            <span className="analysis-history-stat-label">TOTAL ANALYSES</span>
            <span className="analysis-history-stat-icon">📊</span>
          </div>
          <div className="analysis-history-stat-value">{totalAnalyses}</div>
          <div className="analysis-history-stat-sub text-cyan">{loading ? "Loading history..." : totalAnalyses ? "Records available" : "No data available yet"}</div>
        </div>

        <div className="analysis-history-stat-card">
          <div className="analysis-history-stat-header">
            <span className="analysis-history-stat-label">THREATS DETECTED</span>
            <span className="analysis-history-stat-icon">⚠️</span>
          </div>
          <div className="analysis-history-stat-value text-orange">{threatsDetected}</div>
          <div className="analysis-history-stat-sub text-orange">{threatsDetected ? "Threats identified" : "No threats identified"}</div>
        </div>

        <div className="analysis-history-stat-card">
          <div className="analysis-history-stat-header">
            <span className="analysis-history-stat-label">HIGH RISK</span>
            <span className="analysis-history-stat-icon">🚨</span>
          </div>
          <div className="analysis-history-stat-value text-danger">{highRisk}</div>
          <div className="analysis-history-stat-sub text-danger">{highRisk ? "High risk cases" : "No high risk cases"}</div>
        </div>

        <div className="analysis-history-stat-card">
          <div className="analysis-history-stat-header">
            <span className="analysis-history-stat-label">SAFE ANALYSES</span>
            <span className="analysis-history-stat-icon">🛡️</span>
          </div>
          <div className="analysis-history-stat-value text-safe">{safeAnalyses}</div>
          <div className="analysis-history-stat-sub text-safe">{safeAnalyses ? "Low risk records" : "No safe records"}</div>
        </div>
      </div>

      <div className="analysis-history-toolbar-card">
        <div className="analysis-history-toolbar-top">
          <div className="analysis-history-search-wrap">
            <span className="analysis-history-search-icon">⌕</span>
            <input
              type="text"
              className="analysis-history-search-input"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search by sender, subject, IP, or analysis ID..."
            />
          </div>

          <button className="analysis-history-reset-btn" onClick={handleResetFilters}>
            Reset Filters
          </button>
        </div>

        <div className="analysis-history-filters-group">
          <div className="analysis-history-filter-item">
            <label className="analysis-history-filter-label">RISK LEVEL</label>
            <select className="analysis-history-select" value={riskFilter} onChange={(e) => setRiskFilter(e.target.value)}>
              <option value="All">All Risks</option>
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </div>

          <div className="analysis-history-filter-item">
            <label className="analysis-history-filter-label">DETECTION TYPE</label>
            {/* EF-009: options now match the verdicts the backend actually stores. */}
            <select className="analysis-history-select" value={detectionFilter} onChange={(e) => setDetectionFilter(e.target.value)}>
              <option value="All">All Detections</option>
              <option value="Phishing">Phishing</option>
              <option value="Legitimate">Legitimate</option>
            </select>
          </div>

          <div className="analysis-history-filter-item">
            <label className="analysis-history-filter-label">DATE RANGE</label>
            <select className="analysis-history-select" value={dateFilter} onChange={(e) => setDateFilter(e.target.value)}>
              <option value="All Time">All Time</option>
              <option value="Today">Today</option>
              <option value="Last 7 Days">Last 7 Days</option>
              <option value="Last 30 Days">Last 30 Days</option>
            </select>
          </div>
        </div>
      </div>

      {error && <div className="analysis-error">{error}</div>}

      <div className="analysis-history-table-card">
        <div className="analysis-history-table-header">
          <div>
            <h2>Analysis Records</h2>
            <p className="analysis-history-table-subtitle">Historical email investigations and threat detections ({filteredRecords.length} records)</p>
          </div>
        </div>

        <div className="analysis-history-table-wrap">
          <table className="analysis-history-table">
            <thead>
              <tr>
                <th>Analysis ID</th>
                <th>Sender</th>
                <th>Subject</th>
                <th>Detection</th>
                <th>Risk Score</th>
                <th>Status</th>
                <th>Date & Time</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {filteredRecords.length === 0 ? (
                <tr>
                  <td colSpan={8} className="analysis-history-empty">
                    {loading ? "Loading forensic records..." : "No forensic records match the selected filter criteria."}
                  </td>
                </tr>
              ) : (
                filteredRecords.map((record) => (
                  <tr key={record.analysis_id || record.id}>
                    <td>{record.analysis_id || record.id}</td>
                    <td>{record.sender_email || "Unknown"}</td>
                    <td>{record.subject || "No subject"}</td>
                    <td>{record.phishing_verdict || "Unknown"}</td>
                    <td>{record.threat_score ?? 0}</td>
                    <td>{record.risk_level || "Unknown"}</td>
                    <td>{record.created_at ? new Date(record.created_at).toLocaleString() : "Unknown"}</td>
                    <td>
                      <button
                        className="analysis-history-reset-btn"
                        type="button"
                        onClick={() => loadRecordDetail(record.analysis_id || record.id)}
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
      </div>

      {/* EF-005: record detail modal backed by GET /api/analysis-history/{id},
          reusing the modal design already present in AnalysisHistory.css */}
      {(selectedRecord || recordLoading || recordError) && (
        <div
          className="analysis-history-modal-overlay"
          onClick={() => {
            setSelectedRecord(null);
            setRecordError("");
          }}
        >
          <div
            className="analysis-history-modal-content"
            role="dialog"
            aria-modal="true"
            aria-label="Analysis record detail"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="analysis-history-modal-header">
              <div>
                <span className="analysis-history-modal-eyebrow">FORENSIC RECORD</span>
                <h3>{selectedRecord?.subject || selectedRecord?.file_name || "Analysis Record"}</h3>
              </div>
              <button
                type="button"
                className="analysis-history-modal-close"
                aria-label="Close record detail"
                onClick={() => {
                  setSelectedRecord(null);
                  setRecordError("");
                }}
              >
                ×
              </button>
            </div>

            {recordLoading && <p className="analysis-history-modal-note">Loading forensic record...</p>}
            {recordError && <p className="analysis-history-modal-note" style={{ color: "#ff6b6b" }}>{recordError}</p>}

            {selectedRecord &&
              (() => {
                const snapshot = selectedRecord.result_snapshot || {};
                const parsed = snapshot.parsed_email || {};
                const detection = snapshot.detection_result || {};
                const phishing = snapshot.phishing_result || {};
                const social = snapshot.social_engineering_result || {};
                const auth = parsed.authentication || {};
                const reasons = Array.isArray(detection.reasons) ? detection.reasons : [];
                const urls = Array.isArray(parsed.urls) ? parsed.urls : [];
                const techniques = Array.isArray(social.techniques) ? social.techniques : [];

                const authState = (value) => {
                  const text = Array.isArray(value) ? value.join(", ") : "";
                  if (!text) return { label: "Not checked", tone: "var(--text-dim, #8ba0ac)" };
                  if (text.includes("pass")) return { label: text, tone: "var(--safe, #3ee08f)" };
                  return { label: text, tone: "var(--warning, #ffc857)" };
                };
                const spf = authState(auth.spf);
                const dkim = authState(auth.dkim);
                const dmarc = authState(auth.dmarc);

                return (
                  <>
                    <div className="analysis-history-modal-overview">
                      <div className="analysis-history-overview-item">
                        <span className="analysis-history-meta-label">RISK LEVEL</span>
                        <strong>{selectedRecord.risk_level || "Unknown"}</strong>
                      </div>
                      <div className="analysis-history-overview-item">
                        <span className="analysis-history-meta-label">THREAT SCORE</span>
                        <strong>{detection.threat_score ?? selectedRecord.threat_score ?? 0} / 100</strong>
                      </div>
                      <div className="analysis-history-overview-item">
                        <span className="analysis-history-meta-label">PHISHING VERDICT</span>
                        <strong>{phishing.verdict || selectedRecord.phishing_verdict || "Unknown"}</strong>
                      </div>
                      <div className="analysis-history-overview-item">
                        <span className="analysis-history-meta-label">ANALYZED</span>
                        <strong>{selectedRecord.created_at ? new Date(selectedRecord.created_at).toLocaleString() : "Unknown"}</strong>
                      </div>
                    </div>

                    <div className="analysis-history-modal-grid">
                      <div className="analysis-history-modal-section">
                        <h4 className="analysis-history-modal-sec-title">SENDER &amp; FILE</h4>
                        <div className="analysis-history-detail-row"><span>File</span><strong>{snapshot.file_name || selectedRecord.file_name || "Unknown"}</strong></div>
                        <div className="analysis-history-detail-row"><span>Sender</span><strong>{selectedRecord.sender_email || "Unknown"}</strong></div>
                        <div className="analysis-history-detail-row"><span>Sender domain</span><strong>{selectedRecord.sender_domain || "Unknown"}</strong></div>
                        <div className="analysis-history-detail-row"><span>Reply-To</span><strong>{parsed.reply_to || "Not available"}</strong></div>
                      </div>

                      <div className="analysis-history-modal-section">
                        <h4 className="analysis-history-modal-sec-title">DETECTION ENGINE</h4>
                        <div className="analysis-history-detail-row"><span>Threat score</span><strong>{detection.threat_score ?? "—"} / 100</strong></div>
                        <div className="analysis-history-detail-row"><span>Safe score</span><strong>{detection.safe_score ?? "—"}</strong></div>
                        <div className="analysis-history-detail-row"><span>Social engineering score</span><strong>{social.social_engineering_score ?? "—"}</strong></div>
                        {techniques.length > 0 && (
                          <div className="analysis-history-detail-row"><span>Techniques</span><strong>{techniques.join(", ")}</strong></div>
                        )}
                      </div>
                    </div>

                    {reasons.length > 0 && (
                      <div className="analysis-history-indicators-block">
                        <strong>DETECTION REASONS</strong>
                        <div className="analysis-history-indicators-list">
                          {reasons.map((reason, index) => (
                            <div className="analysis-history-indicator-row" key={`${reason}-${index}`}>
                              <span className="analysis-history-ind-bullet">▸</span>
                              <span>{reason}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    <div className="analysis-history-modal-section">
                      <h4 className="analysis-history-modal-sec-title">EMAIL AUTHENTICATION</h4>
                      <div className="analysis-history-checks-grid">
                        <div className="analysis-history-check-item"><span>SPF</span><strong style={{ color: spf.tone }}>{spf.label}</strong></div>
                        <div className="analysis-history-check-item"><span>DKIM</span><strong style={{ color: dkim.tone }}>{dkim.label}</strong></div>
                        <div className="analysis-history-check-item"><span>DMARC</span><strong style={{ color: dmarc.tone }}>{dmarc.label}</strong></div>
                        <div className="analysis-history-check-item"><span>URLs found</span><strong>{urls.length}</strong></div>
                      </div>
                    </div>

                    <div className="analysis-history-modal-footer">
                      <button
                        type="button"
                        className="analysis-history-modal-close-btn"
                        onClick={() => {
                          setSelectedRecord(null);
                          setRecordError("");
                        }}
                      >
                        Close Record
                      </button>
                    </div>
                  </>
                );
              })()}
          </div>
        </div>
      )}
    </div>
  );
}
