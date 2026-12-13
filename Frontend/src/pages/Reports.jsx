import { useEffect, useState } from "react";
import { apiGet, apiUrl } from "../api/client";
import "./Reports.css";

const SEVERITY_KEYS = ["Critical", "High", "Medium", "Low"];

const daysAgo = (days) => {
  const date = new Date();
  date.setDate(date.getDate() - days);
  return date.toISOString().slice(0, 10);
};

// EF-006: maps the time-range picker onto the backend's YYYY-MM-DD filters.
const rangeToDates = (timeRange, startDate, endDate) => {
  const today = new Date().toISOString().slice(0, 10);
  switch (timeRange) {
    case "Today":
      return { date_from: today, date_to: today };
    case "Last 7 Days":
      return { date_from: daysAgo(6), date_to: today };
    case "Last 30 Days":
      return { date_from: daysAgo(29), date_to: today };
    case "Last 90 Days":
      return { date_from: daysAgo(89), date_to: today };
    case "Custom Range":
      return { date_from: startDate || "", date_to: endDate || "" };
    default:
      return { date_from: "", date_to: "" };
  }
};

export default function Reports() {
  const [reportType, setReportType] = useState("Executive Security Summary");
  const [timeRange, setTimeRange] = useState("Last 30 Days");
  const [startDate, setStartDate] = useState(daysAgo(29));
  const [endDate, setEndDate] = useState(new Date().toISOString().slice(0, 10));
  const [severities, setSeverities] = useState({
    Critical: true,
    High: true,
    Medium: true,
    Low: true,
  });
  const [dataSources, setDataSources] = useState({
    "Email Analysis": true,
    "Social Engineering": true,
    "IP Intelligence": true,
    "Threat Intelligence": true,
    "Analysis History": true,
  });
  const [format, setFormat] = useState("CSV");
  const [summary, setSummary] = useState(null);
  const [pageError, setPageError] = useState("");
  const [generated, setGenerated] = useState(null);
  const [generating, setGenerating] = useState(false);

  useEffect(() => {
    const loadSummary = async () => {
      try {
        setSummary(await apiGet("/api/stats/summary"));
        setPageError("");
      } catch (loadError) {
        setPageError(loadError.message || "Unable to reach the backend service.");
      }
    };
    loadSummary();
  }, []);

  const handleSeverityChange = (key) => {
    setSeverities((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleDataSourceChange = (key) => {
    setDataSources((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleResetForm = () => {
    setReportType("Executive Security Summary");
    setTimeRange("Last 30 Days");
    setStartDate(daysAgo(29));
    setEndDate(new Date().toISOString().slice(0, 10));
    setSeverities({ Critical: true, High: true, Medium: true, Low: true });
    setDataSources({
      "Email Analysis": true,
      "Social Engineering": true,
      "IP Intelligence": true,
      "Threat Intelligence": true,
      "Analysis History": true,
    });
    setFormat("CSV");
    setGenerated(null);
  };

  const buildExportParams = () => {
    const { date_from, date_to } = rangeToDates(timeRange, startDate, endDate);
    const selectedSeverities = SEVERITY_KEYS.filter((key) => severities[key]).map((key) => key.toLowerCase());
    const params = {};

    // Omit the filter when every severity is selected (equivalent to no filter).
    if (selectedSeverities.length > 0 && selectedSeverities.length < SEVERITY_KEYS.length) {
      params.risk_level = selectedSeverities.join(",");
    }
    if (date_from) params.date_from = date_from;
    if (date_to) params.date_to = date_to;
    return params;
  };

  const handleGenerate = () => {
    if (format !== "CSV") return;

    setGenerating(true);
    try {
      const url = apiUrl("/api/reports/export.csv", buildExportParams());
      const link = document.createElement("a");
      link.href = url;
      link.download = `emailforensic_report_${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();

      setGenerated({
        id: `RPT-${Date.now().toString(36).toUpperCase()}`,
        type: reportType,
        at: new Date(),
        period: timeRange === "Custom Range" ? `${startDate} → ${endDate}` : timeRange,
        url,
      });
    } catch (generateError) {
      setPageError(generateError.message || "Report generation failed.");
    } finally {
      setGenerating(false);
    }
  };

  const stats = [
    {
      label: "SECURITY ANALYSES",
      icon: "📊",
      value: summary ? summary.total : "—",
      tone: "text-cyan",
      sub: summary ? (summary.total > 0 ? "Stored in history" : "No analyses yet") : "Statistics unavailable",
    },
    {
      label: "THREATS DETECTED",
      icon: "⚠️",
      value: summary ? summary.threats_detected : "—",
      tone: "text-orange",
      sub: summary ? "Critical + high + medium risk" : "Statistics unavailable",
    },
    {
      label: "CRITICAL INCIDENTS",
      icon: "🚨",
      value: summary ? summary.by_risk?.critical ?? 0 : "—",
      tone: "text-danger",
      sub: summary ? "Risk level: critical" : "Statistics unavailable",
    },
    {
      label: "REPORTS GENERATED",
      icon: "📁",
      value: generated ? 1 : 0,
      tone: "text-safe",
      sub: generated ? "This session" : "Generate one below",
    },
  ];

  return (
    <div className="reports-container">
      <div className="reports-stats-grid">
        {stats.map((stat) => (
          <div className="reports-stat-card" key={stat.label}>
            <div className="reports-stat-header">
              <span className="reports-stat-label">{stat.label}</span>
              <span className="reports-stat-icon">{stat.icon}</span>
            </div>
            <div className={`reports-stat-val ${stat.tone}`}>{stat.value}</div>
            <div className={`reports-stat-sub ${stat.tone}`}>{stat.sub}</div>
          </div>
        ))}
      </div>

      {pageError && (
        <div className="reports-card">
          <p style={{ color: "#ff9e9e", margin: 0 }}>{pageError}</p>
        </div>
      )}

      <div className="reports-card reports-generator-card">
        <div className="reports-card-header">
          <div>
            <h2>Generate Security Report</h2>
            <p className="reports-card-sub">Create a detailed security report from MailShield AI telemetry.</p>
          </div>
        </div>

        <div className="reports-form-grid">
          <div className="reports-form-group">
            <label className="reports-form-label">REPORT TYPE</label>
            <select className="reports-select" value={reportType} onChange={(e) => setReportType(e.target.value)}>
              <option value="Executive Security Summary">Executive Security Summary</option>
              <option value="Email Threat Analysis">Email Threat Analysis</option>
              <option value="Phishing Investigation">Phishing Investigation</option>
              <option value="Threat Intelligence Report">Threat Intelligence Report</option>
              <option value="Incident Response Report">Incident Response Report</option>
              <option value="Compliance Report">Compliance Report</option>
            </select>
          </div>

          <div className="reports-form-group">
            <label className="reports-form-label">TIME RANGE</label>
            <select className="reports-select" value={timeRange} onChange={(e) => setTimeRange(e.target.value)}>
              <option value="Today">Today</option>
              <option value="Last 7 Days">Last 7 Days</option>
              <option value="Last 30 Days">Last 30 Days</option>
              <option value="Last 90 Days">Last 90 Days</option>
              <option value="Custom Range">Custom Range</option>
            </select>
          </div>

          {timeRange === "Custom Range" && (
            <div className="reports-form-group reports-full-width reports-date-row">
              <div>
                <label className="reports-form-label">START DATE</label>
                <input type="date" className="reports-input-date" value={startDate} onChange={(e) => setStartDate(e.target.value)} />
              </div>
              <div>
                <label className="reports-form-label">END DATE</label>
                <input type="date" className="reports-input-date" value={endDate} onChange={(e) => setEndDate(e.target.value)} />
              </div>
            </div>
          )}

          <div className="reports-form-group reports-full-width">
            <label className="reports-form-label">SEVERITY FILTER</label>
            <div className="reports-checkbox-row">
              {SEVERITY_KEYS.map((key) => (
                <label key={key} className="reports-checkbox-item">
                  <input type="checkbox" checked={severities[key]} onChange={() => handleSeverityChange(key)} />
                  <span>{key}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="reports-form-group reports-full-width">
            <label className="reports-form-label">DATA SOURCES</label>
            <div className="reports-checkbox-row">
              {Object.keys(dataSources).map((key) => (
                <label key={key} className="reports-checkbox-item">
                  <input type="checkbox" checked={dataSources[key]} onChange={() => handleDataSourceChange(key)} />
                  <span>{key}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="reports-form-group reports-full-width">
            <label className="reports-form-label">REPORT FORMAT</label>
            <div className="reports-radio-row">
              <label className="reports-radio-item" title="PDF generation is not implemented in this build">
                <input type="radio" name="reportFormat" value="PDF" checked={format === "PDF"} onChange={() => setFormat("PDF")} />
                <span>PDF Document (.pdf) — not available</span>
              </label>
              <label className="reports-radio-item">
                <input type="radio" name="reportFormat" value="CSV" checked={format === "CSV"} onChange={() => setFormat("CSV")} />
                <span>CSV Telemetry Data (.csv)</span>
              </label>
            </div>
            {format === "PDF" && (
              <p style={{ color: "#ffc857", fontSize: 12, margin: "8px 0 0" }}>
                PDF export is not available in this build — switch to CSV to generate a report.
              </p>
            )}
          </div>
        </div>

        <div className="reports-form-actions">
          <button
            className="reports-btn-primary"
            disabled={format !== "CSV" || generating || Boolean(pageError)}
            onClick={handleGenerate}
          >
            <span>{generating ? "GENERATING..." : "GENERATE REPORT"}</span>
            <span className="reports-btn-arrow">→</span>
          </button>
          <button className="reports-btn-secondary" onClick={handleResetForm}>Reset Form</button>
        </div>
      </div>

      <div className="reports-card reports-preview-card">
        <div className="reports-card-header">
          <div>
            <span className="reports-badge-pill">ACTIVE REPORT PREVIEW</span>
            <h2>Report Preview</h2>
          </div>
          <div className="reports-header-actions">
            <button className="reports-btn-action" disabled title="PDF generation is not implemented in this build">
              📄 Export PDF
            </button>
            <a
              className="reports-btn-action"
              href={apiUrl("/api/reports/export.csv", buildExportParams())}
              download="emailforensic_report.csv"
            >
              📊 Export CSV
            </a>
          </div>
        </div>

        <div className="reports-meta-strip">
          <div className="reports-meta-col">
            <span>Report ID:</span>
            <strong className="text-cyan text-monospace">{generated ? generated.id : "N/A"}</strong>
          </div>
          <div className="reports-meta-col">
            <span>Report Type:</span>
            <strong>{generated ? generated.type : "No report selected"}</strong>
          </div>
          <div className="reports-meta-col">
            <span>Generated:</span>
            <span className="text-dim">{generated ? generated.at.toLocaleString() : "Not available"}</span>
          </div>
          <div className="reports-meta-col">
            <span>Reporting Period:</span>
            <span className="text-dim">{generated ? generated.period : "Not available"}</span>
          </div>
          <div className="reports-meta-col">
            <span>Prepared By:</span>
            <strong>MailShield AI</strong>
          </div>
          <div className="reports-meta-col">
            <span>Status:</span>
            <span className={`reports-status-tag ${generated ? "status-generated" : ""}`}>
              {generated ? "Generated" : "No data"}
            </span>
          </div>
        </div>

        <div className="reports-exec-summary-box">
          <h4>EXECUTIVE SUMMARY</h4>
          {summary && summary.total > 0 ? (
            <>
              <p>
                MailShield AI has analyzed <strong>{summary.total}</strong> email(s), flagging{" "}
                <strong>{summary.threats_detected}</strong> as threats ({summary.by_risk?.critical ?? 0} critical,{" "}
                {summary.by_risk?.high ?? 0} high, {summary.by_risk?.medium ?? 0} medium,{" "}
                {summary.by_risk?.low ?? 0} low). The phishing model classified{" "}
                <strong>{summary.phishing_count}</strong> as phishing and <strong>{summary.safe_count}</strong> as
                legitimate.
              </p>
              <p>
                Last analysis: {summary.last_analysis_at ? new Date(summary.last_analysis_at).toLocaleString() : "never"}.
                {generated
                  ? " The CSV export includes the filtered rows for the selected period and severities."
                  : " Configure the form above and generate a CSV report to export the underlying rows."}
              </p>
            </>
          ) : (
            <p>{pageError ? "Summary unavailable." : "No analysis data available yet — run an email analysis first."}</p>
          )}
        </div>
      </div>
    </div>
  );
}
