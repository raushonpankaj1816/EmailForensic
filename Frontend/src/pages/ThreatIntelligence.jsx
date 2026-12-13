import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { apiGet } from "../api/client";
import "./ThreatIntelligence.css";

const normalizeDomain = (value) => {
  const candidate = (value || "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/$/, "");
  return candidate.split("/")[0].split("?")[0].split("#")[0].split(":")[0];
};

// EF-008: status derived from the stored indicator + parent analysis risk.
const statusFor = (indicator) => {
  if (indicator.is_high_risk) return "Malicious";
  const risk = (indicator.risk_level || "").toLowerCase();
  if (risk === "medium") return "Suspicious";
  if (risk === "high" || risk === "critical") return "Malicious";
  return "Clean";
};

const threatFor = (indicator) => {
  const verdict = (indicator.phishing_verdict || "").toUpperCase();
  if (verdict.includes("PHISHING")) return "Phishing";
  if (verdict.includes("LEGITIMATE")) return "Legitimate";
  return "Unknown";
};

export default function ThreatIntelligence() {
  const [searchParams] = useSearchParams();
  // EF-026: deep-link values (?domain=...) are read once at mount instead of
  // being pushed into state by an effect. In-app navigation always mounts this
  // page fresh (links live on the Email Analysis page), so behaviour is identical.
  const initialDomain = normalizeDomain(searchParams.get("domain"));
  const [inputIoc, setInputIoc] = useState(initialDomain);
  const [selectedType, setSelectedType] = useState(initialDomain ? "Domain" : "Auto Detect");
  const [tableSearch, setTableSearch] = useState("");
  const [tableTypeFilter, setTableTypeFilter] = useState("All");
  const [tableThreatFilter, setTableThreatFilter] = useState("All");
  const [tableStatusFilter, setTableStatusFilter] = useState("All");
  const [result, setResult] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState("");
  const [indicators, setIndicators] = useState([]);
  const [indicatorsError, setIndicatorsError] = useState("");
  const [summary, setSummary] = useState(null);

  const handleResetTableFilters = () => {
    setTableSearch("");
    setTableTypeFilter("All");
    setTableThreatFilter("All");
    setTableStatusFilter("All");
  };

  const handleInvestigate = useCallback(async (domainOverride) => {
    const domain = normalizeDomain(domainOverride || inputIoc);
    if (!domain) return;

    setIsLoading(true);
    setError("");
    setResult(null);

    try {
      const payload = await apiGet(`/api/domain-intelligence/${encodeURIComponent(domain)}`);
      setResult(payload);
    } catch (lookupError) {
      setResult({
        domain,
        status: "error",
        dns_records: { A: [], AAAA: [], MX: [], NS: [], TXT: [] },
        lookup_error: lookupError.message || "Unable to query public domain intelligence.",
      });
      setError(lookupError.message || "Unable to query public domain intelligence.");
    } finally {
      setIsLoading(false);
    }
  }, [inputIoc]);

  // EF-008: populate the indicators table and stat cards from the backend.
  useEffect(() => {
    const loadIndicators = async () => {
      try {
        const [indicatorPayload, summaryPayload] = await Promise.all([
          apiGet("/api/indicators", { limit: "100" }),
          apiGet("/api/stats/summary").catch(() => null),
        ]);
        setIndicators(Array.isArray(indicatorPayload.items) ? indicatorPayload.items : []);
        setSummary(summaryPayload);
        setIndicatorsError("");
      } catch (loadError) {
        setIndicatorsError(loadError.message || "Unable to load stored indicators.");
      }
    };

    loadIndicators();
  }, []);

  useEffect(() => {
    const domainFromQuery = normalizeDomain(searchParams.get("domain"));
    if (!domainFromQuery) return;

    // oxlint-disable-next-line react/set-state-in-effect -- intentional deep-link lookup on mount; it must flip its loading flag before awaiting.
    handleInvestigate(domainFromQuery);
  }, [searchParams, handleInvestigate]);

  const maliciousCount = indicators.filter((entry) => statusFor(entry) === "Malicious").length;
  const suspiciousCount = indicators.filter((entry) => statusFor(entry) === "Suspicious").length;

  const filteredIndicators = indicators.filter((entry) => {
    const value = (entry.indicator_value || entry.normalized_value || "").toLowerCase();
    const matchesSearch = !tableSearch || value.includes(tableSearch.toLowerCase());
    const matchesType = tableTypeFilter === "All" || (entry.indicator_type || "").toLowerCase() === tableTypeFilter.toLowerCase();
    const matchesThreat = tableThreatFilter === "All" || threatFor(entry) === tableThreatFilter;
    const matchesStatus = tableStatusFilter === "All" || statusFor(entry) === tableStatusFilter;
    return matchesSearch && matchesType && matchesThreat && matchesStatus;
  });

  const stats = [
    {
      label: "ACTIVE THREATS",
      icon: "⚠️",
      value: summary ? summary.high_risk_count : "—",
      tone: "text-danger",
      sub: summary ? (summary.high_risk_count > 0 ? "High-risk analyses on record" : "No high-risk analyses") : "Statistics unavailable",
    },
    {
      label: "MALICIOUS IOCs",
      icon: "🎯",
      value: indicatorsError ? "—" : maliciousCount,
      tone: "text-orange",
      sub: indicatorsError ? "Indicators unavailable" : maliciousCount > 0 ? "Flagged high risk" : "None flagged yet",
    },
    {
      label: "SUSPICIOUS IOCs",
      icon: "🔍",
      value: indicatorsError ? "—" : suspiciousCount,
      tone: "text-warning",
      sub: indicatorsError ? "Indicators unavailable" : suspiciousCount > 0 ? "Medium-risk indicators" : "None flagged yet",
    },
    {
      label: "THREAT FEEDS",
      icon: "📡",
      value: 3,
      tone: "text-cyan",
      sub: "dns.google · rdap.org · ipapi.co",
    },
  ];

  return (
    <div className="threat-intel-container">
      <div className="threat-intel-stats-grid">
        {stats.map((stat) => (
          <div className="threat-intel-stat-card" key={stat.label}>
            <div className="threat-intel-stat-header">
              <span className="threat-intel-stat-label">{stat.label}</span>
              <span className="threat-intel-stat-icon">{stat.icon}</span>
            </div>
            <div className={`threat-intel-stat-val ${stat.tone}`}>{stat.value}</div>
            <div className={`threat-intel-stat-sub ${stat.tone}`}>{stat.sub}</div>
          </div>
        ))}
      </div>

      <div className="threat-intel-card threat-intel-investigation-card">
        <div className="threat-intel-card-header">
          <div>
            <h2>IOC Investigation</h2>
            <p className="threat-intel-card-sub">Search and investigate indicators associated with malicious email activity.</p>
          </div>
        </div>

        <div className="threat-intel-search-row">
          <div className="threat-intel-search-wrap">
            <span className="threat-intel-search-icon">⌕</span>
            <input
              type="text"
              className="threat-intel-search-input"
              value={inputIoc}
              onChange={(e) => setInputIoc(e.target.value)}
              placeholder="Enter a domain, IP, hash, or email..."
              onKeyDown={(e) => e.key === "Enter" && handleInvestigate()}
            />
          </div>

          <select className="threat-intel-select" value={selectedType} onChange={(e) => setSelectedType(e.target.value)}>
            <option value="Auto Detect">Auto Detect</option>
            <option value="IP">IP</option>
            <option value="Domain">Domain</option>
            <option value="Hash">Hash</option>
            <option value="Email">Email</option>
          </select>

          <button className="threat-intel-btn-primary" disabled={!inputIoc.trim() || isLoading} onClick={() => handleInvestigate()}>
            {isLoading ? "Resolving..." : "Investigate"}
          </button>
        </div>

        {error ? (
          <div className="threat-intel-empty-state">
            <p>{error}</p>
          </div>
        ) : result ? (
          <div className="threat-intel-empty-state" style={{ textAlign: "left", padding: "18px 20px" }}>
            <p style={{ marginBottom: "10px", fontWeight: 700, color: "#eaf2f7" }}>Domain: {result.domain}</p>
            <p style={{ marginBottom: "12px" }}>Status: {result.status || result.lookup_status || "unknown"}</p>
            <p style={{ marginBottom: "12px" }}>Nameservers: {result.nameservers?.length ? result.nameservers.join(", ") : "Not available"}</p>
            <p style={{ marginBottom: "12px" }}>Registrar: {result.registrar || "Not available"}</p>
            <p style={{ marginBottom: "12px" }}>Registration date: {result.registration_date || "Not available"}</p>
            <p style={{ margin: 0 }}>{result.lookup_error || result.notes || "Domain intelligence returned infrastructure data only."}</p>
          </div>
        ) : (
          <div className="threat-intel-empty-state">
            <p>No threat intelligence data available yet.</p>
          </div>
        )}
      </div>

      <div className="threat-intel-card">
        <div className="threat-intel-card-header">
          <div>
            <h2>Known Indicators</h2>
            <p className="threat-intel-card-sub">
              Indicators extracted from your analyzed emails, joined with their parent analysis.
            </p>
          </div>
        </div>

        <div className="threat-intel-toolbar">
          <input type="text" value={tableSearch} onChange={(e) => setTableSearch(e.target.value)} placeholder="Search indicator..." className="threat-intel-table-search" />
          <select value={tableTypeFilter} onChange={(e) => setTableTypeFilter(e.target.value)} className="threat-intel-select small">
            <option value="All">All Types</option>
            <option value="email">Email</option>
            <option value="domain">Domain</option>
            <option value="url">URL</option>
            <option value="ip">IP</option>
          </select>
          <select value={tableThreatFilter} onChange={(e) => setTableThreatFilter(e.target.value)} className="threat-intel-select small">
            <option value="All">All Threats</option>
            <option value="Phishing">Phishing</option>
            <option value="Legitimate">Legitimate</option>
          </select>
          <select value={tableStatusFilter} onChange={(e) => setTableStatusFilter(e.target.value)} className="threat-intel-select small">
            <option value="All">All Status</option>
            <option value="Malicious">Malicious</option>
            <option value="Suspicious">Suspicious</option>
            <option value="Clean">Clean</option>
          </select>
          <button className="threat-intel-btn-secondary" onClick={handleResetTableFilters}>Reset</button>
        </div>

        <div className="threat-intel-table-wrap">
          <table className="threat-intel-table">
            <thead>
              <tr>
                <th>Indicator</th>
                <th>Type</th>
                <th>Threat</th>
                <th>Risk</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {indicatorsError ? (
                <tr>
                  <td colSpan={5} className="empty-table-cell">{indicatorsError}</td>
                </tr>
              ) : filteredIndicators.length === 0 ? (
                <tr>
                  <td colSpan={5} className="empty-table-cell">
                    {indicators.length === 0
                      ? "No indicators stored yet — analyze an email to populate this table."
                      : "No indicators match the selected filters."}
                  </td>
                </tr>
              ) : (
                filteredIndicators.map((entry, index) => (
                  <tr key={`${entry.analysis_id}-${entry.indicator_value}-${index}`}>
                    <td title={entry.indicator_value || ""}>{entry.indicator_value || entry.normalized_value || "Unknown"}</td>
                    <td>{(entry.indicator_type || "unknown").toUpperCase()}</td>
                    <td>{threatFor(entry)}</td>
                    <td>{entry.risk_level || "Unknown"}</td>
                    <td>{statusFor(entry)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
