import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { apiGet } from "../api/client";
import "./IpIntelligence.css";

const fallbackText = "Not available";

const getBadgeClass = (rating) => {
  if (rating === "high") return "rating-high";
  if (rating === "medium") return "rating-medium";
  return "rating-low";
};

const formatBoolean = (value) => {
  if (value === true) return "Yes";
  if (value === false) return "No";
  return fallbackText;
};

const formatValue = (value, fallback = fallbackText) => {
  if (value === null || value === undefined || value === "") return fallback;
  return value;
};

export default function IpIntelligence() {
  const [searchParams] = useSearchParams();
  // EF-026: deep-link values (?ip=...) are read once at mount instead of being
  // pushed into state by an effect; in-app links mount this page fresh.
  const [searchIp, setSearchIp] = useState(() => searchParams.get("ip")?.trim() || "");
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [isSearching, setIsSearching] = useState(false);

  const lookupIp = useCallback(async (ipValue) => {
    const ip = (ipValue ?? "").trim();
    if (!ip) return;

    setIsSearching(true);
    setError("");

    try {
      const payload = await apiGet(`/api/ip-intelligence/${encodeURIComponent(ip)}`);
      setResult(payload);
    } catch (lookupError) {
      setResult(null);
      setError(lookupError.message || "Unable to query IP telemetry.");
    } finally {
      setIsSearching(false);
    }
  }, []);

  const handleLookup = () => {
    lookupIp(searchIp);
  };

  useEffect(() => {
    const ipFromQuery = searchParams.get("ip")?.trim();
    if (!ipFromQuery) return;

    // oxlint-disable-next-line react/set-state-in-effect -- intentional deep-link lookup on mount; it must flip its loading flag before awaiting.
    lookupIp(ipFromQuery);
  }, [searchParams, lookupIp]);

  const mapUrl = result?.latitude != null && result?.longitude != null
    ? `https://www.google.com/maps?q=${result.latitude},${result.longitude}&z=6&output=embed`
    : null;

  const threatRating = result?.threat_rating || "low";
  const threatLabel = result ? `${threatRating.charAt(0).toUpperCase()}${threatRating.slice(1)}` : fallbackText;

  return (
    <div className="ip-intelligence-page">
      <div className="ip-banner">
        {/* EF-010: page title/subtitle live in the shared topbar (MainLayout);
            only the page-specific engine badge remains here. */}
        <div className="ip-banner-text">
          <span className="ip-badge-pill">NETWORK THREAT TELEMETRY</span>
        </div>
        <div className="ip-engine-badge">
          <span className="ip-pulse-dot" />
          {result ? "GEO-IP DATABASE READY" : "GEO-IP DATABASE UNINITIALIZED"}
        </div>
      </div>

      <div className="ip-card ip-search-card">
        <div className="ip-card-header">
          <div className="ip-title-group">
            <span className="ip-step">01</span>
            <div>
              <h3>Target IP Lookup</h3>
              <p className="ip-subtext">Enter an IPv4/IPv6 address to begin lookup.</p>
            </div>
          </div>
        </div>

        <div className="ip-search-body">
          <div className="ip-input-wrap">
            <span className="ip-input-icon">⌕</span>
            <input
              type="text"
              className="ip-input"
              value={searchIp}
              onChange={(e) => setSearchIp(e.target.value)}
              placeholder="e.g. 93.114.69.213"
              onKeyDown={(e) => e.key === "Enter" && handleLookup()}
            />
          </div>
          <button className="ip-lookup-btn" onClick={handleLookup} disabled={isSearching || !searchIp.trim()}>
            {isSearching ? (
              <>
                <span className="ip-spinner" /> RESOLVING...
              </>
            ) : (
              <>
                <span>QUERY IP TELEMETRY</span>
                <span className="ip-btn-arrow">→</span>
              </>
            )}
          </button>
        </div>
      </div>

      {error && <div className="ip-card ip-info-card"><p className="ip-subtext" style={{ color: "#ff9e9e" }}>{error}</p></div>}

      <div className="ip-main-grid">
        <div className="ip-left-panel">
          <div className="ip-card ip-info-card">
            <div className="ip-section-title">
              <span className="ip-sec-tag">BASIC</span>
              <h4>Core Parameters</h4>
            </div>
            <div className="ip-data-rows">
              <div className="ip-data-row">
                <span className="ip-label">IP Address</span>
                <strong className="ip-val highlight">{formatValue(result?.ip)}</strong>
              </div>
              <div className="ip-data-row">
                <span className="ip-label">Status</span>
                <span className="ip-val-badge status-online">{result ? "Online" : fallbackText}</span>
              </div>
              <div className="ip-data-row">
                <span className="ip-label">Threat Rating</span>
                <span className={`ip-val-badge ${result ? getBadgeClass(threatRating) : "rating-low"}`}>
                  {result ? threatLabel : fallbackText}
                </span>
              </div>
              <div className="ip-data-row">
                <span className="ip-label">Type</span>
                <span className="ip-val">{formatValue(result?.ip_type)}</span>
              </div>
            </div>
          </div>

          <div className="ip-card ip-info-card">
            <div className="ip-section-title">
              <span className="ip-sec-tag">LOCATION</span>
              <h4>Geographic Location</h4>
            </div>
            <div className="ip-data-rows">
              <div className="ip-data-row">
                <span className="ip-label">Continent</span>
                <span className="ip-val">{formatValue(result?.continent)}</span>
              </div>
              <div className="ip-data-row">
                <span className="ip-label">Country</span>
                <span className="ip-val">{formatValue(result?.country)}</span>
              </div>
              <div className="ip-data-row">
                <span className="ip-label">Region</span>
                <span className="ip-val">{formatValue(result?.region)}</span>
              </div>
              <div className="ip-data-row">
                <span className="ip-label">City</span>
                <span className="ip-val">{formatValue(result?.city)}</span>
              </div>
              <div className="ip-data-row">
                <span className="ip-label">ZIP / Postal</span>
                <span className="ip-val">{formatValue(result?.postal_code)}</span>
              </div>
              <div className="ip-data-row">
                <span className="ip-label">Latitude</span>
                <span className="ip-val coord">{formatValue(result?.latitude)}</span>
              </div>
              <div className="ip-data-row">
                <span className="ip-label">Longitude</span>
                <span className="ip-val coord">{formatValue(result?.longitude)}</span>
              </div>
              <div className="ip-data-row">
                <span className="ip-label">Timezone</span>
                <span className="ip-val">{formatValue(result?.timezone)}</span>
              </div>
            </div>
          </div>

          <div className="ip-card ip-info-card">
            <div className="ip-section-title">
              <span className="ip-sec-tag">NETWORK & ASN</span>
              <h4>Infrastructure & Carrier</h4>
            </div>
            <div className="ip-data-rows">
              <div className="ip-data-row">
                <span className="ip-label">ISP</span>
                <span className="ip-val">{formatValue(result?.isp)}</span>
              </div>
              <div className="ip-data-row">
                <span className="ip-label">Organization</span>
                <span className="ip-val">{formatValue(result?.organization)}</span>
              </div>
              <div className="ip-data-row">
                <span className="ip-label">ASN</span>
                <span className="ip-val asn-code">{formatValue(result?.asn)}</span>
              </div>
              <div className="ip-data-row">
                <span className="ip-label">AS Name</span>
                <span className="ip-val">{formatValue(result?.as_name)}</span>
              </div>
            </div>
          </div>

          <div className="ip-card ip-info-card">
            <div className="ip-section-title">
              <span className="ip-sec-tag">SECURITY</span>
              <h4>Risk Flags & Anonymity</h4>
            </div>
            <div className="ip-security-grid">
              <div className={`ip-sec-item ${result?.proxy ? "warning" : "clear"}`}>
                <span className="ip-sec-label">Proxy</span>
                <span className="ip-sec-bool">{formatBoolean(result?.proxy)}</span>
              </div>
              <div className={`ip-sec-item ${result?.hosting ? "warning" : "clear"}`}>
                <span className="ip-sec-label">Hosting</span>
                <span className="ip-sec-bool">{formatBoolean(result?.hosting)}</span>
              </div>
              <div className={`ip-sec-item ${result?.vpn ? "warning" : "clear"}`}>
                <span className="ip-sec-label">VPN</span>
                <span className="ip-sec-bool">{formatBoolean(result?.vpn)}</span>
              </div>
              <div className={`ip-sec-item ${result?.tor_exit_node ? "danger" : "clear"}`}>
                <span className="ip-sec-label">Tor Exit Node</span>
                <span className="ip-sec-bool">{formatBoolean(result?.tor_exit_node)}</span>
              </div>
            </div>
          </div>
        </div>

        <div className="ip-right-panel">
          <div className="ip-card ip-map-card">
            <div className="ip-map-header">
              <div className="ip-map-title">
                <span className="ip-map-icon">📍</span>
                <div>
                  <h3>Geolocation with MAP</h3>
                  <p className="ip-subtext">
                    {mapUrl ? `${result?.city || "Location"}, ${result?.country || "Unknown"}` : "No location data available yet."}
                  </p>
                </div>
              </div>
            </div>

            <div className="ip-map-container">
              {mapUrl ? (
                <iframe
                  title="IP geolocation map"
                  className="ip-map-iframe"
                  src={mapUrl}
                  loading="lazy"
                  allowFullScreen
                />
              ) : (
                <div className="ip-map-empty-state">No map data available yet.</div>
              )}
            </div>

            <div className="ip-map-footer">
              <div className="ip-footer-item">
                <span>TIMEZONE:</span>
                <strong>{formatValue(result?.timezone)}</strong>
              </div>
              <div className="ip-footer-item">
                <span>POSTAL CODE:</span>
                <strong>{formatValue(result?.postal_code)}</strong>
              </div>
              <div className="ip-footer-item">
                <span>CARRIER:</span>
                <strong>{formatValue(result?.isp)}</strong>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
