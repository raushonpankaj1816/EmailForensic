import { useEffect, useState } from "react";
import { apiGet } from "../api/client";
import "./Settings.css";

const SENSITIVITY_KEY = "emailforensic.sensitivity";

export default function Settings() {
  const [activeTab, setActiveTab] = useState("detection");
  const [sensitivity, setSensitivity] = useState(() => {
    try {
      return window.localStorage.getItem(SENSITIVITY_KEY) || "Balanced";
    } catch {
      return "Balanced";
    }
  });
  const [isDirty, setIsDirty] = useState(false);
  const [isSaving, setIsSaving] = useState(false);
  const [toastMessage, setToastMessage] = useState(null);
  const [health, setHealth] = useState(null);
  const [healthError, setHealthError] = useState("");

  // EF-007: show real backend capability status instead of hard-coded "Not configured".
  useEffect(() => {
    const loadHealth = async () => {
      try {
        setHealth(await apiGet("/api/health"));
        setHealthError("");
      } catch (loadError) {
        setHealthError(loadError.message || "Unable to reach the backend service.");
      }
    };
    loadHealth();
  }, []);

  const showToast = (msg) => {
    setToastMessage(msg);
    window.setTimeout(() => setToastMessage(null), 4200);
  };

  const markDirty = () => setIsDirty(true);

  const handleSaveConfig = () => {
    setIsSaving(true);
    window.setTimeout(() => {
      try {
        window.localStorage.setItem(SENSITIVITY_KEY, sensitivity);
        setIsSaving(false);
        setIsDirty(false);
        showToast("Saved locally in this browser. The backend has no settings-persistence API.");
      } catch {
        setIsSaving(false);
        showToast("Browser storage is unavailable — the backend has no settings-persistence API.");
      }
    }, 400);
  };

  const handleDiscardChanges = () => {
    try {
      setSensitivity(window.localStorage.getItem(SENSITIVITY_KEY) || "Balanced");
    } catch {
      setSensitivity("Balanced");
    }
    setIsDirty(false);
    showToast("Local draft cleared.");
  };

  const handleResetFormDefaults = () => {
    setSensitivity("Balanced");
    setIsDirty(false);
    showToast("Local defaults restored.");
  };

  const enginePill = healthError
    ? "● Backend unreachable"
    : health
      ? health.ai_configured
        ? "● AI engine configured"
        : "● AI engine not configured"
      : "● Checking...";

  return (
    <div className="settings-container">
      {toastMessage && (
        <div className="settings-toast-banner">
          <span className="settings-toast-icon">✓</span>
          <span>{toastMessage}</span>
        </div>
      )}

      <div className="settings-tabs-bar">
        <button className={`settings-tab ${activeTab === "detection" ? "active" : ""}`} onClick={() => setActiveTab("detection")}>Detection Engine</button>
        <button className={`settings-tab ${activeTab === "integrations" ? "active" : ""}`} onClick={() => setActiveTab("integrations")}>Integrations</button>
        <button className={`settings-tab ${activeTab === "notifications" ? "active" : ""}`} onClick={() => setActiveTab("notifications")}>Notifications</button>
        <button className={`settings-tab ${activeTab === "security" ? "active" : ""}`} onClick={() => setActiveTab("security")}>Security</button>
        <button className={`settings-tab ${activeTab === "preferences" ? "active" : ""}`} onClick={() => setActiveTab("preferences")}>Analyst Preferences</button>
      </div>

      {activeTab === "detection" && (
        <div className="settings-tab-pane">
          <div className="settings-card settings-engine-card">
            <div className="settings-card-header">
              <div>
                <h2>AI Detection Engine</h2>
                <p className="settings-card-sub">Configure how MailShield AI evaluates suspicious email activity.</p>
              </div>
              <span className="settings-status-pill status-active">{enginePill}</span>
            </div>

            <div className="settings-engine-meta-grid">
              <div className="settings-meta-item">
                <span>Engine Version</span>
                <strong className="text-cyan text-monospace">Not available</strong>
              </div>
              <div className="settings-meta-item">
                <span>Database</span>
                <span className="text-dim">
                  {healthError ? "Unreachable" : health ? (health.database === "ok" ? "Connected" : "Unavailable") : "Checking..."}
                </span>
              </div>
              <div className="settings-meta-item">
                <span>Detection Mode</span>
                <strong>
                  {health
                    ? health.ai_configured
                      ? "Groq LLM + ML model"
                      : "ML model only (no API key)"
                    : "Unknown"}
                </strong>
              </div>
            </div>
          </div>

          <div className="settings-card">
            <div className="settings-card-header">
              <h3>Detection Sensitivity</h3>
            </div>
            <p className="settings-card-sub margin-bottom-md">Adjust neural threshold levels for flagging suspicious payload indicators.</p>

            <div className="settings-sensitivity-grid">
              {["Low", "Balanced", "High", "Aggressive"].map((level) => (
                <div
                  key={level}
                  className={`settings-sens-card ${sensitivity === level ? "active" : ""}`}
                  onClick={() => {
                    setSensitivity(level);
                    markDirty();
                  }}
                >
                  <div className="settings-sens-header">
                    <strong>{level.toUpperCase()}</strong>
                    {sensitivity === level && <span className="settings-check-icon">✓</span>}
                  </div>
                  <small>{sensitivity === level ? "Selected (saved locally on Save)." : "Click to select."}</small>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {activeTab === "integrations" && (
        <div className="settings-tab-pane">
          <div className="settings-card">
            <div className="settings-card-header">
              <div>
                <h2>Threat Intelligence Integrations</h2>
                <p className="settings-card-sub">Connect external intelligence providers to enrich MailShield AI investigations.</p>
              </div>
            </div>

            <div className="settings-form-group">
              <label className="settings-form-label">Integration status</label>
              <input
                type="text"
                className="settings-input-text"
                value="Live: ipapi.co (IP), dns.google + rdap.org (domain)"
                readOnly
              />
            </div>
            <p className="settings-card-sub">
              These providers are called by the backend during IP and domain investigations; no API keys are required
              for the free tiers. Groq API key status:{" "}
              {health ? (health.ai_configured ? "configured" : "not configured") : "checking..."}.
            </p>
          </div>
        </div>
      )}

      {activeTab === "notifications" && (
        <div className="settings-tab-pane">
          <div className="settings-card">
            <div className="settings-card-header">
              <h3>Alert Channels</h3>
            </div>
            <div className="settings-form-group">
              <label className="settings-form-label">Alert configuration</label>
              <input type="text" className="settings-input-text" value="Not configured" readOnly />
            </div>
          </div>
        </div>
      )}

      {activeTab === "security" && (
        <div className="settings-tab-pane">
          <div className="settings-card">
            <div className="settings-card-header">
              <h3>Security Controls</h3>
            </div>
            <div className="settings-form-group">
              <label className="settings-form-label">Controls status</label>
              <input type="text" className="settings-input-text" value="Not configured" readOnly />
            </div>
          </div>
        </div>
      )}

      {activeTab === "preferences" && (
        <div className="settings-tab-pane">
          <div className="settings-card">
            <div className="settings-card-header">
              <h3>Analyst Preferences</h3>
            </div>
            <div className="settings-form-group">
              <label className="settings-form-label">Default timezone</label>
              <input type="text" className="settings-input-text" value="Not configured" readOnly />
            </div>
          </div>
        </div>
      )}

      <div className="settings-footer-actions">
        <button className="settings-btn-secondary" onClick={handleResetFormDefaults}>Reset defaults</button>
        <button className="settings-btn-secondary" onClick={handleDiscardChanges} disabled={!isDirty}>Discard changes</button>
        <button className="settings-btn-primary" onClick={handleSaveConfig} disabled={isSaving}>{isSaving ? "Saving..." : "Save changes"}</button>
      </div>
    </div>
  );
}
