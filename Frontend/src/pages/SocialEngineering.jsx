import { useState } from "react";
import { apiPost } from "../api/client";
import "./SocialEngineering.css";

const TABS = [
  ["overview", "Overview"],
  ["techniques", "Techniques"],
  ["evidence", "Evidence"],
  ["recommendation", "Recommendation"],
];

export default function SocialEngineering() {
  const [subject, setSubject] = useState("");
  const [emailContent, setEmailContent] = useState("");
  const [activeTab, setActiveTab] = useState("overview");
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  const handleAnalyze = async () => {
    if (!emailContent.trim()) {
      setError("Paste the email body before analyzing.");
      return;
    }

    setIsAnalyzing(true);
    setError("");
    setResult(null);

    try {
      const payload = await apiPost("/api/analyze-social-engineering", {
        subject: subject.trim(),
        body: emailContent,
      });
      setResult(payload);
    } catch (analyzeError) {
      setError(analyzeError.message || "Unable to reach the backend analysis service.");
    } finally {
      setIsAnalyzing(false);
    }
  };

  const score = Number(result?.social_engineering_score ?? 0);
  const flags = result
    ? [
        ["Urgency", result.urgency],
        ["Authority impersonation", result.authority_impersonation],
        ["Fear", result.fear],
        ["Reward", result.reward],
        ["Secrecy", result.secrecy],
      ]
    : [];

  return (
    <div className="social-engineering-page">
      <div className="se-layout">
        <div className="se-main-panel">
          <div className="se-card">
            <div className="se-card-header">
              <div>
                <span className="se-step">01</span>
                <h2>Email Input</h2>
              </div>
            </div>

            <label className="se-input-label" htmlFor="se-subject">
              Subject (optional)
            </label>
            <input
              id="se-subject"
              type="text"
              className="se-input"
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              placeholder="e.g. URGENT: Your account will be suspended"
            />

            <label className="se-input-label" htmlFor="se-body">
              Email body
            </label>
            <textarea
              id="se-body"
              value={emailContent}
              onChange={(e) => setEmailContent(e.target.value)}
              placeholder="Paste email content here to inspect for manipulation patterns..."
              className="se-textarea"
            />

            {error && <div className="analysis-error">{error}</div>}

            <div className="se-actions">
              <button
                className="se-button-primary"
                disabled={!emailContent.trim() || isAnalyzing}
                onClick={handleAnalyze}
              >
                {isAnalyzing ? "Analyzing..." : "Analyze Behavior"}
              </button>
            </div>
          </div>

          <div className="se-card">
            <div className="se-card-header">
              <div>
                <span className="se-step">02</span>
                <h2>Threat Assessment</h2>
              </div>
              {result && (
                <span className={`se-score-badge ${score >= 61 ? "high" : score >= 41 ? "medium" : "low"}`}>
                  {score} / 100
                </span>
              )}
            </div>

            {isAnalyzing && (
              <div className="se-empty-state">
                <div className="se-empty-icon">◌</div>
                <h3>Analyzing manipulation patterns...</h3>
                <p>The AI engine is inspecting urgency, authority, fear, reward, and secrecy cues.</p>
              </div>
            )}

            {!result && !isAnalyzing && (
              <div className="se-empty-state">
                <div className="se-empty-icon">◌</div>
                <h3>No social engineering data available yet.</h3>
                <p>Paste an email to inspect for manipulation cues.</p>
              </div>
            )}

            {result && (
              <>
                <div className="se-tab-bar">
                  {TABS.map(([tab, label]) => (
                    <button
                      key={tab}
                      className={`se-tab ${activeTab === tab ? "active" : ""}`}
                      onClick={() => setActiveTab(tab)}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <div className="se-analysis-body">
                  {activeTab === "overview" && (
                    <div className="se-overview">
                      <p className="se-summary">{result.explanation || "No explanation returned."}</p>
                      <div className="se-flag-grid">
                        {flags.map(([label, present]) => (
                          <span key={label} className={`se-flag ${present ? "on" : "off"}`}>
                            {present ? "✓" : "—"} {label}
                          </span>
                        ))}
                      </div>
                      <p className="se-summary">
                        <strong>Risk impact:</strong> {result.risk_impact || "Not available"}
                      </p>
                      <p className="se-summary">
                        <strong>Detected:</strong> {result.detected ? "Yes" : "No"}
                      </p>
                    </div>
                  )}

                  {activeTab === "techniques" && (
                    <div className="se-overview">
                      {Array.isArray(result.techniques) && result.techniques.length > 0 ? (
                        <ul className="se-list">
                          {result.techniques.map((technique, index) => (
                            <li key={`${technique}-${index}`}>{technique}</li>
                          ))}
                        </ul>
                      ) : (
                        <p className="se-summary">No manipulation techniques were identified.</p>
                      )}
                    </div>
                  )}

                  {activeTab === "evidence" && (
                    <div className="se-overview">
                      {Array.isArray(result.evidence) && result.evidence.length > 0 ? (
                        <ul className="se-list">
                          {result.evidence.map((item, index) => (
                            <li key={`${item}-${index}`}>{item}</li>
                          ))}
                        </ul>
                      ) : (
                        <p className="se-summary">No supporting evidence was returned.</p>
                      )}
                    </div>
                  )}

                  {activeTab === "recommendation" && (
                    <div className="se-overview">
                      <p className="se-summary">{result.recommendation || "No recommendation returned."}</p>
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
