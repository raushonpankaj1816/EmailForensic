import { useState, useEffect } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { NAV_ITEMS } from "../../constants/navigation";
import "../../pages/Dashboard.css";

export default function MainLayout() {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const location = useLocation();

  // EF-026: close the mobile sidebar on navigation using the render-time
  // adjustment pattern instead of setState inside an effect.
  const [lastPath, setLastPath] = useState(location.pathname);
  if (lastPath !== location.pathname) {
    setLastPath(location.pathname);
    setSidebarOpen(false);
  }

  useEffect(() => {
    if (!sidebarOpen) return;

    const handleEscape = (e) => {
      if (e.key === "Escape") setSidebarOpen(false);
    };

    document.addEventListener("keydown", handleEscape);
    return () => document.removeEventListener("keydown", handleEscape);
  }, [sidebarOpen]);

  const getPageHeader = () => {
    switch (location.pathname) {
      case "/email-analysis":
        return {
          eyebrow: "EMAIL FORENSICS / ANALYSIS",
          title: "Email Analysis",
          subtitle: "Analyze suspicious emails and identify potential phishing, spoofing and malicious indicators",
        };
      case "/social-engineering":
        return {
          eyebrow: "BEHAVIORAL THREAT DETECTION",
          title: "Social Engineering Analysis",
          subtitle: "Inspect urgency triggers, authority impersonation, coercion, and psychological manipulation vectors",
        };
      case "/ip-intelligence":
        return {
          eyebrow: "NETWORK GEOLOCATION & CARRIER TELEMETRY",
          title: "IP Intelligence & Geolocation",
          subtitle: "Inspect geographic coordinates, ISP/ASN ownership, proxy status, and live interactive map location",
        };
      case "/history":
        return {
          eyebrow: "FORENSIC LOGS",
          title: "Analysis History",
          subtitle: "Review historical email scan records and threat telemetry",
        };
      case "/threat-intelligence":
        return {
          eyebrow: "THREAT DATABASE",
          title: "Threat Intelligence",
          subtitle: "Real-time threat feeds, malware signatures and IOC database",
        };
      case "/reports":
        return {
          eyebrow: "SECURITY REPORTS",
          title: "Executive Reports",
          subtitle: "Generate and export SOC security metrics and compliance reports",
        };
      case "/settings":
        return {
          eyebrow: "SYSTEM CONFIGURATION",
          title: "Settings & Integrations",
          subtitle: "Manage detection rules, API keys and notification webhooks",
        };
      case "/":
      default:
        return {
          eyebrow: "SECURITY OPERATIONS CENTER",
          title: "Security Dashboard",
          subtitle: "Monitor and analyze suspicious email activity",
        };
    }
  };

  const headerInfo = getPageHeader();

  return (
    <div
      className={`dashboard ${sidebarOpen ? "sidebar-open" : ""} ${
        sidebarCollapsed ? "sidebar-collapsed" : ""
      }`}
    >
      {sidebarOpen && (
        <div className="mobile-overlay" onClick={() => setSidebarOpen(false)} />
      )}

      <aside className="sidebar">
        <div className="sidebar-header">
          <div className="logo">
            <span className="logo-mark">◈</span>
            {!sidebarCollapsed && (
              <span className="logo-text">
                MAIL<span>SHIELD</span> AI
              </span>
            )}
          </div>
          <button
            type="button"
            className="sidebar-toggle-btn"
            onClick={() => setSidebarCollapsed((prev) => !prev)}
            aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {sidebarCollapsed ? "»" : "«"}
          </button>
        </div>

        <nav>
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.label}
              to={item.path}
              end={item.path === "/"}
              className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}
              onClick={() => setSidebarOpen(false)}
              title={sidebarCollapsed ? item.label : undefined}
              aria-label={item.label}
            >
              <span className="nav-icon">{item.icon}</span>
              {!sidebarCollapsed && <span className="nav-label">{item.label}</span>}
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="system-status" title="System status">
            <span className="status-dot" />
            {!sidebarCollapsed && "SYSTEM STATUS"}
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="topbar-left">
            <button
              className="hamburger"
              aria-label="Toggle sidebar"
              aria-expanded={sidebarOpen}
              onClick={() => setSidebarOpen((v) => !v)}
            >
              ☰
            </button>
            <div>
              <p className="eyebrow">{headerInfo.eyebrow}</p>
              <h1>{headerInfo.title}</h1>
              <p className="subtitle">{headerInfo.subtitle}</p>
            </div>
          </div>

          <div className="topbar-right" />
        </header>

        <Outlet />
      </main>
    </div>
  );
}
