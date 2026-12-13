import { Routes, Route } from "react-router-dom";
import ErrorBoundary from "./components/ErrorBoundary";
import MainLayout from "./components/layout/MainLayout";
import Dashboard from "./pages/Dashboard";
import EmailAnalysis from "./pages/EmailAnalysis";
import SocialEngineering from "./pages/SocialEngineering";
import IpIntelligence from "./pages/IpIntelligence";
import AnalysisHistory from "./pages/AnalysisHistory";
import ThreatIntelligence from "./pages/ThreatIntelligence";
import Reports from "./pages/Reports";
import Settings from "./pages/Settings";

// EF-025: the old PagePlaceholder component was removed here — it had no
// references (grep-verified) and every route now renders a real page.

function App() {
  return (
    <ErrorBoundary>
      <Routes>
        <Route element={<MainLayout />}>
          <Route path="/" element={<Dashboard />} />
          <Route path="/email-analysis" element={<EmailAnalysis />} />
          <Route path="/social-engineering" element={<SocialEngineering />} />
          <Route path="/ip-intelligence" element={<IpIntelligence />} />
          <Route path="/history" element={<AnalysisHistory />} />
          <Route path="/threat-intelligence" element={<ThreatIntelligence />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/settings" element={<Settings />} />
        </Route>
      </Routes>
    </ErrorBoundary>
  );
}

export default App;
