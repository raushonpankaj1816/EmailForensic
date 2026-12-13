// Dashboard navigation tests — regression guard for BUG-1 (Phase 5 browser run):
// Dashboard used to call navigate("/analysis-history"), a route that does not
// exist, producing a blank page. The wildcard route below renders "NOT FOUND"
// if any Dashboard control ever navigates to a non-/history path again.
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router-dom';
import Dashboard from './Dashboard';

const jsonResponse = (data, status = 200) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => data,
});

const summaryPayload = {
  total: 11,
  threats_detected: 3,
  high_risk_count: 1,
  phishing_count: 4,
  safe_count: 7,
  by_risk: { critical: 1, high: 1, medium: 2, low: 7 },
  last_analysis_at: '2026-12-12T10:00:00Z',
};

const historyPayload = {
  items: [
    {
      analysis_id: 'an-1',
      subject: 'Quarterly invoice attached',
      sender_email: 'billing@evil.example',
      phishing_verdict: 'PHISHING',
      threat_score: 92,
      risk_level: 'high',
      created_at: '2026-12-12T10:00:00Z',
    },
  ],
};

const healthPayload = { status: 'ok', ai_configured: true, database: 'ok' };

const analysisPayload = {
  analysis_id: 'an-2',
  phishing_result: { verdict: 'PHISHING' },
  detection_result: {
    threat_score: 92,
    safe_score: 4,
    risk_level: 'high',
    reasons: ['Urgency language'],
  },
};

function installFetchMock() {
  const fetchMock = vi.fn(async (input) => {
    const url = String(input);
    if (url.includes('/api/stats/summary')) return jsonResponse(summaryPayload);
    if (url.includes('/api/analyze-text')) return jsonResponse(analysisPayload);
    if (url.includes('/api/analysis-history')) return jsonResponse(historyPayload);
    if (url.includes('/api/health')) return jsonResponse(healthPayload);
    return jsonResponse({ detail: 'Not found' }, 404);
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

function renderDashboard() {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/history" element={<div data-testid="history-page">HISTORY PAGE</div>} />
        <Route path="*" element={<div data-testid="not-found">NOT FOUND</div>} />
      </Routes>
    </MemoryRouter>
  );
}

beforeEach(() => {
  installFetchMock();
});

describe('Dashboard navigation (BUG-1 regression guard)', () => {
  it('row "View" button navigates to /history', async () => {
    renderDashboard();
    await screen.findByText('Quarterly invoice attached');

    fireEvent.click(screen.getByRole('button', { name: 'View' }));

    expect(await screen.findByTestId('history-page')).toBeInTheDocument();
    expect(screen.queryByTestId('not-found')).not.toBeInTheDocument();
  });

  it('"Open Analysis History" button navigates to /history after an analysis', async () => {
    renderDashboard();
    await screen.findByText('Quarterly invoice attached');

    fireEvent.change(screen.getByLabelText('Email content to analyze'), {
      target: { value: 'URGENT: verify your account now' },
    });
    fireEvent.click(screen.getByRole('button', { name: /analyze email/i }));

    expect(await screen.findByText(/Verdict:/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /open analysis history/i }));

    expect(await screen.findByTestId('history-page')).toBeInTheDocument();
    expect(screen.queryByTestId('not-found')).not.toBeInTheDocument();
  });

  it('renders live stats from the backend instead of hard-coded zeros', async () => {
    renderDashboard();

    expect(await screen.findByText('11')).toBeInTheDocument(); // Emails Analyzed
    expect(screen.getByText('3')).toBeInTheDocument(); // Threats Detected
  });
});
