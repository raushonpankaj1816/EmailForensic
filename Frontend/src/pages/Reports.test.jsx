// Reports unit tests — CSV export URL generation, severity/time-range query
// params, the generate flow, and error handling when summary loading fails.
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import Reports from './Reports';

const jsonResponse = (data, status = 200) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => data,
});

const summaryPayload = {
  total: 11,
  threats_detected: 3,
  phishing_count: 4,
  safe_count: 7,
  by_risk: { critical: 1, high: 1, medium: 2, low: 7 },
  last_analysis_at: '2026-12-12T10:00:00Z',
};

const isoDay = (date) => date.toISOString().slice(0, 10);
const today = () => isoDay(new Date());
const daysAgo = (days) => {
  const d = new Date();
  d.setDate(d.getDate() - days);
  return isoDay(d);
};

const exportLink = () => screen.getByRole('link', { name: /export csv/i });
const exportUrl = () => new URL(exportLink().getAttribute('href'));

beforeEach(() => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input) => {
      const url = String(input);
      if (url.includes('/api/stats/summary')) return jsonResponse(summaryPayload);
      return jsonResponse({ detail: 'Not found' }, 404);
    }),
  );
});

describe('Reports CSV export URL', () => {
  it('links the export endpoint with the default 30-day date window', async () => {
    render(<Reports />);
    await screen.findByText('Stored in history'); // summary loaded (unique stats sub)

    const url = exportUrl();

    expect(url.origin + url.pathname).toBe('http://127.0.0.1:8000/api/reports/export.csv');
    expect(url.searchParams.get('date_from')).toBe(daysAgo(29));
    expect(url.searchParams.get('date_to')).toBe(today());
    expect(url.searchParams.get('risk_level')).toBeNull(); // all severities selected = no filter
    expect(exportLink()).toHaveAttribute('download', 'emailforensic_report.csv');
  });

  it('includes risk_level only for a partial severity selection', async () => {
    const user = userEvent.setup();
    render(<Reports />);
    await screen.findByText('Stored in history');

    await user.click(screen.getByLabelText('Low'));
    expect(exportUrl().searchParams.get('risk_level')).toBe('critical,high,medium');

    for (const label of ['Critical', 'High', 'Medium']) {
      await user.click(screen.getByLabelText(label));
    }
    // Existing behaviour: selecting zero severities omits the filter entirely.
    expect(exportUrl().searchParams.has('risk_level')).toBe(false);
  });

  it('maps the selected time range onto date_from/date_to', async () => {
    const user = userEvent.setup();
    render(<Reports />);
    await screen.findByText('Stored in history');

    // Two comboboxes exist: REPORT TYPE (0) and TIME RANGE (1).
    const timeRangeSelect = screen.getAllByRole('combobox')[1];
    await user.selectOptions(timeRangeSelect, 'Today');

    const url = exportUrl();
    expect(url.searchParams.get('date_from')).toBe(today());
    expect(url.searchParams.get('date_to')).toBe(today());
  });
});

describe('Reports generate flow', () => {
  it('creates a report session entry when GENERATE REPORT is clicked', async () => {
    const user = userEvent.setup();
    // The generator clicks a temporary <a>; stub navigation to keep jsdom quiet.
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => {});
    render(<Reports />);
    await screen.findByText('Stored in history');

    await user.click(screen.getByRole('button', { name: /generate report/i }));

    expect(await screen.findByText(/RPT-/)).toBeInTheDocument(); // Report ID
    expect(screen.getByText('Generated')).toBeInTheDocument(); // status tag
    expect(clickSpy).toHaveBeenCalledTimes(1);
  });

  it('disables generation and shows the error when summary loading fails', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('Backend exploded')));
    render(<Reports />);

    expect(await screen.findByText('Backend exploded')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /generate report/i })).toBeDisabled();
    expect(screen.getByText('Summary unavailable.')).toBeInTheDocument();
  });

  it('refuses to generate when the PDF format is selected', async () => {
    const user = userEvent.setup();
    render(<Reports />);
    await screen.findByText('Stored in history');

    await user.click(screen.getByRole('radio', { name: /pdf document/i }));

    expect(screen.getByText(/pdf export is not available in this build/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /generate report/i })).toBeDisabled();
  });
});
