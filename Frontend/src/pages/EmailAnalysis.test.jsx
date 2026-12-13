// EmailAnalysis unit tests — file validation and analyze flows.
// The application's actual rule (handleFileChange) is extension-based:
// a file is accepted iff its lowercased name ends with ".eml". There is no
// file-size limit in the existing code, so none is asserted here.
// applyAccept:false is used so the app's own validation is exercised rather
// than the browser's accept-attribute pre-filter.
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import EmailAnalysis from './EmailAnalysis';

const jsonResponse = (data, status = 200) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => data,
});

const analysisPayload = {
  parsed_email: {
    from: 'CEO <ceo@corp.example>',
    subject: 'Wire transfer',
    urls: [],
    attachments: [],
    authentication: {},
  },
  detection_result: { threat_score: 77, safe_score: 15, risk_level: 'high', reasons: ['Unexpected urgency'] },
  phishing_result: { verdict: 'PHISHING', phishing_score: 91 },
  social_engineering_result: { social_engineering_score: 45 },
};

function renderPage() {
  return render(
    <MemoryRouter>
      <EmailAnalysis />
    </MemoryRouter>,
  );
}

const fileInput = () => document.querySelector('input[type="file"]');

beforeEach(() => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input) => {
      const url = String(input);
      if (url.includes('/api/analyze-email')) return jsonResponse(analysisPayload);
      if (url.includes('/api/analyze-text')) return jsonResponse(analysisPayload);
      return jsonResponse({ detail: 'Not found' }, 404);
    }),
  );
});

describe('EmailAnalysis file validation', () => {
  it('accepts a valid .eml file', async () => {
    const user = userEvent.setup();
    renderPage();

    await user.upload(
      fileInput(),
      new File(['From: a@b.c\n'], 'invoice.eml', { type: 'message/rfc822' }),
    );

    expect(screen.getByText('Ready: invoice.eml')).toBeInTheDocument();
    expect(screen.getByText('invoice.eml')).toBeInTheDocument(); // picker label
    expect(screen.queryByText('Please choose a valid .eml file.')).not.toBeInTheDocument();
  });

  it('rejects a non-.eml file with an error and clears the selection', async () => {
    // applyAccept is a setup-level option: disable the browser accept pre-filter
    // so the application's own validation rule is what gets exercised.
    const user = userEvent.setup({ applyAccept: false });
    renderPage();

    await user.upload(
      fileInput(),
      new File(['not an email'], 'notes.txt', { type: 'text/plain' }),
    );

    // The message is intentionally rendered in two places (input card + result
    // waiting state), so scope the assertion to the designated error container.
    expect(
      screen.getByText('Please choose a valid .eml file.', { selector: '.analysis-error' }),
    ).toBeInTheDocument();
    expect(screen.getByText('No input selected')).toBeInTheDocument();
    expect(screen.getByText('Select .eml file')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /analyze email/i })).toBeDisabled();
  });

  it('accepts .eml case-insensitively (existing application rule)', async () => {
    const user = userEvent.setup();
    renderPage();

    await user.upload(
      fileInput(),
      new File(['x'], 'SCAN.EML', { type: 'message/rfc822' }),
    );

    expect(screen.getByText('Ready: SCAN.EML')).toBeInTheDocument();
    expect(screen.queryByText('Please choose a valid .eml file.')).not.toBeInTheDocument();
  });

  it('keeps the analyze button disabled while there is no input', () => {
    renderPage();
    expect(screen.getByRole('button', { name: /analyze email/i })).toBeDisabled();
  });
});

describe('EmailAnalysis analyze flows', () => {
  it('uploads the selected file to /api/analyze-email as FormData and renders results', async () => {
    const user = userEvent.setup();
    const fetchMock = globalThis.fetch;
    renderPage();

    await user.upload(
      fileInput(),
      new File(['From: a@b.c\n'], 'invoice.eml', { type: 'message/rfc822' }),
    );
    await user.click(screen.getByRole('button', { name: /analyze email/i }));

    expect(await screen.findByText('RESULTS LOADED')).toBeInTheDocument();

    const call = fetchMock.mock.calls.find(([u]) => String(u).includes('/api/analyze-email'));
    expect(call).toBeTruthy();
    const [url, init] = call;
    expect(String(url)).toBe('http://127.0.0.1:8000/api/analyze-email');
    expect(init.method).toBe('POST');
    expect(init.body).toBeInstanceOf(FormData);
    const sent = init.body.get('file');
    expect(sent).toBeInstanceOf(File);
    expect(sent.name).toBe('invoice.eml');
  });

  it('sends pasted text to /api/analyze-text as JSON', async () => {
    const user = userEvent.setup();
    const fetchMock = globalThis.fetch;
    renderPage();

    await user.type(screen.getByPlaceholderText(/paste the email content/i), 'urgent wire transfer now');
    await user.click(screen.getByRole('button', { name: /analyze email/i }));

    expect(await screen.findByText('RESULTS LOADED')).toBeInTheDocument();

    const call = fetchMock.mock.calls.find(([u]) => String(u).includes('/api/analyze-text'));
    expect(call).toBeTruthy();
    const [url, init] = call;
    expect(String(url)).toBe('http://127.0.0.1:8000/api/analyze-text');
    expect(init.method).toBe('POST');
    expect(JSON.parse(init.body)).toEqual({ text: 'urgent wire transfer now' });
  });

  it('surfaces backend failures as a visible error state', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('Backend exploded')));
    const user = userEvent.setup();
    renderPage();

    await user.type(screen.getByPlaceholderText(/paste the email content/i), 'anything');
    await user.click(screen.getByRole('button', { name: /analyze email/i }));

    expect((await screen.findAllByText('Backend exploded')).length).toBeGreaterThan(0);
    expect(screen.getAllByText('ERROR').length).toBeGreaterThan(0);
  });
});
