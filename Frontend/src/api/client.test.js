// Unit tests for the central API client (EF-018 contract).
// Verifies: success handling, query-param mapping, FastAPI error mapping,
// non-JSON error bodies, network failures, and the CSV export URL builder.
import { describe, it, expect, vi, afterEach } from 'vitest';
import { API_BASE, apiGet, apiPost, apiPostForm, apiUrl } from './client';

const jsonResponse = (data, status = 200) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => data,
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('API base URL', () => {
  it('defaults to the local backend when VITE_API_BASE_URL is not set', () => {
    // Frontend/.env does not exist, so the documented default must apply.
    expect(API_BASE).toBe('http://127.0.0.1:8000');
  });
});

describe('apiGet', () => {
  it('returns the JSON payload on a successful response', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ total: 11 }));
    vi.stubGlobal('fetch', fetchMock);

    await expect(apiGet('/api/stats/summary')).resolves.toEqual({ total: 11 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0]).toBe('http://127.0.0.1:8000/api/stats/summary');
  });

  it('appends only defined, non-empty params to the query string', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ items: [] }));
    vi.stubGlobal('fetch', fetchMock);

    await apiGet('/api/analysis-history', {
      limit: '5',
      offset: '0',
      q: '',
      skip: null,
      missing: undefined,
    });

    const url = new URL(fetchMock.mock.calls[0][0]);
    expect(url.pathname).toBe('/api/analysis-history');
    expect(url.searchParams.get('limit')).toBe('5');
    expect(url.searchParams.get('offset')).toBe('0');
    expect(url.searchParams.has('q')).toBe(false);
    expect(url.searchParams.has('skip')).toBe(false);
    expect(url.searchParams.has('missing')).toBe(false);
  });

  it('maps a FastAPI detail string onto the thrown error message', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(jsonResponse({ detail: 'Invalid IP address: not-an-ip' }, 400)),
    );

    await expect(apiGet('/api/ip-intelligence/not-an-ip')).rejects.toThrow(
      'Invalid IP address: not-an-ip',
    );
  });

  it('joins FastAPI validation-array details into a single message', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          { detail: [{ msg: 'Field required' }, { msg: 'Input should be a valid integer' }] },
          422,
        ),
      ),
    );

    await expect(apiGet('/api/example')).rejects.toThrow(
      'Field required; Input should be a valid integer',
    );
  });

  it('falls back to the GET error message when the body has no detail', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse({}, 500)));

    await expect(apiGet('/api/health')).rejects.toThrow(
      'Unable to reach the backend service.',
    );
  });

  it('falls back when the error body is not valid JSON', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 502,
        json: () => Promise.reject(new SyntaxError('Unexpected token <')),
      }),
    );

    await expect(apiGet('/api/health')).rejects.toThrow(
      'Unable to reach the backend service.',
    );
  });

  it('propagates network failures from fetch untouched', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Failed to fetch')));

    await expect(apiGet('/api/health')).rejects.toThrow('Failed to fetch');
  });
});

describe('apiPost', () => {
  it('sends a JSON POST body and returns the payload', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ analysis_id: 'an-1' }));
    vi.stubGlobal('fetch', fetchMock);

    await expect(apiPost('/api/analyze-text', { text: 'hello' })).resolves.toEqual({
      analysis_id: 'an-1',
    });

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('http://127.0.0.1:8000/api/analyze-text');
    expect(init.method).toBe('POST');
    expect(init.headers['Content-Type']).toBe('application/json');
    expect(JSON.parse(init.body)).toEqual({ text: 'hello' });
  });

  it('uses the POST fallback message for errors without a detail field', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse({}, 503)));

    await expect(apiPost('/api/analyze-text', { text: 'x' })).rejects.toThrow(
      'The backend rejected the request.',
    );
  });

  it('defaults the body to an empty object when none is provided', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ ok: true }));
    vi.stubGlobal('fetch', fetchMock);

    await apiPost('/api/analyze-text');
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({});
  });
});

describe('apiPostForm', () => {
  it('posts FormData without a manually-set content-type header', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ analysis_id: 'an-2' }));
    vi.stubGlobal('fetch', fetchMock);
    const form = new FormData();
    form.append('file', new File(['x'], 'invoice.eml', { type: 'message/rfc822' }));

    await expect(apiPostForm('/api/analyze-email', form)).resolves.toEqual({
      analysis_id: 'an-2',
    });

    const [, init] = fetchMock.mock.calls[0];
    expect(init.method).toBe('POST');
    expect(init.headers).toBeUndefined();
    expect(init.body).toBe(form);
  });
});

describe('apiUrl (CSV export URL builder)', () => {
  it('builds the absolute export URL with params and never calls fetch', () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    const url = apiUrl('/api/reports/export.csv', {
      date_from: '2026-11-14',
      date_to: '2026-12-13',
      empty: '',
      nil: null,
    });

    expect(url).toBe(
      'http://127.0.0.1:8000/api/reports/export.csv?date_from=2026-11-14&date_to=2026-12-13',
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
