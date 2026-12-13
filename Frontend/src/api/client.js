// Central API access for the EmailForensic frontend (EF-018).
// Every page previously hardcoded http://127.0.0.1:8000 in four places; the base
// URL now lives here and can be overridden with VITE_API_BASE_URL at build time.
const DEFAULT_BASE = "http://127.0.0.1:8000";

export const API_BASE = String(import.meta.env.VITE_API_BASE_URL || DEFAULT_BASE).replace(/\/+$/, "");

/** FastAPI errors may return `detail` as a string or as a validation array. */
function detailToMessage(payload, fallback) {
  const detail = payload?.detail;
  if (typeof detail === "string" && detail.trim()) return detail;
  if (Array.isArray(detail)) {
    const messages = detail
      .map((entry) => (typeof entry?.msg === "string" ? entry.msg : null))
      .filter(Boolean);
    if (messages.length) return messages.join("; ");
  }
  return fallback;
}

async function handleResponse(response, fallback) {
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(detailToMessage(payload, fallback || `Request failed (HTTP ${response.status}).`));
  }
  return payload;
}

export async function apiGet(path, params) {
  const url = new URL(`${API_BASE}${path}`);
  if (params) {
    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== "") {
        url.searchParams.set(key, String(value));
      }
    });
  }

  const response = await fetch(url.toString());
  return handleResponse(response, "Unable to reach the backend service.");
}

export async function apiPost(path, body) {
  const response = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body ?? {}),
  });
  return handleResponse(response, "The backend rejected the request.");
}

export async function apiPostForm(path, formData) {
  const response = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    body: formData,
  });
  return handleResponse(response, "The backend rejected the request.");
}

/** Builds an absolute URL for downloads (CSV export links). */
export function apiUrl(path, params) {
  const url = new URL(`${API_BASE}${path}`);
  if (params) {
    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== "") {
        url.searchParams.set(key, String(value));
      }
    });
  }
  return url.toString();
}
