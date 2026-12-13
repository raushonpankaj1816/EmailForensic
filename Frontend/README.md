# EmailForensic — Frontend

React single-page frontend for EmailForensic (MailShield AI): dashboard, email and
text analysis, social-engineering analysis, IP/domain intelligence, analysis
history, threat intelligence, reports and settings.

## Stack

- React 19 + React Router 7, plain JavaScript (no TypeScript)
- Vite 8 with `@vitejs/plugin-react` (dev server and production build)
- `oxlint` for linting
- Vitest 5 + `@testing-library/react` + `jsdom` for unit tests

## Setup

```powershell
cd Frontend
npm install
```

## Commands (verified against `package.json`)

| Command | Script | What it does |
|---|---|---|
| `npm run dev` | `vite` | Dev server at http://localhost:5173 |
| `npm test` | `vitest run` | Unit tests — 4 files, 29 tests |
| `npm run lint` | `oxlint` | Lint the source tree |
| `npm run build` | `vite build` | Production build into `dist/` |
| `npm run preview` | `vite preview` | Serve the production build locally |

## Backend connection

The app calls the backend directly at `http://127.0.0.1:8000` by default
(`src/api/client.js`). Override it at build time with the `VITE_API_BASE_URL`
environment variable. The backend must be running — setup instructions live in
the root `README.md` and `Backend/README.md`.

## Testing

- Config: `vitest.config.js` — reuses `vite.config.js`, jsdom environment,
  setup file `src/test/setup.js` (jest-dom matchers + Testing Library cleanup).
- Tests sit next to the code they cover:
  - `src/api/client.test.js` — API client, error mapping, CSV URL builder
  - `src/pages/Dashboard.test.jsx` — navigation (BUG-1 regression guard)
  - `src/pages/EmailAnalysis.test.jsx` — file validation and analyze flows
  - `src/pages/Reports.test.jsx` — CSV export URL and report generation
- Every test stubs `fetch`; no backend, database or network access is needed.
- Run everything with `npm test`.

## Production build

`npm run build` writes static assets to `dist/`. Use `npm run preview` for a
local check, or deploy `dist/` behind any static file server (the backend API
must be reachable from the browser).
