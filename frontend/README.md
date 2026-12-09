# NetScope Frontend (React + TypeScript + MUI)

The `frontend/` directory contains the React + Vite + Material UI web dashboard for NetScope.

## Tech Stack

- React 18 + TypeScript (strict mode)
- Vite (dev server on `127.0.0.1:5173` with `/api` proxy to `127.0.0.1:8000`)
- Material UI (`@mui/material`, `@mui/icons-material`)
- React Router v6
- Vitest + React Testing Library

## Running Locally

```bash
cd frontend
npm install
npm run dev
```

Make sure the FastAPI backend is running on `127.0.0.1:8000` so `/api/*` requests proxy cleanly.

## Checks & Production Build

```bash
npm run typecheck
npm run test
npm run build
```
