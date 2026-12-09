# NetScope Backend (FastAPI)

The `backend/` package provides a local-first REST API adapter around NetScope's existing Python scanning, parsing, analysis, and reporting modules.

## Structure

- `app.py`: FastAPI application factory, CORS configuration, and lifespan shutdown.
- `config.py`: Local-only runtime settings (`127.0.0.1:8000` default, concurrency limits, upload size limits).
- `api/routes/`: `health.py`, `scans.py`, `results.py`, and `reports.py`.
- `schemas/`: Pydantic request/response models.
- `services/`: Orchestration adapters calling `target_resolver.py`, `scanner.py`, `parser.py`, `analysis/`, and `reporting/`.
- `jobs/`: Thread-safe in-memory job manager backed by a bounded `ThreadPoolExecutor`.
- `tests/`: FastAPI `TestClient` API tests.

## Running Locally

From the repository root:

```bash
pip install -r requirements.txt
python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000
```

Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

## Testing

```bash
pytest backend/tests -v
```

## Notes

- Scan job state is stored in memory and resets when the FastAPI process restarts.
- Generated scan, analysis, and report files written to `reports_generated/` remain on disk.
- The backend binds to `127.0.0.1` by default and requires explicit `--scope` / `scope` authorization for every live scan.
