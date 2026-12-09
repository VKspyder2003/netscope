from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime
import threading

from backend.jobs.models import ReportArtifact, ScanJob, ScanStatus
from reporting.paths import IST_TIMEZONE


class QueueSaturatedError(Exception):
    """Raised when active/queued scan jobs reach the configured concurrency limit."""


def current_ist_iso() -> str:
    """Return the current Asia/Kolkata timestamp in ISO-8601 format."""
    return datetime.now(IST_TIMEZONE).isoformat(timespec="seconds")


class ScanJobManager:
    """Thread-safe in-memory scan job registry and bounded background executor."""

    def __init__(
        self,
        *,
        max_concurrent_scans: int = 2,
        max_queued_scans: int = 8,
    ) -> None:
        self._lock = threading.RLock()
        self._jobs: dict[str, ScanJob] = {}
        self._order: list[str] = []
        self._sequence = 0
        self._max_concurrent = max(1, max_concurrent_scans)
        self._max_total_active = self._max_concurrent + max(1, max_queued_scans)
        self._executor = ThreadPoolExecutor(
            max_workers=self._max_concurrent,
            thread_name_prefix="netscope-scan",
        )
        self._futures: dict[str, Future[None]] = {}

    def _next_scan_id(self) -> str:
        self._sequence += 1
        date_str = datetime.now(IST_TIMEZONE).strftime("%Y%m%d")
        return f"NS-{date_str}-{self._sequence:03d}"

    def active_count(self) -> int:
        """Return count of currently queued or running jobs."""
        with self._lock:
            return sum(
                1
                for job in self._jobs.values()
                if job.status in {ScanStatus.QUEUED, ScanStatus.RUNNING}
            )

    def submit_job(
        self,
        job_factory: Callable[[str, str], ScanJob],
        worker_fn: Callable[[str], None],
    ) -> ScanJob:
        """Register a new queued job and submit it to the bounded executor."""
        with self._lock:
            if self.active_count() >= self._max_total_active:
                raise QueueSaturatedError(
                    "Scan queue is currently full. Wait for an active scan to finish before submitting another."
                )
            scan_id = self._next_scan_id()
            created_at = current_ist_iso()
            job = job_factory(scan_id, created_at)
            self._jobs[scan_id] = job
            self._order.append(scan_id)
            future = self._executor.submit(worker_fn, scan_id)
            self._futures[scan_id] = future
            return job

    def register_completed_job(
        self,
        job_factory: Callable[[str, str], ScanJob],
    ) -> ScanJob:
        """Register an already-processed job (such as an imported XML scan)."""
        with self._lock:
            scan_id = self._next_scan_id()
            created_at = current_ist_iso()
            job = job_factory(scan_id, created_at)
            self._jobs[scan_id] = job
            self._order.append(scan_id)
            return job

    def get_job(self, scan_id: str) -> ScanJob | None:
        """Return the ScanJob for scan_id if present in memory."""
        with self._lock:
            return self._jobs.get(scan_id)

    def list_jobs(self) -> list[ScanJob]:
        """Return all jobs ordered newest-first."""
        with self._lock:
            return [self._jobs[scan_id] for scan_id in reversed(self._order)]

    def mark_running(self, scan_id: str, *, stage: str) -> None:
        """Transition job to running state and record start timestamp."""
        with self._lock:
            job = self._jobs[scan_id]
            job.status = ScanStatus.RUNNING
            job.stage = stage
            if job.started_at is None:
                job.started_at = current_ist_iso()

    def update_stage(self, scan_id: str, stage: str) -> None:
        """Update the current execution stage for a running job."""
        with self._lock:
            job = self._jobs[scan_id]
            job.stage = stage

    def mark_completed(
        self,
        scan_id: str,
        *,
        scan_result,
        analysis_report,
        security_report,
        run_dir,
        artifacts: list[ReportArtifact],
    ) -> None:
        """Store completed scan outputs and mark job finished."""
        with self._lock:
            job = self._jobs[scan_id]
            job.status = ScanStatus.COMPLETED
            job.stage = "completed"
            job.completed_at = current_ist_iso()
            job.scan_result = scan_result
            job.analysis_report = analysis_report
            job.security_report = security_report
            job.run_dir = run_dir
            job.artifacts = list(artifacts)

    def mark_failed(self, scan_id: str, error_message: str) -> None:
        """Record sanitized failure details and mark job failed."""
        with self._lock:
            job = self._jobs[scan_id]
            job.status = ScanStatus.FAILED
            job.stage = "failed"
            job.completed_at = current_ist_iso()
            job.error = error_message

    def shutdown(self, wait: bool = True) -> None:
        """Shut down the background worker executor."""
        self._executor.shutdown(wait=wait)
