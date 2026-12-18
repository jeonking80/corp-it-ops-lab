"""Async job manager with thread-safe log streaming for SSE endpoints."""

from __future__ import annotations

import asyncio
import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Callable

from .config import OpsMode
from .models import JobDetail, JobStatus, JobSummary


@dataclass
class JobRecord:
    job_id: str
    operation: str
    mode: OpsMode
    status: JobStatus = "queued"
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finished_at: str | None = None
    duration_sec: float | None = None
    logs: list[str] = field(default_factory=list)
    result: dict[str, Any] | None = None
    error: str | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)

    def append_log(self, line: str) -> None:
        clean = line.rstrip("\r\n")
        if not clean:
            return
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        with self.lock:
            self.logs.append(f"[{ts}] {clean}")

    def mark_running(self) -> None:
        with self.lock:
            self.status = "running"

    def mark_done(self, result: dict[str, Any], start_mono: float) -> None:
        with self.lock:
            self.status = "succeeded"
            self.result = result
            self.finished_at = datetime.now(timezone.utc).isoformat()
            self.duration_sec = round(time.monotonic() - start_mono, 2)

    def mark_failed(self, error: str, start_mono: float) -> None:
        with self.lock:
            self.status = "failed"
            self.error = error
            self.finished_at = datetime.now(timezone.utc).isoformat()
            self.duration_sec = round(time.monotonic() - start_mono, 2)

    def to_summary(self) -> JobSummary:
        with self.lock:
            return JobSummary(
                jobId=self.job_id,
                operation=self.operation,
                status=self.status,
                mode=self.mode,
                startedAt=self.started_at,
                finishedAt=self.finished_at,
                durationSec=self.duration_sec,
            )

    def to_detail(self) -> JobDetail:
        with self.lock:
            return JobDetail(
                jobId=self.job_id,
                operation=self.operation,
                status=self.status,
                mode=self.mode,
                startedAt=self.started_at,
                finishedAt=self.finished_at,
                durationSec=self.duration_sec,
                logs=list(self.logs),
                result=self.result,
                error=self.error,
            )


class JobManager:
    def __init__(self, max_jobs: int = 100) -> None:
        self._jobs: dict[str, JobRecord] = {}
        self._order: list[str] = []
        self._lock = threading.Lock()
        self._max_jobs = max_jobs

    def create_and_start(
        self,
        operation: str,
        mode: OpsMode,
        worker: Callable[[Callable[[str], None]], dict[str, Any]],
    ) -> JobSummary:
        job_id = uuid.uuid4().hex[:12]
        record = JobRecord(job_id=job_id, operation=operation, mode=mode)
        with self._lock:
            self._jobs[job_id] = record
            self._order.append(job_id)
            while len(self._order) > self._max_jobs:
                oldest = self._order.pop(0)
                self._jobs.pop(oldest, None)

        def _runner() -> None:
            start_mono = time.monotonic()
            record.mark_running()
            try:
                res = worker(record.append_log)
                record.mark_done(res, start_mono)
            except Exception as exc:  # noqa: BLE001
                record.append_log(f"[ERROR] {exc}")
                record.mark_failed(str(exc), start_mono)

        thread = threading.Thread(target=_runner, name=f"ops-job-{job_id}", daemon=True)
        thread.start()
        return record.to_summary()

    def list_jobs(self) -> list[JobSummary]:
        with self._lock:
            ids = list(reversed(self._order))
            return [self._jobs[jid].to_summary() for jid in ids if jid in self._jobs]

    def get_job(self, job_id: str) -> JobDetail | None:
        with self._lock:
            rec = self._jobs.get(job_id)
        return rec.to_detail() if rec else None

    async def stream_job(self, job_id: str) -> AsyncIterator[str]:
        cursor = 0
        while True:
            with self._lock:
                rec = self._jobs.get(job_id)
            if rec is None:
                payload = json.dumps({"error": "Job not found"}, ensure_ascii=False)
                yield f"event: error\ndata: {payload}\n\n"
                return

            with rec.lock:
                chunk = rec.logs[cursor:]
                cursor += len(chunk)
                status = rec.status
                detail_dict = (
                    {
                        "jobId": rec.job_id,
                        "operation": rec.operation,
                        "status": rec.status,
                        "durationSec": rec.duration_sec,
                        "result": rec.result,
                        "error": rec.error,
                    }
                    if status in ("succeeded", "failed")
                    else None
                )

            for line in chunk:
                payload = json.dumps({"line": line}, ensure_ascii=False)
                yield f"event: log\ndata: {payload}\n\n"

            if detail_dict is not None:
                evt = "done" if status == "succeeded" else "error"
                payload = json.dumps(detail_dict, ensure_ascii=False)
                yield f"event: {evt}\ndata: {payload}\n\n"
                return

            await asyncio.sleep(0.05)
