"""In-memory job store with SQLite persistence."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import datetime
from typing import Optional

import aiosqlite

from autoheal.api.models import JobModel, JobStatus, ScanRunModel

logger = logging.getLogger(__name__)

DB_PATH = "autoheal.db"


class JobStore:
    """
    Thread-safe, async job store.
    - In-memory dict for fast reads
    - SQLite for persistence across restarts
    - WebSocket broadcast queue for real-time updates
    """

    def __init__(self):
        self._jobs: dict[str, JobModel] = {}
        self._runs: dict[str, ScanRunModel] = {}
        self._ws_queue: asyncio.Queue = asyncio.Queue()
        self._lock = asyncio.Lock()

    async def init_db(self):
        async with aiosqlite.connect(DB_PATH) as db:
            await db.execute("""
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    data TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)
            await db.execute("""
                CREATE TABLE IF NOT EXISTS scan_runs (
                    run_id TEXT PRIMARY KEY,
                    data TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            await db.commit()

        # Load existing jobs from DB into memory
        async with aiosqlite.connect(DB_PATH) as db:
            async with db.execute("SELECT data FROM jobs ORDER BY created_at DESC LIMIT 500") as cur:
                rows = await cur.fetchall()
                for (data_str,) in rows:
                    try:
                        job = JobModel.model_validate_json(data_str)
                        self._jobs[job.job_id] = job
                    except Exception as e:
                        logger.warning(f"Failed to load job from DB: {e}")

        logger.info(f"JobStore initialised — loaded {len(self._jobs)} jobs from DB")

    async def create_job(self, vuln_data: dict | None = None) -> JobModel:
        job = JobModel(
            job_id=str(uuid.uuid4()),
            status=JobStatus.PENDING,
            vulnerability=vuln_data,
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow(),
        )
        async with self._lock:
            self._jobs[job.job_id] = job
        await self._persist_job(job)
        await self._broadcast("job_created", job)
        return job

    async def update_job(self, job_id: str, **kwargs) -> Optional[JobModel]:
        async with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            # Update fields
            data = job.model_dump()
            data.update(kwargs)
            data["updated_at"] = datetime.utcnow()
            updated = JobModel.model_validate(data)
            self._jobs[job_id] = updated

        await self._persist_job(updated)
        await self._broadcast("job_update", updated)
        return updated

    async def get_job(self, job_id: str) -> Optional[JobModel]:
        return self._jobs.get(job_id)

    async def list_jobs(
        self,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[JobModel]:
        jobs = list(self._jobs.values())
        if status:
            jobs = [j for j in jobs if j.status.value == status]
        jobs.sort(key=lambda j: j.created_at, reverse=True)
        return jobs[offset: offset + limit]

    async def create_run(self, scanner: str, job_ids: list[str]) -> ScanRunModel:
        run = ScanRunModel(
            run_id=str(uuid.uuid4()),
            scanner=scanner,
            status="RUNNING",
            total_vulns=len(job_ids),
            jobs=job_ids,
            started_at=datetime.utcnow(),
        )
        async with self._lock:
            self._runs[run.run_id] = run
        await self._persist_run(run)
        return run

    async def update_run(self, run_id: str, **kwargs) -> Optional[ScanRunModel]:
        async with self._lock:
            run = self._runs.get(run_id)
            if not run:
                return None
            data = run.model_dump()
            data.update(kwargs)
            updated = ScanRunModel.model_validate(data)
            self._runs[run_id] = updated
        await self._persist_run(updated)
        return updated

    async def get_run(self, run_id: str) -> Optional[ScanRunModel]:
        return self._runs.get(run_id)

    async def list_runs(self, limit: int = 20) -> list[ScanRunModel]:
        runs = sorted(self._runs.values(), key=lambda r: r.started_at, reverse=True)
        return runs[:limit]

    async def stats(self) -> dict:
        jobs = list(self._jobs.values())
        by_status = {}
        for j in jobs:
            by_status[j.status.value] = by_status.get(j.status.value, 0) + 1
        return {
            "total": len(jobs),
            "by_status": by_status,
            "total_runs": len(self._runs),
        }

    # ── WebSocket broadcast ────────────────────────────────────────────────

    async def _broadcast(self, event: str, job: JobModel):
        msg = {
            "event": event,
            "job_id": job.job_id,
            "data": job.model_dump(mode="json"),
            "timestamp": datetime.utcnow().isoformat(),
        }
        await self._ws_queue.put(msg)

    async def subscribe(self):
        """Yield WebSocket messages as they arrive."""
        while True:
            msg = await self._ws_queue.get()
            yield msg

    # ── Persistence ───────────────────────────────────────────────────────

    async def _persist_job(self, job: JobModel):
        try:
            async with aiosqlite.connect(DB_PATH) as db:
                await db.execute(
                    """INSERT OR REPLACE INTO jobs (job_id, data, created_at, updated_at)
                       VALUES (?, ?, ?, ?)""",
                    (
                        job.job_id,
                        job.model_dump_json(),
                        job.created_at.isoformat(),
                        job.updated_at.isoformat(),
                    ),
                )
                await db.commit()
        except Exception as e:
            logger.error(f"Failed to persist job {job.job_id}: {e}")

    async def _persist_run(self, run: ScanRunModel):
        try:
            async with aiosqlite.connect(DB_PATH) as db:
                await db.execute(
                    """INSERT OR REPLACE INTO scan_runs (run_id, data, created_at)
                       VALUES (?, ?, ?)""",
                    (run.run_id, run.model_dump_json(), run.started_at.isoformat()),
                )
                await db.commit()
        except Exception as e:
            logger.error(f"Failed to persist run {run.run_id}: {e}")


# Singleton
job_store = JobStore()
