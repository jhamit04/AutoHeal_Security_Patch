"""FastAPI application — REST API + WebSocket server for AutoHeal."""

from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from autoheal.api.job_store import job_store
from autoheal.api.models import (
    JobApprovalRequest,
    JobModel,
    LLMConfigUpdate,
    ScanTriggerRequest,
    SystemStatusModel,
)
from autoheal.config import settings
from autoheal.orchestrator import Orchestrator

logger = logging.getLogger(__name__)

_start_time = time.time()
_orchestrator: Optional[Orchestrator] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _orchestrator
    # Startup
    logging.basicConfig(
        level=getattr(logging, settings.LOG_LEVEL, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    await job_store.init_db()
    _orchestrator = Orchestrator(settings=settings, job_store=job_store)
    logger.info(f"AutoHeal v1.0.0 started — scanner={settings.SCANNER}, llm={settings.LLM_PRIMARY}")
    yield
    # Shutdown
    logger.info("AutoHeal shutting down")


app = FastAPI(
    title="AutoHeal API",
    description="Autonomous AI Security Patching Pipeline",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── WebSocket connection manager ─────────────────────────────────────────────

class ConnectionManager:
    def __init__(self):
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, message: dict):
        dead = []
        for ws in self.active:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


ws_manager = ConnectionManager()


async def _ws_broadcaster():
    """Background task that broadcasts job updates to all WebSocket clients."""
    async for msg in job_store.subscribe():
        await ws_manager.broadcast(msg)


# ── Health & status ──────────────────────────────────────────────────────────

@app.get("/health", tags=["System"])
async def health():
    return {"status": "ok", "version": "1.0.0"}


@app.get("/status", response_model=SystemStatusModel, tags=["System"])
async def system_status():
    stats = await job_store.stats()
    github_ok = False
    if settings.GITHUB_TOKEN and settings.GITHUB_REPO:
        from autoheal.git.git_manager import GitManager
        gm = GitManager(settings.GITHUB_TOKEN, settings.GITHUB_OWNER, settings.GITHUB_REPO)
        github_ok = await gm.health_check()

    llm_status = _orchestrator.llm_router.status() if _orchestrator else {}

    return SystemStatusModel(
        status="running",
        version="1.0.0",
        scanner=settings.SCANNER,
        llm_status=llm_status,
        github_connected=github_ok,
        active_jobs=stats["by_status"].get("FIXING", 0) + stats["by_status"].get("SCANNING", 0),
        total_jobs=stats["total"],
        uptime_seconds=time.time() - _start_time,
    )


# ── Scan endpoints ───────────────────────────────────────────────────────────

@app.post("/scan/trigger", tags=["Scan"])
async def trigger_scan(req: ScanTriggerRequest):
    """Start a full scan pipeline run. Returns immediately with run_id."""
    if _orchestrator is None:
        return JSONResponse({"error": "Orchestrator not ready"}, status_code=503)

    async def _run():
        try:
            await _orchestrator.run_scan_pipeline(
                scanner_override=req.scanner,
                severity_filter=req.severity_filter.value,
                max_issues=req.max_issues,
                github_repo=req.github_repo,
                auto_pr=req.auto_pr,
                llm_mode=req.llm_mode,
            )
        except Exception as e:
            logger.error(f"Scan pipeline error: {e}", exc_info=True)

    task = asyncio.create_task(_run())
    # Return immediately
    runs = await job_store.list_runs(limit=1)
    return {"message": "Scan started", "note": "Check /runs for run_id"}


@app.get("/runs", tags=["Scan"])
async def list_runs(limit: int = 20):
    runs = await job_store.list_runs(limit=limit)
    return [r.model_dump(mode="json") for r in runs]


@app.get("/runs/{run_id}", tags=["Scan"])
async def get_run(run_id: str):
    run = await job_store.get_run(run_id)
    if not run:
        return JSONResponse({"error": "Run not found"}, status_code=404)
    return run.model_dump(mode="json")


# ── Job endpoints ─────────────────────────────────────────────────────────────

@app.get("/jobs", tags=["Jobs"])
async def list_jobs(status: Optional[str] = None, limit: int = 50, offset: int = 0):
    jobs = await job_store.list_jobs(status=status, limit=limit, offset=offset)
    return [j.model_dump(mode="json") for j in jobs]


@app.get("/jobs/{job_id}", response_model=JobModel, tags=["Jobs"])
async def get_job(job_id: str):
    job = await job_store.get_job(job_id)
    if not job:
        return JSONResponse({"error": "Job not found"}, status_code=404)
    return job


@app.post("/jobs/{job_id}/approve", tags=["Jobs"])
async def approve_job(job_id: str, req: JobApprovalRequest):
    """Manually approve or reject a fix (triggers/skips PR creation)."""
    job = await job_store.get_job(job_id)
    if not job:
        return JSONResponse({"error": "Job not found"}, status_code=404)

    if req.approve:
        # If validation passed but PR wasn't created (e.g. auto_pr=False)
        await job_store.update_job(
            job_id,
            log_messages=(job.log_messages or []) + [f"Manually approved: {req.comment or ''}"],
        )
        return {"message": "Job approved", "job_id": job_id}
    else:
        await job_store.update_job(
            job_id,
            status="SKIPPED",
            log_messages=(job.log_messages or []) + [f"Rejected: {req.comment or ''}"],
        )
        return {"message": "Job rejected", "job_id": job_id}


# ── Config endpoints ──────────────────────────────────────────────────────────

@app.get("/config/llm", tags=["Config"])
async def get_llm_config():
    if _orchestrator is None:
        return {}
    return _orchestrator.llm_router.status()


@app.patch("/config/llm", tags=["Config"])
async def update_llm_config(req: LLMConfigUpdate):
    """Hot-reload LLM strategy without restarting the server."""
    if _orchestrator is None:
        return JSONResponse({"error": "Orchestrator not ready"}, status_code=503)
    _orchestrator.llm_router.update_config(
        primary=req.primary,
        secondary=req.secondary,
        triage=req.triage,
        mode=req.mode,
    )
    return _orchestrator.llm_router.status()


@app.get("/config/scanners", tags=["Config"])
async def get_scanner_config():
    return {
        "current": settings.SCANNER,
        "available": ["mock", "sonarqube", "snyk", "blackduck", "skan", "multi"],
        "configured": {
            "sonarqube": bool(settings.SONARQUBE_TOKEN),
            "snyk": bool(settings.SNYK_TOKEN),
            "blackduck": bool(settings.BLACKDUCK_TOKEN),
            "skan": True,
            "mock": True,
        },
    }


# ── WebSocket ─────────────────────────────────────────────────────────────────

@app.websocket("/ws")
async def websocket_all(ws: WebSocket):
    """Stream all job updates to the client."""
    await ws_manager.connect(ws)
    try:
        while True:
            await ws.receive_text()  # Keep alive
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)


@app.websocket("/ws/jobs/{job_id}")
async def websocket_job(ws: WebSocket, job_id: str):
    """Stream updates for a specific job."""
    await ws.accept()
    # Send current state immediately
    job = await job_store.get_job(job_id)
    if job:
        await ws.send_json(job.model_dump(mode="json"))

    try:
        while True:
            await asyncio.sleep(0.5)
            job = await job_store.get_job(job_id)
            if job:
                await ws.send_json({"event": "job_update", "data": job.model_dump(mode="json")})
                if job.status.value in ("COMPLETED", "FAILED", "SKIPPED"):
                    break
    except WebSocketDisconnect:
        pass


@app.on_event("startup")
async def start_broadcaster():
    asyncio.create_task(_ws_broadcaster())
