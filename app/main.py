"""FastAPI entrypoint for SecPulse."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.pdf_report import render_pdf_bytes
from app.scanner import run_audit
from app.security import UnsafeTargetError
from app.storage import get_scan, init_db, list_scans, save_scan

STATIC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="SecPulse — Web Security Auditor",
    version="1.0.0",
    lifespan=lifespan,
)


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=512)


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "secpulse"}


@app.post("/api/scan")
async def create_scan(req: ScanRequest):
    try:
        report = await run_audit(req.url)
    except UnsafeTargetError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except httpx.TimeoutException as exc:
        raise HTTPException(status_code=504, detail="Target timed out after 10 seconds.") from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"HTTP fetch failed: {exc}") from exc

    scan_id = save_scan(report)
    report["id"] = scan_id
    return report


@app.get("/api/scans")
def read_scans(limit: int = 15):
    return {"scans": list_scans(limit=max(1, min(limit, 50)))}


@app.get("/api/scans/{scan_id}")
def read_scan(scan_id: int):
    report = get_scan(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return report


@app.get("/api/scans/{scan_id}/pdf")
def download_pdf(scan_id: int):
    report = get_scan(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Scan not found.")
    pdf_bytes = render_pdf_bytes(report)
    filename = f"secpulse-{report.get('domain', 'report')}-{scan_id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))
