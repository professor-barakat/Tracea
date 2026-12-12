"""HTTP surface of the AI service. Only the worker and the API call it, on the internal network."""

from __future__ import annotations

import os

from fastapi import FastAPI, Header, HTTPException

from . import PROMPT_VERSION
from .models import AnalyzeRequest, AnalyzeResponse
from .providers import Settings, analyze

app = FastAPI(title="TRACEA AI service", version="1.0.0")
SETTINGS = Settings.from_env()
TOKEN = os.getenv("AI_SERVICE_TOKEN", "")


@app.get("/health")
async def health() -> dict:
    return {"ok": True, "provider": SETTINGS.provider, "model": SETTINGS.model or "rules-v1", "prompt_version": PROMPT_VERSION}


@app.post("/v1/analyze", response_model=AnalyzeResponse)
async def analyze_route(req: AnalyzeRequest, authorization: str | None = Header(default=None)) -> AnalyzeResponse:
    if TOKEN and authorization != f"Bearer {TOKEN}":
        raise HTTPException(status_code=401, detail="unauthorized")
    return await analyze(req, SETTINGS)
