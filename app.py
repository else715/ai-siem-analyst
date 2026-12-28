"""Local analyst service. Start with python -m uvicorn app:app --host 127.0.0.1"""
from contextlib import asynccontextmanager
from pathlib import Path
import json
import os
import threading

from fastapi import FastAPI, Query, HTTPException
from fastapi.responses import FileResponse
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.staticfiles import StaticFiles
import joblib
import torch

from dataset import fingerprint
from events import Flow, Store, score
from indexer import Elastic

BASE = Path(__file__).resolve().parent


def create_app(directory=None, database=None):
    @asynccontextmanager
    async def lifespan(api):
        root = Path(directory or os.getenv("MODEL_DIR", "artifacts"))
        report = json.loads((root / "metrics.json").read_text(encoding="utf8"))
        path = root / "model.joblib"
        if fingerprint(path) != report["model_sha256"]:
            raise RuntimeError("Model does not match metrics.json")
        torch.set_num_threads(2)
        api.state.model = joblib.load(path)  # only load artifacts from trusted runs
        api.state.report = report
        store = Store(database or os.getenv("SIEM_DATABASE", "siem.sqlite"))
        api.state.store = store
        url = os.getenv("ES_URL")
        api.state.elastic = bool(url)
        stop, thread = threading.Event(), None
        if url:
            client = Elastic(url, os.getenv("ES_API_KEY"), os.getenv("ES_CA") or True)
            thread = threading.Thread(target=client.worker, args=(store, stop), daemon=True)
            thread.start()
        try:
            yield
        finally:
            stop.set()
            if thread:
                thread.join(timeout=3)

    api = FastAPI(title="Hybrid ML SIEM", version="1.0", lifespan=lifespan)
    api.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])
    api.mount("/ui", StaticFiles(directory=BASE / "web"), name="ui")

    @api.get("/")
    def home():
        return FileResponse(BASE / "web/index.html")

    @api.get("/health")
    def health():
        return {"ready": True, "model": api.state.report["model_sha256"][:12],
                "elastic_configured": api.state.elastic}

    @api.get("/api/examples")
    def examples():
        source = BASE / "examples/flows.jsonl"
        return [json.loads(line) for line in source.read_text(encoding="utf8").splitlines()]

    @api.post("/api/events")
    def ingest(events: Flow | list[Flow]):
        records = [events] if isinstance(events, Flow) else events
        if not 1 <= len(records) <= 1000:
            raise HTTPException(422, "Send 1 to 1000 flow events per batch")
        docs = score(api.state.model, records)
        added = api.state.store.add(docs)
        return {"inserted": added, "duplicates": len(docs)-added, "decisions": docs}

    @api.get("/api/events")
    def recent(limit: int = Query(100, ge=1, le=1000), alerts: bool = False,
               ranked: bool = False, q: str = Query("", max_length=120)):
        return api.state.store.recent(limit, alerts, ranked, query=q)

    @api.get("/api/summary")
    def summary():
        return {**api.state.store.summary(), "elastic": api.state.elastic,
                "threshold": api.state.model.thresholds[-1]}

    @api.get("/api/evaluation")
    def evaluation():
        return api.state.report

    return api


app = create_app()
