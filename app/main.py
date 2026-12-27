"""REST API. Run: uvicorn app.main:app"""
from contextlib import asynccontextmanager
from typing import Literal

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import network
from .engine import Engine

engine = Engine()


@asynccontextmanager
async def lifespan(_):
    engine.train()
    yield


app = FastAPI(title="Adversarial Attacks Against ML-Based IDS", lifespan=lifespan)


class AttackRequest(BaseModel):
    method: Literal["fgsm", "pgd"] = "pgd"
    eps: float = Field(0.1, gt=0, le=1)


class DefendRequest(BaseModel):
    eps: float = Field(0.1, gt=0, le=1)


class PredictRequest(BaseModel):
    index: int = Field(ge=0)
    model: str = "mlp"


@app.get("/health")
def health():
    return {"status": "ok", "models": list(engine.models)}


@app.get("/metrics")
def metrics():
    return engine.metrics()


@app.post("/attack")
def attack(req: AttackRequest):
    return engine.attack(req.method, req.eps)


@app.post("/defend")
def defend(req: DefendRequest):
    return engine.defend(req.eps)


@app.post("/predict")
def predict(req: PredictRequest):
    if req.model not in engine.models:
        raise HTTPException(404, f"Unknown model. Available: {list(engine.models)}")
    if req.index >= len(engine.yt):
        raise HTTPException(422, f"index must be below {len(engine.yt)}")
    return engine.predict(req.index, req.model)


class CaptureRequest(BaseModel):
    seconds: int = Field(10, ge=1, le=60)
    interface: str | None = None


@app.post("/capture")
def capture(req: CaptureRequest):
    try:
        return network.capture(req.seconds, req.interface)
    except PermissionError:
        raise HTTPException(403, "Packet capture needs administrator/root rights")
    except (OSError, ValueError) as error:
        raise HTTPException(400, f"Capture failed: {error}")


@app.post("/capture/test")
def capture_test():
    return network.test_traffic()


@app.post("/capture/pcap")
async def capture_pcap(request: Request):
    data = await request.body()
    try:
        return network.classify_pcap_bytes(data)
    except Exception as error:
        raise HTTPException(400, f"Failed to parse PCAP: {error}")


# Mounted last so the API routes above take priority.
app.mount("/", StaticFiles(directory=Path(__file__).parent / "static", html=True))
