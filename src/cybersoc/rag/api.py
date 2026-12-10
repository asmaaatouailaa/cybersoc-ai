"""HTTP access to the retriever (Contract 2).

Run (project root, Neo4j running):
    python -m uvicorn --app-dir src cybersoc.rag.api:app --port 8001

Call:
    POST http://127.0.0.1:8001/retrieve
    {"query": "credential dumping from LSASS memory", "mode": "hybrid", "k": 5}
 -> {"context": "...", "sources": [{"id","type","score"}], "latency_ms": 87.2}   (+ "warning" if the graph was down)

    GET  http://127.0.0.1:8001/technique/T1059.001   -> description + rules, mitigations, groups, software

Asmae can mount it inside the main app instead of running a second server:
    from cybersoc.rag.api import router
    app.include_router(router)
"""
import threading
from typing import Literal

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Path, Query
from pydantic import BaseModel, Field

from cybersoc.rag.retriever import Retriever

_lock = threading.Lock()
_retriever = None


def get_retriever():
    """One shared Retriever: the model and the index are loaded once, on first use."""
    global _retriever
    if _retriever is None:
        with _lock:
            if _retriever is None:
                _retriever = Retriever()
    return _retriever


class RetrieveRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=2000)
    mode: Literal["none", "vector", "graph", "hybrid"] = "hybrid"
    k: int = Field(5, ge=1, le=20)


class Source(BaseModel):
    id: str
    type: str
    score: float


class RetrieveResponse(BaseModel):
    context: str
    sources: list[Source]
    latency_ms: float
    warning: str | None = None


router = APIRouter()


@router.post("/retrieve", response_model=RetrieveResponse, response_model_exclude_none=True)
def retrieve(req: RetrieveRequest, r: Retriever = Depends(get_retriever)):
    # a plain `def`: FastAPI runs it in a thread, so a slow query does not block the server
    return r.retrieve(req.query.strip(), req.mode, req.k)


@router.get("/technique/{tid}")
def technique(tid: str = Path(..., pattern=r"^T\d{4}(\.\d{3})?$"), limit: int = Query(10, ge=1, le=10),
              r: Retriever = Depends(get_retriever)):
    """Description + related rules, mitigations, groups and software of one ATT&CK technique, e.g. T1059.001."""
    try:
        return r.technique_profile(tid, limit)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"unknown technique {tid}")


@router.get("/health")
def health(r: Retriever = Depends(get_retriever)):
    return {"status": "ok", "chunks": len(r.chunks), "graph": r.graph_status()}


app = FastAPI(title="CyberSOC AI - memory (retrieval)")
app.include_router(router)