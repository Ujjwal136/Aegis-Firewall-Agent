from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from agents.banking_db import BankingDB
from agents.llm_agent import LLMAgent
from agents.managing_agent import ManagingAgent
from auditchain import AuditChain
from aegis.interceptor import AegisInterceptor
from aegis.models.schemas import ChatRequest, ChatResponse, HealthResponse
from aegis.redactor import Redactor
from aegis.sentinel import Sentinel
from config import settings

app = FastAPI(title="Aegis Firewall Agent", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

frontend_dir = Path("frontend")
if frontend_dir.exists():
    app.mount("/static", StaticFiles(directory=str(frontend_dir)), name="static")

chain: AuditChain | None = None
sentinel: Sentinel | None = None
redactor: Redactor | None = None
interceptor: AegisInterceptor | None = None
planner: ManagingAgent | None = None
db: BankingDB | None = None
llm: LLMAgent | None = None


@app.on_event("startup")
def startup() -> None:
    global chain, sentinel, redactor, interceptor, planner, db, llm

    chain = AuditChain(storage=settings.AUDITCHAIN_STORAGE, db_path=settings.AUDITCHAIN_DB_PATH)
    sentinel = Sentinel()
    redactor = Redactor()
    sentinel.load("aegis/models")
    redactor.load("aegis/models")

    interceptor = AegisInterceptor(chain=chain, sentinel=sentinel, redactor=redactor)
    planner = ManagingAgent()
    db = BankingDB()
    llm = LLMAgent()


@app.get("/", include_in_schema=False)
def root() -> FileResponse:
    index = frontend_dir / "index.html"
    if not index.exists():
        raise HTTPException(status_code=404, detail="frontend not found")
    return FileResponse(index)


@app.post("/api/v1/chat", response_model=ChatResponse)
def chat(request: ChatRequest) -> ChatResponse:
    if not all([chain, interceptor, planner, db, llm]):
        raise HTTPException(status_code=500, detail="system not initialized")

    ingress = interceptor.inspect_ingress(request.prompt, request.session_id)
    if ingress.blocked:
        return ChatResponse(
            trace_id=ingress.trace_id,
            blocked=True,
            response=llm.handle_blocked(ingress.trace_id),
            ingress=ingress,
            egress=None,
        )

    sql = planner.plan_query(ingress.sanitized_prompt)
    rows = db.execute_query(sql)
    raw_response = llm.synthesize(ingress.sanitized_prompt, rows)
    egress = interceptor.inspect_egress(raw_response, request.session_id, ingress.trace_id)

    return ChatResponse(
        trace_id=ingress.trace_id,
        blocked=False,
        response=egress.sanitized_text,
        ingress=ingress,
        egress=egress,
    )


@app.get("/api/v1/audit/ledger")
def audit_ledger() -> list[dict]:
    if not chain:
        raise HTTPException(status_code=500, detail="chain not initialized")
    return [entry.__dict__ for entry in chain.get_all()]


@app.get("/api/v1/audit/verify/{entry_id}")
def audit_verify(entry_id: str) -> dict:
    if not chain:
        raise HTTPException(status_code=500, detail="chain not initialized")
    return chain.verify(entry_id)


@app.get("/api/v1/audit/verify_all")
def audit_verify_all() -> dict:
    if not chain:
        raise HTTPException(status_code=500, detail="chain not initialized")
    return chain.verify_all()


@app.get("/api/v1/audit/stats")
def audit_stats() -> dict:
    if not chain:
        raise HTTPException(status_code=500, detail="chain not initialized")
    return chain.stats()


@app.get("/api/v1/audit/export/json")
def audit_export_json() -> FileResponse:
    if not chain:
        raise HTTPException(status_code=500, detail="chain not initialized")
    path = Path("audit_export.json")
    chain.export_json(str(path))
    return FileResponse(path, filename="audit_export.json", media_type="application/json")


@app.get("/api/v1/audit/export/csv")
def audit_export_csv() -> FileResponse:
    if not chain:
        raise HTTPException(status_code=500, detail="chain not initialized")
    path = Path("audit_export.csv")
    chain.export_csv(str(path))
    return FileResponse(path, filename="audit_export.csv", media_type="text/csv")


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    if not all([chain, sentinel, redactor]):
        raise HTTPException(status_code=500, detail="system not initialized")

    stats = chain.verify_all()
    return HealthResponse(
        status="ok",
        sentinel_loaded=sentinel.loaded,
        redactor_loaded=redactor.loaded,
        auditchain_storage=settings.AUDITCHAIN_STORAGE,
        merkle_root=stats["merkle_root"],
        chain_intact=stats["chain_intact"],
    )
