from pydantic import BaseModel, Field


class ChatRequest(BaseModel):
    prompt: str = Field(..., min_length=1)
    session_id: str = ""


class ChatResponse(BaseModel):
    trace_id: str
    blocked: bool
    response: str
    ingress: "IngressResult"
    egress: "EgressResult | None" = None


class IngressResult(BaseModel):
    trace_id: str
    blocked: bool
    verdict: str
    confidence: float = 0.0
    layer_used: str = ""
    reason: str = ""
    sanitized_prompt: str = ""


class EgressResult(BaseModel):
    trace_id: str
    pii_found: bool
    sanitized_text: str
    encrypted_fields: dict[str, list[str]] = Field(default_factory=dict)


class HealthResponse(BaseModel):
    status: str
    sentinel_loaded: bool
    redactor_loaded: bool
    auditchain_storage: str
    merkle_root: str
    chain_intact: bool


class AuditStats(BaseModel):
    total: int
    by_event_type: dict[str, int]
    by_source: dict[str, int]
    unique_sessions: int
    merkle_root: str
    chain_intact: bool
    first_entry: str | None
    last_entry: str | None
