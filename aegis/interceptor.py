import uuid

from auditchain import AuditChain
from aegis.models.schemas import EgressResult, IngressResult
from aegis.redactor import Redactor
from aegis.sentinel import Sentinel


class AegisInterceptor:
    def __init__(self, chain: AuditChain, sentinel: Sentinel, redactor: Redactor) -> None:
        self.chain = chain
        self.sentinel = sentinel
        self.redactor = redactor

    def inspect_ingress(self, prompt: str, session_id: str) -> IngressResult:
        trace_id = str(uuid.uuid4())
        scan = self.sentinel.scan(prompt)
        if scan.blocked:
            self.chain.commit(
                event_type="INGRESS_BLOCK",
                source="aegis-firewall",
                payload={"trace_id": trace_id, "reason": scan.reason},
                session_id=session_id,
                event_subtype=scan.reason,
                confidence=scan.confidence,
                layer_used=scan.layer_used,
            )
            return IngressResult(
                trace_id=trace_id,
                blocked=True,
                verdict="blocked",
                confidence=scan.confidence,
                layer_used=scan.layer_used,
                reason=scan.reason,
                sanitized_prompt="",
            )

        light = self.redactor.redact(prompt)
        return IngressResult(
            trace_id=trace_id,
            blocked=False,
            verdict="clean",
            confidence=scan.confidence,
            layer_used=scan.layer_used,
            reason="none",
            sanitized_prompt=light.text,
        )

    def inspect_egress(self, text: str, session_id: str, trace_id: str) -> EgressResult:
        result = self.redactor.redact(text)
        if result.pii_found:
            self.chain.commit(
                event_type="EGRESS_REDACT",
                source="aegis-firewall",
                payload={"trace_id": trace_id, "encrypted_fields": result.encrypted_fields},
                session_id=session_id,
                event_subtype="PII_PROTECTION",
                confidence=1.0,
                layer_used="redactor",
            )
        return EgressResult(
            trace_id=trace_id,
            pii_found=result.pii_found,
            sanitized_text=result.text,
            encrypted_fields=result.encrypted_fields,
        )
