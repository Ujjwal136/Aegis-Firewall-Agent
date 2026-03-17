# Aegis Firewall Agent

A clean-room implementation of an AI firewall with a standalone AuditChain SDK.

## Features
- AuditChain tamper-evident ledger (Merkle root + hash chaining)
- Ingress threat detection with dual-layer Sentinel strategy
- Egress PII redaction with FPE/token masking
- Read-only banking SQL workflow with safe query planning
- FastAPI service with audit verification and export endpoints

## Run
- Create and activate `.venv`
- Install dependencies from `requirements.txt`
- Start with: `python -m uvicorn main:app --port 8000 --reload`
