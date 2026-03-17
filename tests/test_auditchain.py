import json
import os

from auditchain import AuditChain


def test_commit_returns_entry():
    chain = AuditChain(storage="memory")
    entry = chain.commit("TEST", "pytest", {"x": 1})
    assert entry.entry_id != ""
    assert entry.entry_hash != ""
    assert entry.merkle_root != ""
    assert entry.sequence == 1


def test_merkle_root_changes_per_commit():
    chain = AuditChain(storage="memory")
    e1 = chain.commit("A", "test", {})
    e2 = chain.commit("B", "test", {})
    assert e1.merkle_root != e2.merkle_root


def test_verify_valid_entry():
    chain = AuditChain(storage="memory")
    entry = chain.commit("TEST", "pytest", {})
    result = chain.verify(entry.entry_id)
    assert result["valid"] is True
    assert result["tampered"] is False


def test_verify_detects_tamper():
    chain = AuditChain(storage="memory")
    entry = chain.commit("TEST", "pytest", {})
    entry.event_type = "TAMPERED"
    result = chain.verify(entry.entry_id)
    assert result["tampered"] is True


def test_verify_all_clean_chain():
    chain = AuditChain(storage="memory")
    for i in range(5):
        chain.commit(f"EVENT_{i}", "test", {})
    result = chain.verify_all()
    assert result["total"] == 5
    assert result["tampered"] == 0
    assert result["chain_intact"] is True


def test_prev_hash_linking():
    chain = AuditChain(storage="memory")
    e1 = chain.commit("A", "test", {})
    e2 = chain.commit("B", "test", {})
    assert e2.prev_hash == e1.entry_hash


def test_export_json():
    chain = AuditChain(storage="memory")
    chain.commit("TEST", "pytest", {"k": "v"})
    chain.export_json("test_export.json")
    assert os.path.exists("test_export.json")
    with open("test_export.json", encoding="utf-8") as f:
        data = json.load(f)
    assert len(data["entries"]) == 1
    os.remove("test_export.json")
