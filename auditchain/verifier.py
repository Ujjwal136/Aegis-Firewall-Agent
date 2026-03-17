import hashlib

from auditchain.entry import AuditEntry
from auditchain.merkle import MerkleTree


class ChainVerifier:
    """Verify audit chain integrity without AuditChain instance."""

    @staticmethod
    def verify_entry(entry: AuditEntry) -> bool:
        raw = (
            f"{entry.entry_id}|{entry.event_type}|{entry.source}|{entry.payload_hash}|"
            f"{entry.timestamp_utc}|{entry.session_id}|{entry.sequence}|{entry.prev_hash}"
        )
        derived = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        return derived == entry.entry_hash

    @staticmethod
    def verify_chain(entries: list[AuditEntry]) -> dict:
        ordered = sorted(entries, key=lambda x: x.sequence)
        report_entries: list[dict] = []
        tampered_ids: list[str] = []
        prev_expected = "0" * 64
        seq_expected = 1

        tree = MerkleTree()
        for item in ordered:
            hash_ok = ChainVerifier.verify_entry(item)
            prev_ok = item.prev_hash == prev_expected
            seq_ok = item.sequence == seq_expected
            valid = hash_ok and prev_ok and seq_ok

            report_entries.append(
                {
                    "entry_id": item.entry_id,
                    "valid": valid,
                    "hash_valid": hash_ok,
                    "prev_hash_valid": prev_ok,
                    "sequence_valid": seq_ok,
                }
            )
            if not valid:
                tampered_ids.append(item.entry_id)

            prev_expected = item.entry_hash
            seq_expected += 1
            tree.add_leaf(item.entry_hash)

        rebuilt_root = tree.get_root()
        stored_root = ordered[-1].merkle_root if ordered else ("0" * 64)
        merkle_root_valid = rebuilt_root == stored_root

        chain_intact = len(tampered_ids) == 0 and merkle_root_valid
        return {
            "total": len(ordered),
            "valid": len(ordered) - len(tampered_ids),
            "tampered": len(tampered_ids),
            "tampered_entry_ids": tampered_ids,
            "merkle_root": rebuilt_root,
            "stored_merkle_root": stored_root,
            "merkle_root_valid": merkle_root_valid,
            "chain_intact": chain_intact,
            "entries": report_entries,
        }
