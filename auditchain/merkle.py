import hashlib
from typing import Any


class MerkleTree:
    def __init__(self) -> None:
        self._leaves: list[str] = []

    @property
    def leaves(self) -> list[str]:
        return list(self._leaves)

    def add_leaf(self, data: str) -> str:
        leaf = hashlib.sha256(data.encode("utf-8")).hexdigest()
        self._leaves.append(leaf)
        return leaf

    def get_root(self) -> str:
        if not self._leaves:
            return "0" * 64
        if len(self._leaves) == 1:
            return self._leaves[0]

        level = list(self._leaves)
        while len(level) > 1:
            if len(level) % 2 == 1:
                level.append(level[-1])
            next_level: list[str] = []
            for i in range(0, len(level), 2):
                parent = hashlib.sha256((level[i] + level[i + 1]).encode("utf-8")).hexdigest()
                next_level.append(parent)
            level = next_level
        return level[0]

    def get_proof(self, index: int) -> list[dict[str, Any]]:
        if index < 0 or index >= len(self._leaves):
            raise IndexError("Leaf index out of range")

        proof: list[dict[str, Any]] = []
        idx = index
        level = list(self._leaves)

        while len(level) > 1:
            if len(level) % 2 == 1:
                level.append(level[-1])

            if idx % 2 == 0:
                sibling_idx = idx + 1
                position = "right"
            else:
                sibling_idx = idx - 1
                position = "left"

            proof.append({"sibling": level[sibling_idx], "position": position})

            next_level: list[str] = []
            for i in range(0, len(level), 2):
                parent = hashlib.sha256((level[i] + level[i + 1]).encode("utf-8")).hexdigest()
                next_level.append(parent)

            idx //= 2
            level = next_level

        return proof

    def verify_proof(self, leaf_hash: str, proof: list[dict[str, Any]], root: str) -> bool:
        computed = leaf_hash
        for step in proof:
            sibling = step["sibling"]
            position = step["position"]
            if position == "left":
                computed = hashlib.sha256((sibling + computed).encode("utf-8")).hexdigest()
            elif position == "right":
                computed = hashlib.sha256((computed + sibling).encode("utf-8")).hexdigest()
            else:
                return False
        return computed == root
