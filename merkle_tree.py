import hashlib
from typing import List, Optional


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


class MerkleTree:
    """Merkle tree over a list of strings using SHA-256.

    Leaves are hashed with a 0x00 prefix and internal nodes with a 0x01 prefix
    to prevent second-preimage attacks. An odd node at any level is paired with
    itself.
    """

    def __init__(self, items: List[str]):
        if not items:
            raise ValueError("MerkleTree requires at least one item")
        self.items = list(items)
        self.levels: List[List[bytes]] = [[_sha256(b"\x00" + item.encode("utf-8")) for item in self.items]]
        while len(self.levels[-1]) > 1:
            prev = self.levels[-1]
            nxt = []
            for i in range(0, len(prev), 2):
                left = prev[i]
                right = prev[i + 1] if i + 1 < len(prev) else left
                nxt.append(_sha256(b"\x01" + left + right))
            self.levels.append(nxt)

    @property
    def root(self) -> str:
        return self.levels[-1][0].hex()

    def proof(self, index: int) -> List[tuple]:
        """Return the sibling path for the leaf at ``index`` as (hex_hash, is_right) pairs."""
        if not 0 <= index < len(self.items):
            raise IndexError("leaf index out of range")
        path = []
        for level in self.levels[:-1]:
            sibling_index = index ^ 1
            sibling = level[sibling_index] if sibling_index < len(level) else level[index]
            path.append((sibling.hex(), sibling_index > index))
            index //= 2
        return path


def verify_proof(item: str, proof: List[tuple], root: str) -> bool:
    """Check that ``item`` belongs to a tree with the given hex ``root``."""
    current = _sha256(b"\x00" + item.encode("utf-8"))
    for sibling_hex, is_right in proof:
        sibling = bytes.fromhex(sibling_hex)
        if is_right:
            current = _sha256(b"\x01" + current + sibling)
        else:
            current = _sha256(b"\x01" + sibling + current)
    return current.hex() == root


if __name__ == "__main__":
    import sys

    items = sys.argv[1:] or ["a", "b", "c"]
    tree = MerkleTree(items)
    print(tree.root)
