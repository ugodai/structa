"""Receiver-issued single-use challenges."""
from __future__ import annotations

import os
import sqlite3
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class BundleExpectation:
    graph_id: str
    epoch: int
    nonce: bytes

class ChallengeStore:
    """Durable record of outstanding nonces. A rolled-back database revives used ones."""
    def __init__(self, path):
        self.db = sqlite3.connect(str(path), timeout=30, isolation_level=None)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS challenges(nonce BLOB PRIMARY KEY, graph_id TEXT NOT NULL, epoch INTEGER NOT NULL)')
    def close(self) -> None: self.db.close()
    def issue(self, graph_id: str, epoch: int) -> BundleExpectation:
        nonce = os.urandom(32)
        self.db.execute('INSERT INTO challenges VALUES(?,?,?)', (nonce, graph_id, epoch))
        return BundleExpectation(graph_id, epoch, nonce)
    def consume(self, expect: BundleExpectation) -> bool:
        """Atomically use up an outstanding challenge; False if there is none."""
        cursor = self.db.execute('DELETE FROM challenges WHERE nonce=? AND graph_id=? AND epoch=?',
                                 (expect.nonce, expect.graph_id, expect.epoch))
        return cursor.rowcount == 1
