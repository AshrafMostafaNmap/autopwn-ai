"""Evidence storage (the doctor's Stage 8 and rule B5).

Content-addressed and write-once: every piece of evidence is stored under its
own SHA-256 (evidence/ab/abcdef….txt), so a file can never be swapped without
its name no longer matching, and the same output stored twice is one file.
Each new record can also be appended to the hash-chained audit log, which
ties the evidence to the order in which it was collected.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from ..models import EvidenceRecord


class EvidenceStore:
    def __init__(self, root: str | Path, *, audit=None):
        self.root = Path(root)
        self.audit = audit

    def put(self, data: bytes | str, *, kind: str, source: str = "", stage: str = "", address: str = "",
            finding_id: str = "", note: str = "", ext: str = "txt") -> EvidenceRecord:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        digest = hashlib.sha256(raw).hexdigest()
        rel = Path(digest[:2]) / f"{digest}.{ext}"
        path = self.root / rel
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".part")
            tmp.write_bytes(raw)
            tmp.replace(path)
            path.chmod(0o444)
        rec = EvidenceRecord(sha256=digest, kind=kind, path=str(rel), source=source, stage=stage, address=address,
                             finding_id=finding_id, size=len(raw), note=note)
        if self.audit is not None:
            self.audit.record("evidence", id=rec.id, sha256=digest, kind=kind, source=source, stage=stage,
                              finding=finding_id)
        return rec

    def read(self, rec: EvidenceRecord) -> bytes:
        return (self.root / rec.path).read_bytes()

    def verify(self, rec: EvidenceRecord) -> bool:
        p = self.root / rec.path
        return p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest() == rec.sha256

    def verify_all(self) -> tuple[int, list[str]]:
        """(files checked, files whose content no longer matches their name)."""
        bad, n = [], 0
        for p in sorted(self.root.rglob("*")):
            if p.is_file() and not p.name.endswith(".part"):
                n += 1
                if hashlib.sha256(p.read_bytes()).hexdigest() != p.name.split(".")[0]:
                    bad.append(str(p.relative_to(self.root)))
        return n, bad
