"""Structured FDT errors with the byte offset that caused the rejection."""

from __future__ import annotations

from typing import Any, Dict, Optional


class FdtError(Exception):
    """A rejected device-tree operation.

    ``code`` is a stable machine-readable reason, ``offset`` points at the
    exact byte in the source blob that failed validation (when known) and
    ``context`` carries path/declared/actual details for the operator.
    """

    def __init__(self, code: str, message: str, offset: Optional[int] = None,
                 context: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.offset = offset
        self.context: Dict[str, Any] = dict(context or {})

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"code": self.code, "message": self.message}
        if self.offset is not None:
            out["offset"] = self.offset
        out.update(self.context)
        return out

    def __str__(self) -> str:  # operator-friendly: reason + offset
        if self.offset is None:
            return f"{self.code}: {self.message}"
        return f"{self.code} at offset {self.offset}: {self.message}"
