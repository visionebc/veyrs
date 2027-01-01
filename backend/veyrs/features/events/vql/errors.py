"""VQL errors carry the character position they refer to."""
from __future__ import annotations


class VQLError(ValueError):
    def __init__(self, message: str, position: int | None = None, *, kind: str = "vql_syntax") -> None:
        super().__init__(message)
        self.message = message
        self.position = position
        self.kind = kind

    def as_dict(self) -> dict:
        return {"error": self.kind, "message": self.message, "position": self.position}

    def __str__(self) -> str:  # pragma: no cover - formatting
        return self.message if self.position is None else f"{self.message} (at {self.position})"
