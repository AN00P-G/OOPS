"""Shared result types for OOPS trials."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class TrialResult:
    attack: str
    mode: str  # "weak" or "fixed"
    seed: int
    guesses: int
    seconds: float
    success: bool

    def as_row(self) -> dict[str, object]:
        return asdict(self)
