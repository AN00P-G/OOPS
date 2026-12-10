"""CSV scoreboard helpers."""

from __future__ import annotations

import csv
from pathlib import Path

from oops.types import TrialResult

FIELDNAMES = ["attack", "mode", "seed", "guesses", "seconds", "success"]


def write_results(path: Path, results: list[TrialResult]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDNAMES)
        writer.writeheader()
        for row in results:
            writer.writerow(row.as_row())


def read_results(path: Path) -> list[dict[str, str]]:
    with path.open(newline="") as fh:
        return list(csv.DictReader(fh))
