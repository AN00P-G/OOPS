"""Smoke tests for the trial harness and CSV helpers."""

from pathlib import Path

from oops.harness.results import read_results, write_results
from oops.harness.runner import run_trials
from oops.types import TrialResult


def test_run_padding_trials_weak_succeeds(tmp_path: Path):
    results = run_trials(attacks=["padding_oracle"], modes=["weak"], trials=1, seed_base=1)
    assert len(results) == 1
    assert results[0].success is True
    assert results[0].guesses > 0


def test_run_padding_trials_fixed_fails():
    results = run_trials(attacks=["padding_oracle"], modes=["fixed"], trials=1, seed_base=1)
    assert len(results) == 1
    assert results[0].success is False


def test_csv_roundtrip(tmp_path: Path):
    path = tmp_path / "out.csv"
    rows = [
        TrialResult("padding_oracle", "weak", 0, 100, 0.5, True),
        TrialResult("padding_oracle", "fixed", 0, 100, 0.1, False),
    ]
    write_results(path, rows)
    loaded = read_results(path)
    assert len(loaded) == 2
    assert loaded[0]["success"] == "True"
