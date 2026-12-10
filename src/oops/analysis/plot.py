"""Build charts that compare weak vs fixed attack outcomes."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from oops.harness.results import read_results


def _aggregate(rows: list[dict[str, str]]) -> dict[tuple[str, str], dict[str, float]]:
    buckets: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        buckets[(row["attack"], row["mode"])].append(row)
    out: dict[tuple[str, str], dict[str, float]] = {}
    for key, items in buckets.items():
        n = len(items)
        success_rate = sum(1 for r in items if r["success"].lower() == "true") / n
        mean_guesses = sum(int(r["guesses"]) for r in items) / n
        mean_seconds = sum(float(r["seconds"]) for r in items) / n
        out[key] = {
            "success_rate": success_rate,
            "mean_guesses": mean_guesses,
            "mean_seconds": mean_seconds,
            "n": float(n),
        }
    return out


def summarize(csv_path: Path) -> str:
    agg = _aggregate(read_results(csv_path))
    lines = [
        f"{'attack':20} {'mode':6} {'success%':>8} {'guesses':>10} {'seconds':>10} {'n':>4}",
        "-" * 64,
    ]
    for (attack, mode), stats in sorted(agg.items()):
        lines.append(
            f"{attack:20} {mode:6} {100 * stats['success_rate']:8.1f} "
            f"{stats['mean_guesses']:10.1f} {stats['mean_seconds']:10.3f} {int(stats['n']):4d}"
        )
    return "\n".join(lines)


def plot_results(csv_path: Path, outdir: Path) -> list[Path]:
    import matplotlib.pyplot as plt

    outdir.mkdir(parents=True, exist_ok=True)
    agg = _aggregate(read_results(csv_path))
    attacks = sorted({a for a, _ in agg})
    written: list[Path] = []

    # Success rate weak vs fixed
    fig, ax = plt.subplots(figsize=(8, 4.5))
    x = range(len(attacks))
    weak = [agg.get((a, "weak"), {}).get("success_rate", 0.0) * 100 for a in attacks]
    fixed = [agg.get((a, "fixed"), {}).get("success_rate", 0.0) * 100 for a in attacks]
    width = 0.35
    ax.bar([i - width / 2 for i in x], weak, width, label="weak", color="#c44e52")
    ax.bar([i + width / 2 for i in x], fixed, width, label="fixed", color="#4c72b0")
    ax.set_xticks(list(x))
    ax.set_xticklabels(attacks, rotation=15, ha="right")
    ax.set_ylabel("Success rate (%)")
    ax.set_title("Attack success: weak vs fixed targets")
    ax.set_ylim(0, 105)
    ax.legend()
    fig.tight_layout()
    path = outdir / "success_rate.png"
    fig.savefig(path, dpi=140)
    plt.close(fig)
    written.append(path)

    # Mean guesses
    fig, ax = plt.subplots(figsize=(8, 4.5))
    weak_g = [agg.get((a, "weak"), {}).get("mean_guesses", 0.0) for a in attacks]
    fixed_g = [agg.get((a, "fixed"), {}).get("mean_guesses", 0.0) for a in attacks]
    ax.bar([i - width / 2 for i in x], weak_g, width, label="weak", color="#c44e52")
    ax.bar([i + width / 2 for i in x], fixed_g, width, label="fixed", color="#4c72b0")
    ax.set_xticks(list(x))
    ax.set_xticklabels(attacks, rotation=15, ha="right")
    ax.set_ylabel("Mean oracle / probe guesses")
    ax.set_title("Guess effort: weak vs fixed targets")
    ax.legend()
    fig.tight_layout()
    path = outdir / "guesses.png"
    fig.savefig(path, dpi=140)
    plt.close(fig)
    written.append(path)

    # Mean seconds
    fig, ax = plt.subplots(figsize=(8, 4.5))
    weak_t = [agg.get((a, "weak"), {}).get("mean_seconds", 0.0) for a in attacks]
    fixed_t = [agg.get((a, "fixed"), {}).get("mean_seconds", 0.0) for a in attacks]
    ax.bar([i - width / 2 for i in x], weak_t, width, label="weak", color="#c44e52")
    ax.bar([i + width / 2 for i in x], fixed_t, width, label="fixed", color="#4c72b0")
    ax.set_xticks(list(x))
    ax.set_xticklabels(attacks, rotation=15, ha="right")
    ax.set_ylabel("Mean wall time (s)")
    ax.set_title("Running time: weak vs fixed targets")
    ax.legend()
    fig.tight_layout()
    path = outdir / "seconds.png"
    fig.savefig(path, dpi=140)
    plt.close(fig)
    written.append(path)

    summary_path = outdir / "summary.txt"
    summary_path.write_text(summarize(csv_path) + "\n", encoding="utf-8")
    written.append(summary_path)
    return written
