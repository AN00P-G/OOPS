# OOPS — Oracle-based Offensive Probing Suite

Local lab toolkit that demonstrates three classic crypto-usage mistakes, measures
each attack, applies the standard fix, and shows the fix stops the attack.

Attacks only target small services defined in this repository.

## Attacks

| Attack | Weakness | Fix |
|--------|----------|-----|
| Padding oracle | AES-CBC leaks PKCS7 validity | Encrypt-then-MAC (HMAC) before decrypt |
| Hash length extension | `MD5(secret ‖ msg)` tags | HMAC-SHA256 |
| Timing | Early-exit byte compare | `hmac.compare_digest` |

## Setup

```bash
uv sync --extra dev
```

## Quick demo

```bash
uv run python src/demo.py
```

## One-command experiment

```bash
uv run oops experiment --trials 3 --out results/run.csv --outdir results/figures
```

Or step by step:

```bash
uv run oops run --trials 5 --out results/run.csv
uv run oops analyze --csv results/run.csv --outdir results/figures
```

## Tests

```bash
uv run pytest -q
```

## Layout

```text
src/oops/
  targets/     # weak and fixed local services
  attacks/     # padding oracle, length extension, timing
  harness/     # seeded trials → CSV
  analysis/    # matplotlib charts
  cli.py       # oops run | analyze | experiment
```
