# Long-capture training experiment

**Goal:** Produce a 3-point FPR curve (5 min / 30 min / 2 h training-data sizes) to
characterise how training-data duration affects ML detector false-positive rate
on a deployed gateway. Supports the Discussion chapter's "how much benign data
is enough" subsection in the thesis.

## Folder contents

- `normal_traffic_2h.csv` — 2-hour live capture from vcan0 (~12 M frames at 1770 fps).
- `30min-baseline/` — snapshot of the previously-deployed 30-min model. Kept so
  the 30-min data point in the FPR curve has a verifiable artifact.
- `figures/fpr_vs_training_duration.png` — the FPR-vs-training-duration plot.
- `figures/` may contain other diagnostic plots if produced later.

## Reference benchmark runs

| Training data | Benchmark run dir | ML FPR (60s window) |
|---|---|---|
| 5 min | `logs/benchmark/20260510_210532/` | 0.559% |
| 30 min | `logs/benchmark/20260516_004112/` | 0.683% |
| 2 h | (this experiment) | TBD |

(The 5-min run pre-dates several methodology fixes — its FPR figure is still
the headline metric but per-attack recall numbers from that run are not
comparable to the 30-min and 2-h runs. See `docs/thesis/review_report.md`.)

## Reproducing

```bash
# Capture (~2 h wall clock):
venv/bin/python3 analysis/scripts/capture_normal_traffic.py \
    --interface vcan0 --duration 7200 \
    --output experiments/long-capture/normal_traffic_2h.csv

# Train (~20–30 min):
docker run --rm \
    -v "$(pwd)/experiments/long-capture:/data" \
    -v "$(pwd)/ips_gateway:/app" \
    -v "$(pwd)/common:/app/common" \
    can-ips/trainer \
    --input /data/normal_traffic_2h.csv \
    --output /app/models/trained/lstm_ae.onnx \
    --epochs 50 --window 20

# Restart gateway with the new model, then run benchmark:
docker-compose build ips-gateway
docker stop can-ips-gateway && docker rm can-ips-gateway
docker-compose up -d ips-gateway
make benchmark
```
