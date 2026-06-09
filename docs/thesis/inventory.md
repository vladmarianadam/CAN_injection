# Inventory — Ce avem deja

**Scop.** Inventar al artefactelor existente în repo care pot fi puse direct în teză sau care servesc ca punct de plecare pentru capitolele scrise. Documentul răspunde explicit la întrebarea din ședință: *"ce avem"*.

Ultima actualizare: 2026-05-16.

---

## 1. Cod sursă (5,505 linii Python, fără tests și venv)

| Componentă | Linii | Responsabilitate | Status |
|---|---|---|---|
| `ecu_simulator/` | ~230 | Generează trafic CAN realist din 3 segmente (Chassis/Powertrain/Body), 45 ID-uri, frecvențe VeryHigh/High/Low/VeryLow | ✓ Stabil |
| `attack_generator/` | ~620 | 6 clase de atac: injection, dos, fuzzing, replay, diagnostic, masquerade. Salvează JSON cu ground truth (start/end/injected_ids) | ✓ Stabil |
| `ips_gateway/detectors/rule_based.py` | 186 | Stage 1: whitelist, blacklist UDS, semnături payload, UNKNOWN_ID | ✓ Stabil |
| `ips_gateway/detectors/statistical.py` | 247 | Stage 2: rate-limit per ID, Shannon entropy, Hamming distance, IAT z-score | ✓ Stabil |
| `ips_gateway/detectors/ml_detector.py` | 250 | Stage 3: ONNX inference, active-features mask, clip ±10 normalizat, JSONL error log (Fix 5) | ✓ Reparat în acest sprint |
| `ips_gateway/detectors/feature_extractor.py` | 166 | Extragere 16 features per window de 20 frame-uri | ✓ Stabil |
| `ips_gateway/models/train_lstm_ae.py` | ~370 | Training pipeline: prep data, 80/10/10 split, normalizare cu active-features mask, training LSTM-AE, calibrare threshold pe val, FPR guardrail, export ONNX | ✓ Refactorizat în acest sprint |
| `analysis/scripts/benchmark.py` | 336 | Orchestrator 4 scenarii × N secunde, attack thread pe ips_ml, pause main gateway (Fix 2), ml_errors.jsonl env (Fix 5) | ✓ Extins în acest sprint |
| `analysis/scripts/detection_metrics.py` | 173 | Calcul TP/FP/FN/TN per (detector, atac), precision/recall/F1 | ✓ Nou în acest sprint |
| `analysis/scripts/plot_results.py` | 228 | 4 PNG-uri (latency CDF, detection rate per atac, FPR per detector, ROC ML); ROC labelling rewritten în Fix 5 | ✓ Nou în acest sprint |
| `analysis/scripts/benchmark_report.py` | 159 | Generare report.md cu tabel scenarii + matrice detection + figuri | ✓ Extins în acest sprint |
| `analysis/scripts/capture_normal_traffic.py` | 88 | Captură trafic live de pe vcan0 → CSV pentru training | ✓ Nou în acest sprint |
| `analysis/scripts/latency_analyzer.py` | 96 | Matching frame-uri vcan0 ↔ vcan1, calcul latență, raw export | ✓ Extins în acest sprint |
| `common/can_id_sheet.py` | ~200 | Enum CANFrame cu 45 ID-uri, source/execution/interval per ID | ✓ Stabil |
| `common/config.py` | 52 | CANConfig: whitelist, threshold-uri, safety-critical IDs | ✓ Stabil |

**Total linii cod (fără tests, venv): 5,505**

## 2. Testare (8 fișiere test, 34 teste, toate verzi)

| Fișier | Teste | Acoperă |
|---|---|---|
| `tests/test_capture_normal_traffic.py` | 2 | Format CSV, warning ID-uri lipsă |
| `tests/test_detection_metrics.py` | 2 | Clasificare alertă în/în-afara ferestrei de atac, agregare per detector |
| `tests/test_latency_analyzer.py` | 4 | Matching frame-uri, calcul percentile |
| `tests/test_log_parser.py` | 5 | Regex parsing din log gateway |
| `tests/test_benchmark_report.py` | 4 | Generare tabel Markdown |
| `tests/test_lstm_ae_normalization.py` | 6 | compute_normalization, apply_active_mask, calibrate_threshold, _normalize_and_mask |
| `tests/test_ml_detector_errors_log.py` | 5 | Fix 5: ML_ERRORS_LOG env-driven JSONL logging |
| `tests/test_plot_ml_roc.py` | 6 | Fix 5: ROC plot attack-window labelling |

Plus smoke tests (shell, nu pytest):
- `tests/smoke_train.sh` — captură 30s + 5 epoci training, verifică artefacte
- `tests/smoke_detection.sh` — verifică <5 frame-uri blocate în 5s pe trafic normal

## 3. Infrastructură Docker

| Imagine | Mărime | Conținut |
|---|---|---|
| `can-ips/ecu-simulator` | 148 MB | python-can + ecu_coordinator + ecu_process |
| `can-ips/attack-generator` | 151 MB | python-can + attack_runner + 6 clase de atac |
| `can-ips/ips-gateway` | 542 MB | python-can + onnxruntime + detectorii cu pipeline-ul lor |
| `can-ips/data-collector` | 149 MB | candump-style collector pe vcan0+vcan1 |
| `can-ips/trainer` | 1.27 GB | python:3.11 + torch (CPU-only wheel) + numpy + pandas + onnxruntime (training only) |

`docker-compose.yml` definește 4 servicii cu host networking pentru acces la vcan0/vcan1.

## 4. Modele antrenate

| Fișier | Mărime | Context |
|---|---|---|
| `ips_gateway/models/trained/lstm_ae.onnx` | 19.8 KB | LSTM-AE: input (1, 20, 14), output (1, 20, 14), opset 11 |
| `ips_gateway/models/trained/lstm_ae.onnx.data` | 42 KB | Weights |
| `ips_gateway/models/trained/lstm_ae_params.npz` | 1.2 KB | mean (16,), std (16,), threshold (float), active_features (16,) bool |

**Hiper-parametri model curent (antrenat pe 2h trafic real — canonical pentru teză):**
- Train sequences: 510,129
- Val sequences: 63,766
- Active features: 14/16 (dropped indices [13, 14])
- Mean validation error: 0.6442
- Validation std error: 1.0590
- Threshold (val 99th percentile): 2.4619
- Validation FPR: 1.00%
- Runtime FPR cumulativ: **0.019%** (4172 / 21.8M frames, ~3h gateway uptime)
- Runtime FPR în benchmark (60s fereastră, include startup burst): 0.123%-0.137% (range across 3 runs)

**Predecesor — 30-min model** (păstrat în `experiments/long-capture/30min-baseline/`):
- Train sequences: 127,524 / threshold 1.3635 / cumulative FPR ~0.12% / benchmark FPR 0.683%

## 5. Rezultate de benchmark

Trei rulări complete cu `make benchmark` (4 scenarii × 60s, cu atacuri pe ips_ml):

### Rulare 1 — `logs/benchmark/20260510_210532/` (model antrenat pe 5 min)

- ML FPR: 0.559%
- Recall per atac (cel mai bun stage): injection 100%, dos 100%, diagnostic 99%, masquerade 57% (stats), replay 21% (stats), fuzzing 2%
- **Notă**: cifrele de fuzzing și replay sunt **sub-raportate** din cauza bug-ului `injected_ids[:20]` din `attack_runner.py`. Rezolvat în rulare 3. Citește rulare 3 pentru numere corecte.

### Rulare 2 — `logs/benchmark/20260510_225326/` (model antrenat pe 30 min)

- ML FPR: 0.596%
- Recall per atac (cel mai bun stage): injection 100%, dos 100%, diagnostic 100%, masquerade 61% (stats), replay 18% (stats), fuzzing 1%
- **Notă**: aceeași limitare ca rulare 1 — citește rulare 3 pentru numerele corecte.

### Rulare 3 — `logs/benchmark/20260516_004112/` (post bug-fix sprint, model 30-min, citează această rulare în teză)

- ML FPR: **0.683%**
- forward_rate ≤ 1.0 în toate cele 4 scenarii (bug de dublă-numărare reparat)
- Recall × precision per atac (cel mai bun stage):

| Atac | Recall | Precision | Stage |
|---|---|---|---|
| diagnostic | 99.41% | 98.82% | rules |
| dos | 100.00% | 99.98% | rules |
| fuzzing | **98.27%** | 99.91% | rules |
| injection | 99.60% | 99.20% | rules |
| masquerade | 59.20% | 100.00% | stats |
| replay | 10.33% | 45.17% | ml |

- Replay rămâne greu de detectat (10% recall pe ML, 0% pe rules pentru că IDs sunt din whitelist) — proprietate inerentă a atacului, nu bug.
- Toate cele 4 PNG-uri generate: latency_cdf, detection_rate_per_attack, fpr_per_detector, **roc_ml** (nou — eliberat de Fix 5).

### Rulare 4 — model antrenat pe 2h, threshold 2.46 (canonical pentru teză)

Generată în experimentul `experiments/long-capture/` (vezi `experiments/long-capture/README.md`).

**Trei rulări identice ale aceluiași model** (pentru a caracteriza run-to-run variance):
- `logs/benchmark/20260516_084606/` (rulare originală)
- `logs/benchmark/20260516_122517/`
- `logs/benchmark/20260516_123607/`

Numerele de mai jos sunt **medii cu range** (min-max) pe cele 3 rulări.

- **ML FPR**: **0.133% medie** (range 0.123%–0.137%) — foarte stabil. Cumulativ pe ore: ~0.019%.
- Threshold ridicat la 2.46 (vs 1.38 la 30 min) pentru că setul de validare 4× mai mare descoperă mai multă varianță la coada distribuției erorilor.
- forward_rate: 0.881 medie (variație ±0.001) — toate scenariile ≤ 1.0; Fix 2 (concurrent-gateway pause) funcționează stabil.

| Atac | Recall medie | Range | Precision (medie) | Stage |
|---|---|---|---|---|
| diagnostic | 99.80% | 99.41%–100.00% | ~98.6% | rules |
| dos | 99.99% | 99.98%–100.00% | ~99.9% | rules |
| fuzzing | 97.69% | 97.52%–98.00% | ~99.9% | rules |
| injection | 99.60% | 99.60%–99.60% | ~99.1% | rules |
| **masquerade** | **87.96%** | **80.84%–97.21%** | ~85% | stats |
| **replay** | **24.48%** | **22.24%–27.23%** | ~92% | stats |

#### Cross-run variance observation

- **Rules stage e stabil** (±0.3 pp pe diagnostic/dos/fuzzing/injection) — așa și trebuie, regulile sunt deterministe.
- **Stats stage are varianță mare** pe masquerade (±8 pp) și replay (±2.5 pp). Cauza: stage-ul statistical folosește praguri fixe dar are o fază de warm-up (15s) în care detectorul IAT își calculează baseline-ul; timing-ul de pornire al atacurilor relativ la warm-up variază între rulări. Pentru teză: raportează rangurile, nu o singură valoare.
- Replay în ML rămâne low (~2%) — task-model mismatch confirmat (vezi review_report.md §8).

#### Curba FPR vs durata datelor de antrenare

Figura `experiments/long-capture/figures/fpr_vs_training_duration.png` arată
cele 3 puncte (5 min / 30 min / 2h) pe axă x log-scaled. Date raw în CSV alăturat.

Concluzia pentru capitolul Discuții: durata datelor de antrenare influențează
direct FPR-ul deployment-ului. Trecerea de la 30 min la 2h reduce FPR cu **5.5×**
(0.683% → 0.123%) cu cost zero pe recall-ul atacurilor high-rate (toate rules
rămân la 99-100%) și un câștig real pe masquerade/replay în stage-ul stats.

Fiecare rulare conține:
- `all_results.json` — sumarul celor 4 scenarii
- `detection_metrics.json` — matricea TP/FP/FN/TN per (detector, atac)
- `report.md` — raport Markdown complet
- `figures/latency_cdf.png` — CDF latență (4 scenarii)
- `figures/detection_rate_per_attack.png` — recall per (atac, detector)
- `figures/fpr_per_detector.png` — FPR per stage
- `figures/roc_ml.png` — ROC curve pentru ML detector (doar rulări post bug-fix)
- `<scenario>/gateway.log` — log complet IPS gateway
- `<scenario>/traffic.csv` — captură vcan0+vcan1 (combinată)
- `<scenario>/latencies_ms.json` — raw latencies pentru fiecare frame matched
- `<scenario>/resources.json` — sampling CPU/memory la 2s interval
- `<scenario>/results.json` — agregat per scenariu
- `<scenario>/ml_errors.jsonl` — raw reconstruction errors per inferență (doar `ips_ml` post bug-fix; folosit la ROC)
- `ips_ml/attacks/<attack>_<timestamp>.json` — ground truth pentru fiecare din cele 6 atacuri

## 6. Documentație

| Path | Conținut |
|---|---|
| `README.md` | Quick start, arhitectură ASCII, targets Makefile, tipuri de atac |
| `docs/superpowers/specs/2026-05-10-can-ips-ml-fix-and-validation-design.md` | Spec design pentru sub-proiectul A |
| `docs/superpowers/plans/2026-05-10-can-ips-ml-fix-and-validation.md` | Plan implementare 11 task-uri |
| `docs/thesis/state_of_the_art.md` | SOTA, 30+ referințe |
| `docs/thesis/methodology_validation.md` | Validare metodologică vs literatura |
| `docs/thesis/thesis_structure.md` | Structură capitole + ce avem per fiecare |
| `docs/thesis/inventory.md` | **acest document** |
| `commands.txt`, `steps.md` | Note vechi, posibil obsolete |

## 7. Mapare către capitolele de teză

| Capitol teză | Sursă în repo | Acoperire |
|---|---|---|
| Cap. 1 Introducere | — | 0% — de scris |
| Cap. 2 Background & SOTA | `docs/thesis/state_of_the_art.md` | 80% |
| Cap. 3 Metodologie | spec + `docs/thesis/methodology_validation.md` + docstrings | 70% |
| Cap. 4 Implementare | repo + Makefile + docker-compose | 60% (necesită narațiune) |
| Cap. 5 Rezultate | `logs/benchmark/*/report.md` + figuri | 90% |
| Cap. 6 Discuții | — | 10% (puncte cheie identificate în thesis_structure.md) |
| Cap. 7 Concluzii & Future work | — | 10% (puncte cheie identificate în thesis_structure.md) |
| Apendix A Reproducere | `README.md` + `Makefile` | 100% |
| Apendix B Raport benchmark | `logs/benchmark/.../report.md` | 100% |
| Bibliografie | `docs/thesis/state_of_the_art.md` §7 | 100% |

**Estimare totală: ~60% din materialul tezei există deja sub o formă sau alta, fie ca text gata de adaptat, fie ca date/grafice de citat.** Restul de 40% este în principal scriere narativă (intro, discuții, concluzii) care leagă piesele existente.

## 8. Ce mai lipsește din punct de vedere experimental

- ROC curve pentru ML (necesită log raw cu erori reconstrucție pentru frame-uri normale și de atac — nu e implementat, plot e skip-uit la generare)
- Captură de durată >= 1h pentru a verifica curba FPR vs durată antrenare
- Test pe un dataset public (ROAD sau CAN-MIRGU) pentru a verifica generalizarea
- Per-ID thresholds pentru ML — acum e un threshold global

Niciuna nu blochează depunerea tezei; toate sunt extinderi pentru capitolul "Future work".

## 9. Date acumulate (rezumat dimensiuni)

- Training CSV (30 min trafic real): 131 MB, 3,188,558 frame-uri, 45 ID-uri
- Training CSV (5 min trafic real, păstrat ca `normal_traffic_5min.csv`): 22 MB, 531,194 frame-uri
- Per benchmark run: ~30-40 MB (traffic CSVs + gateway logs + JSONs + figures)
- 2 rulări de benchmark complete în `logs/benchmark/`

Toate sunt locale; niciuna nu e în repo-ul versionat (logs/ în `.gitignore`).
