# Experiments

All experiment code is in `src/`, so this folder holds only this map and there
are no per-experiment copies. Outputs are in `results/csv/` (raw) and
`results/plots/`. Seeds and sizes are in `config/experiment.json`.

| # | Question | Run | Outputs (`results/csv/`) |
|---|---|---|---|
| 1 | What is in the data? | `python -m src.evaluation.experiments` | `exp01_*` |
| 2 | Payload-only baseline | same | `exp02_*` |
| 3 | Does context help? | same | `exp03_*` |
| 4 | Rules alone | same | `exp04_*` |
| 5 | Rules, ML, hybrid | same | `exp05_*` |
| 6 | Unseen operator variants | same | `exp06_*` |
| 7 | Adversarial augmentation | same | `exp07_*` |
| 8 | Middleware latency and false positives | `node scripts/latency_benchmark.js` | `exp08_*` |
| 9 | Spark scalability (WSL) | `bash scripts/run_bigdata.sh` | `exp09_*` |
| 10 | Feature and rule ablation | `python -m src.evaluation.experiments` | `exp10_*` |

Findings for each are in `../reports/technical_report.md`.
