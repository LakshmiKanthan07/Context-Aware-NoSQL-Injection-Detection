# Context-Aware NoSQL Injection Detection for MongoDB (BD-44)

22AIE312 Big Data Analytics, Amrita Vishwa Vidyapeetham, Chennai. Team 19:
Lakshmi Kanthan S (CH.SC.U4AIE24041), Kavya SV (CH.SC.U4AIE24034).

`{"$ne": ""}` is a normal search filter and also a login bypass. This prototype
asks whether knowing the endpoint and its declared parameter types helps a
detector tell the two apart.

![Dashboard](docs/screenshots/dashboard_detection.png)

## Results in brief

Synthetic request context, family-held-out test sets, mean of 5 seeds.

| Detector | F1 | False-positive rate |
|---|---|---|
| Hybrid, payload only | 0.777 | 0.241 |
| Hybrid, context aware | 0.934 | 0.048 |
| Rules, context aware | 0.951 | 0.038 |

- Context helped on average, but not clearly in every seed.
- Context rules alone beat machine learning on clean test data. The hybrid is
  more useful on attack types missing from training.
- Rule R013 (reject privilege fields such as `role` sent to the profile
  endpoint) was added after seeing test results. It changes none of the figures
  above. See the report.
- Context and labels come from the same contract, so these figures say nothing
  about real traffic.

## Quick start

```powershell
pip install -r requirements.txt
```

```powershell
npm install
```

Build the models (about 3 minutes):

```powershell
python -m src.evaluation.experiments
```

```powershell
npm start
```

Open <http://127.0.0.1:3044>. By default the app uses an in-memory mock database.
Full instructions, including MongoDB and Spark in WSL, are in
[docs/setup.md](docs/setup.md).

The demo routes are deliberately written without input checks so that the
middleware's effect is visible. Run it on your own machine only.

## Tests

```powershell
python -m pytest -q
```

```powershell
npm test
```

## Where things are

| Path | Content |
|---|---|
| `src/` | parsing, features, rules, models, hybrid, Spark, experiments |
| `app/` | Express middleware, demo routes, dashboard |
| `config/` | endpoint contract, rules, seeds and sizes |
| `data/` | original dataset (unchanged), processed, augmented, synthetic sample |
| `experiments/` | map from each experiment to its command and outputs |
| `results/` | raw CSV files and plots |
| `notebooks/` | dataset, feature and model analysis |
| `docs/` | setup, demo, dataset, methodology, architecture, screenshots |
| `reports/` | [technical report](reports/technical_report.md), [paper draft](reports/final_research_report.md) |

Course documents and reference papers stay where they were supplied, at the
project root and in `ref papers/`. They are excluded by `.gitignore`.

## Data licence

The corpus is from Rameshwar et al. (2024), *Data in Brief* 54, 110289, Zenodo
`10.5281/zenodo.8256115`. The article is CC BY-NC 4.0; check the terms before
publishing the data files with the code.
