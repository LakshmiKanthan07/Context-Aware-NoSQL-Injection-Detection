# Methodology

## Question and unit of analysis

A request is `x = (e, S, q)`: endpoint, the parameter types declared for it, and
the query object. The task is binary (attack is the positive class). The study
compares `f(q)` (payload only) with `f(e, S, q)` (context aware), each as rules,
machine learning and a hybrid of the two.

## Data

Dataset A is the published 400-record corpus, used with its labels unchanged and
payload only. Dataset B is 8,000 synthetic requests over four endpoints, labelled
by the intent of each scenario. Generation, label rules and audit results are in
`../dataset.md`.

## Features

| Group | Examples | Payload only | Context aware |
|---|---|---|---|
| structure | length, depth, number of keys, strings | yes | yes |
| operator | operator counts and families, empty operands | yes | yes |
| endpoint | one flag per endpoint | | yes |
| paramtype | declared against received types | | yes |
| placement | operator or field not allowed at this point | | yes |

## Detectors

Rules are configured in `config/rules.json`. Logistic regression, random forest
and XGBoost are tuned with 4-fold family-grouped cross-validation on training
data. Three hybrid policies (`or`, `critical_ml`, `weighted`) and their
thresholds are chosen on validation data.

## Splits and leakage control

- 60/20/20 by family (message template or corpus record family), seeds
  11, 22, 33, 44, 55.
- A rewritten variant stays in the partition of the request it came from.
- Rewrites are divided into training, validation and evaluation-only pools.
- Test data chooses no model, threshold or policy.
- An endpoint-only model is run as a leakage check.

## Statistics

Mean and standard deviation over seeds; exact McNemar test per seed; bootstrap
over families for the F1 difference. McNemar treats requests as independent,
which they are not, so the family bootstrap is the more cautious reading.

## Metrics

Accuracy, precision TP/(TP+FP), recall TP/(TP+FN), F1 = 2TP/(2TP+FP+FN),
false-positive rate FP/(FP+TN), confusion matrix, median and 95th-percentile
latency, added latency (enabled minus disabled), and Spark stage times with peak
memory.

## Limits of the design

Rules, features and the traffic generator read the same endpoint contract, so
context has an advantage by construction. Results show how well a detector
applies a declared contract to synthetic traffic. They do not show performance
on real traffic.
