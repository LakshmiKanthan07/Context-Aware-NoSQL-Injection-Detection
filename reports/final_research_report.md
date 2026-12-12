# Context-Aware NoSQL Injection Detection for MongoDB Applications

Kavya SV (CH.SC.U4AIE24034), Lakshmi Kanthan S (CH.SC.U4AIE24041)
Team 19 · 22AIE312 Big Data Analytics · BD-44 · Amrita Vishwa Vidyapeetham, Chennai

> Draft. All request context is synthetic. Figures quoted from other papers come
> from the team literature survey and have not been re-checked against the
> originals unless stated.

## Abstract

MongoDB accepts query objects, so a client that sends `{"$ne": ""}` where a
password string is expected can change the meaning of a query. The same operator
is ordinary in a search filter. We test whether adding request context (endpoint,
declared parameter types, permitted operators) to query-structure features
improves detection. We audit the published 400-command corpus, build 8,000
synthetic requests over four endpoints, and compare rule, machine-learning and
hybrid detectors, each with and without context, on family-held-out splits over
five seeds. With context, mean F1 of the hybrid rose from 0.777 to 0.934 and its
false-positive rate fell from 0.241 to 0.048. Context-aware rules alone scored
slightly higher still (F1 0.951), so machine learning did not improve clean-test
accuracy. On attack types removed from training, ML-only recall fell from 0.963 to
0.802 with context, while the hybrid held 0.967 because of its rules. As Express
middleware the detector added about 1.7 ms median and 2.8 ms P95 per request at
low load against a local MongoDB. The corpus itself has duplicated and
word-dependent labels that limit what can be learned from it.

## 1. Introduction

Injection into document stores differs from SQL injection: nothing is
concatenated; a structured value replaces a scalar. A detector that sees only the
payload cannot know whether `{"$gt": 0}` was expected. The base paper [1] releases
a labelled MongoDB command corpus but no request context and no reported
detector performance. We ask:

- **RQ1** Does request context improve F1 and reduce false positives?
- **RQ2** How much does detection drop on unseen operator variants, and does
  adversarial augmentation recover part of it?
- **RQ3** What latency and false-positive cost does the middleware add?

Contributions: an audit of the base corpus; a documented context-enriched request
set; one feature and rule implementation shared by training, middleware and Spark;
and measurements of where context, rules and learning each help.

## 2. Related work

**NoSQL threats and data.** Rameshwar et al. [1] provide the corpus used here.
Query injection has been studied in Neo4j [2] and Redis [3]; Belhaj et al. [4]
report XGBoost at 98.9 % accuracy on a MongoDB adaptation of ToN_IoT.

**Learned detectors**, mostly for SQL: autoencoder features [5], CNNs [6],
BiLSTM/CNN consensus [7], CNN-LSTM [8], LSTM for imbalance [9], lightweight
attention [10] and compact transformers [11].

**Adversarial robustness.** Reinforcement-learning and syntax-tree mutation can
evade SQL detectors [12]–[14]; adversarial training and canonicalisation are the
main defences [15], [16].

**Deployment.** In-application ensembles [17], latency-aware WAF models [18],
LLM scanning [19] and unified comparisons [20].

## 3. Research gap

Among the 20 papers surveyed, none combines MongoDB operator semantics,
endpoint/parameter-type context and evaluation on unseen operator variants with
latency accounting. This is a statement about the surveyed set only.

## 4. Problem formulation

A request is `x = (e, S, q)`: endpoint, declared schema, query object. Learn
`f(x) → {benign, attack}`. Baseline: `f(q)`. Positive class is attack.
F1 = 2TP/(2TP+FP+FN); FPR = FP/(FP+TN).

## 5. Proposed methodology

### 5.1 Corpus audit (Dataset A)

| Property | Paper states | Measured |
|---|---|---|
| Records (benign / malicious) | 400 (179 / 221) | 400 (179 / 221) |
| Similarity filter | none above 80 % | 97 exact duplicate records; 217 distinct pairs above 0.80 token Jaccard |
| Texts with both labels | — | 6 |
| Structural skeletons with both labels | — | 12 of 65 (280 records) |
| "benign"/"malicious" in the text | — | 69 records; the word matches the label in 100 % |

At most 72.25 % of records can be classified correctly from structure alone,
because structurally identical queries carry different labels. We therefore do
not treat corpus labels as ground truth for context experiments.

### 5.2 Context-enriched requests (Dataset B, synthetic)

Four endpoints with a declared contract (login, search, profile update, filter);
8,000 requests, 30 % attacks on every endpoint; 912 instantiated from corpus
records and 7,088 from templates, including deliberately irregular benign
requests. Labels state the scenario's intent. Details: `docs/dataset.md`.

### 5.3 Features and detectors

Payload-only features describe query shape, text and operators. Context features
add endpoint identity, disagreement with declared types, and operator or field
placement. Rules R001–R013 (context) and P001–P005 (payload) are configurable.
Logistic regression, random forest and XGBoost are tuned by 4-fold grouped
cross-validation. Three hybrid policies are considered: reject if a rule or the
model says so (`or`); reject on critical rules, and let other rule hits halve the
model threshold (`critical_ml`); or average rule severity and probability
(`weighted`). Policy and threshold are chosen on validation data.

## 6. System architecture

Express middleware sends the raw body to a persistent Python detector over a
pipe. The detector parses the body once, compares it with the endpoint contract,
extracts features, applies rules and the model, and returns a decision. The route
receives exactly the inspected object, so no second parser can read the bytes
differently. If the detector is unavailable the request is refused (503). The
same extractor and rule code runs in training, in the middleware and in Spark.
The diagram and component formats are in `docs/architecture/architecture.md`.

## 7. Experimental setup

Windows 11, Intel Core Ultra 7 255H (16 threads), 23 GB; Python 3.13,
scikit-learn 1.7.2, XGBoost 3.4.1; Node 26, Express 5; MongoDB 8.0.4 and PySpark
4.3.0 with Java 17 in WSL 2. Splits are 60/20/20 by family (template or corpus
family), seeds 11, 22, 33, 44, 55. Variant transforms are divided into training
(operator swap, `$or` wrapping, form encoding), validation (`$and` wrapping, key
reordering) and evaluation-only (operators absent from templates, deep nesting,
unicode escapes, double URL encoding, comment obfuscation, moving context).

## 8. Results and discussion

### 8.1 Corpus, payload only (Experiment 2, mean F1)

| Model | Split by family | Random rows |
|---|---|---|
| Logistic regression | 0.638 | 0.701 |
| Random forest | 0.640 | 0.821 |
| XGBoost | 0.656 | 0.821 |
| TF-IDF characters + LR | 0.773 | 0.866 |
| TF-IDF, "benign/malicious" masked | 0.717 | 0.770 |

Random splitting overstates performance because near-copies cross folds.

### 8.2 Payload only against context aware (Experiments 2–3, Dataset B)

| Model | F1 payload | F1 context | FPR payload | FPR context |
|---|---|---|---|---|
| Logistic regression | 0.755 | 0.937 | 0.261 | 0.037 |
| Random forest | 0.796 | 0.867 | 0.227 | 0.092 |
| XGBoost | 0.803 | 0.920 | 0.209 | 0.038 |
| TF-IDF text (payload) | 0.826 | — | 0.098 | — |

Mean F1 gain: 0.18 (LR), 0.07 (RF), 0.12 (XGB). Seed-to-seed variation is large.
McNemar's test gives p < 0.05 in 5, 3 and 4 of 5 seeds respectively, but it
treats requests as independent. The family-level bootstrap interval of the F1
difference excludes zero in only 2, 2 and 3 of 5 seeds, and for random forest and
XGBoost at least one seed favours payload-only.

![F1](../results/plots/exp03_f1.png)

### 8.3 Rules, ML, hybrid (Experiments 4–5)

| Detector | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| Rules, payload | 0.554 | 0.978 | 0.705 | 0.360 |
| ML, payload | 0.670 | 0.954 | 0.777 | 0.247 |
| Hybrid, payload | 0.669 | 0.952 | 0.777 | 0.241 |
| **Rules, context** | 0.923 | 0.981 | **0.951** | **0.038** |
| ML, context | 0.904 | 0.953 | 0.927 | 0.045 |
| Hybrid, context | 0.906 | 0.969 | 0.934 | 0.048 |

The hybrid did not beat context-aware rules on clean test data. This is expected
to a degree: rules and labels derive from the same contract (Section 10).

The validation-selected hybrid policy can overrule a rule hit. In the deployed
seed, `{"category": {"$ne": "sports"}}` on search triggered R002 but was allowed
(model probability 0.34); this one family accounts for 44 of 48 missed attacks.
A post-hoc comparison, not used for selection, gives F1 / FPR of 0.935 / 0.057
(`or`), 0.920 / 0.057 (`critical_ml`) and 0.937 / 0.043 (`weighted`) when each
is forced on all seeds.

**Rule R013, added after seeing test results.** A demonstration request,
`{"name": "Alice", "role": "admin"}` on profile, was allowed because an unknown
parameter only raised a low-severity flag (R006). We added R013: on a write
endpoint (profile), an undeclared field whose name suggests privileges or
ownership (`role`, `isAdmin`, `permissions` and others listed in
`config/rules.json`) is rejected under every hybrid policy. Other undeclared
fields remain a flag. The change was decided after the test results were seen.
A first version that rejected every undeclared field on profile raised the
context hybrid's false-positive rate from 0.048 to 0.058 (profile 0.052 to
0.094; benign requests with padded fields 0.031 to 0.244) and caught no further
test attack, so it was narrowed. The narrowed rule changes no figure in this
report: no test request carries a privilege-named undeclared field. It is
therefore untested by the held-out data and covers only the listed names.

![Confusion matrices](../results/plots/exp05_confusion_matrices.png)

### 8.4 Unseen variants (Experiments 6–7)

Mean recall over the seven attack types, each removed from training in turn:

| Detector | Type seen | Type unseen | Unseen, augmented |
|---|---|---|---|
| ML, payload | 0.948 | 0.544 | 0.646 |
| ML, context | 0.963 | 0.802 | 0.817 |
| Hybrid, payload | 0.957 | 0.580 | 0.666 |
| Hybrid, context | 0.970 | 0.967 | 0.964 |

JavaScript injection is the hardest type to learn from other types (ML context
recall 0.300; hybrid 0.830). Augmentation recovered about 10 points for the
payload-only model and 1.5 points for the context model.

On evaluation-only rewrites, context ML recall stayed between 0.95 and 1.00.
Comment obfuscation reduced rule recall to 0.74 (ML 0.95, hybrid 0.91). Benign
requests re-sent with double URL encoding caused many false alarms (context ML
0.35, hybrid 0.58, rules 0.65): form encoding turns numbers into strings, which
then violate the declared types.

![Held-out types](../results/plots/exp06_held_out_types.png)

### 8.5 Middleware (Experiment 8)

Real MongoDB, 3,000 benign held-out requests per cell, milliseconds:

| Concurrency | Workers | Median off → on | P95 off → on |
|---|---|---|---|
| 1 | 1 | 0.83 → 2.58 | 1.47 → 4.24 |
| 10 | 1 | 3.52 → 13.24 | 6.71 → 19.08 |
| 50 | 1 | 17.69 → 77.89 | 25.26 → 120.19 |
| 10 | 4 | 3.69 → 4.98 | 6.29 → 7.58 |
| 50 | 4 | 15.83 → 21.35 | 26.43 → 30.57 |

One detector process serialises requests and saturates near 600–740 requests/s;
four processes reach about 1,900–2,200.

On the 1,671 held-out requests of the deployed seed the running middleware
rejected 438 of 486 attacks (90.1 %) and 14 of 1,185 benign requests (1.2 %).
All 14 false alarms are on profile. Averaged over five seeds, however, the hybrid
false-positive rate is 4.8 %.

### 8.6 Batch processing (Experiment 9)

PySpark 4.3.0, `local[8]`, one machine, median of 3 runs:

| Records | Ingest s | Preprocess s | Features s | SQL s | Train RF s | Train LR s | Total s | Peak MB |
|---|---|---|---|---|---|---|---|---|
| 10,000 | 0.10 | 0.19 | 0.27 | 0.46 | 1.22 | 2.63 | 5.3 | 2955 |
| 50,000 | 0.11 | 0.22 | 0.65 | 0.33 | 1.17 | 2.13 | 4.8 | 3319 |
| 100,000 | 0.13 | 0.28 | 1.33 | 0.33 | 1.92 | 2.45 | 6.9 | 3406 |
| 250,000 | 0.22 | 0.53 | 3.04 | 0.39 | 2.10 | 2.96 | 9.9 | 4610 |
| 500,000 | 0.36 | 0.98 | 6.20 | 0.36 | 3.61 | 2.65 | 15.1 | 6598 |

Synthetic generation (not part of the pipeline) took 2.9 s for 500,000 records.
Feature extraction grows linearly; small runs are dominated by fixed overheads.

Ingest, preprocessing and feature extraction of 100,000 records by core count (median of 3):

| Cores | 1 | 2 | 4 | 8 |
|---|---|---|---|---|
| Seconds | 6.27 | 3.22 | 1.88 | 2.32 |
| Speed-up | 1.00× | 1.95× | 3.34× | 2.70× |

Eight cores were slower than four. We did not profile why; the processor mixes
faster and slower cores, which is one possible cause, as is the overhead of more
tasks on a small input.

Detection on a fixed 20,000-record synthetic test log with unseen template
families: MLlib logistic regression F1 0.988 at 10,000 records and 0.998 from
50,000; MLlib random forest varied between 0.82 and 0.95 with no clear trend.
More records do not add template families, so size alone does not improve
quality. Rules score 1.0 on this log, which only shows the log is built from the
same contract.
The Spark run predates rule R013 and was not repeated; the synthetic logs
contain no privilege-named fields, so it would not change.

### 8.7 Answers to the research questions

**RQ1.** Yes on average, with a caveat. Context raised hybrid F1 by 0.16 and cut
FPR from 0.24 to 0.05, but the gain is not consistent in every seed and is partly
built into the synthetic data.

**RQ2.** Without rules, an unseen attack type costs about 16 recall points with
context and 40 without. Augmentation recovers only part of that. The context
hybrid does not drop, because its rules do not depend on training.

**RQ3.** At one request at a time the added P95 is about 2.8 ms. A single detector
process is not acceptable at 50 concurrent requests (+95 ms); four processes are
(+4 ms on MongoDB). Against our proposed limits (P95 ≤ 10 ms, FPR ≤ 2 %), latency
passes with enough workers; false positives pass on the deployed split (1.2 %) and
fail on the five-seed mean (4.8 %).

## 9. Ablation study (Experiment 10)

| Features | F1 | FPR |
|---|---|---|
| Structure only | 0.700 | 0.298 |
| Operator only | 0.603 | 0.221 |
| Payload (structure + operator) | 0.811 | 0.174 |
| Payload + endpoint | 0.778 | 0.177 |
| Payload + endpoint + parameter types | 0.733 | 0.165 |
| Full context | 0.927 | 0.045 |
| Full without placement | 0.733 | 0.165 |
| Full without parameter types | 0.942 | 0.030 |
| Full without endpoint | 0.923 | 0.063 |
| Endpoint only (leakage check) | 0.471 | 1.000 |

The gain comes from **placement** (is this operator or field allowed here?).
Endpoint identity alone carries no label information. Parameter-type mismatch
features added nothing and slightly hurt. (The ablation uses one model family per
seed, so its payload row differs from Section 8.3.)

Removing rules one at a time, R001 matters most to the rules detector (recall
0.98 → 0.53), then R009 and R004. The hybrid stays near 0.97 recall without R001
because the model covers it.

## 10. Limitations

1. Context is synthetic, written by the authors, for four endpoints.
2. Rules, features and generator share one contract. Context results are an upper
   bound for applications whose contract is incomplete or wrong.
3. Few families (templates and corpus families), hence wide variation by seed.
4. Corpus labels are unreliable, so Dataset B relabels by intent; Dataset B is
   derived from Dataset A and is not an independent second dataset.
5. Variants are hand-written transforms, not an adaptive attacker.
6. Only query objects: no XSS, no aggregation-pipeline injection, no second-order
   attacks.
7. Spark ran in local mode on one machine.
8. Latency was measured on one laptop with client, server and database together.
9. Deep-learning baselines from the literature were not reproduced.

## 11. Conclusion

For this application, the decisive information is the declared contract: whether
an operator or field is permitted at that point. Writing that contract as rules
already gives most of the achievable accuracy; learning adds coverage when a rule
is missing, and rules add robustness when training lacks an attack type. A policy
that lets a learned score overrule a rule can cost real attacks, so we recommend
that contract violations be rejected outright unless false positives forbid it, a
choice that should be validated on fresh data. The next step is evaluation on
traffic not generated from the same contract.

## References

[1] Rameshwar D. L., Ankush H. V., Prasad B. Honnavalli, Nagasundari S. (2024). The MongoDB injection dataset: A comprehensive collection of MongoDB-NoSQL injection attempts and vulnerabilities. *Data in Brief*, 54, 110289.
[2] Van Landuyt, D., Wijshoff, V., & Joosen, W. (2024). A study of NoSQL query injection in Neo4j. *Computers & Security*, 137, 103590.
[3] Musa, M. N., & Irhebhude, M. E. (2025). An empirical analysis of injection attack vectors and mitigation strategies in Redis NoSQL database. *J. Computing Theories and Applications*, 2(4), 553–571.
[4] Belhaj, A., Ziti, S., Ladrham, K., Lagmiri, S. N., & Bouchti, K. E. (2026). Detecting intrusions in MongoDB NoSQL databases using machine learning. *J. Trends in Computer Science and Smart Technology*, 8(3), 473–493.
[5] Thalji, N., Raza, A., Islam, M. S., Samee, N. A., & Jamjoom, M. M. (2023). AE-Net: Novel autoencoder-based deep features for SQL injection attack detection. *IEEE Access*, 11, 135507–135516.
[6] Muduli, D., et al. (2024). SIDNet: A SQL injection detection network for enhancing cybersecurity. *IEEE Access*, 12, 176511–176526.
[7] Kakisim, A. G. (2024). A deep learning approach based on multi-view consensus for SQL injection detection. *Int. J. Information Security*, 23(2), 1541–1556.
[8] Paul, A., Sharma, V., & Olukoya, O. (2024). SQL injection attack: Detection, prioritization & prevention. *J. Information Security and Applications*, 85, 103871.
[9] Fathi, K. S., Barakat, S., & Rezk, A. (2025). An effective SQL injection detection model using LSTM for imbalanced datasets. *Computers & Security*, 153, 104391.
[10] Lo, R. T., Hwang, W. J., & Tai, T. M. (2025). SQL injection detection based on lightweight multi-head self-attention. *Applied Sciences*, 15(2), 571.
[11] Alsuhaibani, S. I., Alsubhi, H. M., & Aljughaiman, A. (2026). Detecting SQLi attacks using a compact transformer-based machine-learning framework. *IEEE Access*.
[12] Guan, Y., He, J., Li, T., Zhao, H., & Ma, B. (2023). SSQLi: A black-box adversarial attack method for SQL injection based on reinforcement learning. *Future Internet*, 15(4), 133.
[13] Qu, Z., Ling, X., Wang, T., Chen, X., Ji, S., & Wu, C. (2024). AdvSQLi: Generating adversarial SQL injections against real-world WAF-as-a-service. *IEEE TIFS*, 19, 2623–2638.
[14] Shi, Y., et al. (2026). Vast-SQLi: Constraint-guided AST mutation for WAF-evasive SQL injection payload generation. *IEEE TDSC*.
[15] Floris, G., Scano, C., Montaruli, B., Demetrio, L., Valenza, A., Compagna, L., Ariu, D., Piras, L., Balzarotti, D., & Biggio, B. (2025). ModSec-AdvLearn: Countering adversarial SQL injections with robust machine learning. *IEEE TIFS* (year checked against the EURECOM record; preprint arXiv:2308.04964).
[16] Taqi, A., Hassan, H., & Abdulsaheb, G. (2026). Robust detection of XSS and SQL injection in JSON-API traffic via JSON-aware canonicalization and few-shot adversarial fine-tuning. *J. Applied Science and Technology Trends*, 7(1).
[17] Shetty, N. P., Kothari, V., Shah, E. H., Kumar, P. J., & Shetty, J. (2026). Detection and mitigation of SQL injection-based attacks in web security. *J. Mobile Multimedia*, 22(3), 373–412.
[18] Wen, C., Wu, M., Lin, K., & Lian, Y. (2026). TDNET: A dual-channel injection attack detection framework for web application firewalls. *IEEE Access*.
[19] Gui, Z., et al. (2024). SqliGPT: Evaluating and utilizing large language models for automated SQL injection black-box detection. *Applied Sciences*, 14(16), 6929.
[20] Okello, F. O., Kipkebut, A., & Oginga, R. (2026). Comparative evaluation of deep learning models, security tools, and detection frameworks for SQL injection attack detection. *Computer and Information Science*, 19(1).
