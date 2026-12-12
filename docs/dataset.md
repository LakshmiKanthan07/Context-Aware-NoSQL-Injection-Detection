# Datasets

## Source

Rameshwar D. L., Ankush H. V., Prasad B. Honnavalli, Nagasundari S. (2024).
*The MongoDB injection dataset*. Data in Brief 54, 110289.
Archive: Zenodo `10.5281/zenodo.8256115`, file
`No-SQL_Gen-v1.0.zip` (98,315 bytes, MD5 `33f899684c34be6d2b41889035f74a04`,
verified after download). The 400 records are `finaldataset.json` inside it,
copied unchanged to `data/raw/zenodo_8256115/`. The article is CC BY-NC 4.0; the
Zenodo record states "other-open".

## Measured properties (Experiment 1)

| Property | Value |
|---|---|
| Records, benign / malicious | 400, 179 / 221 (matches the paper) |
| Unique texts | 303 (97 exact duplicate records) |
| Pairs of distinct texts above 80 % token Jaccard | 217 |
| Texts carrying both labels | 6 (13 records) |
| Structural skeletons containing both labels | 12 of 65, covering 280 records |
| Best accuracy possible from structure alone | 72.25 % |
| Records containing "benign" or "malicious" in the text | 69 |
| Share of those where the word matches the label | 100 % |

Consequences:

1. The paper's statement that no two records are more than 80 % similar does not
   hold for the released file (exact duplicates alone disprove it). Our Jaccard
   tokenisation may differ from the authors'.
2. Many labels depend on literal words. For example
   `{"user": "malicious9", "password": {"$ne": "malicious9password"}}` is labelled
   malicious and the same query with `benign10` is labelled benign. A text model
   can learn the word instead of the attack.
3. Some records are not MongoDB requests (SQL, Azure Table syntax, server-side
   code such as `req.query.user`).

The raw labels are never edited. Experiment 2 uses them as published.

## Audit categories

`src/data/corpus.py::audit_category`, deterministic:
`javascript_injection`, `operator_query`, `plain_values`, `server_code`,
`not_mongodb`, `admin_command`, `privilege_fields`, `injection_string`.
Per-record output: `data/processed/corpus_annotated.jsonl`.

## Dataset B: context-enriched requests (synthetic)

`src/data/traffic.py`, seed and sizes in `config/experiment.json`.
8,000 requests, 2,000 per endpoint, 30 % attacks on each.

Transformations applied to corpus records:

| Corpus content | Becomes | Label |
|---|---|---|
| JavaScript or break-out string | a string field at login, search or profile | attack |
| `$where` object | login body or filter query | attack |
| Operator query on credential fields | login body (`user`→`username`, `pass`→`password`) | attack |
| Query on privilege/credential fields through a filter | filter query | attack |
| Query that satisfies the filter contract | filter query | benign |
| Plain credential values | login body | benign |
| Not MongoDB, server code, admin command, roles payload, no clear endpoint | excluded (`data/processed/corpus_exclusions.json`) | — |

Placeholders (`{}`) and the words `benign`/`malicious` are replaced with neutral
random values. Each record is instantiated at most three times per endpoint and
keeps its corpus family. Every request records `source` (`corpus` or
`generated`) and `origin`.

Templates (`src/data/templates.py`) include **hard benign** requests: operator
names typed as search text, code in a profile bio, numbers sent as strings, extra
parameters, a nested name object. These are meant to cause false positives.

## Synthetic logs for Spark

`src/bigdata/generate.py`; same templates, template families split between the
training logs and one fixed 20,000-record test log. Not real traffic.
`data/synthetic/sample_train_1000.jsonl` is a sample; large logs are written to
`~/.bd44/synthetic` inside WSL.
