# Architecture

```mermaid
flowchart TD
    A[HTTP request] --> B[Express: raw body, 16 kB limit]
    B -->|JSON line over stdio| C[Parse and normalise]
    C --> D[Compare with endpoint contract]
    D --> E[Feature extraction]
    D --> F[Rule engine]
    E --> G[ML model]
    F --> H[Hybrid policy and validity gate]
    G --> H
    H -->|reject| I[403 with rule ids and reasons]
    H -->|allow: pass the inspected object| J[Route handler] --> K[(Local MongoDB or mock)]
    H --> L[Redacted log with latency]
```

## Components and formats

| Component | Input | Output |
|---|---|---|
| `src/preprocessing/parsing.py` | body text | `Parsed(value, status, duplicate_keys)` |
| `src/preprocessing/context.py` | endpoint, parsed body, `config/endpoint_schemas.json` | list of `Finding(kind, path, detail)` |
| `src/features/extract.py` | parsed body, endpoint, findings | `{"group.name": number}` |
| `src/detection/rules/engine.py` | as above, `config/rules.json` | `{label, severity, rules:[{id, severity, action, explanation, evidence}]}` |
| `src/detection/ml/models.py` | feature matrix | probability of attack |
| `src/detection/hybrid/policy.py` | rule verdict, probability | `{label, score, policy, threshold, reasons}` |
| `src/detection/detector.py` | `{path, raw_body, query}` | all of the above plus timings |
| `src/middleware/sidecar.py` | one JSON object per stdin line, with `id` | `{id, result}` or `{id, error}` per stdout line |
| `app/middleware/nosqlGuard.js` | Express request with raw `Buffer` body | 403, 503, or `next()` with `req.body` = inspected object |
| `src/bigdata/pipeline.py` | JSON-lines request log | CSV timings, aggregations, detection metrics |

## Request record (JSON lines)

`id`/`record_id`, `endpoint`, `method`, `path`, `content_type`, `raw_body`,
`label` (1 = attack), `origin` (family), `source` (`corpus`, `generated`,
`synthetic`), `attack_type`, `hard`.

## Design points

- **No parser differential:** the route receives exactly the object that was
  inspected, never a second parse of the raw bytes.
- **Fail closed:** if the detector is unavailable or times out, the answer is 503.
- **Validity gate:** unparseable bodies and duplicate keys are rejected whatever
  the model says.
- **Monitor mode:** `GUARD=monitor` logs decisions without rejecting.
- **Local only:** the server binds to 127.0.0.1 and refuses a non-local
  `MONGO_URL`; MongoDB runs with `--noscripting`.
- The routes are deliberately written the careless way (they pass input into
  queries) so that the middleware's effect is visible. Do not deploy them.

## Rules

| ID | Rule | Severity | Action |
|----|------|----------|--------|
| R001 | Object/operator where a single value is expected | high | block |
| R002 | Operator not allowed for this field | high | block |
| R003 | Server-side JavaScript operator | critical | block |
| R004 | Field not exposed to filtering | high | block |
| R005 | Primitive type mismatch | low | flag |
| R006 | Unknown parameter | low | flag |
| R007 | Match-all or catastrophic regex | medium | block |
| R008 | Nesting too deep | medium | block |
| R009 | JavaScript break-out string | high | block |
| R010 | Invalid or oversized input | medium | block |
| R011 | Duplicate keys | high | block |
| R012 | Operator-like text inside a string | low | flag |
| R013 | Undeclared privilege-like field (`role`, `isAdmin`, …) on a write endpoint (profile); enforced in every hybrid policy; added after test results were seen | high | block |
