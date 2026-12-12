"""Experiment 9: batch feature extraction, SQL aggregation and MLlib on local Spark.

Run inside WSL:  bash scripts/run_bigdata.sh
This is single-machine local mode; nothing here demonstrates cluster scaling.

Stages are materialised one at a time so each can be timed on its own.
"""
from __future__ import annotations

import argparse
import csv
import os
import platform
import threading
import time
from pathlib import Path

from pyspark.ml.classification import LogisticRegression, RandomForestClassifier
from pyspark.ml.functions import array_to_vector
from pyspark.sql import SparkSession, functions as F
from pyspark.sql.types import ArrayType, FloatType, IntegerType, LongType, StringType, StructField, StructType

from src.bigdata import generate
from src.detection.rules.engine import evaluate_context
from src.features.extract import CONTEXT_GROUPS, context_features, feature_names, payload_features, walk
from src.preprocessing.context import analyse
from src.preprocessing.parsing import parse
from src.utils.config import RESULTS_DIR, SYNTHETIC_DIR, experiment_config

NAMES = feature_names(CONTEXT_GROUPS)

LOG_SCHEMA = StructType([
    StructField("record_id", LongType()), StructField("endpoint", StringType()), StructField("method", StringType()),
    StructField("path", StringType()), StructField("content_type", StringType()), StructField("raw_body", StringType()),
    StructField("label", IntegerType()), StructField("origin", StringType()), StructField("source", StringType()),
    StructField("attack_type", StringType()), StructField("hard", IntegerType()),
])
FEATURE_SCHEMA = StructType([
    StructField("record_id", LongType()), StructField("endpoint", StringType()), StructField("label", IntegerType()),
    StructField("family", StringType()), StructField("rule_label", IntegerType()),
    StructField("rules", ArrayType(StringType())), StructField("operators", ArrayType(StringType())),
    StructField("features", ArrayType(FloatType())),
])


def extract_partition(rows):
    """Runs on the executors: the same code path the online detector uses."""
    for row in rows:
        raw = row["raw_body"]
        parsed = parse(raw)
        findings = analyse(row["endpoint"], parsed.value)
        duplicates = len(parsed.duplicate_keys)
        features = {**payload_features(parsed.value, raw, parsed.status, duplicates),
                    **context_features(row["endpoint"], parsed.value, findings)}
        verdict = evaluate_context(row["endpoint"], parsed.value, raw, parsed.status, duplicates, findings)
        operators = [k for k, _, _ in walk(parsed.value) if k and k.startswith("$")]
        yield (row["record_id"], row["endpoint"], row["label"], row["origin"], verdict["label"],
               [r["id"] for r in verdict["rules"]], operators, [float(features[n]) for n in NAMES])


class MemorySampler(threading.Thread):
    """Peak resident memory of this process and its children (JVM, workers)."""

    def __init__(self):
        super().__init__(daemon=True)
        self.peak_mb = 0.0
        self._stop = threading.Event()

    def run(self):
        while not self._stop.wait(0.5):
            children: dict = {}
            memory: dict = {}
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    status = dict(line.split(":", 1) for line in (entry / "status").read_text().splitlines() if ":" in line)
                except OSError:
                    continue
                pid = int(entry.name)
                children.setdefault(int(status["PPid"]), []).append(pid)
                memory[pid] = int(status.get("VmRSS", "0 kB").split()[0])
            total, stack = 0, [os.getpid()]
            while stack:
                pid = stack.pop()
                total += memory.get(pid, 0)
                stack.extend(children.get(pid, []))
            self.peak_mb = max(self.peak_mb, total / 1024)

    def stop(self):
        self._stop.set()
        self.join()
        return round(self.peak_mb)


def session(cores: int, memory: str) -> SparkSession:
    spark = (SparkSession.builder.master(f"local[{cores}]").appName("bd44-batch")
             .config("spark.driver.memory", memory)
             .config("spark.sql.shuffle.partitions", str(cores * 2))
             .config("spark.default.parallelism", str(cores * 2))
             .config("spark.ui.enabled", "false")
             .getOrCreate())
    spark.sparkContext.setLogLevel("ERROR")
    return spark


class Timer:
    def __init__(self):
        self.times: dict = {}

    def measure(self, name, action):
        start = time.perf_counter()
        result = action()
        self.times[name] = round(time.perf_counter() - start, 3)
        return result


def features_of(spark, path: str, partitions: int):
    logs = spark.read.schema(LOG_SCHEMA).json(path).repartition(partitions)
    clean = logs.dropna(subset=["record_id", "endpoint", "raw_body"]).dropDuplicates(["record_id"])
    rows = clean.rdd.mapPartitions(extract_partition)
    return spark.createDataFrame(rows, FEATURE_SCHEMA).withColumn("vector", array_to_vector("features"))


def quality(frame, column: str) -> dict:
    """precision / recall / F1 / FPR from one Spark aggregation."""
    r = frame.agg(
        F.sum(((F.col("label") == 1) & (F.col(column) == 1)).cast("long")).alias("tp"),
        F.sum(((F.col("label") == 0) & (F.col(column) == 1)).cast("long")).alias("fp"),
        F.sum(((F.col("label") == 0) & (F.col(column) == 0)).cast("long")).alias("tn"),
        F.sum(((F.col("label") == 1) & (F.col(column) == 0)).cast("long")).alias("fn"),
    ).first()
    tp, fp, tn, fn = r["tp"], r["fp"], r["tn"], r["fn"]
    return {"precision": round(tp / (tp + fp), 4) if tp + fp else 0.0, "recall": round(tp / (tp + fn), 4),
            "f1": round(2 * tp / (2 * tp + fp + fn), 4), "fpr": round(fp / (fp + tn), 4),
            "tp": tp, "fp": fp, "tn": tn, "fn": fn}


def run(spark, log_path: str, test, cores: int, analytics_dir: Path | None) -> tuple:
    timer, partitions = Timer(), cores * 2
    schema_read = lambda: spark.read.schema(LOG_SCHEMA).json(log_path)

    logs = schema_read().cache()
    records = timer.measure("ingestion_s", logs.count)
    clean = (logs.dropna(subset=["record_id", "endpoint", "raw_body"])
             .dropDuplicates(["record_id"])
             .withColumn("body_length", F.length("raw_body"))
             .repartition(partitions).cache())
    kept = timer.measure("preprocessing_s", clean.count)

    features = (spark.createDataFrame(clean.rdd.mapPartitions(extract_partition), FEATURE_SCHEMA)
                .withColumn("vector", array_to_vector("features")).cache())
    timer.measure("feature_extraction_s", features.count)

    features.createOrReplaceTempView("requests")
    queries = {
        "by_endpoint": "SELECT endpoint, label, COUNT(*) AS requests, SUM(rule_label) AS rule_rejected FROM requests GROUP BY endpoint, label ORDER BY endpoint, label",
        "operators": "SELECT operator, COUNT(*) AS occurrences, SUM(label) AS in_attacks FROM requests LATERAL VIEW explode(operators) o AS operator GROUP BY operator ORDER BY occurrences DESC",
        "rules": "SELECT rule, COUNT(*) AS hits, SUM(label) AS in_attacks FROM requests LATERAL VIEW explode(rules) r AS rule GROUP BY rule ORDER BY rule",
    }
    tables = timer.measure("sql_aggregation_s", lambda: {k: [r.asDict() for r in spark.sql(q).collect()] for k, q in queries.items()})

    models = {}
    for name, estimator in (
        ("random_forest", RandomForestClassifier(featuresCol="vector", labelCol="label", numTrees=40, maxDepth=8, seed=1)),
        ("logistic_regression", LogisticRegression(featuresCol="vector", labelCol="label", maxIter=50, regParam=0.01)),
    ):
        models[name] = timer.measure(f"train_{name}_s", lambda e=estimator: e.fit(features))
    scores = {}
    for name, model in models.items():
        predicted = model.transform(test).withColumn("p", F.col("prediction").cast("int"))
        scores[name] = timer.measure(f"score_{name}_s", lambda f=predicted: quality(f, "p"))
    scores["rules"] = quality(test, "rule_label")

    timer.times["total_s"] = round(sum(timer.times.values()), 3)
    for frame in (logs, clean, features):
        frame.unpersist()
    if analytics_dir:
        analytics_dir.mkdir(parents=True, exist_ok=True)
        for name, rows in tables.items():
            write_csv(analytics_dir / f"exp09_sql_{name}.csv", rows)
    return records, kept, timer.times, scores


def write_csv(path: Path, rows: list):
    path.parent.mkdir(parents=True, exist_ok=True)
    columns = list(dict.fromkeys(k for r in rows for k in r))
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def main():
    config = experiment_config()["bigdata"]
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", type=int, nargs="*", default=config["sizes"])
    parser.add_argument("--repeats", type=int, default=config["repeats"])
    parser.add_argument("--cores", type=int, default=config["cores"])
    parser.add_argument("--core-study", type=int, nargs="*", default=[1, 2, 4, 8])
    parser.add_argument("--core-study-size", type=int, default=100000)
    parser.add_argument("--work", type=Path, default=Path.home() / ".bd44" / "synthetic",
                        help="where large logs are written (native Linux disk)")
    args = parser.parse_args()
    out = RESULTS_DIR / "csv"

    generation = {}
    for size in sorted(set(args.sizes) | {args.core_study_size}):
        generation[size] = generate.write(size, "train", 100 + size, args.work / f"train_{size}.jsonl")
    generate.write(20000, "test", 999, args.work / "test.jsonl")
    generate.write(1000, "train", 100, SYNTHETIC_DIR / "sample_train_1000.jsonl")

    environment = {"master": f"local[{args.cores}]", "execution": "single machine, local mode",
                   "driver_memory": config["driver_memory"], "python": platform.python_version(),
                   "platform": platform.platform(), "cpus_visible": os.cpu_count()}
    spark = session(args.cores, config["driver_memory"])
    environment["spark"] = spark.version
    test = features_of(spark, str(args.work / "test.jsonl"), args.cores * 2).cache()
    test.count()
    # One unmeasured pass so JVM warm-up is not charged to the first size.
    run(spark, str(args.work / f"train_{min(args.sizes)}.jsonl"), test, args.cores, None)

    timings, detection = [], []
    for size in args.sizes:
        for repeat in range(1, args.repeats + 1):
            sampler = MemorySampler()
            sampler.start()
            analytics = out if (size == max(args.sizes) and repeat == 1) else None
            records, kept, times, scores = run(spark, str(args.work / f"train_{size}.jsonl"), test, args.cores, analytics)
            peak = sampler.stop()
            row = {"records": records, "records_after_preprocessing": kept, "repeat": repeat, "cores": args.cores,
                   "synthetic_generation_s": round(generation[size], 3), **times, "peak_memory_mb": peak,
                   "log_size_mb": round((args.work / f"train_{size}.jsonl").stat().st_size / 1e6, 1),
                   "records_per_s_features": round(kept / times["feature_extraction_s"])}
            timings.append(row)
            if repeat == 1:
                detection += [{"train_records": size, "detector": name, "test_records": 20000, **s} for name, s in scores.items()]
            write_csv(out / "exp09_scalability.csv", timings)
            write_csv(out / "exp09_detection_vs_size.csv", detection)
            print(f"{size:>7} repeat {repeat}: total {times['total_s']}s, features {times['feature_extraction_s']}s, peak {peak} MB", flush=True)

    test.unpersist()
    spark.stop()

    cores_rows = []
    for cores in args.core_study:
        spark = session(cores, config["driver_memory"])
        log = spark.read.schema(LOG_SCHEMA).json(str(args.work / f"train_{args.core_study_size}.jsonl"))
        features_of(spark, str(args.work / "test.jsonl"), cores * 2).count()  # warm-up
        for repeat in range(1, args.repeats + 1):
            start = time.perf_counter()
            features_of(spark, str(args.work / f"train_{args.core_study_size}.jsonl"), cores * 2).count()
            cores_rows.append({"records": args.core_study_size, "cores": cores, "repeat": repeat,
                               "ingest_preprocess_features_s": round(time.perf_counter() - start, 3)})
            print(f"cores {cores} repeat {repeat}: {cores_rows[-1]['ingest_preprocess_features_s']}s", flush=True)
        write_csv(out / "exp09_core_scaling.csv", cores_rows)
        spark.stop()
    write_csv(out / "exp09_environment.csv", [environment])


if __name__ == "__main__":
    main()
