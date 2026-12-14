"""Measured benchmark: corpus generation, features, training, and check latency.

Run from the repository root:
    python scripts/benchmark.py
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

import numpy
import sklearn

from phishguard import __version__
from phishguard.data import generate
from phishguard.engine import check
from phishguard.model import featurize, load, save, train


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(fraction * (len(ordered) - 1))))
    return ordered[index]


def run(rows: int, latency_samples: int) -> dict:
    report: dict = {
        "version": __version__,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "numpy": numpy.__version__,
            "scikit_learn": sklearn.__version__,
        },
    }

    start = time.perf_counter()
    samples = generate(rows=rows, seed=7)
    report["corpus"] = {
        "rows": len(samples),
        "generation_seconds": round(time.perf_counter() - start, 3),
        "phishing_families": len({sample.kind for sample in samples if sample.label == 1}),
    }

    start = time.perf_counter()
    matrix, _labels = featurize(samples)
    feature_seconds = time.perf_counter() - start
    tracemalloc.start()
    featurize(samples)  # second pass only to measure peak allocation
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    report["features"] = {
        "count": int(matrix.shape[1]),
        "rows": int(matrix.shape[0]),
        "seconds": round(feature_seconds, 3),
        "urls_per_second": int(len(samples) / feature_seconds),
        "peak_memory_mb": round(peak / (1024 * 1024), 2),
    }

    bundle = train(samples=samples, seed=7)
    report["training"] = {
        "seconds": bundle.train_seconds,
        "train_rows": bundle.metrics["train_rows"],
        "test_rows": bundle.metrics["test_rows"],
    }

    with tempfile.TemporaryDirectory() as directory:
        model_path = Path(directory) / "model.joblib"
        save(bundle, model_path)
        report["model"] = {"size_kb": round(model_path.stat().st_size / 1024, 1)}
        start = time.perf_counter()
        loaded = load(model_path)
        report["model"]["load_ms"] = round((time.perf_counter() - start) * 1000, 2)

    report["metrics"] = bundle.metrics
    importances = sorted(bundle.importances.items(), key=lambda pair: pair[1], reverse=True)
    report["top_features"] = [{"feature": name, "importance": value} for name, value in importances[:8]]

    urls = [sample.url for sample in samples[:latency_samples]]
    for url in urls[:20]:  # warm-up: first prediction allocates internal buffers
        check(url, loaded)
    timings = []
    decisions = {"allow": 0, "review": 0, "block": 0}
    for url in urls:
        begin = time.perf_counter_ns()
        verdict = check(url, loaded)
        timings.append((time.perf_counter_ns() - begin) / 1_000_000)
        decisions[verdict.decision] += 1
    report["latency"] = {
        "samples": len(timings),
        "mean_ms": round(statistics.fmean(timings), 3),
        "p50_ms": round(percentile(timings, 0.50), 3),
        "p95_ms": round(percentile(timings, 0.95), 3),
        "p99_ms": round(percentile(timings, 0.99), 3),
        "checks_per_second": int(1000 / statistics.fmean(timings)),
        "decisions": decisions,
    }
    return report


def render(report: dict) -> str:
    env = report["environment"]
    lines = [
        (
            f"phishguard {report['version']} — Python {env['python']} | "
            f"scikit-learn {env['scikit_learn']} | numpy {env['numpy']}"
        ),
        f"platform: {env['platform']}",
        "",
        (
            f"corpus      {report['corpus']['rows']} URLs in {report['corpus']['generation_seconds']} s "
            f"({report['corpus']['phishing_families']} phishing families)"
        ),
        (
            f"features    {report['features']['count']} features × {report['features']['rows']} URLs in "
            f"{report['features']['seconds']} s = {report['features']['urls_per_second']} URLs/s, "
            f"peak {report['features']['peak_memory_mb']} MB"
        ),
        f"training    {report['training']['seconds']} s on {report['training']['train_rows']} rows",
        f"model       {report['model']['size_kb']} KB, load {report['model']['load_ms']} ms",
        "",
        "held-out metrics (test rows: {})".format(report["training"]["test_rows"]),
    ]
    metrics = report["metrics"]
    lines.append(
        f"  accuracy {metrics['accuracy']}  precision {metrics['precision']}  "
        f"recall {metrics['recall']}  f1 {metrics['f1']}  roc-auc {metrics['roc_auc']}"
    )
    lines.append(
        "  confusion  tn {}  fp {}  fn {}  tp {}".format(
            metrics["confusion"]["tn"], metrics["confusion"]["fp"],
            metrics["confusion"]["fn"], metrics["confusion"]["tp"],
        )
    )
    for kind, row in metrics["by_kind"].items():
        lines.append(f"  {kind:<18} recall {row['recall']}  ({row['samples']} rows)")
    latency = report["latency"]
    lines.extend([
        "",
        (
            f"check latency  p50 {latency['p50_ms']} ms | p95 {latency['p95_ms']} ms | "
            f"p99 {latency['p99_ms']} ms | mean {latency['mean_ms']} ms"
        ),
        (
            f"throughput     {latency['checks_per_second']} checks/s "
            f"({latency['samples']} samples, decisions {latency['decisions']})"
        ),
        "",
        "top features by importance",
    ])
    for row in report["top_features"]:
        lines.append(f"  {row['feature']:<20} {row['importance']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=6000)
    parser.add_argument("--latency-samples", type=int, default=300)
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)
    if args.rows < 200 or args.latency_samples < 1:
        parser.error("--rows must be >= 200 and --latency-samples >= 1")
    report = run(args.rows, args.latency_samples)
    print(json.dumps(report, indent=2) if args.json else render(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
