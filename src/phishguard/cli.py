"""Command-line interface: train, check, serve."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from phishguard import __version__
from phishguard.engine import DEFAULT_BLOCK, DEFAULT_REVIEW, check
from phishguard.model import load, save, train
from phishguard.sarif import build as build_sarif

DEFAULT_MODEL = Path(os.environ.get("PHISHGUARD_MODEL", "models/phishguard.joblib"))
EXIT_ALLOW, EXIT_REVIEW, EXIT_BLOCK = 0, 1, 2


def _thresholds(block: float, review: float) -> tuple[float, float]:
    if not (0.0 < review < block <= 1.0):
        raise SystemExit("error: thresholds must satisfy 0 < review < block <= 1")
    return block, review


def _cmd_train(args: argparse.Namespace) -> int:
    print(f"training on {args.rows} synthetic URLs (seed={args.seed}) ...", file=sys.stderr)
    bundle = train(rows=args.rows, seed=args.seed)
    path = save(bundle, Path(args.model))
    if args.json:
        payload = {
            "model": str(path),
            "trained_rows": bundle.trained_rows,
            "train_seconds": bundle.train_seconds,
            "sklearn_version": bundle.sklearn_version,
            "metrics": bundle.metrics,
        }
        print(json.dumps(payload, indent=2))
    else:
        metrics = bundle.metrics
        print(f"model written to {path}")
        print(
            f"accuracy {metrics['accuracy']:.4f}  precision {metrics['precision']:.4f}  "
            f"recall {metrics['recall']:.4f}  f1 {metrics['f1']:.4f}  auc {metrics['roc_auc']:.4f}"
        )
        for kind, row in metrics["by_kind"].items():
            print(f"  {kind:<18} recall {row['recall']:.4f}  ({row['samples']} held-out)")
    return 0


def _render_human(verdict) -> str:
    label = verdict.decision.upper()
    origin = "forced by rules" if verdict.forced_by_rules else f"model {verdict.model_probability:.2f}"
    lines = [f"{label:<6} score {verdict.score:.3f}  ({origin}, rule risk {verdict.rule_risk:.2f})  {verdict.url}"]
    for flag in verdict.flags:
        lines.append(f"  - {flag.description}")
    if verdict.decision != "allow" and not verdict.flags:
        top = verdict.top_features[:3]
        detail = ", ".join(f"{row['feature']}={row['value']}" for row in top)
        lines.append(f"  - model-only detection; strongest deviations: {detail}")
    if verdict.suggested_domain:
        lines.append(f"  ! legitimate domain: {verdict.suggested_domain}")
    return "\n".join(lines)


def _cmd_check(args: argparse.Namespace) -> int:
    block, review = _thresholds(args.block_threshold, args.review_threshold)
    path = Path(args.model)
    if not path.exists():
        raise SystemExit(f"error: model not found at {path}. Run: phishguard train")
    bundle = load(path)
    verdicts = []
    for url in args.urls:
        try:
            verdicts.append(check(url, bundle, block_threshold=block, review_threshold=review))
        except ValueError as exc:
            raise SystemExit(f"error: {exc}") from exc
    if args.json:
        payload = {"model": str(path), "results": [verdict.as_dict() for verdict in verdicts]}
        print(json.dumps(payload, indent=2))
    else:
        print("\n".join(_render_human(verdict) for verdict in verdicts))
    if any(verdict.decision == "block" for verdict in verdicts):
        return EXIT_BLOCK
    if any(verdict.decision == "review" for verdict in verdicts):
        return EXIT_REVIEW
    return EXIT_ALLOW


def _filtered(stream, limit: int):
    seen = 0
    for line in stream:
        candidate = line.strip()
        if not candidate or candidate.startswith("#"):
            continue
        yield candidate
        seen += 1
        if seen >= limit:
            return


def _iter_urls(source: str, limit: int):
    if source == "-":
        yield from _filtered(sys.stdin, limit)
        return
    with open(source, "r", encoding="utf-8", errors="replace") as stream:
        yield from _filtered(stream, limit)


def _batch_exit(verdicts) -> int:
    if any(verdict.decision == "block" for verdict in verdicts):
        return EXIT_BLOCK
    if any(verdict.decision == "review" for verdict in verdicts):
        return EXIT_REVIEW
    return EXIT_ALLOW


def _cmd_batch(args: argparse.Namespace) -> int:
    block, review = _thresholds(args.block_threshold, args.review_threshold)
    if args.limit < 1:
        raise SystemExit("error: --limit must be at least 1")
    path = Path(args.model)
    if not path.exists():
        raise SystemExit(f"error: model not found at {path}. Run: phishguard train")
    bundle = load(path)
    urls = list(_iter_urls(args.input, args.limit))
    if not urls:
        raise SystemExit("error: no URLs found in input")

    verdicts, skipped = [], 0
    for url in urls:
        try:
            verdicts.append(check(url, bundle, block_threshold=block, review_threshold=review))
        except ValueError:
            skipped += 1
            print(f"skipped invalid URL: {url[:120]}", file=sys.stderr)

    if args.format == "sarif":
        print(json.dumps(build_sarif(verdicts, tool_version=__version__), indent=2))
    elif args.format == "ndjson":
        for verdict in verdicts:
            print(json.dumps(verdict.as_dict(), separators=(",", ":")))
    else:
        print("\n".join(_render_human(verdict) for verdict in verdicts))
        blocked = sum(1 for v in verdicts if v.decision == "block")
        reviewed = sum(1 for v in verdicts if v.decision == "review")
        allowed = len(verdicts) - blocked - reviewed
        print(
            f"\n{len(verdicts)} checked · {blocked} blocked · {reviewed} review · "
            f"{allowed} allowed · {skipped} skipped"
        )
    return _batch_exit(verdicts)


def _cmd_serve(args: argparse.Namespace) -> int:
    block, review = _thresholds(args.block_threshold, args.review_threshold)
    from phishguard.api import create_app

    app = create_app(model_path=Path(args.model), block_threshold=block, review_threshold=review)
    try:
        import uvicorn
    except ImportError:
        raise SystemExit("error: serving needs the 'server' extra: pip install 'phishguard-ml[server]'")
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishguard",
        description="Offline phishing-URL classifier with Unicode spoofing detection.",
    )
    parser.add_argument("--version", action="version", version=f"phishguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    train_parser = sub.add_parser("train", help="train the model on the synthetic corpus")
    train_parser.add_argument("--rows", type=int, default=6000, help="corpus size (default: 6000)")
    train_parser.add_argument("--seed", type=int, default=42, help="generator seed (default: 42)")
    train_parser.add_argument("--model", default=str(DEFAULT_MODEL), help="output model path")
    train_parser.add_argument("--json", action="store_true", help="machine-readable output")
    train_parser.set_defaults(func=_cmd_train)

    check_parser = sub.add_parser("check", help="classify one or more URLs")
    check_parser.add_argument("urls", nargs="+", metavar="URL")
    check_parser.add_argument("--model", default=str(DEFAULT_MODEL), help="model path")
    check_parser.add_argument("--json", action="store_true", help="machine-readable output")
    check_parser.add_argument("--block-threshold", type=float, default=DEFAULT_BLOCK)
    check_parser.add_argument("--review-threshold", type=float, default=DEFAULT_REVIEW)
    check_parser.set_defaults(func=_cmd_check)

    batch_parser = sub.add_parser("batch", help="classify a URL list (file or stdin)")
    batch_parser.add_argument("--input", default="-", help="path to the list, or - for stdin")
    batch_parser.add_argument("--format", choices=("text", "ndjson", "sarif"), default="text")
    batch_parser.add_argument("--limit", type=int, default=10000, help="maximum URLs to read")
    batch_parser.add_argument("--model", default=str(DEFAULT_MODEL), help="model path")
    batch_parser.add_argument("--block-threshold", type=float, default=DEFAULT_BLOCK)
    batch_parser.add_argument("--review-threshold", type=float, default=DEFAULT_REVIEW)
    batch_parser.set_defaults(func=_cmd_batch)

    serve_parser = sub.add_parser("serve", help="run the local HTTP service")
    serve_parser.add_argument("--host", default="127.0.0.1")
    serve_parser.add_argument("--port", type=int, default=8090)
    serve_parser.add_argument("--model", default=str(DEFAULT_MODEL))
    serve_parser.add_argument("--block-threshold", type=float, default=DEFAULT_BLOCK)
    serve_parser.add_argument("--review-threshold", type=float, default=DEFAULT_REVIEW)
    serve_parser.set_defaults(func=_cmd_serve)
    return parser


def entrypoint(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


def main() -> None:  # console entry
    raise SystemExit(entrypoint())


if __name__ == "__main__":
    main()
