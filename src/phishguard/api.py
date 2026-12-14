"""FastAPI service used by the browser extension (and anything else local)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, model_validator

from phishguard import __version__
from phishguard.engine import DEFAULT_BLOCK, DEFAULT_REVIEW, check
from phishguard.model import Bundle, load, save, train

MAX_URLS = 100


class CheckRequest(BaseModel):
    url: str | None = Field(default=None, max_length=4096)
    urls: list[str] | None = Field(default=None, min_length=1, max_length=MAX_URLS)

    @model_validator(mode="after")
    def _exactly_one(self) -> CheckRequest:
        if (self.url is None) == (self.urls is None):
            raise ValueError("provide exactly one of 'url' or 'urls'")
        if self.urls is not None and any(not isinstance(u, str) for u in self.urls):
            raise ValueError("'urls' must contain only strings")
        return self


def _resolve_bundle(model_path: Path) -> Bundle:
    if model_path.exists():
        return load(model_path)
    bundle = train(rows=6000, seed=42)
    save(bundle, model_path)
    return bundle


def create_app(
    *,
    model_path: Path | None = None,
    bundle: Bundle | None = None,
    block_threshold: float = DEFAULT_BLOCK,
    review_threshold: float = DEFAULT_REVIEW,
) -> FastAPI:
    if not (0.0 < review_threshold < block_threshold <= 1.0):
        raise ValueError("thresholds must satisfy 0 < review < block <= 1")
    path = Path(model_path or "models/phishguard.joblib")
    resolved = bundle or _resolve_bundle(path)

    app = FastAPI(
        title="phishguard",
        version=__version__,
        description="Offline phishing-URL classifier. No URL leaves this machine.",
    )
    app.state.bundle = resolved
    app.state.block_threshold = block_threshold
    app.state.review_threshold = review_threshold

    @app.get("/healthz")
    def healthz() -> dict:
        metrics = resolved.metrics
        return {
            "status": "ok",
            "version": __version__,
            "trained_rows": resolved.trained_rows,
            "sklearn_version": resolved.sklearn_version,
            "metrics": {
                key: metrics.get(key)
                for key in ("accuracy", "precision", "recall", "f1", "roc_auc")
            },
        }

    @app.post("/v1/check")
    def check_urls(request: CheckRequest) -> dict:
        urls = [request.url] if request.url is not None else list(request.urls or [])
        results = []
        for url in urls:
            try:
                verdict = check(
                    url,
                    app.state.bundle,
                    block_threshold=app.state.block_threshold,
                    review_threshold=app.state.review_threshold,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            results.append(verdict.as_dict())
        return {"results": results}

    return app
