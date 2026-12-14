"""Verdict engine: model probability fused with exact Unicode rule evidence."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from phishguard.features import BRAND_DOMAINS, FEATURES, Flag, analyze
from phishguard.model import Bundle, load

DEFAULT_BLOCK = 0.75
DEFAULT_REVIEW = 0.50
# Exact spoofing rules strong enough to force a block regardless of the model.
FORCING_RULE_RISK = 0.90
MODEL_WEIGHT = 0.70
RULE_WEIGHT = 0.30
MAX_URL_LENGTH = 8192
_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")


@dataclass
class Verdict:
    url: str
    decision: str
    score: float
    model_probability: float
    rule_risk: float
    forced_by_rules: bool
    flags: list[Flag] = field(default_factory=list)
    top_features: list[dict] = field(default_factory=list)
    suggested_domain: str | None = None

    def as_dict(self) -> dict:
        return {
            "url": self.url,
            "decision": self.decision,
            "score": round(self.score, 4),
            "model_probability": round(self.model_probability, 4),
            "rule_risk": round(self.rule_risk, 4),
            "forced_by_rules": self.forced_by_rules,
            "reasons": [flag.description for flag in self.flags],
            "flags": [flag.as_dict() for flag in self.flags],
            "top_features": self.top_features,
            "suggested_domain": self.suggested_domain,
        }


def _top_features(bundle: Bundle, vector: list[float], limit: int = 5) -> list[dict]:
    """Heuristic influence: global importance x standardized deviation.

    This is intentionally not claimed to be SHAP; it is a cheap, monotone
    ranking of which features sit farthest from the corpus mean among the ones
    the forest leans on most.
    """
    scored = []
    for name, value in zip(FEATURES, vector, strict=True):
        std = bundle.feature_stds.get(name) or 1.0
        mean = bundle.feature_means.get(name, 0.0)
        importance = bundle.importances.get(name, 0.0)
        deviation = abs(value - mean) / (std if std > 1e-9 else 1.0)
        scored.append({
            "feature": name,
            "value": round(value, 4),
            "importance": round(importance, 5),
            "influence": round(importance * deviation, 5),
        })
    scored.sort(key=lambda row: row["influence"], reverse=True)
    return scored[:limit]


def check(
    url: str,
    bundle: Bundle,
    *,
    block_threshold: float = DEFAULT_BLOCK,
    review_threshold: float = DEFAULT_REVIEW,
) -> Verdict:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("url must be a non-empty string")
    if len(url) > MAX_URL_LENGTH:
        raise ValueError(f"url exceeds the {MAX_URL_LENGTH}-character limit")
    scheme = _SCHEME.match(url.strip())
    if scheme and scheme.group(1).lower() not in ("http", "https"):
        raise ValueError("only http(s) URLs can be checked")
    if not (0.0 < review_threshold < block_threshold <= 1.0):
        raise ValueError("thresholds must satisfy 0 < review < block <= 1")

    analysis = analyze(url)
    probability = bundle.predict_proba(analysis.feature_vector())
    rule_risk = analysis.rule_risk
    forced = rule_risk >= FORCING_RULE_RISK
    score = MODEL_WEIGHT * probability + RULE_WEIGHT * rule_risk
    if forced:
        score = max(score, block_threshold)

    # The blend alone cannot block a model-only detection (0.7 * 1.0 < 0.75),
    # so a very confident model blocks independently of rule evidence.
    if forced or probability >= 0.90 or score >= block_threshold:
        decision = "block"
    elif probability >= review_threshold or score >= review_threshold:
        decision = "review"
    else:
        decision = "allow"

    suggested = next(
        (BRAND_DOMAINS[flag.brand] for flag in analysis.flags if flag.brand in BRAND_DOMAINS),
        None,
    )
    return Verdict(
        url=url,
        decision=decision,
        score=min(score, 1.0),
        model_probability=probability,
        rule_risk=rule_risk,
        forced_by_rules=forced,
        flags=analysis.flags,
        top_features=_top_features(bundle, analysis.feature_vector()),
        suggested_domain=suggested,
    )


class Engine:
    """Loads a bundle once and answers repeated checks."""

    def __init__(self, bundle: Bundle):
        self.bundle = bundle

    @classmethod
    def from_file(cls, path: str | Path) -> Engine:
        return cls(load(path))

    def check(self, url: str, **kwargs) -> Verdict:
        return check(url, self.bundle, **kwargs)
