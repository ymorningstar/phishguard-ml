"""Gradient-boosted URL classifier with an honest evaluation report."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from phishguard.data import Sample, generate
from phishguard.features import FEATURES, analyze


@dataclass
class Bundle:
    model: GradientBoostingClassifier
    metrics: dict = field(default_factory=dict)
    feature_means: dict = field(default_factory=dict)
    feature_stds: dict = field(default_factory=dict)
    importances: dict = field(default_factory=dict)
    trained_rows: int = 0
    train_seconds: float = 0.0
    sklearn_version: str = ""

    def predict_proba(self, vector: list[float]) -> float:
        matrix = np.asarray([vector], dtype=float)
        return float(self.model.predict_proba(matrix)[0, 1])


def featurize(samples: list[Sample]) -> tuple[np.ndarray, np.ndarray]:
    rows, labels = [], []
    for sample in samples:
        rows.append(analyze(sample.url).feature_vector())
        labels.append(sample.label)
    return np.asarray(rows, dtype=float), np.asarray(labels, dtype=int)


def _report(y_true, y_pred, probabilities, kinds: list[str]) -> dict:
    matrix = confusion_matrix(y_true, y_pred, labels=[0, 1])
    per_family: dict[str, dict] = {}
    for kind in sorted(set(kinds)):
        mask = np.asarray([k == kind for k in kinds])
        if mask.sum() == 0:
            continue
        family_true = y_true[mask]
        family_pred = y_pred[mask]
        per_family[kind] = {
            "samples": int(mask.sum()),
            "recall": round(float(np.mean(family_pred == family_true)), 4),
        }
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred)), 4),
        "recall": round(float(recall_score(y_true, y_pred)), 4),
        "f1": round(float(f1_score(y_true, y_pred)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, probabilities)), 4),
        "confusion": {"tn": int(matrix[0][0]), "fp": int(matrix[0][1]), "fn": int(matrix[1][0]), "tp": int(matrix[1][1])},
        "by_kind": per_family,
    }


def train(samples: list[Sample] | None = None, *, rows: int = 4000, seed: int = 42, test_fraction: float = 0.25) -> Bundle:
    if samples is None:
        samples = generate(rows=rows, seed=seed)
    if not (0.1 <= test_fraction <= 0.5):
        raise ValueError("test_fraction must be between 0.1 and 0.5")
    if len({sample.label for sample in samples}) < 2:
        raise ValueError("training data must contain both classes")

    matrix, labels = featurize(samples)
    kinds = [sample.kind for sample in samples]
    indices = np.arange(len(samples))
    train_idx, test_idx = train_test_split(
        indices, test_size=test_fraction, random_state=seed, stratify=labels
    )

    start = time.perf_counter()
    classifier = GradientBoostingClassifier(
        n_estimators=250,
        learning_rate=0.08,
        max_depth=3,
        subsample=0.9,
        min_samples_leaf=8,
        random_state=seed,
    )
    classifier.fit(matrix[train_idx], labels[train_idx])
    train_seconds = time.perf_counter() - start

    probabilities = classifier.predict_proba(matrix[test_idx])[:, 1]
    predictions = (probabilities >= 0.5).astype(int)
    test_kinds = [kinds[i] for i in test_idx]
    metrics = _report(labels[test_idx], predictions, probabilities, test_kinds)
    metrics["train_rows"] = int(len(train_idx))
    metrics["test_rows"] = int(len(test_idx))
    metrics["train_seconds"] = round(train_seconds, 2)

    import sklearn

    importances = {
        name: round(float(value), 5)
        for name, value in zip(FEATURES, classifier.feature_importances_, strict=True)
    }
    return Bundle(
        model=classifier,
        metrics=metrics,
        feature_means={name: round(float(value), 4) for name, value in zip(FEATURES, matrix.mean(axis=0), strict=True)},
        feature_stds={name: round(float(value), 4) for name, value in zip(FEATURES, matrix.std(axis=0), strict=True)},
        importances=importances,
        trained_rows=int(len(train_idx)),
        train_seconds=round(train_seconds, 2),
        sklearn_version=sklearn.__version__,
    )


def save(bundle: Bundle, path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "model": bundle.model,
        "metrics": bundle.metrics,
        "feature_means": bundle.feature_means,
        "feature_stds": bundle.feature_stds,
        "importances": bundle.importances,
        "trained_rows": bundle.trained_rows,
        "train_seconds": bundle.train_seconds,
        "sklearn_version": bundle.sklearn_version,
        "features": FEATURES,
    }
    joblib.dump(payload, target)
    return target


def load(path: str | Path) -> Bundle:
    payload = joblib.load(Path(path))
    if payload.get("features") != FEATURES:
        raise ValueError("model was trained with a different feature set")
    return Bundle(
        model=payload["model"],
        metrics=payload.get("metrics", {}),
        feature_means=payload.get("feature_means", {}),
        feature_stds=payload.get("feature_stds", {}),
        importances=payload.get("importances", {}),
        trained_rows=payload.get("trained_rows", 0),
        train_seconds=payload.get("train_seconds", 0.0),
        sklearn_version=payload.get("sklearn_version", ""),
    )


def metrics_json(bundle: Bundle) -> str:
    return json.dumps(bundle.metrics, indent=2, sort_keys=True)
