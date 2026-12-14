import joblib
import pytest

from phishguard.features import FEATURES, analyze
from phishguard.model import load, save, train


def test_held_out_metrics_are_strong(bundle):
    metrics = bundle.metrics
    assert metrics["accuracy"] >= 0.97
    assert metrics["f1"] >= 0.96
    assert metrics["roc_auc"] >= 0.99
    # Brand-spoofing families are structurally exact, so they must be caught.
    for kind in ("homograph", "typosquat", "brand_subdomain", "ip_lure", "at_trick", "lure_host"):
        assert metrics["by_kind"][kind]["recall"] >= 0.98, kind


def test_metrics_report_confusion_and_families(bundle):
    confusion = bundle.metrics["confusion"]
    assert confusion["tp"] > 0 and confusion["tn"] > 0
    assert set(bundle.metrics["by_kind"]) == {
        "benign", "homograph", "typosquat", "brand_subdomain",
        "ip_lure", "at_trick", "lure_host", "bare_lure",
    }


def test_save_and_load_roundtrip(bundle, tmp_path):
    path = save(bundle, tmp_path / "model.joblib")
    restored = load(path)
    url = "https://orbit-lumen-verify441.xyz/login/verify"
    vector = analyze(url).feature_vector()
    assert restored.predict_proba(vector) == pytest.approx(bundle.predict_proba(vector))
    assert restored.sklearn_version == bundle.sklearn_version
    assert restored.trained_rows == bundle.trained_rows


def test_load_rejects_mismatched_feature_set(tmp_path, bundle):
    path = save(bundle, tmp_path / "model.joblib")
    payload = joblib.load(path)
    payload["features"] = FEATURES[:-1]
    joblib.dump(payload, path)
    with pytest.raises(ValueError, match="different feature set"):
        load(path)


def test_training_requires_both_classes():
    from phishguard.data import Sample

    with pytest.raises(ValueError):
        train(samples=[Sample("https://a.com", 0, "benign")] * 20)


def test_invalid_test_fraction():
    with pytest.raises(ValueError):
        train(rows=200, test_fraction=0.9)
