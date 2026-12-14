import pytest

from phishguard.engine import check


class WeakModel:
    """Stub that always says benign — rules must still force a block."""

    def __init__(self) -> None:
        self.feature_means: dict = {}
        self.feature_stds: dict = {}
        self.importances: dict = {}

    def predict_proba(self, vector):
        return 0.01


def test_homograph_blocks_even_with_weak_model():
    verdict = check("https://аpple.com/verify", WeakModel())
    assert verdict.decision == "block"
    assert verdict.forced_by_rules is True
    assert verdict.rule_risk == 0.97
    assert any("apple" in reason for reason in verdict.as_dict()["reasons"])


def test_trained_model_blocks_typosquat(bundle):
    verdict = check("https://paypa1.com/login", bundle)
    assert verdict.decision == "block"
    assert verdict.score > 0.9


def test_benign_pages_are_allowed(bundle):
    for url in (
        "https://support.apple.com/account/security",
        "https://northwind-tools.io/login",
        "https://github.com/ymorningstar/phishguard-ml",
    ):
        assert check(url, bundle).decision == "allow", url


def test_verdict_payload_shape(bundle):
    payload = check("https://аpple.com/verify", bundle).as_dict()
    assert set(payload) == {
        "url", "decision", "score", "model_probability", "rule_risk",
        "forced_by_rules", "reasons", "flags", "top_features", "suggested_domain",
    }
    assert 0.0 <= payload["score"] <= 1.0
    assert payload["flags"][0]["id"] == "homograph_brand"
    assert payload["suggested_domain"] == "apple.com"


def test_spoofed_urls_suggest_the_canonical_domain(bundle):
    assert check("https://paypa1.com/login", bundle).suggested_domain == "paypal.com"
    assert check("https://apple.secure-portal.top/session", bundle).suggested_domain == "apple.com"
    assert check("https://support.apple.com/account/security", bundle).suggested_domain is None


def test_invalid_inputs(bundle):
    with pytest.raises(ValueError):
        check("   ", bundle)
    with pytest.raises(ValueError):
        check("javascript:alert(document.cookie)", bundle)
    with pytest.raises(ValueError):
        check("mailto:security@example.com", bundle)
    with pytest.raises(ValueError):
        check("https://example.com/" + "a" * 9000, bundle)
    with pytest.raises(ValueError):
        check("https://example.com", bundle, block_threshold=0.4, review_threshold=0.6)
    with pytest.raises(ValueError):
        check("https://example.com", bundle, block_threshold=1.5)


def test_custom_thresholds_flip_decision(bundle):
    url = "https://orbit-lumen-verify441.xyz/login/verify"
    normal = check(url, bundle)
    strict = check(url, bundle, block_threshold=0.2, review_threshold=0.1)
    assert normal.decision in {"allow", "review"}
    assert strict.decision == "block"
    assert strict.score >= normal.score
