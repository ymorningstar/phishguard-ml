from phishguard.features import (
    FEATURES,
    analyze,
    decode_label,
    edit_distance,
    fold_confusables,
    registrable_parts,
    shannon,
)


def flag_ids(url: str) -> set[str]:
    return {flag.id for flag in analyze(url).flags}


def test_feature_vector_matches_declared_order():
    analysis = analyze("https://www.amazon.com/dp/B08N5WRWNW")
    vector = analysis.feature_vector()
    assert len(vector) == len(FEATURES)
    assert vector[FEATURES.index("uses_https")] == 1.0
    assert analysis.host == "www.amazon.com"


def test_legit_brand_subdomains_are_clean():
    for url in (
        "https://support.apple.com/account/security",
        "https://accounts.google.com/signin",
        "https://www.amazon.com/orders/8841",
    ):
        assert flag_ids(url) == set(), url


def test_unicode_homograph_is_detected_and_folded():
    url = "https://аpple.com/verify"
    analysis = analyze(url)
    ids = {flag.id for flag in analysis.flags}
    assert "homograph_brand" in ids
    assert "mixed_scripts" in ids
    assert analysis.features["homoglyph_host"] == 1.0
    assert analysis.features["mixed_scripts"] == 1.0
    assert analysis.rule_risk == 0.97


def test_punycode_label_decodes_to_unicode_brand():
    encoded = "аpple".encode("idna").decode("ascii")
    assert encoded.startswith("xn--")
    assert decode_label(encoded) == "аpple"
    analysis = analyze(f"https://{encoded}.com/login")
    assert "homograph_brand" in {flag.id for flag in analysis.flags}
    assert "punycode_impersonation" in {flag.id for flag in analysis.flags}
    assert analysis.features["punycode_label"] == 1.0


def test_typosquat_distance_one():
    assert "typosquat_brand" in flag_ids("https://paypa1.com/login")
    assert "typosquat_brand" in flag_ids("https://amaz0n.com/orders")


def test_visual_typo_rn_pretending_to_be_m():
    assert "typosquat_brand" in flag_ids("https://rnicrosoft.com/login")


def test_brand_in_unrelated_subdomain():
    analysis = analyze("https://apple.secure-portal.top/session")
    ids = {flag.id for flag in analysis.flags}
    assert "brand_in_subdomain" in ids
    assert "brand_on_risky_tld" in ids
    assert analysis.rule_risk == 0.86


def test_at_credential_trick():
    analysis = analyze("http://apple.com@secure-portal.xyz/login")
    assert analysis.host == "secure-portal.xyz"
    assert "at_in_authority" in {flag.id for flag in analysis.flags}
    assert analysis.features["has_at_in_authority"] == 1.0


def test_ip_host_with_lure_words():
    ids = flag_ids("http://203.0.113.44/login?account=verify")
    assert "ip_host_with_lure" in ids


def test_brand_lure_host():
    ids = flag_ids("https://paypal-secure-login441.xyz/verify")
    assert "brand_lure_host" in ids


def test_registrable_parts_handles_two_label_suffixes():
    assert registrable_parts(["www", "example", "co", "uk"]) == ("example", "co.uk")
    assert registrable_parts(["news", "ahram", "org", "eg"]) == ("ahram", "org.eg")
    assert registrable_parts(["example", "com"]) == ("example", "com")
    assert registrable_parts([]) == ("", "")


def test_malformed_inputs_do_not_crash():
    for url in ("", "http://", "http://example.com:99999/", "https://[::1]/login"):
        analysis = analyze(url)
        assert len(analysis.feature_vector()) == len(FEATURES)


def test_scheme_less_url_gets_http_prefixed():
    analysis = analyze("paypal.com/login")
    assert analysis.features["uses_https"] == 0.0
    assert analysis.host == "paypal.com"


def test_percent_encoding_flag():
    ids = flag_ids("https://example.com/%70%61%79%70%61%6c")
    assert "encoded_payload" in ids


def test_edit_distance_with_transposition():
    assert edit_distance("paypal", "payapl") == 1
    assert edit_distance("paypal", "paypa1") == 1
    assert edit_distance("apple", "applesauce") == 3  # capped fast path


def test_fold_confusables_counts_lookalikes():
    folded, count, mixed = fold_confusables("аррle")
    assert folded == "apple"
    assert count == 3
    assert mixed is True
    assert fold_confusables("apple") == ("apple", 0, False)


def test_shannon_entropy_edge_cases():
    assert shannon("") == 0.0
    assert shannon("aaaa") == 0.0
    assert shannon("ab") == 1.0
