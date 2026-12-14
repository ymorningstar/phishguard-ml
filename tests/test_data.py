from phishguard.data import PHISH_FAMILIES, generate, to_rows


def test_generator_is_deterministic():
    first = generate(rows=400, seed=5)
    second = generate(rows=400, seed=5)
    assert [(s.url, s.label, s.kind) for s in first] == [(s.url, s.label, s.kind) for s in second]
    assert generate(rows=400, seed=6) != first


def test_corpus_is_balanced_and_covers_all_families():
    samples = generate(rows=1400, seed=3)
    assert len(samples) == 1400
    positives = [s for s in samples if s.label == 1]
    negatives = [s for s in samples if s.label == 0]
    assert len(positives) == len(negatives) == 700
    assert {s.kind for s in positives} == set(PHISH_FAMILIES)


def test_hard_negatives_exist():
    urls = {s.url for s in generate(rows=1400, seed=3) if s.label == 0}
    assert any("support." in url or "accounts." in url for url in urls)
    assert any("/login" in url for url in urls)
    assert any("münchen.de" in url for url in urls)


def test_homograph_samples_use_non_ascii_or_punycode():
    homographs = [s for s in generate(rows=1400, seed=3) if s.kind == "homograph"]
    assert homographs
    assert any(
        any(ord(ch) > 127 for ch in s.url) or "xn--" in s.url for s in homographs
    )


def test_rows_shape():
    rows = to_rows(generate(rows=50, seed=1))
    assert len(rows) == 50
    assert set(rows[0]) == {"url", "label", "kind"}
