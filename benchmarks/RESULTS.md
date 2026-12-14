# Measured results

Run with `python scripts/benchmark.py` (defaults: 6,000 synthetic URLs, 300 latency
samples). Everything below was produced by executing that script on the machine
described; no numbers are estimated.

**Environment:** Python 3.14.10 · scikit-learn 1.10.0 · numpy 2.5.5 ·
Windows 11 (10.0.26300) · no GPU · single process.

## Pipeline cost

| Stage | Measurement |
|---|---|
| Corpus generation | 6,000 URLs in 0.023 s, 7 phishing families |
| Feature extraction | 30 features × 6,000 URLs in 0.931 s → **6,442 URLs/s** |
| Peak feature memory | 5.84 MB (traced; second pass, allocation only) |
| Training | 1.03 s on 4,500 rows (GradientBoosting, 250 trees, depth 3) |
| Model size | 506.9 KB (`joblib`) |
| Model load | 13.9 ms |
| Single check, p50 | **0.398 ms** |
| Single check, p95 | 0.772 ms |
| Single check, p99 | 0.999 ms |
| Single check, mean | 0.449 ms |
| End-to-end throughput | 2,229 checks/s on held-out rows |

`check` includes parsing, all 30 features, the Unicode rules, model inference, and
the top-feature attribution — no network call. The URL never leaves the process.

## Held-out accuracy (1,500 rows never seen in training)

| Metric | Value |
|---|---|
| Accuracy | 0.9927 |
| Precision | 0.9946 |
| Recall | 0.9907 |
| F1 | 0.9927 |
| ROC-AUC | 0.9999 |
| Confusion | tn 746 · fp 4 · fn 7 · tp 743 |

Per-family recall:

| Family | Recall | Held-out rows |
|---|---|---|
| homograph | 1.0000 | 91 |
| typosquat | 1.0000 | 112 |
| brand_subdomain | 1.0000 | 99 |
| ip_lure | 1.0000 | 115 |
| at_trick | 1.0000 | 114 |
| lure_host | 1.0000 | 109 |
| bare_lure (no brand) | 0.9364 | 110 |
| benign (specificity) | 0.9947 | 750 |

The six brand-based families are caught by the exact Unicode rules as well as the
model, so perfect recall there is expected. `bare_lure` has no brand, no punycode,
and no typosquat — the model must classify it from host/path structure, which is
also where the seven false negatives concentrate. That is the honest ceiling of
this feature set, not an implementation gap disguised as data.

## Feature importance (impurity-based, model-level)

| Feature | Importance |
|---|---|
| brand_in_host | 0.39942 |
| host_digits | 0.30362 |
| has_at_in_authority | 0.22758 |
| keyword_hits | 0.02988 |
| path_entropy | 0.01084 |
| query_len | 0.01060 |
| host_len | 0.00426 |
| url_len | 0.00310 |

Importances describe which columns the boosted trees split on; they are not causal
explanations of any single verdict. Per-verdict attribution in the CLI/API is a
separate importance × standardized-deviation heuristic and is labeled as such.

## What this benchmark does not prove

- **Synthetic corpus.** The generator is deterministic and documented; metrics
  describe how well the pipeline learns that generator, not live phishing feeds.
- **Rule detectors are exact.** Homograph, Punycode, typosquat, and brand-mismatch
  algorithms behave the same on real input — but they only know the 15 bundled
  brands and the scripts in the confusable table.
- **No page content.** A visually identical login form on a clean-looking domain
  is out of scope by design.
- **Single OS run.** Latency on Linux/macOS or on older CPUs will differ; reruns on
  the same machine vary by a few hundredths of a millisecond.
