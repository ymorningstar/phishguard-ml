# phishguard-ml

**A phishing-URL classifier that runs on your machine, in under a millisecond, without telling anyone which links you click.**

[![CI](https://github.com/ymorningstar/phishguard-ml/actions/workflows/ci.yml/badge.svg)](https://github.com/ymorningstar/phishguard-ml/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)
![Offline / local-first](https://img.shields.io/badge/offline-local--first-brightgreen.svg)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.5%2B-F7931E.svg)

![Live Demo](docs/demo.gif)

*Recorded from a real run: Six real URLs scored offline with homoglyph and reason evidence.*

**Windows download:** the one-file `phishguard.exe` on [Releases](https://github.com/ymorningstar/phishguard-ml/releases/latest) bundles scikit-learn, so `train`, `check`, `batch`, and `serve` run without a Python install.

URL reputation APIs insert 100–800 ms between a click and the page, and they learn
every URL you visit. This project takes the opposite approach: a gradient-boosted
classifier over 30 lexical features, fused with **exact Unicode spoofing rules** —
IDN homoglyph folding, Punycode decoding, optimal-string-alignment typosquat
distance, brand-in-subdomain detection, and `@`-authority tricks. No DNS lookup,
no page fetch, no telemetry. A CLI, a local HTTP service, a batch mode with SARIF
2.1.0 output, and a Manifest V3 browser extension are included.

## Watch it decide

```text
$ phishguard check "https://аpple.com/account/verify" \
                   "https://paypal-secure-login441.xyz/verify" \
                   "https://apple.com@secure-portal.example.net/login" \
                   "https://support.apple.com/account/security"

BLOCK  score 0.987  (forced by rules, rule risk 0.97)  https://аpple.com/account/verify
  - host label 'аpple' renders as 'apple' but is not the real domain
  - host label 'аpple' mixes Latin with look-alike scripts
  ! legitimate domain: apple.com
BLOCK  score 0.955  (model 1.00, rule risk 0.85)  https://paypal-secure-login441.xyz/verify
  - host label 'paypal-secure-login441' combines brand 'paypal' with lure words
  - brand uses risky top-level domain '.xyz'
  ! legitimate domain: paypal.com
BLOCK  score 0.929  (forced by rules, rule risk 0.90)  https://apple.com@secure-portal.example.net/login
  - the URL carries an '@' credential trick in the authority
ALLOW  score 0.000  (model 0.00, rule risk 0.00)  https://support.apple.com/account/security
```

Exit code `2` when anything is blocked, `1` for review, `0` otherwise — so a CI
step can gate on it directly.

## What is inside

- **30 deterministic features** — lengths, dot/hyphen/digit counts, subdomain
  depth, path depth, Shannon entropy of host/path/query, percent/hex escapes,
  IP-literal hosts, explicit ports, `@` in authority, HTTPS, suspicious TLDs,
  URL-wide and host-scoped lure words, host digit counts.
- **Unicode analysis that a text regex cannot do** — Cyrillic/Greek confusables
  folded to Latin, `xn--` labels decoded, mixed-script detection, OSA distance to
  15 bundled brands (including the `rn`→`m` and `vv`→`w` visual substitutions),
  brand-in-unrelated-subdomain detection.
- **A real trained model** — `GradientBoostingClassifier` (250 trees, depth 3) on
  a deterministic synthetic corpus with seven phishing families and deliberately
  overlapping benign traffic. Held-out metrics are computed on every training run
  and stored in the bundle.
- **Rule forcing** — a homograph, typosquat, `@`-trick, or brand-in-subdomain flag
  at risk ≥ 0.9 blocks *regardless of the model*, so a confidently-wrong
  classifier cannot wave a known spoof through.
- **Four surfaces** — CLI (`train`/`check`/`batch`/`serve`), FastAPI on
  `127.0.0.1:8090`, SARIF export, and a Chrome/Edge extension that badges the
  active tab.

## How a verdict is produced

```mermaid
flowchart LR
    A["URL string"] --> B["urlsplit + UTF-8 labels<br/>no DNS · no fetch"]
    B --> C["30 lexical features"]
    B --> D["Unicode rules<br/>confusables · punycode · OSA · brand graph"]
    C --> E["GradientBoosting<br/>p(phishing)"]
    D --> F["rule risk = max flag weight"]
    E --> G["score = 0.7·p + 0.3·rule"]
    F --> G
    F -. "flag ≥ 0.90" .-> H{"decision"}
    E -. "p ≥ 0.90" .-> H
    G --> H
    H --> I["CLI · HTTP · extension badge"]
```

Decision order, exactly as implemented:

1. `block` if a rule with weight ≥ 0.90 fired;
2. otherwise `block` if the model probability ≥ 0.90, or the blended score ≥ 0.75;
3. otherwise `review` if probability or score ≥ 0.50;
4. otherwise `allow`.

The blend alone maxes out at 0.7 for a rule-free URL, which is why step 2 exists:
otherwise a pure model detection could never block.

### The rules and their weights

| Flag | Weight | Fires when |
|---|---|---|
| `homograph_brand` | 0.97 | a host label folds to a brand but is not that brand (`аpple`) |
| `typosquat_brand` | 0.90 | OSA distance 1 to a brand, or `rn`/`vv` visual substitution (`paypa1`, `rnicrosoft`) |
| `at_in_authority` | 0.90 | `brand.com@evil.tld` credential trick |
| `punycode_impersonation` | 0.88 | `xn--` label decodes to a brand the registrable domain does not own |
| `brand_in_subdomain` | 0.86 | `apple.secure-portal.top` — brand in a subdomain of an unrelated base |
| `brand_lure_host` | 0.85 | base label combines a brand with a hyphen or lure word |
| `ip_host_with_lure` | 0.82 | raw IPv4 host plus `login`/`verify`-style words |
| `mixed_scripts` | 0.80 | a single label mixes Latin with Cyrillic/Greek look-alikes |
| `brand_on_risky_tld` | 0.80 | brand-bearing host on `.zip`, `.xyz`, `.top`, … |
| `punycode_host` | 0.35 | any `xn--` label (informational) |
| `encoded_payload` | 0.30 | percent/hex escapes in the URL |

Flags carry the matched brand when known, which is how the `legitimate domain:`
suggestion is produced.

## Install

Python 3.10+ and a fresh clone. The package is not on PyPI, so install it from the
checkout — all commands below were run verbatim.

**Windows (PowerShell)**

```powershell
git clone https://github.com/ymorningstar/phishguard-ml.git
cd phishguard-ml
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[server]"
```

**macOS / Linux**

```bash
git clone https://github.com/ymorningstar/phishguard-ml.git
cd phishguard-ml
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[server]"
```

For the test suite and benchmarks, install the dev extra too:
`pip install -e ".[dev,server]"`. The trained model is **not committed** (it is a
build artifact); train it once after cloning.

## Train once, check forever

```text
$ phishguard train
training on 6000 synthetic URLs (seed=42) ...
model written to models\phishguard.joblib
accuracy 0.9920  precision 0.9933  recall 0.9907  f1 0.9920  auc 0.9999
  at_trick           recall 1.0000  (114 held-out)
  bare_lure          recall 0.9307  (101 held-out)
  benign             recall 0.9933  (750 held-out)
  brand_subdomain    recall 1.0000  (114 held-out)
  homograph          recall 1.0000  (104 held-out)
  ip_lure            recall 1.0000  (107 held-out)
  lure_host          recall 1.0000  (107 held-out)
  typosquat          recall 1.0000  (103 held-out)
```

### CLI reference

| Command | What it does |
|---|---|
| `phishguard train [--rows N] [--seed S] [--model PATH] [--json]` | train and save the bundle |
| `phishguard check URL... [--json] [--model PATH]` | classify one or more URLs |
| `phishguard batch [--input FILE\|-] [--format text\|ndjson\|sarif] [--limit N]` | classify a URL list |
| `phishguard serve [--host H] [--port P]` | run the local HTTP service |
| `phishguard --version` | print the version |

Global behaviour: `check` and `batch` exit `2` on any block, `1` on any review,
`0` otherwise. Both accept `--block-threshold` and `--review-threshold` (defaults
0.75 and 0.50) and raise a clean error if they are not ordered
`0 < review < block ≤ 1`.

### Batch mode

```text
$ phishguard batch --input examples/urls.txt
ALLOW  score 0.005  (model 0.01, rule risk 0.00)  https://arxiv.org/abs/2401.00001
ALLOW  score 0.000  (model 0.00, rule risk 0.00)  https://github.com/ymorningstar/phishguard-ml
ALLOW  score 0.000  (model 0.00, rule risk 0.00)  https://support.apple.com/account/security
BLOCK  score 0.955  (model 1.00, rule risk 0.85)  https://paypal-secure-login441.xyz/verify
  - host label 'paypal-secure-login441' combines brand 'paypal' with lure words
  - brand uses risky top-level domain '.xyz'
  ! legitimate domain: paypal.com
BLOCK  score 0.991  (forced by rules, rule risk 0.97)  https://xn--pple-43d.com/verify
  - host label 'аpple' renders as 'apple' but is not the real domain
  - Punycode host decodes to a brand it does not own
  - host label 'xn--pple-43d' mixes Latin with look-alike scripts
  - host contains a Punycode label
  ! legitimate domain: apple.com
BLOCK  score 0.929  (forced by rules, rule risk 0.90)  https://apple.com@secure-portal.example.net/login
  - the URL carries an '@' credential trick in the authority

6 checked · 3 blocked · 0 review · 3 allowed · 0 skipped
```

`--format ndjson` emits one JSON verdict per line (JSON Lines);
`--format sarif` emits a SARIF 2.1.0 log with `PHISH001` (error) and `PHISH002`
(warning) rules, suitable for GitHub code scanning or any SARIF viewer. Lines
starting with `#` and blank lines are ignored; `--limit` caps how many URLs are
read (default 10,000) and invalid URLs are skipped with a note on stderr.

## HTTP service and browser badge

```powershell
phishguard serve            # 127.0.0.1:8090
```

```powershell
$body = '{"url":"https://xn--pple-43d.com/verify"}'
$v = (Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8090/v1/check `
      -ContentType 'application/json' -Body $body).results[0]
$v.decision
$v.score
$v.reasons
```

```text
block
0.9909
host label 'аpple' renders as 'apple' but is not the real domain
Punycode host decodes to a brand it does not own
host label 'xn--pple-43d' mixes Latin with look-alike scripts
host contains a Punycode label
```

| Endpoint | Purpose |
|---|---|
| `POST /v1/check` | `{"url": "..."}` or `{"urls": ["...", ...]}` (max 100); returns verdicts |
| `GET /healthz` | model version, trained rows, held-out metrics |

Errors: `400` for an empty or non-http(s) URL, `422` for a malformed body, both
or neither of `url`/`urls`, or an empty/oversized list.

**Installing the extension**

1. `phishguard serve` in a terminal (keep it running).
2. Open `chrome://extensions` (or `edge://extensions`), enable **Developer mode**.
3. **Load unpacked** → select the `extension/` folder.
4. Visit a page; the toolbar icon badges green (allow), orange `?` (review), red
   `!` (block), or grey `–` when the local service is unreachable.

The extension talks only to `http://127.0.0.1:8090/*` — that is the single host
permission in its manifest. No analytics, no remote fetch.

## Configuration

| Setting | Default | Where |
|---|---|---|
| `PHISHGUARD_MODEL` | `models/phishguard.joblib` | environment variable |
| `--model` | same as above | `train`, `check`, `batch`, `serve` |
| `--block-threshold` | `0.75` | `check`, `batch`, `serve` |
| `--review-threshold` | `0.50` | `check`, `batch`, `serve` |
| `--host` / `--port` | `127.0.0.1` / `8090` | `serve` |
| `--rows` / `--seed` | `6000` / `42` | `train` |

The model bundle records the exact feature list; loading a bundle trained with a
different feature set raises `ValueError` instead of silently mispredicting.

## Measured, not guessed

Run `python scripts/benchmark.py` yourself. On Python 3.14.10 / scikit-learn
1.10.0 / numpy 2.5.5 / Windows 11 (this machine, single process):

| | |
|---|---|
| Feature extraction | 6,442 URLs/s (30 features each) |
| Training | 1.03 s on 4,500 rows |
| Model | 506.9 KB, loads in 13.9 ms |
| Single check | p50 0.398 ms · p95 0.772 ms · p99 0.999 ms |
| End-to-end | 2,229 checks/s |
| Held-out F1 | 0.9927 (precision 0.9946, recall 0.9907, ROC-AUC 0.9999) |

Full breakdown, per-family recall, and confusion matrix:
[`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

## Recipes

**1. Gate a newsletter or docs build on its links.** Keep the link list in the
repo, then in CI:

```bash
phishguard train --model /tmp/phishguard.joblib
phishguard batch --input links.txt --format sarif --model /tmp/phishguard.joblib > links.sarif
```

A non-zero exit fails the job; upload `links.sarif` as a code-scanning artifact
and every blocked URL becomes an inline annotation with its reasons.

**2. Triage a report without opening the links.** Analysts can pipe a suspicious
URL into `check --json` and read `reasons`, `rule_risk`, `model_probability`, and
`suggested_domain` — all offline. The suggested domain tells a user where to go
instead of the link in front of them.

**3. Badge links while browsing.** Run `phishguard serve` and load the extension;
the badge updates on tab activation and navigation, and the popup shows the score
split plus the exact flags that fired.

## What it cannot do

- **No page inspection.** A pixel-perfect fake login page on a brand-free domain
  is, by design, out of scope. The `bare_lure` family is where the seven
  held-out false negatives live; recall there is 0.9364, not 1.0.
- **Synthetic training data.** The corpus is deterministic and deliberately
  overlaps benign SaaS structure with phishing. Metrics describe how well the
  pipeline learns *that generator*; they are not a claim about live feeds.
- **Fifteen brands and a confusable subset.** The Unicode rules are exact over
  the bundled brand list and Cyrillic/Greek look-alikes; they will not catch a
  brand outside the list or a script outside the table.
- **A small public-suffix table.** Common two-label suffixes (`co.uk`, `org.eg`,
  `com.au`, …) are handled; exotic ones may be split at the wrong label.
- **Not a blocklist.** Newly registered domains, hosting reputation, and
  redirect chains are not consulted — that would require the network this tool
  exists to avoid.

## Project layout

```text
phishguard-ml/
├── src/phishguard/
│   ├── features.py     # 30 features + exact Unicode spoofing rules
│   ├── data.py         # deterministic synthetic corpus (7 phishing families)
│   ├── model.py        # training, held-out report, bundle save/load
│   ├── engine.py       # fusion, decision gates, attribution, suggestions
│   ├── sarif.py        # SARIF 2.1.0 export
│   ├── cli.py          # train / check / batch / serve
│   └── api.py          # FastAPI app factory
├── extension/          # Manifest V3: manifest, worker, popup
├── tests/              # 60 tests: Unicode edges, corpus, model, CLI, API, extension
├── scripts/benchmark.py
├── benchmarks/RESULTS.md
├── examples/urls.txt
├── SPEC.md
└── pyproject.toml
```

## If something looks wrong

- **`model not found`** — train first: `phishguard train`. The bundle is
  gitignored on purpose.
- **`Activate.ps1 cannot be loaded`** on Windows — run
  `Set-ExecutionPolicy -Scope Process Bypass` in that PowerShell session.
- **`only http(s) URLs can be checked`** — `javascript:`, `mailto:`, and `data:`
  URIs are rejected; the classifier only reasons about web navigations.
- **Extension badge is grey `–`** — the local service is not reachable. Start
  `phishguard serve` and reload the tab.
- **Metrics differ slightly between runs** — training is seeded, but library
  versions change tree internals. The benchmark records the exact versions used.
- **`ValueError: model was trained with a different feature set`** — retrain after
  upgrading the package; feature vectors must line up.

## License

MIT © Youssif Abdelfattah. See [LICENSE](LICENSE).
