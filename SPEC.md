# SPEC — phishguard-ml

**Offline phishing-URL classifier with real Unicode-level spoofing detection:
IDN homoglyphs, Punycode decoding, typosquat distance, and brand-mismatch
reasoning — CLIs, an HTTP service, and a Manifest V3 extension.**

## Why latency and privacy decide this problem

URL reputation APIs add 100–800 ms to a click and send every URL a user visits
to a third party. A local classifier is the only way to score a link before the
navigation commits while keeping browsing private. The hard part is that most
phishing signals are *lexical and Unicode-level* — exactly what a local
deterministic analyzer can do well.

## Pipeline

1. **Parse** with `urllib` and extract authority/path/query components without
   any DNS resolution or network call.
2. **30 lexical features**: lengths, dot/hyphen/digit counts, subdomain depth,
   path depth, entropies of host/path/query, percent-encoding and hex-escape
   density, IP-literal host, explicit port, `@` in authority, HTTPS, suspicious
   TLD, URL-wide keywords (`login`, `verify`, `secure`, …), host-scoped lure
   keywords, whether the registrable base is a known brand (so
   `accounts.google.com` is not punished for its subdomain), host digit count,
   and double-slash path.
3. **Unicode spoofing layer** (the part reputation feeds miss):
   - Confusable folding (Cyrillic/Greek look-alikes → Latin) plus mixed-script
     detection.
   - Punycode (`xn--`) labels decoded and folded; brand impersonation checked
     against a bundled brand list (apple, google, microsoft, paypal, …).
   - Optimal-string-alignment distance to brands for typosquats (`paypa1`,
     `rnicrosoft`).
   - Brand-in-subdomain detection for `apple.com.verify-account.example.net`.
4. **Score** = 0.7 · model probability + 0.3 · rule risk, where rule risk comes
   from weighted spoofing/structural flags. Decision: block when a rule with
   risk ≥ 0.9 fires (homograph, typosquat, `@`-trick, brand-in-subdomain), or
   the model probability is ≥ 0.90, or the blended score is ≥ 0.75; review at
   probability/score ≥ 0.50; otherwise allow. Rule forcing means a
   confidently-wrong model cannot wave a known spoof through, and the
   probability gate means a model-only detection is not capped at 0.7.
5. **Explain**: the response lists the structural flags that fired and the model
   probability, so a block is auditable.

## Model

`GradientBoostingClassifier` on the 27 features, trained on a deterministic
synthetic corpus: seven phishing constructions — six brand-spoofing families
(homograph, typosquat, brand-in-subdomain, IP-lure, `@`-trick, brand-lure host)
and one brand-free `bare_lure` family so the model cannot rely on brand
matching alone — mixed with traffic on 60 real domains and plausible small-SaaS
hosts, including hard benign cases like `support.apple.com` and long
`/login`/`/account` paths on unrelated domains. Held-out metrics are computed
and reported (precision, recall, F1, ROC-AUC, per-family recall) and stored in
the model bundle. The synthetic corpus deliberately overlaps benign and
phishing structure; reported scores describe that generator, not a live feed.

## Interfaces

- `phishguard train / check / serve` CLI with `--json`.
- FastAPI `POST /v1/check`.
- `extension/` — Manifest V3 popup + background worker that asks the local
  service (127.0.0.1:8090) about the active tab and badges risky pages.

## Non-goals / limits

- No page-content inspection, no TLS certificate checks, no live blocklists.
- The brand list is small and curated; brand detection is not exhaustive.
- Synthetic training data: metrics describe the generator and the Unicode
  algorithms, not a live feed. The homograph/typosquat detectors are exact
  algorithms and work on real input.
- Public-suffix handling covers common two-label suffixes; exotic ones may be
  misparsed.
