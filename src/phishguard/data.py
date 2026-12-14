"""Deterministic synthetic URL corpus.

The generator produces balanced, reproducible URL samples: benign traffic with
deliberate hard negatives (legitimate brand subdomains, IDNs, login paths on
real domains, risky-looking TLDs) and six families of phishing constructions.
No live URLs are fetched; every sample is assembled from templates.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from phishguard.features import BRANDS

BENIGN_DOMAINS = [
    "google.com", "youtube.com", "wikipedia.org", "github.com", "amazon.com",
    "apple.com", "microsoft.com", "netflix.com", "cloudflare.com", "mozilla.org",
    "python.org", "npmjs.com", "stackoverflow.com", "reddit.com", "linkedin.com",
    "instagram.com", "whatsapp.com", "dropbox.com", "adobe.com", "paypal.com",
    "coinbase.com", "binance.com", "steamcommunity.com", "dhl.com", "fedex.com",
    "ups.com", "bbc.co.uk", "theguardian.com", "aljazeera.net", "ahram.org.eg",
    "youm7.com", "nytimes.com", "reuters.com", "bloomberg.com", "harvard.edu",
    "mit.edu", "stanford.edu", "nasa.gov", "who.int", "un.org",
    "notion.so", "linear.app", "figma.com", "slack.com", "zoom.us",
    "asana.com", "trello.com", "shopify.com", "stripe.com", "vercel.com",
    "railway.app", "supabase.com", "gitlab.com", "bitbucket.org", "proton.me",
    "fastmail.com", "namecheap.com", "hetzner.com", "digitalocean.com", "aws.amazon.com",
]

HARD_BENIGN_DOMAINS = [
    "microsoftonline.com", "appleinsider.com", "googlesource.com",
    "myportfolio.site", "notes.xyz", "smallshop.online", "berlin.de",
    "münchen.de", "xn--mnchen-3ya.de", "شبكة-العربية.مصر",
    "pressable-cms.dev", "quiet-desk.co", "northwind-tools.io",
    "workspace-hub.app", "paperlane.dev", "cloudnest.io", "brightloop.dev",
]

BENIGN_PATHS = [
    "", "/", "/about", "/products/42", "/blog/2025/03/hello-world",
    "/search?q=shoes&page=2", "/account/security", "/orders/8841",
    "/login", "/signin?next=%2Fdashboard", "/help/contact",
    "/watch?v=dQw4w9WgXcQ", "/wiki/Phishing", "/docs/api/reference",
    "/account/5521", "/login?next=%2Fdashboard&session=8841",
    "/account/verify", "/billing/update", "/session/7781",
]

LEGIT_SUBDOMAINS = ["", "www.", "mail.", "accounts.", "support.", "shop.", "blog.", "help.", "m."]

LURE_WORDS = ["verify", "secure", "login", "account", "update", "billing", "signin", "wallet"]
RISKY_TLDS = ["zip", "mov", "xyz", "top", "club", "online", "site", "icu", "buzz", "monster", "fit"]
PHISH_DOMAINS = ["secure-portal", "account-center", "customer-verify", "id-check", "billing-team"]
DOC_IPS = ["203.0.113.", "198.51.100.", "192.0.2."]
BENIGN_WORDS = [
    "orbit", "fable", "quill", "harbor", "lumen", "cedar", "willow", "river",
    "anchor", "beacon", "copper", "ember", "field", "grove", "haven", "ivory",
    "juniper", "kite", "lantern", "meadow", "nimbus", "oak", "pebble", "quartz",
]

REVERSE_HOMOGLYPHS = {
    "a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "y": "у",
    "x": "х", "i": "і", "s": "ѕ", "k": "к", "m": "м", "t": "т", "h": "н",
}
DIGIT_MAP = {"o": "0", "l": "1", "i": "1", "e": "3", "a": "4", "s": "5"}

PHISH_FAMILIES = ["homograph", "typosquat", "brand_subdomain", "ip_lure", "at_trick", "lure_host", "bare_lure"]


@dataclass(frozen=True)
class Sample:
    url: str
    label: int
    kind: str


def _random_brand(rng: random.Random) -> str:
    return rng.choice(BRANDS)


def _benign(rng: random.Random) -> Sample:
    scheme = "https" if rng.random() < 0.88 else "http"
    if rng.random() < 0.35:
        # Plausible small-SaaS hosts with login/account paths: structurally
        # suspicious-looking but legitimately registered names. They may use
        # risk-flavoured TLDs and numeric suffixes, overlapping bare_lure.
        tld = rng.choice(["io", "app", "dev", "co", "com", "ai", "site", "online", "top", "xyz", "club"])
        suffix = f"-{rng.randrange(2, 240)}" if rng.random() < 0.4 else ""
        host = f"{rng.choice(BENIGN_WORDS)}-{rng.choice(BENIGN_WORDS)}{suffix}.{tld}"
        path = rng.choice(BENIGN_PATHS)
        url = f"{scheme}://{host}{path}"
        return Sample(url, 0, "benign")
    domain = rng.choice(BENIGN_DOMAINS + HARD_BENIGN_DOMAINS)
    subdomain = rng.choice(LEGIT_SUBDOMAINS) if "." in domain else ""
    path = rng.choice(BENIGN_PATHS)
    url = f"{scheme}://{subdomain}{domain}{path}"
    return Sample(url, 0, "benign")


def _typo_brand(brand: str, rng: random.Random) -> str:
    for _ in range(20):
        chars = list(brand)
        mode = rng.choice(["delete", "transpose", "digit", "insert", "double"])
        if mode == "delete" and len(chars) > 3:
            index = rng.randrange(1, len(chars) - 1)
            del chars[index]
        elif mode == "transpose" and len(chars) > 3:
            index = rng.randrange(len(chars) - 1)
            chars[index], chars[index + 1] = chars[index + 1], chars[index]
        elif mode == "digit":
            candidates = [i for i, ch in enumerate(chars) if ch in DIGIT_MAP]
            if not candidates:
                continue
            index = rng.choice(candidates)
            chars[index] = DIGIT_MAP[chars[index]]
        elif mode == "insert":
            chars.insert(rng.randrange(1, len(chars)), rng.choice("abcdefghijklmnopqrstuvwxyz"))
        else:
            index = rng.randrange(len(chars))
            chars.insert(index, chars[index])
        candidate = "".join(chars)
        if candidate != brand:
            return candidate
    return brand + "x"


def _homograph_brand(brand: str, rng: random.Random) -> str | None:
    candidates = [i for i, ch in enumerate(brand) if ch in REVERSE_HOMOGLYPHS]
    if not candidates:
        return None
    chars = list(brand)
    index = rng.choice(candidates)
    chars[index] = REVERSE_HOMOGLYPHS[chars[index]]
    return "".join(chars)


def _phish(rng: random.Random, family: str) -> Sample:
    brand = _random_brand(rng)
    lure = rng.choice(LURE_WORDS)
    tld = rng.choice(RISKY_TLDS)
    tail = f"{rng.randrange(100, 9999)}"

    if family == "homograph":
        spoof = _homograph_brand(brand, rng) or _typo_brand(brand, rng)
        if rng.random() < 0.5:
            try:
                host = spoof.encode("idna").decode("ascii")
            except UnicodeError:
                host = spoof
        else:
            host = spoof
        url = f"https://{host}.{rng.choice(['com', 'net', 'co'])}/{lure}"
        return Sample(url, 1, family)

    if family == "typosquat":
        typo = _typo_brand(brand, rng)
        url = f"https://{typo}.{rng.choice(['com', 'net', 'co'])}/{lure}/{tail}"
        return Sample(url, 1, family)

    if family == "brand_subdomain":
        lure_host = rng.choice(PHISH_DOMAINS)
        url = f"https://{brand}.{lure_host}.{tld}/session/{tail}"
        return Sample(url, 1, family)

    if family == "ip_lure":
        host = f"{rng.choice(DOC_IPS)}{rng.randrange(2, 254)}"
        url = f"http://{host}/{lure}/{brand}?account={tail}"
        return Sample(url, 1, family)

    if family == "at_trick":
        decoy = f"{brand}-{lure}.{rng.choice(['com', 'net'])}"
        real = f"{rng.choice(PHISH_DOMAINS)}.{tld}"
        url = f"http://{decoy}@{real}/login/{tail}"
        return Sample(url, 1, family)

    if family == "lure_host":
        noun = rng.choice(["auth", "portal", "session", "identity", "access"])
        url = f"https://{brand}-{lure}-{noun}{tail}.{tld}/{lure}?token={tail}"
        return Sample(url, 1, family)

    # bare_lure: no brand at all — the model must read structure, not brands.
    host_tld = tld if rng.random() < 0.55 else rng.choice(["com", "net", "co", "org"])
    if rng.random() < 0.1:
        # Quiet variant, deliberately shaped like benign SaaS traffic: only
        # page content could separate these. This is the classifier's ceiling;
        # a few such false negatives are expected and reported.
        url = f"https://{rng.choice(BENIGN_WORDS)}-{rng.choice(BENIGN_WORDS)}.{host_tld}/login"
        return Sample(url, 1, family)
    tokens = [rng.choice(BENIGN_WORDS), rng.choice(["auth", "portal", "session", "identity", "access"])]
    if rng.random() < 0.55:
        tokens.insert(rng.randrange(len(tokens) + 1), rng.choice(BENIGN_WORDS))
    if rng.random() < 0.8:
        tokens.insert(rng.randrange(len(tokens) + 1), lure)
    host = "-".join(tokens) + tail
    path = rng.choice([f"/{lure}", "/login", "/account", f"/{lure}/{tail}", f"/session/{tail}", f"/login/{lure}", f"/{lure}?token={tail}"])
    url = f"https://{host}.{host_tld}{path}"
    return Sample(url, 1, family)


def generate(rows: int = 4000, seed: int = 42) -> list[Sample]:
    """Return a balanced, shuffled, deterministic list of URL samples."""
    if rows < 2:
        raise ValueError("rows must be at least 2")
    rng = random.Random(seed)
    per_side = rows // 2
    samples: list[Sample] = []
    for family in PHISH_FAMILIES:
        count = per_side // len(PHISH_FAMILIES)
        if family == PHISH_FAMILIES[-1]:
            count += per_side - count * len(PHISH_FAMILIES)
        samples.extend(_phish(rng, family) for _ in range(count))
    samples.extend(_benign(rng) for _ in range(per_side))
    rng.shuffle(samples)
    return samples


def to_rows(samples: list[Sample]) -> list[dict]:
    return [{"url": sample.url, "label": sample.label, "kind": sample.kind} for sample in samples]
