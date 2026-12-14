"""URL feature extraction and Unicode spoofing analysis.

Everything here is offline and deterministic: no DNS, no blocklists, no page
fetching. The Unicode checks (confusable folding, Punycode decoding, mixed
scripts, typosquat distance, brand-mismatch) are exact algorithms over the URL
string.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

FEATURES = [
    "url_len",
    "host_len",
    "path_len",
    "query_len",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "digit_ratio",
    "num_subdomains",
    "has_ip_host",
    "has_port",
    "has_at_in_authority",
    "uses_https",
    "tld_suspicious",
    "path_entropy",
    "query_entropy",
    "host_entropy",
    "percent_encoded",
    "punycode_label",
    "homoglyph_host",
    "brand_in_host",
    "brand_mismatch",
    "base_is_brand",
    "keyword_hits",
    "lure_in_host",
    "host_digits",
    "path_depth",
    "double_slash_path",
    "hex_escape",
    "mixed_scripts",
]

BRANDS = [
    "apple", "google", "microsoft", "paypal", "amazon", "netflix", "facebook",
    "instagram", "whatsapp", "coinbase", "binance", "steam", "dropbox", "adobe", "dhl",
]

BRAND_DOMAINS = {
    "apple": "apple.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "paypal": "paypal.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "whatsapp": "whatsapp.com",
    "coinbase": "coinbase.com",
    "binance": "binance.com",
    "steam": "steamcommunity.com",
    "dropbox": "dropbox.com",
    "adobe": "adobe.com",
    "dhl": "dhl.com",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "club", "online", "site", "icu", "buzz",
    "monster", "rest", "fit", "click", "link", "live", "download",
}

MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp",
    "com.br", "co.za", "com.eg", "org.eg", "gov.eg", "net.eg", "co.in",
    "com.sg", "com.mx", "co.nz", "com.tr", "com.hk", "co.kr",
}

HOMOGLYPHS = {
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o",
    "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ѕ": "s",
    "ԁ": "d", "ԛ": "q", "ԝ": "w", "ј": "j", "ɡ": "g", "һ": "h",
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "γ": "y",
}

KEYWORDS = ("login", "signin", "verify", "secure", "account", "update", "password", "billing", "wallet")

_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_HEX = re.compile(r"%[0-9a-fA-F]{2}")


def shannon(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    length = len(text)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def fold_confusables(text: str) -> tuple[str, int, bool]:
    """Fold Cyrillic/Greek look-alikes; return (folded, count, mixed_scripts)."""
    folded_chars = []
    count = 0
    has_latin = any("a" <= ch.lower() <= "z" for ch in text)
    has_foreign = False
    for char in text:
        lowered = char.lower()
        mapped = HOMOGLYPHS.get(lowered)
        if mapped is not None:
            count += 1
            folded_chars.append(mapped)
            has_foreign = True
        else:
            folded_chars.append(lowered)
            code = ord(lowered)
            if 0x0370 <= code <= 0x03FF or 0x0400 <= code <= 0x04FF:
                has_foreign = True
    return "".join(folded_chars), count, has_latin and has_foreign


def decode_label(label: str) -> str:
    """Decode a punycode label if possible; otherwise return it unchanged."""
    if not label.lower().startswith("xn--"):
        return label
    try:
        return label.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError):
        return label


def edit_distance(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    rows, cols = len(a) + 1, len(b) + 1
    table = [[0] * cols for _ in range(rows)]
    for i in range(rows):
        table[i][0] = i
    for j in range(cols):
        table[0][j] = j
    for i in range(1, rows):
        for j in range(1, cols):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            table[i][j] = min(
                table[i - 1][j] + 1,
                table[i][j - 1] + 1,
                table[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                table[i][j] = min(table[i][j], table[i - 2][j - 2] + 1)
    return table[-1][-1]


def _visual_forms(label: str) -> set[str]:
    return {label, label.replace("rn", "m"), label.replace("vv", "w")}


def registrable_parts(labels: list[str]) -> tuple[str, str]:
    """Return (base_label, suffix) using a small public-suffix table."""
    if len(labels) <= 1:
        return (labels[0] if labels else "", "")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return labels[-3], ".".join(labels[-2:])
    return labels[-2], labels[-1]


@dataclass
class Flag:
    id: str
    weight: float
    description: str
    brand: str | None = None

    def as_dict(self) -> dict:
        payload = {"id": self.id, "weight": round(self.weight, 2), "description": self.description}
        if self.brand is not None:
            payload["brand"] = self.brand
        return payload


@dataclass
class Analysis:
    features: dict[str, float]
    flags: list[Flag] = field(default_factory=list)
    host: str = ""
    http_scheme: bool = True

    @property
    def rule_risk(self) -> float:
        return max((flag.weight for flag in self.flags), default=0.0)

    def feature_vector(self) -> list[float]:
        return [self.features[name] for name in FEATURES]


def _authority(url: str) -> str:
    match = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/?#]*)", url)
    return match.group(1) if match else ""


def analyze(raw_url: str) -> Analysis:
    url = raw_url.strip()
    if "://" not in url:
        url = "http://" + url
    parts = urlsplit(url)
    host = (parts.hostname or "").rstrip(".")
    authority = _authority(url)
    path = parts.path or ""
    query = parts.query or ""
    http_scheme = parts.scheme in ("http", "https")
    try:
        has_port = parts.port is not None
    except ValueError:
        has_port = True

    flags: list[Flag] = []
    labels = [label for label in host.split(".") if label]
    base, suffix = registrable_parts(labels)
    folded_base = fold_confusables(base)[0]
    base_is_brand = folded_base in BRANDS

    decoded_pairs: list[tuple[str, str, bool]] = []  # (decoded, original, is_base)
    brands_in_host: list[str] = []

    for label in labels:
        decoded = decode_label(label)
        folded, homoglyphs, mixed = fold_confusables(decoded)
        is_base = label is base
        decoded_pairs.append((decoded, label, is_base))

        matched_brand: str | None = None
        if folded in BRANDS and decoded.lower() != folded:
            matched_brand = folded
            flags.append(Flag(
                "homograph_brand", 0.97,
                f"host label {decoded!r} renders as '{folded}' but is not the real domain",
                brand=folded,
            ))
        elif folded in BRANDS:
            # The brand spelled directly in ASCII. Legitimate when it is the
            # registrable label (google.com, support.apple.com); impersonation
            # when it is a subdomain of an unrelated registrable domain.
            if not is_base and not base_is_brand:
                matched_brand = folded
        else:
            for brand in BRANDS:
                if brand in folded and ("-" in folded or any(k in folded for k in KEYWORDS)):
                    matched_brand = brand
                    if is_base and not base_is_brand:
                        flags.append(Flag(
                            "brand_lure_host", 0.85,
                            f"host label {decoded!r} combines brand '{brand}' with lure words",
                            brand=brand,
                        ))
                    break
                forms = _visual_forms(folded)
                if any(form == brand for form in forms):
                    matched_brand = brand
                    flags.append(Flag(
                        "typosquat_brand", 0.90,
                        f"host label {decoded!r} visually renders as brand '{brand}'",
                        brand=brand,
                    ))
                    break
                if any(edit_distance(form, brand) == 1 for form in forms):
                    matched_brand = brand
                    flags.append(Flag(
                        "typosquat_brand", 0.90,
                        f"host label {decoded!r} is one typo away from brand '{brand}'",
                        brand=brand,
                    ))
                    break

        if matched_brand is not None:
            brands_in_host.append(matched_brand)
            if not is_base and not base_is_brand:
                flags.append(Flag(
                    "brand_in_subdomain", 0.86,
                    f"brand '{matched_brand}' sits in a subdomain of unrelated domain {'.'.join(labels[-2:])!r}",
                    brand=matched_brand,
                ))

        if mixed and homoglyphs:
            flags.append(Flag(
                "mixed_scripts", 0.80,
                f"host label {label!r} mixes Latin with look-alike scripts",
            ))

    if any(label.lower().startswith("xn--") for label in labels):
        flags.append(Flag("punycode_host", 0.35, "host contains a Punycode label"))
        if not base_is_brand and brands_in_host:
            flags.append(Flag(
                "punycode_impersonation", 0.88,
                "Punycode host decodes to a brand it does not own",
                brand=brands_in_host[0],
            ))

    if suffix.lower() in SUSPICIOUS_TLDS and brands_in_host:
        flags.append(Flag(
            "brand_on_risky_tld", 0.80,
            f"brand uses risky top-level domain '.{suffix}'",
            brand=brands_in_host[0],
        ))

    if "@" in authority and http_scheme:
        flags.append(Flag(
            "at_in_authority", 0.90,
            "the URL carries an '@' credential trick in the authority",
        ))

    has_ip = bool(_IP.match(host))
    keyword_hits = sum(1 for keyword in KEYWORDS if keyword in url.lower())
    if has_ip and keyword_hits:
        flags.append(Flag(
            "ip_host_with_lure", 0.82,
            "raw IP host combined with account-verification keywords",
        ))

    if "%" in url and _HEX.search(url):
        flags.append(Flag("encoded_payload", 0.30, "URL contains percent/hex escapes"))

    features = {
        "url_len": float(len(url)),
        "host_len": float(len(host)),
        "path_len": float(len(path)),
        "query_len": float(len(query)),
        "num_dots": float(url.count(".")),
        "num_hyphens": float(host.count("-")),
        "num_digits": float(sum(ch.isdigit() for ch in url)),
        "digit_ratio": float(sum(ch.isdigit() for ch in url)) / max(len(url), 1),
        "num_subdomains": float(max(len(labels) - 2, 0)),
        "has_ip_host": 1.0 if has_ip else 0.0,
        "has_port": 1.0 if has_port else 0.0,
        "has_at_in_authority": 1.0 if "@" in authority else 0.0,
        "uses_https": 1.0 if parts.scheme == "https" else 0.0,
        "tld_suspicious": 1.0 if suffix.lower() in SUSPICIOUS_TLDS else 0.0,
        "path_entropy": shannon(path),
        "query_entropy": shannon(query),
        "host_entropy": shannon(host),
        "percent_encoded": float(url.count("%")),
        "punycode_label": 1.0 if any(label.lower().startswith("xn--") for label in labels) else 0.0,
        "homoglyph_host": float(sum(fold_confusables(decoded)[1] for decoded, _, _ in decoded_pairs)),
        "brand_in_host": 1.0 if brands_in_host else 0.0,
        "brand_mismatch": 1.0 if (brands_in_host and not base_is_brand) else 0.0,
        "base_is_brand": 1.0 if base_is_brand else 0.0,
        "keyword_hits": float(keyword_hits),
        "lure_in_host": float(sum(1 for keyword in KEYWORDS if keyword in host.lower())),
        "host_digits": float(sum(ch.isdigit() for ch in host)),
        "path_depth": float(len([segment for segment in path.split("/") if segment])),
        "double_slash_path": 1.0 if "//" in path else 0.0,
        "hex_escape": 1.0 if _HEX.search(url) else 0.0,
        "mixed_scripts": 1.0 if any(fold_confusables(decoded)[2] for decoded, _, _ in decoded_pairs) else 0.0,
    }

    # Deduplicate flags by id (keep the strongest evidence).
    unique: dict[str, Flag] = {}
    for flag in flags:
        unique.setdefault(flag.id, flag)
    ordered = sorted(unique.values(), key=lambda f: f.weight, reverse=True)
    return Analysis(features=features, flags=ordered, host=host, http_scheme=http_scheme)
