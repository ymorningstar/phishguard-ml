"""Minimal SARIF 2.1.0 export so `batch` can feed security dashboards."""

from __future__ import annotations

from phishguard.engine import Verdict

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULES = [
    {
        "id": "PHISH001",
        "name": "PhishingUrlBlocked",
        "shortDescription": {"text": "URL matches phishing evidence strong enough to block."},
        "defaultConfiguration": {"level": "error"},
        "helpUri": "https://github.com/ymorningstar/phishguard-ml#readme",
        "properties": {"tags": ["security", "phishing"]},
    },
    {
        "id": "PHISH002",
        "name": "SuspiciousUrl",
        "shortDescription": {"text": "URL is suspicious and should be reviewed."},
        "defaultConfiguration": {"level": "warning"},
        "helpUri": "https://github.com/ymorningstar/phishguard-ml#readme",
        "properties": {"tags": ["security", "phishing"]},
    },
]


def build(verdicts: list[Verdict], *, tool_version: str) -> dict:
    """Return a SARIF log for blocked/review findings (allows are omitted)."""
    results = []
    for verdict in verdicts:
        if verdict.decision == "allow":
            continue
        rule_id = "PHISH001" if verdict.decision == "block" else "PHISH002"
        level = "error" if verdict.decision == "block" else "warning"
        message = "; ".join(flag.description for flag in verdict.flags)
        if not message:
            message = f"model-only detection (probability {verdict.model_probability:.2f})"
        if verdict.suggested_domain:
            message += f" — verify at {verdict.suggested_domain}"
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": verdict.url},
                    "region": {"startLine": 1, "startColumn": 1},
                },
            }],
            "properties": {
                "score": round(verdict.score, 4),
                "modelProbability": round(verdict.model_probability, 4),
                "ruleRisk": round(verdict.rule_risk, 4),
                "forcedByRules": verdict.forced_by_rules,
                "suggestedDomain": verdict.suggested_domain,
            },
        })
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "phishguard",
                    "informationUri": "https://github.com/ymorningstar/phishguard-ml",
                    "version": tool_version,
                    "rules": RULES,
                },
            },
            "results": results,
        }],
    }
