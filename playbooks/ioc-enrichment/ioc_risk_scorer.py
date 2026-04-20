"""
ioc_risk_scorer.py
==================
Computes a normalized 0-100 risk score from multi-source threat intel enrichment results.
Called by the IOC Enrichment playbook (step_003) as a custom script action.

Scoring weights:
  VirusTotal   35%  — engine consensus is the strongest signal
  MISP         25%  — confirmed in threat intel sharing platform
  OTX          20%  — AlienVault pulse count proxy
  SOC Radar    15%  — commercial risk score normalization
  AbuseIPDB     5%  — community abuse reports (IP-only)

Author: Apurva Tiwari
"""

from dataclasses import dataclass
from typing import Optional


WEIGHTS = {
    "virustotal": 0.35,
    "misp":       0.25,
    "otx":        0.20,
    "socradar":   0.15,
    "abuseipdb":  0.05,
}

VERDICT_THRESHOLDS = {
    "MALICIOUS":  70,
    "SUSPICIOUS": 30,
    "CLEAN":       0,
}


@dataclass
class EnrichmentInput:
    vt_malicious: int = 0
    vt_total: int = 72          # VirusTotal engine count baseline
    misp_found: bool = False
    misp_event_count: int = 0
    otx_pulse_count: int = 0
    socradar_score: int = 0     # Already 0-100
    abuseipdb_score: int = 0    # Already 0-100


def _score_virustotal(malicious: int, total: int) -> float:
    """
    Score based on ratio of malicious engines.
    0 malicious = 0. 3+ malicious = high confidence.
    """
    if total == 0:
        return 0.0
    ratio = malicious / total
    if malicious == 0:
        return 0.0
    elif malicious == 1:
        return 20.0
    elif malicious <= 3:
        return 50.0 + (ratio * 50)
    else:
        return min(50.0 + (ratio * 100), 100.0)


def _score_misp(found: bool, event_count: int) -> float:
    """MISP presence is a strong signal — binary presence + event volume."""
    if not found:
        return 0.0
    base = 70.0
    volume_bonus = min(event_count * 5, 30.0)
    return min(base + volume_bonus, 100.0)


def _score_otx(pulse_count: int) -> float:
    """AlienVault OTX pulse count — more pulses = more community sightings."""
    if pulse_count == 0:
        return 0.0
    elif pulse_count <= 2:
        return 30.0
    elif pulse_count <= 10:
        return 60.0
    else:
        return min(60.0 + (pulse_count - 10) * 2, 100.0)


def _score_socradar(score: int) -> float:
    """SOC Radar score is already 0-100 — pass through directly."""
    return float(max(0, min(score, 100)))


def _score_abuseipdb(score: int) -> float:
    """AbuseIPDB confidence score is already 0-100."""
    return float(max(0, min(score, 100)))


def compute_risk_score(data: EnrichmentInput) -> dict:
    """
    Compute weighted composite risk score from enrichment inputs.
    Returns score (0-100), verdict, and per-source breakdown.
    """
    source_scores = {
        "virustotal": _score_virustotal(data.vt_malicious, data.vt_total),
        "misp":       _score_misp(data.misp_found, data.misp_event_count),
        "otx":        _score_otx(data.otx_pulse_count),
        "socradar":   _score_socradar(data.socradar_score),
        "abuseipdb":  _score_abuseipdb(data.abuseipdb_score),
    }

    weighted_score = sum(
        source_scores[source] * weight
        for source, weight in WEIGHTS.items()
    )
    final_score = round(min(weighted_score, 100.0), 1)

    # Determine verdict
    if final_score >= VERDICT_THRESHOLDS["MALICIOUS"]:
        verdict = "MALICIOUS"
    elif final_score >= VERDICT_THRESHOLDS["SUSPICIOUS"]:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"

    # Identify which sources flagged the IOC
    flagged_by = [
        source for source, score in source_scores.items()
        if score >= 30
    ]

    return {
        "risk_score": final_score,
        "verdict": verdict,
        "flagged_by": flagged_by,
        "source_breakdown": {k: round(v, 1) for k, v in source_scores.items()},
        "weighted_contributions": {
            k: round(source_scores[k] * WEIGHTS[k], 2) for k in WEIGHTS
        }
    }


def format_enrichment_summary(ioc_value: str, result: dict) -> str:
    """
    Returns a human-readable summary for analyst notes / alert comments.
    """
    lines = [
        f"IOC: {ioc_value}",
        f"Risk Score: {result['risk_score']}/100  |  Verdict: {result['verdict']}",
        f"Flagged by: {', '.join(result['flagged_by']) if result['flagged_by'] else 'None'}",
        "",
        "Source Breakdown:"
    ]
    for source, score in result["source_breakdown"].items():
        bar = "█" * int(score / 10) + "░" * (10 - int(score / 10))
        lines.append(f"  {source:<12} {bar}  {score:.0f}/100")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Example
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_cases = [
        {
            "label": "Confirmed C2 IP",
            "data": EnrichmentInput(
                vt_malicious=18, vt_total=72,
                misp_found=True, misp_event_count=4,
                otx_pulse_count=12,
                socradar_score=88,
                abuseipdb_score=95
            )
        },
        {
            "label": "Suspicious domain",
            "data": EnrichmentInput(
                vt_malicious=2, vt_total=72,
                misp_found=False, misp_event_count=0,
                otx_pulse_count=3,
                socradar_score=45,
                abuseipdb_score=0
            )
        },
        {
            "label": "Clean IP",
            "data": EnrichmentInput(
                vt_malicious=0, vt_total=72,
                misp_found=False, misp_event_count=0,
                otx_pulse_count=0,
                socradar_score=5,
                abuseipdb_score=2
            )
        }
    ]

    for case in test_cases:
        print(f"\n{'='*50}")
        print(f"Test: {case['label']}")
        print('='*50)
        result = compute_risk_score(case["data"])
        print(format_enrichment_summary(f"<{case['label']}>", result))
