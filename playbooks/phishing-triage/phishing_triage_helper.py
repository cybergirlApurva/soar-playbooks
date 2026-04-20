"""
phishing_triage_helper.py
=========================
Python helper for the phishing triage SOAR playbook.
Handles IOC extraction, deduplication, enrichment scoring,
and ProofPoint TRAP quarantine decision logic.

Author: Apurva Tiwari
MITRE ATT&CK: T1566.001, T1566.002
"""

import re
import hashlib
import ipaddress
from dataclasses import dataclass, field
from typing import Optional


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class IOC:
    value: str
    ioc_type: str           # ip, domain, url, md5, sha256
    source: str             # where it was found (header, body, attachment)
    vt_malicious: int = 0
    misp_found: bool = False
    socradar_score: int = 0

    @property
    def risk_score(self) -> int:
        score = 0
        score += min(self.vt_malicious * 10, 50)
        score += 30 if self.misp_found else 0
        score += min(self.socradar_score // 10, 20)
        return min(score, 100)

    @property
    def verdict(self) -> str:
        if self.risk_score >= 70 or (self.vt_malicious >= 3 or self.misp_found):
            return "MALICIOUS"
        elif self.risk_score >= 30 or self.vt_malicious >= 1:
            return "SUSPICIOUS"
        return "CLEAN"


@dataclass
class EmailParseResult:
    sender: str
    reply_to: str
    subject: str
    urls: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    attachment_hashes: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# IOC Extraction
# ---------------------------------------------------------------------------

# Regex patterns
URL_PATTERN = re.compile(
    r'https?://[^\s<>"\']+|www\.[^\s<>"\']+',
    re.IGNORECASE
)
IP_PATTERN = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
)
DOMAIN_PATTERN = re.compile(
    r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
)
MD5_PATTERN = re.compile(r'\b[a-fA-F0-9]{32}\b')
SHA256_PATTERN = re.compile(r'\b[a-fA-F0-9]{64}\b')

# IPs to exclude from IOC extraction (RFC 1918 + loopback)
PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
]

# Domains to exclude (common benign infrastructure)
ALLOWLISTED_DOMAINS = {
    "microsoft.com", "google.com", "office.com", "outlook.com",
    "amazonaws.com", "cloudfront.net", "akamaiedge.net"
}


def is_private_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip in network for network in PRIVATE_RANGES)
    except ValueError:
        return False


def extract_iocs(email_content: str, email_headers: str = "") -> list[IOC]:
    """
    Extract and deduplicate IOCs from email body and headers.
    Returns a list of IOC objects ready for enrichment.
    """
    iocs = []
    seen = set()

    def add_ioc(value: str, ioc_type: str, source: str):
        normalized = value.lower().strip()
        if normalized not in seen:
            seen.add(normalized)
            iocs.append(IOC(value=normalized, ioc_type=ioc_type, source=source))

    full_content = email_content + "\n" + email_headers

    # Extract URLs
    for url in URL_PATTERN.findall(full_content):
        add_ioc(url, "url", "body" if url in email_content else "header")

    # Extract IPs (exclude private)
    for ip in IP_PATTERN.findall(full_content):
        if not is_private_ip(ip):
            add_ioc(ip, "ip", "body" if ip in email_content else "header")

    # Extract domains from URLs (exclude allowlisted)
    for domain in DOMAIN_PATTERN.findall(full_content):
        domain_lower = domain.lower()
        if not any(domain_lower.endswith(d) for d in ALLOWLISTED_DOMAINS):
            add_ioc(domain, "domain", "body")

    # Extract hashes
    for md5 in MD5_PATTERN.findall(full_content):
        add_ioc(md5, "md5", "attachment")
    for sha256 in SHA256_PATTERN.findall(full_content):
        add_ioc(sha256, "sha256", "attachment")

    return iocs


# ---------------------------------------------------------------------------
# Enrichment Aggregation
# ---------------------------------------------------------------------------

def aggregate_enrichment_results(
    ioc: IOC,
    vt_result: dict,
    misp_result: dict,
    socradar_result: dict
) -> IOC:
    """
    Populate an IOC object with enrichment results from multiple sources.
    Normalizes each vendor's response format into a common schema.
    """
    ioc.vt_malicious = vt_result.get("malicious", 0)
    ioc.misp_found = misp_result.get("found", False)
    ioc.socradar_score = socradar_result.get("risk_score", 0)
    return ioc


def triage_decision(iocs: list[IOC]) -> dict:
    """
    Compute overall email verdict from list of enriched IOCs.
    Returns verdict, confidence, and counts for SOAR routing.
    """
    if not iocs:
        return {"verdict": "CLEAN", "confidence": "HIGH", "reason": "No IOCs extracted"}

    malicious = [i for i in iocs if i.verdict == "MALICIOUS"]
    suspicious = [i for i in iocs if i.verdict == "SUSPICIOUS"]

    if malicious:
        return {
            "verdict": "MALICIOUS",
            "confidence": "HIGH",
            "malicious_count": len(malicious),
            "suspicious_count": len(suspicious),
            "top_iocs": [i.value for i in malicious[:5]],
            "reason": f"{len(malicious)} confirmed malicious IOC(s) found",
            "recommended_action": "QUARANTINE_AND_BLOCK"
        }
    elif suspicious:
        return {
            "verdict": "SUSPICIOUS",
            "confidence": "MEDIUM",
            "malicious_count": 0,
            "suspicious_count": len(suspicious),
            "top_iocs": [i.value for i in suspicious[:5]],
            "reason": f"{len(suspicious)} suspicious IOC(s) — analyst review required",
            "recommended_action": "ANALYST_REVIEW"
        }
    else:
        return {
            "verdict": "CLEAN",
            "confidence": "HIGH",
            "malicious_count": 0,
            "suspicious_count": 0,
            "reason": "All IOCs checked — no malicious indicators found",
            "recommended_action": "CLOSE_FALSE_POSITIVE"
        }


# ---------------------------------------------------------------------------
# Quarantine Decision Logic
# ---------------------------------------------------------------------------

def should_quarantine_org_wide(
    triage_result: dict,
    affected_mailbox_count: int,
    vip_targeted: bool = False
) -> dict:
    """
    Determines scope and urgency of quarantine action.
    Used to drive ProofPoint TRAP automation step in playbook.
    """
    if triage_result["verdict"] != "MALICIOUS":
        return {"quarantine": False, "reason": "Verdict is not MALICIOUS"}

    urgency = "IMMEDIATE" if vip_targeted or affected_mailbox_count > 100 else "STANDARD"

    return {
        "quarantine": True,
        "scope": "organization_wide",
        "urgency": urgency,
        "notify_recipients": True,
        "block_sender": True,
        "reason": triage_result["reason"],
        "estimated_mailboxes": affected_mailbox_count
    }


# ---------------------------------------------------------------------------
# Utility: Hash a file for attachment analysis
# ---------------------------------------------------------------------------

def hash_attachment(file_bytes: bytes) -> dict:
    """Returns MD5 and SHA256 hashes of an attachment for IOC lookup."""
    return {
        "md5": hashlib.md5(file_bytes).hexdigest(),
        "sha256": hashlib.sha256(file_bytes).hexdigest()
    }


# ---------------------------------------------------------------------------
# Example usage (for documentation / testing)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    sample_email_body = """
    Dear user, please verify your account at http://malicious-domain.xyz/login
    Your invoice is attached. Contact us at support@legitimate-looking.net
    IP seen in header: 203.0.113.42
    File hash: 44d88612fea8a8f36de82e1278abb02f
    """

    iocs = extract_iocs(sample_email_body)
    print(f"Extracted {len(iocs)} IOCs:")
    for ioc in iocs:
        print(f"  [{ioc.ioc_type.upper()}] {ioc.value} (source: {ioc.source})")

    # Simulate enrichment (in production these come from API calls)
    if iocs:
        iocs[0] = aggregate_enrichment_results(
            iocs[0],
            vt_result={"malicious": 5},
            misp_result={"found": True},
            socradar_result={"risk_score": 85}
        )

    decision = triage_decision(iocs)
    print(f"\nTriage verdict: {decision['verdict']} — {decision['reason']}")
    print(f"Recommended action: {decision.get('recommended_action')}")
