# soar-playbooks

FortiSOAR automation playbook templates for common SOC use cases — phishing triage, malware containment, IOC enrichment, and vulnerability remediation tracking. Built as learning and portfolio projects; templates are sanitized and contain no client data or credentials.

---

## Playbook Index

| Playbook | Use Case | Trigger | MITRE TTPs |
|----------|----------|---------|------------|
| [`phishing-triage/`](#phishing-triage) | Email phishing triage and quarantine | Alert (Phishing) | T1566.001, T1566.002 |
| [`malware-containment/`](#malware-containment) | Host isolation and artifact collection | Alert (Malware) | T1204, T1059, T1547 |
| [`ioc-enrichment/`](#ioc-enrichment) | Multi-source IOC enrichment and risk scoring | Sub-playbook / Manual | T1071, T1566 |
| [`vuln-remediation/`](#vuln-remediation) | Vulnerability ticket routing and SLA tracking | Scheduled | — |

---

## Repository Structure

```
soar-playbooks/
├── playbooks/
│   ├── phishing-triage/
│   │   ├── phishing-triage-playbook.json
│   │   └── phishing_triage_helper.py
│   ├── malware-containment/
│   │   └── malware-containment-playbook.json
│   ├── ioc-enrichment/
│   │   ├── ioc-enrichment-playbook.json
│   │   └── ioc_risk_scorer.py
│   └── vuln-remediation/
│       └── vuln-remediation-playbook.json
└── README.md
```

---

## Playbook Details

### Phishing Triage

**Flow:** Parse email → Extract IOCs → Enrich (VirusTotal + MISP + threat intel) → Verdict → Quarantine → Block at perimeter → Update threat intel platform

The phishing triage helper (`phishing_triage_helper.py`) handles IOC extraction with regex patterns for URLs, IPs, domains, and file hashes, private IP exclusion, allowlisting of known-good domains, and triage decision logic.

---

### Malware Containment

**Flow:** Enrich asset → Approval gate for critical assets → Isolate host via EDR → Collect forensics → Kill malicious processes → Remove persistence → Block C2 indicators → Check for lateral movement → Open recovery ticket

Key design: approval gate for critical assets prevents accidental business disruption during automated containment.

---

### IOC Enrichment (Sub-Playbook)

**Flow:** Validate IOC → Parallel enrich (VT + MISP + OTX + commercial feeds) → Weighted risk score → Update alert → Auto-block if malicious

Designed as a reusable sub-playbook called by phishing, malware, and manual analyst workflows.

**Risk scoring formula** (`ioc_risk_scorer.py`):

```
Risk Score = (VT score × 0.35) + (MISP score × 0.25) + (OTX score × 0.20)
           + (commercial feed × 0.15) + (community score × 0.05)
```

Sample output:
```
IOC: 203.0.113.42
Risk Score: 87.3/100  |  Verdict: MALICIOUS
Flagged by: virustotal, misp, otx

Source Breakdown:
  virustotal   ████████░░  82/100
  misp         █████████░  90/100
  otx          ████████░░  80/100
```

---

### Vulnerability Remediation

**Flow:** Pull scan results → Enrich with exploit availability → Risk-prioritize with SLA tiers → Create/update tickets → Check SLA breaches → Escalate → Update dashboard

**SLA tiers:**

| Tier | CVSS | Remediation SLA |
|------|------|----------------|
| P1 Critical | 9.0+ | 3 days |
| P2 High | 7.0+ | 14 days |
| P3 Medium | 4.0+ | 30 days |
| P4 Low | <4.0 | 90 days |

---

## Integration Stack

Playbook templates are written for FortiSOAR but the connector logic is portable to other SOAR platforms (XSOAR, Splunk SOAR). Integration examples reference common enterprise security tooling — swap connectors to match your environment.

| Category | Example Tools |
|----------|--------------|
| SOAR | FortiSOAR, XSOAR, Splunk SOAR |
| EDR | CrowdStrike Falcon, Cortex XDR, Defender for Endpoint |
| Email Security | ProofPoint, Mimecast |
| Threat Intel | MISP, AlienVault OTX, VirusTotal |
| Firewall | Palo Alto, Fortinet |
| Vuln Management | Qualys VMDR, Tenable |
| Ticketing | Jira, ServiceNow |

---

## Running the Python Scripts

```bash
# IOC risk scorer — runs sample test cases
python playbooks/ioc-enrichment/ioc_risk_scorer.py

# Phishing triage helper — runs IOC extraction demo
python playbooks/phishing-triage/phishing_triage_helper.py
```

No external dependencies required for standalone execution.

---

## Related Projects

- [`siem-detection-rules`](https://github.com/cybergirlApurva/siem-detection-rules) — KQL detection rules that feed alerts into these playbooks
- [`threat-intel-automation`](https://github.com/cybergirlApurva/threat-intel-automation) — MISP/OTX pipelines used by the IOC enrichment playbook
- [`security-automation-toolkit`](https://github.com/cybergirlApurva/security-automation-toolkit) — Python utilities including Qualys API wrapper

---

*Apurva Tiwari · [LinkedIn](https://linkedin.com/in/apurva-tiwari) · MS Cybersecurity, George Washington University*
