# soar-playbooks

Production-grade **FortiSOAR automation playbook templates** for enterprise SOC operations, including Python helper scripts for core enrichment and decision logic. All playbooks are sanitized — no client-specific data, credentials, or environment identifiers.

These playbooks were developed and operationalized across 20,000+ endpoint environments, contributing to a **50% reduction in MTTD/MTTR** and **~85–95% automation rate** per incident type.

---

## Playbook Index

| Playbook | Use Case | Trigger | Automation Rate | MITRE TTPs |
|----------|----------|---------|----------------|------------|
| [`phishing-triage/`](#phishing-triage) | Email phishing detection, quarantine, IOC blocking | Alert (Phishing) | ~85% | T1566.001, T1566.002 |
| [`malware-containment/`](#malware-containment) | Host isolation, forensic collection, eradication | Alert (Malware) | ~90% | T1204, T1059, T1547 |
| [`ioc-enrichment/`](#ioc-enrichment) | Multi-source IOC enrichment and risk scoring | Sub-playbook / Manual | ~100% | T1071, T1566 |
| [`vuln-remediation/`](#vuln-remediation) | Qualys VMDR → Jira ticket routing, SLA enforcement | Scheduled (daily) | ~95% | — |

---

## Repository Structure

```
soar-playbooks/
├── playbooks/
│   ├── phishing-triage/
│   │   ├── phishing-triage-playbook.json       # FortiSOAR playbook definition
│   │   └── phishing_triage_helper.py           # IOC extraction + triage decision logic
│   ├── malware-containment/
│   │   └── malware-containment-playbook.json   # FortiSOAR playbook definition
│   ├── ioc-enrichment/
│   │   ├── ioc-enrichment-playbook.json        # Sub-playbook definition
│   │   └── ioc_risk_scorer.py                  # Weighted multi-source risk scoring
│   └── vuln-remediation/
│       └── vuln-remediation-playbook.json      # Scheduled Qualys → Jira automation
└── README.md
```

---

## Playbook Details

### Phishing Triage

**Flow:** Parse email → Extract IOCs → Enrich (VirusTotal + MISP + SOC Radar) → Verdict → Quarantine org-wide via ProofPoint TRAP → Block at Palo Alto → Update MISP

**Key design decisions:**
- Parallel enrichment across 3 sources to minimize triage time (target: under 5 minutes)
- Verdict routing: Confirmed Malicious → auto-quarantine + block; Suspicious → analyst task with pre-populated context; Clean → auto-close
- Retroactive mailbox remediation scoped to entire organization, not just the reporter

**Python helper** (`phishing_triage_helper.py`) handles IOC extraction with regex patterns for URLs, IPs, domains, and file hashes, private IP exclusion, allowlisting of known-good domains, and triage decision logic.

---

### Malware Containment

**Flow:** Enrich asset from CMDB → Approval gate for critical assets → Isolate via CrowdStrike → Collect forensics (parallel) → Kill processes → Remove persistence → Block C2 IOCs → Check lateral movement in SIEM → Open Jira recovery ticket

**Key design decisions:**
- Approval gate for Critical/High-criticality assets prevents accidental business disruption
- `maintain_edr_channel: true` on isolation preserves investigation capability post-containment
- Lateral movement check runs a KQL query in Sentinel to identify spread before recovery

---

### IOC Enrichment (Sub-Playbook)

**Flow:** Validate IOC → Parallel enrich (VT + MISP + OTX + SOC Radar + AbuseIPDB) → Weighted risk score → Update alert → Auto-block if malicious

**Designed as a reusable sub-playbook** called by phishing, malware, and manual analyst workflows.

**Risk scoring formula** (`ioc_risk_scorer.py`):

```
Risk Score = (VT score × 0.35) + (MISP score × 0.25) + (OTX score × 0.20)
           + (SOC Radar score × 0.15) + (AbuseIPDB score × 0.05)
```

Sample output:
```
IOC: 203.0.113.42
Risk Score: 87.3/100  |  Verdict: MALICIOUS
Flagged by: virustotal, misp, otx, socradar, abuseipdb

Source Breakdown:
  virustotal   ████████░░  82/100
  misp         █████████░  90/100
  otx          ████████░░  80/100
  socradar     ████████░░  88/100
  abuseipdb    █████████░  95/100
```

---

### Vulnerability Remediation

**Flow:** Pull Qualys VMDR results → Enrich with CISA KEV + ExploitDB → Risk-prioritize with SLA tiers → Create/update Jira tickets → Check SLA breaches → Escalate to managers → Update CISO dashboard

**SLA tiers:**

| Tier | CVSS | Condition | Remediation SLA |
|------|------|-----------|----------------|
| P1 Critical | 9.0+ | In CISA KEV | 3 days |
| P2 High | 7.0+ | — | 14 days |
| P3 Medium | 4.0+ | — | 30 days |
| P4 Low | <4.0 | — | 90 days |

This playbook tracked 500+ CVEs monthly and maintained a 90%+ P1 remediation rate across 20,000 endpoints.

---

## Integration Stack

| Category | Tools |
|----------|-------|
| SOAR | FortiSOAR 7.x |
| EDR | CrowdStrike Falcon, Cortex XDR |
| Email Security | ProofPoint TAP / TRAP |
| Threat Intel | MISP, AlienVault OTX, VirusTotal, SOC Radar |
| Firewall | Palo Alto Networks |
| Vuln Management | Qualys VMDR |
| SIEM | Microsoft Sentinel (Azure Log Analytics) |
| Ticketing | Jira |

---

## Running the Python Scripts

```bash
# IOC risk scorer — runs sample test cases
python playbooks/ioc-enrichment/ioc_risk_scorer.py

# Phishing triage helper — runs IOC extraction demo
python playbooks/phishing-triage/phishing_triage_helper.py
```

No external dependencies required for standalone execution. Production deployments use the FortiSOAR Python connector with environment-specific API credentials.

---

## Background

Playbooks developed and operationalized during 7 years of enterprise SOC operations. Key outcomes these playbooks contributed to: 50% MTTD/MTTR reduction, 40% phishing incident reduction, 90% critical CVE remediation rate. All templates sanitized for public sharing.

---

## Related Projects

- [`siem-detection-rules`](https://github.com/cybergirlApurva/siem-detection-rules) — KQL detection rules that feed alerts into these playbooks
- [`threat-intel-automation`](https://github.com/cybergirlApurva/threat-intel-automation) — MISP/OTX pipelines used by the IOC enrichment playbook
- [`security-automation-toolkit`](https://github.com/cybergirlApurva/security-automation-toolkit) — Python utilities including Qualys API wrapper

---

*Apurva Tiwari · [LinkedIn](https://linkedin.com/in/apurva-tiwari) · MS Cybersecurity, George Washington University*
