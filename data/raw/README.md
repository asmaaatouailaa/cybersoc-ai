# Data Sources

This directory documents the external datasets used to build the CyberSOC knowledge graph.

Raw datasets are stored locally in `data/raw/` and excluded from Git. Only ingestion scripts and documentation are version-controlled.

## Data Sources

| Source | Official Repository / URL | Used For | License | Downloaded |
|---|---|---|---|---|
| MITRE ATT&CK Enterprise | [attack-stix-data](https://github.com/mitre-attack/attack-stix-data) | Techniques, groups, software, mitigations | MITRE Terms of Use | 2026-10-20 |
| CISA KEV | [kev-data](https://github.com/cisagov/kev-data) | Known exploited vulnerabilities (CVEs) | CC0 1.0 | 2026-10-28 |
| MITRE CWE 4.20 | [CWE Archive](https://cwe.mitre.org/data/archive.html) | Common software and hardware weaknesses | MITRE CWE Terms of Use | 2026-10-28 |
| SigmaHQ | [sigma](https://github.com/SigmaHQ/sigma) | SIEM detection rules | Detection Rule License (DRL) 1.1 |
| EVTX-ATTACK-SAMPLES | [Repository](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | Windows event logs for detection testing | GPL-3.0 | Pending |
| URLhaus | [URLhaus API](https://urlhaus.abuse.ch/api/) | Malicious URLs and malware distribution infrastructure | Check current abuse.ch terms | Pending |
| NVD CVE | [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | CVE descriptions, CVSS scores, CWE links (2023-2025, selected fields only) | NIST NVD API Terms of Use (public service, attribution requested) | 2026-11-5 |

## Not Yet Downloaded

- NVD CVE data: planned for Week 3. API access is free; an API key is optional but recommended for higher request limits.

## Download Instructions

Run these commands from the project root (`cybersoc-ai`).

### 1. MITRE ATT&CK Enterprise

```powershell
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json" -OutFile "data\raw\enterprise-attack.json"
```

### 2. CISA KEV

```powershell
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json" -OutFile "data\raw\kev.json"
```

### 3. MITRE CWE 4.20

Download the versioned XML archive from the [CWE Archive](https://cwe.mitre.org/data/archive.html), then extract it into `data/raw/cwe/`.

### 4. SigmaHQ

```powershell
git clone --depth 1 https://github.com/SigmaHQ/sigma.git data\raw\sigma
```

### 5. EVTX-ATTACK-SAMPLES

```powershell
git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git data\raw\evtx-attack-samples
```

### 6. URLhaus

Requires a free URLhaus Auth-Key.

```powershell
Invoke-WebRequest -Uri "https://urlhaus-api.abuse.ch/v2/files/exports/YOUR-AUTH-KEY-HERE/recent.csv" -OutFile "data\raw\urlhaus_recent.csv"
```

Replace the placeholder with your actual Auth-Key. Never commit API keys or credentials.

## Data Management

- Keep raw datasets under `data/raw/`.
- Do not commit downloaded datasets to Git.
- Record actual download dates and dataset versions.
- Preserve source attribution and applicable license notices.
- Avoid downloading URLhaus exports more frequently than once every five minutes.