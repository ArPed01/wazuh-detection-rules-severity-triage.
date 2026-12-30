# 🛡️ Severity Triage & Detection Rule Analysis in Wazuh SIEM

[![Versão em Português](https://img.shields.io/badge/Idioma-Portugu%C3%AAs-green.svg)](README.md)
![SIEM](https://img.shields.io/badge/SIEM-Wazuh-00a9e0.svg)
![Role](https://img.shields.io/badge/SOC-Analyst-critical.svg)
![Focus](https://img.shields.io/badge/Focus-Incident%20Triage-success.svg)

**Practical Lab:** Lab 03-C — Reading Detection Rules (CAJSOC / Acadi-TI)  
**Corporate Environment:** CorpBrasil S.A.  
**Tools:** Wazuh SIEM (`Threat Hunting` / `wazuh-alerts-*`), VirusTotal Integration  

---

## 🎯 Project Objective
Demonstrate a structured **SOC triage methodology for critical alerts (`rule.level: 15`)** within a corporate environment monitored by **Wazuh SIEM**. This case study covers reading detection rules, extracting Indicators of Compromise (IoCs), validating threats through threat intelligence (VirusTotal), and prioritizing incident response based on business impact.

---

## 📊 Monitoring Overview (Dashboard)
During a 24-hour review in the Wazuh **Threat Hunting** module, the environment recorded the following telemetry:

* **Total Events:** `412`
* **High-Severity Alerts (`rule.level >= 12`):** `77`
* **Authentication Failures / Successes:** `36` / `25`
* **Maximum-Severity Alerts (`rule.level: 15`):** `3`

---

## 🔍 Critical Alerts Identified (`rule.level: 15`)

Sorting events by maximum criticality (`rule.level: 15`) isolated **3 critical alerts** triggered between `20:19:35` and `20:27:35`:

| Timestamp | Rule ID | Level | Affected Host | Artifact / Path (IoC) | Detection & Enrichment |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `20:27:35` | **87105** | `15` | `CORP-WEB-01` | `/tmp/cache/libssl.so.1` | VirusTotal (`58/65` engines): `Linux.Rootkit.Umbreon` |
| `20:20:35` | **87105** | `15` | `CORP-WS-JSILVA` | `C:\Users\joao.silva\Downloads\invoice.exe` | VirusTotal (`65/71` engines): `WannaCry Ransomware` |
| `20:19:35` | **8000** | `15` | `CORP-WS-JSILVA` | Process / Disk | `Ransomware behavior detected: mass file encryption in progress` |

---

## 🧠 Technical Analysis & Incident Prioritization

> **Triage Challenge:** *Out of the 3 critical alerts identified, which one should be prioritized for immediate investigation and containment? Justify your decision considering the event type, affected host, and potential business impact on CorpBrasil S.A.*

### ✅ SOC Decision & Technical Rationale

Although all three alerts share the maximum severity score (`rule.level: 15`), a SOC analyst must break ties between simultaneous incidents by evaluating **speed of destruction**, **lateral movement capability**, and **asset criticality**:

### 1. Priority 1 (Immediate Containment) — Alerts `8000` & `87105` on `CORP-WS-JSILVA`
* **Event Type:** Active ransomware behavior (*mass file encryption in progress* — Rule `8000`), correlated with the malicious binary `invoice.exe` flagged as `WannaCry Ransomware` by `65/71` VirusTotal engines (Rule `87105`).
* **Affected Host:** Corporate workstation (`CORP-WS-JSILVA`).
* **Potential Impact:** **Immediate, destructive, and wormable impact**. In addition to actively encrypting corporate files in real time, *WannaCry* features self-propagating worm capabilities (exploiting SMBv1 / EternalBlue), putting the entire internal network of CorpBrasil S.A. at risk of rapid compromise.
* **Response Action (Playbook):** **Immediately isolate `CORP-WS-JSILVA` from the network (host quarantine)** before performing deep forensic analysis to halt lateral spread and prevent further data loss.

### 2. Priority 2 (Immediate Follow-Up) — Alert `87105` on `CORP-WEB-01`
* **Event Type:** Malicious shared library detected on Linux (`/tmp/cache/libssl.so.1`), identified by `58/65` VirusTotal engines as `Linux.Rootkit.Umbreon` (Rule `87105`).
* **Affected Host:** Web Server (`CORP-WEB-01`), a critical infrastructure asset supporting corporate web services.
* **Potential Impact:** A rootkit hooks system calls to conceal processes, files, and network connections, granting stealthy persistence and privileged (`root`) control to the threat actor. While not actively destroying files at this exact second, it fully compromises server integrity and requires forensic acquisition followed by a clean rebuild right after containing the ransomware outbreak.

---

## 📸 Investigation Evidence in Wazuh

### 1. Threat Hunting Dashboard (Overview — 412 total events / 77 alerts >= 12)
![Wazuh Dashboard](images/01-dashboard-threat-hunting.png)

### 2. High-Severity Events Listing (`rule.level >= 12` — 77 hits)
![Severity 12+ Events](images/02-events-level-12-plus.png)

### 3. Maximum-Severity Alerts Isolated (`rule.level: 15` — 3 hits)
![Level 15 Alerts](images/03-events-level-15.png)

### 4. Document Details — Rule `87105` (`CORP-WEB-01` | `Linux.Rootkit.Umbreon`)
![Rootkit Umbreon Details](images/04-details-87105-umbreon.png)

### 5. Document Details — Rule `87105` (`CORP-WS-JSILVA` | `WannaCry Ransomware`)
![WannaCry Details](images/05-details-87105-wannacry.png)

### 6. Document Details — Rule `8000` (`CORP-WS-JSILVA` | Active Mass File Encryption)
![Rule 8000 Details](images/06-details-8000-encryption.png)

---

## 🛠️ Skills Demonstrated
* Event navigation and filtering in **Wazuh SIEM (Threat Hunting)**.
* Correlating signature-based detections (`syscheck` + `virustotal`) with behavioral alerts (`ransomware`).
* Extracting and validating IoCs (file paths, hashes, and multi-engine threat intelligence).
* Risk-based SOC alert triage and incident response prioritization.
