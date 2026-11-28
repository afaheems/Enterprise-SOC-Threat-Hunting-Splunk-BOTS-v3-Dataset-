# 🕵️‍♂️ Enterprise SOC Threat Hunting: Splunk Boss of the SOC (BOTS) v3 - https://github.com/splunk/botsv3

Name: Ahmad Faheem bin Sharifudin

A self-directed, hands-on threat hunting and incident response project built through independent study. Using a standalone deployment of Splunk Enterprise, I investigated simulated real-world security incidents within the official [Splunk Boss of the SOC (BOTS) v3](https://github.com/splunk/botsv3) dataset.

I initiated this self-study lab to bridge the gap between academic theory and practical Security Operations Center (SOC) workflows—specifically focusing on log ingestion, parsing, and correlating over 500,000 active security, network, and host events to reconstruct cyberattack lifecycles.

A hands-on threat hunting and incident response portfolio project utilizing a standalone deployment of **Splunk Enterprise** to investigate security incidents within the official **Splunk Boss of the SOC (BOTS) v3** dataset.

This project covers the ingestion, parsing, and correlation of over 500,000 active security, network, and host events, utilizing custom dashboards and automated alerting triggers to simulate the workflow of an active Security Operations Center (SOC).

---

 📌 Project Overview
The objective of this project was to simulate the role of a Tier 1/2 SOC Analyst responding to active threats against a fictional organization (*Frothly*). By querying diverse enterprise data streams, I developed analytical pipelines to:
1. **Trace Malicious Outbound Traffic:** Detect potential data exfiltration and external command-and-control (C2) beaconing patterns.
2. **Audit Host & Network Activities:** Map out the exact timelines of attacker movements, compromised assets, and malicious network traffic flows.
3. **Design Visual Security Intelligence:** Consolidate active threat hunts into real-time monitoring dashboards.
4. **Deploy Threshold-Based Alerts:** Configure automated alerting mechanisms to notify analysts of active system anomalies.

---

📊 Security Operations Visualizations

1. Enterprise SOC Monitoring Dashboard
*Created custom dashboard panels to visualize incoming network anomalies and monitor active HTTP requests to detect web-based attacks in real-time:*
![Splunk BOTS v3 Ingestion](screenshots/data_ingestion.png)

2. Incident Alerting & Network Diagnostics
*Consolidated search aggregates tracking UDP traffic spikes to identify potential data exfiltration channels:*
![Anomalous Outbound Traffic](screenshots/malicious_traffic.png)

---

🛠️ Tech Stack & SOC Skills
* **SIEM Platform:** Splunk Enterprise (Standalone Instance)
* **Dataset:** Official Splunk Boss of the SOC (BOTS) v3 (CTF Dataset)
* **Query Language:** Splunk SPL (Search Processing Language)
* **Data Sources Investigated:** Network Flow Logs (`stream:ip`), Web Proxy Logs (`stream:http`), Host Windows Event Logs (`WinEventLog`).
* **Core Competencies:** Log correlation, threat hunting, custom dashboard building, threshold alerting, and incident reconstruction.

---

🔍 Featured Threat Hunting Queries (SPL)

1. Unified Dataset Audit
*Verifies active data distribution and indexing volume across ingested endpoint and network sources:*
```spl
index=botsv3 | stats count by sourcetype, host | sort - count

 2. Hunting Web Server Anomalies (Configured as a Real-Time Dashboard Panel)
Isolates web-based attack patterns against the organization's public infrastructure by auditing network HTTP requests, response status codes, and source IPs:

 spl

 index=botsv3 sourcetype="stream:http"
| stats count by src_ip, dest_ip, uri, status
| sort - count

 3. Outbound Data Exfiltration Alert Query (Saved as an Automated Alert)
An analytical search configured as an automated, threshold-based alert trigger. This query identifies external destination IPs absorbing anomalous volumes of outbound data packets (indicative of active data exfiltration):

 spl

 index=botsv3 sourcetype="stream:ip" protocol=udp
| stats sum(packets_in) as Total_In, sum(packets_out) as Total_Out by src_ip, dest_ip
| eval Total_Traffic = Total_In + Total_Out
| where Total_Traffic > 50000
| sort - Total_Traffic