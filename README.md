# Cloud Security Log Anomaly Detection (Python & BigQuery)

## Overview
An end-to-end threat detection pipeline that analyzes high-volume network and authentication telemetry to identify anomalous lateral movement, brute-force attempts, and suspicious data exfiltration patterns. Built to bridge classic SIEM alert triage with machine learning anomaly detection.

## Architecture & Tech Stack
* **Data Storage & Querying:** Google BigQuery (SQL)
* **Data Processing & ML:** Python (`Pandas`, `NumPy`, `Scikit-learn` – Isolation Forest & Random Forest)
* **Threat Mapping:** MITRE ATT&CK Framework (`T1110` Brute Force, `T1071` Application Layer Protocol, `T1041` Exfiltration Over C2 Channel)
* **Visualization:** Matplotlib, Seaborn, Looker Studio

## Key Analytical Workflow
1. **Log Ingestion & BigQuery SQL Filtering:** Aggregated raw authentication and flow logs to compute per-host baseline features (failed login velocity, unique destination IPs, outbound byte ratios).
2. **Handling Class Imbalance:** Addressed extreme rarity of malicious events (<1.5% of traffic) using unsupervised **Isolation Forest** scoring paired with stratified cross-validation to prevent target leakage.
3. **Alert Triage & False-Positive Reduction:** Tuned anomaly thresholds to surface high-confidence security alerts ranked by severity score for SOC investigation.

## How to Run
1. Open `anomaly_detection_pipeline.ipynb` in Google Colab or Jupyter Notebook.
2. Install dependencies: `pip install pandas numpy scikit-learn matplotlib seaborn`
3. Run all cells to generate synthetic/benchmark security telemetry, train the Isolation Forest detector, and output flagged anomalous sessions.
