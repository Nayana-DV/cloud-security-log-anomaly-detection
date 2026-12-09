import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, confusion_matrix

# 1. Generate realistic enterprise network & auth log telemetry
np.random.seed(42)
n_normal = 950
n_anomalous = 50

normal_logs = pd.DataFrame({
    "failed_logins_1h": np.random.poisson(lam=0.4, size=n_normal),
    "unique_dest_ips": np.random.poisson(lam=3.0, size=n_normal),
    "outbound_mb": np.random.gamma(shape=2.0, scale=5.0, size=n_normal),
    "off_hours_activity": np.random.binomial(1, 0.08, size=n_normal),
    "label": 0  # Benign baseline
})

attack_logs = pd.DataFrame({
    "failed_logins_1h": np.random.poisson(lam=14.0, size=n_anomalous),   # T1110 Brute Force
    "unique_dest_ips": np.random.poisson(lam=22.0, size=n_anomalous),    # T1046 Network Discovery
    "outbound_mb": np.random.gamma(shape=6.0, scale=35.0, size=n_anomalous), # T1041 Exfiltration
    "off_hours_activity": np.random.binomial(1, 0.75, size=n_anomalous),
    "label": 1  # Malicious anomaly
})

df = pd.concat([normal_logs, attack_logs], ignore_index=True).sample(frac=1, random_state=42)

# 2. Feature Engineering: Outbound-to-Connection Ratio
df["mb_per_dest_ip"] = df["outbound_mb"] / (df["unique_dest_ips"] + 1)

features = [
    "failed_logins_1h",
    "unique_dest_ips",
    "outbound_mb",
    "off_hours_activity",
    "mb_per_dest_ip"
]

# 3. Train Unsupervised Isolation Forest (ideal for imbalanced security logs)
model = IsolationForest(n_estimators=150, contamination=0.05, random_state=42)
df["raw_pred"] = model.fit_predict(df[features])
df["anomaly_score"] = -model.decision_function(df[features])  # Higher = more suspicious
df["predicted_alert"] = (df["raw_pred"] == -1).astype(int)

# 4. Evaluate Detection Performance
print("=== Security Anomaly Detection Report ===")
print(classification_report(df["label"], df["predicted_alert"], target_names=["Benign", "Threat"]))

# 5. Surface Top 5 Highest-Severity Alerts for SOC Triage
top_alerts = df[df["predicted_alert"] == 1].sort_values(by="anomaly_score", ascending=False).head(5)
print("\n=== Top 5 High-Priority Alerts for Investigation ===")
print(top_alerts[features + ["anomaly_score"]])
