import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier

# =========================
# COLUMN NAMES
# =========================
columns = [
"duration","protocol_type","service","flag","src_bytes","dst_bytes",
"land","wrong_fragment","urgent","hot","num_failed_logins",
"logged_in","num_compromised","root_shell","su_attempted",
"num_root","num_file_creations","num_shells","num_access_files",
"num_outbound_cmds","is_host_login","is_guest_login","count",
"srv_count","serror_rate","srv_serror_rate","rerror_rate",
"srv_rerror_rate","same_srv_rate","diff_srv_rate","srv_diff_host_rate",
"dst_host_count","dst_host_srv_count","dst_host_same_srv_rate",
"dst_host_diff_srv_rate","dst_host_same_src_port_rate",
"dst_host_srv_diff_host_rate","dst_host_serror_rate",
"dst_host_srv_serror_rate","dst_host_rerror_rate",
"dst_host_srv_rerror_rate","label","difficulty"
]

# =========================
# DATA MONITORING MODULE
# =========================
data = pd.read_csv("KDDTrain+.txt", names=columns)

# =========================
# PRE-PROCESSING MODULE
# =========================
data = data.drop("difficulty", axis=1)

# Convert label to binary
data["label"] = data["label"].apply(lambda x: "Attack" if x != "normal" else "Normal")

# =========================
# ENCODING (Feature Engineering)
# =========================
data = pd.get_dummies(data)

# =========================
# SPLIT DATA
# =========================
X = data.drop("label_Attack", axis=1)
y = data["label_Attack"]

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2)

# =========================
# INTRUSION DETECTION MODULE
# =========================
model = RandomForestClassifier()
model.fit(X_train, y_train)

# =========================
# PREDICTION MODULE
# =========================
pred = model.predict(X_test[:1])

# =========================
# VULNERABILITY MODULE (CVE ENGINE)
# =========================

# Simulated CVE database
cve_data = [
    {"software": "Apache", "version": "2.4.49", "cvss": 9.8},
    {"software": "OpenSSL", "version": "1.1.1", "cvss": 7.5}
]

# Simulated installed software
installed_software = [
    {"software": "Apache", "version": "2.4.49"},
    {"software": "MySQL", "version": "8.0"}
]

cvss_score = 0
vulnerability = "No vulnerability detected"

for app in installed_software:
    for cve in cve_data:
        if app["software"] == cve["software"] and app["version"] == cve["version"]:
            cvss_score = cve["cvss"]
            vulnerability = f"{app['software']} vulnerability detected (CVSS {cvss_score})"

# =========================
# ATTACK SCORING
# =========================
if pred[0] == 1:
    attack_score = 8   # Attack
else:
    attack_score = 0   # Normal

# =========================
# ASSET IMPORTANCE
# =========================
asset_importance = 8   # Example: Web Server

# =========================
# RISK ENGINE
# =========================
risk_score = (attack_score * 0.4) + (cvss_score * 0.4) + (asset_importance * 0.2)

if risk_score >= 8:
    risk = "CRITICAL"
elif risk_score >= 6:
    risk = "HIGH"
elif risk_score >= 4:
    risk = "MEDIUM"
else:
    risk = "LOW"

# =========================
# AUTOMATED RESPONSE MODULE
# =========================
if risk in ["HIGH", "CRITICAL"]:
    action = "Block traffic + Send Alert"
else:
    action = "Monitor"

# =========================
# FINAL OUTPUT
# =========================
result = {
    "Prediction": "Attack" if pred[0] == 1 else "Normal",
    "Vulnerability": vulnerability,
    "CVSS Score": cvss_score,
    "Risk Score": round(risk_score, 2),
    "Risk Level": risk,
    "Action": action
}

print(result)