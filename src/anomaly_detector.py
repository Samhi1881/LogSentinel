"""
anomaly_detector.py
---------------------
Trains an unsupervised Isolation Forest on the behavioural features
extracted from access.log, and flags (ip, window) pairs that look
anomalous compared to the bulk of "normal" traffic.

This is intentionally unsupervised: in a real deployment you would not
have labelled attack data ahead of time. The ground-truth labels generated
by generate_logs.py are used only at the end to report how well the model
did -- they are NOT used for training.
"""

import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

FEATURE_COLUMNS = [
    "request_count",
    "unique_paths",
    "error_rate",
    "avg_request_interval",
    "post_ratio",
    "suspicious_token_count",
    "avg_path_length",
]


def main():
    df = pd.read_csv("data/features.csv")

    X = df[FEATURE_COLUMNS]
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=200,
        contamination=0.08,  # expect roughly ~8% of windows to be anomalous
        random_state=42,
    )
    df["anomaly_score"] = -model.fit(X_scaled).score_samples(X_scaled)  # higher = more anomalous
    df["is_anomaly"] = model.predict(X_scaled) == -1

    df_sorted = df.sort_values("anomaly_score", ascending=False)
    df_sorted.to_csv("results/scored_windows.csv", index=False)

    flagged = df_sorted[df_sorted["is_anomaly"]]
    print(f"Flagged {len(flagged)} / {len(df)} (ip, window) pairs as anomalous\n")

    print("Top flagged IPs (by max anomaly score):")
    top = (
        flagged.groupby("ip")["anomaly_score"]
        .max()
        .sort_values(ascending=False)
        .head(10)
    )
    for ip, score in top.items():
        sample = flagged[flagged["ip"] == ip].iloc[0]
        reasons = []
        if sample["error_rate"] > 0.5:
            reasons.append("high error rate")
        if sample["request_count"] > df["request_count"].quantile(0.9):
            reasons.append("high request volume")
        if sample["suspicious_token_count"] > 0:
            reasons.append("suspicious payload tokens")
        if sample["avg_request_interval"] < 1:
            reasons.append("very fast request rate (possible automation)")
        if sample["unique_paths"] > df["unique_paths"].quantile(0.9):
            reasons.append("broad path enumeration")
        reason_str = ", ".join(reasons) if reasons else "unusual combination of features"
        print(f"  {ip}\tscore={score:.3f}\t-> {reason_str}")

    # Evaluation against ground truth (only used here for reporting)
    try:
        gt = pd.read_csv("data/ground_truth.csv")
        flagged_ips = set(flagged["ip"].unique())
        gt_ips = set(gt["ip"].unique())
        detected = flagged_ips & gt_ips
        print(f"\nGround-truth attacker IPs: {len(gt_ips)}")
        print(f"Detected by model:         {len(detected)} / {len(gt_ips)}")
        for _, row in gt.iterrows():
            status = "DETECTED" if row["ip"] in flagged_ips else "missed"
            print(f"  {row['ip']} ({row['attack_type']}): {status}")
    except FileNotFoundError:
        pass


if __name__ == "__main__":
    main()
