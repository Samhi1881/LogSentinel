"""
visualize_results.py
----------------------
Generates plots summarising the anomaly detection results:
  1. Distribution of anomaly scores, normal vs flagged
  2. Scatter plot of request_count vs error_rate, coloured by anomaly flag
  3. Bar chart of top suspicious IPs by anomaly score

Saves all figures to results/.
"""

import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

sns.set_theme(style="whitegrid")


def main():
    df = pd.read_csv("results/scored_windows.csv")

    # 1. Anomaly score distribution
    plt.figure(figsize=(7, 4))
    sns.histplot(data=df, x="anomaly_score", hue="is_anomaly", bins=30, kde=True)
    plt.title("Anomaly Score Distribution (Isolation Forest)")
    plt.xlabel("Anomaly score (higher = more anomalous)")
    plt.tight_layout()
    plt.savefig("results/anomaly_score_distribution.png", dpi=150)
    plt.close()

    # 2. Request count vs error rate
    plt.figure(figsize=(7, 5))
    sns.scatterplot(
        data=df, x="request_count", y="error_rate",
        hue="is_anomaly", style="is_anomaly", s=60,
    )
    plt.title("Request Volume vs Error Rate by Anomaly Flag")
    plt.xlabel("Requests per minute (per IP)")
    plt.ylabel("Error rate (4xx/5xx fraction)")
    plt.tight_layout()
    plt.savefig("results/request_count_vs_error_rate.png", dpi=150)
    plt.close()

    # 3. Top suspicious IPs
    top = (
        df[df["is_anomaly"]]
        .groupby("ip")["anomaly_score"]
        .max()
        .sort_values(ascending=False)
        .head(10)
    )
    plt.figure(figsize=(7, 4))
    sns.barplot(x=top.values, y=top.index, orient="h", palette="rocket")
    plt.title("Top Flagged IPs by Anomaly Score")
    plt.xlabel("Anomaly score")
    plt.ylabel("Source IP")
    plt.tight_layout()
    plt.savefig("results/top_flagged_ips.png", dpi=150)
    plt.close()

    print("Saved plots to results/: ")
    print("  - anomaly_score_distribution.png")
    print("  - request_count_vs_error_rate.png")
    print("  - top_flagged_ips.png")


if __name__ == "__main__":
    main()
