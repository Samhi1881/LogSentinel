# LogSentinel — ML-Based Web Attack Anomaly Detector

LogSentinel is a lightweight, unsupervised machine learning tool that analyzes
web server access logs and flags suspicious traffic patterns — including
**brute-force login attempts**, **SQL injection probing**, **directory
traversal attempts**, and **automated scanner sweeps** — without relying on
hand-written signatures or rule lists.

It's built around a simple idea: attackers *behave* differently from normal
users, even before a single attack succeeds. By extracting behavioural
features from access logs (request rate, error rate, path diversity,
suspicious-token frequency, etc.) and feeding them into an **Isolation
Forest**, LogSentinel can surface anomalous source IPs for further
investigation — a useful first triage step for SOC analysts or as a
lightweight addition to a detection pipeline.

## How it works

```
access.log → feature_extraction.py → features.csv → anomaly_detector.py → scored_windows.csv
```

1. **`generate_logs.py`** — generates a synthetic Combined Log Format access
   log containing normal browsing traffic plus four injected attack
   scenarios (brute force, SQLi probing, path traversal, scanner sweep).
   *(Swap this for your own real access logs in production.)*

2. **`feature_extraction.py`** — parses the log and computes behavioural
   features per `(source IP, 1-minute window)`:
   - request count
   - number of unique paths requested
   - error rate (4xx/5xx fraction)
   - average time between requests
   - POST request ratio
   - count of known suspicious-payload tokens (SQLi/XSS/traversal signatures)
   - average path/query length

3. **`anomaly_detector.py`** — scales features and trains an
   **Isolation Forest** to score each `(IP, window)` pair. The model is
   **fully unsupervised** — it never sees attack labels during training.
   It then generates human-readable reasons for each flag (e.g. *"high
   error rate, broad path enumeration"*).

4. **`visualize_results.py`** — produces plots showing the anomaly score
   distribution and which IPs were flagged.

## Results on the included synthetic dataset

Running the pipeline on the bundled synthetic log:

```
Flagged 11 / 130 (ip, window) pairs as anomalous

Ground-truth attacker IPs: 4
Detected by model:         4 / 4
  203.0.113.250 (brute_force):    DETECTED
  198.51.100.106 (sqli_probe):    DETECTED
  192.0.2.82 (path_traversal):    DETECTED
  203.0.113.212 (scanner_sweep):  DETECTED
```

All four injected attack patterns were correctly surfaced as top anomalies,
with zero prior knowledge of what an "attack" looks like — the model only
knows that these IPs behave very differently from the 40 simulated normal
users.

![Top flagged IPs](results/top_flagged_ips.png)
![Anomaly score distribution](results/anomaly_score_distribution.png)
![Request count vs error rate](results/request_count_vs_error_rate.png)

## Usage

```bash
pip install -r requirements.txt

# 1. Generate a synthetic log (or replace data/access.log with a real one)
python3 src/generate_logs.py

# 2. Extract behavioural features
python3 src/feature_extraction.py

# 3. Run anomaly detection
python3 src/anomaly_detector.py

# 4. Generate plots
python3 src/visualize_results.py
```

## Using real logs

To run this against real Apache/Nginx access logs (Combined Log Format),
just point `feature_extraction.py` at your log file — no other code changes
needed. Note that `data/ground_truth.csv` is only used for *evaluating*
results on the synthetic dataset and is not required for real data.

## Why this approach

Traditional WAFs and IDS systems rely heavily on signature matching, which
struggles against novel or obfuscated attacks. Behavioural anomaly detection
complements signatures by catching *anything that looks statistically
unusual* — including zero-day scanning behaviour, slow-and-low brute force,
or attacks that don't match any known signature yet.

This project is a proof-of-concept exploring how techniques from anomaly
detection / multimodal ML pipelines (my background) can be applied to
security log analysis — an area I'm actively building hands-on skills in
through CTFs and bug bounty practice.

## Future work

- Real-time streaming detection (Kafka / log-tailing)
- Per-endpoint baselines instead of global feature scaling
- Integration with SIEM tools (Splunk / ELK) via simple exporters
- Supervised fine-tuning once labelled incident data is available

## Disclaimer

This project is for **educational and defensive security research only**.
All logs are synthetically generated; no real systems, users, or data are
involved. The suspicious-token list is used purely for *detection and
counting* in log analysis and does not constitute or enable any attack.

## Author

Gorantla Samhitha — [LinkedIn](https://www.linkedin.com/in/samhitha-gorantla-47a1a0307/)
