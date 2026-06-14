# Detecting Web Attacks Without Signatures: Building an ML-Based Log Anomaly Detector

Most intrusion detection still leans heavily on signatures — a rule says
"if this request contains `UNION SELECT`, flag it." That works until an
attacker changes a single character. I wanted to explore a different
question: **can we flag attacks just by how an IP *behaves*, without
knowing what an attack looks like in advance?**

That question turned into LogSentinel, a small open-source project that
applies unsupervised machine learning to web server access logs.

## The idea

Attackers tend to look different from regular visitors *behaviourally*,
even before any single request is obviously malicious:

- A brute-force login script hits `/login` dozens of times a second.
- A SQL injection scanner sends many requests with a high error rate,
  often from automated tools with telltale user-agents.
- A directory-traversal probe requests paths that don't exist on any
  normal site (`/../../../../etc/passwd`).
- A vulnerability scanner sweeps through dozens of common admin/config
  paths in seconds, mostly hitting 404s.

None of these require reading the *content* of a request to be suspicious —
the *pattern* of requests is already unusual.

## Approach

I built a small pipeline:

1. **Feature extraction** — for every `(source IP, 1-minute window)`, I
   compute seven behavioural features: request count, number of unique
   paths, error rate, average time between requests, POST ratio, count of
   known suspicious tokens, and average path length.

2. **Isolation Forest** — an unsupervised anomaly detection algorithm that
   isolates "different" data points by how few random splits it takes to
   separate them from the rest. Points that get isolated quickly (i.e.
   they're easy to tell apart from the bulk of normal traffic) get a high
   anomaly score.

3. **Human-readable explanations** — rather than just outputting a score,
   the tool checks which features pushed a window's score up (e.g. "high
   error rate, broad path enumeration") so an analyst doesn't have to
   reverse-engineer *why* something was flagged.

## Results

To validate the approach, I generated a synthetic access log with 40
simulated normal users browsing a site, plus four injected attack
scenarios: a brute-force login attempt, a SQL injection probe, a directory
traversal scan, and a vulnerability scanner sweep — none of which the
model was told about in advance.

The Isolation Forest flagged 11 out of 130 (IP, window) combinations as
anomalous — and **all four injected attackers were among them**, each
correctly explained:

- Brute-force IP → flagged for *high error rate + high request volume*
- SQLi probe IP → flagged for *suspicious payload tokens + fast request rate*
- Traversal probe IP → flagged for *high error rate, fast automated requests*
- Scanner sweep IP → flagged for *broad path enumeration + high volume*

## What I learned

A few things stood out while building this:

- **Behavioural features generalize better than signatures.** The model
  never saw `UNION SELECT` as a "rule" — it just noticed that requests
  containing such tokens correlated with bursty, high-error-rate traffic,
  which is unusual regardless of the specific payload.
- **Isolation Forest is a great first pass.** It's fast, doesn't need
  labelled data, and the `contamination` parameter gives a simple knob for
  how aggressive the flagging should be.
- **Explainability matters.** A raw anomaly score is useless to an analyst
  without context — pairing it with "why" (which features were unusual)
  makes the output actionable.

## What's next

This is a proof-of-concept, not a production WAF replacement. Next steps
I'm exploring:

- Testing against real (anonymized) access logs from a personal project
- Per-endpoint baselines, since "normal" traffic to `/api/checkout` looks
  very different from `/static/style.css`
- Streaming/real-time scoring instead of batch analysis

The full code is on GitHub: *[link to repo]* — feedback and PRs welcome,
especially from anyone with hands-on SOC/detection-engineering experience
who can point out where this approach would fall over in practice.

---

*I'm a CS (AI) undergrad exploring the intersection of ML and security —
currently building up hands-on experience through CTFs and bug bounty
practice. If you work in detection engineering and have thoughts on this
approach, I'd love to hear them.*
