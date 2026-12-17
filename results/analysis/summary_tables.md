# Evaluation & Benchmark Summary

## 1. Detection Accuracy vs. Static Blocklist
- Evaluated samples: **32** intercepted DOM/API events

| Engine | Precision | Recall | F1-Score | FPR (Breakage) | TP / FP / TN / FN |
|---|---:|---:|---:|---:|---|
| **Privacy Heuristic Engine (Ours)** | 100.00% | 100.00% | 100.00% | 0.00% | 20 / 0 / 12 / 0 |
| Static EasyPrivacy Domain List | 100.00% | 80.00% | 88.89% | 0.00% | 16 / 0 / 12 / 4 |

## 2. Compliance Leakage Summary (Mean per Run)

| Mode | Consent State | Extension | Mean 3P Requests | Mean Tracking Cookies | Mean Total Leaks |
|---|---|---|---|---|---|
| CCPA | ACCEPT_ALL | ON | 2.67 | 0.33 | 3.00 |
| CCPA | BASELINE | ON | 2.00 | 0.00 | 2.00 |
| CCPA | REJECT_ALL | ON | 1.00 | 0.00 | 1.00 |
| GDPR | ACCEPT_ALL | OFF | 2.33 | 0.33 | 2.67 |
| GDPR | ACCEPT_ALL | ON | 2.33 | 0.33 | 2.67 |
| GDPR | BASELINE | OFF | 2.33 | 0.33 | 2.67 |
| GDPR | BASELINE | ON | 1.00 | 0.00 | 1.00 |
| GDPR | REJECT_ALL | OFF | 2.33 | 0.33 | 2.67 |
| GDPR | REJECT_ALL | ON | 1.00 | 0.00 | 1.00 |

## 3. Runtime Performance Overhead

| Configuration | Mean LCP/DCL (ms) | Mean TBT (ms) | Mean Script Time (ms) | Mean JS Heap (MB) |
|---|---:|---:|---:|---:|
| Engine OFF | 104.04 | 0.00 | 0.00 | 1.70 |
| Engine ON | 39.07 | 0.00 | 0.00 | 2.48 |
