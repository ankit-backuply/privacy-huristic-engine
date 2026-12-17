#!/usr/bin/env python3
"""
Module C: Data Analysis & Benchmarking Script
Compares the Privacy Heuristic Engine's runtime decisions against ground-truth
labels and a static EasyPrivacy-style domain baseline, computing:
  1. Detection Metrics: Precision, Recall, F1-Score, Confusion Matrix
  2. False Positive Rate (Site Breakage % on essential/first-party resources)
  3. Compliance Leakage Rate in BASELINE and REJECT_ALL states (ext ON vs OFF)
  4. Performance Overhead (LCP, TBT, Script Duration, Heap Memory)

Generates thesis-ready PNG charts and Markdown/JSON summary tables in results/analysis/.
"""

import argparse
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)


def load_easyprivacy_domains(path: Path) -> List[str]:
    if not path.exists():
        return []
    domains: List[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        clean = line.strip().lower()
        if clean and not clean.startswith("#"):
            domains.append(clean)
    return domains


def match_ground_truth(entry: Dict[str, Any], gt_df: pd.DataFrame) -> Optional[pd.Series]:
    domain = str(entry.get("targetDomain", "")).lower()
    surface = str(entry.get("surface", ""))
    target_url = str(entry.get("targetUrl", ""))
    signals_text = " ".join(str(s.get("evidence", "")) for s in entry.get("signals", []))
    haystack = f"{target_url} {signals_text}".lower()

    candidates = gt_df[gt_df["surface"] == surface]
    for _, row in candidates.iterrows():
        gt_dom = str(row["target_domain"]).lower()
        substr = str(row["path_substring"]).lower()
        if (gt_dom == domain or gt_dom in domain) and substr in haystack:
            return row
    return None


def easyprivacy_predict(target_domain: str, ep_domains: List[str]) -> int:
    dom = target_domain.lower()
    return int(any(dom == ep or dom.endswith(f".{ep}") for ep in ep_domains))


def compute_detection_benchmark(
    summary: Dict[str, Any],
    root_dir: Path,
    gt_df: pd.DataFrame,
    ep_domains: List[str],
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []

    for run in summary.get("runs", []):
        if not run.get("extensionEnabled"):
            continue
        # Evaluate detection accuracy under GDPR non-consent states (BASELINE / REJECT_ALL)
        if run.get("mode") != "GDPR" or run.get("consentState") == "ACCEPT_ALL":
            continue
        audit_rel = run.get("auditFile")
        if not audit_rel:
            continue
        audit_path = root_dir / audit_rel
        if not audit_path.exists():
            continue

        audit_data = json.loads(audit_path.read_text(encoding="utf-8"))
        for entry in audit_data.get("entries", []):
            gt_row = match_ground_truth(entry, gt_df)
            if gt_row is None:
                continue
            y_true = int(gt_row["is_tracker"])
            y_pred_phe = int(entry.get("actionTaken") in ("BLOCKED", "NEUTRALIZED"))
            y_pred_ep = easyprivacy_predict(str(entry.get("targetDomain", "")), ep_domains)
            rows.append(
                {
                    "runId": run["runId"],
                    "targetId": run["targetId"],
                    "consentState": run["consentState"],
                    "surface": entry.get("surface"),
                    "targetDomain": entry.get("targetDomain"),
                    "riskScore": entry.get("riskScore", 0),
                    "y_true": y_true,
                    "y_pred_phe": y_pred_phe,
                    "y_pred_ep": y_pred_ep,
                    "ground_truth_label": gt_row["ground_truth_label"],
                }
            )

    eval_df = pd.DataFrame(rows)
    if eval_df.empty:
        return eval_df, {}

    y_true = eval_df["y_true"].values
    y_phe = eval_df["y_pred_phe"].values
    y_ep = eval_df["y_pred_ep"].values

    def metrics_dict(y_hat: np.ndarray) -> Dict[str, Any]:
        cm = confusion_matrix(y_true, y_hat, labels=[0, 1])
        tn, fp, fn, tp = cm.ravel()
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        return {
            "precision": round(float(precision_score(y_true, y_hat, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true, y_hat, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_true, y_hat, zero_division=0)), 4),
            "false_positive_rate": round(fpr, 4),
            "tp": int(tp),
            "fp": int(fp),
            "tn": int(tn),
            "fn": int(fn),
            "confusion_matrix": cm.tolist(),
        }

    return eval_df, {
        "sample_count": int(len(eval_df)),
        "phe": metrics_dict(y_phe),
        "easyprivacy_static": metrics_dict(y_ep),
    }


def is_unauthorized_har_request(entry: Dict[str, Any], fp_origin: str) -> bool:
    url = str(entry.get("request", {}).get("url", ""))
    if not url or url.startswith("chrome-extension://"):
        return False
    # Requests leaving first-party origin or hitting tracking endpoints
    if fp_origin and not url.startswith(fp_origin):
        return True
    return False


def is_tracking_cookie(cookie: Dict[str, Any]) -> bool:
    name = str(cookie.get("name", "")).lower()
    return name.startswith(("_ga", "_gid", "_fbp", "_fbc", "uid", "visitor"))


def compute_leakage_and_performance(
    summary: Dict[str, Any], root_dir: Path
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    fp_origin = str(summary.get("firstPartyOrigin", ""))
    leakage_rows: List[Dict[str, Any]] = []
    perf_rows: List[Dict[str, Any]] = []

    for run in summary.get("runs", []):
        har_path = root_dir / run["harFile"]
        cookies_path = root_dir / run["cookiesFile"]

        tp_requests = 0
        if har_path.exists():
            har = json.loads(har_path.read_text(encoding="utf-8"))
            for entry in har.get("log", {}).get("entries", []):
                if is_unauthorized_har_request(entry, fp_origin):
                    tp_requests += 1

        tracking_cookies = 0
        if cookies_path.exists():
            cookies = json.loads(cookies_path.read_text(encoding="utf-8"))
            tracking_cookies = sum(1 for c in cookies if is_tracking_cookie(c))

        total_leaks = tp_requests + tracking_cookies
        leakage_rows.append(
            {
                "runId": run["runId"],
                "targetId": run["targetId"],
                "mode": run["mode"],
                "consentState": run["consentState"],
                "extensionEnabled": run["extensionEnabled"],
                "thirdPartyRequests": tp_requests,
                "trackingCookiesSet": tracking_cookies,
                "totalLeakageEvents": total_leaks,
            }
        )

        perf = run.get("perf", {})
        lcp_or_dcl = perf.get("lcpMs")
        if lcp_or_dcl is None:
            lcp_or_dcl = perf.get("domContentLoadedMs") or 0.0
        perf_rows.append(
            {
                "runId": run["runId"],
                "targetId": run["targetId"],
                "mode": run["mode"],
                "consentState": run["consentState"],
                "extensionEnabled": "Engine ON" if run["extensionEnabled"] else "Engine OFF",
                "lcpMs": float(lcp_or_dcl),
                "tbtMs": float(perf.get("tbtMs") or 0.0),
                "scriptDurationMs": float(perf.get("scriptDurationMs") or 0.0),
                "jsHeapUsedMB": round(float(perf.get("jsHeapUsedBytes") or 0.0) / (1024 * 1024), 3),
            }
        )

    return pd.DataFrame(leakage_rows), pd.DataFrame(perf_rows)


def plot_confusion_matrices(bench: Dict[str, Any], out_dir: Path) -> None:
    if not bench:
        return
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.2), dpi=200)
    configs = [
        ("Privacy Heuristic Engine (Ours)", np.array(bench["phe"]["confusion_matrix"])),
        ("Static EasyPrivacy Domain List", np.array(bench["easyprivacy_static"]["confusion_matrix"])),
    ]
    labels = ["Essential (0)", "Tracker (1)"]

    for ax, (title, cm) in zip(axes, configs):
        im = ax.imshow(cm, interpolation="nearest", cmap=plt.cm.Blues)
        ax.set_title(title, fontsize=11, fontweight="bold", pad=10)
        tick_marks = np.arange(len(labels))
        ax.set_xticks(tick_marks)
        ax.set_yticks(tick_marks)
        ax.set_xticklabels(labels, fontsize=9)
        ax.set_yticklabels(labels, fontsize=9)
        ax.set_ylabel("Ground Truth", fontsize=10)
        ax.set_xlabel("Predicted", fontsize=10)

        thresh = cm.max() / 2.0 if cm.max() > 0 else 0.5
        for i in range(cm.shape[0]):
            for j in range(cm.shape[1]):
                ax.text(
                    j,
                    i,
                    format(cm[i, j], "d"),
                    ha="center",
                    va="center",
                    fontsize=12,
                    fontweight="bold",
                    color="white" if cm[i, j] > thresh else "black",
                )
        fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)

    plt.tight_layout()
    plt.savefig(out_dir / "confusion_matrix.png")
    plt.close(fig)


def plot_detection_metrics(bench: Dict[str, Any], out_dir: Path) -> None:
    if not bench:
        return
    metrics = ["precision", "recall", "f1_score", "false_positive_rate"]
    display_names = ["Precision", "Recall", "F1-Score", "FPR (Breakage)"]
    phe_vals = [bench["phe"][m] * 100 for m in metrics]
    ep_vals = [bench["easyprivacy_static"][m] * 100 for m in metrics]

    x = np.arange(len(display_names))
    width = 0.35

    fig, ax = plt.subplots(figsize=(8.5, 4.8), dpi=200)
    b1 = ax.bar(x - width / 2, phe_vals, width, label="Heuristic Engine (Ours)", color="#2563eb")
    b2 = ax.bar(x + width / 2, ep_vals, width, label="Static EasyPrivacy List", color="#94a3b8")

    ax.set_ylabel("Percentage (%)", fontsize=10)
    ax.set_title("Tracker Detection Accuracy vs. Site Breakage (FPR)", fontsize=12, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(display_names, fontsize=10)
    ax.set_ylim(0, 115)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(frameon=True)

    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.1f}%",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )

    plt.tight_layout()
    plt.savefig(out_dir / "detection_metrics.png")
    plt.close(fig)


def plot_compliance_leakage(leak_df: pd.DataFrame, out_dir: Path) -> None:
    if leak_df.empty:
        return
    subset = leak_df[leak_df["consentState"].isin(["BASELINE", "REJECT_ALL"])].copy()
    if subset.empty:
        return

    subset["Engine"] = subset["extensionEnabled"].map({True: "Engine ON", False: "Engine OFF"})
    grouped = (
        subset.groupby(["mode", "consentState", "Engine"])["totalLeakageEvents"]
        .mean()
        .reset_index()
    )

    labels = [f"{r['mode']} / {r['consentState']}" for _, r in grouped[grouped["Engine"] == "Engine ON"].iterrows()]
    on_vals = grouped[grouped["Engine"] == "Engine ON"]["totalLeakageEvents"].values

    off_lookup = {
        r["consentState"]: r["totalLeakageEvents"]
        for _, r in grouped[grouped["Engine"] == "Engine OFF"].iterrows()
    }
    off_vals = [
        off_lookup.get(r["consentState"], 0.0)
        for _, r in grouped[grouped["Engine"] == "Engine ON"].iterrows()
    ]

    x = np.arange(len(labels))
    width = 0.35

    fig, ax = plt.subplots(figsize=(8.5, 4.8), dpi=200)
    b1 = ax.bar(x - width / 2, off_vals, width, label="Baseline Browser (Engine OFF)", color="#ef4444")
    b2 = ax.bar(x + width / 2, on_vals, width, label="Protected Browser (Engine ON)", color="#10b981")

    ax.set_ylabel("Mean Unauthorized Requests + Tracking Cookies", fontsize=10)
    ax.set_title("Compliance Leakage in Non-Consent States (BASELINE & REJECT_ALL)", fontsize=11.5, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=9)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend()

    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.1f}",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )

    plt.tight_layout()
    plt.savefig(out_dir / "compliance_leakage.png")
    plt.close(fig)


def plot_performance_overhead(perf_df: pd.DataFrame, out_dir: Path) -> None:
    if perf_df.empty:
        return
    fig, axes = plt.subplots(1, 2, figsize=(10.5, 4.5), dpi=200)

    for ax, metric, title, ylabel in [
        (axes[0], "lcpMs", "Largest Contentful Paint / DCL (ms)", "Milliseconds (ms)"),
        (axes[1], "tbtMs", "Total Blocking Time (ms)", "Milliseconds (ms)"),
    ]:
        off_vals = perf_df[perf_df["extensionEnabled"] == "Engine OFF"][metric].values
        on_vals = perf_df[perf_df["extensionEnabled"] == "Engine ON"][metric].values
        ax.boxplot([off_vals, on_vals], tick_labels=["Engine OFF", "Engine ON"], patch_artist=True)
        ax.set_title(title, fontsize=11, fontweight="bold")
        ax.set_ylabel(ylabel, fontsize=10)
        ax.grid(axis="y", linestyle="--", alpha=0.4)

    plt.tight_layout()
    plt.savefig(out_dir / "performance_overhead.png")
    plt.close(fig)


def write_markdown_report(
    bench: Dict[str, Any],
    leak_df: pd.DataFrame,
    perf_df: pd.DataFrame,
    out_dir: Path,
) -> None:
    lines: List[str] = [
        "# Evaluation & Benchmark Summary",
        "",
        "## 1. Detection Accuracy vs. Static Blocklist",
    ]
    if bench:
        phe = bench["phe"]
        ep = bench["easyprivacy_static"]
        lines.extend(
            [
                f"- Evaluated samples: **{bench['sample_count']}** intercepted DOM/API events",
                "",
                "| Engine | Precision | Recall | F1-Score | FPR (Breakage) | TP / FP / TN / FN |",
                "|---|---:|---:|---:|---:|---|",
                f"| **Privacy Heuristic Engine (Ours)** | {phe['precision']*100:.2f}% | {phe['recall']*100:.2f}% | {phe['f1_score']*100:.2f}% | {phe['false_positive_rate']*100:.2f}% | {phe['tp']} / {phe['fp']} / {phe['tn']} / {phe['fn']} |",
                f"| Static EasyPrivacy Domain List | {ep['precision']*100:.2f}% | {ep['recall']*100:.2f}% | {ep['f1_score']*100:.2f}% | {ep['false_positive_rate']*100:.2f}% | {ep['tp']} / {ep['fp']} / {ep['tn']} / {ep['fn']} |",
                "",
            ]
        )

    if not leak_df.empty:
        lines.extend(["## 2. Compliance Leakage Summary (Mean per Run)", ""])
        leak_summary = (
            leak_df.groupby(["mode", "consentState", "extensionEnabled"])[
                ["thirdPartyRequests", "trackingCookiesSet", "totalLeakageEvents"]
            ]
            .mean()
            .reset_index()
        )
        lines.append("| Mode | Consent State | Extension | Mean 3P Requests | Mean Tracking Cookies | Mean Total Leaks |")
        lines.append("|---|---|---|---|---|---|")
        for _, r in leak_summary.iterrows():
            lines.append(
                f"| {r['mode']} | {r['consentState']} | {'ON' if r['extensionEnabled'] else 'OFF'} | "
                f"{r['thirdPartyRequests']:.2f} | {r['trackingCookiesSet']:.2f} | {r['totalLeakageEvents']:.2f} |"
            )
        lines.append("")

    if not perf_df.empty:
        lines.extend(["## 3. Runtime Performance Overhead", ""])
        perf_summary = (
            perf_df.groupby("extensionEnabled")[["lcpMs", "tbtMs", "scriptDurationMs", "jsHeapUsedMB"]]
            .mean()
            .reset_index()
        )
        lines.append("| Configuration | Mean LCP/DCL (ms) | Mean TBT (ms) | Mean Script Time (ms) | Mean JS Heap (MB) |")
        lines.append("|---|---:|---:|---:|---:|")
        for _, r in perf_summary.iterrows():
            lines.append(
                f"| {r['extensionEnabled']} | {r['lcpMs']:.2f} | {r['tbtMs']:.2f} | "
                f"{r['scriptDurationMs']:.2f} | {r['jsHeapUsedMB']:.2f} |"
            )
        lines.append("")

    (out_dir / "summary_tables.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze Privacy Heuristic Engine benchmark results.")
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent.parent),
        help="Project root directory",
    )
    args = parser.parse_args()

    root_dir = Path(args.root).resolve()
    results_dir = root_dir / "results"
    summary_path = results_dir / "evaluation_summary.json"
    if not summary_path.exists():
        raise FileNotFoundError(
            f"Missing {summary_path}. Run Module B (npm run evaluate) first."
        )

    out_dir = results_dir / "analysis"
    out_dir.mkdir(parents=True, exist_ok=True)

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    gt_df = pd.read_csv(root_dir / "harness" / "ground_truth.csv")
    ep_domains = load_easyprivacy_domains(root_dir / "harness" / "easyprivacy_sample.txt")

    eval_df, bench = compute_detection_benchmark(summary, root_dir, gt_df, ep_domains)
    leak_df, perf_df = compute_leakage_and_performance(summary, root_dir)

    if not eval_df.empty:
        eval_df.to_csv(out_dir / "detection_events.csv", index=False)
    leak_df.to_csv(out_dir / "compliance_leakage.csv", index=False)
    perf_df.to_csv(out_dir / "performance_overhead.csv", index=False)

    (out_dir / "summary_metrics.json").write_text(
        json.dumps(bench, indent=2), encoding="utf-8"
    )

    plot_confusion_matrices(bench, out_dir)
    plot_detection_metrics(bench, out_dir)
    plot_compliance_leakage(leak_df, out_dir)
    plot_performance_overhead(perf_df, out_dir)
    write_markdown_report(bench, leak_df, perf_df, out_dir)

    print(f"Analysis complete. Reports and charts saved to {out_dir}")


if __name__ == "__main__":
    main()
