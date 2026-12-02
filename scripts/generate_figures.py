"""Make the evaluation figures from the results zip.

    python generate_figures.py results.zip

Writes figure_1.png ... figure_6.png next to this script.
"""

import sys
import zipfile
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = "Final result/"
OUT = Path(__file__).parent

METHODS = ["Storage AE", "Storage temporal", "Storage IF",
           "Memory AE", "Memory temporal", "Memory IF", "Original DTBAD"]
METRICS = [("accuracy", "Accuracy"), ("precision", "Precision"),
           ("recall", "Recall"), ("f1_score", "F1-score")]

plt.rcParams.update({"font.size": 11, "axes.labelsize": 11,
                     "xtick.labelsize": 10, "ytick.labelsize": 10,
                     "legend.fontsize": 10})


def save(fig, n):
    fig.tight_layout()
    fig.savefig(OUT / f"figure_{n}.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def metric_bars(df, names, n):
    fig, ax = plt.subplots(figsize=(8, 4.5))
    x = np.arange(len(df))
    width = 0.2
    for i, (col, label) in enumerate(METRICS):
        ax.bar(x + (i - 1.5) * width, df[col] * 100, width, label=label)
    ax.set_xticks(x, names, rotation=30, ha="right")
    ax.set_ylabel("Performance (%)")
    ax.set_ylim(0, 110)
    ax.legend(ncol=2)
    save(fig, n)


def confusion_grid(df, titles, cells, n):
    # cells = column names for TN, FP, FN, TP. The internal CSV uses
    # lowercase and the external one uppercase.
    fig, axes = plt.subplots(1, len(df), figsize=(3 * len(df), 3.4), squeeze=False)
    for ax, (_, row), title in zip(axes.flat, df.iterrows(), titles):
        m = row[cells].to_numpy(dtype=int).reshape(2, 2)
        ax.imshow(m, cmap="Blues", vmin=0, vmax=max(1, m.max()))
        for (i, j), v in np.ndenumerate(m):
            ax.text(j, i, str(v), ha="center", va="center",
                    color="white" if v > m.max() / 2 else "black")
        ax.set_xticks([0, 1], ["Benign", "Positive"], rotation=25)
        ax.set_yticks([0, 1], ["Benign", "Positive"])
        ax.set_xlabel("Predicted")
        ax.set_ylabel("Actual")
        ax.set_title(title, fontsize=11)
    save(fig, n)


def drift_bars(drift, n):
    picks = {
        "FireFox_Own": ["read_size_variance", "write_gpa_variance", "read_gpa_variance"],
        "Office_Own": ["write_gpa_variance", "read_gpa_variance"],
    }
    keep = pd.Series(False, index=drift.index)
    for run, features in picks.items():
        keep |= (drift.execution_id == run) & drift.feature.isin(features)
    rows = drift[keep]

    app = rows.execution_id.str.replace("_Own", "")
    feature = rows.feature.str.replace("_", " ")

    fig, ax = plt.subplots(figsize=(7, 4))
    ax.barh(app + " — " + feature, rows.mean_abs_z)
    ax.set_xlabel("Mean absolute standardized deviation")
    save(fig, n)


def read_scores(report):
    """Pull per-run scores and the threshold out of the text report's
    original DTBAD table (before FP mitigation)."""
    table = report.split("ORIGINAL DTBAD PREDICTION (BEFORE FP MITIGATION)")[1]
    table = table.split("FINAL DTBAD")[0]
    rows = [line.split() for line in table.splitlines()
            if line.strip() and "execution_id" not in line]
    # The raw run name is misspelled; fix it on the plot only.
    names = [r[0].replace("Ryku_Open", "Ryuk_Open") for r in rows]
    scores = [float(r[-2]) for r in rows]
    threshold = float(rows[0][-1])
    return names, scores, threshold


def score_bars(names, scores, threshold, n):
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar(names, scores)
    ax.axhline(threshold, linestyle="--", color="black",
               label=f"Threshold ({threshold})")
    ax.set_yscale("log")
    ax.set_ylabel("Combined anomaly score (log scale)")
    ax.tick_params(axis="x", rotation=35)
    ax.legend()
    save(fig, n)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python generate_figures.py results.zip")

    with zipfile.ZipFile(sys.argv[1]) as z:
        def csv(path):
            return pd.read_csv(z.open(ROOT + path))

        internal = csv("performance/classification_metrics.csv")
        external = csv("external_evaluation/predictions/11_evaluation_metrics.csv")
        drift = csv("external_evaluation/predictions/11_top_feature_drift.csv")
        report = z.read(ROOT + "external_evaluation/11_detection_report.txt").decode()

    # Put the external rows in the same order as the internal table. The last
    # internal row (DTBAD) becomes the original and combined (conservative)
    # DTBAD rows.
    order = list(internal.method[:-1]) + ["DTBAD_original", "DTBAD_combined"]
    external = external.set_index("method").loc[order].reset_index()

    metric_bars(internal, METHODS, 1)
    confusion_grid(internal.iloc[[0, 3, 6]],
                   ["Storage AE", "Memory AE", "Original DTBAD"],
                   ["tn", "fp", "fn", "tp"], 2)
    metric_bars(external, METHODS + ["Conservative DTBAD"], 3)
    confusion_grid(external.iloc[-2:],
                   ["Original DTBAD", "Conservative DTBAD"],
                   ["TN", "FP", "FN", "TP"], 4)
    drift_bars(drift, 5)
    score_bars(*read_scores(report), 6)

    print(f"Saved 6 figures to {OUT}")


if __name__ == "__main__":
    main()
