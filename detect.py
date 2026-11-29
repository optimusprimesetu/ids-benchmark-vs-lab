"""Classify flows recorded in the lab, write alert logs and score the models."""

import argparse
import csv
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from train import CLASSES, evaluate, plot_confusion

# Which traffic class the attacker produces in each capture.
CAPTURE_CLASS = {"normal": "BENIGN", "portscan": "PortScan",
                 "dos": "DoS", "bruteforce": "BruteForce"}
# CICFlowMeter writes seven identifying columns before the measurements
# and a placeholder label after them.
ID_COLUMNS = 7


def load_hosts(path):
    """Read the role and IP address of each lab machine."""
    with open(path, newline="") as handle:
        return {role: address for role, address in csv.reader(handle)}


def load_flows(folder, attacker):
    """Read every flow file and give each flow its true class."""
    frames = []
    for capture, attack_class in CAPTURE_CLASS.items():
        path = Path(folder) / f"{capture}.csv"
        frame = pd.read_csv(path)
        frame.columns = frame.columns.str.strip()
        from_attacker = (frame["Src IP"] == attacker) | (frame["Dst IP"] == attacker)
        frame["Truth"] = np.where(from_attacker, attack_class, "BENIGN")
        frame["Capture"] = capture
        frames.append(frame)
    return pd.concat(frames, ignore_index=True)


def to_features(flows, names):
    """Rename the extractor's columns to the names used in training.

    CICFlowMeter and the published CSV files list the measurements in the
    same order under slightly different names, so they are matched by position.
    """
    measurements = flows.iloc[:, ID_COLUMNS:ID_COLUMNS + len(names)].copy()
    if measurements.columns[0] != "Flow Duration" or measurements.columns[-1] != "Idle Min":
        raise SystemExit("Unexpected column layout in the flow files")
    measurements.columns = names
    measurements = measurements.apply(pd.to_numeric, errors="coerce")
    return measurements.replace([np.inf, -np.inf], np.nan)


def write_alerts(flows, predictions, confidence, path):
    """One line for every flow the model calls an attack."""
    alerts = flows.loc[predictions != "BENIGN",
                       ["Timestamp", "Src IP", "Src Port", "Dst IP", "Dst Port"]]
    flagged = predictions != "BENIGN"
    alerts = alerts.assign(Attack=predictions[flagged],
                           Confidence=confidence[flagged].round(3))
    alerts.to_csv(path, index=False)
    return len(alerts)


def compare_features(flows, features, names):
    """Lab medians next to the benchmark medians of the important features."""
    medians = features.groupby(flows["Truth"]).median()
    return {name: {label: float(medians.loc[label, name]) for label in CLASSES
                   if label in medians.index} for name in names}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lab", help="Output folder of lab/run_lab.sh")
    parser.add_argument("--models", default="models",
                        help="Folder with the trained models")
    parser.add_argument("--benchmark", default="results/benchmark.json",
                        help="Metrics file written by train.py")
    parser.add_argument("--results", default="results",
                        help="Folder for metrics, figures and alert logs")
    args = parser.parse_args()
    lab, results = Path(args.lab), Path(args.results)
    results.mkdir(parents=True, exist_ok=True)

    hosts = load_hosts(lab / "hosts.csv")
    flows = load_flows(lab / "flows", hosts["attacker"])
    summary = {"flows": flows["Truth"].value_counts().to_dict(), "models": {}}

    for path in sorted(Path(args.models).glob("*.joblib")):
        bundle = joblib.load(path)
        features = to_features(flows, bundle["features"])
        usable = features.notna().all(axis=1)
        summary["flows_skipped_missing_or_infinite"] = int((~usable).sum())
        model = bundle["model"]
        probabilities = model.predict_proba(features[usable])
        predictions = model.classes_[probabilities.argmax(axis=1)]
        result = evaluate(flows.loc[usable, "Truth"], predictions)
        result["alerts"] = write_alerts(
            flows[usable], predictions, probabilities.max(axis=1),
            results / f"alerts_{path.stem}.csv")
        summary["models"][path.stem] = result
        print(f"\n{path.stem}: {result['alerts']:,} alerts")
        print(pd.DataFrame(result["per_class"]).T.loc[CLASSES]
              .to_string(float_format="%.4f"))
        print(pd.DataFrame(result["confusion_matrix"], index=CLASSES,
                           columns=CLASSES).to_string())

    benchmark = json.loads(Path(args.benchmark).read_text())
    top = [entry["feature"] for entry in benchmark["top_features"]]
    summary["top_feature_medians"] = compare_features(
        flows, to_features(flows, benchmark["features"]), top)
    for entry in benchmark["top_features"]:
        print(f"\n{entry['feature']}  benchmark: {entry['median']}")
        print(f"{entry['feature']}  lab:       "
              f"{summary['top_feature_medians'][entry['feature']]}")

    print("\nLab flows by true class:", summary["flows"])
    print("Skipped flows:", summary.get("flows_skipped_missing_or_infinite"))
    (results / "lab.json").write_text(json.dumps(summary, indent=2))
    plot_confusion(summary["models"], results / "lab_confusion.png",
                   "Lab traffic (share of each true class)")


if __name__ == "__main__":
    main()
