"""Benchmark recall for the same attack tools that were used in the lab.

The benchmark DoS and BruteForce classes mix several tools. The lab only
used slowloris and SSH password guessing, so this reports the benchmark
test set per original label, using the same split as train.py.
"""

import argparse
import json
from pathlib import Path

import joblib
import numpy as np

from train import DROP_COLUMNS, LABEL_GROUPS, load_data, split_data


def test_set_with_original_labels(folder):
    """Rebuild the test split and keep each row's original attack name."""
    data = load_data(folder).drop(columns=DROP_COLUMNS, errors="ignore")
    data["Original"] = data.pop("Label").str.strip()
    data["Label"] = data["Original"].map(LABEL_GROUPS)
    data = data.dropna(subset=["Label"]).replace([np.inf, -np.inf], np.nan).dropna()
    data = data.drop_duplicates(subset=data.columns.drop("Original"))
    features = data.drop(columns=["Label", "Original"])
    test_features, test_labels = split_data(features, data["Label"])[2]
    return test_features, test_labels, data.loc[test_features.index, "Original"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", help="Folder with the CIC-IDS2017 CSV files")
    parser.add_argument("--models", default="models")
    parser.add_argument("--results", default="results")
    args = parser.parse_args()

    features, labels, original = test_set_with_original_labels(args.data)
    expected = json.loads((Path(args.results) / "benchmark.json").read_text())
    if len(labels) != expected["split"]["test"]:
        raise SystemExit("Test set differs from the one used by train.py")
    summary = {}
    for path in sorted(Path(args.models).glob("*.joblib")):
        predictions = joblib.load(path)["model"].predict(features)
        summary[path.stem] = {
            name: {"recall": float((predictions[original == name]
                                    == LABEL_GROUPS[name]).mean()),
                   "support": int((original == name).sum())}
            for name in sorted(original.unique()) if name != "BENIGN"}
        print(path.stem, json.dumps(summary[path.stem], indent=2))
    (Path(args.results) / "same_attacks.json").write_text(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
